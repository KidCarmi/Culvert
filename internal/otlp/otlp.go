// Package otlp exports metrics and request spans to any OpenTelemetry
// Collector via the OTLP/HTTP JSON protocol (POST /v1/metrics, /v1/traces).
// No SDK dependency — plain net/http and encoding/json keep the binary
// self-contained. Extracted from package main's otlp.go / otlp_traces.go
// per a recorded ADR-0002-style design (post-program extraction).
//
// The package owns the transport (push loops, SSRF-guarded client, endpoint
// validation) and the OTLP JSON schema. What each METRIC contains is the
// caller's business: package main wires a snapshot func into NewMetrics
// that reads its stat singletons and returns []Metric — the engine never
// imports main's state.
package otlp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// validEndpoint matches http:// or https:// followed by at least one host
// character. Regexp.MatchString is a CodeQL-recognised SSRF sanitiser,
// breaking the taint chain on the endpoint URL (go/request-forgery).
var validEndpoint = regexp.MustCompile(`^https?://[^/]`)

// NormalizeEndpoint is the ONE definition of how a configured collector URL is
// reduced to the form both exporters store and compare.
//
// CHAOS-130: Configure normalises internally and Endpoint() therefore returns
// the normalised value, so any caller that compares a RAW configured endpoint
// against Endpoint() is comparing two different alphabets. The CP snapshot
// apply did exactly that, and a stored endpoint carrying a trailing slash or
// surrounding whitespace compared unequal on EVERY apply — cancelling and
// restarting both push loops, and running the cancelled loop's bounded final
// flush, each time a snapshot landed. CHAOS-126 fixed the normalisation; this
// exports it so the comparison cannot drift from it.
func NormalizeEndpoint(endpoint string) string {
	return strings.TrimRight(strings.TrimSpace(endpoint), "/")
}

// SnapshotFunc returns the current metric set, stamped with the given
// UnixNano timestamp string. package main's implementation reads the
// culvert_* stat singletons.
type SnapshotFunc func(nowUnixNano string) []Metric

// MetricsExporter pushes metrics to an OTLP/HTTP endpoint.
type MetricsExporter struct {
	mu       sync.RWMutex
	endpoint string            // e.g. "https://otlp.example.com:4318" (a private address is refused at dial)
	headers  map[string]string // custom headers (auth, etc.)
	interval time.Duration
	client   *http.Client
	cancel   context.CancelFunc
	snapshot SnapshotFunc

	// Push-health diagnostics (read-only; never gates or alters push
	// behavior). Otherwise a broken collector endpoint fails silently
	// forever — the only trace is a log line an admin would need to SSH
	// in and grep for.
	pushFailures  atomic.Int64
	lastErr       atomic.Value // string
	lastErrAt     atomic.Int64 // UnixNano; 0 = never
	lastSuccessAt atomic.Int64 // UnixNano; 0 = never
}

// PushHealth reports an OTLP push loop's diagnostic state for the admin API
// — purely observational, computed from counters already maintained
// in-process.
type PushHealth struct {
	FailureCount  int64  `json:"failureCount"`
	LastError     string `json:"lastError,omitempty"`
	LastErrorAt   string `json:"lastErrorAt,omitempty"`   // RFC3339 UTC; empty = never
	LastSuccessAt string `json:"lastSuccessAt,omitempty"` // RFC3339 UTC; empty = never
	DroppedSpans  int64  `json:"droppedSpans,omitempty"`  // trace exporter only: spans never delivered
}

// Health returns the current push-loop diagnostic snapshot.
func (o *MetricsExporter) Health() PushHealth {
	h := PushHealth{FailureCount: o.pushFailures.Load()}
	if v, _ := o.lastErr.Load().(string); v != "" {
		h.LastError = v
	}
	if t := o.lastErrAt.Load(); t != 0 {
		h.LastErrorAt = time.Unix(0, t).UTC().Format(time.RFC3339)
	}
	if t := o.lastSuccessAt.Load(); t != 0 {
		h.LastSuccessAt = time.Unix(0, t).UTC().Format(time.RFC3339)
	}
	return h
}

// NewMetrics builds a metrics exporter over the given snapshot source
// (nil = export an empty metric set; useful for tests).
func NewMetrics(snapshot SnapshotFunc) *MetricsExporter {
	return &MetricsExporter{
		interval: 15 * time.Second,
		client: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{DialContext: ssrf.SafeDialContext},
		},
		snapshot: snapshot,
	}
}

// Configure sets the OTLP endpoint and starts the push loop.
func (o *MetricsExporter) Configure(endpoint string, headers map[string]string) {
	// CHAOS-126: normalise FIRST, then derive the start decision from the
	// normalised value, exactly as SpanExporter.Configure does. Keeping the
	// two different would have mattered beyond this exporter: the CP snapshot
	// decides whether to reconfigure BOTH by comparing snap.OTLPEndpoint with
	// the METRICS exporter's stored endpoint (controlplane_snapshot.go), so a
	// snapshot endpoint carrying whitespace would have compared unequal on
	// every single apply and reconfigured both exporters each time.
	endpoint = NormalizeEndpoint(endpoint)

	// CHAOS-130: the whole transition — cancelling the old loop, publishing
	// the endpoint, publishing the new loop's cancel — happens under ONE hold
	// of o.mu, so two concurrent callers cannot overwrite each other's cancel
	// and strand a push loop that Stop() can never reach. See
	// SpanExporter.Configure for the measurements; this exporter leaked the
	// same way and its leak is the one with a bill attached, because push()
	// here always POSTs a cumulative snapshot: one stranded loop doubled the
	// collector's request rate (measured: 10 POSTs over 5 intervals against
	// the 5 the operator configured) and the doubling survived a disable and
	// re-enable, because only the process exit clears it.
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)
	if endpoint != "" {
		ctx, cancel = context.WithCancel(context.Background())
	}

	o.mu.Lock()
	// Stop existing loop if reconfiguring.
	if o.cancel != nil {
		o.cancel()
	}
	o.endpoint = endpoint
	o.headers = headers
	// nil when disabling, which also clears the stale already-cancelled
	// handle the two-phase version left behind on that path.
	o.cancel = cancel
	o.mu.Unlock()

	if endpoint == "" {
		return
	}
	go o.pushLoop(ctx)
	obs.Printf("OTLP: exporting metrics to %s every %s", obs.Sanitize(logOrigin(endpoint)), o.interval)
}

// Stop halts the push loop.
func (o *MetricsExporter) Stop() {
	o.mu.Lock()
	if o.cancel != nil {
		o.cancel()
		o.cancel = nil
	}
	o.endpoint = ""
	o.mu.Unlock()
}

// Flush makes one bounded delivery attempt for the current metric snapshot.
// The shutdown sequence calls it alongside the span exporter's Flush: a
// cumulative counter's TERMINAL value is the one an operator wants at a
// restart boundary, and the next process starts those counters at zero, so
// the last interval's increments are otherwise unobservable for good
// (CHAOS-126). A no-op when export is disabled.
func (o *MetricsExporter) Flush(ctx context.Context) error {
	return o.push(ctx)
}

// Enabled returns whether OTLP export is active.
func (o *MetricsExporter) Enabled() bool {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.endpoint != ""
}

// Endpoint returns the current endpoint URL.
func (o *MetricsExporter) Endpoint() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.endpoint
}

// Headers returns a copy of the configured custom headers (nil when none).
func (o *MetricsExporter) Headers() map[string]string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if len(o.headers) == 0 {
		return nil
	}
	cp := make(map[string]string, len(o.headers))
	for k, v := range o.headers {
		cp[k] = v
	}
	return cp
}

func (o *MetricsExporter) pushLoop(ctx context.Context) {
	ticker := time.NewTicker(o.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := o.push(ctx); err != nil {
				obs.Printf("OTLP push error: %s", obs.Sanitize(err.Error()))
			}
		}
	}
}

func (o *MetricsExporter) push(ctx context.Context) (err error) {
	o.mu.RLock()
	endpoint := o.endpoint
	headers := o.headers
	o.mu.RUnlock()

	if endpoint == "" {
		return nil
	}
	defer func() {
		if err != nil {
			o.pushFailures.Add(1)
			o.lastErr.Store(err.Error())
			o.lastErrAt.Store(time.Now().UnixNano())
		} else {
			o.lastSuccessAt.Store(time.Now().UnixNano())
		}
	}()

	// Regexp barrier: CodeQL recognises Regexp.MatchString as an SSRF
	// sanitiser, breaking the taint chain on endpoint (go/request-forgery).
	if !validEndpoint.MatchString(endpoint) {
		return errInvalidEndpoint
	}
	metricsURL := strings.TrimRight(endpoint, "/") + "/v1/metrics"

	now := fmt.Sprintf("%d", time.Now().UnixNano())
	var metrics []Metric
	if o.snapshot != nil {
		metrics = o.snapshot(now)
	}
	body, err := json.Marshal(Envelope(metrics))
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		metricsURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("request: %w", withoutURL(err))
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := o.client.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", withoutURL(err))
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("OTLP collector returned %d", resp.StatusCode)
	}
	return nil
}

// ─── OTLP JSON payload schema ────────────────────────────────────────────────
// Follows the OTLP/HTTP JSON schema:
// https://opentelemetry.io/docs/specs/otlp/#otlphttp
// Exported so package main's snapshot func can construct []Metric.

// ExportRequest is the top-level /v1/metrics payload.
type ExportRequest struct {
	ResourceMetrics []ResourceMetrics `json:"resourceMetrics"`
}

// ResourceMetrics groups metrics under one resource.
type ResourceMetrics struct {
	Resource     Resource      `json:"resource"`
	ScopeMetrics []ScopeMetric `json:"scopeMetrics"`
}

// Resource carries the resource-identifying attributes.
type Resource struct {
	Attributes []KeyValue `json:"attributes"`
}

// ScopeMetric groups metrics under one instrumentation scope.
type ScopeMetric struct {
	Scope   Scope    `json:"scope"`
	Metrics []Metric `json:"metrics"`
}

// Scope identifies the instrumentation scope.
type Scope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Metric is one named metric with exactly one of Sum/Gauge/Histogram set.
type Metric struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Sum         *Sum   `json:"sum,omitempty"`
	Gauge       *Gauge `json:"gauge,omitempty"`
	Histogram   *Hist  `json:"histogram,omitempty"`
}

// Sum is a monotonic or non-monotonic cumulative counter.
type Sum struct {
	DataPoints             []NumberDataPoint `json:"dataPoints"`
	AggregationTemporality int               `json:"aggregationTemporality"` // 2 = cumulative
	IsMonotonic            bool              `json:"isMonotonic"`
}

// Gauge is a point-in-time value.
type Gauge struct {
	DataPoints []NumberDataPoint `json:"dataPoints"`
}

// Hist is a cumulative histogram.
type Hist struct {
	DataPoints             []HistDataPoint `json:"dataPoints"`
	AggregationTemporality int             `json:"aggregationTemporality"`
}

// NumberDataPoint is one numeric sample.
type NumberDataPoint struct {
	Attributes   []KeyValue `json:"attributes,omitempty"`
	TimeUnixNano string     `json:"timeUnixNano"`
	AsInt        *int64     `json:"asInt,omitempty"`
	AsDouble     *float64   `json:"asDouble,omitempty"`
}

// HistDataPoint is one histogram sample.
type HistDataPoint struct {
	TimeUnixNano   string    `json:"timeUnixNano"`
	Count          int64     `json:"count,string"`
	Sum            float64   `json:"sum"`
	BucketCounts   []string  `json:"bucketCounts"`
	ExplicitBounds []float64 `json:"explicitBounds"`
}

// KeyValue is one attribute.
type KeyValue struct {
	Key   string   `json:"key"`
	Value AnyValue `json:"value"`
}

// AnyValue is an attribute value (string-only — all Culvert attributes are
// strings).
type AnyValue struct {
	StringValue string `json:"stringValue,omitempty"`
}

// culvertResource is the shared service-identifying attribute set.
func culvertResource() Resource {
	return Resource{
		Attributes: []KeyValue{
			{Key: "service.name", Value: AnyValue{StringValue: "culvert"}},
			{Key: "service.version", Value: AnyValue{StringValue: "1.0.0"}},
		},
	}
}

// Envelope wraps a metric set in the standard Culvert resource/scope
// envelope. Exported so main's payload tests can assert the full shape.
func Envelope(metrics []Metric) ExportRequest {
	return ExportRequest{
		ResourceMetrics: []ResourceMetrics{{
			Resource: culvertResource(),
			ScopeMetrics: []ScopeMetric{{
				Scope:   Scope{Name: "culvert", Version: "1.0.0"},
				Metrics: metrics,
			}},
		}},
	}
}
