package main

// otlp.go — package-main glue for OTLP/HTTP export, moved to internal/otlp
// (post-ADR-0002 recorded extraction). The engine owns the transport (push
// loops, SSRF-guarded client, endpoint validation) and the OTLP JSON
// schema; main owns WHAT gets exported — the snapshot builders below read
// the culvert_* stat singletons and are injected into the metrics exporter
// at construction. Span recording (proxy.go) goes through the aliases.
//
// Configuration:
//   -otlp-endpoint https://otlp.example.com:4318    (OTLP/HTTP receiver)
//   config.yaml:  otlp_endpoint: "https://otlp.example.com:4318"
//
// The collector must be at a public address: the engine dials through the
// SSRF guard. Operator contract: docs/operator/otlp-export.md.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/otlp"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// OTLPExporter pushes metrics to an OTLP/HTTP endpoint (engine type is
// otlp.MetricsExporter).
type OTLPExporter = otlp.MetricsExporter

// OTLPSpanExporter collects and pushes request spans (engine type is
// otlp.SpanExporter).
type OTLPSpanExporter = otlp.SpanExporter

// SpanRecord holds the per-request span data (engine type is
// otlp.SpanRecord).
type SpanRecord = otlp.SpanRecord

var (
	globalOTLP       = otlp.NewMetrics(culvertMetricsSnapshot)
	globalOTLPTraces = otlp.NewSpans()
)

// otlpPairMu serializes the metrics+traces lifecycle transition so the pair
// is applied as ONE decision (CHAOS-130).
//
// Every caller configures or stops the two exporters in sequence —
// loadObservability, applyAdminServices, the admin handler and the CP
// snapshot apply. Nothing made that sequence atomic, so two concurrent
// transitions interleaved and left the plane HALF configured, in either
// direction, permanently:
//
//   - metrics enabled, traces stopped. No later snapshot restored it: the CP
//     apply compared the snapshot's endpoint against the METRICS exporter's
//     and skipped both when it matched (measured: traces still off after five
//     applies carrying the right endpoint). Spans simply stopped being
//     exported, and nothing said so — checkOTLPExport reports an export that
//     is FAILING and has nothing to say about one that is OFF (measured: zero
//     diagnostic rows), while GET /api/otlp reported enabled=true because
//     that flag is read from the metrics exporter alone.
//   - traces enabled, metrics stopped. A snapshot that DISABLES export then
//     stopped neither, because the `else if globalOTLP.Enabled()` guard was
//     false (measured: traces still exporting after the disabling apply).
//     That one is a fail-OPEN: a fleet-wide instruction to stop shipping
//     telemetry left the gateway shipping client IPs, target hosts and
//     enforcement decisions to the collector, and the control plane believed
//     it had complied.
//
// Held across only the two engine calls. Each engine's own transition is
// internally atomic (CHAOS-130, internal/otlp); this mutex is what keeps the
// PAIR from being observed, or decided upon, half-applied.
var otlpPairMu sync.Mutex

// configureOTLPPair enables (or repoints) metrics and traces export as one
// transition. Pass an empty endpoint only through stopOTLPPair.
func configureOTLPPair(endpoint string, headers map[string]string) {
	otlpPairMu.Lock()
	defer otlpPairMu.Unlock()
	globalOTLP.Configure(endpoint, headers)
	globalOTLPTraces.Configure(endpoint, headers)
}

// stopOTLPPair disables both exporters as one transition.
func stopOTLPPair() {
	otlpPairMu.Lock()
	defer otlpPairMu.Unlock()
	globalOTLP.Stop()
	globalOTLPTraces.Stop()
}

// reconcileOTLPPairToEndpoint brings BOTH exporters to the endpoint a CP
// snapshot carries. An empty endpoint means export is off for the fleet and
// stops whichever halves are still running — each tested on its own, which is
// the fail-OPEN arm this replaces: `else if globalOTLP.Enabled()` stopped
// NEITHER half when metrics was already off, leaving the gateway shipping
// request spans the control plane had told it to stop shipping (CHAOS-130).
//
// Reconciliation, not an unconditional reconfigure: when both halves already
// sit at the snapshot's endpoint this returns having done nothing, because
// Configure would cancel a healthy push loop and — for traces — throw away the
// buffered spans on every apply.
//
// When EITHER half is wrong, BOTH are reconfigured, and that is deliberate.
// Reconfiguring only the wrong half is what the per-exporter version of this
// function did, and it could leave the two halves holding DIFFERENT
// credentials: starting from metrics off and traces at E with a locally
// configured auth header, a snapshot carrying E would configure metrics with
// the snapshot's nil headers and skip traces, so metrics would 401 against an
// authenticating collector forever while traces kept working. The old coupled
// guard never produced that state because it always configured both. One
// transition for the pair, from one set of inputs, is the property worth
// keeping; the cost is restarting one healthy loop in an already-anomalous
// state, which no steady-state apply ever reaches.
func reconcileOTLPPairToEndpoint(endpoint string) {
	// Compare in the alphabet the exporters STORE. Endpoint() returns the
	// normalised value, so comparing a raw snapshot string against it made a
	// stored endpoint with a trailing slash or stray whitespace unequal on
	// every apply — restarting both push loops each time a snapshot landed
	// (CHAOS-130).
	endpoint = otlp.NormalizeEndpoint(endpoint)

	otlpPairMu.Lock()
	defer otlpPairMu.Unlock()
	if endpoint == "" {
		if globalOTLP.Enabled() {
			globalOTLP.Stop()
		}
		if globalOTLPTraces.Enabled() {
			globalOTLPTraces.Stop()
		}
		return
	}
	metricsAtEndpoint := globalOTLP.Enabled() && globalOTLP.Endpoint() == endpoint
	tracesAtEndpoint := globalOTLPTraces.Enabled() && globalOTLPTraces.Endpoint() == endpoint
	if metricsAtEndpoint && tracesAtEndpoint {
		return
	}
	globalOTLP.Configure(endpoint, nil)
	globalOTLPTraces.Configure(endpoint, nil)
}

// parseTraceparent extracts trace-id and span-id from a W3C Traceparent
// header value. Wrapper function (not a func var) — called per request on
// the proxy telemetry path.
func parseTraceparent(tp string) (traceID, spanID string) { return otlp.ParseTraceparent(tp) }

// culvertMetricsSnapshot builds the full culvert_* metric set, stamped with
// now (UnixNano string). This is the injected snapshot source for
// globalOTLP — it reads main's stat singletons, which is exactly why it
// lives here and not in the engine.
func culvertMetricsSnapshot(now string) []otlp.Metric {
	metrics := otlpCounterMetrics(now)
	metrics = append(metrics, otlpGaugeMetrics(now)...)
	metrics = append(metrics, otlpHistogramMetric(now))
	metrics = append(metrics, otlpRuleMetrics(now)...)
	return metrics
}

func otlpCounterMetrics(now string) []otlp.Metric {
	scanCounters := secscan.Counters()
	counters := []struct {
		name string
		desc string
		val  int64
	}{
		{"culvert.requests.total", "Total proxy requests", atomic.LoadInt64(&statTotal)},
		{"culvert.requests.blocked", "Total blocked requests", atomic.LoadInt64(&statBlocked)},
		{"culvert.requests.auth_fail", "Total auth failures", atomic.LoadInt64(&statAuthFail)},
		{"culvert.requests.file_blocked", "File extension blocks", atomic.LoadInt64(&statFileBlocked)},
		{"culvert.requests.dpi_blocked", "DPI content blocks", atomic.LoadInt64(&statDPIBlocked)},
		{"culvert.requests.clamav_blocked", "ClamAV blocks", scanCounters.ClamBlocked},
		{"culvert.requests.yara_blocked", "YARA blocks", scanCounters.YARABlocked},
		{"culvert.requests.threat_feed_blocked", "Threat feed blocks", scanCounters.ThreatFeedBlocked},
		{"culvert.bytes.sent", "Bytes sent upstream", atomic.LoadInt64(&statBytesSent)},
		{"culvert.bytes.recv", "Bytes received", atomic.LoadInt64(&statBytesRecv)},
	}
	metrics := make([]otlp.Metric, 0, len(counters))
	for _, c := range counters {
		v := c.val
		metrics = append(metrics, otlp.Metric{
			Name:        c.name,
			Description: c.desc,
			Sum: &otlp.Sum{
				AggregationTemporality: 2, // cumulative
				IsMonotonic:            true,
				DataPoints: []otlp.NumberDataPoint{{
					TimeUnixNano: now,
					AsInt:        &v,
				}},
			},
		})
	}
	return metrics
}

func otlpGaugeMetrics(now string) []otlp.Metric {
	uptimeSec := time.Since(startTime).Seconds()
	feedEntries, _, _ := globalThreatFeed.Stats()
	_, _, cacheSize := globalSecScanner.CacheStats()
	gauges := []struct {
		name string
		desc string
		val  float64
	}{
		{"culvert.uptime", "Proxy uptime in seconds", uptimeSec},
		{"culvert.blocklist.size", "Blocked domains count", float64(bl.Count())},
		{"culvert.rate_limit.rpm", "Configured rate limit RPM", float64(rl.Limit())},
		{"culvert.threat_feed.entries", "Threat feed entries", float64(feedEntries)},
		{"culvert.scan_cache.size", "Scan cache entries", float64(cacheSize)},
	}
	metrics := make([]otlp.Metric, 0, len(gauges))
	for _, g := range gauges {
		v := g.val
		metrics = append(metrics, otlp.Metric{
			Name:        g.name,
			Description: g.desc,
			Unit:        "1",
			Gauge: &otlp.Gauge{
				DataPoints: []otlp.NumberDataPoint{{
					TimeUnixNano: now,
					AsDouble:     &v,
				}},
			},
		})
	}
	return metrics
}

func otlpHistogramMetric(now string) otlp.Metric {
	// One snapshot folds the sharded counters into per-bucket counts, the
	// observation count and the summed seconds (metrics.go). Reading the three
	// through a single snapshot is also what keeps Count consistent with
	// BucketCounts — they now come from the same fold.
	counts, total, histSum := latencyHist.snapshot()
	bucketCounts := make([]string, len(counts))
	for i, c := range counts {
		bucketCounts[i] = fmt.Sprintf("%d", c)
	}
	return otlp.Metric{
		Name:        "culvert.request.duration",
		Description: "Request latency",
		Unit:        "s",
		Histogram: &otlp.Hist{
			AggregationTemporality: 2,
			DataPoints: []otlp.HistDataPoint{{
				TimeUnixNano:   now,
				Count:          total,
				Sum:            histSum,
				BucketCounts:   bucketCounts,
				ExplicitBounds: latencyHist.buckets,
			}},
		},
	}
}

func otlpRuleMetrics(now string) []otlp.Metric {
	ruleMet.mu.RLock()
	defer ruleMet.mu.RUnlock()
	metrics := make([]otlp.Metric, 0, len(ruleMet.order))
	for _, name := range ruleMet.order {
		ctr := ruleMet.hits[name]
		v := atomic.LoadInt64(ctr)
		metrics = append(metrics, otlp.Metric{
			Name:        "culvert.policy.rule_hits",
			Description: "Per-rule hit count",
			Sum: &otlp.Sum{
				AggregationTemporality: 2,
				IsMonotonic:            true,
				DataPoints: []otlp.NumberDataPoint{{
					TimeUnixNano: now,
					AsInt:        &v,
					Attributes: []otlp.KeyValue{{
						Key:   "rule",
						Value: otlp.AnyValue{StringValue: name},
					}},
				}},
			},
		})
	}
	return metrics
}
