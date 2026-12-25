// Package health implements the bounded HTTP probe used by the
// restore-commit flow to verify the proxy stack came back up after a
// `docker compose up -d` step.
//
// Contract (D1.6 plan § 6.5):
//
//   - The probe targets the operator-supplied health_base_url +
//     health_path / ready_path. The agent does NOT rely on
//     Docker-network DNS — health_base_url MUST be a host-published
//     endpoint (typically 127.0.0.1:<published-port>).
//   - Bounded total runtime. The probe budget caps wall-clock; if
//     /ready does not return 2xx within the budget, the probe fails
//     with reason=ready_timeout. /health is then probed once on the
//     way out; its result is recorded but does not turn a successful
//     /ready probe into a failure.
//   - Single-shot retries. /ready is polled every 2s until it returns
//     2xx or the budget elapses. /health is probed once after /ready
//     succeeds (or once at the budget boundary if /ready failed).
//   - Single TCP connect timeout per request (3s) so a hung listener
//     can't consume the full budget.
//
// The probe is intentionally simple — no exponential backoff, no
// connection pooling, no caching. Each HTTP request is a fresh
// http.Client.Do.
//
// Readiness classes (contract UPG-901). The proxy's /ready body names each
// row's class: critical, degraded or advisory. The default verdict is 503
// exactly when a critical row fails, and that verdict gates every caller of
// this probe (upgrade, image rollback, restore health check, startup
// reconcile, runtime health). A 2xx whose body nevertheless lists a failing
// critical row is not ready: the probe does not trust a contradicting answer.
// Failing degraded rows, and failing rows with no class (a proxy image older
// than the classes), are returned as Degraded and named in ReadyDetail, so the
// operation completes with the warning recorded wherever ReadyDetail goes.
// Failing advisory rows are only listed in Advisory. A body that is not the
// readiness JSON is judged by its status code alone, as before.
//
// Fault scope (CHAOS-132). A class says what a row's failure means for the
// NODE. It does not say whether the IMAGE is at fault, and one critical row —
// `clamav`, a separate container's daemon over TCP — routinely fails for a
// reason no image change can cure. Every critical row therefore also carries a
// scope, `image` or `environment`, and this package reports it:
//
//   - every GATE verdict is unchanged. A failing critical row fails the probe
//     whatever its scope, so an upgrade, an image rollback, a restore health
//     check and a resumed gate still refuse to pass one (UPG-901). An operator
//     asked for those, and a clear refusal is the right answer to "we could not
//     verify this".
//   - `Critical` and `EnvCritical` name the failing critical rows of the last
//     answer, and `EnvironmentOnly` reports the one case the agent's two
//     AUTONOMOUS image-change paths must not act on: the probe failed, the far
//     end named failing critical rows, and every one of them is outside the
//     image. A transport failure names none, so an unreachable proxy is never
//     an environmental excuse.
//   - a row with no scope is treated as the image's, so a proxy image older
//     than the scopes behaves exactly as it did before them.
//
// Only the LAST answer is reported. A probe that spent its budget watching a
// daemon come back and then lost the socket must not hand a caller the earlier,
// more forgiving reading.
package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Result records the outcome of a probe.
type Result struct {
	// ReadyOK reports whether /ready returned 2xx within the budget.
	ReadyOK bool
	// ReadyDetail is the operator-facing summary of the /ready
	// probe (e.g. "200 OK after 4 attempts in 6s", "timed out
	// after 30s"). Always set.
	ReadyDetail string
	// HealthOK reports whether /health returned 2xx.
	HealthOK bool
	// HealthDetail is the operator-facing summary of the /health
	// probe.
	HealthDetail string
	// TotalDuration is the wall-clock spent by the entire probe
	// (both /ready polling and the /health one-shot).
	TotalDuration time.Duration
	// Degraded names the failing degraded rows (and failing rows the body
	// gives no class) of the /ready answer that passed: the operation
	// completes, with this as its warning. Sorted; nil when none.
	Degraded []string
	// Advisory names the failing advisory rows of that answer. Sorted.
	Advisory []string
	// Critical names the failing CRITICAL rows of the LAST /ready answer:
	// empty on a pass (a pass has none by construction) and empty when the
	// last answer was not the readiness JSON. Sorted.
	Critical []string
	// EnvCritical is the subset of Critical the proxy scoped to the
	// environment — a fault outside the image (CHAOS-132). Sorted.
	EnvCritical []string
}

// EnvironmentOnly reports that the probe failed, the far end named at least one
// failing critical row, and EVERY one of them is scoped to the environment: the
// node is correctly refusing traffic, and nothing in this answer implicates the
// image. It is the condition the agent's two autonomous image-change paths
// require to be FALSE before they replace an image, and nothing else reads it:
// no gate verdict depends on it.
//
// It is deliberately false for a transport failure, a non-readiness body and an
// unscoped critical row, so every answer this build cannot attribute keeps the
// behaviour it had before scopes existed. The !ReadyOK term is redundant by
// construction — only the failing arm fills these fields — and is kept as the
// clause that still holds if that ever changes.
func (r *Result) EnvironmentOnly() bool {
	return !r.ReadyOK && len(r.Critical) > 0 && len(r.EnvCritical) == len(r.Critical)
}

// Failed reports whether the probe should be treated as a failure for
// the calling operation. /ready is the gating condition; /health
// failure is logged but does not by itself fail the op.
func (r *Result) Failed() bool { return !r.ReadyOK }

// Probe configures one health-probe execution.
type Probe struct {
	// BaseURL is the configured health_base_url (parsed). MUST be
	// non-nil and have a non-empty Host.
	BaseURL *url.URL
	// HealthPath is the configured health_path; must start with "/".
	HealthPath string
	// ReadyPath is the configured ready_path; must start with "/".
	ReadyPath string

	// Budget is the total wall-clock budget for the probe (default 30s).
	Budget time.Duration
	// PollInterval is the gap between /ready attempts (default 2s).
	PollInterval time.Duration
	// RequestTimeout bounds a single HTTP request (default 3s).
	RequestTimeout time.Duration

	// Client may be set by tests to capture or reroute requests.
	// nil → use http.DefaultClient with RequestTimeout.
	Client *http.Client
}

// defaults applies any unset fields. Returns a copy.
func (p Probe) withDefaults() Probe {
	if p.Budget <= 0 {
		p.Budget = 30 * time.Second
	}
	if p.PollInterval <= 0 {
		p.PollInterval = 2 * time.Second
	}
	if p.RequestTimeout <= 0 {
		p.RequestTimeout = 3 * time.Second
	}
	return p
}

// Validate is called by Run before any HTTP traffic. Surfaces
// configuration errors as agent-level errors rather than probe
// failures.
func (p Probe) Validate() error {
	if p.BaseURL == nil {
		return errors.New("health: BaseURL required")
	}
	if p.BaseURL.Host == "" {
		return errors.New("health: BaseURL has empty Host")
	}
	if p.BaseURL.Scheme != "http" && p.BaseURL.Scheme != "https" {
		return fmt.Errorf("health: BaseURL scheme %q must be http or https", p.BaseURL.Scheme)
	}
	if !strings.HasPrefix(p.HealthPath, "/") {
		return fmt.Errorf("health: HealthPath must start with '/', got %q", p.HealthPath)
	}
	if !strings.HasPrefix(p.ReadyPath, "/") {
		return fmt.Errorf("health: ReadyPath must start with '/', got %q", p.ReadyPath)
	}
	return nil
}

// Run executes the probe. It returns a *Result whether or not the
// probe succeeded; the returned error is non-nil ONLY for
// configuration errors (BaseURL missing/invalid).
func (p Probe) Run(ctx context.Context) (*Result, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p = p.withDefaults()

	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: p.RequestTimeout}
	}

	deadline := time.Now().Add(p.Budget)
	res := &Result{}
	start := time.Now()

	// /ready polling loop.
	attempts := 0
	readyURL := joinURL(p.BaseURL, p.ReadyPath)
	for {
		attempts++
		ok, detail, body := probeReadyOnce(ctx, client, readyURL, p.RequestTimeout)
		// Every answer is classified, a 503 included: the failing CRITICAL
		// rows of a refusal are what tells the autonomous paths whether the
		// image is implicated, and before CHAOS-132 a non-2xx body was read
		// and then thrown away.
		rows := classifyRows(body)
		if ok && len(rows.critical) > 0 {
			ok = false
			detail = fmt.Sprintf("%s but critical row(s) failing: %s", detail, strings.Join(rows.critical, ","))
		}
		if ok {
			res.ReadyOK = true
			res.Degraded, res.Advisory = rows.degraded, rows.advisory
			res.ReadyDetail = fmt.Sprintf("%s after %d attempt(s) in %s", detail, attempts, time.Since(start).Truncate(time.Millisecond))
			if len(rows.degraded) > 0 {
				res.ReadyDetail += "; WARNING degraded: " + strings.Join(rows.degraded, ",")
			}
			break
		}
		// Budget exhausted? Stop. The LAST answer's critical rows are the
		// ones reported: an earlier, more forgiving reading describes a
		// state the node has since left.
		if time.Now().Add(p.PollInterval).After(deadline) {
			res.ReadyOK = false
			res.Critical, res.EnvCritical = rows.critical, rows.envCritical
			res.ReadyDetail = fmt.Sprintf("ready_timeout: last=%s after %d attempt(s) in %s", detail, attempts, time.Since(start).Truncate(time.Millisecond))
			if len(rows.envCritical) > 0 {
				res.ReadyDetail += "; environment-scoped critical: " + strings.Join(rows.envCritical, ",")
			}
			if res.EnvironmentOnly() {
				res.ReadyDetail += "; no row implicates the image"
			}
			break
		}
		// Sleep with cancellation awareness.
		select {
		case <-ctx.Done():
			res.ReadyDetail = fmt.Sprintf("ready_cancelled: %v after %d attempt(s)", ctx.Err(), attempts)
			res.TotalDuration = time.Since(start)
			return res, nil
		case <-time.After(p.PollInterval):
		}
	}

	// /health is probed once. Failure here does NOT flip ReadyOK.
	healthURL := joinURL(p.BaseURL, p.HealthPath)
	hOK, hDetail := probeOnce(ctx, client, healthURL, p.RequestTimeout)
	res.HealthOK = hOK
	res.HealthDetail = hDetail
	res.TotalDuration = time.Since(start)
	return res, nil
}

// scopeEnvironment is the proxy's fault scope for a critical row whose fault is
// outside the image (readiness_classes.go, readinessScopeEnvironment). The
// other scope, image, needs no constant here: anything that is not this one is
// treated as the image's.
const scopeEnvironment = "environment"

// readyBodyLimit bounds what is read of a /ready body. The proxy's report is a
// few kilobytes; anything longer is not read past this, and a truncated body
// is not the readiness JSON (judged by status code alone).
const readyBodyLimit = 64 << 10

// readinessRows are the failing rows of one /ready answer, by class, plus the
// subset of the critical ones the far end scoped to the environment. A row is
// in BOTH critical and envCritical: the scope narrows what an autonomous image
// change may act on, never what a gate accepts.
type readinessRows struct {
	critical, degraded, advisory, envCritical []string
}

// classifyRows reads the failing rows of a /ready body by the class the proxy
// gave them. A body that is not the readiness JSON yields nothing.
func classifyRows(body []byte) readinessRows {
	var rep struct {
		Checks map[string]struct {
			Status string `json:"status"`
			Class  string `json:"class"`
			Scope  string `json:"scope"`
		} `json:"checks"`
	}
	var out readinessRows
	if json.Unmarshal(body, &rep) != nil {
		return out
	}
	for name, c := range rep.Checks {
		if c.Status != "fail" {
			continue
		}
		name = boundRowName(name)
		switch c.Class {
		case "critical":
			out.critical = append(out.critical, name)
			// Only an EXPLICIT environment scope narrows anything. A row
			// with no scope, or one naming a scope this build does not
			// know, is the image's: the fail-closed reading, and the one a
			// proxy older than CHAOS-132 gets.
			if c.Scope == scopeEnvironment {
				out.envCritical = append(out.envCritical, name)
			}
		case "advisory":
			out.advisory = append(out.advisory, name)
		default: // degraded, or no class (a proxy before UPG-901): a warning
			out.degraded = append(out.degraded, name)
		}
	}
	sort.Strings(out.critical)
	sort.Strings(out.degraded)
	sort.Strings(out.advisory)
	sort.Strings(out.envCritical)
	return out
}

// boundRowName keeps a row name from the proxy short and printable: it is
// content from the network and lands in operation logs.
func boundRowName(s string) string {
	const maxRowName = 64
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < maxRowName; i++ {
		c := s[i]
		if c == '_' || c == '-' || c == '.' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b = append(b, c)
		} else {
			b = append(b, '?')
		}
	}
	return string(b)
}

// probeReadyOnce is probeOnce for /ready: it also returns the body (bounded).
func probeReadyOnce(ctx context.Context, client *http.Client, target string, perReqTimeout time.Duration) (ok bool, detail string, body []byte) {
	reqCtx, cancel := context.WithTimeout(ctx, perReqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return false, fmt.Sprintf("build_request: %v", err), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Sprintf("transport: %v", err), nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ = io.ReadAll(io.LimitReader(resp.Body, readyBodyLimit))
	_, _ = io.Copy(io.Discard, resp.Body)
	ok = resp.StatusCode >= 200 && resp.StatusCode < 300
	return ok, fmt.Sprintf("%d %s", resp.StatusCode, resp.Status), body
}

// probeOnce performs a single GET. Returns (ok=true, "200 OK") on
// 2xx; (false, detail) otherwise. The detail string is the operator-
// facing summary (status text, error message). Body is drained but
// not returned.
func probeOnce(ctx context.Context, client *http.Client, target string, perReqTimeout time.Duration) (ok bool, detail string) {
	reqCtx, cancel := context.WithTimeout(ctx, perReqTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return false, fmt.Sprintf("build_request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Sprintf("transport: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, fmt.Sprintf("%d %s", resp.StatusCode, resp.Status)
	}
	return false, fmt.Sprintf("%d %s", resp.StatusCode, resp.Status)
}

// joinURL produces base.Scheme://base.Host[:port]<base path>/path. A path on
// base is KEPT as a prefix: health_base_url is documented as the endpoint the
// paths hang off ("Path on HealthBaseURL"), and the example config points it
// at a TLS terminator, which commonly routes by prefix. Replacing the base
// path sent every gate to the terminator's root, so a healthy proxy failed
// its upgrade gate and was rolled back. A base with no path or "/" yields
// exactly the URL it always did.
func joinURL(base *url.URL, path string) string {
	u := *base
	u.Path = strings.TrimSuffix(base.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
