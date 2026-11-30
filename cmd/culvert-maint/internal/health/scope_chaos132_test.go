package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// scope_chaos132_test.go — the fault scope of a failing critical row.
//
// The gate verdict must not move: a failing critical row fails every gate,
// environment-scoped or not (UPG-901). What the scope adds is the one fact the
// agent's two AUTONOMOUS image-change paths need — whether the answer
// implicates the image they would replace.

// The answer the proxy serves while the clamd container is down. Measured on
// the proxy: 503, clamav status fail, class critical, scope environment.
const clamDownReady = `{"status":"not_ready","uptime":"2m","version":"v1","checks":{` +
	`"clamav":{"status":"fail","detail":"ClamAV unreachable — see Security Scanning status in the admin UI","class":"critical","scope":"environment"},` +
	`"session_secret":{"status":"ok","class":"critical","scope":"image"},` +
	`"startup":{"status":"ok","class":"critical","scope":"image"},` +
	`"policy_loaded":{"status":"fail","detail":"no rules","class":"advisory"}}}`

// TestProbe_EnvironmentScopedCriticalRow_GateStillFails is the invariant that
// must NOT move. The node is refusing traffic because it cannot scan; an
// operator who asked for an upgrade gets a refusal, not a pass.
func TestProbe_EnvironmentScopedCriticalRow_GateStillFails(t *testing.T) {
	res, err := readyServer(t, 503, clamDownReady).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.ReadyOK || !res.Failed() {
		t.Fatalf("ReadyOK = %v, Failed = %v, want false/true: a failing critical row fails every gate whatever its scope (UPG-901)", res.ReadyOK, res.Failed())
	}
	if want := []string{"clamav"}; !reflect.DeepEqual(res.Critical, want) || !reflect.DeepEqual(res.EnvCritical, want) {
		t.Fatalf("Critical = %v, EnvCritical = %v, want %v for both", res.Critical, res.EnvCritical, want)
	}
	if !res.EnvironmentOnly() {
		t.Fatalf("EnvironmentOnly = false for an answer whose only failing critical row is clamav: %q", res.ReadyDetail)
	}
	for _, want := range []string{"environment-scoped critical: clamav", "no row implicates the image"} {
		if !strings.Contains(res.ReadyDetail, want) {
			t.Errorf("ReadyDetail = %q, want it to contain %q: this text is what the operation log records", res.ReadyDetail, want)
		}
	}
}

// TestProbe_EnvironmentOnlyIsFalseWhereverTheImageIsImplicated is the whole
// fail-closed boundary of the fix, in one table. Every answer this build
// cannot attribute to the environment keeps the behaviour it had before scopes
// existed, so the two autonomous paths stay exactly as conservative.
func TestProbe_EnvironmentOnlyIsFalseWhereverTheImageIsImplicated(t *testing.T) {
	const envRow = `"clamav":{"status":"fail","class":"critical","scope":"environment"}`
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"an image-scoped critical row too", 503,
			`{"checks":{` + envRow + `,"session_secret":{"status":"fail","class":"critical","scope":"image"}}}`},
		{"a critical row with no scope (a proxy before CHAOS-132)", 503,
			`{"checks":{"clamav":{"status":"fail","class":"critical"}}}`},
		{"a scope this build does not know", 503,
			`{"checks":{"clamav":{"status":"fail","class":"critical","scope":"host"}}}`},
		{"the scope on a DEGRADED row cannot launder it", 503,
			`{"checks":{"cp_poll":{"status":"fail","class":"degraded","scope":"environment"},"startup":{"status":"fail","class":"critical","scope":"image"}}}`},
		{"a 503 that is not the readiness JSON", 503, "gateway down"},
		{"a 503 with an empty body", 503, ""},
		{"a 503 naming no failing row at all", 503, `{"checks":{"startup":{"status":"ok","class":"critical","scope":"image"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := readyServer(t, tc.code, tc.body).Run(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.ReadyOK {
				t.Fatalf("ReadyOK = true, want false")
			}
			if res.EnvironmentOnly() {
				t.Fatalf("EnvironmentOnly = true (critical %v, env %v): an answer that does not attribute EVERY critical failure to the environment must leave an autonomous image change permitted exactly as before", res.Critical, res.EnvCritical)
			}
		})
	}
}

// TestProbe_EnvironmentOnlyIsFalseForAnUnreachableProxy: a proxy that answers
// nothing names no row, so being unreachable is never an environmental excuse.
// This is the arm that keeps "the image is broken and does not listen" acting
// exactly as it did.
func TestProbe_EnvironmentOnlyIsFalseForAnUnreachableProxy(t *testing.T) {
	u, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	p := Probe{BaseURL: u, HealthPath: "/health", ReadyPath: "/ready",
		Budget: 300 * time.Millisecond, PollInterval: 100 * time.Millisecond, RequestTimeout: 200 * time.Millisecond}
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.ReadyOK || res.EnvironmentOnly() || len(res.Critical) != 0 {
		t.Fatalf("ReadyOK=%v EnvironmentOnly=%v Critical=%v, want false/false/empty for a proxy that does not answer", res.ReadyOK, res.EnvironmentOnly(), res.Critical)
	}
}

// TestProbe_OnlyTheLastAnswerIsAttributed: a probe that watched a dependency
// outage and then lost the socket must not hand a caller the earlier, more
// forgiving reading — the node's state at the end of the budget is the one the
// caller acts on.
func TestProbe_OnlyTheLastAnswerIsAttributed(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		n++
		w.WriteHeader(http.StatusServiceUnavailable)
		if n == 1 {
			_, _ = w.Write([]byte(clamDownReady)) // environment only
			return
		}
		// Now the image is implicated too.
		_, _ = w.Write([]byte(`{"checks":{"session_secret":{"status":"fail","class":"critical","scope":"image"}}}`))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := Probe{BaseURL: u, HealthPath: "/health", ReadyPath: "/ready",
		Budget: 350 * time.Millisecond, PollInterval: 100 * time.Millisecond, RequestTimeout: time.Second}
	res, err := p.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Fatalf("only %d attempt(s): the budget must cover more than one", n)
	}
	if res.EnvironmentOnly() {
		t.Fatalf("EnvironmentOnly = true from the FIRST answer (critical %v): only the last answer is attributed", res.Critical)
	}
	if want := []string{"session_secret"}; !reflect.DeepEqual(res.Critical, want) {
		t.Fatalf("Critical = %v, want %v (the last answer)", res.Critical, want)
	}
}

// TestProbe_APassAttributesNothing: a passed gate names no critical row, so it
// is never an environment-only failure and no caller can read the two as
// alternatives. (EnvironmentOnly's !ReadyOK term is therefore redundant by
// construction today, and kept as defence in depth: it is the one clause that
// still holds if a future arm ever fills these fields on a pass.)
func TestProbe_APassAttributesNothing(t *testing.T) {
	res, err := readyServer(t, 200, `{"status":"ready","checks":{"clamav":{"status":"ok","class":"critical","scope":"environment"}}}`).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.ReadyOK || res.EnvironmentOnly() || len(res.Critical) != 0 {
		t.Fatalf("ReadyOK=%v EnvironmentOnly=%v Critical=%v, want true/false/empty", res.ReadyOK, res.EnvironmentOnly(), res.Critical)
	}
}
