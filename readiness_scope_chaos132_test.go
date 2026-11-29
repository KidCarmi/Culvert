package main

// readiness_scope_chaos132_test.go — CHAOS-132, the proxy half.
//
// /ready answers ONE question for a load balancer ("should this node take
// traffic?") and the maintenance agent reads that same answer as if it
// answered a second one ("is this IMAGE at fault?"). For four of the five
// critical rows the two answers coincide. For `clamav` they do not: clamd is a
// separate container reached over TCP (`-clamav-addr tcp:clamav:3310`,
// docker-compose.yml), so its restart, its OOM and its ~250 MB signature load
// are not the proxy image's fault and no image change can cure them — while
// the 503 itself is exactly right and must not move (fail-closed scanning,
// CHAOS-116).
//
// These gates hold the half of the fix that lives here: every critical row
// says where its fault lives, the traffic verdict is untouched, and the
// unauthenticated surface gains nothing but a fixed enum.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// downClam is the clamd container that is not running: the dial fails at once,
// which is what an OOM-killed, restarting or signature-broken daemon does. The
// silent daemon is covered by clam_status_probe_chaos116_test.go.
type downClam struct{}

func (downClam) Ping() error {
	return errors.New("dial tcp 172.18.0.2:3310: connect: connection refused")
}
func (downClam) PingContext(context.Context) error {
	return errors.New("dial tcp 172.18.0.2:3310: connect: connection refused")
}
func (downClam) Scan([]byte) (name string, found bool, err error) { return "", false, nil }

// withDownClamScanner installs a scanner whose daemon refuses the dial.
func withDownClamScanner(t *testing.T) {
	t.Helper()
	prev := globalSecScanner
	sc := secscan.New(secscan.Deps{Clam: downClam{}, Cache: newHashCache(16, time.Minute)})
	globalSecScanner = sc
	t.Cleanup(func() {
		sc.WaitStatusProbe()
		globalSecScanner = prev
	})
}

// criticalRowNames returns the critical rows of the class table, sorted.
func criticalRowNames() []string {
	var out []string
	for n, c := range readinessRowClass {
		if c == readinessCritical {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// TestReadiness_EveryCriticalRowHasAScope: the scope table covers exactly the
// critical rows. A new critical row cannot ship without deciding whether an
// autonomous image change could ever be the right answer to its failure, and a
// row that stops being critical cannot leave a stale scope behind.
func TestReadiness_EveryCriticalRowHasAScope(t *testing.T) {
	var scoped []string
	for n, s := range readinessCriticalScope {
		scoped = append(scoped, n)
		if s != readinessScopeImage && s != readinessScopeEnvironment {
			t.Errorf("row %q has scope %q, not image or environment", n, s)
		}
		if readinessRowClass[n] != readinessCritical {
			t.Errorf("row %q is scoped but its class is %q, not critical: only a critical row gates anything", n, readinessRowClass[n])
		}
	}
	sort.Strings(scoped)
	if want := criticalRowNames(); strings.Join(scoped, ",") != strings.Join(want, ",") {
		t.Errorf("scoped rows = %v, want exactly the critical rows %v", scoped, want)
	}
	// A row that is not critical carries no scope at all.
	for n, c := range readinessRowClass {
		if c == readinessCritical {
			continue
		}
		if got := readinessScopeOf(n); got != "" {
			t.Errorf("non-critical row %q (class %s) has scope %q, want none", n, c, got)
		}
	}
	if got := readinessScopeOf("state_file_ui_users"); got != "" {
		t.Errorf("state_file_* scope = %q, want none (the row is degraded)", got)
	}
	if got := readinessScopeOf("session_secret"); got != readinessScopeImage {
		t.Errorf("session_secret scope = %q, want %q", got, readinessScopeImage)
	}
}

// TestChaos132_AnUnscopedCriticalRowIsTheImages pins the DIRECTION of the
// default arm, which the drift test above otherwise keeps unreachable. A
// critical row this build has not scoped must read as the image's: that is the
// scope under which an autonomous image change stays permitted exactly as it
// was before scopes existed. Defaulting the other way would let a row nobody
// classified silently withhold a recovery that is the right answer.
func TestChaos132_AnUnscopedCriticalRowIsTheImages(t *testing.T) {
	prev, had := readinessCriticalScope["clamav"]
	delete(readinessCriticalScope, "clamav")
	t.Cleanup(func() {
		if had {
			readinessCriticalScope["clamav"] = prev
		} else {
			delete(readinessCriticalScope, "clamav")
		}
	})
	if got := readinessScopeOf("clamav"); got != readinessScopeImage {
		t.Fatalf("an unscoped critical row reads as %q, want %q (fail closed for the maintenance plane)", got, readinessScopeImage)
	}
}

// TestChaos132_ClamAVIsTheOnlyEnvironmentScopedCriticalRow pins the decision
// itself. Widening it lets an autonomous image change be withheld over a fault
// that IS the image's; narrowing it puts the CHAOS-132 downgrade back.
func TestChaos132_ClamAVIsTheOnlyEnvironmentScopedCriticalRow(t *testing.T) {
	var env []string
	for n, s := range readinessCriticalScope {
		if s == readinessScopeEnvironment {
			env = append(env, n)
		}
	}
	sort.Strings(env)
	if strings.Join(env, ",") != "clamav" {
		t.Errorf("environment-scoped critical rows = %v, want [clamav]: clamd is the one critical row about a separate container", env)
	}
}

// TestChaos132_ScopeChangesNoVerdict is the negative control for the traffic
// plane. Scoping clamav must not un-gate it: a node that cannot reach the
// daemon still answers 503, or it serves unscanned traffic (CHAOS-116).
func TestChaos132_ScopeChangesNoVerdict(t *testing.T) {
	for _, name := range criticalRowNames() {
		checks := map[string]*readinessCheck{}
		for n := range readinessRowClass {
			checks[n] = &readinessCheck{Status: "ok"}
		}
		checks[name].Status = "fail"
		if classifyReadiness(checks) {
			t.Errorf("failing critical row %q (scope %s): verdict ready, want not_ready", name, readinessScopeOf(name))
		}
		if got := checks[name].Scope; got != readinessScopeOf(name) {
			t.Errorf("row %q stamped scope %q, want %q", name, got, readinessScopeOf(name))
		}
	}
}

// TestChaos132_ReadyWhileTheClamdContainerIsDown is the reproduction, on the
// real unauthenticated handler: this is the exact answer the maintenance
// agent's probe reads, and before the fix it carried no way to tell a daemon
// outage from a broken image. Measured: 503, clamav fail, class critical.
func TestChaos132_ReadyWhileTheClamdContainerIsDown(t *testing.T) {
	captureStartupAlerts(t)
	sslInspectionLoadError.Store("")
	withDownClamScanner(t)

	rr := httptest.NewRecorder()
	handleReady(rr, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/ready", http.NoBody))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("/ready = %d while clamd is down, want 503: scanning fails closed (CHAOS-116)", rr.Code)
	}
	var doc struct {
		Status string `json:"status"`
		Checks map[string]struct {
			Status string `json:"status"`
			Detail string `json:"detail"`
			Class  string `json:"class"`
			Scope  string `json:"scope"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode /ready: %v (body %q)", err, rr.Body.String())
	}
	row, ok := doc.Checks["clamav"]
	if !ok {
		t.Fatalf("/ready has no clamav row while a ClamAV scanner is configured: %s", rr.Body.String())
	}
	if row.Status != "fail" || row.Class != readinessCritical {
		t.Fatalf("clamav row = {status %q class %q}, want {fail critical}", row.Status, row.Class)
	}
	if row.Scope != readinessScopeEnvironment {
		t.Fatalf("clamav row scope = %q, want %q: without it the maintenance agent cannot tell a separate container's outage from a broken image, and its runtime recovery puts back an older proxy that cannot fix either", row.Scope, readinessScopeEnvironment)
	}
	// The scope is the ONLY thing this endpoint gained. The detail stays the
	// fixed operator sentence, and no row leaks an address or a dial error.
	for n, c := range doc.Checks {
		if c.Class != readinessCritical && c.Scope != "" {
			t.Errorf("row %q (class %s) publishes scope %q on the unauthenticated surface", n, c.Class, c.Scope)
		}
		for _, leak := range []string{"dial", "172.18", "3310", "connection refused", "/data/"} {
			if strings.Contains(strings.ToLower(c.Detail), strings.ToLower(leak)) {
				t.Errorf("row %q detail leaks %q on the unauthenticated surface: %q", n, leak, c.Detail)
			}
		}
	}
}
