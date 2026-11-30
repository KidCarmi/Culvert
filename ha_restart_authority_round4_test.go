package main

// ha_restart_authority_round4_test.go — regressions from the fourth review of
// PR #2171 (ADR-0064 part C): the uniform commit rule (Codex P1-A, P1-B),
// the probe's own deadline (R4-1), one rule for a token-rejecting peer
// (R4-2), and the nits. The transitive publisher scan (R4-3) is
// TestHAWriteClasses_NodeLocalHandlersDoNotPublish.

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// decisionClock replaces the clock leadership decisions are timed on.
func decisionClock(t *testing.T) (advance func(time.Duration)) {
	t.Helper()
	var offset atomic.Int64
	prev := haDecisionNow
	haDecisionNow = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { haDecisionNow = prev })
	return func(d time.Duration) { offset.Add(int64(d)) }
}

// ── Codex P1-A: a resume never takes effect late ───────────────────────────

// A standby's poll proves authority and the resume starts; its config save
// then stalls past the standby's starting grace, during which the standby
// promotes. When the save finally completes, the decision is older than
// haDecisionMaxAge: it is discarded, the attempt starts over with a fresh
// probe, finds the peer leading and joins it — the old leader role is never
// exposed.
func TestCommit_AStalledResumeSaveNeverExposesTheRoleAfterTheStandbyPromoted(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	advance := decisionClock(t)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	haBeforeResumeSaveHook = func() {
		haBeforeResumeSaveHook = nil
		// The save stalls; meanwhile the grace runs out and the standby
		// promotes. The save then completes (the hook returns).
		advance(haStartingGrace + time.Minute)
		f.peerLeads, f.peerTerm = true, 6
	}
	t.Cleanup(func() { haBeforeResumeSaveHook = nil })
	before := f.probes.Load()
	_, _ = standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if globalHA.IsLeader() {
		t.Fatal("a resume whose save stalled past the grace exposed the leader role after the standby promoted: two leaders")
	}
	if f.probes.Load() == before+1 {
		t.Error("the stale decision was not re-taken from a fresh probe")
	}
	if st := globalHA.Status(); st.Role != "standby" || st.PeerAddr != revalStandby {
		t.Fatalf("the fresh decision must join the peer that promoted; got role=%q peer=%q", st.Role, st.PeerAddr)
	}
}

// Control: a resume whose save is merely slow (inside the bound) completes.
func TestCommit_AResumeInsideTheBoundCompletes(t *testing.T) {
	newRevalFixture(t, revalStandby)
	advance := decisionClock(t)
	resumeLeadershipAttempt()
	haBeforeResumeSaveHook = func() { haBeforeResumeSaveHook = nil; advance(haDecisionMaxAge / 2) }
	t.Cleanup(func() { haBeforeResumeSaveHook = nil })
	_, _ = standbyPoll(t, map[string]any{"token": revalToken, "role": "standby", "term": 5})
	if !globalHA.IsLeader() {
		t.Fatal("a resume inside the decision bound must complete")
	}
}

// ── Codex P1-B: a join never undoes a fresh HA enable ──────────────────────

// An admin enables HA afresh while the peer is probed, and the probe then
// returns "leads". The join must not restore the old token and enter standby
// against the old peer: the attempt's generation moved, the commit is refused
// and the restarted attempt finds the role claimed.
func TestCommit_AFreshEnableDuringTheProbeIsNotUndoneByAJoin(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	var newToken string
	enabled := false
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		f.probes.Add(1)
		if !enabled {
			enabled = true
			tok, err := globalHA.EnableAsLeader("cp-fresh.reval.example:50051", false)
			if err != nil {
				t.Error(err)
			}
			newToken = tok
		}
		return haPeerProbe{addr: addr, term: 6, leads: true} // in flight across the enable
	}
	if !resumeLeadershipAttempt() {
		t.Fatal("the attempt must decide (the role is claimed)")
	}
	st := globalHA.Status()
	if st.Role != "leader" || globalHA.token != newToken {
		t.Fatalf("the join undid the fresh enable: role=%q token-is-new=%v", st.Role, globalHA.token == newToken)
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg.Role != "leader" || cfg.Token != newToken {
		t.Fatalf("the join overwrote the fresh enable's config: %+v (err=%v)", cfg, err)
	}
}

// Every commit point routes through the helper, and no decision path commits
// on its own (a source wall: a new commit point must use the helper).
func TestCommit_EveryCommitPointGoesThroughTheHelper(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(pkgSourceDir(), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				funcs[fd.Name.Name] = fd
			}
		}
	}
	calls := func(fn string) map[string]bool {
		fd := funcs[fn]
		if fd == nil {
			t.Fatalf("%s is gone: update this wall", fn)
		}
		out := map[string]bool{}
		ast.Inspect(fd, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch f := c.Fun.(type) {
				case *ast.Ident:
					out[f.Name] = true
				case *ast.SelectorExpr:
					out[f.Sel.Name] = true
				}
			}
			return true
		})
		return out
	}
	helper := func(c map[string]bool) bool {
		return c["commitLeadershipDecision"] || c["commitLeadershipDecisionLocked"]
	}
	for _, fn := range []string{
		"joinPromotedPeer", "persistAssertedScope", "persistResumeBeforeExposure",
		"commitResumeGrant", "resumeAsLeader", "resumeJoinForeignHolder",
	} {
		if !helper(calls(fn)) {
			t.Errorf("commit point %s does not go through commitLeadershipDecision", fn)
		}
	}
	direct := []string{"saveHAConfig", "saveConfigIfCurrent", "setTopologyLocked", "enterStandbyResync", "StartAsStandby", "StartAsStandbyWithUndo"}
	for _, fn := range []string{
		"resumeLeadershipAttempt", "decideLeadershipResume", "legacyDecide", "legacyAssertionVerdict",
		"joinPromotedPeer", "assertLegacyLeadership", "persistAssertedScope", "persistResumeBeforeExposure", "resumeJoinForeignHolder",
	} {
		c := calls(fn)
		for _, d := range direct {
			if c[d] {
				t.Errorf("%s calls %s directly: a commit that bypasses commitLeadershipDecision", fn, d)
			}
		}
	}
}

// ── R4-1: the probe's own deadline ─────────────────────────────────────────

// A leading peer that takes longer than the old 15 s base to answer (an
// older build exporting a large bundle) is found leading and joined: the
// probe's deadline is sized from this node's own published snapshot.
func TestAssertionProbe_APeerSlowerThanFifteenSecondsIsJoinedOnALargeConfig(t *testing.T) {
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore; gcMarshalCache.reset(); gcDeltaRemainderCache.reset() })
	globalConfigStore = &ConfigStore{}
	hosts := make([]string, 60_000)
	for i := range hosts {
		hosts[i] = "host-" + strconv.Itoa(i) + ".slow-probe.example"
	}
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: hosts}); err != nil {
		t.Fatal(err)
	}
	if d := haProbeDeadline(); d < dpConfigBaseDeadline+2*time.Second {
		t.Fatalf("the probe deadline is %s for a %d-host config, want it scaled above the %s base", d, len(hosts), dpConfigBaseDeadline)
	}
	slow := leaderReply(6)
	var up atomic.Bool
	peer := startFakeHAPeer(t, func(ctx context.Context, req map[string]any) (json.RawMessage, error) {
		if !up.Load() {
			return nil, context.Canceled
		}
		if req["role"] == haRoleRevalidating {
			select {
			case <-time.After(dpConfigBaseDeadline + time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return slow(ctx, req)
	})
	newRealProbeFixture(t, peer.addr)
	up.Store(true)
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict || !strings.Contains(body, "term 6") || globalHA.Status().Role != "standby" {
		t.Fatalf("a leading peer slower than 15 s must be joined; got %d %q role=%q", code, body, globalHA.Status().Role)
	}
}

// ── R4-2: one rule for a token-rejecting peer ──────────────────────────────

// A former standby that rejects this cluster's token still serves data planes
// from that address: rule 1 waits for it exactly as an assertion is refused
// over it, and both name the exit.
func TestLegacyRestart_AFormerPeerUnderAnotherTokenIsNotGone(t *testing.T) {
	f := newRevalFixture(t, "")
	if err := saveHAConfig(&haConfig{Enabled: true, Token: revalToken, PeerAddr: "cp-leader.reval.example:50051", Role: "leader",
		AutoFailover: true, Term: 7, FormerStandbyAddr: revalStandby}); err != nil {
		t.Fatal(err)
	}
	haProbePeerLeader = func(_ *haConfig, addr string) haPeerProbe {
		f.probes.Add(1)
		return haPeerProbe{addr: addr, alive: true, foreignToken: true, detail: "invalid HA token"}
	}
	if resumeLeadershipAttempt() || globalHA.IsLeader() {
		t.Fatal("rule 1 resumed beside a former standby that rejects this cluster's token")
	}
	reason, _ := globalHA.intentGate()
	if !strings.Contains(reason, "disable HA on this node") || !strings.Contains(reason, "redeploy this node as a standby") {
		t.Errorf("the gated state must name the exit; got %q", reason)
	}
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict || globalHA.IsLeader() || !strings.Contains(body, "disable HA on this node") ||
		!strings.Contains(body, "HA token") {
		t.Fatalf("an assertion over a token-rejecting peer must be refused naming the exit; got %d %q", code, body)
	}
}

// ── Nits ───────────────────────────────────────────────────────────────────

// The assertion reports the probe of the attempt that read IT, not whatever
// probe ran last (a background attempt between the two).
func TestAssertion_ReportsTheProbeOfItsOwnAttempt(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	f.peerAlive = true // the assertion meets a starting peer
	haAfterAssertionAttemptHook = func() {
		f.peerAlive = false
		resumeLeadershipAttempt() // a background retry: its probe finds nothing
	}
	t.Cleanup(func() { haAfterAssertionAttemptHook = nil })
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict || !strings.Contains(body, "not gone") {
		t.Fatalf("the response must describe the probe the assertion met; got %d %q", code, body)
	}
}

// The assertion's warning carries the session-key note a manual promotion
// does (#2170).
func TestAssertion_WarningCarriesTheSessionKeyNote(t *testing.T) {
	newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	code, resp := postHAPromote(t)
	if code != http.StatusOK {
		t.Fatalf("setup: %d %v", code, resp)
	}
	if w, _ := resp["warning"].(string); !strings.Contains(w, manualPromoteSessionKeyWarning) {
		t.Errorf("the assertion warning lacks the session-key note; got %q", w)
	}
}

// Codex P1 (round 4): the assertion's outcome read must not hold
// legacyAuthority.mu while it reads the HA role. The commit path holds
// HAState.mu and then takes legacyAuthority.mu (evidenceCurrent); holding them
// in the opposite order deadlocked a failed assertion against a poll-driven
// retry, and with it HA status, transitions and shutdown.
func TestAssertion_OutcomeReadNeverHoldsTheEvidenceMutexAcrossTheRoleRead(t *testing.T) {
	// Stand in for the commit path: it holds HAState.mu (write).
	globalHA.mu.Lock()
	done := make(chan legacyAssertionOutcome, 1)
	go func() { done <- assertionOutcome(0) }()
	// Let the outcome read reach its role read and block there on HAState.mu.
	// (In the fixed order it has already released legacyAuthority.mu by then;
	// in the inverted order it would be holding it.)
	waitForBlockedOnHAStateMu(t)

	// While the outcome read waits for HAState.mu, the commit path must still
	// be able to take legacyAuthority.mu, as evidenceCurrent does.
	got := make(chan struct{})
	go func() {
		// The commit path's evidence check (evidenceCurrent) takes this
		// mutex; all the test needs to know is that it can be taken.
		legacyAuthority.mu.Lock()
		_ = legacyAuthority.standbyPollAt.IsZero()
		legacyAuthority.mu.Unlock()
		close(got)
	}()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		globalHA.mu.Unlock()
		t.Fatal("lock inversion: the assertion outcome read held legacyAuthority.mu while waiting for HAState.mu, " +
			"so a commit path holding HAState.mu could never take legacyAuthority.mu (deadlock)")
	}
	globalHA.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the assertion outcome read did not finish once HAState.mu was released")
	}
}

// waitForBlockedOnHAStateMu waits until some goroutine is parked acquiring
// HAState.mu for reading (IsLeader), so the lock-order test observes the outcome
// read at its role read rather than racing ahead of it.
func waitForBlockedOnHAStateMu(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		if strings.Contains(string(buf[:n]), "(*HAState).IsLeader") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the assertion outcome read never reached its HA role read")
}
