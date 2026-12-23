package session

import (
	"strings"
	"testing"
	"time"
)

// CHAOS-141 — the clock a DESTRUCTIVE eviction is allowed to believe.
//
// The revocation list is the only way to withdraw authority from a session
// cookie this appliance has already signed, and eviction is the one act that
// gives that authority back. Every gate below is a statement about which clock
// may drive it.
//
// Fault injection. No test can step the host's wall clock, and a step is the
// whole failure mode, so the fault is injected at the one place the two clocks
// are compared: revocationMonotonicWall (revocation_forget.go). Replacing it
// with `now - D` states exactly what a forward step of D leaves behind — a
// wall clock D ahead of the time this process has actually measured — and
// nothing else about the package is mocked. The entries, the maps, the sweep,
// the lazy evictions, Decode, the export and the persistence file are all the
// production ones.
//
// The DEFECT gates were each verified failing against the pre-fix tree; see
// the dated review for the measurements.

// withWallClockStep makes the package see a wall clock that is `ahead` beyond
// the elapsed time this process has measured — a FORWARD step of that size, if
// ahead is positive, and a rollback if it is negative. Restored on cleanup.
func withWallClockStep(t *testing.T, ahead time.Duration) {
	t.Helper()
	prev := revocationMonotonicWall
	revocationMonotonicWall = func(now time.Time) time.Time { return now.Add(-ahead) }
	t.Cleanup(func() { revocationMonotonicWall = prev })
}

// seedExpiredByWallClock writes one token and one account revocation whose
// expiry the WALL clock has already passed, which is what a node looks like
// the instant after a forward step: the entries were recorded while they were
// live, and no production path can re-create them in that state.
//
// The write is direct, under r.mu, because every admission path deliberately
// REFUSES an already-expired entry (RevokeVerified's RevokeExpired refusal,
// and admitUntrustedLocked's) and those refusals are correct — they are not
// the behaviour under test. Writing the maps under the lock is this package's
// established in-package idiom for reaching a state production arrives at by
// the passage of time.
func seedExpiredByWallClock(r *RevocationList, token, user string, pastBy time.Duration) (exp time.Time) {
	exp = time.Now().Add(-pastBy)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tokens[token] = exp
	r.verified[token] = struct{}{}
	r.users[user] = exp
	return exp
}

// held reports whether the maps still carry the entries, read under the lock.
// It asks the question the operator surfaces cannot: an entry that is not
// HONOURED may still be there, and that difference is the whole fix.
func held(r *RevocationList, token, user string) (tokenHeld, userHeld bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, tokenHeld = r.tokens[token]
	_, userHeld = r.users[user]
	return tokenHeld, userHeld
}

// ─── The reproduction ────────────────────────────────────────────────────────

// DEFECT, and the reachability that makes it matter. Count() and UserCount()
// sweep before they answer, and they are on EVERY Prometheus scrape
// (metrics.go), on the cluster API (ui_cluster.go) and on the revocation
// health plane (session_revocation_health.go). So after a forward clock step,
// an unauthenticated scrape of a read-only metrics endpoint destroyed every
// revocation the step had carried past its expiry.
//
// The second half of the gate is the point of the fix: the same entry must
// answer FALSE to "is this honoured now?" — Decode refuses the cookie on the
// same wall clock, so honouring it would be a second dialect — while still
// being there.
func TestChaos141_AMetricsScrapeDoesNotDestroyRevocationsAfterAForwardStep(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)
	withWallClockStep(t, 48*time.Hour)

	const token, user = "chaos141-token", "chaos141-user"
	seedExpiredByWallClock(Revoked, token, user, time.Second)

	// The exact call metrics.go makes, twice.
	gotTokens, gotUsers := Revoked.Count(), Revoked.UserCount()

	tokenHeld, userHeld := held(Revoked, token, user)
	if !tokenHeld || !userHeld {
		t.Errorf("a metrics scrape destroyed revocations the wall clock had stepped past: tokenHeld=%v userHeld=%v (counts %d/%d) — a clock correction now lets the logged-out cookie and the deleted account back in",
			tokenHeld, userHeld, gotTokens, gotUsers)
	}
	if Revoked.IsRevoked(token) {
		t.Error("the entry is being HONOURED past its expiry: Decode accepts that cookie on the same wall clock, so this would be the SEC-REVEXP-1 disagreement in the other direction")
	}
	if Revoked.IsUserRevoked(user) {
		t.Error("the account entry is being HONOURED past its expiry; same disagreement")
	}
}

// DEFECT, on the authentication hot path. tokenRevokedLocked and
// userRevokedLocked evict lazily, and they are reached by every authenticated
// request through Decode → StatusFor. One request during the step was enough
// to destroy the revocation it had just declined to honour.
func TestChaos141_AnAuthenticatedRequestDoesNotDestroyWhatItDeclinesToHonour(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)
	withWallClockStep(t, 48*time.Hour)

	const token, user = "chaos141-lazy-token", "chaos141-lazy-user"
	seedExpiredByWallClock(Revoked, token, user, time.Second)

	// StatusFor is the single-acquisition form Decode uses; IsRevoked and
	// IsUserRevoked are the separate entry points. All three evict.
	if tokRevoked, userRevoked := Revoked.StatusFor(token, user); tokRevoked || userRevoked {
		t.Fatalf("StatusFor honoured an entry past its wall-clock expiry: %v/%v", tokRevoked, userRevoked)
	}
	_ = Revoked.IsRevoked(token)
	_ = Revoked.IsUserRevoked(user)

	tokenHeld, userHeld := held(Revoked, token, user)
	if !tokenHeld || !userHeld {
		t.Errorf("the lazy eviction destroyed the entries during a forward clock step: tokenHeld=%v userHeld=%v", tokenHeld, userHeld)
	}
}

// ─── The consequence, through the real Decode ────────────────────────────────

// DEFECT (the resurrection). This is the gate that states the customer impact
// rather than the mechanism: a cookie that was logged out, swept during a
// forward step, is accepted again by the REAL Decode once the clock is
// corrected.
//
// The three phases are the real ones. The revocation is recorded while live,
// exactly as revokeSessionCookie records it (`time.Unix(s.Exp, 0)`). The step
// is handed to sweepLocked as the `now` a scrape would have passed at that
// instant. The correction is the restored seam plus the real time.Now(), which
// is still inside the cookie's lifetime.
func TestChaos141_AForwardStepDoesNotResurrectALoggedOutCookie(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)

	s := &Session{Sub: "victim", Role: "admin", Exp: time.Now().Add(time.Hour).Unix()}
	cookie, err := Encode(s)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	b64 := cookie[:strings.LastIndex(cookie, ".")]
	Revoked.Revoke(b64, time.Unix(s.Exp, 0)) // the production logout path's expiry

	if _, err := Decode(cookie); err == nil {
		t.Fatal("precondition: the logged-out cookie is accepted before any clock step")
	}

	// The step, and the sweep a scrape performs at that instant.
	sweepUnderStep(t, Revoked, 48*time.Hour)

	// The clock is corrected: the seam is restored by cleanup inside the
	// helper, and the real time.Now() is still inside the cookie's lifetime.
	if _, err := Decode(cookie); err == nil {
		t.Error("the logged-out cookie authenticated again after a forward clock step and a correction — the revocation was destroyed while the cookie outlived it")
	}
	if !Revoked.IsRevoked(b64) {
		t.Error("the revocation is gone from memory")
	}
}

// DEFECT (durability, and the fleet). The swept view is what exportPersisted
// writes and what the DP sync round publishes, so the loss outlives the clock
// excursion: a restart, or a peer merging this node's export, sees a list the
// entry was never in.
func TestChaos141_TheRevocationsFileSurvivesAForwardStep(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)
	chaosRevocationsPath(t)

	const user = "chaos141-deleted-account"
	token := "chaos141-persisted-token"
	Revoked.Revoke(token, time.Now().Add(time.Hour))
	Revoked.RevokeUser(user)

	sweepUnderStep(t, Revoked, 48*time.Hour)

	// The save a later logout, or the cluster merge, performs.
	if err := Revoked.SaveRevocations(); err != nil {
		t.Fatalf("save: %v", err)
	}

	// The restart, with a corrected clock.
	after := NewRevocationList()
	if err := after.LoadRevocations(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !after.IsRevoked(token) {
		t.Error("the token revocation is not in the file after a forward clock step: a restart resurrects the logged-out session")
	}
	if !after.IsUserRevoked(user) {
		t.Error("the account revocation is not in the file after a forward clock step: a restart resurrects a DELETED account's live sessions, and nothing re-creates that entry because the account is already gone")
	}

	// The gossip wire carries the same view.
	var exported int
	for _, e := range Revoked.ExportRevocations() {
		if e.Token == token || e.User == user {
			exported++
		}
	}
	if exported != 2 {
		t.Errorf("ExportRevocations carried %d of the 2 entries: the Control Plane aggregator REPLACES this node's contribution with what it publishes", exported)
	}
}

// sweepUnderStep performs, under a forward wall-clock step of `ahead`, exactly
// the sweep a Count()/UserCount()/export call would perform at that instant,
// and returns with the step undone — the clock corrected.
//
// It drives sweepLocked directly rather than Count(), because the public entry
// points read the host's real time.Now() and no test can step that; the `now`
// handed here is the value they WOULD have passed. The seam supplies the other
// half, so both readings are the ones the production call would have seen.
func sweepUnderStep(t *testing.T, r *RevocationList, ahead time.Duration) {
	t.Helper()
	prev := revocationMonotonicWall
	revocationMonotonicWall = func(now time.Time) time.Time { return now.Add(-ahead) }
	stepped := time.Now().Add(ahead)
	r.mu.Lock()
	r.sweepLocked(stepped)
	r.mu.Unlock()
	revocationMonotonicWall = prev
}

// ─── Controls ────────────────────────────────────────────────────────────────

// NEGATIVE CONTROL. With the two clocks in agreement — the ordinary case, and
// the one every other test in this package runs in — a genuinely expired entry
// is still forgotten, by the sweep and by the lazy eviction. Retention is a
// fail-closed direction but it is not free: the local, MAC-verified path is
// deliberately uncapped (revocation_bounds.go), so an evictor that stopped
// evicting would grow the list and its file for the life of the deployment,
// which is the defect revocationSweepEvery exists to prevent.
func TestChaos141_GenuineExpiryIsStillForgotten(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)

	const token, user = "chaos141-dead-token", "chaos141-dead-user"
	seedExpiredByWallClock(Revoked, token, user, 2*time.Hour)

	if n := Revoked.Count(); n != 0 {
		t.Errorf("Count() = %d, want 0: an entry both clocks agree is dead must still be swept", n)
	}
	if n := Revoked.UserCount(); n != 0 {
		t.Errorf("UserCount() = %d, want 0", n)
	}
	if tokenHeld, userHeld := held(Revoked, token, user); tokenHeld || userHeld {
		t.Errorf("a genuinely expired entry survived the sweep: tokenHeld=%v userHeld=%v — the list and its file would grow without bound", tokenHeld, userHeld)
	}

	// And the lazy eviction, from a fresh seeding.
	seedExpiredByWallClock(Revoked, token, user, 2*time.Hour)
	_ = Revoked.IsRevoked(token)
	_ = Revoked.IsUserRevoked(user)
	if tokenHeld, userHeld := held(Revoked, token, user); tokenHeld || userHeld {
		t.Errorf("the lazy eviction stopped evicting a genuinely expired entry: tokenHeld=%v userHeld=%v", tokenHeld, userHeld)
	}
}

// CONTROL (rollback). A BACKWARD step is the other half of "the clock moved",
// and it must change nothing. The monotonic reading is now AHEAD of the wall
// clock, so it alone would call a live entry dead; the conjunction in
// revocationForgettable is what stops that, and the wall clock keeps honouring
// the entry exactly as Decode does.
func TestChaos141_AClockRollbackNeitherForgetsNorStopsHonouring(t *testing.T) {
	initSecret(t)
	withFreshRevocationList(t)
	withWallClockStep(t, -48*time.Hour) // wall clock BEHIND measured time

	const token, user = "chaos141-rollback-token", "chaos141-rollback-user"
	Revoked.Revoke(token, time.Now().Add(time.Hour))
	Revoked.RevokeUser(user)

	if n, m := Revoked.Count(), Revoked.UserCount(); n != 1 || m != 1 {
		t.Errorf("Count/UserCount = %d/%d, want 1/1: a rollback made the monotonic reading overtake the expiry and the entries were dropped", n, m)
	}
	if !Revoked.IsRevoked(token) || !Revoked.IsUserRevoked(user) {
		t.Error("a live revocation stopped being honoured after a clock rollback")
	}
}

// THE ORACLE. The two questions, side by side, over every combination of the
// two readings. One cell is the whole fix, and the implication
// forgettable ⇒ expired is what makes this safe to substitute at an eviction
// site: the fix can only ever RETAIN an entry the old code dropped, never drop
// one it kept.
func TestChaos141_HonourAndForgetAreDifferentQuestions(t *testing.T) {
	exp := time.Now()
	const d = time.Hour

	cases := []struct {
		name            string
		now             time.Time // the wall reading
		measured        time.Time // the monotonically corroborated reading
		wantExpired     bool
		wantForgettable bool
	}{
		{"both say live", exp.Add(-d), exp.Add(-d), false, false},
		{"both say dead", exp.Add(d), exp.Add(d), true, true},
		{"forward step: wall dead, measured live", exp.Add(d), exp.Add(-d), true, false},
		{"rollback: wall live, measured dead", exp.Add(-d), exp.Add(d), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			measured := c.measured
			prev := revocationMonotonicWall
			revocationMonotonicWall = func(time.Time) time.Time { return measured }
			defer func() { revocationMonotonicWall = prev }()

			gotExpired := revocationExpired(c.now, exp)
			gotForgettable := revocationForgettable(c.now, exp)
			if gotExpired != c.wantExpired {
				t.Errorf("revocationExpired = %v, want %v — the HONOUR test must stay on the wall clock Decode reads", gotExpired, c.wantExpired)
			}
			if gotForgettable != c.wantForgettable {
				t.Errorf("revocationForgettable = %v, want %v", gotForgettable, c.wantForgettable)
			}
			if gotForgettable && !gotExpired {
				t.Error("forgettable without expired: the fix would DROP an entry the old code honoured, which is the wrong direction for a security control")
			}
		})
	}
}

// CONTROL (the real seam, unmocked). The two things about the PRODUCTION
// closure that a test inside this process can actually establish.
//
// What it CANNOT establish is the property the fix rests on — that a wall-clock
// step does not move the result. That follows from Go's documented monotonic
// semantics (time.Sub subtracts the monotonic readings when both operands carry
// one, and a step does not touch them), and stepping the host's clock is not
// something a unit test may do. A mutation replacing the closure body with
// `return now` therefore survives every gate in this file; it is recorded as
// such in the dated review rather than left to be discovered.
func TestChaos141_TheUnsteppedClockAgreesWithItself(t *testing.T) {
	// 1. It agrees with the wall clock when nothing has been stepped. A base
	//    anchored at the wrong instant would defer every eviction in the
	//    package by that much and the list, and its file, would leak.
	now := time.Now()
	measured := revocationMonotonicWall(now)
	if skew := now.Sub(measured); skew < -time.Second || skew > time.Second {
		t.Errorf("monotonic-corroborated wall reading is %v from time.Now() on an unstepped clock: eviction would be deferred by that much", skew)
	}

	// 2. The base carries a MONOTONIC reading. This is the one half of the
	//    runtime contract that IS observable from inside the process, and the
	//    half with a realistic regression: any In/Local/UTC/Round/Truncate on
	//    the base — or building it from a parsed time — strips the monotonic
	//    reading, after which now.Sub(base) falls back to wall-clock
	//    arithmetic, a step passes straight through, and the whole guard is
	//    decorative while still looking right.
	//
	//    The test is String(), which time.Time documents as carrying a final
	//    "m=±<value>" field exactly when a monotonic reading is present.
	//    Equal() is the wrong tool and so is ==: Equal deliberately IGNORES
	//    the monotonic reading, which is the very thing being asserted, and ==
	//    says the same thing less legibly while tripping staticcheck QF1009.
	if !strings.Contains(revocationClockBase.String(), " m=") {
		t.Errorf("revocationClockBase carries no monotonic reading (%q): now.Sub(base) degrades to wall-clock subtraction and a clock step is no longer detectable",
			revocationClockBase.String())
	}
}
