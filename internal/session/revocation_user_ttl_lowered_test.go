package session

import (
	"testing"
	"time"
)

// An account revocation must outlive every session it revokes
// (revocation_expiry.go: "a revocation must OUTLIVE the session it revokes —
// never the reverse"). RevokeUser stamped now+TTL() with the TTL in force at
// DELETE time, while a cookie's Exp is stamped with the TTL in force at LOGIN.
// The session timeout is a runtime setting (POST /api/session-timeout), so
// lowering it between the two left the deleted account's cookie valid after its
// revocation had expired.

// exportedUserExpiry returns the exported expiry of user's account
// revocation, i.e. what reaches disk and the fleet.
func exportedUserExpiry(t *testing.T, r *RevocationList, user string) int64 {
	t.Helper()
	for _, e := range r.ExportRevocations() {
		if e.User == user {
			return e.Expiry
		}
	}
	t.Fatalf("no account revocation exported for %q", user)
	return 0
}

func TestRevokeUser_OutlivesSessionMintedBeforeTTLWasLowered(t *testing.T) {
	origTTL := TTL()
	t.Cleanup(func() { SetTTL(origTTL) })
	t.Cleanup(Revoked.SwapForTest())

	// Login while the session timeout is 7 days: the shape both cookie issuers
	// in package main mint (Exp = now + TTL()).
	SetTTL(MaxSessionLifetime)
	sess := &Session{Sub: "departing-admin", Provider: "local", Role: "admin", Exp: time.Now().Add(TTL()).Unix(), Jti: NewJti()}
	cookie, err := Encode(sess)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	// The operator tightens the timeout, then deletes the account.
	SetTTL(time.Hour)
	Revoked.RevokeUser(sess.Sub)

	if _, err := Decode(cookie); err == nil {
		t.Fatal("control: the deleted account's cookie decoded right after the delete")
	}

	// Two hours on, Decode's own acceptance test (now.Unix() <= Exp) still
	// admits the cookie, so the revocation must still be live at that instant.
	later := time.Now().Add(2 * time.Hour)
	if later.Unix() > sess.Exp {
		t.Fatal("control: the cookie should still be inside its lifetime")
	}
	exp := exportedUserExpiry(t, Revoked, sess.Sub)
	if !RevocationLiveAt(later, exp) {
		t.Errorf("account revocation expires %v before the cookie it revokes (revocation %v, cookie %v): the deleted account's session is accepted again once the revocation lapses",
			time.Unix(sess.Exp, 0).Sub(time.Unix(exp, 0)), time.Unix(exp, 0).UTC(), time.Unix(sess.Exp, 0).UTC())
	}
	if exp < sess.Exp {
		t.Errorf("revocation expiry %d < cookie expiry %d", exp, sess.Exp)
	}
}

// A second delete of the same username (or a delete on a node that already
// merged a peer's later entry) must not SHORTEN the window — the rule
// MergeRevocations already keeps (TestChaos68_MergeKeepsTheLaterUserExpiry).
func TestRevokeUser_NeverShortensAnExistingRevocation(t *testing.T) {
	origTTL := TTL()
	t.Cleanup(func() { SetTTL(origTTL) })
	SetTTL(time.Hour)

	r := NewRevocationList()
	late := time.Now().Add(6 * time.Hour)
	r.MergeRevocations([]RevocationEntry{{Token: userRevocationTokenPrefix + "heidi", User: "heidi", Expiry: late.Unix()}})
	r.RevokeUser("heidi")
	if got := exportedUserExpiry(t, r, "heidi"); got < late.Unix() {
		t.Errorf("expiry moved from %v back to %v", late.UTC(), time.Unix(got, 0).UTC())
	}
}

// CONTROL: with the timeout never lowered, the window is exactly now+TTL as
// before — the fix must not turn every account deletion into a 7-day entry
// (a re-created username is refused for as long as the entry stands).
func TestRevokeUser_UnchangedTTLKeepsTheTTLWindow(t *testing.T) {
	origTTL := TTL()
	t.Cleanup(func() { SetTTL(origTTL) })
	SetTTL(time.Hour)
	t.Cleanup(resetRevocationHorizonForTest()) // forget the lowering just made
	SetTTL(2 * time.Hour)                      // raising the timeout owes nothing to older cookies

	r := NewRevocationList()
	before := time.Now()
	r.RevokeUser("ivan")
	got := time.Unix(exportedUserExpiry(t, r, "ivan"), 0)
	if lo, hi := before.Add(2*time.Hour-time.Second), time.Now().Add(2*time.Hour+time.Second); got.Before(lo) || got.After(hi) {
		t.Errorf("expiry = %v, want now+TTL (between %v and %v)", got, lo, hi)
	}
}

// resetRevocationHorizonForTest clears the lowered-TTL horizon and returns a
// restore function, so a test that needs "the timeout was never lowered" is
// independent of test order.
func resetRevocationHorizonForTest() (restore func()) {
	ttlMu.Lock()
	prev := sessionsOutstandingUntil
	sessionsOutstandingUntil = time.Time{}
	ttlMu.Unlock()
	return func() {
		ttlMu.Lock()
		sessionsOutstandingUntil = prev
		ttlMu.Unlock()
	}
}
