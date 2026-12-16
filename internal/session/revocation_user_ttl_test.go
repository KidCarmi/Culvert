package session

import (
	"testing"
	"time"
)

// An account revocation must outlive every session it revokes. RevokeUser sized
// its entry from the session TTL in force at the moment of the DELETE, but a
// cookie carries the expiry of the TTL in force when it was MINTED. Lower the
// session timeout between the two and the revocation lapses while the deleted
// account's cookie still verifies, for the rest of the cookie's lifetime.
//
// The clock cannot be advanced, so the gate asks the package's own oracle
// (revocationLive, which is Decode's acceptance test) about the last second in
// which Decode would still accept the cookie.
func TestRevokeUser_OutlivesASessionMintedUnderALongerTTL(t *testing.T) {
	prevTTL := TTL()
	t.Cleanup(func() { SetTTL(prevTTL) })

	// The session is minted exactly as setUISessionCookie mints it.
	SetTTL(8 * time.Hour)
	sess := &Session{Sub: "departing-admin", Provider: "local", Role: "admin",
		Exp: time.Now().Add(TTL()).Unix(), Jti: NewJti()}
	cookie, err := Encode(sess)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	// The operator tightens the session timeout, then deletes the account.
	SetTTL(time.Hour)
	r := NewRevocationList()
	r.RevokeUser(sess.Sub)

	r.mu.Lock()
	revokedUntil, ok := r.users[sess.Sub]
	r.mu.Unlock()
	if !ok {
		t.Fatal("RevokeUser recorded nothing")
	}
	if _, err := Decode(cookie); err != nil {
		t.Fatalf("control: the cookie itself must still verify against an unrelated list: %v", err)
	}
	lastAccepted := time.Unix(sess.Exp, 0)
	if !revocationLive(lastAccepted, revokedUntil) {
		t.Fatalf("the account revocation ends at %s but the cookie it revokes is accepted until %s: "+
			"the deleted account's session authenticates again for %s",
			revokedUntil.Format(time.RFC3339), lastAccepted.Format(time.RFC3339),
			lastAccepted.Sub(revokedUntil).Truncate(time.Minute))
	}
}

// Negative control for the fix: an entry sized for the longest session this
// appliance can issue must still be admitted by the untrusted-origin bounds on
// the gossip wire and on reload, or the fleet and the next boot would drop the
// revocation the DELETE just made.
func TestRevokeUser_LongestLifetimeEntryCrossesGossipAndRestart(t *testing.T) {
	chaosRevocationsPath(t)

	src := NewRevocationList()
	src.RevokeUser("departing-admin")

	peer := NewRevocationList()
	if added := peer.MergeRevocations(src.ExportRevocations()); added != 1 {
		t.Fatalf("gossip admitted %d entries, want 1", added)
	}
	if !peer.IsUserRevoked("departing-admin") {
		t.Error("the account revocation did not cross the gossip")
	}

	if err := src.SaveRevocations(); err != nil {
		t.Fatalf("save: %v", err)
	}
	rebooted := NewRevocationList()
	if err := rebooted.LoadRevocations(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if !rebooted.IsUserRevoked("departing-admin") {
		t.Error("the account revocation did not survive the restart")
	}
}
