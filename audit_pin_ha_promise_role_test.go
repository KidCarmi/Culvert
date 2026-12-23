package main

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

// TestAuditPin_PromiseRefusedByANodeThatIsNotAStandby pins
// promiseRefusalLocked's role check: an authenticated promise request to a node
// that is not a standby (here a leader, outside lease mode) is refused with
// "not a standby", and the same request to a standby passes that check.
//
// The promise tests run on a standby pair, so the arm was reached only when a
// poll happened to land while some test's node had already changed role.
func TestAuditPin_PromiseRefusedByANodeThatIsNotAStandby(t *testing.T) {
	secret := make([]byte, 16)
	nonce := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(secret)
	dur := uint64(haPromiseDuration / time.Millisecond)
	r := haPromiseRequest{Nonce: nonce, Term: 7, DurMS: dur, MAC: haPromiseMAC(token, haPromiseRequestLabel, nonce, 7, dur)}

	refusal := func(role string) string {
		h := &HAState{role: role}
		h.promiseMu.Lock()
		defer h.promiseMu.Unlock()
		return h.promiseRefusalLocked(r, token)
	}
	if got := refusal("leader"); got != "not a standby" {
		t.Fatalf("authenticated request to a leader: refusal = %q, want %q", got, "not a standby")
	}
	if got := refusal("standby"); got == "not a standby" {
		t.Fatal("a standby was refused as not a standby")
	}
}
