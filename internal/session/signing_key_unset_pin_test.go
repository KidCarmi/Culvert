package session

import "testing"

// TestSigningKey_NeverInstalledReportsNil pins SigningKey's nil arm: before
// any key is installed it returns nil (not an empty slice) and HasSigningKey
// is false. The CP snapshot export relies on that distinction.
//
// Only a process's FIRST SigningKey call can see that state: once a key is
// installed, SetSigningKey(nil) leaves an empty, non-nil copy. So the arm was
// covered or not depending on which test happened to run first, and a
// shuffled order missed it (CI-REDESIGN §29). The pin builds the
// never-installed state itself, exactly as init leaves it (no key, an engine
// for a nil key), and restores both the key and the published engine it
// found, so a failure part-way cannot leave a later test with a key and an
// engine that disagree.
func TestSigningKey_NeverInstalledReportsNil(t *testing.T) {
	signingKeyMu.Lock()
	prevKey, prevEngine := signingKey, macEngines.Load()
	signingKey = nil
	macEngines.Store(newMacEngine(nil))
	signingKeyMu.Unlock()
	t.Cleanup(func() {
		signingKeyMu.Lock()
		signingKey = prevKey
		macEngines.Store(prevEngine)
		signingKeyMu.Unlock()
	})

	if got := SigningKey(); got != nil {
		t.Fatalf("SigningKey() before any install = %#v, want nil", got)
	}
	if HasSigningKey() {
		t.Fatal("HasSigningKey() before any install = true")
	}

	// Control: after an install then a nil reinstall the key is present but
	// empty: a non-nil empty copy, which SigningKey reports as such.
	SetSigningKey([]byte("k"))
	SetSigningKey(nil)
	got := SigningKey()
	if got == nil || len(got) != 0 {
		t.Fatalf("SigningKey() after installing then clearing = %#v, want a non-nil empty slice", got)
	}
	if HasSigningKey() {
		t.Fatal("HasSigningKey() with an empty installed key = true")
	}
}
