package main

// The self-service password change (POST /api/auth/change-password) proves
// the caller knows the CURRENT password, and then writes the new one. Those
// two steps were not one decision: the proof ran before the roster
// transaction, the write ran inside it. An administrator's roster change that
// commits in between was therefore overwritten by a request that had been
// authorized against the roster as it stood BEFORE that change:
//
//   - the admin DELETES the account  -> the write re-creates it, with the
//     caller's new password, so the deletion does not stick;
//   - the admin RESETS its password  -> the write replaces the admin's reset
//     with the caller's password, so a credential the admin just revoked
//     still chose the account's next password.
//
// Both are what an admin does to an account they believe is compromised, and
// the account's holder needs nothing more than its own viewer session and one
// request in flight.
//
// The tests make the interleaving deterministic instead of racing for it: the
// test holds the roster transaction lock — exactly what the admin's own
// DELETE/POST /api/auth/users holds while it commits — waits until the
// password change is parked on that lock, applies the admin's mutation, and
// releases.

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	staleReauthUser    = "racer"
	staleReauthOldPass = "Sup3rSecretOld1"
	staleReauthNewPass = "Attack3rChosen2"
)

// changePasswordBehindAdminTxn runs a correctly-authenticated self-service
// password change for staleReauthUser, and applies adminMutation while that
// request is waiting for the roster transaction the admin holds.
func changePasswordBehindAdminTxn(t *testing.T, adminMutation func()) *httptest.ResponseRecorder {
	t.Helper()
	snapshotAuthGlobals(t)
	_ = seedRoster(t)
	if err := cfg.SetUIUser(staleReauthUser, staleReauthOldPass, RoleViewer); err != nil {
		t.Fatalf("seed %s: %v", staleReauthUser, err)
	}

	cfg.saveUIUsersMu.Lock() // the admin's roster transaction is in flight
	unlocked := false
	defer func() {
		if !unlocked {
			cfg.saveUIUsersMu.Unlock()
		}
	}()

	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		apiAuthChangePassword(w, reauthReq(t, staleReauthUser, "198.51.100.91", map[string]any{
			"current_password": staleReauthOldPass,
			"new_password":     staleReauthNewPass,
		}))
	}()

	// Wait until the handler has passed its pre-transaction checks and is
	// inside mutateRosterDurably, whose first statement is the lock we hold.
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-done:
			t.Fatalf("handler returned %d before reaching the roster transaction (body=%s)", w.Code, w.Body.String())
		default:
		}
		if handlerParkedOnRosterTxn() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("handler never reached the roster transaction")
		}
		time.Sleep(5 * time.Millisecond)
	}

	adminMutation()
	cfg.saveUIUsersMu.Unlock()
	unlocked = true

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("password change did not finish after the admin transaction released")
	}
	return w
}

// handlerParkedOnRosterTxn reports whether some goroutine is executing
// apiAuthChangePassword and has entered mutateRosterDurably.
func handlerParkedOnRosterTxn() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, ".apiAuthChangePassword(") && strings.Contains(g, ".mutateRosterDurably(") {
			return true
		}
	}
	return false
}

func TestChangePassword_DoesNotResurrectAccountDeletedDuringRequest(t *testing.T) {
	w := changePasswordBehindAdminTxn(t, func() {
		// What DELETE /api/auth/users runs inside its roster transaction.
		if err := cfg.DeleteUIUser(staleReauthUser); err != nil {
			t.Errorf("admin delete: %v", err)
		}
	})

	if cfg.UIUserExists(staleReauthUser) {
		role, _ := cfg.UIUserRole(staleReauthUser)
		t.Errorf("account deleted by an admin is back in the roster (role %q) after its holder's "+
			"in-flight password change: the deletion did not stick", role)
	}
	if _, ok := cfg.VerifyUIUser(staleReauthUser, staleReauthNewPass); ok {
		t.Error("the deleted account authenticates with the password its former holder chose")
	}
	if w.Code == http.StatusOK {
		t.Errorf("password change for an account deleted mid-request answered 200 (body=%s)", w.Body.String())
	}
}

func TestChangePassword_DoesNotOverwriteAdminPasswordResetDuringRequest(t *testing.T) {
	const adminReset = "Adm1nResetValue3"
	w := changePasswordBehindAdminTxn(t, func() {
		// What POST /api/auth/users runs inside its roster transaction.
		if err := cfg.SetUIUser(staleReauthUser, adminReset, RoleViewer); err != nil {
			t.Errorf("admin reset: %v", err)
		}
	})

	if _, ok := cfg.VerifyUIUser(staleReauthUser, adminReset); !ok {
		t.Error("the password an admin just set no longer authenticates: a request authorized by the " +
			"REVOKED password replaced it")
	}
	if _, ok := cfg.VerifyUIUser(staleReauthUser, staleReauthNewPass); ok {
		t.Error("the account authenticates with a password chosen by the holder of the revoked credential")
	}
	if w.Code == http.StatusOK {
		t.Errorf("password change authorized by a revoked password answered 200 (body=%s)", w.Body.String())
	}
}

// Negative control: with no competing roster change, the same harness still
// lets the change through. Without this, a fix that refused every password
// change would pass the two tests above.
func TestChangePassword_UncontendedChangeStillSucceeds(t *testing.T) {
	w := changePasswordBehindAdminTxn(t, func() {})

	if w.Code != http.StatusOK {
		t.Fatalf("uncontended password change: got %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if role, ok := cfg.VerifyUIUser(staleReauthUser, staleReauthNewPass); !ok || role != RoleViewer {
		t.Errorf("new password: ok=%v role=%q, want ok with role %q", ok, role, RoleViewer)
	}
	if _, ok := cfg.VerifyUIUser(staleReauthUser, staleReauthOldPass); ok {
		t.Error("old password still authenticates after a successful change")
	}
}
