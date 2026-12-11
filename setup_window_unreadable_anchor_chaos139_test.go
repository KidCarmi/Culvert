package main

// CHAOS-139 — the first-run bootstrap window and the anchor it cannot read.
//
// The window at ui_middleware.go grants unauthenticated RoleAdmin. CHAOS-103
// gave it a DURABLE second anchor so a second process could not hold it open.
// This file holds the case that anchor collapsed: "I could not find out" was
// returned as "no setup has happened", which is the permissive answer, so a
// roster this node could not read or parse REOPENED the unauthenticated admin
// control plane on a configured gateway.
//
// The gates below are in two halves, and the second half is the one the fix
// lives or dies on: sealing a window that should be open makes a new install
// unconfigurable, which is why every legitimate first-run shape is asserted to
// stay open.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// brokenAnchor is a state in which the durable side CANNOT establish whether
// setup completed. Each one is a real operational cause, named in the SIMULATE
// list and (for two of them) in the product's own comments.
type brokenAnchor struct {
	name   string
	reason string
	seed   func(t *testing.T, path string)
}

func brokenAnchors() []brokenAnchor {
	return []brokenAnchor{{
		// The cause main.go names for this same file: "a bind-mount source
		// that resolved to the wrong file type". os.ReadFile returns EISDIR,
		// which is not os.IsNotExist. Chosen over chmod 000 deliberately: the
		// test binary may run as root, for whom a mode-000 file is readable,
		// so a permissions seed would prove nothing on some hosts.
		name:   "roster path resolved to a directory",
		reason: sealReasonUnreadable,
		seed: func(t *testing.T, path string) {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatalf("seed directory: %v", err)
			}
		},
	}, {
		// Truncated by a power loss on a volume that could not fsync, restored
		// from a partial backup, or hand-edited. Also the state a FAILED
		// quarantine rename leaves behind, where the damaged file is still the
		// only copy of the admin accounts and TOTP enrollments.
		name:   "roster present but truncated",
		reason: sealReasonUnparseable,
		seed: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(`{"users":[`), 0o600); err != nil {
				t.Fatalf("seed truncated roster: %v", err)
			}
		},
	}, {
		// What CHAOS-05's quarantine leaves: the path is ABSENT and the real
		// accounts are in the sibling. Before the fix this was the worst of the
		// three, because the evidence that setup had completed was sitting in
		// the same directory the gate was reading.
		name:   "roster quarantined by a prior boot, accounts in the sibling",
		reason: sealReasonQuarantined,
		seed: func(t *testing.T, path string) {
			if err := os.WriteFile(path+".corrupt.1700000000", []byte(adminRoster(t, RoleAdmin)), 0o600); err != nil {
				t.Fatalf("seed quarantine sibling: %v", err)
			}
		},
	}}
}

// unauthenticatedRoleThroughMiddleware is the grant itself, taken through the
// real uiAuthMiddleware rather than by restating its predicate.
func unauthenticatedRoleThroughMiddleware(t *testing.T, path string) any {
	t.Helper()
	var role any
	var reached bool
	h := uiAuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached, role = true, r.Context().Value(uiRoleKey{})
	}))
	h.ServeHTTP(httptest.NewRecorder(), getReq(path))
	if !reached {
		return nil // refused before the handler: no role was granted
	}
	return role
}

// TestBootstrapWindow_SealedWhenTheAnchorCannotBeEstablished is the security
// gate. An undetermined anchor must NOT open the window.
func TestBootstrapWindow_SealedWhenTheAnchorCannotBeEstablished(t *testing.T) {
	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)

			if cfg.IsConfigured() {
				t.Fatal("premise broken: this Config must not have loaded a roster, or the test proves nothing")
			}
			if bootstrapWindowOpen() {
				t.Fatal("an anchor that cannot be established must NOT open the unauthenticated first-run window")
			}
			if got := durableSetupAnchor(); got != anchorUndetermined {
				t.Fatalf("durableSetupAnchor = %v, want anchorUndetermined", got)
			}
			reason, sealed := setupWindowSealed()
			if !sealed || reason != tc.reason {
				t.Fatalf("seal = (%q, %v), want (%q, true)", reason, sealed, tc.reason)
			}
		})
	}
}

// TestBootstrapWindow_NoUnauthenticatedAdminGrantOnABrokenAnchor is the same
// property at the gate that actually hands out authority. Before the fix every
// case here returned role=admin to a caller holding no credential.
func TestBootstrapWindow_NoUnauthenticatedAdminGrantOnABrokenAnchor(t *testing.T) {
	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)

			if got := unauthenticatedRoleThroughMiddleware(t, "/api/policy"); got == RoleAdmin {
				t.Fatal("an unauthenticated caller was granted RoleAdmin on an unprovable setup state")
			}
		})
	}
}

// TestSetupComplete_RefusedOnABrokenAnchor is the end-to-end takeover. Two of
// these three states previously answered 200 {"ok":true} to an unauthenticated
// POST and created the caller's admin account — in the quarantined case over
// the top of a roster whose real accounts were in the sibling file.
func TestSetupComplete_RefusedOnABrokenAnchor(t *testing.T) {
	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)
			resetSetupLockout()
			t.Cleanup(resetSetupLockout)

			w := httptest.NewRecorder()
			apiSetupComplete(w, jsonReq(http.MethodPost, "/api/setup/complete", map[string]any{
				"user": "attacker", "pass": "Attacker-Pw0rd!xy",
			}))
			if w.Code == http.StatusOK {
				t.Fatalf("unauthenticated setup completed on an unprovable anchor: %d %s", w.Code, w.Body.String())
			}
			if _, ok := cfg.VerifyUIUser("attacker", "Attacker-Pw0rd!xy"); ok {
				t.Fatal("the refused setup still created an admin account")
			}
		})
	}
}

// TestSetupStatus_DoesNotOfferTheWizardOnABrokenAnchor pins the signal the
// shipped wizard reads. needsSetup:true is what renders the wizard to anyone
// who loads the page.
func TestSetupStatus_DoesNotOfferTheWizardOnABrokenAnchor(t *testing.T) {
	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)

			w := httptest.NewRecorder()
			apiSetupStatus(w, getReq("/api/setup/status"))
			var got map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got["needsSetup"] != false {
				t.Fatalf("needsSetup = %v, want false", got["needsSetup"])
			}
		})
	}
}

// ── negative controls: every legitimate first-run shape stays open ──────────

// TestBootstrapWindow_StillOpenOnEveryLegitimateFirstRun is the control the fix
// lives or dies on. Sealing any of these would make a new install, or a
// rollback, unconfigurable — strictly worse than the defect being fixed.
func TestBootstrapWindow_StillOpenOnEveryLegitimateFirstRun(t *testing.T) {
	t.Run("absent roster, nothing beside it", func(t *testing.T) {
		withRosterOnDisk(t, "")
		if !bootstrapWindowOpen() {
			t.Fatal("a genuine fresh install must leave the window open")
		}
		if _, sealed := setupWindowSealed(); sealed {
			t.Fatal("a fresh install must not seal the window")
		}
	})

	t.Run("well-formed roster that records no account", func(t *testing.T) {
		// SetAuthDurably's rollback restores exactly this, and the wizard has
		// to stay retryable afterwards. It PARSES, which is what separates it
		// from the truncated case above.
		withRosterOnDisk(t, `{"users":[]}`)
		if !bootstrapWindowOpen() {
			t.Fatal("a parseable roster recording no account must leave the window open (first run / rollback)")
		}
	})

	t.Run("bare legacy array, empty", func(t *testing.T) {
		withRosterOnDisk(t, `[]`)
		if !bootstrapWindowOpen() {
			t.Fatal("the legacy bare-array form recording no account must leave the window open")
		}
	})

	t.Run("no durable roster path configured", func(t *testing.T) {
		withRosterOnDisk(t, "")
		c := &Config{cache: authCacheStore{entries: map[string]*authCacheEntry{}}}
		orig := cfg
		cfg = c
		t.Cleanup(func() { cfg = orig })
		resetDurableSetupAnchorForTest()
		resetSetupWindowSealForTest()
		if !bootstrapWindowOpen() {
			t.Fatal("an unconfigured roster path must leave the window open (unchanged by CHAOS-139)")
		}
	})

	t.Run("CHAOS-103 regression: a durable roster with an admin still closes it", func(t *testing.T) {
		withRosterOnDisk(t, adminRoster(t, RoleAdmin))
		if bootstrapWindowOpen() {
			t.Fatal("a durable roster with an admin must close the window")
		}
		if _, sealed := setupWindowSealed(); sealed {
			t.Fatal("a readable roster must close the window by PROOF, not by sealing it")
		}
		if got := durableSetupAnchor(); got != anchorSetupComplete {
			t.Fatalf("durableSetupAnchor = %v, want anchorSetupComplete", got)
		}
	})
}

// TestRosterBytesConfigure_SemanticsUnchanged keeps the CHAOS-103 differential
// oracle honest: the third verdict is additive, and the old predicate still
// means exactly what its own gates assert it means.
func TestRosterBytesConfigure_SemanticsUnchanged(t *testing.T) {
	cases := []struct {
		body string
		want setupAnchor
	}{
		{adminRoster(t, RoleAdmin), anchorSetupComplete},
		{`{"users":[]}`, anchorNoSetup},
		{`[]`, anchorNoSetup},
		{`{"users":[{"username":"a","pass_hash":"not-hex!!"}]}`, anchorNoSetup},
		{`{"users":[`, anchorUndetermined},
		{``, anchorUndetermined},
		{`not json at all`, anchorUndetermined},
	}
	for _, tc := range cases {
		got := rosterBytesVerdict([]byte(tc.body))
		if got != tc.want {
			t.Errorf("rosterBytesVerdict(%.30q) = %v, want %v", tc.body, got, tc.want)
		}
		// The old predicate is exactly the anchorSetupComplete arm, so no
		// caller of it changed behaviour.
		if want := got == anchorSetupComplete; rosterBytesConfigure([]byte(tc.body)) != want {
			t.Errorf("rosterBytesConfigure(%.30q) diverged from the anchorSetupComplete arm", tc.body)
		}
	}
}

// TestSetupWindowSeal_IsCloseOnly pins the direction the whole file rests on: a
// seal taken on an unprovable anchor is never lifted inside the process, so
// repairing the file mid-incident cannot reopen the unauthenticated window
// before the operator restarts.
func TestSetupWindowSeal_IsCloseOnly(t *testing.T) {
	path := withRosterOnDisk(t, `{"users":[`)
	if bootstrapWindowOpen() {
		t.Fatal("premise broken: the truncated roster must seal the window")
	}
	// Repair it to the shape that WOULD be a legitimate first run.
	if err := os.WriteFile(path, []byte(`{"users":[]}`), 0o600); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if bootstrapWindowOpen() {
		t.Fatal("a sealed window reopened inside the process after the file was repaired")
	}
	if got := durableSetupAnchor(); got != anchorUndetermined {
		t.Fatalf("durableSetupAnchor = %v, want anchorUndetermined (sealed)", got)
	}
}

// TestSealedSetupWindow_ReachesTheOperator is the half that makes the posture
// survivable. A sealed window means nobody can sign in, so it must not reach
// the operator only as a startup log line — the same reasoning
// checkDataDirWriterPosture records for the single-writer lock.
func TestSealedSetupWindow_ReachesTheOperator(t *testing.T) {
	t.Run("no row and a zero gauge on a healthy node", func(t *testing.T) {
		withRosterOnDisk(t, adminRoster(t, RoleAdmin))
		if rows := checkBootstrapWindowSealed(); len(rows) != 0 {
			t.Fatalf("a healthy node contributed %d rows, want 0", len(rows))
		}
		var w strings.Builder
		writeSetupWindowMetrics(&w)
		if !strings.Contains(w.String(), "culvert_setup_window_sealed 0") {
			t.Fatalf("gauge missing or non-zero on a healthy node:\n%s", w.String())
		}
	})

	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)
			_ = bootstrapWindowOpen() // take the decision that seals

			rows := checkBootstrapWindowSealed()
			if len(rows) != 1 {
				t.Fatalf("rows = %d, want 1", len(rows))
			}
			if rows[0].Code != "setup_window_sealed" || rows[0].Status != diagFail {
				t.Fatalf("row = %+v, want code setup_window_sealed status %s", rows[0], diagFail)
			}
			if !strings.Contains(rows[0].OperatorAction, "--reset-password") {
				t.Fatalf("the row must name the break-glass that recovers it: %q", rows[0].OperatorAction)
			}
			// The row is viewer-visible, so it must not disclose the path.
			if strings.Contains(rows[0].Message, path) {
				t.Fatalf("the diagnostics message disclosed the roster path: %q", rows[0].Message)
			}

			var w strings.Builder
			writeSetupWindowMetrics(&w)
			out := w.String()
			if !strings.Contains(out, "culvert_setup_window_sealed 1") {
				t.Fatalf("gauge not set:\n%s", out)
			}
			if !strings.Contains(out, `culvert_setup_window_seal_reason{reason="`+tc.reason+`"} 1`) {
				t.Fatalf("reason series missing for %q:\n%s", tc.reason, out)
			}
		})
	}
}

// TestLoadAuth_EstablishesTheSealAtBoot pins that the seal is decided when
// startup loads the roster, not on the first admin request. The seal's only
// writer is bootstrapWindowOpen, whose production callers are all on the admin
// plane, so without the call in loadAuth a node booted on a broken anchor
// reported culvert_setup_window_sealed 0 and no diagnostics row until someone
// opened the admin UI. Nothing below calls bootstrapWindowOpen.
func TestLoadAuth_EstablishesTheSealAtBoot(t *testing.T) {
	for _, tc := range brokenAnchors() {
		t.Run(tc.name, func(t *testing.T) {
			ensureAuthStartupTestLogger(t)
			path := withRosterOnDisk(t, "")
			tc.seed(t, path)

			loadAuth(authStartupConfig{UIUsersFile: path})

			if _, sealed := setupWindowSealed(); !sealed {
				t.Fatal("loadAuth returned on a broken anchor without sealing the first-run window; the metric and diagnostics row stay silent until an admin request")
			}
			var m strings.Builder
			writeSetupWindowMetrics(&m)
			if !strings.Contains(m.String(), "\nculvert_setup_window_sealed 1\n") {
				t.Fatalf("culvert_setup_window_sealed not 1 straight after loadAuth:\n%s", m.String())
			}
		})
	}
}
