package main

import (
	"errors"
	"strings"
	"testing"
)

// isolateReleaseRefusal restores the manager and the refusal latch a test touches.
func isolateReleaseRefusal(t *testing.T) {
	t.Helper()
	prevRM := currentReleaseManager()
	prevRef := releaseStartupRefusal.Load()
	t.Cleanup(func() {
		setReleaseManager(prevRM)
		releaseStartupRefusal.Store(prevRef)
	})
	setReleaseManager(nil)
	clearReleaseStartupRefusal()
}

func TestReleaseManagementDisabled_NoRowWithoutRefusal(t *testing.T) {
	isolateReleaseRefusal(t)
	if got := checkReleaseManagementDisabled(); len(got) != 0 {
		t.Fatalf("no refusal recorded: want no rows, got %+v", got)
	}
}

func TestReleaseManagementDisabled_StartupCauses(t *testing.T) {
	cases := []struct {
		name       string
		cfg        releaseStartupConfig
		wantStatus string
		wantInMsg  string
	}{
		{"malformed trust keys", releaseStartupConfig{trustKeysErr: errors.New("bad json"), verifyMode: VerifyEnforce},
			diagWarn, envReleaseCatalogTrustKeys},
		{"sigstore error", releaseStartupConfig{sigstoreErr: errors.New("bad root"), verifyMode: VerifyEnforce},
			diagWarn, envReleaseSigstoreTrustedRoot},
		{"rejected trust key", releaseStartupConfig{trustKeys: []TrustKey{{KeyID: "k1", Alg: "rsa"}}, verifyMode: VerifyEnforce},
			diagWarn, "trust key was rejected"},
		{"empty ring explained by sigstore warning", releaseStartupConfig{verifyMode: VerifyEnforce,
			sigstoreWarn: "identity set without a root"}, diagWarn, "no release catalog trust root"},
		{"empty ring deliberate", releaseStartupConfig{verifyMode: VerifyEnforce}, diagOK, "supported way to turn keyless trust off"},
		{"rejected deployment binding", releaseStartupConfig{proxyRepo: "", catalogDir: t.TempDir(), verifyMode: VerifyPermissive},
			diagWarn, envReleaseProxyRepo},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateReleaseRefusal(t)
			loadReleaseManagement(tc.cfg)
			if rm := currentReleaseManager(); rm != nil && rm.svc != nil {
				t.Fatal("refused configuration must not publish a serving manager")
			}
			got := checkReleaseManagementDisabled()
			if len(got) != 1 {
				t.Fatalf("want 1 row, got %+v", got)
			}
			c := got[0]
			if c.Code != releaseManagementDisabledCode || c.Status != tc.wantStatus || c.OperatorAction == "" {
				t.Fatalf("unexpected row %+v", c)
			}
			if !strings.Contains(c.Message, tc.wantInMsg) {
				t.Errorf("message %q must name %q", c.Message, tc.wantInMsg)
			}
		})
	}
}

// A later successful composition clears the record, and a serving manager
// suppresses the row even if a stale record remains.
func TestReleaseManagementDisabled_ClearedBySuccessfulLoad(t *testing.T) {
	isolateReleaseRefusal(t)
	loadReleaseManagement(releaseStartupConfig{trustKeysErr: errors.New("bad"), verifyMode: VerifyEnforce})
	if len(checkReleaseManagementDisabled()) != 1 {
		t.Fatal("refusal must produce a row")
	}
	loadReleaseManagement(releaseStartupConfig{proxyRepo: defaultReleaseProxyRepo, catalogDir: t.TempDir(),
		verifyMode: VerifyPermissive})
	if rm := currentReleaseManager(); rm == nil || rm.svc == nil {
		t.Fatal("permissive load with a valid binding must publish a serving manager")
	}
	if releaseStartupRefusal.Load() != nil {
		t.Fatal("successful load must clear the refusal record")
	}
	recordReleaseStartupRefusal(releaseRefusalTrustKeys, false)
	if got := checkReleaseManagementDisabled(); len(got) != 0 {
		t.Fatalf("serving manager: want no rows, got %+v", got)
	}
}

func TestOperatorContract_ReleaseManagementDisabledRow(t *testing.T) {
	resetDiagVerdictGlobals(t)
	isolateReleaseRefusal(t)
	recordReleaseStartupRefusal(releaseRefusalSigstore, false)
	full := buildOperatorContract()
	if c := findDiagnosticCheck(full, releaseManagementDisabledCode); c == nil || c.Status != diagWarn {
		t.Fatalf("release_management_disabled row missing or not warn: %+v", c)
	}
	viewer := redactContractForRole(full, false)
	if c := findDiagnosticCheck(viewer, releaseManagementDisabledCode); c == nil || c.Message == "" {
		t.Fatal("row carries only fixed env-var names and must reach viewers unchanged")
	}
}
