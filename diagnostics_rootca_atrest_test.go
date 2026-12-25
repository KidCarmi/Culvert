package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ca"
)

// ADR-0066 RC7 (i): a Root CA bundle persisted without CULVERT_CA_PASSPHRASE
// holds the inspection CA private key as plain PEM on disk. Before this row the
// only signal was the startup line "SSLCA: Root CA ready (persisted at …,
// encrypted=false)". These tests drive the real CA engine (LoadOrInitCA /
// SaveCA write a real bundle file) and read the state through checkRootCA and
// the real /api/diagnostics handler as a viewer.

const rc7CAPass = "rc7-ca-phrase" //nolint:gosec // G101 -- test fixture, not a credential

// rc7RootCARow returns the root_ca row a viewer sees on GET /api/diagnostics.
func rc7RootCARow(t *testing.T) OperatorContractCheck {
	t.Helper()
	w := httptest.NewRecorder()
	apiDiagnostics(w, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/diagnostics", http.NoBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics = %d: %s", w.Code, w.Body.String())
	}
	row := findDiagnosticCheck(decodeContract(t, w), "root_ca")
	if row == nil {
		t.Fatal("no root_ca row in the diagnostics report")
	}
	return *row
}

// rc7AssertNoKeyMaterial: the row is a viewer surface; it states the posture
// and never a path, the passphrase or any bundle content.
func rc7AssertNoKeyMaterial(t *testing.T, row OperatorContractCheck, path string) {
	t.Helper()
	bundle, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	text := row.Message + "\n" + row.OperatorAction
	for _, bad := range []string{path, filepath.Dir(path), rc7CAPass, "PRIVATE KEY", "BEGIN"} {
		if strings.Contains(text, bad) {
			t.Fatalf("root_ca row discloses %q: %q", bad, text)
		}
	}
	// No 16-byte window of the bundle file appears in the row.
	for i := 0; i+16 <= len(bundle); i += 16 {
		if strings.Contains(text, string(bundle[i:i+16])) {
			t.Fatalf("root_ca row carries bundle bytes at offset %d", i)
		}
	}
}

// TestRC7_RootCARowWarnsOnUnencryptedPersistedKey: a bundle written with no
// passphrase is reported as a warning naming the consequence and the fix.
func TestRC7_RootCARowWarnsOnUnencryptedPersistedKey(t *testing.T) {
	swapInspectionCA(t)
	resetDiagVerdictGlobals(t)
	path := filepath.Join(t.TempDir(), "ca.bundle")
	if err := certMgr.LoadOrInitCA(path, ""); err != nil {
		t.Fatalf("LoadOrInitCA: %v", err)
	}
	caRuntime.path, caRuntime.passphrase = path, ""

	row := rc7RootCARow(t)
	if row.Status != diagWarn {
		t.Fatalf("root_ca status = %q for a plaintext persisted CA key, want %q (message %q)", row.Status, diagWarn, row.Message)
	}
	if !strings.Contains(row.Message, "unencrypted") || !strings.Contains(row.OperatorAction, caPassphraseEnv) {
		t.Fatalf("row does not name the state and the fix: %+v", row)
	}
	rc7AssertNoKeyMaterial(t, row, path)
}

// TestRC7_RootCARowWarnsOnLegacyPlaintextBundleWithPassphrase: setting the
// passphrase does not rewrite an existing plain-PEM bundle (LoadCA accepts it
// and logs D1.2-flag-F2), so the key is still plaintext on disk and the row
// must keep warning until the bundle is next written encrypted.
func TestRC7_RootCARowWarnsOnLegacyPlaintextBundleWithPassphrase(t *testing.T) {
	swapInspectionCA(t)
	resetDiagVerdictGlobals(t)
	path := filepath.Join(t.TempDir(), "ca.bundle")
	if err := ca.New().LoadOrInitCA(path, ""); err != nil { // the pre-passphrase bundle
		t.Fatalf("seed plaintext bundle: %v", err)
	}
	if err := certMgr.LoadOrInitCA(path, rc7CAPass); err != nil {
		t.Fatalf("LoadOrInitCA with passphrase: %v", err)
	}
	caRuntime.path, caRuntime.passphrase = path, rc7CAPass

	if row := rc7RootCARow(t); row.Status != diagWarn {
		t.Fatalf("root_ca status = %q while the bundle on disk is still plain PEM, want %q", row.Status, diagWarn)
	}

	// Recovery on evidence: the next encrypted write clears the warning.
	if err := certMgr.SaveCA(path, rc7CAPass); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	row := rc7RootCARow(t)
	if row.Status != diagOK {
		t.Fatalf("root_ca status = %q after the bundle was rewritten encrypted, want %q (message %q)", row.Status, diagOK, row.Message)
	}
	rc7AssertNoKeyMaterial(t, row, path)
}

// TestRC7_RootCARowOKWhenEncryptedOrInMemory is the negative control: an
// encrypted bundle and an in-memory CA (no key on disk) are not warned about.
func TestRC7_RootCARowOKWhenEncryptedOrInMemory(t *testing.T) {
	swapInspectionCA(t)
	resetDiagVerdictGlobals(t)
	path := filepath.Join(t.TempDir(), "ca.bundle")
	if err := certMgr.LoadOrInitCA(path, rc7CAPass); err != nil {
		t.Fatalf("LoadOrInitCA: %v", err)
	}
	caRuntime.path, caRuntime.passphrase = path, rc7CAPass
	if row := rc7RootCARow(t); row.Status != diagOK {
		t.Fatalf("root_ca status = %q for an encrypted bundle, want %q (message %q)", row.Status, diagOK, row.Message)
	}

	swapInspectionCA(t)
	if err := certMgr.InitCA(); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if row := rc7RootCARow(t); row.Status != diagOK {
		t.Fatalf("root_ca status = %q for an in-memory CA, want %q (message %q)", row.Status, diagOK, row.Message)
	}
}

// TestRC7_RootCARowAdviceKeepsAnImportedCA: the row's advice must work for a CA
// the operator's own PKI issued. Rotating would replace that CA with a
// self-signed one; uploading the same pair again rewrites the bundle encrypted
// and leaves the certificate clients trust in place.
func TestRC7_RootCARowAdviceKeepsAnImportedCA(t *testing.T) {
	swapInspectionCA(t)
	resetDiagVerdictGlobals(t)
	path := filepath.Join(t.TempDir(), "ca.bundle")
	seed := ca.New()
	if err := seed.LoadOrInitCA(path, ""); err != nil {
		t.Fatalf("seed CA: %v", err)
	}
	pair, err := os.ReadFile(path) // plain PEM: certificate and key blocks
	if err != nil {
		t.Fatalf("read seed bundle: %v", err)
	}
	caRuntime.path, caRuntime.passphrase = path, ""
	if persisted, err := installAndPersistCustomMITMCA(pair, pair); err != nil || !persisted {
		t.Fatalf("import CA: persisted=%v err=%v", persisted, err)
	}
	row := rc7RootCARow(t)
	if row.Status != diagWarn || !strings.Contains(row.OperatorAction, "upload the same certificate and key again") {
		t.Fatalf("root_ca row for a plaintext imported CA does not offer the upload that keeps it: %+v", row)
	}

	// The advised steps: set the passphrase, upload the same pair.
	before := certMgr.CACertPEM()
	caRuntime.passphrase = rc7CAPass
	if persisted, err := installAndPersistCustomMITMCA(pair, pair); err != nil || !persisted {
		t.Fatalf("upload the same CA: persisted=%v err=%v", persisted, err)
	}
	if row := rc7RootCARow(t); row.Status != diagOK {
		t.Fatalf("root_ca status = %q after the same CA was uploaded with a passphrase set, want %q (message %q)", row.Status, diagOK, row.Message)
	}
	if !bytes.Equal(certMgr.CACertPEM(), before) || certMgr.Provenance() != ca.ProvenanceImported {
		t.Fatal("uploading the same CA changed the certificate clients trust")
	}
	rc7AssertNoKeyMaterial(t, row, path)
}
