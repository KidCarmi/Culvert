package main

// session_secret_persist_test.go — the GUI-rotated session secret at rest
// (session_secret_persist.go): failed save, fail-closed boot on an unusable
// file, and exclusion from export / backup / restore / support bundles. The
// rotation→restart precedence row lives in durability_characterization_test.go
// (TestDurabilityCharacterization_SessionSecretRotationPersisted).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/session"
	"github.com/KidCarmi/Culvert/internal/support"
)

// withSessionSecretState isolates every process global these tests touch:
// the signing key, the env override, the data directory (and the
// admin-settings path beside it), the state-corruption plane and the
// startup-alert queue. Returns the fresh data directory.
func withSessionSecretState(t *testing.T) string {
	t.Helper()
	origKey := session.SigningKey()
	t.Cleanup(func() { session.SetSigningKey(origKey) })
	t.Setenv("CULVERT_SESSION_SECRET", "")
	withAdminSettingsDurableState(t)
	dir := t.TempDir()
	swapAdminSettingsPath(t, filepath.Join(dir, "admin_settings.json"))
	prevData := dataDir
	dataDir = dir
	t.Cleanup(func() { dataDir = prevData })
	resetStateCorruption()
	t.Cleanup(resetStateCorruption)
	withCleanStorageWriteHealth(t)
	captureStorageWriteAlerts(t)
	snapshotConfigVersionsDir(t)
	cpIsolateStartupAlerts(t)
	return dir
}

func sessionSecretBoot(t *testing.T, yamlHex string) []byte {
	t.Helper()
	if err := loadSession(resolveSessionStartupConfig(&FileConfig{SessionSecret: yamlHex}, "", 0)); err != nil {
		t.Fatalf("loadSession: %v", err)
	}
	return session.SigningKey()
}

func queuedStartupAlertEvents() []string {
	startupAlertMu.Lock()
	defer startupAlertMu.Unlock()
	out := make([]string, 0, len(startupAlertQueue))
	for _, q := range startupAlertQueue {
		out = append(out, q.event)
	}
	return out
}

// A save that cannot land answers 500, audits the distinct .unpersisted
// action, keeps the new key live, and commits no config version.
func TestSessionSecretPersist_FailedSaveReturns500AuditsUnpersistedKeepsMemory(t *testing.T) {
	dir := withSessionSecretState(t)
	broken := filepath.Join(dir, "missing-subdir") // AtomicWrite fails for every uid
	dataDir = broken

	rotated := bytes.Repeat([]byte{0x44}, 32)
	actor := durActor()
	since := time.Now().UnixMilli()
	versionsBefore := configVersions.Seq()
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", actor,
		map[string]any{"secret": hex.EncodeToString(rotated)}))
	adminSettingsSaveWG.Wait()

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "applied in memory but failed to persist") {
		t.Errorf("body = %q, want the applied-in-memory wording", rec.Body.String())
	}
	if got := durAuditAction(actor, since); got != "settings.session_secret.unpersisted" {
		t.Errorf("audit action = %q, want settings.session_secret.unpersisted", got)
	}
	if !bytes.Equal(session.SigningKey(), rotated) {
		t.Error("the rotated key is not live after a failed persist")
	}
	if configVersions.Seq() != versionsBefore {
		t.Error("a config version was committed for the session-secret door")
	}
	if _, err := os.Stat(filepath.Join(broken, sessionSecretFileName)); !os.IsNotExist(err) {
		t.Errorf("persisted file unexpectedly present: %v", err)
	}
}

// A persisted file that was read but holds no usable key fails CLOSED: not
// the YAML key, a fresh random one; the file is quarantined (never deleted)
// and the degradation is on /ready, in diagnostics and queued as an alert.
func TestSessionSecretPersist_CorruptFileFailsClosedNotToYAML(t *testing.T) {
	cases := map[string][]byte{
		"not hex":   []byte("this-is-not-a-hex-session-key-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\n"),
		"too short": []byte(hex.EncodeToString(bytes.Repeat([]byte{0x55}, 16)) + "\n"),
		"empty":     {},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := withSessionSecretState(t)
			path := filepath.Join(dir, sessionSecretFileName)
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			yamlKey := bytes.Repeat([]byte{0x11}, 32)
			before := session.SigningKey()

			var got []byte
			logged := captureLogger(t, func() { got = sessionSecretBoot(t, hex.EncodeToString(yamlKey)) })

			if bytes.Equal(got, yamlKey) {
				t.Fatal("a corrupt persisted secret fell back to the config-file key")
			}
			if len(got) != 32 || bytes.Equal(got, before) {
				t.Fatalf("key after a corrupt file is not a fresh random key (len=%d, unchanged=%v)", len(got), bytes.Equal(got, before))
			}
			if !strings.Contains(logged, "NOT falling back to session_secret from the config file") {
				t.Errorf("no loud fail-closed log line; log:\n%s", logged)
			}
			if len(body) > 0 && strings.Contains(logged, strings.TrimSpace(string(body))) {
				t.Error("the persisted file's content reached the log")
			}
			assertSessionSecretQuarantined(t, path, body)
		})
	}
}

// assertSessionSecretQuarantined checks the corrupt file was moved aside with
// its content intact and that the degradation reached /ready and the alert
// queue.
func assertSessionSecretQuarantined(t *testing.T, path string, body []byte) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("corrupt file was not moved aside: %v", err)
	}
	q, _ := filepath.Glob(path + ".corrupt.*")
	if len(q) != 1 {
		t.Fatalf("quarantine copies = %v, want exactly one", q)
	}
	if raw, _ := os.ReadFile(q[0]); !bytes.Equal(raw, body) {
		t.Error("the quarantined copy does not hold the original content")
	}
	checks := map[string]*readinessCheck{}
	appendStateFileChecks(checks)
	if c := checks["state_file_session_secret"]; c == nil || c.Status != "fail" {
		t.Errorf("/ready state_file_session_secret row = %+v, want fail", c)
	}
	if !strings.Contains(strings.Join(queuedStartupAlertEvents(), ","), "state_file_corrupt") {
		t.Error("no state_file_corrupt alert queued")
	}
}

// A persisted file that exists but cannot be READ also fails closed, and is
// left exactly where it is (it may be intact behind a transient fault).
func TestSessionSecretPersist_UnreadableFileFailsClosedAndIsNotMoved(t *testing.T) {
	dir := withSessionSecretState(t)
	path := filepath.Join(dir, sessionSecretFileName)
	// A directory at the path: os.ReadFile fails with EISDIR for every uid.
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	yamlKey := bytes.Repeat([]byte{0x11}, 32)
	got := sessionSecretBoot(t, hex.EncodeToString(yamlKey))
	if bytes.Equal(got, yamlKey) {
		t.Fatal("an unreadable persisted secret fell back to the config-file key")
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Errorf("the unreadable path was moved or modified: %v", err)
	}
	rec, ok := stateCorruptionRecordsSnapshot()[sessionSecretStateKind]
	if !ok || !rec.ReadFailed {
		t.Errorf("state-file record = %+v (present=%v), want ReadFailed", rec, ok)
	}
	var row *OperatorContractCheck
	for _, c := range checkStateFileIntegrity() {
		if c.Code == "state_file_session_secret" {
			row = &c
		}
	}
	if row == nil || row.Status != diagFail {
		t.Errorf("diagnostics state_file_session_secret row = %+v, want fail", row)
	}
}

// The persisted key never leaves the node: not in admin_settings.json, the
// config export, a backup archive (either mode) or a support bundle; a
// hand-built archive carrying it is refused; a restore keeps the node's own.
func TestSessionSecretPersist_AbsentFromExportBackupAndSupportBundle(t *testing.T) {
	dir := withSessionSecretState(t)
	rotated := bytes.Repeat([]byte{0x66}, 32)
	rotatedHex := hex.EncodeToString(rotated)
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": rotatedHex}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, sessionSecretFileName)); err != nil {
		t.Fatalf("persisted file missing: %v", err)
	}
	leaks := func(b []byte) bool {
		return bytes.Contains(bytes.ToLower(b), []byte(rotatedHex)) || bytes.Contains(b, rotated)
	}

	if raw, err := os.ReadFile(filepath.Join(dir, "admin_settings.json")); err == nil && leaks(raw) {
		t.Error("admin_settings.json carries the session secret")
	}
	cb, err := json.Marshal(captureConfigBackup())
	if err != nil {
		t.Fatal(err)
	}
	if leaks(cb) {
		t.Error("the config-version capture carries the session secret")
	}
	exp := httptest.NewRecorder()
	apiConfigExport(exp, adminCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/config/export", nil)))
	if exp.Code != http.StatusOK {
		t.Fatalf("export status = %d", exp.Code)
	}
	if leaks(exp.Body.Bytes()) {
		t.Error("the config export carries the session secret")
	}

	// Backups: plain and encrypted.
	plain := filepath.Join(t.TempDir(), "plain.tar.gz")
	if err := runBackup(plain, dir); err != nil {
		t.Fatalf("backup: %v", err)
	}
	enc := filepath.Join(t.TempDir(), "enc.tar.gz")
	const pass = "session-secret-pass-phrase-2026"
	if err := runBackupEncrypted(enc, dir, pass); err != nil {
		t.Fatalf("encrypted backup: %v", err)
	}
	for label, arch := range map[string][2]string{"plain": {plain, ""}, "encrypted": {enc, pass}} {
		files, _, err := readTarball(arch[0], arch[1])
		if err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			if strings.Contains(name, sessionSecretFileName) || leaks(body) {
				t.Errorf("%s backup: %s carries the session secret", label, name)
			}
		}
	}

	// A hand-built archive carrying the key is refused whole.
	keyed := filepath.Join(t.TempDir(), "keyed.tar.gz")
	repackTarball(t, plain, keyed, func(files map[string][]byte, order *[]string) {
		files["data/"+sessionSecretFileName] = []byte(rotatedHex + "\n")
		*order = append(*order, "data/"+sessionSecretFileName)
		rebuildManifest(t, files, *order)
	})
	if err := runRestoreDryRun(keyed, t.TempDir(), "", restoreOpts{Mode: modeFull}); err == nil || !strings.Contains(err.Error(), "node-local key material") {
		t.Errorf("restore of an archive carrying the session secret: want refusal, got %v", err)
	}

	// A full restore keeps the target node's own persisted key.
	dst := t.TempDir()
	own := []byte(hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32)) + "\n")
	if err := os.WriteFile(filepath.Join(dst, sessionSecretFileName), own, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(t, func() error {
		return runRestoreCommit(plain, dst, "", restoreOpts{Mode: modeFull})
	}); err != nil {
		t.Fatalf("restore commit: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, sessionSecretFileName)); err != nil || !bytes.Equal(got, own) {
		t.Errorf("a restore deleted or overwrote the node's persisted session secret (err=%v)", err)
	}

	// Support bundle at the maximal level.
	res, err := support.NewRunner().Build(t.Context(), support.BuildOptions{
		Version: version, GoVersion: runtime.Version(),
		Runtime: support.RuntimeInfo{NodeID: "test-node", Role: "standalone", Runtime: "compose"},
		Level:   support.L4, Nonce: "test-nonce", Clock: time.Now,
	})
	if err != nil {
		t.Fatalf("support bundle: %v", err)
	}
	for name, body := range extractTarGz(t, res.TarGz) {
		if leaks(body) {
			t.Errorf("support bundle file %s carries the session secret", name)
		}
	}
}

// isNodeLocalKeyArtifactPath names the persisted secret and its quarantine
// and temp siblings, and nothing that merely shares a prefix.
func TestSessionSecretPersist_NodeLocalArtifactPredicate(t *testing.T) {
	for _, p := range []string{
		"data/.session_secret", ".session_secret", "data/config_versions/.session_secret",
		"data/.session_secret.corrupt.1700000000", "data/.session_secret.tmp.123",
	} {
		if !isNodeLocalKeyArtifactPath(p) {
			t.Errorf("isNodeLocalKeyArtifactPath(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"data/session_secret", "data/.session_secrets", "data/session_revocations.json"} {
		if isNodeLocalKeyArtifactPath(p) {
			t.Errorf("isNodeLocalKeyArtifactPath(%q) = true, want false", p)
		}
	}
}
