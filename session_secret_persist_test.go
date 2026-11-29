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
	"sync"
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
			if strings.Contains(logged, "EMPTY session_secret store") || !strings.Contains(logged, "a successful rotation deletes the quarantined copy") {
				t.Errorf("quarantine detail does not describe the session-secret recovery; log:\n%s", logged)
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

// ── #2170 fix round: keys from the leader, local-rotation refusal, env
// override, mode warning, and fail-closed across a quarantine ──────────────

func setHARoleForTest(t *testing.T, role string) {
	t.Helper()
	globalHA.mu.Lock()
	prev := globalHA.role
	globalHA.role = role
	globalHA.mu.Unlock()
	t.Cleanup(func() {
		globalHA.mu.Lock()
		globalHA.role = prev
		globalHA.mu.Unlock()
	})
}

func setClusterRoleForTest(t *testing.T, role string) {
	t.Helper()
	clusterRoleMu.Lock()
	prev := clusterRole.role
	clusterRole.role = role
	clusterRoleMu.Unlock()
	t.Cleanup(func() {
		clusterRoleMu.Lock()
		clusterRole.role = prev
		clusterRoleMu.Unlock()
	})
}

func writeSessionSecretFile(t *testing.T, dir string, key []byte, perm os.FileMode) {
	t.Helper()
	path := filepath.Join(dir, sessionSecretFileName)
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil { // umask-proof
		t.Fatal(err)
	}
}

func persistedSessionSecretOnDisk(t *testing.T, dir string) []byte {
	t.Helper()
	key, err := readPersistedSessionSecret(filepath.Join(dir, sessionSecretFileName))
	if err != nil {
		t.Fatalf("read persisted secret: %v", err)
	}
	return key
}

// F1 + F2: an HA standby persists the bundle's key, so after promotion and a
// restart it serves the cluster key — never its own stale rotation (F1) and
// never its YAML key (F2).
func TestSessionSecretPersist_HAStandbyPersistsBundleKeyAcrossPromotionRestart(t *testing.T) {
	k0 := bytes.Repeat([]byte{0x11}, 32) // the node's YAML key
	k1 := bytes.Repeat([]byte{0xa1}, 32) // its own earlier rotation (stale)
	k2 := bytes.Repeat([]byte{0xb2}, 32) // the cluster key in the bundle
	for name, staleFile := range map[string]bool{"F2 no file": false, "F1 stale own rotation": true} {
		t.Run(name, func(t *testing.T) {
			durIsolateCommon(t)
			dir := withSessionSecretState(t)
			if staleFile {
				writeSessionSecretFile(t, dir, k1, 0o600)
			}
			snap := ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)}
			if durRunApplyC(t, snap, durApplyRow{}, true) {
				t.Fatal("applyHABundle refused the bundle")
			}
			if got := persistedSessionSecretOnDisk(t, dir); !bytes.Equal(got, k2) {
				t.Fatalf("standby file after the resync holds k1=%v / nothing=%v, want the bundle key", bytes.Equal(got, k1), got == nil)
			}
			setHARoleForTest(t, "leader") // promoted, then restarted
			got := sessionSecretBoot(t, hex.EncodeToString(k0))
			switch {
			case bytes.Equal(got, k1):
				t.Error("promoted standby restarted on its own rotated-away key k1")
			case bytes.Equal(got, k0):
				t.Error("promoted standby restarted on its YAML key k0")
			case !bytes.Equal(got, k2):
				t.Error("promoted standby did not restart on the cluster key k2")
			}
		})
	}
}

// F1.1: a data plane holding a stale file converges it on the snapshot apply.
func TestSessionSecretPersist_DataPlaneStaleFileConvergesOnApply(t *testing.T) {
	dir := withSessionSecretState(t)
	k1 := bytes.Repeat([]byte{0xa1}, 32)
	k2 := bytes.Repeat([]byte{0xb2}, 32)
	writeSessionSecretFile(t, dir, k1, 0o600)
	applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)})
	if !bytes.Equal(session.SigningKey(), k2) {
		t.Fatal("the received key is not live")
	}
	if got := persistedSessionSecretOnDisk(t, dir); !bytes.Equal(got, k2) {
		t.Fatalf("the stale file was not converged to the received key (still k1=%v)", bytes.Equal(got, k1))
	}
	if got := sessionSecretBoot(t, ""); !bytes.Equal(got, k2) {
		t.Error("restart after the apply did not come back on the received key")
	}
}

// F1.3: a data plane without the file does not create one.
func TestSessionSecretPersist_DataPlaneWithoutFileWritesNone(t *testing.T) {
	dir := withSessionSecretState(t)
	k2 := bytes.Repeat([]byte{0xb2}, 32)
	applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)})
	if !bytes.Equal(session.SigningKey(), k2) {
		t.Fatal("the received key is not live")
	}
	if _, err := os.Stat(filepath.Join(dir, sessionSecretFileName)); !os.IsNotExist(err) {
		t.Errorf("a data plane with no persisted rotation created one (stat err=%v)", err)
	}
}

// F1.4: a failed persist on the HA path keeps the key in memory, degrades
// storage health, and does not refuse the resync.
func TestSessionSecretPersist_ReceivedKeyPersistFailureKeepsMemoryAndDegrades(t *testing.T) {
	durIsolateCommon(t)
	dir := withSessionSecretState(t)
	dataDir = filepath.Join(dir, "missing-subdir")
	k2 := bytes.Repeat([]byte{0xb2}, 32)
	var refused bool
	logged := captureLogger(t, func() {
		refused = durRunApplyC(t, ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)}, durApplyRow{}, true)
	})
	if refused {
		t.Fatal("a failed session-secret persist refused the HA resync")
	}
	if !bytes.Equal(session.SigningKey(), k2) {
		t.Error("the received key is not live after a failed persist")
	}
	if !storageDegraded() {
		t.Error("a failed session-secret persist did not degrade storage health")
	}
	if !strings.Contains(logged, "could not be persisted") {
		t.Errorf("the failed persist was not logged; log:\n%s", logged)
	}
	if strings.Contains(logged, hex.EncodeToString(k2)) {
		t.Error("the received secret reached the log")
	}
}

// F1 (door): a local rotation is refused on an HA standby and on a managed
// data plane, before anything changes.
func TestSessionSecretPersist_RotationRefusedOnStandbyAndDataPlane(t *testing.T) {
	for name, set := range map[string]func(*testing.T){
		"HA standby":         func(t *testing.T) { setHARoleForTest(t, "standby") },
		"managed data plane": func(t *testing.T) { setClusterRoleForTest(t, "data-plane") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := withSessionSecretState(t)
			set(t)
			before := session.SigningKey()
			actor := durActor()
			since := time.Now().UnixMilli()
			rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", actor,
				map[string]any{"secret": hex.EncodeToString(bytes.Repeat([]byte{0x99}, 32))}))
			adminSettingsSaveWG.Wait()
			if rec.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
			}
			if !bytes.Equal(session.SigningKey(), before) {
				t.Error("a refused rotation changed the live key")
			}
			if _, err := os.Stat(filepath.Join(dir, sessionSecretFileName)); !os.IsNotExist(err) {
				t.Error("a refused rotation wrote the persisted file")
			}
			if got := durAuditAction(actor, since); got != "" {
				t.Errorf("a refused rotation audited %q", got)
			}
		})
	}
}

func auditDetailFor(actor string, since int64) string {
	entries := auditGet()
	for i := range entries {
		if e := &entries[i]; e.TS >= since && strings.Contains(e.Actor, actor) {
			return e.Detail
		}
	}
	return ""
}

// F3: with CULVERT_SESSION_SECRET set the rotation still answers 200, says
// the env wins at restart, and audits it; GET reports the persisted rotation.
func TestSessionSecretPersist_EnvOverrideResponseAuditAndStatus(t *testing.T) {
	withSessionSecretState(t)
	get := func() map[string]any {
		t.Helper()
		rec := durServe(apiSessionSecret, durReq(t, http.MethodGet, "/api/session-secret", durActor(), nil))
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatalf("GET body: %v (%s)", err, rec.Body.String())
		}
		return m
	}
	if m := get(); m["persisted"] != false {
		t.Fatalf("GET before any rotation = %v, want persisted:false", m)
	}
	t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)))
	actor := durActor()
	since := time.Now().UnixMilli()
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", actor,
		map[string]any{"secret": hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32))}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true || body["overridden_by_env"] != true {
		t.Errorf("response = %v, want ok:true overridden_by_env:true", body)
	}
	if d := auditDetailFor(actor, since); !strings.Contains(d, "CULVERT_SESSION_SECRET is set and overrides it") {
		t.Errorf("audit detail = %q, want the env-override note", d)
	}
	if m := get(); m["persisted"] != true || m["shared"] != true {
		t.Errorf("GET after the rotation = %v, want shared:true persisted:true", m)
	}

	t.Setenv("CULVERT_SESSION_SECRET", "")
	rec = durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": hex.EncodeToString(bytes.Repeat([]byte{0x45}, 32))}))
	adminSettingsSaveWG.Wait()
	body = map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["overridden_by_env"] != false {
		t.Errorf("response without the env = %v, want overridden_by_env:false", body)
	}
}

// F5: a group/other-readable file is used, with a loud warning.
func TestSessionSecretPersist_PermissiveFileModeWarnsButIsUsed(t *testing.T) {
	dir := withSessionSecretState(t)
	k1 := bytes.Repeat([]byte{0xa1}, 32)
	writeSessionSecretFile(t, dir, k1, 0o644)
	var got []byte
	logged := captureLogger(t, func() { got = sessionSecretBoot(t, "") })
	if !bytes.Equal(got, k1) {
		t.Error("a permissive file was not used (it must warn, not fail closed)")
	}
	if !strings.Contains(logged, "WARNING: the persisted session secret") || !strings.Contains(logged, "0644") {
		t.Errorf("no permissions warning; log:\n%s", logged)
	}
	if strings.Contains(logged, hex.EncodeToString(k1)) {
		t.Error("the secret reached the log")
	}
}

// Codex P1: after a quarantine the NEXT boot still fails closed (random, not
// YAML) until a valid file replaces it; a rotation reconciles the
// quarantine; the env override wins at every stage.
func TestSessionSecretPersist_QuarantineKeepsFailingClosedUntilReconciled(t *testing.T) {
	dir := withSessionSecretState(t)
	path := filepath.Join(dir, sessionSecretFileName)
	yamlKey := bytes.Repeat([]byte{0x11}, 32)
	yamlHex := hex.EncodeToString(yamlKey)
	envKey := bytes.Repeat([]byte{0x33}, 32)
	envWins := func(stage string) {
		t.Helper()
		t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(envKey))
		if got := sessionSecretBoot(t, yamlHex); !bytes.Equal(got, envKey) {
			t.Errorf("%s: the env override did not win", stage)
		}
		t.Setenv("CULVERT_SESSION_SECRET", "")
	}
	if err := os.WriteFile(path, []byte("corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envWins("corrupt file")

	boot1 := sessionSecretBoot(t, yamlHex)
	if bytes.Equal(boot1, yamlKey) {
		t.Fatal("boot 1: the corrupt file fell back to YAML")
	}
	if q := sessionSecretQuarantineSiblings(path); len(q) != 1 {
		t.Fatalf("boot 1: quarantine copies = %v, want one", q)
	}
	envWins("unreconciled quarantine")

	boot2 := sessionSecretBoot(t, yamlHex)
	if bytes.Equal(boot2, yamlKey) {
		t.Fatal("boot 2: an unreconciled quarantine fell back to the YAML key (the rotated-away key is valid again)")
	}
	if bytes.Equal(boot2, boot1) || len(boot2) != 32 {
		t.Error("boot 2: not a fresh random key")
	}
	if _, ok := stateCorruptionRecordsSnapshot()[sessionSecretStateKind]; !ok {
		t.Error("boot 2: no state_file_session_secret record")
	}

	rotated := bytes.Repeat([]byte{0x22}, 32)
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": hex.EncodeToString(rotated)}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if q := sessionSecretQuarantineSiblings(path); len(q) != 0 {
		t.Errorf("the rotation did not reconcile the quarantine: %v", q)
	}
	if _, ok := stateCorruptionRecordsSnapshot()[sessionSecretStateKind]; ok {
		t.Error("the rotation did not clear the state_file_session_secret record")
	}
	if got := sessionSecretBoot(t, yamlHex); !bytes.Equal(got, rotated) {
		t.Error("boot 3: not the rotated key")
	}
	envWins("reconciled")
}

// Codex P1 on a data plane: a received cluster key reconciles an
// unreconciled quarantine even with no canonical file.
func TestSessionSecretPersist_DataPlaneReceivedKeyReconcilesQuarantine(t *testing.T) {
	dir := withSessionSecretState(t)
	path := filepath.Join(dir, sessionSecretFileName)
	q := path + ".corrupt.1700000000"
	if err := os.WriteFile(q, []byte("corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	k2 := bytes.Repeat([]byte{0xb2}, 32)
	applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)})
	if got := persistedSessionSecretOnDisk(t, dir); !bytes.Equal(got, k2) {
		t.Fatal("the received key was not persisted over an unreconciled quarantine")
	}
	if _, err := os.Stat(q); !os.IsNotExist(err) {
		t.Error("the quarantined copy was not removed")
	}
	if got := sessionSecretBoot(t, hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))); !bytes.Equal(got, k2) {
		t.Error("restart did not come back on the received key")
	}
}

// F5: the invalid-hex log line on the snapshot path never quotes the secret.
func TestSessionSecretPersist_SnapshotInvalidHexLogIsFixed(t *testing.T) {
	withSessionSecretState(t)
	bad := "zq" + strings.Repeat("ab", 31)
	logged := captureLogger(t, func() { applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: bad}) })
	if strings.Contains(logged, "'z'") || strings.Contains(logged, "U+007A") || strings.Contains(logged, "invalid byte") {
		t.Errorf("the decode error (a byte of the received secret) reached the log: %s", logged)
	}
	if !strings.Contains(logged, "not valid hex") {
		t.Errorf("no fixed invalid-hex log line: %s", logged)
	}
}

// F1 reproducer (ported from the security review): a former leader's own
// rotation K1 must not come back after it synced the cluster's newer K2.
func TestSessionSecretPersist_StaleFileOnFormerLeaderDoesNotResurrectDeadKey(t *testing.T) {
	dir := withSessionSecretState(t)
	k1 := bytes.Repeat([]byte{0xA1}, 32)
	k2 := bytes.Repeat([]byte{0xB2}, 32)
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": hex.EncodeToString(k1)}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d", rec.Code)
	}
	applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)}) // standby sync
	if !bytes.Equal(session.SigningKey(), k2) {
		t.Fatal("standby did not install K2")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, sessionSecretFileName)); bytes.Contains(raw, []byte(hex.EncodeToString(k1))) {
		t.Error("the file still holds the rotated-away key K1 after the sync")
	}
	if got := sessionSecretBoot(t, ""); bytes.Equal(got, k1) {
		t.Errorf("restart resurrected the rotated-away key K1 instead of the cluster key K2")
	} else if !bytes.Equal(got, k2) {
		t.Error("restart did not come back on the cluster key K2")
	}
}

// ── #2170 last round ───────────────────────────────────────────────────────

// Codex P2: a corrupt file that could not be quarantined leaves a record and
// no sibling; a successful rotation must clear it without a restart.
func TestSessionSecretPersist_RotationClearsRecordWhenNoQuarantineSiblingExists(t *testing.T) {
	dir := withSessionSecretState(t)
	path := filepath.Join(dir, sessionSecretFileName)
	// The rename-aside fails (nothing at path to move): the same record a
	// read-only data directory leaves — QuarantineFailed, no sibling.
	quarantineCorruptStateFile(sessionSecretStateKind, path, errSessionSecretCorrupt)
	if rec := stateCorruptionRecordsSnapshot()[sessionSecretStateKind]; !rec.QuarantineFailed {
		t.Fatalf("precondition: record = %+v, want QuarantineFailed", rec)
	}
	if len(sessionSecretQuarantineSiblings(path)) != 0 {
		t.Fatal("precondition: a quarantine sibling exists")
	}
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if _, ok := stateCorruptionRecordsSnapshot()[sessionSecretStateKind]; ok {
		t.Error("a successful rotation left the state_file_session_secret record set (diagnostics and /ready?strict=1 keep failing until a restart)")
	}
	if _, ok := stateCorruptionSnapshot()[sessionSecretStateKind]; ok {
		t.Error("a successful rotation left the /ready state_file_session_secret row set")
	}
}

// L2: with CULVERT_SESSION_SECRET set locally, keys received from the leader
// are never written to disk — on the standby always-path or the converge path.
func TestSessionSecretPersist_EnvOverrideNeverPersistsReceivedKeys(t *testing.T) {
	k1 := bytes.Repeat([]byte{0xa1}, 32)
	k2 := bytes.Repeat([]byte{0xb2}, 32)
	for name, staleFile := range map[string]bool{"HA standby, no file": false, "converge, existing file": true} {
		t.Run(name, func(t *testing.T) {
			durIsolateCommon(t)
			dir := withSessionSecretState(t)
			receivedSecretEnvSkipLog = sync.Once{}
			t.Cleanup(func() { receivedSecretEnvSkipLog = sync.Once{} })
			if staleFile {
				writeSessionSecretFile(t, dir, k1, 0o600)
			}
			t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)))
			var refused bool
			logged := captureLogger(t, func() {
				refused = durRunApplyC(t, ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)}, durApplyRow{}, true)
				applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(k2)})
			})
			if refused {
				t.Fatal("applyHABundle refused the bundle")
			}
			if !bytes.Equal(session.SigningKey(), k2) {
				t.Error("the received key is not live in memory")
			}
			got, err := readPersistedSessionSecret(filepath.Join(dir, sessionSecretFileName))
			switch {
			case err != nil:
				t.Fatal(err)
			case staleFile && !bytes.Equal(got, k1):
				t.Error("with the env override set, the received key was written over the existing file")
			case !staleFile && got != nil:
				t.Error("with the env override set, the received key was persisted to disk")
			}
			if n := strings.Count(logged, "is used in memory only and is not persisted"); n != 1 {
				t.Errorf("env-override skip logged %d times, want once; log:\n%s", n, logged)
			}
		})
	}
}

// L4: a residual quarantine's detail uses the session-secret recovery text,
// never the "EMPTY store / restore the quarantined file" wording.
func TestSessionSecretPersist_ResidualQuarantineWording(t *testing.T) {
	dir := withSessionSecretState(t)
	path := filepath.Join(dir, sessionSecretFileName)
	if err := os.WriteFile(path+".corrupt.1700000000", []byte("corrupt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	captureLogger(t, func() { noteResidualQuarantine(sessionSecretStateKind, path) })
	detail := stateCorruptionSnapshot()[sessionSecretStateKind]
	if detail == "" {
		t.Fatal("no residual record")
	}
	if strings.Contains(detail, "EMPTY") || strings.Contains(detail, "repair/restore the quarantined file") {
		t.Errorf("residual detail contradicts the session-secret recovery: %s", detail)
	}
	if !strings.Contains(detail, "a successful rotation deletes the quarantined copy") {
		t.Errorf("residual detail lacks the session-secret recovery text: %s", detail)
	}
}

// M1: a manual promotion of a node that has not synced says its session key
// may be stale.
func TestSessionSecretPersist_ManualPromoteWarningNamesTheSessionKey(t *testing.T) {
	h := &HAState{}
	if w := h.manualPromoteSyncWarning(); !strings.Contains(w, "session signing key") || !strings.Contains(w, "rotate the session secret") {
		t.Errorf("never-synced manual-promote warning = %q, want the session-key note", w)
	}
	h.lastSyncOK = time.Now().Add(-24 * time.Hour)
	if w := h.manualPromoteSyncWarning(); !strings.Contains(w, "session signing key") {
		t.Errorf("stale-sync manual-promote warning = %q, want the session-key note", w)
	}
}
