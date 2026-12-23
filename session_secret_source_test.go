package main

// session_secret_source_test.go — GET /api/session-secret reports which key
// is active (session_secret_source.go), without changing which key boot picks.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/session"
)

func withSessionKeyBootRecord(t *testing.T) {
	t.Helper()
	prev := sessionKeyBoot.Load()
	t.Cleanup(func() { sessionKeyBoot.Store(prev) })
	sessionKeyBoot.Store(nil)
}

func getSessionSecretStatus(t *testing.T) map[string]any {
	t.Helper()
	rec := durServe(apiSessionSecret, durReq(t, http.MethodGet, "/api/session-secret", durActor(), nil))
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("GET body: %v (%s)", err, rec.Body.String())
	}
	return m
}

func assertSessionKeyStatus(t *testing.T, m map[string]any, source string, rejected, unusable bool) {
	t.Helper()
	if m["key_source"] != source || m["config_secret_rejected"] != rejected || m["persisted_key_unusable"] != unusable {
		t.Errorf("GET = %v, want key_source=%s config_secret_rejected=%v persisted_key_unusable=%v", m, source, rejected, unusable)
	}
}

func TestSessionKeySource_ConfigRandomAndRejected(t *testing.T) {
	withSessionSecretState(t)
	withSessionKeyBootRecord(t)

	yamlKey := bytes.Repeat([]byte{0x21}, 32)
	if got := sessionSecretBoot(t, hex.EncodeToString(yamlKey)); !bytes.Equal(got, yamlKey) {
		t.Fatal("boot did not install the config-file key")
	}
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceConfig, false, false)

	sessionSecretBoot(t, "")
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceRandom, false, false)

	// A rejected config value was logged once and otherwise invisible.
	captureLogger(t, func() { sessionSecretBoot(t, "not-a-hex-key") })
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceRandom, true, false)

	// A rotation from the console supersedes the boot key.
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", durActor(),
		map[string]any{"secret": hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate status = %d; body=%s", rec.Code, rec.Body.String())
	}
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourcePersisted, true, false)
}

func TestSessionKeySource_EnvAndPersistedAtBoot(t *testing.T) {
	dir := withSessionSecretState(t)
	withSessionKeyBootRecord(t)

	fileKey := bytes.Repeat([]byte{0x31}, 32)
	writeSessionSecretFile(t, dir, fileKey, 0o600)
	sessionSecretBoot(t, hex.EncodeToString(bytes.Repeat([]byte{0x32}, 32)))
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourcePersisted, false, false)

	t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)))
	sessionSecretBoot(t, "")
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceEnv, false, false)
}

// A corrupt key file still fails closed to a random key (unchanged); the
// panel now says so instead of pointing at config.yaml.
func TestSessionKeySource_CorruptFileReportsRandomAndUnusable(t *testing.T) {
	dir := withSessionSecretState(t)
	withSessionKeyBootRecord(t)

	if err := os.WriteFile(filepath.Join(dir, sessionSecretFileName), []byte("zz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlKey := bytes.Repeat([]byte{0x41}, 32)
	var got []byte
	captureLogger(t, func() { got = sessionSecretBoot(t, hex.EncodeToString(yamlKey)) })
	if bytes.Equal(got, yamlKey) {
		t.Fatal("a corrupt persisted secret fell back to the config-file key")
	}
	m := getSessionSecretStatus(t)
	assertSessionKeyStatus(t, m, sessionKeySourceRandom, false, true)
	if strings.Contains(string(mustJSON(t, m)), hex.EncodeToString(got)) {
		t.Error("the active key reached the status response")
	}
}

// A key installed after boot that is not in the key file (a data plane's
// received key) is reported as runtime, not as the boot source.
func TestSessionKeySource_ReceivedKeyWithoutFileIsRuntime(t *testing.T) {
	withSessionSecretState(t)
	withSessionKeyBootRecord(t)

	sessionSecretBoot(t, "")
	applySnapshotSessionSecret(ConfigSnapshot{SessionHMAC: hex.EncodeToString(bytes.Repeat([]byte{0x51}, 32))})
	if !bytes.Equal(session.SigningKey(), bytes.Repeat([]byte{0x51}, 32)) {
		t.Fatal("the received key is not live")
	}
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceRuntime, false, false)
}

// A key booted from this node's key file stops being "persisted" when the file
// is removed or replaced: the next start will not find it.
func TestSessionKeySource_KeyFileGoneSinceBoot(t *testing.T) {
	dir := withSessionSecretState(t)
	withSessionKeyBootRecord(t)
	path := filepath.Join(dir, sessionSecretFileName)
	writeSessionSecretFile(t, dir, bytes.Repeat([]byte{0x41}, 32), 0o600)
	sessionSecretBoot(t, "")
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourcePersisted, false, false)

	writeSessionSecretFile(t, dir, bytes.Repeat([]byte{0x42}, 32), 0o600)
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceRuntime, false, false)

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourceRuntime, false, false)

	// Control: with the same key back in the file, a restart keeps it.
	writeSessionSecretFile(t, dir, bytes.Repeat([]byte{0x41}, 32), 0o600)
	assertSessionKeyStatus(t, getSessionSecretStatus(t), sessionKeySourcePersisted, false, false)
}
