package main

// ha_standby_bundle_test.go — durability PR7: the standby persists the bundle
// it applied and replays it at boot. The end-to-end restart equivalence is
// TestDurabilityCharacterization_StandbyRestartReplaysBundle.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/session"
)

// isolateHAStandbyBundle resets the package-level bundle state and removes
// the bundle file this test leaves in the dataDir in effect at cleanup.
func isolateHAStandbyBundle(t *testing.T) {
	t.Helper()
	haStandbyBundle.mu.Lock()
	origKey, origStatus := haStandbyBundle.lastKey, haStandbyBundle.status
	haStandbyBundle.lastKey, haStandbyBundle.status = haStandbyBundleKey{}, haStandbyBundleStatus{}
	haStandbyBundle.mu.Unlock()
	origWrite := haStandbyBundleWrite
	t.Cleanup(func() {
		_ = os.Remove(haStandbyBundlePath())
		haStandbyBundleWrite = origWrite
		haStandbyBundle.mu.Lock()
		haStandbyBundle.lastKey, haStandbyBundle.status = origKey, origStatus
		haStandbyBundle.mu.Unlock()
	})
}

// withHAStandbyDataDir points dataDir at a fresh directory for the test.
func withHAStandbyDataDir(t *testing.T) string {
	t.Helper()
	orig := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = orig })
	isolateHAStandbyBundle(t)
	return dataDir
}

// countHAStandbyBundleWrites wraps the write seam and counts real writes.
func countHAStandbyBundleWrites(t *testing.T) *int {
	t.Helper()
	n := new(int)
	inner := haStandbyBundleWrite
	haStandbyBundleWrite = func(path string, data []byte, perm os.FileMode) error {
		*n++
		return inner(path, data, perm)
	}
	return n
}

func readHAStandbyBundleRecord(t *testing.T) haStandbyBundleRecord {
	t.Helper()
	data, err := os.ReadFile(haStandbyBundlePath())
	if err != nil {
		t.Fatalf("read standby bundle: %v", err)
	}
	var rec haStandbyBundleRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

// The real resync path writes the file once per leader generation, not on
// every sync round, with the format stamp and owner-only permissions.
func TestHAStandbyBundle_ApplyWritesOncePerGeneration(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	writes := countHAStandbyBundleWrites(t)

	snap := ConfigSnapshot{DefaultAction: "allow", RateLimitRPM: 777}
	if durRunApplyC(t, snap, durApplyRow{}, true) {
		t.Fatal("applyHABundle refused the bundle")
	}
	if *writes != 1 {
		t.Fatalf("first apply wrote the bundle %d times, want 1", *writes)
	}
	rec := readHAStandbyBundleRecord(t)
	if rec.Format != haStandbyBundleFormat || rec.Version != 4242 || rec.Config.RateLimitRPM != 777 {
		t.Fatalf("bundle file = format %d v%d rpm %d, want format %d v4242 rpm 777",
			rec.Format, rec.Version, rec.Config.RateLimitRPM, haStandbyBundleFormat)
	}
	if fi, err := os.Stat(haStandbyBundlePath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle file mode = %v (err %v), want 0600: it carries the IdP secrets", fi.Mode().Perm(), err)
	}

	// The next sync round re-applies the same generation: no rewrite.
	if !applyHABundle(&HAStateBundle{Version: 4242, ClusterState: json.RawMessage(`{}`), Config: ConfigSnapshot{Version: 4242, DefaultAction: "allow", RateLimitRPM: 777}}, "dur-token") {
		t.Fatal("second apply refused")
	}
	if *writes != 1 {
		t.Fatalf("a same-generation sync round rewrote the bundle (%d writes)", *writes)
	}
	// A new leader version is a new generation.
	if !applyHABundle(&HAStateBundle{Version: 4243, ClusterState: json.RawMessage(`{}`), Config: ConfigSnapshot{Version: 4243, DefaultAction: "allow", RateLimitRPM: 778}}, "dur-token") {
		t.Fatal("third apply refused")
	}
	if *writes != 2 || readHAStandbyBundleRecord(t).Version != 4243 {
		t.Fatalf("new generation: %d writes, file v%d; want 2 writes, v4243", *writes, readHAStandbyBundleRecord(t).Version)
	}
	if st := haStandbyBundleStatusNow(); !st.Durable || st.Version != 4243 {
		t.Fatalf("status = %+v, want durable v4243", st)
	}
}

// A failed write does not fail the sync; it is reported, and the version a
// restart would replay follows the file: unchanged before the rename,
// advanced after it.
func TestHAStandbyBundle_FailedWriteIsReportedNotRefused(t *testing.T) {
	withHAStandbyDataDir(t)
	persistHAStandbyBundle(&HAStateBundle{Version: 10, Config: ConfigSnapshot{Version: 10}})
	if st := haStandbyBundleStatusNow(); !st.Durable || st.Version != 10 {
		t.Fatalf("baseline status = %+v", st)
	}

	haStandbyBundleWrite = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	persistHAStandbyBundle(&HAStateBundle{Version: 11, Config: ConfigSnapshot{Version: 11}})
	st := haStandbyBundleStatusNow()
	if st.Durable || st.Version != 10 || !strings.Contains(st.SaveError, "disk full") {
		t.Fatalf("pre-rename failure: status = %+v, want not durable, file still v10", st)
	}
	if readHAStandbyBundleRecord(t).Version != 10 {
		t.Fatal("the older file was not left in place")
	}

	inner := atomicWriteFile
	haStandbyBundleWrite = func(path string, data []byte, perm os.FileMode) error {
		if err := inner(path, data, perm); err != nil {
			return err
		}
		return fmt.Errorf("atomic write %q: parent dir fsync: %w: %w", path, syscall.EIO, fileutil.ErrReplacedNotSynced)
	}
	persistHAStandbyBundle(&HAStateBundle{Version: 12, Config: ConfigSnapshot{Version: 12}})
	st = haStandbyBundleStatusNow()
	if st.Durable || st.Version != 12 {
		t.Fatalf("post-rename failure: status = %+v, want not durable, file v12", st)
	}
}

// The real resync path still reports success when the bundle write fails.
func TestHAStandbyBundle_ApplySucceedsWhenTheWriteFails(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	haStandbyBundleWrite = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	if durRunApplyC(t, ConfigSnapshot{RateLimitRPM: 31}, durApplyRow{}, true) {
		t.Fatal("applyHABundle refused the bundle because the standby file could not be written")
	}
	if rl.Limit() != 31 {
		t.Fatalf("bundle not applied in memory: rpm %d", rl.Limit())
	}
	if st := haStandbyBundleStatusNow(); !st.Written || st.Durable {
		t.Fatalf("status = %+v, want written and not durable", st)
	}
}

func writeHAStandbyBundleFile(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(haStandbyBundlePath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Replay applies the file, raises the replicated-leader version, and does
// not mark the node synced; a manual promotion names the replayed bundle.
func TestHAStandbyBundle_ReplayAppliesWithoutMarkingSynced(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	resetReplicatedLeaderVersion(t)
	origCS := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = origCS })
	t.Cleanup(swapGlobalHA(t))
	globalHA.autoFailover = true // an automatic path exists, so eligibility is evaluated
	persistHAStandbyBundle(&HAStateBundle{Version: 9001, Epoch: 0, Config: ConfigSnapshot{Version: 9001, DefaultAction: "allow", RateLimitRPM: 4321}})
	isolateHAStandbyBundle(t) // a fresh boot: no in-memory state, the file stays

	replayHAStandbyBundle()
	if rl.Limit() != 4321 || defaultPolicyAction() != "allow" {
		t.Fatalf("replay did not apply the bundle: rpm %d, default %q", rl.Limit(), defaultPolicyAction())
	}
	if got := replicatedLeaderConfigVersion.Load(); got != 9001 {
		t.Fatalf("replicated leader version = %d, want 9001 (a promotion must publish above it)", got)
	}
	if got := globalConfigStore.Get().Version; got != 9001 {
		t.Fatalf("seeded snapshot version = %d, want 9001", got)
	}
	st := haStandbyBundleStatusNow()
	if st.Replay != "replayed" || st.ReplayVersion != 9001 || st.Version != 9001 || !st.Durable {
		t.Fatalf("status = %+v", st)
	}
	if reason, refused := globalHA.autoPromoteSyncRefusal(); !refused {
		t.Fatalf("a replayed bundle made the node eligible for automatic promotion (%q)", reason)
	}
	if w := globalHA.manualPromoteSyncWarning(); !strings.Contains(w, "bundle v9001") || !strings.Contains(w, "replayed from disk") {
		t.Fatalf("manual promotion warning does not name the replayed bundle: %q", w)
	}
	// The same generation from the leader is not rewritten.
	writes := countHAStandbyBundleWrites(t)
	persistHAStandbyBundle(&HAStateBundle{Version: 9001, Config: ConfigSnapshot{Version: 9001}})
	if *writes != 0 {
		t.Fatalf("the replayed generation was rewritten on its first sync (%d writes)", *writes)
	}
}

// Every refusal leaves the node on its own configuration, with the reason.
func TestHAStandbyBundle_ReplayRefusals(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		floor   int64
		outcome string
		reason  string
		// raised: the replicated-leader version is raised even though the
		// apply is refused (recorded up front, as applyHABundle does: a
		// higher floor never harms data planes).
		raised bool
	}{
		{name: "absent", outcome: "none"},
		{name: "corrupt", body: `{"format":1,`, outcome: "failed", reason: "corrupt"},
		{name: "unknown format", body: `{"format":2,"version":50,"config":{"rate_limit_rpm":9}}`, outcome: "skipped", reason: "unknown format 2"},
		{name: "not above the own floor", body: `{"format":1,"version":50,"config":{"rate_limit_rpm":9}}`, floor: 50, outcome: "skipped", reason: "not above this node's own committed version 50"},
		{name: "refused by the apply (stale epoch)", body: `{"format":1,"version":50,"config":{"epoch":3,"rate_limit_rpm":9}}`, outcome: "failed", reason: "apply", raised: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			durIsolateCommon(t)
			withHAStandbyDataDir(t)
			resetReplicatedLeaderVersion(t)
			if tc.body != "" {
				writeHAStandbyBundleFile(t, tc.body)
			}
			if tc.floor > 0 {
				if err := os.WriteFile(filepath.Join(dataDir, cpConfigVersionFile), []byte(fmt.Sprintf(`{"version":%d}`, tc.floor)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dpLastSeenEpoch.Store(5) // the node has seen epoch 5; a bundle at epoch 3 is stale
			before := rl.Limit()
			replayHAStandbyBundle()
			st := haStandbyBundleStatusNow()
			if st.Replay != tc.outcome || !strings.Contains(st.ReplayReason, tc.reason) {
				t.Fatalf("replay = %q (%q), want %q containing %q", st.Replay, st.ReplayReason, tc.outcome, tc.reason)
			}
			if rl.Limit() != before {
				t.Fatalf("a refused replay changed live state: rpm %d -> %d", before, rl.Limit())
			}
			if v := replicatedLeaderConfigVersion.Load(); (v == 50) != tc.raised {
				t.Fatalf("replicated leader version = %d after %s (raised want %v)", v, tc.name, tc.raised)
			}
		})
	}
}

// A data plane's poll-and-apply never writes the standby file.
func TestHAStandbyBundle_DataPlaneApplyNeverWritesIt(t *testing.T) {
	bindFreshAdmissionOwners(t)
	resetConfigSnapshotApplyHealth(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	restoreBlAndIPF(t)
	csrIsolateRollbackStores(t)
	withHAStandbyDataDir(t)
	origLG, _ := dpLastGoodConfigSnapshotState.Load().(dpLastGoodConfigSnapshotStatus)
	t.Cleanup(func() { dpLastGoodConfigSnapshotState.Store(origLG) })
	writes := countHAStandbyBundleWrites(t)
	c := &DataPlaneClient{}
	c.callForTest = func(_ context.Context, _ string, _ json.RawMessage) (json.RawMessage, error) {
		return json.RawMessage(`{"version":12,"default_action":"allow","rate_limit_rpm":222}`), nil
	}
	c.fetchAndApply(context.Background())
	if c.lastVersion.Load() != 12 {
		t.Fatalf("setup: the DP did not apply the snapshot (lastVersion %d)", c.lastVersion.Load())
	}
	if *writes != 0 {
		t.Fatalf("a data-plane apply wrote the standby bundle (%d writes)", *writes)
	}
	if _, err := os.Stat(haStandbyBundlePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("standby bundle file exists after a DP apply (err %v)", err)
	}
}

// The HA status reports the bundle fields, and they match the contract.
func TestHAStandbyBundle_StatusOnClusterHA(t *testing.T) {
	withHAStandbyDataDir(t)
	haStandbyBundleWrite = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	persistHAStandbyBundle(&HAStateBundle{Version: 77, Config: ConfigSnapshot{Version: 77}})
	haStandbyBundle.mu.Lock()
	haStandbyBundle.status.Replay, haStandbyBundle.status.ReplayReason = "skipped", "unknown format 2 (this build reads 1)"
	haStandbyBundle.mu.Unlock()

	rec := httptest.NewRecorder()
	apiClusterHA(rec, viewerReqM(http.MethodGet, "/api/cluster/ha"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	if err := loadContract(t).ValidateJSONResponse("GET", "/api/cluster/ha", rec.Code, rec.Body.Bytes()); err != nil {
		t.Fatalf("response does not match the OpenAPI contract: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["standby_bundle_durable"] != false || got["standby_bundle_version"] != float64(0) ||
		got["standby_bundle_replay"] != "skipped" || !strings.Contains(fmt.Sprint(got["standby_bundle_replay_reason"]), "unknown format") {
		t.Fatalf("HA status bundle fields = %v", got)
	}

	// A node that never wrote or replayed a bundle carries none of them.
	isolateHAStandbyBundle(t)
	rec = httptest.NewRecorder()
	apiClusterHA(rec, viewerReqM(http.MethodGet, "/api/cluster/ha"))
	if strings.Contains(rec.Body.String(), "standby_bundle") {
		t.Fatalf("a node without a bundle reports bundle fields: %s", rec.Body.String())
	}
}

// The behavioural tests call replayHAStandbyBundle directly, so the boot
// wiring is pinned structurally: the standby boot replays the bundle before
// it starts syncing (StartAsStandbyWithUndo), so the first sync, not the
// replay, is what lands last.
func TestHAStandbyBundle_WallStandbyBootReplaysBeforeSyncing(t *testing.T) {
	body := cpReadSource(t, "cluster_startup.go")
	i := strings.Index(body, "func startHAStandby(")
	if i < 0 {
		t.Fatal("could not locate startHAStandby")
	}
	fn := body[i:]
	if j := strings.Index(fn, "\n}\n"); j > 0 {
		fn = fn[:j]
	}
	replay := strings.Index(fn, "replayHAStandbyBundle()")
	start := strings.Index(fn, "globalHA.StartAsStandbyWithUndo(")
	if replay < 0 || start < 0 || replay > start {
		t.Fatalf("startHAStandby must call replayHAStandbyBundle() before globalHA.StartAsStandbyWithUndo (replay at %d, start at %d)", replay, start)
	}
}

// A missing dataDir is reported, not created: it is most likely an unmounted
// volume, and creating it would put the bundle's secrets on the wrong
// filesystem.
func TestHAStandbyBundle_MissingDataDirIsNotCreated(t *testing.T) {
	withHAStandbyDataDir(t)
	dataDir = filepath.Join(dataDir, "unmounted")
	persistHAStandbyBundle(&HAStateBundle{Version: 5, Config: ConfigSnapshot{Version: 5}})
	if _, err := os.Stat(dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("persist created the missing dataDir (stat err %v)", err)
	}
	if st := haStandbyBundleStatusNow(); st.Durable || st.SaveError == "" {
		t.Fatalf("status = %+v, want a reported failure", st)
	}
}

// Codex P2 (#2219): the session signing key is never written to the bundle
// file, with or without CULVERT_SESSION_SECRET (which operators set to keep
// the key off disk); .session_secret is its only at-rest owner.
func TestHAStandbyBundle_SessionKeyIsNeverWritten(t *testing.T) {
	for _, env := range []string{"", strings.Repeat("ab", 32)} {
		t.Run(fmt.Sprintf("env_set=%v", env != ""), func(t *testing.T) {
			withSessionSecretState(t)
			t.Setenv("CULVERT_SESSION_SECRET", env)
			isolateHAStandbyBundle(t)
			keyHex := strings.Repeat("c7", 32)
			b := &HAStateBundle{Version: 31, Config: ConfigSnapshot{Version: 31, RateLimitRPM: 31, SessionHMAC: keyHex}}
			persistHAStandbyBundle(b)
			raw, err := os.ReadFile(haStandbyBundlePath())
			if err != nil {
				t.Fatalf("bundle not written: %v", err)
			}
			if strings.Contains(string(raw), keyHex) || strings.Contains(string(raw), "session_hmac") {
				t.Fatalf("the bundle file carries the session signing key: %s", raw)
			}
			if readHAStandbyBundleRecord(t).Config.RateLimitRPM != 31 {
				t.Fatal("positive control: the rest of the config was not written")
			}
			if b.Config.SessionHMAC != keyHex {
				t.Fatal("persisting cleared the key on the caller's bundle")
			}
		})
	}
}

// Codex P1 (#2219): replay never rolls back the separately durable session
// key. The leader rotated to key B: .session_secret holds B while the bundle
// file (an older write, or a hand-made one) names key A. After replay the
// node still signs with B and the file still holds B.
func TestHAStandbyBundle_ReplayKeepsTheDurableSessionKey(t *testing.T) {
	durIsolateCommon(t)
	withSessionSecretState(t)
	isolateHAStandbyBundle(t)
	resetReplicatedLeaderVersion(t)
	origCS := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = origCS })

	keyA, keyB := bytes.Repeat([]byte{0xa1}, 32), bytes.Repeat([]byte{0xb2}, 32)
	if err := persistSessionSecret(keyB); err != nil {
		t.Fatal(err)
	}
	session.SetSigningKey(keyB) // what boot resolved from .session_secret
	writeHAStandbyBundleFile(t, fmt.Sprintf(`{"format":1,"version":77,"config":{"version":77,"rate_limit_rpm":4377,"session_hmac":%q}}`,
		hex.EncodeToString(keyA)))

	replayHAStandbyBundle()
	if st := haStandbyBundleStatusNow(); st.Replay != "replayed" || rl.Limit() != 4377 {
		t.Fatalf("positive control: replay = %+v, rpm %d", st, rl.Limit())
	}
	if !bytes.Equal(session.SigningKey(), keyB) {
		t.Fatal("replay installed the bundle's session key over the durable rotation")
	}
	onDisk, err := readPersistedSessionSecret(sessionSecretPath())
	if err != nil || !bytes.Equal(onDisk, keyB) {
		t.Fatalf("replay rewrote .session_secret (err %v)", err)
	}
	if globalConfigStore.Get().SessionHMAC != "" {
		t.Fatal("the seeded snapshot carries the bundle's session key")
	}
}
