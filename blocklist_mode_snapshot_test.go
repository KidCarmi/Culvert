package main

// blocklist_mode_snapshot_test.go — the blocklist mode ("block" | "allow")
// travels CP→DP with the host list it gives meaning to (management-surface
// finding F13). Without it a control plane in allow mode publishes its
// allow-list as ConfigSnapshot.BlockedHosts and every data plane (default
// block mode) installs it as a BLOCK list: the allowed hosts are blocked and
// every other destination is allowed — a fail-open policy inversion.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// TestBlocklistModeSnapshot_DataPlaneAdoptsControlPlaneAllowMode is the
// failing-first reproduction (audit T0 D1): the real CP capture applied by the
// real DP blocklist step must leave the DP enforcing what the CP enforces.
func TestBlocklistModeSnapshot_DataPlaneAdoptsControlPlaneAllowMode(t *testing.T) {
	origBL := bl
	t.Cleanup(func() { bl = origBL })

	// Control plane: allowlist mode, one allowed destination.
	cp := blocklist.New()
	cp.SetMode("allow")
	cp.Add("allowed.example")
	bl = cp
	if cp.IsBlocked("allowed.example") || !cp.IsBlocked("evil.example") {
		t.Fatal("control: CP allow mode must allow only allowed.example")
	}
	snap := CurrentConfigSnapshot() // the real CP capture

	// Data plane: a freshly enrolled node (no .mode sidecar ⇒ block mode)
	// applies the snapshot's blocklist slice exactly as applyConfigSnapshot does.
	dp := blocklist.New()
	bl = dp
	applySnapshotBlocklist(snap)

	if !bl.IsBlocked("evil.example") {
		t.Errorf("DP ALLOWS evil.example, which the CP (allow mode) blocks: DP mode=%q, CP mode=%q — "+
			"the snapshot carries the list but not the mode that gives it meaning", bl.Mode(), cp.Mode())
	}
	if bl.IsBlocked("allowed.example") {
		t.Errorf("DP BLOCKS allowed.example, the one host the CP allow-list permits (policy inverted)")
	}
}

// bmsSwapBL installs a fresh blocklist as the package global for the test and
// restores the original at cleanup.
func bmsSwapBL(t *testing.T, s *blocklist.Store) {
	t.Helper()
	orig := bl
	bl = s
	t.Cleanup(func() { bl = orig })
}

// bmsDataPlane returns a data-plane blocklist persisting under a temp dir,
// already in mode, installed as the global. Returns its path.
func bmsDataPlane(t *testing.T, mode string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	dp := blocklist.New()
	if err := dp.Load(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("load: %v", err)
	}
	if err := dp.SetModeErr(mode); err != nil {
		t.Fatalf("seed mode: %v", err)
	}
	bmsSwapBL(t, dp)
	return path
}

// The wire field is an optional presence field: a snapshot without a mode
// carries no key, and a current CP always sends it.
func TestBlocklistModeSnapshot_WireFieldIsOptional(t *testing.T) {
	f, ok := reflect.TypeOf(ConfigSnapshot{}).FieldByName("BlocklistMode")
	if !ok || f.Tag.Get("json") != "blocklist_mode,omitempty" {
		t.Fatalf("ConfigSnapshot.BlocklistMode tag = %q, want \"blocklist_mode,omitempty\"", f.Tag.Get("json"))
	}
	raw, err := json.Marshal(ConfigSnapshot{Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "blocklist_mode") {
		t.Errorf("a snapshot without a mode put the key on the wire: %s", raw)
	}
	bmsSwapBL(t, blocklist.New())
	bl.SetMode("block")
	if got := CurrentConfigSnapshot().BlocklistMode; got != "block" {
		t.Errorf("the CP capture sends mode %q for a block-mode list, want \"block\"", got)
	}
}

// A snapshot from an older CP carries no mode: the DP installs the list and
// keeps the mode it runs (and its sidecar), exactly as before the field.
func TestBlocklistModeSnapshot_OlderControlPlaneKeepsDataPlaneMode(t *testing.T) {
	path := bmsDataPlane(t, "allow")
	var old ConfigSnapshot // decoded from an older CP's JSON: no blocklist_mode key
	if err := json.Unmarshal([]byte(`{"version":3,"blocked_hosts":["kept.example"]}`), &old); err != nil {
		t.Fatal(err)
	}
	applySnapshotBlocklist(old)
	if bl.Mode() != "allow" {
		t.Fatalf("an older CP's snapshot (no mode) changed the DP mode to %q, want it kept (\"allow\")", bl.Mode())
	}
	if bl.IsBlocked("kept.example") || !bl.IsBlocked("other.example") {
		t.Errorf("the list was not installed under the kept allow mode")
	}
	if got := bmsSidecar(t, path); got != "allow" {
		t.Errorf("the .mode sidecar holds %q after an older CP's snapshot, want \"allow\"", got)
	}
}

// An unrecognized mode is ignored: the DP keeps its mode, still installs the
// list, and says so in the log (sanitized).
func TestBlocklistModeSnapshot_InvalidModeIsIgnored(t *testing.T) {
	bmsDataPlane(t, "block")
	logged := captureLogger(t, func() {
		applySnapshotBlocklist(ConfigSnapshot{Version: 4, BlockedHosts: []string{"listed.example"}, BlocklistMode: "ALLOW\nforged"})
	})
	if bl.Mode() != "block" {
		t.Fatalf("an invalid snapshot mode changed the DP mode to %q, want it kept (\"block\")", bl.Mode())
	}
	if !bl.IsBlocked("listed.example") || bl.IsBlocked("other.example") {
		t.Errorf("the list was not installed under the kept block mode")
	}
	if !strings.Contains(logged, "unrecognized blocklist mode") {
		t.Errorf("the ignored mode was not logged: %q", logged)
	}
	if strings.Contains(logged, "ALLOW\nforged") {
		t.Errorf("the untrusted mode reached the log unsanitized: %q", logged)
	}
}

// The adopted mode is persisted the way the node persists its own mode (the
// .mode sidecar), so a restart before the next snapshot keeps it; the
// last-good snapshot a restarting DP replays carries it too.
func TestBlocklistModeSnapshot_AdoptedModeSurvivesRestart(t *testing.T) {
	withDPLastGoodConfigTestGlobals(t)
	path := bmsDataPlane(t, "block")
	snap := ConfigSnapshot{Version: 9, BlockedHosts: []string{"allowed.example"}, BlocklistMode: "allow"}
	applySnapshotBlocklist(snap)
	persistDPLastGoodConfigSnapshot(snap)

	// Restart: a fresh store loads the same files.
	restarted := blocklist.New()
	if err := restarted.Load(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if restarted.Mode() != "allow" {
		t.Fatalf("after a restart the DP runs mode %q, want the adopted \"allow\"", restarted.Mode())
	}
	if restarted.IsBlocked("allowed.example") || !restarted.IsBlocked("evil.example") {
		t.Errorf("after a restart the DP does not enforce the adopted allow-list")
	}

	// The last-good replay: a node whose sidecar is gone still re-adopts it.
	lastGood, err := loadDPLastGoodConfigSnapshot()
	if err != nil {
		t.Fatalf("load last-good: %v", err)
	}
	if lastGood.BlocklistMode != "allow" {
		t.Fatalf("the last-good snapshot carries mode %q, want \"allow\"", lastGood.BlocklistMode)
	}
	bmsSwapBL(t, blocklist.New())
	applySnapshotBlocklist(lastGood)
	if bl.Mode() != "allow" || bl.IsBlocked("allowed.example") || !bl.IsBlocked("evil.example") {
		t.Errorf("the last-good replay did not re-adopt the allow-list (mode %q)", bl.Mode())
	}
}

// The mode and the list change in one critical section: across block→allow
// and allow→block transitions a host that BOTH states block must never be
// allowed. evil.example is on the block-list and off the allow-list, so a
// reader that saw the new list under the old mode, or the old list under the
// new mode, would allow it.
func TestBlocklistModeSnapshot_TransitionHasNoOpenWindow(t *testing.T) {
	bmsSwapBL(t, blocklist.New())
	blockState := ConfigSnapshot{Version: 1, BlockedHosts: []string{"evil.example"}, BlocklistMode: "block"}
	allowState := ConfigSnapshot{Version: 2, BlockedHosts: []string{"good.example"}, BlocklistMode: "allow"}
	applySnapshotBlocklist(blockState)

	var opened atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !bl.IsBlocked("evil.example") {
					opened.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 300; i++ {
		applySnapshotBlocklist(allowState)
		applySnapshotBlocklist(blockState)
	}
	close(stop)
	wg.Wait()
	if n := opened.Load(); n > 0 {
		t.Errorf("evil.example (blocked in both states) was allowed %d time(s) during mode transitions", n)
	}
}

// The delta path cannot switch the mode atomically, so a delta whose target
// mode differs is declined before any mutation and the full path applies it.
func TestBlocklistModeSnapshot_DeltaDeclinesModeChange(t *testing.T) {
	bindFreshAdmissionOwners(t) // the snapshot apply path mutates ipf and rl in place (RISK-030)
	bmsDataPlane(t, "block")
	bl.ReplaceFeedEntries([]string{"evil.example"})
	fp0 := bl.SyncedFingerprint()
	target := []string{"good.example"}
	chain := []blocklistDelta{{Added: target, Removed: []string{"evil.example"}}}
	remainder := ConfigSnapshot{Version: 5, BlocklistMode: "allow"}

	err := applyBlocklistDeltaSnapshot(remainder, chain, blocklistSyncedFingerprint(target))
	if !errors.Is(err, errBlocklistModeNeedsFullSync) {
		t.Fatalf("a mode-changing delta returned %v, want errBlocklistModeNeedsFullSync", err)
	}
	if bl.Mode() != "block" || bl.SyncedFingerprint() != fp0 || !bl.IsBlocked("evil.example") {
		t.Errorf("the declined delta mutated the blocklist (mode %q)", bl.Mode())
	}
}

// bmsPost drives POST /api/blocklist/mode as an operator.
func bmsPost(t *testing.T, mode string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{"mode": mode})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/blocklist/mode", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r = withRole(r, RoleOperator)
	w := httptest.NewRecorder()
	apiBlocklistMode(w, r)
	return w
}

// On a managed data plane the control plane owns the mode: the local door is
// refused with the established 409 before anything changes.
func TestBlocklistModeSnapshot_ManagedDataPlaneRefusesLocalChange(t *testing.T) {
	path := bmsDataPlane(t, "block")
	ppSetRole(t, "data-plane")
	w := bmsPost(t, "allow")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "control-plane managed") {
		t.Fatalf("managed DP POST /api/blocklist/mode answered %d %q, want 409 control-plane managed", w.Code, w.Body.String())
	}
	if bl.Mode() != "block" {
		t.Errorf("the refused change still set the mode to %q", bl.Mode())
	}
	if got := bmsSidecar(t, path); got != "block" {
		t.Errorf("the refused change still wrote the sidecar: %q", got)
	}
}

// A standalone gateway keeps its local door: the change applies and persists,
// and nothing is published (it distributes no configuration).
func TestBlocklistModeSnapshot_StandaloneNodeChangesMode(t *testing.T) {
	path := bmsDataPlane(t, "block")
	snapshotConfigVersionsDir(t)
	t.Cleanup(audit.SwapRingForTest())
	ppSetRole(t, "standalone")
	v0 := globalConfigStore.Version()
	w := bmsPost(t, "allow")
	if w.Code != http.StatusOK {
		t.Fatalf("standalone POST /api/blocklist/mode answered %d %q, want 200", w.Code, w.Body.String())
	}
	if bl.Mode() != "allow" || bmsSidecar(t, path) != "allow" {
		t.Errorf("standalone mode change not applied and persisted (mode %q)", bl.Mode())
	}
	if globalConfigStore.Version() != v0 {
		t.Errorf("a standalone node published a snapshot for a mode change")
	}
}

// The GET is a viewer read with its own handler-level role check: a role no
// part of the binary grants (below viewer) is refused by the handler itself.
func TestBlocklistModeSnapshot_GetRequiresViewer(t *testing.T) {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/blocklist/mode", http.NoBody)
	w := httptest.NewRecorder()
	apiBlocklistMode(w, withRole(r, UIRole("unenrolled")))
	if w.Code != http.StatusForbidden {
		t.Errorf("GET /api/blocklist/mode with an unenrolled role answered %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	apiBlocklistMode(w, withRole(r, RoleViewer))
	if w.Code != http.StatusOK {
		t.Errorf("GET /api/blocklist/mode as viewer answered %d, want 200", w.Code)
	}
}

// bmsSidecar reads the .mode sidecar beside the blocklist at path ("block"
// when there is none, as Load reads it).
func bmsSidecar(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path + ".mode") // #nosec G304 -- test temp file
	if errors.Is(err, fs.ErrNotExist) {
		return "block"
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// bmsVersionedCP answers like a control plane holding serve: "unchanged" to a
// poll (delta or full) that already states serve's version, serve otherwise.
func bmsVersionedCP(serve ConfigSnapshot) func(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return func(_ context.Context, method string, body json.RawMessage) (json.RawMessage, error) {
		var req struct {
			KnownVersion int64 `json:"known_version"`
		}
		_ = json.Unmarshal(body, &req)
		current := req.KnownVersion >= serve.Version
		switch {
		case method == methodGetConfigDelta && current:
			return json.Marshal(getConfigDeltaReply{Mode: "unchanged", TargetVersion: serve.Version})
		case method == methodGetConfigDelta:
			return json.Marshal(getConfigDeltaReply{Mode: "resync", TargetVersion: serve.Version})
		case current:
			return json.Marshal(configUnchangedReply{ConfigUnchanged: true, Version: serve.Version})
		}
		return json.Marshal(serve)
	}
}

// The usual rolling upgrade, control plane first: the upgraded CP publishes
// v5 in allow mode, the still-old DP applies it and writes its last-good
// without the mode it does not know, and is then upgraded. Its restart
// replays that last-good (no mode: it keeps "block") and must not then claim
// v5 as current, or every poll is answered "unchanged" and the node stays
// inverted until some unrelated publish. A last-good without the mode forces
// one full fetch; one that carries it seeds its version as before.
func TestBlocklistModeSnapshot_UpgradedDataPlaneResyncsLastGoodWithoutMode(t *testing.T) {
	dpProvenanceFixture(t)
	bmsDataPlane(t, "block")
	serve := ConfigSnapshot{Version: 5, BlockedHosts: []string{"allowed.example"}, BlocklistMode: "allow", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}}

	var oldLastGood ConfigSnapshot // what the old DP persisted for v5
	if err := json.Unmarshal([]byte(`{"version":5,"blocked_hosts":["allowed.example"]}`), &oldLastGood); err != nil {
		t.Fatal(err)
	}
	applySnapshotBlocklist(oldLastGood) // the restart's last-good replay
	c := &DataPlaneClient{}
	c.seedAppliedFacts(&oldLastGood)
	c.callForTest = bmsVersionedCP(serve)
	c.fetchAndApply(context.Background())
	if bl.Mode() != "allow" || !bl.IsBlocked("evil.example") || bl.IsBlocked("allowed.example") {
		t.Errorf("upgraded DP still inverted after its first poll: mode=%q evil blocked=%v allowed blocked=%v",
			bl.Mode(), bl.IsBlocked("evil.example"), bl.IsBlocked("allowed.example"))
	}
	if c.lastVersion.Load() != 5 {
		t.Errorf("lastVersion=%d after the resync, want 5", c.lastVersion.Load())
	}

	// Control: a last-good that carries the mode (and, since the exceptions
	// became control-plane owned, the exceptions) seeds its version, and the
	// restarted node is answered "unchanged" as before.
	current := &DataPlaneClient{}
	current.seedAppliedFacts(&serve)
	if current.lastVersion.Load() != 5 {
		t.Errorf("a last-good carrying the mode seeded version %d, want 5", current.lastVersion.Load())
	}
}

// The client side of the delta decline: a delta that changes the mode is not
// an apply failure. It records no rejection and changes nothing, and the same
// poll cycle fetches the full snapshot, which installs list and mode together.
func TestBlocklistModeSnapshot_ClientFallsBackToFullOnModeDelta(t *testing.T) {
	dpProvenanceFixture(t)
	bindFreshAdmissionOwners(t)
	prevFailing := configSnapshotApplyFailing.Load()
	t.Cleanup(func() { configSnapshotApplyFailing.Store(prevFailing) })
	configSnapshotApplyFailing.Store(false)
	bmsDataPlane(t, "block")
	hosts := []string{"allowed.example"}
	bl.ReplaceFeedEntries(hosts)
	full := ConfigSnapshot{Version: 6, BlockedHosts: hosts, BlocklistMode: "allow"}

	newClient := func(fullErr error) (*DataPlaneClient, *[]string) {
		var methods []string
		c := &DataPlaneClient{}
		c.lastVersion.Store(5)
		c.callForTest = func(_ context.Context, method string, _ json.RawMessage) (json.RawMessage, error) {
			methods = append(methods, method)
			if method == methodGetConfigDelta {
				return json.Marshal(getConfigDeltaReply{
					Mode: "delta", BaseVersion: 5, TargetVersion: 6,
					Deltas:    []blocklistDelta{{}},
					TargetFP:  blocklist.FeedSetFingerprint(hosts),
					Remainder: mustRemainder(t, ConfigSnapshot{Version: 6, BlocklistMode: "allow"}),
				})
			}
			if fullErr != nil {
				return nil, fullErr
			}
			return json.Marshal(full)
		}
		return c, &methods
	}

	// The full fetch fails: the decline alone records no rejection and
	// changes nothing.
	c, _ := newClient(errors.New("control plane unreachable for the full fetch"))
	c.fetchAndApply(context.Background())
	if !lastConfigSnapshotApplyOK() {
		t.Error("a declined mode-changing delta was recorded as a rejected apply")
	}
	if bl.Mode() != "block" || c.lastVersion.Load() != 5 {
		t.Errorf("the declined delta changed state: mode=%q lastVersion=%d", bl.Mode(), c.lastVersion.Load())
	}

	// The full fetch succeeds: one cycle installs the mode.
	c, methods := newClient(nil)
	c.fetchAndApply(context.Background())
	if want := []string{methodGetConfigDelta, methodGetConfig}; !reflect.DeepEqual(*methods, want) {
		t.Errorf("poll cycle called %v, want %v", *methods, want)
	}
	if bl.Mode() != "allow" || c.lastVersion.Load() != 6 || !bl.IsBlocked("evil.example") || bl.IsBlocked("allowed.example") {
		t.Errorf("the full fallback did not install the mode in the same cycle: mode=%q lastVersion=%d", bl.Mode(), c.lastVersion.Load())
	}
}
