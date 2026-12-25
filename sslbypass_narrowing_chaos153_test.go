package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CHAOS-153 — ssl_bypass_patterns is the one configured list in this product
// whose entries turn inspection OFF: a match relays the CONNECT without
// decryption, so DLP, ClamAV, YARA, CDR and DPI never see the bytes
// (proxy.go, sslBypass.Matches). Every other host-scale list is an ENFORCING
// list, where a lost entry means MORE inspection; the register has swept those
// for the permissive-read shape (CHAOS-147, CHAOS-152). The dangerous
// direction for THIS list is the inverse and had no coverage at all: a bypass
// set that fails to NARROW.
//
// internal/sslbypass is not at fault. set() is strictly all-or-nothing —
// compileAll compiles every pattern before installLocked touches the live
// list — and Load is fatal at startup on a bad pattern. These tests pin the
// three CALLERS that break that contract, each in the permissive direction.

// isolateSSLBypassForChaos153 swaps in a fresh matcher and restores the
// original pointer. setupProxyTest resets state at test START only, so a test
// that mutates this global registers its own restoration (conventions.md,
// "Go code and test hygiene").
func isolateSSLBypassForChaos153(t *testing.T) {
	t.Helper()
	orig := sslBypass
	sslBypass = &SSLBypassMatcher{}
	t.Cleanup(func() { sslBypass = orig })
}

// badBypassPattern is a "~"-prefixed regex that regexp.Compile refuses. It is
// the ONLY way compilePattern can fail (a glob pattern always compiles), so it
// is the exact input every door below has to survive.
const badBypassPattern = `~^(unclosed`

// DOOR 1 — the admin API, reachable in one request with no fault injected.
//
// apiSSLBypass installs a batch one pattern at a time with sslBypass.Add(p)
// and returns 400 the moment pattern k fails to compile. Patterns 1..k-1 are
// already LIVE bypasses, and the return precedes SaveErr, auditEvent,
// saveConfigVersion and publishClusterSettingChange — so the gateway exempts
// hosts from decryption with no audit entry, no config version, no persisted
// record and no cluster publication, while the operator was told the request
// was rejected.
func TestChaos153_RefusedBypassBatchLeavesNoLivePattern(t *testing.T) {
	setupProxyTest(t)
	isolateSSLBypassForChaos153(t)

	w := httptest.NewRecorder()
	r := adminCtx(jsonReq(http.MethodPost, "/api/ssl-bypass", map[string]any{
		"patterns": []string{"chaos153-leaked.example.com", badBypassPattern},
	}))
	apiSSLBypass(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("a batch carrying an uncompilable pattern must be refused: got %d, want 400", w.Code)
	}
	// The operator was told 400. Nothing from that batch may be enforcing.
	if got := sslBypass.List(); slices.Contains(got, "chaos153-leaked.example.com") {
		t.Errorf("REFUSED batch left a LIVE decryption bypass: %q is in the matcher after a 400 (patterns=%v)", "chaos153-leaked.example.com", got)
	}
	// The harm is not only the entry: it is an entry nothing can see. A live
	// bypass with no audit record is a decryption exemption absent from the
	// compliance trail.
	if sslBypass.Matches("chaos153-leaked.example.com") {
		t.Errorf("REFUSED batch left %q matching: CONNECTs to it are relayed undecrypted", "chaos153-leaked.example.com")
	}
}

// Negative control for door 1: an all-valid batch must still apply in full.
// A fix that refuses every batch would pass the test above and break the
// feature.
func TestChaos153_ValidBypassBatchStillApplies(t *testing.T) {
	setupProxyTest(t)
	isolateSSLBypassForChaos153(t)

	w := httptest.NewRecorder()
	r := adminCtx(jsonReq(http.MethodPost, "/api/ssl-bypass", map[string]any{
		"patterns": []string{"chaos153-ok-a.example.com", "~^chaos153-ok-b\\.example\\.com$"},
	}))
	apiSSLBypass(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("an all-valid batch must apply: got %d (%s)", w.Code, strings.TrimSpace(w.Body.String()))
	}
	for _, want := range []string{"chaos153-ok-a.example.com", "~^chaos153-ok-b\\.example\\.com$"} {
		if !slices.Contains(sslBypass.List(), want) {
			t.Errorf("valid pattern %q was not installed (patterns=%v)", want, sslBypass.List())
		}
	}
	if !sslBypass.Matches("chaos153-ok-b.example.com") {
		t.Error("valid regex pattern was installed but does not match")
	}
}

// DOOR 2 — the cluster snapshot apply.
//
// ssl_bypass_patterns is the only host-scale weakening slice with NO pre-apply
// validation: validateSnapshotStructure counts it toward the aggregate cap and
// nothing else, so compilability is first tested at apply, where SetFromPeer's
// failure is logged and THE REST OF THE SNAPSHOT STILL LANDS. A leader
// narrowing its bypass list therefore leaves every data plane on its older,
// WIDER list while that same snapshot's policy rules, blocklist and taxonomy
// apply — the fleet enforcing new policy against stale exemptions.
//
// The doctrine is written twice in that same function for the neighbours:
// category_overrides rejects "the WHOLE snapshot — never a partial apply", and
// url_categories was moved there because slice-level rejection "applied
// MIXED … the exact torn state a whole-snapshot contract exists to prevent".
func TestChaos153_SnapshotWithUncompilableBypassPatternIsRefusedWhole(t *testing.T) {
	snap := ConfigSnapshot{SSLBypassPatterns: []string{"fine.example.com", badBypassPattern}}
	err := validateSnapshotStructure(snap)
	if err == nil {
		t.Fatal("validateSnapshotStructure accepted a snapshot whose ssl_bypass_patterns cannot compile: " +
			"the slice is rejected only at apply, where the rest of the snapshot still lands and the data " +
			"plane keeps its older, WIDER bypass list")
	}
	if !strings.Contains(err.Error(), "ssl_bypass_patterns") {
		t.Errorf("rejection must name the offending slice so an operator can act: %v", err)
	}
}

// Negative control for door 2: a valid bypass list must not be rejected.
func TestChaos153_SnapshotWithValidBypassPatternsIsAccepted(t *testing.T) {
	snap := ConfigSnapshot{SSLBypassPatterns: []string{"fine.example.com", `~^ok\.example\.com$`}}
	if err := validateSnapshotStructure(snap); err != nil {
		t.Fatalf("a valid bypass list must pass structural validation: %v", err)
	}
	// An absent list is "the leader proved nothing" (CLU-010) and must stay
	// acceptable — validating it as empty would turn absent into a clear.
	if err := validateSnapshotStructure(ConfigSnapshot{}); err != nil {
		t.Fatalf("an absent ssl_bypass_patterns must stay acceptable: %v", err)
	}
}

// DOOR 3 — config-version rollback.
//
// applyScanStoresFromBackup does `_ = sslBypass.Set(b.SSLBypass)` and then runs
// sslBypass.Save() UNCONDITIONALLY: a restore whose patterns will not compile
// leaves the pre-rollback list live AND writes it back to disk as the
// rolled-back state, with no log line, while the rollback reports success.
//
// The DPI block three lines below handles precisely this case correctly and
// says why: "otherwise a bad-pattern snapshot would leave patterns at the old
// runtime value while bypass hosts were already replaced, a silent mixed state
// matching neither the snapshot nor the prior state".
func TestChaos153_RollbackThatCannotRestoreTheBypassListDoesNotPersistTheStaleOne(t *testing.T) {
	setupProxyTest(t)
	isolateSSLBypassForChaos153(t)
	snapshotDPIScanner(t) // the restore also replaces the DPI patterns and saves them

	path := filepath.Join(t.TempDir(), "ssl_bypass.json")
	if err := sslBypass.Load(path); err != nil { // missing file: empty list, path bound
		t.Fatalf("bind path: %v", err)
	}
	// The node is live with a WIDE exemption.
	if err := sslBypass.Set([]string{"chaos153-wide.example.com"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Put a distinguishable list on disk so an unconditional Save is visible.
	if err := os.WriteFile(path, []byte(`["chaos153-disk-marker.example.com"]`), 0o600); err != nil {
		t.Fatalf("seed disk: %v", err)
	}

	// The operator rolls back to a version whose bypass list this build cannot
	// compile (a corrupted or hand-edited config-version payload, or a
	// mixed-version fleet — "configuration corruption" and "configuration
	// rollback" are both in this register's simulate list).
	applyScanStoresFromBackup(&configBackup{SSLBypass: []string{badBypassPattern}}, localAuthority{})

	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(onDisk), "chaos153-disk-marker.example.com") {
		t.Errorf("a rollback that could NOT restore ssl_bypass_patterns wrote the pre-rollback list to disk "+
			"as the rolled-back state (Save() runs unconditionally after a discarded Set error); on-disk now: %s", onDisk)
	}
	if strings.Contains(string(onDisk), "chaos153-wide.example.com") {
		t.Errorf("the stale WIDE exemption was persisted as the rolled-back state; on-disk now: %s", onDisk)
	}
	// The live list is correctly left alone either way — set() is
	// all-or-nothing. The defect is the persist and the silence, not the
	// in-memory state.
	if !slices.Contains(sslBypass.List(), "chaos153-wide.example.com") {
		t.Errorf("unexpected: the live list changed on a refused restore (patterns=%v)", sslBypass.List())
	}
}

// Negative control for door 3: a restorable list still restores and persists.
func TestChaos153_RollbackRestoresAValidBypassList(t *testing.T) {
	setupProxyTest(t)
	isolateSSLBypassForChaos153(t)
	snapshotDPIScanner(t) // the restore also replaces the DPI patterns and saves them

	path := filepath.Join(t.TempDir(), "ssl_bypass.json")
	if err := sslBypass.Load(path); err != nil {
		t.Fatalf("bind path: %v", err)
	}
	if err := sslBypass.Set([]string{"chaos153-wide.example.com"}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	applyScanStoresFromBackup(&configBackup{SSLBypass: []string{"chaos153-narrow.example.com"}}, localAuthority{})

	if got := sslBypass.List(); !slices.Contains(got, "chaos153-narrow.example.com") ||
		slices.Contains(got, "chaos153-wide.example.com") {
		t.Errorf("rollback did not replace the bypass list: %v", got)
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(onDisk), "chaos153-narrow.example.com") {
		t.Errorf("a successful restore must still persist: on-disk %s", onDisk)
	}
}
