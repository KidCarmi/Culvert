package main

// cluster_unproven_empty_writes_test.go — W-RC2b (CLU-010), independent audit
// of the empty-authority signal. A control plane publishes an EMPTY list as an
// authoritative clear ([]) only when the owner's EmptyAuthoritative is true;
// an unproven empty (missing or corrupt file) is sent as absent and data
// planes keep their copy. These tests pin two rules every owner enforces:
//
//   - R1 (memory): a list's authority is asserted only by a CHANGE to that
//     list. A bulk write that installs an empty list over an empty list (a
//     config-version rollback, an import, a host/port-only PAC save, a no-op
//     delete) keeps the current authority. Authority is per list: the PAC
//     profiles and pools share one file but not one flag.
//   - R2 (disk): a file write never records an unproven empty list as a
//     parsed one, so the next restart cannot load it as authoritative.
//
// The positive controls pin the other direction: a deliberate clear of a
// non-empty list still publishes [] and survives a restart as authoritative.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/catgroup"
	"github.com/KidCarmi/Culvert/internal/catoverride"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/pac"
	"github.com/KidCarmi/Culvert/internal/rewrite"
	"github.com/KidCarmi/Culvert/internal/scanner"
)

// cuwOps drives one owner that came up as an unproven empty.
type cuwOps struct {
	setEmpty func() // a bulk write of an empty list
	setOne   func() // a bulk write of one entry
	save     func() // the owner's durable write (a no-op where the setter persists)
	auth     func() bool
}

// cuwOwner builds one owner from a missing file at path.
type cuwOwner struct {
	wire  string
	fresh func(t *testing.T, path string) cuwOps
}

func cuwOwners() []cuwOwner {
	return []cuwOwner{
		// CHAOS-147. setEmpty is ClearAll, the step a replace-mode import
		// takes before installing an archive's blocklist: over an already
		// empty, unproven store it must assert nothing (R1), and the save it
		// is followed by must not leave a file a restart reads as parsed (R2).
		{"blocked_hosts", func(t *testing.T, p string) cuwOps {
			b := blocklist.New()
			ccpMust(t, func() error {
				err := b.Load(p)
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}())
			return cuwOps{
				setEmpty: b.ClearAll,
				setOne:   func() { b.AddManual("cuw.example") },
				save:     b.Save,
				auth:     b.ContentsAuthoritative,
			}
		}},
		{"policy_rules", func(t *testing.T, p string) cuwOps {
			s := &PolicyStore{}
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne:   func() { s.ReplaceAll([]PolicyRule{{Name: "cuw", Action: ActionAllow, DestFQDN: "*"}}) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"ssl_bypass_patterns", func(t *testing.T, p string) cuwOps {
			s := &SSLBypassMatcher{}
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { ccpMust(t, s.Set(nil)) },
				setOne:   func() { ccpMust(t, s.Set([]string{"cuw.example"})) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"url_categories", func(t *testing.T, p string) cuwOps {
			s := newCategoryStore(nil)
			s.SetPathForTest(p) // Load on a missing file seeds defaults; this store is empty
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne:   func() { s.ReplaceAll([]CategoryEntry{{Name: "cuw", Hosts: []string{"cuw.example"}}}) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"file_profiles", func(t *testing.T, p string) cuwOps {
			s := &FileProfileStore{}
			s.SetPath(p) // Load on a missing file seeds the built-ins; this store is empty
			return cuwOps{
				setEmpty: func() { ccpMust(t, s.ReplaceAll(nil)) },
				setOne: func() {
					ccpMust(t, s.ReplaceAll([]FileExtProfile{{ID: "cuw", Name: "cuw", Extensions: []string{".cuw"}}}))
				},
				save: func() { ccpMust(t, s.Save()) },
				auth: s.EmptyAuthoritative,
			}
		}},
		{"dpi_patterns", func(t *testing.T, p string) cuwOps {
			s := scanner.New(1 << 20)
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { ccpMust(t, s.Set(nil)) },
				setOne:   func() { ccpMust(t, s.Set([]string{"cuw-[0-9]+"})) },
				save:     func() { ccpMust(t, s.Save()) },
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"dpi_bypass_hosts", func(t *testing.T, p string) cuwOps {
			s := scanner.New(1 << 20)
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { s.SetBypassHosts(nil) },
				setOne:   func() { s.SetBypassHosts([]string{"cuw.example"}) },
				save:     func() { ccpMust(t, s.Save()) },
				auth: func() bool {
					_, auth := s.BypassHostsForPublish()
					return auth
				},
			}
		}},
		{"bandwidth_policies", func(t *testing.T, p string) cuwOps {
			s := NewBandwidthManager(p)
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne: func() {
					s.ReplaceAll([]BandwidthPolicy{{Name: "cuw", MaxBytesPerSec: 1 << 20, LabelSelector: map[string]string{"site": "a"}}})
				},
				save: s.Save,
				auth: s.EmptyAuthoritative,
			}
		}},
		{"node_groups", func(t *testing.T, p string) cuwOps {
			s := NewNodeGroupStore(p)
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne:   func() { s.ReplaceAll([]NodeGroup{{Name: "cuw", LabelSelector: map[string]string{"site": "a"}}}) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"category_groups", func(t *testing.T, p string) cuwOps {
			s := catgroup.New()
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne:   func() { s.ReplaceAll([]catgroup.Group{{Name: "cuw", Categories: []string{"news"}}}) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"decryption_profiles", func(t *testing.T, p string) cuwOps {
			s := decryptprofile.New()
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { s.ReplaceAll(nil) },
				setOne:   func() { s.ReplaceAll([]DecryptionProfile{{Name: "cuw"}}) },
				save:     s.Save,
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"pac_exclusions", func(t *testing.T, p string) cuwOps {
			s := &pac.Store{}
			ccpMust(t, s.Load(p))
			return cuwOps{
				// The empty write is the host/port-only save (F7/F4 shape).
				setEmpty: func() { ccpMust(t, s.Set(pac.Config{ProxyHost: "proxy.example", ProxyPort: 3128})) },
				setOne:   func() { ccpMust(t, s.Set(pac.Config{Exclusions: []string{"intranet.example"}})) },
				save:     func() {},
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"category_overrides", func(t *testing.T, p string) cuwOps {
			s := catoverride.New()
			ccpMust(t, s.Load(p))
			return cuwOps{
				setEmpty: func() { ccpMust(t, s.ReplaceAll(CategoryOverrides{})) },
				setOne:   func() { ccpMust(t, s.ReplaceAll(CategoryOverrides{Tombstones: []string{"cuw.example"}})) },
				save:     func() { ccpMust(t, s.Save()) },
				auth:     s.EmptyAuthoritative,
			}
		}},
		{"file_block_extensions", func(t *testing.T, p string) cuwOps {
			s := fileblock.NewBlocker()
			s.SetPath(p)
			return cuwOps{
				setEmpty: func() {
					s.ReplaceAll(nil)
					s.Remove(".absent") // a no-op delete is not a change either
				},
				setOne: func() { s.ReplaceAll([]string{".cuw"}) },
				save:   func() {},
				auth:   s.EmptyAuthoritative,
			}
		}},
	}
}

// cuwReload models a restart: a fresh owner loads path the way start-up does.
func cuwReload(t *testing.T, wire, path string) (n int, auth bool) {
	t.Helper()
	for _, o := range cupOwners() {
		if o.wire == wire {
			return o.load(path)
		}
	}
	t.Fatalf("no load-outcome owner for %s", wire)
	return 0, false
}

// TestClusterUnprovenEmpty_EmptyOverEmptyKeepsAuthority is the per-owner
// audit of R1 and R2: an owner that came up as an unproven empty (missing
// file) and then takes an empty bulk write and a save is still an unproven
// empty, in memory and after a restart.
func TestClusterUnprovenEmpty_EmptyOverEmptyKeepsAuthority(t *testing.T) {
	for _, o := range cuwOwners() {
		t.Run(o.wire, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing.json")
			ops := o.fresh(t, path)
			if ops.auth() {
				t.Fatal("control: a store loaded from a missing file is an authoritative empty")
			}
			ops.setEmpty()
			ops.save()
			if ops.auth() {
				t.Errorf("R1: writing an empty list over an unproven empty %s made it authoritative", o.wire)
			}
			if n, auth := cuwReload(t, o.wire, path); n == 0 && auth {
				t.Errorf("R2: after the write a restart loads %s as a parsed, authoritative empty list", o.wire)
			}
		})
	}
	t.Run("rewrite_rules", func(t *testing.T) {
		rw := rewrite.NewRewriter()
		rw.SetRules(nil)
		if rw.EmptyAuthoritative() {
			t.Error("R1: installing an empty rule set over an unproven empty one made it authoritative")
		}
	})
}

// TestClusterUnprovenEmpty_DeliberateClearStaysAuthoritative is the positive
// control: clearing a list that held an entry is a change, so the empty list
// is authoritative in memory and a restart loads it as one.
func TestClusterUnprovenEmpty_DeliberateClearStaysAuthoritative(t *testing.T) {
	for _, o := range cuwOwners() {
		t.Run(o.wire, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing.json")
			ops := o.fresh(t, path)
			ops.setOne()
			ops.save()
			ops.setEmpty()
			ops.save()
			if !ops.auth() {
				t.Errorf("clearing the last %s entry left the empty list unproven: the clear would never reach data planes", o.wire)
			}
			if n, auth := cuwReload(t, o.wire, path); n != 0 || !auth {
				t.Errorf("after a deliberate clear a restart loads %s with %d entries, authoritative=%v; want an authoritative empty list", o.wire, n, auth)
			}
		})
	}
	t.Run("rewrite_rules", func(t *testing.T) {
		rw := rewrite.NewRewriter()
		rw.Add(RewriteRule{Host: "cuw.example", ReqSet: map[string]string{"X-Cuw": "1"}})
		rw.SetRules(nil)
		if !rw.EmptyAuthoritative() {
			t.Error("clearing the last rewrite rule left the empty rule set unproven")
		}
	})
}

// cuwUnprovenWire lists the WireWipeCapable fields cuwIsolateUnproven leaves
// as unproven empties (URL categories and file profiles seed defaults).
var cuwUnprovenWire = []string{
	"policy_rules", "ssl_bypass_patterns", "dpi_patterns", "dpi_bypass_hosts", "rewrite_rules", "file_block_extensions",
	"category_groups", "decryption_profiles", "category_overrides", "pac_exclusions", "pac_profiles", "pac_pools",
}

// cuwIsolateUnproven gives each list in cuwUnprovenWire except the policy
// rules a fresh owner that loaded a missing file under dir: the state of a
// control plane that restarted and restored none of them.
func cuwIsolateUnproven(t *testing.T, dir string) {
	t.Helper()
	origDPI, origRW := dpiScanner, rewriter
	origCG, origDP, origOV := globalCategoryGroups, globalDecryptionProfiles, globalCategoryOverrides
	origCfg, origProf := pacStore.Snapshot(), pacProfiles.Snapshot()
	t.Cleanup(func() {
		adminSettingsSaveWG.Wait() // no detached save may read a global after it is restored
		dpiScanner, rewriter = origDPI, origRW
		globalCategoryGroups, globalDecryptionProfiles, globalCategoryOverrides = origCG, origDP, origOV
		pacStore.Restore(origCfg)
		pacProfiles.Restore(origProf)
	})
	at := func(name string) string { return filepath.Join(dir, name) }
	dpiScanner = scanner.New(1 << 20)
	ccpMust(t, dpiScanner.Load(at("content_scan.json")))
	rewriter = rewrite.NewRewriter()
	sslBypass = &SSLBypassMatcher{} // cspIsolateSettingStores restores the original
	ccpMust(t, sslBypass.Load(at("ssl_bypass.json")))
	fileBlocker = fileblock.NewBlocker() // cspIsolateSettingStores restores the original
	fileBlocker.SetPath(at("fileblock.json"))
	globalCategoryGroups = catgroup.New()
	ccpMust(t, globalCategoryGroups.Load(at("category_groups.json")))
	globalDecryptionProfiles = decryptprofile.New()
	ccpMust(t, globalDecryptionProfiles.Load(at("decryption_profiles.json")))
	globalCategoryOverrides = catoverride.New()
	ccpMust(t, globalCategoryOverrides.Load(at("category_overrides.json")))
	pacStore.Restore(pac.State{})
	ccpMust(t, pacStore.Load(at("pac_config.json")))
	pacProfiles.Restore(pac.ProfileState{})
	ccpMust(t, pacProfiles.Load(at("pac_profiles.json")))
}

// cuwServedRaw is the snapshot an enrolled data plane is served, by field.
func cuwServedRaw(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	cached, err := gcMarshalCache.serve(globalClusterCA.CACertFingerprint())
	if err != nil {
		t.Fatalf("enrolled marshal cache: %v", err)
	}
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(cached, &m))
	return m
}

func cuwPresent(m map[string]json.RawMessage, key string) bool {
	v, ok := m[key]
	return ok && string(v) != "null"
}

// cuwUnprovenPolicyStore installs a policy store that restored nothing from
// path (missing file) and restores the original at cleanup.
func cuwUnprovenPolicyStore(t *testing.T, path string) {
	t.Helper()
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	s := &PolicyStore{}
	ccpMust(t, s.Load(path))
	policyStore = s
}

// TestClusterUnprovenEmpty_RollbackDoesNotProveUnrestoredLists (F1): the
// control plane restarts with its policy file gone and every other list
// unrestored; a config version is captured, and the operator rolls back to it
// (to undo something unrelated). The rollback re-sets every list from the
// version, empty over empty. No list may change from absent to [] on the
// wire, the policy file must not become a parsed empty list, and a data plane
// that polls must keep its rules.
func TestClusterUnprovenEmpty_RollbackDoesNotProveUnrestoredLists(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	path := filepath.Join(dir, "policy.json")
	cuwUnprovenPolicyStore(t, path)
	ppCreate(t, "cuw-rollback-rule")
	dp, poll := cspDataPlane(t)
	poll()
	saved := policyStore.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane runs %d rules, want 1", len(saved))
	}

	ccpMust(t, os.Remove(path))
	restarted := &PolicyStore{}
	ccpMust(t, restarted.Load(path))
	policyStore = restarted
	ccpMust(t, publishCurrentConfigSnapshot())
	before := cuwServedRaw(t)
	for _, k := range cuwUnprovenWire {
		if cuwPresent(before, k) {
			t.Fatalf("control: before the rollback the unrestored %s is published as %s", k, before[k])
		}
	}

	saveConfigVersion("cuw", "cuw.baseline")
	target := configVersions.Seq()
	if w := postRollback(t, target); w.Code != http.StatusOK {
		t.Fatalf("rollback to v%d answered %d: %s", target, w.Code, w.Body.String())
	}
	adminSettingsSaveWG.Wait()
	after := cuwServedRaw(t)
	for _, k := range cuwUnprovenWire {
		if cuwPresent(after, k) {
			t.Errorf("rolling back to a version captured over an unrestored empty %s published it as %s: every data plane wipes its copy", k, after[k])
		}
	}
	reloaded := &PolicyStore{}
	ccpMust(t, reloaded.Load(path))
	if reloaded.EmptyAuthoritative() {
		t.Error("after the rollback a restart loads the policy file as a parsed, authoritative empty rulebase")
	}

	policyStore.ReplaceAll(saved) // the separate data plane's own rules
	cupWantDataPlaneKeeps(t, dp, poll, "policy_rules", func() int { return len(policyStore.List()) }, 1)
}

// TestClusterUnprovenEmpty_UnrelatedSettingsSaveDoesNotProveRewriteRules
// (F2): the control plane restarts with no rewrite rules restored, an
// unrelated full settings save runs (any admin door, or the automatic legacy
// LDAP retirement save), and the control plane restarts again. The second
// restart must not load an authoritative empty rule set from that save, and a
// data plane that polls must keep its rewrite rules.
func TestClusterUnprovenEmpty_UnrelatedSettingsSaveDoesNotProveRewriteRules(t *testing.T) {
	cspControlPlane(t)
	settings := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, settings)
	origRW := rewriter
	t.Cleanup(func() {
		adminSettingsSaveWG.Wait()
		rewriter = origRW
	})
	rewriter = rewrite.NewRewriter()
	rewriter.Add(RewriteRule{Host: "cuw.example", ReqSet: map[string]string{"X-Cuw": "1"}})
	ccpMust(t, publishCurrentConfigSnapshot())
	dp, poll := cspDataPlane(t)
	poll()
	saved := rewriter.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane holds %d rewrite rules, want 1", len(saved))
	}

	rewriter = rewrite.NewRewriter() // restart: the settings restored no rewrite rules
	ccpMust(t, SaveAdminSettings())  // an unrelated full settings save
	raw, err := os.ReadFile(settings)
	ccpMust(t, err)
	var s AdminSettings
	ccpMust(t, json.Unmarshal(raw, &s))
	if s.RewriteRulesSaved && len(s.RewriteRules) == 0 {
		t.Error("an unrelated settings save stamped the unrestored empty rewrite rule set as saved")
	}

	rewriter = rewrite.NewRewriter() // second restart
	LoadAdminSettings(settings)
	if rewriter.EmptyAuthoritative() {
		t.Error("the second restart loaded an authoritative empty rewrite rule set from an unrelated save")
	}
	ccpMust(t, publishCurrentConfigSnapshot())
	rewriter.SetRules(saved) // the separate data plane's own rules
	cupWantDataPlaneKeeps(t, dp, poll, "rewrite_rules", func() int { return len(rewriter.List()) }, 1)
}

// TestClusterUnprovenEmpty_DeletedLastRewriteRuleSurvivesRestart is the F2
// positive control: deleting the last rewrite rule is a change, so the
// settings save records the empty set and a restart loads it as
// authoritative.
func TestClusterUnprovenEmpty_DeletedLastRewriteRuleSurvivesRestart(t *testing.T) {
	cspControlPlane(t)
	settings := filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, settings)
	origRW := rewriter
	t.Cleanup(func() {
		adminSettingsSaveWG.Wait()
		rewriter = origRW
	})
	rewriter = rewrite.NewRewriter()
	r := rewriter.Add(RewriteRule{Host: "cuw.example", ReqSet: map[string]string{"X-Cuw": "1"}})
	if !rewriter.RemoveByStableID(r.StableID) {
		t.Fatal("control: the rule was not removed")
	}
	ccpMust(t, SaveAdminSettings())
	rewriter = rewrite.NewRewriter() // restart
	LoadAdminSettings(settings)
	if !rewriter.EmptyAuthoritative() {
		t.Error("after deleting the last rewrite rule a restart left the empty rule set unproven: the clear would never reach data planes")
	}
}

// cuwImport runs a config import of backup in mode.
func cuwImport(t *testing.T, mode string, backup map[string]any) {
	t.Helper()
	backup["version"] = 1
	backup["exportedAt"] = "2026-12-01T00:00:00Z"
	if w := ppDo(apiConfigImport, "POST", "/api/config/import?mode="+mode, backup); w.Code != http.StatusOK {
		t.Fatalf("import answered %d: %s", w.Code, w.Body.String())
	}
	adminSettingsSaveWG.Wait()
}

// TestClusterUnprovenEmpty_ImportDoesNotPersistUntouchedEmptyLists (F3): an
// import that carries none of these lists still saves them. A list that was
// never restored must not be written as a parsed empty list, which the next
// restart would publish as a clear.
func TestClusterUnprovenEmpty_ImportDoesNotPersistUntouchedEmptyLists(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	policyPath := filepath.Join(dir, "policy.json")
	cuwUnprovenPolicyStore(t, policyPath)
	settings := filepath.Join(dir, "admin_settings.json")
	swapAdminSettingsPath(t, settings)

	cuwImport(t, "merge", map[string]any{"blocklist": []string{"cuw-import.example"}})

	for wire, auth := range map[string]bool{
		"policy_rules":        policyStore.EmptyAuthoritative(),
		"ssl_bypass_patterns": sslBypass.EmptyAuthoritative(),
		"dpi_patterns":        dpiScanner.EmptyAuthoritative(),
		"rewrite_rules":       rewriter.EmptyAuthoritative(),
	} {
		if auth {
			t.Errorf("an import that did not carry %s made the unrestored empty list authoritative", wire)
		}
	}
	for wire, path := range map[string]string{
		"policy_rules":        policyPath,
		"ssl_bypass_patterns": filepath.Join(dir, "ssl_bypass.json"),
		"dpi_patterns":        filepath.Join(dir, "content_scan.json"),
	} {
		if n, auth := cuwReload(t, wire, path); n == 0 && auth {
			t.Errorf("after an import that did not carry %s a restart loads it as a parsed, authoritative empty list", wire)
		}
	}
	raw, err := os.ReadFile(settings)
	ccpMust(t, err)
	var s AdminSettings
	ccpMust(t, json.Unmarshal(raw, &s))
	if s.RewriteRulesSaved && len(s.RewriteRules) == 0 {
		t.Error("an import that did not carry rewrite rules stamped the unrestored empty rule set as saved")
	}
}

// cuwWantPACExclusionsUnproven requires the PAC exclusions to be unproven in
// memory, on the wire and after a restart.
func cuwWantPACExclusionsUnproven(t *testing.T, path, after string) {
	t.Helper()
	if pacStore.EmptyAuthoritative() {
		t.Errorf("%s made the unrestored empty PAC exclusion list authoritative", after)
	}
	if served := cuwServedRaw(t); cuwPresent(served, "pac_exclusions") {
		t.Errorf("%s published the unrestored PAC exclusions as %s: every data plane wipes its copy", after, served["pac_exclusions"])
	}
	restarted := &pac.Store{}
	ccpMust(t, restarted.Load(path))
	if len(restarted.Get().Exclusions) == 0 && restarted.EmptyAuthoritative() {
		t.Errorf("after %s a restart loads the PAC exclusions as a parsed, authoritative empty list", after)
	}
}

// TestClusterUnprovenEmpty_ImportPACHostOnlyKeepsExclusionsUnproven (F4): a
// merge-mode import carrying a PAC proxy host but no exclusions re-saves the
// PAC config. The exclusions did not change and must stay unproven.
func TestClusterUnprovenEmpty_ImportPACHostOnlyKeepsExclusionsUnproven(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	cuwImport(t, "merge", map[string]any{"pacProxyHost": "proxy.example", "pacProxyPort": 3128})
	if got := pacStore.Get().ProxyHost; got != "proxy.example" {
		t.Fatalf("control: the import left the PAC proxy host at %q", got)
	}
	cuwWantPACExclusionsUnproven(t, filepath.Join(dir, "pac_config.json"), "a host-only PAC import")
}

// TestClusterUnprovenEmpty_PACConfigHostOnlyKeepsExclusionsUnproven (F7):
// saving only the PAC proxy host and port through the admin API leaves the
// exclusions unchanged; they must stay unproven.
func TestClusterUnprovenEmpty_PACConfigHostOnlyKeepsExclusionsUnproven(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	w := ppDo(apiPACConfig, "POST", "/api/pac/config", map[string]any{
		"proxyHost": "proxy.example", "proxyPort": 3128, "revision": pacStore.Get().Revision,
	})
	if w.Code != http.StatusOK {
		t.Fatalf("PAC config POST answered %d: %s", w.Code, w.Body.String())
	}
	cuwWantPACExclusionsUnproven(t, filepath.Join(dir, "pac_config.json"), "a host/port-only PAC config save")
}

// TestClusterUnprovenEmpty_PACExclusionsClearSurvivesRestart is the F7
// positive control: clearing the exclusions through the admin API publishes
// [] and a restart loads the empty list as authoritative.
func TestClusterUnprovenEmpty_PACExclusionsClearSurvivesRestart(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	for _, excl := range [][]string{{"intranet.example"}, {}} {
		w := ppDo(apiPACConfig, "POST", "/api/pac/config", map[string]any{
			"proxyHost": "proxy.example", "proxyPort": 3128, "exclusions": excl, "revision": pacStore.Get().Revision,
		})
		if w.Code != http.StatusOK {
			t.Fatalf("PAC config POST answered %d: %s", w.Code, w.Body.String())
		}
	}
	if served := cuwServedRaw(t); string(served["pac_exclusions"]) != "[]" {
		t.Errorf("a deliberate PAC exclusion clear is served as %s, want []", served["pac_exclusions"])
	}
	restarted := &pac.Store{}
	ccpMust(t, restarted.Load(filepath.Join(dir, "pac_config.json")))
	if !restarted.EmptyAuthoritative() {
		t.Error("after a deliberate PAC exclusion clear a restart left the empty list unproven")
	}
}

// TestClusterUnprovenEmpty_FirstPACPoolKeepsProfilesUnproven (F5): the PAC
// profiles and pools share one file. Creating the first pool changes the
// pools only; the never-restored profile list must stay unproven, on the wire
// and after a restart.
func TestClusterUnprovenEmpty_FirstPACPoolKeepsProfilesUnproven(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	cur := pacProfiles.Get()
	cur.Pools = append(cur.Pools, pac.Pool{ID: "cuw-pool", Name: "cuw-pool",
		Endpoints: []pac.PoolEndpoint{{Host: "proxy.example", Port: 3128}}})
	ccpMust(t, pacProfiles.Set(cur))
	ccpMust(t, publishCurrentConfigSnapshot())
	served := cuwServedRaw(t)
	if !cuwPresent(served, "pac_pools") {
		t.Fatal("control: the new pool is not published")
	}
	if cuwPresent(served, "pac_profiles") {
		t.Errorf("creating the first PAC pool published the unrestored profile list as %s: every data plane wipes its profiles", served["pac_profiles"])
	}

	pacProfiles.Restore(pac.ProfileState{}) // restart
	ccpMust(t, pacProfiles.Load(filepath.Join(dir, "pac_profiles.json")))
	ccpMust(t, publishCurrentConfigSnapshot())
	if served := cuwServedRaw(t); cuwPresent(served, "pac_profiles") {
		t.Errorf("after creating the first PAC pool a restart published the profile list as %s", served["pac_profiles"])
	}
}

// TestClusterUnprovenEmpty_NoOpListWritesDoNotPersistEmpty (F6): an SSL-bypass
// or DPI DELETE of an absent pattern, or a POST with an empty body, changes
// nothing but saves. A missing file must not become a parsed empty list.
func TestClusterUnprovenEmpty_NoOpListWritesDoNotPersistEmpty(t *testing.T) {
	cspControlPlane(t)
	dir := t.TempDir()
	cuwIsolateUnproven(t, dir)
	for _, tc := range []struct {
		wire, file string
		h          func(http.ResponseWriter, *http.Request)
		path       string
		auth       func() bool
	}{
		{"ssl_bypass_patterns", "ssl_bypass.json", apiSSLBypass, "/api/ssl-bypass", func() bool { return sslBypass.EmptyAuthoritative() }},
		{"dpi_patterns", "content_scan.json", apiContentScan, "/api/content-scan", func() bool { return dpiScanner.EmptyAuthoritative() }},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			if w := ppDo(tc.h, "DELETE", tc.path+"?pattern=cuw-absent.example", nil); w.Code >= 300 {
				t.Fatalf("DELETE answered %d: %s", w.Code, w.Body.String())
			}
			if w := ppDo(tc.h, "POST", tc.path, map[string]any{}); w.Code >= 300 {
				t.Fatalf("POST answered %d: %s", w.Code, w.Body.String())
			}
			if tc.auth() {
				t.Errorf("a no-op write made the unrestored empty %s authoritative", tc.wire)
			}
			if n, auth := cuwReload(t, tc.wire, filepath.Join(dir, tc.file)); n == 0 && auth {
				t.Errorf("after a no-op write a restart loads %s as a parsed, authoritative empty list", tc.wire)
			}
		})
	}
}
