package main

// cluster_unproven_empty_test.go — W-RC2b follow-up (CLU-010): an EMPTY store
// on a control plane is published as an authoritative clear only when that
// empty state is proven — loaded from an existing file that parsed as empty,
// or produced by a mutation in this process. A store that came up empty
// because its file is missing or unreadable restored nothing; publishing it as
// [] would wipe every data plane (and its last-known-good file) on the strength
// of a failed load.
//
// Each test is an ESTABLISHED control plane: the setting is persisted and a
// data plane has applied it through the real poll. The control plane then
// restarts with the setting's file gone or corrupt, makes its activation
// publish, and the data plane polls again (real fetchAndApply). The data plane
// must still enforce its copy.

import (
	"encoding/json"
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

// cupOwner loads one WireWipeCapable list's owner from path the way start-up
// does and reports how many entries it holds and whether its empty state is
// authoritative.
type cupOwner struct {
	wire string
	load func(path string) (n int, authoritative bool)
}

// cupEmptyFile is the parsed-empty file content of owners whose file is not a
// bare JSON list ("[]" otherwise).
var cupEmptyFile = map[string]string{
	// The blocklist's main file is a newline-separated host list, not JSON:
	// an empty one is an empty file (CHAOS-147).
	"blocked_hosts":      "",
	"pac_exclusions":     `{"exclusions":[]}`,
	"pac_profiles":       `{"profiles":[],"pools":[]}`,
	"pac_pools":          `{"profiles":[],"pools":[]}`,
	"category_overrides": `{"schema_version":1,"overrides":{}}`,
}

func cupOwners() []cupOwner {
	return []cupOwner{
		// CHAOS-147. Load binds the path; a missing main file restores
		// nothing and proves nothing, an existing one that parses whole is
		// authority (an empty file included).
		{"blocked_hosts", func(p string) (int, bool) {
			b := blocklist.New()
			_ = b.Load(p)
			return len(b.List()), b.ContentsAuthoritative()
		}},
		{"policy_rules", func(p string) (int, bool) {
			s := &PolicyStore{}
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"ssl_bypass_patterns", func(p string) (int, bool) {
			s := &SSLBypassMatcher{}
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"url_categories", func(p string) (int, bool) {
			s := newCategoryStore(nil)
			_ = s.Load(p)
			return len(s.All()), s.EmptyAuthoritative()
		}},
		{"file_profiles", func(p string) (int, bool) {
			s := &FileProfileStore{}
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"dpi_patterns", func(p string) (int, bool) {
			s := scanner.New(1 << 20)
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		// The bypass hosts share the patterns' file but carry their own
		// authority: a legacy array restores none (a proven empty list), and
		// an envelope restores them only with its bypass_hosts key.
		{"dpi_bypass_hosts", func(p string) (int, bool) {
			s := scanner.New(1 << 20)
			_ = s.Load(p)
			hosts, auth := s.BypassHostsForPublish()
			return len(hosts), auth
		}},
		{"bandwidth_policies", func(p string) (int, bool) {
			s := NewBandwidthManager(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"node_groups", func(p string) (int, bool) {
			s := NewNodeGroupStore(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"category_groups", func(p string) (int, bool) {
			s := catgroup.New()
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"decryption_profiles", func(p string) (int, bool) {
			s := decryptprofile.New() // start-up seeds recommended-h2 on a missing file; none here
			_ = s.Load(p)
			return len(s.List()), s.EmptyAuthoritative()
		}},
		{"pac_exclusions", func(p string) (int, bool) {
			s := &pac.Store{}
			_ = s.Load(p)
			return len(s.Get().Exclusions), s.EmptyAuthoritative()
		}},
		// Profiles and pools share one file but each list carries its own
		// authority (CLU-010 R1), so each is audited on its own.
		{"pac_profiles", func(p string) (int, bool) {
			s := &pac.ProfileStore{}
			_ = s.Load(p)
			return len(s.Get().Profiles), s.ProfilesEmptyAuthoritative()
		}},
		{"pac_pools", func(p string) (int, bool) {
			s := &pac.ProfileStore{}
			_ = s.Load(p)
			return len(s.Get().Pools), s.PoolsEmptyAuthoritative()
		}},
		{"category_overrides", func(p string) (int, bool) {
			s := catoverride.New()
			_ = s.Load(p)
			return categoryOverrideHostCount(s.Get()), s.EmptyAuthoritative()
		}},
		{"file_block_extensions", func(p string) (int, bool) {
			s := fileblock.NewBlocker() // start-up seeds YAML/defaults first; none here
			s.SetPath(p)
			return s.Count(), s.EmptyAuthoritative()
		}},
	}
}

// TestClusterUnprovenEmpty_LoadOutcomes is the per-owner load audit: a
// missing, unreadable-as-JSON or never-loaded store that comes up EMPTY is not
// authoritative (published as absent); an existing file that parses as an
// empty list is. Owners that seed defaults on a missing file (URL categories,
// file profiles) come up non-empty with the seed, which is not authority
// either (CLU-010: a seed-only list is published as absent, never as content).
func TestClusterUnprovenEmpty_LoadOutcomes(t *testing.T) {
	for _, o := range cupOwners() {
		t.Run(o.wire, func(t *testing.T) {
			dir := t.TempDir()
			missing := filepath.Join(dir, "missing.json")
			corrupt := filepath.Join(dir, "corrupt.json")
			empty := filepath.Join(dir, "empty.json")
			// The "corrupt" case is "the file exists and the loader cannot
			// read it as its own format". For a JSON owner that is garbage
			// JSON; the blocklist's line-based file has no parse failure, so
			// the owner-appropriate unreadable input is a file the loader
			// cannot open at all (CHAOS-147).
			if o.wire == "blocked_hosts" {
				ccpMust(t, os.Mkdir(corrupt, 0o700))
			} else {
				ccpMust(t, os.WriteFile(corrupt, []byte("{not json"), 0o600))
			}
			// Two-value lookup: an owner whose parsed-empty file is a genuinely
			// EMPTY file (the blocklist) must not fall through to "[]".
			emptyFile, ok := cupEmptyFile[o.wire]
			if !ok {
				emptyFile = "[]"
			}
			ccpMust(t, os.WriteFile(empty, []byte(emptyFile), 0o600))
			for _, tc := range []struct {
				name, path string
				wantAuth   bool
			}{{"missing file", missing, false}, {"corrupt file", corrupt, false}, {"parsed empty file", empty, true}} {
				if tc.name == "missing file" {
					_ = os.Remove(missing) // an adopt-on-missing owner may have written it on an earlier case
				}
				n, auth := o.load(tc.path)
				if tc.wantAuth && n > 0 {
					t.Errorf("%s: %s loaded %d entries, want an empty store", o.wire, tc.name, n)
				}
				if auth != tc.wantAuth {
					t.Errorf("%s: %s left the store with %d entr(y/ies) (seeded defaults included) and EmptyAuthoritative=%v, want %v",
						o.wire, tc.name, n, auth, tc.wantAuth)
				}
			}
		})
	}
	t.Run("rewrite_rules", func(t *testing.T) {
		rw := rewrite.NewRewriter()
		if rw.EmptyAuthoritative() {
			t.Error("a rewriter nothing was installed into reports an authoritative empty rule set")
		}
		rw.RestoreRules([]rewrite.Rule{}) // admin_settings with the saved sentinel and an explicit empty list
		if !rw.EmptyAuthoritative() {
			t.Error("an installed empty rule set is not authoritative")
		}
	})
}

// cupWantDataPlaneKeeps polls and requires the data plane to have applied the
// committed version while still holding want entries, and its last-known-good
// snapshot not to carry the field as an explicit wipe.
func cupWantDataPlaneKeeps(t *testing.T, dp *DataPlaneClient, poll func(), wire string, count func() int, want int) {
	t.Helper()
	committed := globalConfigStore.Version()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	if n := count(); n != want {
		t.Errorf("after a control-plane restart that restored no %s, a data plane that applied v%d holds %d entr(y/ies), "+
			"want its %d: an unproven empty store was published as an authoritative clear", wire, committed, n, want)
	}
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	if err != nil {
		t.Fatalf("read last-known-good snapshot: %v", err)
	}
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if string(m[wire]) == "[]" {
		t.Errorf("the data plane's last-known-good snapshot now carries %s=[]: a restart would replay the wipe", wire)
	}
}

// TestClusterUnprovenEmpty_MissingPolicyFileDoesNotWipeDataPlaneRules: the
// control plane restarts with its policy file removed. PolicyStore.Load treats
// a missing file as a fresh install (success, empty), which restored nothing.
func TestClusterUnprovenEmpty_MissingPolicyFileDoesNotWipeDataPlaneRules(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	established := &PolicyStore{}
	ccpMust(t, established.Load(path))
	policyStore = established
	ppCreate(t, "cup-rule")
	dp, poll := cspDataPlane(t)
	poll()
	saved := policyStore.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane runs %d rules, want 1", len(saved))
	}

	// Restart with the file gone: a fresh store loads the configured path.
	ccpMust(t, os.Remove(path))
	restarted := &PolicyStore{}
	ccpMust(t, restarted.Load(path))
	policyStore = restarted
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	policyStore.ReplaceAll(saved) // the separate data plane's own rules
	cupWantDataPlaneKeeps(t, dp, poll, "policy_rules", func() int { return len(policyStore.List()) }, 1)
}

// TestClusterUnprovenEmpty_MissingPolicyFileSurvivesTwoRestarts: the first
// restart with the policy file gone must not leave behind an empty file that
// the SECOND restart then parses as an authoritative empty rulebase.
func TestClusterUnprovenEmpty_MissingPolicyFileSurvivesTwoRestarts(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	established := &PolicyStore{}
	ccpMust(t, established.Load(path))
	policyStore = established
	ppCreate(t, "cup-rule-2")
	dp, poll := cspDataPlane(t)
	poll()
	saved := policyStore.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane runs %d rules, want 1", len(saved))
	}
	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		restarted := &PolicyStore{}
		ccpMust(t, restarted.Load(path))
		policyStore = restarted
		if err := publishCurrentConfigSnapshot(); err != nil {
			t.Fatalf("restart %d: activation publish: %v", restart, err)
		}
		policyStore.ReplaceAll(saved) // the separate data plane's own rules
		t.Logf("restart %d", restart)
		cupWantDataPlaneKeeps(t, dp, poll, "policy_rules", func() int { return len(policyStore.List()) }, 1)
		if t.Failed() {
			t.Fatalf("restart %d published the control plane's unrestored empty rulebase as a clear", restart)
		}
	}
}

// TestClusterUnprovenEmpty_CorruptBandwidthFileDoesNotWipeDataPlanePolicies:
// the control plane restarts with bandwidth.json corrupt. NewManager logs the
// parse error and comes up empty, which restored nothing.
func TestClusterUnprovenEmpty_CorruptBandwidthFileDoesNotWipeDataPlanePolicies(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(t.TempDir(), "bandwidth.json")
	globalBandwidth = NewBandwidthManager(path) // cspIsolateSettingStores restores the original
	_, err := globalBandwidth.Add(BandwidthPolicy{Name: "cup-bw", MaxBytesPerSec: 1 << 20, LabelSelector: map[string]string{"site": "a"}})
	ccpMust(t, err)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	saved := globalBandwidth.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane holds %d bandwidth policies, want 1", len(saved))
	}

	ccpMust(t, os.WriteFile(path, []byte("{not json"), 0o600))
	globalBandwidth = NewBandwidthManager(path)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	globalBandwidth.ReplaceAll(saved) // the separate data plane's own policies
	cupWantDataPlaneKeeps(t, dp, poll, "bandwidth_policies", func() int { return len(globalBandwidth.List()) }, 1)
}

// TestClusterUnprovenEmpty_CorruptDecryptionProfilesFileDoesNotWipeDataPlane:
// the control plane restarts with its decryption-profiles file corrupt.
// Start-up logs the load error and carries on with an empty store (not a first
// run, so nothing is seeded), which restored nothing. Data planes must keep
// the profiles their rules resolve.
func TestClusterUnprovenEmpty_CorruptDecryptionProfilesFileDoesNotWipeDataPlane(t *testing.T) {
	cspControlPlane(t)
	orig := globalDecryptionProfiles
	t.Cleanup(func() { globalDecryptionProfiles = orig })
	path := filepath.Join(t.TempDir(), "decryption_profiles.json")
	established := decryptprofile.New()
	ccpMust(t, established.Load(path)) // first run: binds the path, no file yet
	globalDecryptionProfiles = established
	ccpMust(t, globalDecryptionProfiles.MutateDurable(nil, func() error {
		_, err := globalDecryptionProfiles.Add(DecryptionProfile{Name: "cup-dp"})
		return err
	}))
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	saved := globalDecryptionProfiles.List()
	if len(saved) != 1 {
		t.Fatalf("control: the established control plane holds %d decryption profiles, want 1", len(saved))
	}

	ccpMust(t, os.WriteFile(path, []byte("{not json"), 0o600))
	restarted := decryptprofile.New()
	if err := restarted.Load(path); err == nil {
		t.Fatal("control: a corrupt decryption-profiles file loaded without error")
	}
	globalDecryptionProfiles = restarted
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	globalDecryptionProfiles.ReplaceAll(saved) // the separate data plane's own profiles
	cupWantDataPlaneKeeps(t, dp, poll, "decryption_profiles", func() int { return len(globalDecryptionProfiles.List()) }, 1)
}

// TestClusterUnprovenEmpty_MissingPACFilesDoNotWipeDataPlane: the control
// plane restarts with pac_config.json and pac_profiles.json gone. Both stores
// treat a missing file as a first run (success, empty), which restored
// nothing; a corrupt or unreadable PAC file fails start-up instead. Data planes
// must keep their exclusions, profiles and pools.
func TestClusterUnprovenEmpty_MissingPACFilesDoNotWipeDataPlane(t *testing.T) {
	cspControlPlane(t)
	origCfg, origProf := pacStore.Snapshot(), pacProfiles.Snapshot()
	t.Cleanup(func() {
		pacStore.Restore(origCfg)
		pacProfiles.Restore(origProf)
	})
	dir := t.TempDir()
	cfgPath, profPath := filepath.Join(dir, "pac_config.json"), filepath.Join(dir, "pac_profiles.json")
	cupPACRestart(t, cfgPath, profPath) // first run: binds the paths, no files yet
	ccpMust(t, pacStore.Set(PACConfig{Exclusions: []string{"intranet.example"}}))
	pool := pac.Pool{ID: "cup-pool", Name: "cup-pool", Endpoints: []pac.PoolEndpoint{{Host: "proxy.example", Port: 3128}}}
	ccpMust(t, pacProfiles.Set(pac.ProfilesConfig{
		Profiles: []pac.Profile{{ID: "cup-prof", Name: "cup-prof", PoolID: pool.ID,
			PrivateNetworks: pac.PrivateDirect, AvailabilityMode: pac.ModeSecure}},
		Pools: []pac.Pool{pool},
	}))
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	savedCfg, savedProf := pacStore.Get(), pacProfiles.Get()
	if len(savedCfg.Exclusions) != 1 || len(savedProf.Profiles) != 1 || len(savedProf.Pools) != 1 {
		t.Fatalf("control: the established control plane holds %+v / %+v", savedCfg, savedProf)
	}

	ccpMust(t, os.Remove(cfgPath))
	ccpMust(t, os.Remove(profPath))
	cupPACRestart(t, cfgPath, profPath)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	// The separate data plane's own PAC state.
	ccpMust(t, pacStore.Set(savedCfg))
	ccpMust(t, pacProfiles.Set(savedProf))
	cupWantDataPlaneKeeps(t, dp, poll, "pac_exclusions", func() int { return len(pacStore.Get().Exclusions) }, 1)
	cupWantDataPlaneKeeps(t, dp, poll, "pac_profiles", func() int { return len(pacProfiles.Get().Profiles) }, 1)
	cupWantDataPlaneKeeps(t, dp, poll, "pac_pools", func() int { return len(pacProfiles.Get().Pools) }, 1)
}

// cupPACRestart models a process start for the two PAC stores: a fresh,
// zero-value store loads the configured path.
func cupPACRestart(t *testing.T, cfgPath, profPath string) {
	t.Helper()
	pacStore.Restore(pac.State{})
	ccpMust(t, pacStore.Load(cfgPath))
	pacProfiles.Restore(pac.ProfileState{})
	ccpMust(t, pacProfiles.Load(profPath))
}

// TestClusterUnprovenEmpty_CorruptCategoryOverridesFileDoesNotWipeDataPlane:
// the control plane restarts with its category-overrides file corrupt.
// Start-up logs the load error and carries on with an empty override set,
// which restored nothing. Data planes must keep their overrides (a lost
// tombstone would stop suppressing a host).
func TestClusterUnprovenEmpty_CorruptCategoryOverridesFileDoesNotWipeDataPlane(t *testing.T) {
	cspControlPlane(t)
	orig := globalCategoryOverrides
	t.Cleanup(func() { globalCategoryOverrides = orig })
	path := filepath.Join(t.TempDir(), "category_overrides.json")
	established := catoverride.New()
	ccpMust(t, established.Load(path)) // first run: binds the path, no file yet
	globalCategoryOverrides = established
	if _, err := globalCategoryOverrides.ReplaceAllDurable(nil,
		CategoryOverrides{Tombstones: []string{"cup-suppressed.example"}}, saasFeedOverridesFingerprint); err != nil {
		t.Fatalf("establish overrides: %v", err)
	}
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	saved := globalCategoryOverrides.Get()
	if len(saved.Tombstones) != 1 {
		t.Fatalf("control: the established control plane holds %+v, want one tombstone", saved)
	}

	ccpMust(t, os.WriteFile(path, []byte("{not json"), 0o600))
	restarted := catoverride.New()
	if err := restarted.Load(path); err == nil {
		t.Fatal("control: a corrupt category-overrides file loaded without error")
	}
	globalCategoryOverrides = restarted
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
	ccpMust(t, globalCategoryOverrides.ReplaceAll(saved)) // the separate data plane's own overrides
	committed := globalConfigStore.Version()
	// Category overrides are applied live only by the FULL snapshot apply
	// (applySnapshotSaaSFeed is not in the delta path); a delta-synced data
	// plane takes them from its last-known-good file on its next restart,
	// which is checked below. Force the full path so the live apply is
	// exercised too.
	dp.mu.Lock()
	dp.deltaUnsupported = true
	dp.mu.Unlock()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	if n := len(globalCategoryOverrides.Get().Tombstones); n != 1 {
		t.Errorf("after a control-plane restart that restored no category overrides, a data plane that applied v%d holds %d tombstone(s), "+
			"want its 1: an unproven empty override set was published as an authoritative clear", committed, n)
	}
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	ccpMust(t, err)
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if v := string(m["category_overrides"]); v == "{}" {
		t.Errorf("the data plane's last-known-good snapshot now carries category_overrides=%s: a restart would replay the wipe", v)
	}
}
