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

	"github.com/KidCarmi/Culvert/internal/catgroup"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/fileblock"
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

func cupOwners() []cupOwner {
	return []cupOwner{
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
// file profiles) come up non-empty, which never publishes a clear.
func TestClusterUnprovenEmpty_LoadOutcomes(t *testing.T) {
	for _, o := range cupOwners() {
		t.Run(o.wire, func(t *testing.T) {
			dir := t.TempDir()
			missing := filepath.Join(dir, "missing.json")
			corrupt := filepath.Join(dir, "corrupt.json")
			empty := filepath.Join(dir, "empty.json")
			ccpMust(t, os.WriteFile(corrupt, []byte("{not json"), 0o600))
			ccpMust(t, os.WriteFile(empty, []byte("[]"), 0o600))
			for _, tc := range []struct {
				name, path string
				wantAuth   bool
			}{{"missing file", missing, false}, {"corrupt file", corrupt, false}, {"parsed empty file", empty, true}} {
				if tc.name == "missing file" {
					_ = os.Remove(missing) // an adopt-on-missing owner may have written it on an earlier case
				}
				n, auth := o.load(tc.path)
				if n > 0 {
					if tc.wantAuth {
						t.Errorf("%s: %s loaded %d entries, want an empty store", o.wire, tc.name, n)
					}
					continue // defaults seeded: non-empty is never a clear
				}
				if auth != tc.wantAuth {
					t.Errorf("%s: %s left the store empty with EmptyAuthoritative=%v, want %v", o.wire, tc.name, auth, tc.wantAuth)
				}
			}
		})
	}
	t.Run("rewrite_rules", func(t *testing.T) {
		rw := rewrite.NewRewriter()
		if rw.EmptyAuthoritative() {
			t.Error("a rewriter nothing was installed into reports an authoritative empty rule set")
		}
		rw.SetRules(nil) // admin_settings with the saved sentinel and no rules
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
