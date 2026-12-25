package main

// cluster_peer_authority_test.go — CLU-010 peer installs (Codex P1 on the
// seeded-adoption integration PR). A control plane publishes a list only when
// its owner proves it, and sends an unproven list as absent; a non-nil list
// in a peer's configuration snapshot is therefore the leader's authority.
// Every owner must install such a list asserting authority whatever it held
// before: an empty list over an empty, unproven one included. Otherwise an HA
// standby that first syncs after the leader cleared its last policy rule
// installs policy_rules: [] without authority, publishes it as absent once
// promoted, and a data plane that missed the clear keeps enforcing its stale
// rules.

import (
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/rewrite"
)

// cpaNonNil is s as a peer snapshot carries a proven list: never nil.
func cpaNonNil[S ~[]E, E any](s S) S {
	if s == nil {
		return S{}
	}
	return s
}

// cpaRow is one owner-authority list of the snapshot: carry copies this
// node's (unproven) contents into the leader's snapshot as a non-nil list, so
// the peer install is an install of identical contents (empty over empty for
// every owner that seeds nothing). file is the owner's own file under the
// test directory ("" when the owner keeps none), reloaded to prove the
// authority survives a restart.
type cpaRow struct {
	wire, field, file string
	carry             func(snap *ConfigSnapshot)
}

func cpaRows() []cpaRow {
	return []cpaRow{
		// CHAOS-147: applySnapshotBlocklist saves after the install, so the
		// (possibly empty) list is on disk for the restart.
		{"blocked_hosts", "BlockedHosts", "blocklist.txt", func(s *ConfigSnapshot) {
			v, _, _ := bl.PolicyForPublish()
			s.BlockedHosts = cpaNonNil(v)
		}},
		{"policy_rules", "PolicyRules", "policy.json", func(s *ConfigSnapshot) {
			ps, _ := policyStore.SnapshotForPublish()
			s.PolicyRules = cpaNonNil(ps.Rules)
		}},
		{"ssl_bypass_patterns", "SSLBypassPatterns", "ssl_bypass.json", func(s *ConfigSnapshot) {
			v, _ := sslBypass.ListForPublish()
			s.SSLBypassPatterns = cpaNonNil(v)
		}},
		{"url_categories", "URLCategories", "url_categories.json", func(s *ConfigSnapshot) {
			v, _ := catStore.AllForPublish()
			s.URLCategories = cpaNonNil(v)
		}},
		{"file_profiles", "FileProfiles", "file_profiles.json", func(s *ConfigSnapshot) {
			v, _ := globalProfileStore.ListForPublish()
			s.FileProfiles = cpaNonNil(v)
		}},
		// Rewrite rules keep no file of their own: a promoted standby writes
		// them to admin_settings at promotion, from the authority they hold.
		{"rewrite_rules", "RewriteRules", "", func(s *ConfigSnapshot) {
			v, _ := rewriter.ListForPublish()
			s.RewriteRules = cpaNonNil(v)
		}},
		{"dpi_patterns", "DPIPatterns", "content_scan.json", func(s *ConfigSnapshot) {
			v, _ := dpiScanner.ListForPublish()
			s.DPIPatterns = cpaNonNil(v)
		}},
		{"dpi_bypass_hosts", "DPIBypassHosts", "content_scan.json", func(s *ConfigSnapshot) {
			v, _ := dpiScanner.BypassHostsForPublish()
			s.DPIBypassHosts = cpaNonNil(v)
		}},
		{"pac_exclusions", "PACExclusions", "pac_config.json", func(s *ConfigSnapshot) {
			v, _ := pacStore.GetForPublish()
			s.PACExclusions = cpaNonNil(v.Exclusions)
		}},
		{"pac_profiles", "PACProfiles", "pac_profiles.json", func(s *ConfigSnapshot) {
			v, _, _ := pacProfiles.GetForPublish()
			s.PACProfiles = cpaNonNil(v.Profiles)
		}},
		{"pac_pools", "PACPools", "pac_profiles.json", func(s *ConfigSnapshot) {
			v, _, _ := pacProfiles.GetForPublish()
			s.PACPools = cpaNonNil(v.Pools)
		}},
		{"bandwidth_policies", "BandwidthPolicies", "bandwidth.json", func(s *ConfigSnapshot) {
			v, _ := globalBandwidth.ListForPublish()
			s.BandwidthPolicies = cpaNonNil(v)
		}},
		{"node_groups", "NodeGroups", "node_groups.json", func(s *ConfigSnapshot) {
			v, _ := globalNodeGroups.ListForPublish()
			s.NodeGroups = cpaNonNil(v)
		}},
		{"category_groups", "CategoryGroups", "category_groups.json", func(s *ConfigSnapshot) {
			v, _ := globalCategoryGroups.ListForPublish()
			s.CategoryGroups = cpaNonNil(v)
		}},
		{"decryption_profiles", "DecryptionProfiles", "decryption_profiles.json", func(s *ConfigSnapshot) {
			v, _ := globalDecryptionProfiles.ListForPublish()
			s.DecryptionProfiles = cpaNonNil(v)
		}},
		{"file_block_extensions", "FileBlockExtensions", "fileblock.json", func(s *ConfigSnapshot) {
			v, _ := fileBlocker.ListForPublish()
			s.FileBlockExtensions = cpaNonNil(v)
		}},
		{"category_overrides", "CategoryOverrides", "category_overrides.json", func(s *ConfigSnapshot) {
			v, _ := globalCategoryOverrides.GetForPublish()
			s.CategoryOverrides = &v
		}},
		// The blocklist keeps its exceptions in a line-per-host sidecar
		// beside its list, which the JSON load-outcome table cannot model;
		// internal/blocklist's TestExceptionsAuthority_* restart it.
		{"blocklist_always_allowed", "BlocklistAlwaysAllowed", "", func(s *ConfigSnapshot) {
			v, _ := bl.ExceptionsForPublish()
			s.BlocklistAlwaysAllowed = cpaNonNil(v)
		}},
		// The threat feed keeps its allowlist in its database, which the
		// seeded-defaults suite already restarts; not reloaded here.
		{"threat_domain_allowlist", "ThreatDomainAllowlist", "", func(s *ConfigSnapshot) {
			v, _ := globalThreatFeed.DomainAllowlistForPublish()
			s.ThreatDomainAllowlist = cpaNonNil(v)
		}},
	}
}

// cpaIsolateUnprovenStandby gives every owner-authority list a fresh owner
// under dir that restored nothing: the state of an HA standby (or a data
// plane about to be promoted) that has never applied the leader's lists.
// Owners that seed nothing are unproven EMPTY; the threat feed holds its
// unproven seed.
func cpaIsolateUnprovenStandby(t *testing.T, dir string) {
	t.Helper()
	csdIsolate(t) // restores the seeded owners and category groups
	cuwIsolateUnproven(t, dir)
	cuwUnprovenPolicyStore(t, filepath.Join(dir, "policy.json"))
	at := func(name string) string { return filepath.Join(dir, name) }
	catStore = newCategoryStore(nil)
	catStore.SetPathForTest(at("url_categories.json"))
	globalProfileStore = &FileProfileStore{}
	globalProfileStore.SetPath(at("file_profiles.json"))
	// cspIsolateSettingStores restores the originals of these two.
	globalBandwidth = NewBandwidthManager(at("bandwidth.json"))
	globalNodeGroups = NewNodeGroupStore(at("node_groups.json"))
	origBL := bl
	t.Cleanup(func() { bl = origBL })
	bl = blocklist.New()
	_ = bl.Load(at("blocklist.txt")) // missing: the list and the exceptions restored nothing
	csdStartThreatFeed(at("threatfeed.json"))
}

// cpaWantRowsCoverEveryOwnerList requires the table to name every
// WireWipeCapable ConfigSnapshot field outside the recorded exceptions, so a
// new owner-authority list cannot be added without a peer-install check.
func cpaWantRowsCoverEveryOwnerList(t *testing.T, rows []cpaRow) {
	t.Helper()
	have := map[string]bool{}
	for _, r := range rows {
		have[r.field] = true
	}
	var missing []string
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if !row.WireWipeCapable {
			continue
		}
		for _, b := range row.Bindings {
			if b.Struct == "ConfigSnapshot" && !cucWireWipeExceptions[b.Field] && !have[b.Field] {
				missing = append(missing, b.Field)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("owner-authority snapshot lists without a peer-install row: %v", missing)
	}
}

// TestClusterPeerAuthority_PromotedStandbyPublishesTheLeadersLists is Codex's
// scenario for every owner-authority list. A standby whose every list is
// unproven applies, through the real apply path (applyConfigSnapshot, the HA
// resync and data-plane apply), a leader snapshot carrying every list as a
// non-nil list identical to what the standby holds: [] over [] for every
// owner that seeds nothing. Promoted, it must publish each list (not absent),
// and every owner with a file of its own must restore the authority after a
// restart.
func TestClusterPeerAuthority_PromotedStandbyPublishesTheLeadersLists(t *testing.T) {
	rows := cpaRows()
	cpaWantRowsCoverEveryOwnerList(t, rows)
	cspControlPlane(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	dir := t.TempDir()
	cpaIsolateUnprovenStandby(t, dir)

	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish before the apply: %v", err)
	}
	before := cuwServedRaw(t)
	for _, r := range rows {
		if cuwPresent(before, r.wire) {
			t.Fatalf("control: the unproven %s is published as %s before any peer install", r.wire, csdShort(before[r.wire]))
		}
	}

	leader := cspServed(t)
	leader.Version = globalConfigStore.Version() + 1
	for _, r := range rows {
		r.carry(&leader)
	}
	if err := applyConfigSnapshot(leader); err != nil {
		t.Fatalf("apply the leader's snapshot: %v", err)
	}

	// Promotion: the standby publishes from the stores it holds.
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("publish after the apply: %v", err)
	}
	after := cuwServedRaw(t)
	for _, r := range rows {
		if !cuwPresent(after, r.wire) {
			t.Errorf("%s: the leader's list, installed from its snapshot, is published as absent once the standby is promoted: "+
				"a data plane that missed the leader's clear keeps its stale list", r.wire)
		}
	}
	for _, r := range rows {
		if r.file == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, r.file)); err != nil {
			t.Errorf("%s: the peer-installed list was not written (%v): a restart restores it unproven", r.wire, err)
			continue
		}
		if _, auth := cuwReload(t, r.wire, filepath.Join(dir, r.file)); !auth {
			t.Errorf("%s: after a restart the peer-installed list is unproven", r.wire)
		}
	}
}

// TestClusterPeerAuthority_RewriteOperatorPathUnchanged is the negative
// control for the rewrite owner at the root: the operator-side bulk publish
// keeps R1.
func TestClusterPeerAuthority_RewriteOperatorPathUnchanged(t *testing.T) {
	rw := rewrite.NewRewriter()
	rw.SetRules([]RewriteRule{})
	if rw.EmptyAuthoritative() {
		t.Fatal("R1: an operator empty-over-empty rewrite install proved the rule set")
	}
}
