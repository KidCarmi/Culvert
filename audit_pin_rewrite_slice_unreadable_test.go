package main

// audit_pin_rewrite_slice_unreadable_test.go — pins recordRewriteSlice's
// "unreadable or undecodable: make no rewrite claim" arm (admin_settings.go)
// and carryFileRewriteFields' read-error return (rewrite_identity.go)
// (CI-REDESIGN §29).
//
// The arm needs two things at once: the settings file exists but cannot be
// read, and the live rewrite set is empty AND unproven. The first is supplied
// by persist-failure tests that put the settings path under a regular file
// (TestSettingsFence_PersistFailureNeverAppliesTarget,
// TestDCRed_RWMutationPersistFailure: ENOTDIR). The second is process state:
// the shared rewriter's empty-set authority is sticky by design (CLU-010 R1:
// once a process installs a rule, an empty set stays proven), so any EARLIER
// test in the same process that added a rule to the global rewriter closed
// the arm for every later save. An instrumented run in default order saw both
// reachers arrive with liveAuth=true; the pilot's sharded run, with a
// different set of predecessors, covered it.
//
// The pin owns a fresh rewriter (empty, never proven) and an ENOTDIR settings
// path, and drives the arm directly. Controls: a readable file is carried
// verbatim, and a missing one makes no claim without error.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/rewrite"
)

// auditPinOwnFreshRewriter installs an empty, never-proven rewriter for the
// test and restores the shared one afterwards.
func auditPinOwnFreshRewriter(t *testing.T) {
	t.Helper()
	orig := rewriter
	rewriter = rewrite.NewRewriter()
	t.Cleanup(func() { rewriter = orig })
	if live, auth := rewriter.ListForPublish(); len(live) != 0 || auth {
		t.Fatalf("precondition: a fresh rewriter must be empty and unproven (rules=%d auth=%v)", len(live), auth)
	}
}

// auditPinClaimingSettings is a snapshot that already carries a rewrite
// claim, so the test can see whether recordRewriteSlice cleared or replaced it.
func auditPinClaimingSettings() AdminSettings {
	return AdminSettings{
		RewriteRules:          []RewriteRule{{Host: "stale.example"}},
		RewriteRulesSaved:     true,
		RewriteSeedIdentities: []RewriteRule{{Host: "stale-seed.example"}},
	}
}

func auditPinRecordRewriteSlice(s *AdminSettings, path string) {
	adminSettingsMu.Lock() // recordRewriteSlice's documented caller contract
	defer adminSettingsMu.Unlock()
	recordRewriteSlice(s, path, nil)
}

// TestAuditPin_UnprovenEmptyRewriteSaveMakesNoClaimOverUnreadableFile: an
// unrelated save over a never-proven empty rewrite set, whose existing
// settings file cannot be read, must make no rewrite claim at all — it can
// neither carry the file's slice forward nor stamp an empty set as saved.
func TestAuditPin_UnprovenEmptyRewriteSaveMakesNoClaimOverUnreadableFile(t *testing.T) {
	auditPinOwnFreshRewriter(t)
	dir := t.TempDir()

	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(blocker, "admin_settings.json") // ENOTDIR, not ENOENT

	var probe AdminSettings
	if err := carryFileRewriteFields(&probe, unreadable); err == nil ||
		!strings.Contains(err.Error(), "cannot read existing settings") {
		t.Fatalf("carryFileRewriteFields on an unreadable path = %v, want the read-error refusal", err)
	}

	s := auditPinClaimingSettings()
	auditPinRecordRewriteSlice(&s, unreadable)
	if s.RewriteRules != nil || s.RewriteRulesSaved || s.RewriteSeedIdentities != nil {
		t.Fatalf("unreadable file: rules=%v saved=%v seeds=%v, want no rewrite claim at all",
			s.RewriteRules, s.RewriteRulesSaved, s.RewriteSeedIdentities)
	}

	// Control: a readable file's slice is carried verbatim.
	readable := filepath.Join(dir, "admin_settings.json")
	onDisk := AdminSettings{RewriteRules: []RewriteRule{{Host: "kept.example"}}, RewriteRulesSaved: true}
	b, err := json.Marshal(onDisk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readable, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s = auditPinClaimingSettings()
	auditPinRecordRewriteSlice(&s, readable)
	if len(s.RewriteRules) != 1 || s.RewriteRules[0].Host != "kept.example" || !s.RewriteRulesSaved || s.RewriteSeedIdentities != nil {
		t.Fatalf("readable file: rules=%v saved=%v seeds=%v, want the file's slice carried verbatim",
			s.RewriteRules, s.RewriteRulesSaved, s.RewriteSeedIdentities)
	}

	// Control: no file at all is not an error and makes no claim, but leaves
	// the snapshot's own fields as they are (nothing to carry, nothing to clear).
	s = auditPinClaimingSettings()
	auditPinRecordRewriteSlice(&s, filepath.Join(dir, "absent.json"))
	if !s.RewriteRulesSaved || len(s.RewriteRules) != 1 || s.RewriteRules[0].Host != "stale.example" {
		t.Fatalf("missing file: rules=%v saved=%v, want the snapshot untouched", s.RewriteRules, s.RewriteRulesSaved)
	}
}
