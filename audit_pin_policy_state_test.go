package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/KidCarmi/Culvert/internal/redaction"
	"github.com/KidCarmi/Culvert/internal/support"
)

// audit_pin_policy_state_test.go pins the policy-dependent branches that the
// sharded-vs-unsharded coverage audit saw flip. Each of them was reached only
// when an EARLIER test in the same process had left policy state behind:
//
//   - healthcheck.go computeReadiness `if ver, _ := policyStore.policyVersion(); ver > 0`
//   - support_telemetry_registry.go readSupportHealthPolicyLoaded's `return 1`
//   - support_collectors_reused.go policyCollector.Collect's per-rule summary loop
//
// The policy version only grows (every mutation bumps it, including a
// restoring ReplaceAll) and setupProxyTest clears the rules at test START
// without restoring them afterwards, so whether a readiness probe or a support
// bundle saw "a policy is loaded" / "there are rules" depended on which test
// happened to run just before it. Here the precondition is set explicitly and
// restored.

// auditPinFreshPolicyStore installs an empty, never-mutated PolicyStore
// (version 0) as the global and restores the previous store on cleanup.
func auditPinFreshPolicyStore(t *testing.T) *PolicyStore {
	t.Helper()
	orig := policyStore
	t.Cleanup(func() { policyStore = orig })
	fresh := &PolicyStore{}
	policyStore = fresh
	return fresh
}

func auditPinPolicyLoadedRow(t *testing.T) *readinessCheck {
	t.Helper()
	rep, _ := computeReadiness()
	row, ok := rep.Checks["policy_loaded"]
	if !ok || row == nil {
		t.Fatalf("readiness report has no policy_loaded row: %+v", rep.Checks)
	}
	return row
}

// TestAuditPin_PolicyLoadedFollowsPolicyVersion pins both policy_loaded
// readers on both sides of `policyVersion() > 0`: a never-mutated store is
// reported as "no rules" (readiness fail row, telemetry gauge 0); after the
// first rule mutation it is reported as loaded (ok row, gauge 1). The row is
// advisory, so neither state changes the overall readiness verdict.
func TestAuditPin_PolicyLoadedFollowsPolicyVersion(t *testing.T) {
	store := auditPinFreshPolicyStore(t)

	if ver, _ := store.policyVersion(); ver != 0 {
		t.Fatalf("precondition: a fresh store must be at version 0, got %d", ver)
	}
	row := auditPinPolicyLoadedRow(t)
	if row.Status != "fail" || row.Detail != "no rules" {
		t.Errorf("version 0: policy_loaded = %+v, want fail/\"no rules\"", row)
	}
	if got := readSupportHealthPolicyLoaded(); got != 0 {
		t.Errorf("version 0: support_health_policy_loaded = %v, want 0", got)
	}

	store.ReplaceAll([]PolicyRule{{Priority: 1, Name: "audit-pin-loaded", DestFQDN: "pin.example", Action: ActionAllow}})
	if ver, _ := store.policyVersion(); ver <= 0 {
		t.Fatalf("a rule mutation must advance the version, got %d", ver)
	}
	row = auditPinPolicyLoadedRow(t)
	if row.Status != "ok" || row.Detail != "" {
		t.Errorf("version > 0: policy_loaded = %+v, want ok with no detail", row)
	}
	if row.Class != readinessAdvisory {
		t.Errorf("policy_loaded class = %q, want %q (it must never gate readiness)", row.Class, readinessAdvisory)
	}
	if got := readSupportHealthPolicyLoaded(); got != 1 {
		t.Errorf("version > 0: support_health_policy_loaded = %v, want 1", got)
	}
}

// auditPinSink records the single value a support collector writes.
type auditPinSink struct{ v any }

func (s *auditPinSink) WriteJSON(v any) error { s.v = v; return nil }

type auditPinPolicySection struct {
	Version   int64 `json:"version"`
	RuleCount int   `json:"rule_count"`
	Truncated bool  `json:"truncated"`
	Rules     []struct {
		Priority       int    `json:"priority"`
		Name           string `json:"name"`
		Action         string `json:"action"`
		Enabled        bool   `json:"enabled"`
		HasSchedule    bool   `json:"has_schedule"`
		DestFQDN       string `json:"dest_fqdn"`
		SourceIdentity string `json:"source_identity"`
	} `json:"rules"`
}

func auditPinCollectPolicy(t *testing.T) auditPinPolicySection {
	t.Helper()
	sink := &auditPinSink{}
	res := policyCollector{}.Collect(context.Background(),
		support.CollectInput{Level: support.L1, Redactor: redaction.NewWithSalt([]byte("auditPin"))}, sink)
	if res.Status != support.StatusOK {
		t.Fatalf("policyCollector status = %v (%s), want OK", res.Status, res.Note)
	}
	raw, err := json.Marshal(sink.v)
	if err != nil {
		t.Fatalf("marshal section: %v", err)
	}
	var sec auditPinPolicySection
	if err := json.Unmarshal(raw, &sec); err != nil {
		t.Fatalf("decode section %s: %v", raw, err)
	}
	return sec
}

// TestAuditPin_SupportPolicyCollectorSummarizesEachRule pins the per-rule
// summary loop of the support bundle's policy section with rules installed by
// the test itself (draftTestSetup snapshots/restores the policy store and
// guarantees no draft is engaged, so listPolicyRules reads the running store).
// Each rule's match criteria survive into the summary, the enabled flag and the
// schedule presence are derived, and the authenticated user name — a
// sensitive field — never appears in the bundle verbatim.
func TestAuditPin_SupportPolicyCollectorSummarizesEachRule(t *testing.T) {
	draftTestSetup(t) // snapshots + empties the policy store, resets the draft

	if sec := auditPinCollectPolicy(t); sec.RuleCount != 0 || len(sec.Rules) != 0 {
		t.Fatalf("precondition: empty rulebase must summarize to no rules, got %+v", sec)
	}

	off := false
	const user = "audit-pin-user@example.test"
	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 1, Name: "audit-pin-drop", DestFQDN: "drop.pin.example", Action: ActionDrop, SourceIdentity: user},
		{Priority: 2, Name: "audit-pin-allow", DestFQDN: "allow.pin.example", Action: ActionAllow, Enabled: &off,
			Schedule: &PolicySchedule{Days: []string{"Mon"}}},
	})
	wantVer, _ := policyStore.policyVersion()

	sec := auditPinCollectPolicy(t)
	if sec.Version != wantVer || sec.RuleCount != 2 || sec.Truncated || len(sec.Rules) != 2 {
		t.Fatalf("section = %+v, want version %d with 2 untruncated rules", sec, wantVer)
	}
	drop, allow := sec.Rules[0], sec.Rules[1]
	if drop.Priority != 1 || drop.Name != "audit-pin-drop" || drop.Action != string(ActionDrop) ||
		drop.DestFQDN != "drop.pin.example" || !drop.Enabled || drop.HasSchedule {
		t.Errorf("drop rule summary = %+v", drop)
	}
	if drop.SourceIdentity == "" || drop.SourceIdentity == user {
		t.Errorf("source identity must be present but redacted, got %q", drop.SourceIdentity)
	}
	if allow.Priority != 2 || allow.Name != "audit-pin-allow" || allow.Action != string(ActionAllow) ||
		allow.Enabled || !allow.HasSchedule {
		t.Errorf("disabled scheduled rule summary = %+v, want enabled=false has_schedule=true", allow)
	}
}
