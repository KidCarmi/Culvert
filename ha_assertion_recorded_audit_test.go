package main

// Codex P2 (PR #2171, f71682dc): an operator's assertion whose new scope was
// PERSISTED but whose resume then failed answered 409 with no audit entry.
// The new term and the cleared standby record stay durable, so a later
// attempt resumes leadership by rule 1 with nothing recording the operator
// who authorized it. The recorded assertion is audited on its own, whether or
// not the leadership it authorizes is exposed.

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// haPromoteAuditSince returns the detail of the newest cluster.ha-promote
// audit entry written at or after since ("" when there is none).
func haPromoteAuditSince(since int64) string {
	entries := auditGet() // newest first
	for i := range entries {
		if e := &entries[i]; e.TS >= since && e.Action == "cluster.ha-promote" {
			return e.Detail
		}
	}
	return ""
}

func TestAssertion_RecordedButNotResumedIsAudited(t *testing.T) {
	newRevalFixture(t, revalStandby)
	advance := decisionClock(t)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	// The assertion's scope is saved; the resume's own save then stalls past
	// the decision's deadline, so its exposure is refused.
	haAfterResumeSaveHook = func() {
		haAfterResumeSaveHook = nil
		advance(haDecisionMaxAge + time.Minute)
	}
	t.Cleanup(func() { haAfterResumeSaveHook = nil })

	since := time.Now().UnixMilli()
	code, body := postHAPromoteRaw(t)
	if globalHA.IsLeader() {
		t.Fatal("setup: the stalled resume must not expose the leader role")
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg == nil || cfg.StandbySynced || cfg.StandbyAddr != "" || cfg.FormerStandbyAddr != revalStandby {
		t.Fatalf("setup: the assertion's scope must be persisted (standby record cleared); cfg=%+v err=%v", cfg, err)
	}
	if code != http.StatusConflict {
		t.Errorf("status = %d, want 409: this node does not lead yet; body=%q", code, body)
	}
	if !strings.Contains(body, "recorded") {
		t.Errorf("the response must say the assertion was recorded and leadership resumes on the next attempt; got %q", body)
	}
	detail := haPromoteAuditSince(since)
	if !strings.Contains(detail, "RECORDED") {
		t.Fatalf("no audit entry records the operator's persisted assertion; newest cluster.ha-promote detail = %q", detail)
	}
	// What the response promises: the next attempt resumes the recorded
	// scope by itself (rule 1), with no further assertion.
	resumeLeadershipAttempt()
	if !globalHA.IsLeader() {
		t.Fatalf("the next attempt did not resume the recorded assertion's scope; status %+v", globalHA.Status())
	}
}

// Control: an assertion refused before anything was saved (the peer answers,
// so it is not gone) is audited as refused, never as recorded.
func TestAssertion_RefusedBeforeTheSaveIsNotReportedRecorded(t *testing.T) {
	f := newRevalFixture(t, revalStandby)
	resumeLeadershipAttempt()
	f.peerAlive = true
	since := time.Now().UnixMilli()
	code, body := postHAPromoteRaw(t)
	if code != http.StatusConflict {
		t.Fatalf("status = %d; body=%q", code, body)
	}
	detail := haPromoteAuditSince(since)
	if !strings.Contains(detail, "REFUSED") || strings.Contains(detail, "RECORDED") || strings.Contains(body, "recorded") {
		t.Errorf("an assertion that persisted nothing must be audited refused, not recorded; body=%q audit=%q", body, detail)
	}
}
