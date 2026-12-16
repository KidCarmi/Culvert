package main

// ADR-0064 part D6e: a legacy resume on an operator's assertion arms the
// publication gate. The assertion says the standby is gone; nothing says it
// did not lead meanwhile. The arming is durable before the assertion's new
// scope is saved, because once saved a later attempt resumes that scope by
// rule 1 with no assertion left to arm on.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// assertedFixture is a restarted legacy leader with a synced standby on
// record, revalidating, on an armed ancestry store; it returns the boot
// lineage.
func assertedFixture(t *testing.T) ancestry.Lineage {
	t.Helper()
	boot := promotionFixture(t)
	newRevalFixture(t, revalStandby)
	if resumeLeadershipAttempt() {
		t.Fatal("setup: the node must be revalidating")
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatalf("setup: armed before the assertion: %+v", st)
	}
	return boot
}

func TestPublishGate_AnAssertionArmsTheGate(t *testing.T) {
	boot := assertedFixture(t)
	code, body := postHAPromoteRaw(t)
	if code != http.StatusOK || !globalHA.IsLeader() {
		t.Fatalf("setup: the assertion must resume leadership; %d %q", code, body)
	}
	st := readGate(t, dataDir)
	if !st.Armed || st.Lineage != boot || st.Reason != publishGateArmAsserted || st.Source != nil {
		t.Fatalf("gate after the assertion: %+v (boot %s)", st, boot)
	}
}

// The gate cannot be written: the assertion records nothing (no new term, the
// standby record kept), leads nothing, and is not reported as recorded.
func TestPublishGate_AnAssertionWhoseGateCannotBeWrittenRecordsNothing(t *testing.T) {
	assertedFixture(t)
	failWritesTo(t, haPublishGateFile)
	since := time.Now().UnixMilli()
	code, body := postHAPromoteRaw(t)
	if globalHA.IsLeader() || code == http.StatusOK {
		t.Fatalf("led with no durable arming: %d %q", code, body)
	}
	cfg, err := loadHAConfig()
	if err != nil || cfg == nil || cfg.Term != 5 || cfg.StandbyAddr != revalStandby {
		t.Fatalf("the assertion's scope was saved without its arming: %+v %v", cfg, err)
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatalf("armed in memory with nothing on disk: %+v", st)
	}
	if strings.Contains(body, "recorded") || strings.Contains(haPromoteAuditSince(since), "RECORDED") {
		t.Fatalf("reported as recorded: %q", body)
	}
}

// The assertion's scope is saved but its resume fails; the next attempt
// resumes that scope by rule 1, with no assertion, and the arming the
// assertion made is still in force.
func TestPublishGate_ARecordedAssertionStaysArmedForTheResumeAfterIt(t *testing.T) {
	boot := assertedFixture(t)
	advance := decisionClock(t)
	haAfterResumeSaveHook = func() {
		haAfterResumeSaveHook = nil
		advance(haDecisionMaxAge + time.Minute)
	}
	t.Cleanup(func() { haAfterResumeSaveHook = nil })
	postHAPromoteRaw(t)
	if globalHA.IsLeader() {
		t.Fatal("setup: the stalled resume must not lead")
	}
	if !resumeLeadershipAttempt() && !globalHA.IsLeader() {
		t.Fatal("setup: the next attempt must resume the recorded scope")
	}
	if st := readGate(t, dataDir); !st.Armed || st.Lineage != boot || st.Reason != publishGateArmAsserted {
		t.Fatalf("the rule-1 resume of an asserted scope is not armed: %+v", st)
	}
}

// Control: a resume on evidence arms nothing. With no standby ever on record
// (rule 1) the node resumes by itself.
func TestPublishGate_AResumeOnEvidenceDoesNotArm(t *testing.T) {
	promotionFixture(t)
	newRevalFixture(t, "")
	resumeLeadershipAttempt()
	if !globalHA.IsLeader() {
		t.Fatal("setup: rule 1 must resume")
	}
	if st, _ := livePublicationGate().snapshot(); st.Armed {
		t.Fatalf("armed on evidence: %+v", st)
	}
}
