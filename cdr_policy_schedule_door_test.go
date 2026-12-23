package main

// cdr_policy_schedule_door_test.go: the CDR policy door refuses a schedule the
// matcher misreads.
//
// A CDR rule's schedule is evaluated by the SAME matcher as an access or auth
// rule's (CDRPolicyStore.Evaluate calls matchSchedule), so it is misread in the
// same ways: an unknown day name matches no weekday, a bound that is not
// zero-padded "HH:MM" is compared as text, an unloadable timezone is evaluated
// in UTC. validateRuleIngress refuses those for access and auth rules;
// POST /api/cdr/policies ran no schedule check at all.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/KidCarmi/Sluice/proto/sluicev1"
)

func postCDRPolicy(t *testing.T, rule CDRPolicyRule) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("marshal rule: %v", err)
	}
	w := httptest.NewRecorder()
	apiCDRPolicies(w, newAdminRequest(http.MethodPost, "/api/cdr/policies", body))
	return w
}

// TestCDRPolicyAdd_RefusesScheduleTheEngineMisreads: each schedule below is
// refused with a message naming the field, and nothing is stored.
func TestCDRPolicyAdd_RefusesScheduleTheEngineMisreads(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sched   PolicySchedule
		refusal string
	}{
		{"full day name", PolicySchedule{Days: []string{"Thursday"}}, "days"},
		{"unpadded start", PolicySchedule{TimeStart: "9:00", TimeEnd: "17:00"}, "timeStart"},
		{"unpadded end", PolicySchedule{TimeStart: "08:00", TimeEnd: "9:30"}, "timeEnd"},
		{"unknown timezone", PolicySchedule{Timezone: "Europe/Pariss"}, "timezone"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetCDRState(t)
			sched := tc.sched
			w := postCDRPolicy(t, CDRPolicyRule{Name: "window", Priority: 10, Mode: "BYPASS_WITH_REPORT", Schedule: &sched})
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.refusal) {
				t.Errorf("schedule %+v: status %d body %q, want 400 naming %q", tc.sched, w.Code, w.Body.String(), tc.refusal)
			}
			if n := len(cdrPolicyStore.List()); n != 0 {
				t.Errorf("schedule %+v: %d rule(s) stored, want none", tc.sched, n)
			}
		})
	}
}

// TestCDRPolicyAdd_FullDayNamesMustNotInstallAnInertEnforceRule is the
// end-to-end consequence, chosen to be independent of the wall clock: an
// ENFORCE rule scoped to all seven days, spelled in full, matches on no day.
// Once installed, every download falls through to the default mode, here
// REPORT_ONLY, which lets active content through.
func TestCDRPolicyAdd_FullDayNamesMustNotInstallAnInertEnforceRule(t *testing.T) {
	resetCDRState(t)
	days := []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
	w := postCDRPolicy(t, CDRPolicyRule{Name: "always-enforce", Priority: 10, Mode: "ENFORCE", Schedule: &PolicySchedule{Days: days}})
	if w.Code == http.StatusBadRequest {
		return // refused at the door: nothing inert was installed
	}
	dec := cdrPolicyStore.Evaluate("192.0.2.10", "alice", "", "files.example", nil, CDRConfig{DefaultMode: "REPORT_ONLY"})
	t.Fatalf("POST answered %d and installed a rule that never fires: decision source=%q mode=%v (want the rule's ENFORCE, got the default %v)",
		w.Code, dec.Source, dec.Mode, pb.Mode_REPORT_ONLY)
}

// Negative control: the shapes the editor sends keep being accepted, and a
// rule with no schedule is untouched.
func TestCDRPolicyAdd_AcceptsWellFormedSchedules(t *testing.T) {
	for i, sched := range []*PolicySchedule{
		nil,
		{},
		{Days: []string{"Mon", "fri"}},
		{TimeStart: "09:00", TimeEnd: "17:00", Timezone: "UTC"},
		{TimeStart: "22:00", TimeEnd: "06:00"},
		{TimeStart: "00:00", TimeEnd: "24:00"},
		{TimeStart: "09:00"}, // half-set: accepted, as validateRuleIngress accepts it
	} {
		resetCDRState(t)
		w := postCDRPolicy(t, CDRPolicyRule{Name: "ok", Priority: 10, Mode: "ENFORCE", Schedule: sched})
		if w.Code != http.StatusOK {
			t.Errorf("case %d schedule %+v: status %d body %q, want 200", i, sched, w.Code, w.Body.String())
		}
	}
}

// The name check moved into the same door helper; its answer is unchanged.
func TestCDRPolicyAdd_EmptyNameAnswerUnchanged(t *testing.T) {
	resetCDRState(t)
	w := postCDRPolicy(t, CDRPolicyRule{Name: "  ", Mode: "ENFORCE"})
	if w.Code != http.StatusBadRequest || strings.TrimSpace(w.Body.String()) != "name is required" {
		t.Fatalf("status %d body %q, want 400 \"name is required\"", w.Code, w.Body.String())
	}
}
