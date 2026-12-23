package main

import (
	"strings"
	"testing"
	"time"
)

// A schedule's day names and time bounds are matched as TEXT (policy.go:
// scheduleDayMatchWeekday compares against "Mon".."Sun"; a bound that is not
// zero-padded "HH:MM" falls to scheduleTimeMatchLegacy's string comparison).
// A value outside those vocabularies is therefore not an error at match time:
// it is a different schedule from the one written. These tests pin both
// halves: what the engine does with such a schedule, and that the operator
// doors refuse it, as they already refuse a timezone the node cannot load.

// misreadSchedules are schedules whose written meaning and matched meaning
// differ. at is an instant (UTC) at which the two disagree; wantAsWritten is
// what the schedule says about that instant.
var misreadSchedules = []struct {
	name          string
	sched         PolicySchedule
	at            time.Time
	wantAsWritten bool
	refusal       string
}{
	{
		// "9:00" > "17:00" as strings, so the window is read as OVERNIGHT:
		// active 00:00-16:59. An Allow for office hours is open at 03:00.
		name:          "unpadded start opens the window overnight",
		sched:         PolicySchedule{TimeStart: "9:00", TimeEnd: "17:00"},
		at:            time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC),
		wantAsWritten: false,
		refusal:       "timeStart",
	},
	{
		// The other direction: "08:00" <= "9:30" as strings, so the window is
		// read as 08:00-23:59. An Allow for 08:00-09:30 is still open at 20:00.
		name:          "unpadded end keeps the window open all evening",
		sched:         PolicySchedule{TimeStart: "08:00", TimeEnd: "9:30"},
		at:            time.Date(2026, 12, 10, 20, 0, 0, 0, time.UTC),
		wantAsWritten: false,
		refusal:       "timeEnd",
	},
	{
		// A full day name never equals a three-letter one, so the rule is
		// inert: a Drop scoped to Thursdays drops nothing on Thursday.
		name:          "full day name never matches",
		sched:         PolicySchedule{Days: []string{"Thursday"}},
		at:            time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC), // a Thursday
		wantAsWritten: true,
		refusal:       "days",
	},
	{
		name:          "padded day name never matches",
		sched:         PolicySchedule{Days: []string{" Thu"}},
		at:            time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC),
		wantAsWritten: true,
		refusal:       "days",
	},
}

// TestSchedule_EngineMisreadsMalformedWindow documents the match-time half:
// the engine's verdict for each schedule is the OPPOSITE of what it says.
// This is the hazard, not the fix; it holds before and after the door check.
func TestSchedule_EngineMisreadsMalformedWindow(t *testing.T) {
	for _, tc := range misreadSchedules {
		t.Run(tc.name, func(t *testing.T) {
			sched := tc.sched
			if got := matchScheduleAt(&sched, tc.at); got == tc.wantAsWritten {
				t.Fatalf("matchScheduleAt(%+v, %s) = %v: the engine now reads this schedule as written; move it out of misreadSchedules",
					tc.sched, tc.at.Format(time.RFC3339), got)
			}
		})
	}
}

// TestRuleIngress_RefusesScheduleTheEngineMisreads is the door half: every
// schedule above is refused for both rule types, naming the offending field.
func TestRuleIngress_RefusesScheduleTheEngineMisreads(t *testing.T) {
	for _, tc := range misreadSchedules {
		t.Run(tc.name, func(t *testing.T) {
			sched := tc.sched
			access := PolicyRule{Name: "office-hours", Action: ActionAllow, Schedule: &sched}
			if err := validateRuleIngress(access); err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("access rule with schedule %+v: validateRuleIngress = %v, want a refusal naming %q", tc.sched, err, tc.refusal)
			}
			auth := authRule() // valid without a schedule (authpolicy_slice4_test.go)
			if err := validateRuleIngress(auth); err != nil {
				t.Fatalf("auth fixture is not valid on its own: %v", err)
			}
			auth.Schedule = &sched
			if err := validateRuleIngress(auth); err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("auth rule with schedule %+v: validateRuleIngress = %v, want a refusal naming %q", tc.sched, err, tc.refusal)
			}
			// Stored data has no caller to tell: the validator that judges a
			// rollback snapshot and a draft's inherited rules must keep
			// accepting it, or the rule is dropped / the draft is stranded.
			if err := validateStoredPolicyRule(access, nil, -1); err != nil {
				t.Errorf("stored access rule with schedule %+v: validateStoredPolicyRule = %v, want accepted", tc.sched, err)
			}
		})
	}
}

// TestRuleIngress_AcceptsEveryScheduleTheEditorsSend is the negative control:
// the vocabulary both admin UIs emit, and the documented "empty = any" shapes,
// keep being accepted.
func TestRuleIngress_AcceptsEveryScheduleTheEditorsSend(t *testing.T) {
	for _, sched := range []PolicySchedule{
		{},
		{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}},
		{Days: []string{"mon", "FRI"}}, // the matcher folds case
		{TimeStart: "09:00", TimeEnd: "17:00"},
		{TimeStart: "22:00", TimeEnd: "06:00"}, // overnight
		{TimeStart: "00:00", TimeEnd: "24:00"}, // the full-day idiom
		{TimeStart: "09:00"},                   // half-set: documented "empty = any"
		{TimeEnd: "17:00"},
		{Days: []string{"Mon"}, TimeStart: "09:00", TimeEnd: "17:00", Timezone: "UTC"},
	} {
		sched := sched
		rule := PolicyRule{Name: "office-hours", Action: ActionAllow, Schedule: &sched}
		if err := validateRuleIngress(rule); err != nil {
			t.Errorf("schedule %+v: validateRuleIngress = %v, want accepted", sched, err)
		}
	}
}
