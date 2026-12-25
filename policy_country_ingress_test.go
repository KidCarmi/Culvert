package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestValidateRuleDestCountry(t *testing.T) {
	for _, ok := range []string{"US", "gb", "DE", "RU", "XK", "EU", "AP", "TW", "PS", "HK", "SS", "CW", "AQ"} {
		if err := validateRuleDestCountry([]string{ok}); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	refused := func(hint string, codes ...string) {
		for _, bad := range codes {
			err := validateRuleDestCountry([]string{"US", bad})
			if err == nil || !strings.Contains(err.Error(), hint) {
				t.Errorf("%q: err = %v, want one naming %s", bad, err, hint)
			}
		}
	}
	refused(`"GB"`, "UK", "uk")
	refused(`"MM"`, "BU")
	refused("two-letter", "USA", "Germany", " RU", "RU,CN", "", "X1", "ZZ", "QQ", "é")
	if err := validateRuleDestCountry(nil); err != nil {
		t.Errorf("no country: %v", err)
	}
}

// Every door an operator submits a rule through refuses the code; the premise
// (it matches no code a database returns) is checked beside it.
func TestRuleDoors_RefuseAnUnknownCountry(t *testing.T) {
	if matchCountry([]string{"UK"}, "GB") {
		t.Fatal("premise: the matcher does not translate UK")
	}
	setupProxyTest(t)
	snapshotPolicyStoreForTest(t)
	create := func(code string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		apiPolicyCreate(w, jsonReq(http.MethodPost, "/api/policy",
			map[string]any{"name": "geo-" + code, "action": "Drop", "destCountry": []string{code}}))
		return w
	}
	if w := create("UK"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"GB"`) {
		t.Errorf("create with UK: %d %s, want 400 naming GB", w.Code, w.Body.String())
	}
	if w := create("GB"); w.Code >= http.StatusMultipleChoices {
		t.Errorf("control: create with GB: %d %s", w.Code, w.Body.String())
	}
	auth := authCRRuleForSubject("10.0.0.0/8")
	auth.DestCountry = []string{"UK"}
	if err := validateRuleIngress(auth); err == nil {
		t.Error("a sign-in rule with an unknown country was accepted")
	}
}

func TestCDRPolicyAdd_RefusesRulesThatCannotMatch(t *testing.T) {
	for name, c := range map[string]struct {
		rule CDRPolicyRule
		code int
	}{
		"country":        {CDRPolicyRule{DestCountry: []string{"UK"}}, http.StatusBadRequest},
		"source range":   {CDRPolicyRule{SourceIP: "10.0.0.1-10.0.0.9"}, http.StatusBadRequest},
		"pasted URL":     {CDRPolicyRule{DestFQDN: "https://files.example"}, http.StatusBadRequest},
		"category any":   {CDRPolicyRule{DestCategory: "any"}, http.StatusBadRequest},
		"control: valid": {CDRPolicyRule{SourceIP: "10.0.0.0/8", DestFQDN: "*.files.example", DestCategory: "Any", DestCountry: []string{"GB"}}, http.StatusOK},
	} {
		resetCDRState(t)
		c.rule.Name, c.rule.Mode, c.rule.Priority = "r", "ENFORCE", 10
		if w := postCDRPolicy(t, c.rule); w.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, w.Code, strings.TrimSpace(w.Body.String()), c.code)
		}
	}
}

// Each class of stored value the doors refuse gets its own row, and a rule set
// the doors accept gets none.
func TestDiagnostics_NamesStoredRulesTheDoorsRefuse(t *testing.T) {
	setupProxyTest(t)
	snapshotPolicyStoreForTest(t)
	off := false
	sched := func(tz, day, start string) *PolicySchedule {
		return &PolicySchedule{Timezone: tz, Days: []string{day}, TimeStart: start, TimeEnd: "17:00"}
	}
	auth := authCRRuleForSubject("10.0.0.0/8")
	auth.Priority, auth.SSLAction, auth.SourceIP = 90, "inspect", "x" // unused on a sign-in rule
	fine := []PolicyRule{
		{Priority: 1, Name: "fine", Action: ActionAllow, SourceIP: "10.0.0.5", DestCountry: []string{"gb", "XK"}, SSLAction: SSLInspect, Schedule: sched("UTC", "Mon", "09:00")},
		{Priority: 2, Name: "off", Action: ActionDrop, DestCountry: []string{"UK"}, SourceIP: "bad", SSLAction: "x", Enabled: &off},
		auth,
	}
	rows := func(rules []PolicyRule) map[string]string {
		policyStore.ReplaceAll(rules)
		got := map[string]string{}
		for _, c := range buildOperatorContract().Checks {
			if strings.HasPrefix(c.Code, "policy_inert_") || c.Code == "policy_ssl_action_unrecognized" || c.Code == "policy_schedule_invalid" {
				if c.Status != diagWarn || c.OperatorAction == "" {
					t.Errorf("%s: status %s, action %q", c.Code, c.Status, c.OperatorAction)
				}
				got[c.Code] = c.Message
			}
		}
		return got
	}
	if got := rows(fine); len(got) != 0 {
		t.Fatalf("control: rows for rules the doors accept: %v", got)
	}
	bad := slices.Clone(fine)
	bad = append(bad,
		PolicyRule{Priority: 3, Name: "geo", Action: ActionDrop, DestCountry: []string{"RU", "UK"}},
		PolicyRule{Priority: 4, Name: "src", Action: ActionDrop, SourceIP: "10.0.0.1-10.0.0.9"},
		PolicyRule{Priority: 5, Name: "ssl", Action: ActionAllow, SSLAction: "inspect"},
		PolicyRule{Priority: 6, Name: "tz", Action: ActionDrop, Schedule: sched("Europe/Berlinn", "Mon", "09:00")},
		PolicyRule{Priority: 7, Name: "day", Action: ActionDrop, Schedule: sched("UTC", "Monday", "09:00")},
		PolicyRule{Priority: 8, Name: "hour", Action: ActionDrop, Schedule: sched("UTC", "Mon", "9:00")},
	)
	got := rows(bad)
	for code, wants := range map[string][]string{
		"policy_inert_country":           {`"geo"`, `"UK"`, "1 active"},
		"policy_inert_source":            {`"src"`, `"10.0.0.1-10.0.0.9"`},
		"policy_ssl_action_unrecognized": {`"ssl"`, `"inspect"`, "1 active"},
		"policy_schedule_invalid":        {`"tz"`, "Europe/Berlinn", `"day"`, `"hour"`, "3 active"},
	} {
		for _, w := range wants {
			if !strings.Contains(got[code], w) {
				t.Errorf("%s lacks %s: %q", code, w, got[code])
			}
		}
	}
	if len(got) != 4 {
		t.Errorf("rows = %v, want exactly the four", got)
	}
}
