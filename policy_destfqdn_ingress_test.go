package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The destination matcher compares a rule's destFQDN with the request HOST: a
// DNS name or an IP literal, with the port, scheme and path already removed
// (matchDestNorm → hostutil.MatchFQDNNorm; the only wildcard is a leading
// "*."). Nothing at the rule doors checked the value, so a Drop rule written
// the way an operator copies a destination out of a browser or a log
// ("https://evil.example", "evil.example:443") was accepted, listed as
// written, and never matched: the traffic it names fell through to a lower
// rule or the default action.

const destFQDNRefusal = "destFQDN"

// unmatchableDestFQDNs can never equal, or be a "*." suffix of, a host the
// proxy can dial.
var unmatchableDestFQDNs = []string{
	"https://evil.example",      // a URL
	"http://evil.example/path",  // a URL with a path
	"evil.example/",             // trailing slash
	"evil.example:443",          // host:port
	"*.evil.example:443",        // wildcard with a port
	"192.0.2.7:8080",            // address:port
	"[2001:db8::1]:443",         // bracketed address with a port
	"192.0.2.0/24",              // a CIDR (destinations are matched by name)
	" evil.example",             // leading space
	"evil.example ",             // trailing space
	".evil.example",             // leading dot (the proxy-ACL habit)
	"evil..example",             // empty label
	"*evil.example",             // wildcard without the dot
	"**.evil.example",           // double wildcard
	"evil.*",                    // wildcard anywhere but the front
	"www.*.example",             // wildcard in the middle
	"evil.example,evil.invalid", // a list in one field
}

// matchableDestFQDNs are the forms the matcher does handle, which must keep
// being accepted.
var matchableDestFQDNs = []string{
	"", // any destination
	"*",
	"*.", // normalizes to "*"
	"evil.example",
	"EVIL.Example",
	"evil.example.", // root dot
	"*.evil.example",
	"*.evil.example.",
	"_dmarc.evil.example",
	"xn--bcher-kva.example",
	"bücher.example",
	"localhost",
	"192.0.2.7",
	"2001:db8::1",
	"2001:DB8:0::1",
	"[2001:db8::1]",
	"::ffff:192.0.2.7",
}

// destFQDNProbeHosts are hosts as the request path hands them to Evaluate.
var destFQDNProbeHosts = []string{
	"evil.example", "www.evil.example", "a.b.evil.example", "evil.invalid",
	"www.x.example", "192.0.2.7", "192.0.2.9", "2001:db8::1", "[2001:db8::1]",
}

func TestValidateRuleDestFQDN(t *testing.T) {
	for _, d := range unmatchableDestFQDNs {
		if err := validateRuleDestFQDN(d); err == nil {
			t.Errorf("destFQDN %q: accepted, want rejected", d)
		} else if !strings.Contains(err.Error(), destFQDNRefusal) {
			t.Errorf("destFQDN %q: the refusal should name the field, got %q", d, err)
		}
	}
	for _, d := range matchableDestFQDNs {
		if err := validateRuleDestFQDN(d); err != nil {
			t.Errorf("destFQDN %q: rejected (%v), want accepted", d, err)
		}
	}
}

// Negative control for the premise: every refused value really is inert at
// Evaluate, so refusing it on write removes nothing an operator could rely on.
func TestValidateRuleDestFQDN_RejectedValuesNeverMatch(t *testing.T) {
	for _, d := range unmatchableDestFQDNs {
		ps := &PolicyStore{silent: true}
		ps.ReplaceAll([]PolicyRule{{Priority: 1, Name: "inert", DestFQDN: d, Action: ActionDrop}})
		for _, host := range destFQDNProbeHosts {
			if m := ps.Evaluate("203.0.113.9", "", "unauth", host, nil); m != nil {
				t.Errorf("destFQDN %q matched host %q; the premise that it is inert is wrong", d, host)
			}
		}
	}
}

// TestDestFQDNIngress_UnmatchableValueRefusedOnEveryRuleDoor: create, update by
// priority and update by ID refuse a destFQDN no host can match. Before the
// check each of these answered 200 and stored a Drop rule that dropped nothing.
func TestDestFQDNIngress_UnmatchableValueRefusedOnEveryRuleDoor(t *testing.T) {
	pol005Setup(t)

	w := httptest.NewRecorder()
	apiPolicyCreate(w, jsonReq("POST", "/api/policy", map[string]any{"name": "fqdn-seed", "action": "Drop", "destFQDN": "*.Evil.Example."}))
	if w.Code != http.StatusOK {
		t.Fatalf("a matchable destFQDN must be accepted: %d %s", w.Code, w.Body.String())
	}
	seed := policyStore.List()[0]
	verdict := func(host string) string {
		m := policyStore.Evaluate("203.0.113.9", "", "unauth", host, nil)
		if m == nil {
			return "no rule matched"
		}
		return m.Rule.Name + ":" + string(m.Action)
	}
	if got := verdict("www.evil.example"); got != "fqdn-seed:Drop" {
		t.Fatalf("premise: the seed rule decides www.evil.example as %q, want fqdn-seed:Drop", got)
	}

	wantRefusal := func(t *testing.T, w *httptest.ResponseRecorder, door string) {
		t.Helper()
		if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), destFQDNRefusal) {
			return
		}
		t.Fatalf("%s = %d %s, want 400 naming destFQDN; www.evil.example is now decided %q",
			door, w.Code, strings.TrimSpace(w.Body.String()), verdict("www.evil.example"))
	}
	for i, d := range []string{"https://evil.example", "evil.example:443", ".evil.example", "evil.*"} {
		t.Run(d, func(t *testing.T) {
			w := httptest.NewRecorder()
			apiPolicyCreate(w, jsonReq("POST", "/api/policy", map[string]any{"name": "fqdn-bad-" + int64ToStr(int64(i)), "action": "Drop", "destFQDN": d}))
			wantRefusal(t, w, "create")

			body := map[string]any{"name": seed.Name, "action": "Drop", "destFQDN": d}
			w = httptest.NewRecorder()
			apiPolicyUpdate(w, jsonReq("PUT", "/api/policy?priority="+int64ToStr(int64(seed.Priority)), body))
			wantRefusal(t, w, "update ?priority=")

			w = httptest.NewRecorder()
			apiPolicyUpdate(w, jsonReq("PUT", "/api/policy?id="+seed.ID, body))
			wantRefusal(t, w, "update ?id=")
		})
	}
	if got := ruleNamesOf(policyStore.List()); got != "fqdn-seed" {
		t.Errorf("a refused write changed the rules: [%s]", got)
	}
	if got := verdict("www.evil.example"); got != "fqdn-seed:Drop" {
		t.Errorf("after the refused writes www.evil.example is decided %q, want fqdn-seed:Drop", got)
	}
}

// TestDestFQDNIngress_ImportDoorsRefuseUnmatchableValue: the check is part of
// the shared ingress core (POL-006), so a replace import is refused whole and a
// merge import skips the rule and says so.
func TestDestFQDNIngress_ImportDoorsRefuseUnmatchableValue(t *testing.T) {
	ingressFixture(t)
	rules := []PolicyRule{
		{Name: "pasted-url", Priority: 5, Action: ActionDrop, DestFQDN: "https://evil.example"},
		{Name: "keep", Priority: 9, Action: ActionDrop, DestFQDN: "keep.example"},
	}

	w := ingressImport(t, "mode=replace", "destfqdn/replace", rules)
	if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, `"pasted-url"`) || !strings.Contains(body, destFQDNRefusal) {
		t.Fatalf("replace import = %d, want 400 naming the rule and the field: %s", w.Code, body)
	}
	if got := ruleNamesOf(policyStore.List()); got != "quarantine" {
		t.Fatalf("a refused replace import changed the rules: [%s]", got)
	}

	w = ingressImport(t, "mode=merge", "destfqdn/merge", rules)
	if w.Code != http.StatusOK {
		t.Fatalf("merge import = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), destFQDNRefusal) {
		t.Errorf("merge import did not report the skipped rule: %s", w.Body.String())
	}
	if got := ingressVerdict("203.0.113.9", "keep.example"); got != "keep:Drop" {
		t.Errorf("the valid rule beside it was not applied: %q", got)
	}
	for _, r := range policyStore.List() {
		if r.Name == "pasted-url" {
			t.Fatalf("merge import installed a rule that matches nothing: destFQDN %q", r.DestFQDN)
		}
	}
}

// TestDestFQDNIngress_StoredRuleKeepsLoadingAndIsReported: the check lives at
// the operator doors only (POL-006: no ingress validation at a stored door). A
// policy file that already holds such a rule keeps loading, keeps the rule, and
// the log says the rule matches nothing.
func TestDestFQDNIngress_StoredRuleKeepsLoadingAndIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	body := `[{"priority":1,"name":"inert-dest","action":"Drop","destFQDN":"evil.example:443"},` +
		`{"priority":2,"name":"fine-dest","action":"Drop","destFQDN":"*.evil.example"}]`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ps := &PolicyStore{}
	out := captureLogger(t, func() {
		if err := ps.Load(path); err != nil {
			t.Fatalf("Load: %v", err)
		}
	})
	if got := ruleNamesOf(ps.List()); got != "inert-dest,fine-dest" {
		t.Fatalf("Load must keep both rules, got [%s]", got)
	}
	if !strings.Contains(out, `"inert-dest" never matches any destination`) {
		t.Errorf("no warning for the unmatchable rule; log was:\n%s", out)
	}
	if strings.Contains(out, `"fine-dest" never matches`) {
		t.Errorf("warned about a valid rule; log was:\n%s", out)
	}
}

// A rule saved before the doors refused such a value shows on Diagnostics; a
// disabled one and rules that can match do not.
func TestCheckPolicyInertDestinations(t *testing.T) {
	off := false
	rules := []PolicyRule{
		{Name: "fine", Action: ActionDrop, DestFQDN: "*.evil.example"},
		{Name: "any", Action: ActionAllow},
		{Name: "disabled", Action: ActionDrop, DestFQDN: "https://evil.example", Enabled: &off},
	}
	if got := checkPolicyInertDestinations(rules); len(got) != 0 {
		t.Fatalf("want no row, got %+v", got)
	}
	for range maxInertDestRulesShown + 2 {
		rules = append(rules, PolicyRule{Name: "pasted-url", Action: ActionDrop, DestFQDN: "https://evil.example"})
	}
	got := checkPolicyInertDestinations(rules)
	if len(got) != 1 || got[0].Status != diagWarn {
		t.Fatalf("want one warning, got %+v", got)
	}
	for _, want := range []string{"7 active policy rule(s)", `"pasted-url"`, `"https://evil.example"`, "and 2 more"} {
		if !strings.Contains(got[0].Message, want) {
			t.Errorf("message lacks %q: %s", want, got[0].Message)
		}
	}
}

// The row reaches the page operators read.
func TestDiagnostics_NamesAnInertDestinationRule(t *testing.T) {
	setupProxyTest(t)
	snapshotPolicyStoreForTest(t)
	policyStore.ReplaceAll([]PolicyRule{{Priority: 1, Name: "inert-on-disk", Action: ActionDrop, DestFQDN: "evil.example:443"}})
	for _, c := range buildOperatorContract().Checks {
		if c.Code == "policy_inert_destination" && strings.Contains(c.Message, `"inert-on-disk"`) {
			return
		}
	}
	t.Error("Diagnostics does not name the stored rule that matches nothing")
}
