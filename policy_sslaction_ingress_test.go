package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The tunnel decision reads a rule's sslAction with an exact comparison
// (resolveSSLDecision: only "Inspect" inspects; everything else is a bypass),
// and nothing at the rule doors checked the value. A rule submitted as
// "inspect" was therefore accepted, listed with that value, and never
// decrypted: no threat, DLP or file scanning on the traffic it allows. The
// request log prints the decision in lower case ("inspect"), which is the
// spelling an operator is most likely to copy into an API call.

const sslActionRefusal = "sslAction must be Inspect or Bypass"

// sslActionTunnelDecision is what a CONNECT matching the stored rule gets.
func sslActionTunnelDecision(host string) string {
	m := policyStore.Evaluate("203.0.113.9", "", "", host, nil)
	if m == nil {
		return "no rule matched"
	}
	return string(resolveSSLDecision(m, host, "203.0.113.9").Action)
}

// TestSSLActionIngress_UnrecognisedValueRefusedOnEveryRuleDoor: create, update
// by priority and update by ID refuse an sslAction that is not exactly
// "Inspect" or "Bypass" (or absent), and the refused write stores nothing.
func TestSSLActionIngress_UnrecognisedValueRefusedOnEveryRuleDoor(t *testing.T) {
	pol005Setup(t)

	// The three accepted spellings keep working; absent means Bypass.
	var seed PolicyRule
	for i, v := range []string{"", "Bypass", "Inspect"} {
		w := httptest.NewRecorder()
		apiPolicyCreate(w, jsonReq("POST", "/api/policy", map[string]any{
			"name": "ssl-ok-" + string(rune('a'+i)), "action": "Allow", "destFQDN": "ok" + string(rune('a'+i)) + ".ssl.test", "sslAction": v,
		}))
		if w.Code != http.StatusOK {
			t.Fatalf("sslAction %q must be accepted: %d %s", v, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), &seed); err != nil {
			t.Fatalf("decode created rule: %v", err)
		}
	}
	if got := sslActionTunnelDecision("okc.ssl.test"); got != string(SSLInspect) {
		t.Fatalf(`premise: an exact "Inspect" rule decides %q, want Inspect`, got)
	}

	wantRefusal := func(t *testing.T, w *httptest.ResponseRecorder, door, host string) {
		t.Helper()
		if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), sslActionRefusal) {
			return
		}
		t.Fatalf("%s = %d %s, want 400 %q; a CONNECT to %s is now decided %q",
			door, w.Code, strings.TrimSpace(w.Body.String()), sslActionRefusal, host, sslActionTunnelDecision(host))
	}

	for i, v := range []string{"inspect", "INSPECT", "bypass", "Decrypt", " Inspect"} {
		t.Run(v, func(t *testing.T) {
			name, host := "ssl-bad-"+int64ToStr(int64(i)), "bad.ssl.test"
			w := httptest.NewRecorder()
			apiPolicyCreate(w, jsonReq("POST", "/api/policy", map[string]any{
				"name": name, "action": "Allow", "destFQDN": host, "sslAction": v,
			}))
			wantRefusal(t, w, "create", host)

			body := map[string]any{"name": seed.Name, "action": "Allow", "destFQDN": seed.DestFQDN, "sslAction": v}
			w = httptest.NewRecorder()
			apiPolicyUpdate(w, jsonReq("PUT", "/api/policy?priority="+int64ToStr(int64(seed.Priority)), body))
			wantRefusal(t, w, "update ?priority=", seed.DestFQDN)

			w = httptest.NewRecorder()
			apiPolicyUpdate(w, jsonReq("PUT", "/api/policy?id="+seed.ID, body))
			wantRefusal(t, w, "update ?id=", seed.DestFQDN)
		})
	}

	for _, r := range policyStore.List() {
		if strings.HasPrefix(r.Name, "ssl-bad-") {
			t.Errorf("a refused create landed: %q", r.Name)
		}
		if r.SSLAction != "" && r.SSLAction != SSLInspect && r.SSLAction != SSLBypass {
			t.Errorf("a refused write left rule %q with sslAction %q", r.Name, r.SSLAction)
		}
	}
}

// TestSSLActionIngress_ImportDoorsRefuseUnrecognisedValue: the check is part of
// the shared ingress core (POL-006), so a replace import is refused whole and a
// merge import skips the rule and says so.
func TestSSLActionIngress_ImportDoorsRefuseUnrecognisedValue(t *testing.T) {
	ingressFixture(t)
	rules := []PolicyRule{
		{Name: "sloppy", Priority: 5, Action: ActionAllow, DestFQDN: "sloppy.ssl.test", SSLAction: "inspect"},
		{Name: "keep", Priority: 9, Action: ActionAllow, DestFQDN: "keep.ssl.test", SSLAction: SSLInspect},
	}

	w := ingressImport(t, "mode=replace", "sslaction/replace", rules)
	if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, `"sloppy"`) || !strings.Contains(body, sslActionRefusal) {
		t.Fatalf("replace import = %d, want 400 naming the rule and the reason: %s", w.Code, body)
	}
	if got := ruleNamesOf(policyStore.List()); got != "quarantine" {
		t.Fatalf("a refused replace import changed the rules: [%s]", got)
	}

	w = ingressImport(t, "mode=merge", "sslaction/merge", rules)
	if w.Code != http.StatusOK {
		t.Fatalf("merge import = %d, want 200: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), sslActionRefusal) {
		t.Errorf("merge import did not report the skipped rule: %s", w.Body.String())
	}
	for _, r := range policyStore.List() {
		if r.Name == "sloppy" {
			t.Fatalf("merge import installed the rule; a CONNECT to it is decided %q", sslActionTunnelDecision("sloppy.ssl.test"))
		}
	}
	if got := sslActionTunnelDecision("keep.ssl.test"); got != string(SSLInspect) {
		t.Errorf("the valid rule beside it was not applied: decision %q", got)
	}
}

// TestSSLActionIngress_StoredRuleKeepsLoading: the check lives at the operator
// doors only. A rule already on disk or arriving from a control plane with an
// unrecognised sslAction is kept, not dropped (POL-006: no ingress validation
// at a stored or wire door).
func TestSSLActionIngress_StoredRuleKeepsLoading(t *testing.T) {
	pol005Setup(t)
	policyStore.ReplaceAll([]PolicyRule{{Name: "stored", Priority: 1, Action: ActionDrop, DestFQDN: "stored.ssl.test", SSLAction: "inspect"}})
	if got := ruleNamesOf(policyStore.List()); got != "stored" {
		t.Fatalf("a stored rule with an unrecognised sslAction was dropped: [%s]", got)
	}
	if m := policyStore.Evaluate("203.0.113.9", "", "", "stored.ssl.test", nil); m == nil || m.Action != ActionDrop {
		t.Fatalf("the stored rule no longer decides its traffic: %+v", m)
	}
}
