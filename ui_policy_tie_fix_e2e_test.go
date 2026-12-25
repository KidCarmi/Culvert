//go:build uie2e

package main

// ui_policy_tie_fix_e2e_test.go — live-browser proof that a policy_priority_ties
// warning can be resolved from the GUI. Drag and move refuse rules that share a
// priority, so the editor exposes a Priority field for a tied rule; the Edit
// button must open the rule on its row (not the first rule stored at that
// priority), and saving a free priority on the first tied rule must clear the
// tie without changing the evaluation order.

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUIE2E_PolicyTie_ResolvedFromEditor(t *testing.T) {
	const adminUser, pass = "admin-tiefix-e2e", "Tiefix-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials

	snapshotPolicyForIDTest(t)
	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 1, Name: "before", Action: ActionAllow, DestFQDN: "z.example.com"},
		{Priority: 5, Name: "tie-first", Action: ActionAllow, DestFQDN: "a.example.com"},
		{Priority: 5, Name: "tie-second", Action: ActionDrop, DestFQDN: "b.example.com"},
		{Priority: 9, Name: "after", Action: ActionAllow, DestFQDN: "c.example.com"},
	})
	if policyStore.priorityTiedRuleCount() != 2 {
		t.Fatalf("seed: want 2 tied rules, got %d", policyStore.priorityTiedRuleCount())
	}
	ids := map[string]string{}
	seeded := policyStore.List()
	for i := range seeded {
		ids[seeded[i].Name] = seeded[i].ID
	}

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)
	seedUIRoster(t, adminUser, "viewer-tiefix-e2e", pass)

	browser := uiE2EBrowser(t)
	assert := playwright.NewPlaywrightAssertions(8000)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)

	if err := page.Locator(`.nav-item[data-view="policy"]`).First().Click(); err != nil {
		t.Fatalf("open policy panel: %v", err)
	}
	if err := assert.Locator(page.Locator("#pol-table")).ToContainText("tie-second"); err != nil {
		t.Fatalf("tied rule should appear in the table: %v", err)
	}
	editRow := func(name string) {
		t.Helper()
		if err := page.Locator(`tr[data-rule-id="` + ids[name] + `"] button[data-click="editPolicy"]`).Click(); err != nil {
			t.Fatalf("click Edit on %s: %v", name, err)
		}
		if err := assert.Locator(page.Locator("#policy-form-title")).ToHaveText("Edit Rule: " + name); err != nil {
			t.Fatalf("Edit on %s opened the wrong rule: %v", name, err)
		}
	}

	// The SECOND tied rule opens itself (not the first rule at priority 5) and
	// points the operator at the first rule; its priority is not editable.
	editRow("tie-second")
	if err := assert.Locator(page.Locator("#pol-tie-hint")).ToContainText(`edit "tie-first"`); err != nil {
		t.Fatalf("hint should point at the first tied rule: %v", err)
	}
	if err := assert.Locator(page.Locator("#pol-tie-priority")).ToBeDisabled(); err != nil {
		t.Fatalf("priority must not be editable on a non-first tied rule: %v", err)
	}
	if _, err := page.Evaluate(`() => cancelPolicyEdit()`); err != nil {
		t.Fatalf("cancel: %v", err)
	}

	// The first tied rule shows an editable field and the order-preserving range.
	editRow("tie-first")
	if err := assert.Locator(page.Locator("#pol-tie-priority")).ToBeEnabled(); err != nil {
		t.Fatalf("priority should be editable on the first tied rule: %v", err)
	}
	if err := assert.Locator(page.Locator("#pol-tie-hint")).ToContainText("from 2 to 4 keeps the current evaluation order"); err != nil {
		t.Fatalf("hint should name the order-preserving free range: %v", err)
	}
	if err := page.Locator("#pol-tie-priority").Fill("4"); err != nil {
		t.Fatalf("fill priority: %v", err)
	}
	if err := page.Locator("#policy-submit-btn").Click(); err != nil {
		t.Fatalf("save: %v", err)
	}

	// A successful save resets the editor to Add mode (submitPolicyRule).
	if err := assert.Locator(page.Locator("#policy-form-title")).ToHaveText("Add Policy Rule"); err != nil {
		t.Fatalf("save did not complete: %v", err)
	}
	assertPolicyTieResolved(t, ids)

	// A rule with a unique priority never shows the field.
	editRow("after")
	if err := assert.Locator(page.Locator("#pol-tie-row")).ToBeHidden(); err != nil {
		t.Fatalf("priority field must stay hidden for a rule with a unique priority: %v", err)
	}
}

// assertPolicyTieResolved checks the rulebase after the GUI save: no tie, every
// rule kept its identity, only tie-first moved (to 4), and the evaluation order
// is unchanged.
func assertPolicyTieResolved(t *testing.T, ids map[string]string) {
	t.Helper()
	if n := policyStore.priorityTiedRuleCount(); n != 0 {
		t.Fatalf("tie not resolved from the GUI: %d tied rules remain", n)
	}
	want := map[string]int{"before": 1, "tie-first": 4, "tie-second": 5, "after": 9}
	rules := policyStore.List()
	var order []string
	for i := range rules {
		r := &rules[i]
		order = append(order, r.Name)
		if r.ID != ids[r.Name] || r.Priority != want[r.Name] {
			t.Errorf("%s after save: id=%s priority=%d; want id=%s priority=%d", r.Name, r.ID, r.Priority, ids[r.Name], want[r.Name])
		}
	}
	if got := strings.Join(order, ","); got != "before,tie-first,tie-second,after" {
		t.Errorf("evaluation order changed: %s", got)
	}
}

// Another administrator deletes the first tied rule while it is open. The save
// is refused with a version conflict, and the form is re-bound to the new
// version so a deliberate retry works. That retry must not go through on
// ?priority=5: the only rule left there is a different one, and it would be
// replaced by the deleted rule's contents.
func TestUIE2E_PolicyTie_RetryAfterConflictDoesNotOverwriteAnotherRule(t *testing.T) {
	const adminUser, pass = "admin-tieconf-e2e", "Tieconf-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials

	snapshotPolicyForIDTest(t)
	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 5, Name: "tie-first", Action: ActionAllow, DestFQDN: "a.example.com"},
		{Priority: 5, Name: "tie-second", Action: ActionDrop, DestFQDN: "b.example.com"},
	})
	seeded := policyStore.List()
	firstID, secondID := seeded[0].ID, seeded[1].ID

	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)
	seedUIRoster(t, adminUser, "viewer-tieconf-e2e", pass)
	browser := uiE2EBrowser(t)
	assert := playwright.NewPlaywrightAssertions(8000)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)
	if err := page.Locator(`.nav-item[data-view="policy"]`).First().Click(); err != nil {
		t.Fatalf("open policy panel: %v", err)
	}
	if err := page.Locator(`tr[data-rule-id="` + firstID + `"] button[data-click="editPolicy"]`).Click(); err != nil {
		t.Fatalf("edit tie-first: %v", err)
	}
	if err := page.Locator("#pol-tie-priority").Fill("4"); err != nil {
		t.Fatalf("fill priority: %v", err)
	}

	if !policyStore.DeleteByID(firstID) {
		t.Fatal("could not delete tie-first behind the form")
	}
	submit := func() {
		t.Helper()
		if err := page.Locator("#policy-submit-btn").Click(); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	submit()
	if err := assert.Locator(page.Locator("#toasts")).ToContainText("Another admin changed the rulebase"); err != nil {
		t.Fatalf("the first save should be refused as a version conflict: %v", err)
	}
	submit()
	if err := assert.Locator(page.Locator("#policy-form-panel")).ToContainText("Nothing was saved"); err != nil {
		t.Errorf("the retry should be stopped in the form: %v", err)
	}
	rules := policyStore.List()
	if len(rules) != 1 || rules[0].ID != secondID || rules[0].Name != "tie-second" ||
		rules[0].Action != ActionDrop || rules[0].Priority != 5 {
		t.Fatalf("the remaining rule was overwritten: %+v", rules)
	}
}
