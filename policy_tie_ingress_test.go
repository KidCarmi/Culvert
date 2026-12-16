package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// policy_tie_ingress_test.go — POL-006: the two doors that install a rule set
// with its priorities as written (a draft commit and a replace-mode import)
// refuse a NEW priority tie through the shared set check
// validateVerbatimPriorities. A tie inherited unchanged from running does not
// block a draft commit. Merge import and the single-rule API assign a free
// priority instead (Add) and are unaffected.

// TestValidateVerbatimPriorities pins the set check itself: any shared
// priority, 0 and negative included, is new unless BOTH rules hold it
// unchanged from running (same non-empty ID, same priority).
func TestValidateVerbatimPriorities(t *testing.T) {
	r := func(id, name string, p int) PolicyRule { return PolicyRule{ID: id, Name: name, Priority: p} }
	running := []PolicyRule{r("A", "a", 10), r("B", "b", 10), r("C", "c", 20)}
	cases := []struct {
		name    string
		rules   []PolicyRule
		running []PolicyRule
		wantAt  int
		wantMsg string
	}{
		{"unique", []PolicyRule{r("", "x", 1), r("", "y", 2)}, nil, -1, ""},
		{"positive tie", []PolicyRule{r("", "x", 3), r("", "y", 7), r("", "z", 7)}, nil, 2, `priority 7 is already in use by rule "y"`},
		{"tie at zero", []PolicyRule{r("", "x", 0), r("", "y", 0)}, nil, 1, `priority 0 is already in use by rule "x"`},
		{"tie below zero", []PolicyRule{r("", "x", -1), r("", "y", -1)}, nil, 1, `priority -1 is already in use by rule "x"`},
		{"inherited tie kept", []PolicyRule{r("A", "a", 10), r("B", "b", 10), r("C", "c", 20)}, running, -1, ""},
		{"inherited tie, import passes no running", []PolicyRule{r("A", "a", 10), r("B", "b", 10)}, nil, 1, "priority 10"},
		{"one side new", []PolicyRule{r("A", "a", 10), r("B", "b", 10), r("D", "d", 10)}, running, 2, `by rule "a"`},
		{"moved into a tie", []PolicyRule{r("A", "a", 10), r("B", "b", 20), r("C", "c", 20)}, running, 2, `priority 20 is already in use by rule "b"`},
		{"empty ID is never inherited", []PolicyRule{r("", "a", 10), r("", "b", 10)}, []PolicyRule{r("", "a", 10), r("", "b", 10)}, 1, "priority 10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			at, err := validateVerbatimPriorities(tc.rules, tc.running)
			if at != tc.wantAt {
				t.Fatalf("index = %d, want %d (err %v)", at, tc.wantAt, err)
			}
			if tc.wantMsg == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantMsg)
			}
		})
	}
}

// TestPolicyTies_DraftCommitRefusesNewTieButKeepsInheritedOne: the draft
// commit's per-rule validation passes each rule's own priority as editPriority
// and is tie-blind; the set check refuses a candidate with a NEW shared
// priority (400 naming both rules, running unchanged, draft kept), while a tie
// inherited unchanged from running, even on a rule the draft edited, commits.
func TestPolicyTies_DraftCommitRefusesNewTieButKeepsInheritedOne(t *testing.T) {
	draftTestSetup(t)
	setRequireCommit(true)
	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 10, Name: "a", Action: ActionAllow},
		{Priority: 20, Name: "b", Action: ActionAllow},
	})
	running := policyStore.List()

	cand := policyDraft.stageTarget("tester")
	staged := cand.List()
	staged = append(staged, PolicyRule{Priority: 20, Name: "c", Action: ActionDrop})
	cand.ReplaceAll(staged)

	w := httptest.NewRecorder()
	apiPolicyDraftCommit(w, jsonReq(http.MethodPost, "/api/policy/draft/commit", map[string]any{"comment": "tie"}))
	body := w.Body.String()
	if w.Code != http.StatusBadRequest || !strings.Contains(body, "candidate rule c is invalid") ||
		!strings.Contains(body, `priority 20 is already in use by rule "b"`) {
		t.Fatalf("commit with a new tie = %d (%s), want 400 naming c and b", w.Code, body)
	}
	if got := policyStore.List(); len(got) != len(running) {
		t.Fatalf("refused commit changed running: %d rules", len(got))
	}
	if !policyDraft.active() {
		t.Fatal("refused commit discarded the draft")
	}

	// Inherited tie: running already holds one (a faithful restore). A draft
	// that adds an unrelated rule and edits one tied rule's content, but not
	// its priority, commits and keeps the tie in stored order.
	policyDraft.clear()
	policyStore.ReplaceAll([]PolicyRule{
		{Priority: 10, Name: "a", Action: ActionAllow},
		{Priority: 10, Name: "a-twin", Action: ActionDrop},
		{Priority: 20, Name: "b", Action: ActionAllow},
	})
	if w := createRuleViaAPI(t, "new-unique", ""); w.Code != http.StatusOK {
		t.Fatalf("stage = %d (%s)", w.Code, w.Body.String())
	}
	cand = policyDraft.stageTarget("tester")
	staged = cand.List()
	for i := range staged {
		if staged[i].Name == "a-twin" {
			staged[i].DestFQDN = "edited.example.com"
		}
	}
	cand.ReplaceAll(staged)
	w = httptest.NewRecorder()
	apiPolicyDraftCommit(w, jsonReq(http.MethodPost, "/api/policy/draft/commit", map[string]any{"comment": "inherited"}))
	if w.Code != http.StatusOK {
		t.Fatalf("commit with only an inherited tie = %d (%s)", w.Code, w.Body.String())
	}
	got := tieGroupsByName(policyStore.List())
	if names := got[10]; len(names) != 2 || names[0] != "a" || names[1] != "a-twin" {
		t.Fatalf("inherited tie not kept in stored order: %v", got)
	}
}

func replaceImportPolicy(t *testing.T, rules []PolicyRule, dryRun bool) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(configBackup{Version: 1, PolicyRules: rules})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/config/import?mode=replace"
	if dryRun {
		path += "&dryRun=true"
	}
	w := httptest.NewRecorder()
	apiConfigImport(w, adminRequest(http.MethodPost, path, string(body)))
	return w
}

// TestPolicyTies_ReplaceImportRefusesTieAtAnyPriority: ReplaceAll keeps every
// priority as written, so a replace-mode import whose rules share priority 0
// or a negative priority is refused whole, at preview and at commit, with the
// rulebase unchanged. A positive tie keeps the message the per-rule check
// already gave it. Unique priorities still import.
func TestPolicyTies_ReplaceImportRefusesTieAtAnyPriority(t *testing.T) {
	snapshotPolicyStoreForTest(t)
	policyStore.ReplaceAll([]PolicyRule{{Priority: 1, Name: "live", Action: ActionAllow}})
	cases := []struct {
		prio int
		want string
	}{
		{0, `rule 3 of 3 ("dup-two") is not valid: priority 0 is already in use by rule "dup-one"`},
		{-1, `priority -1 is already in use by rule "dup-one"`},
		{7, "priority 7 is already in use"},
	}
	for _, tc := range cases {
		rules := []PolicyRule{
			{Priority: 3, Name: "x", Action: ActionAllow},
			{Priority: tc.prio, Name: "dup-one", Action: ActionAllow},
			{Priority: tc.prio, Name: "dup-two", Action: ActionDrop},
		}
		for _, dry := range []bool{true, false} {
			w := replaceImportPolicy(t, rules, dry)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("priority %d dryRun=%v: %d (%s), want 400 containing %s", tc.prio, dry, w.Code, w.Body.String(), tc.want)
			}
			if got := policyStore.List(); len(got) != 1 || got[0].Name != "live" {
				t.Fatalf("priority %d dryRun=%v: refused import changed the rulebase: %+v", tc.prio, dry, got)
			}
		}
	}

	w := replaceImportPolicy(t, []PolicyRule{
		{Priority: 0, Name: "zero", Action: ActionAllow},
		{Priority: 4, Name: "four", Action: ActionDrop},
	}, false)
	if w.Code != http.StatusOK {
		t.Fatalf("unique replace import = %d (%s)", w.Code, w.Body.String())
	}
	requireNoPriorityTies(t, policyStore.List())
}

// TestPolicyTies_MergeImportStillAssignsFreePriorities: merge mode adds through
// Add, which assigns a free priority to 0 or a taken one, so two payload rules
// at priority 0 both import and the rulebase holds no tie. The set check is
// not run there; this pins that it was not added by mistake.
func TestPolicyTies_MergeImportStillAssignsFreePriorities(t *testing.T) {
	snapshotPolicyStoreForTest(t)
	policyStore.ReplaceAll([]PolicyRule{{Priority: 1, Name: "live", Action: ActionAllow}})
	body, err := json.Marshal(configBackup{Version: 1, PolicyRules: []PolicyRule{
		{Priority: 0, Name: "m-one", Action: ActionAllow},
		{Priority: 0, Name: "m-two", Action: ActionDrop},
	}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	apiConfigImport(w, adminRequest(http.MethodPost, "/api/config/import?mode=merge", string(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("merge import = %d (%s)", w.Code, w.Body.String())
	}
	got := policyStore.List()
	if len(got) != 3 {
		t.Fatalf("merge import kept %d rules, want 3: %+v", len(got), got)
	}
	requireNoPriorityTies(t, got)
}
