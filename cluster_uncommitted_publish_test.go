package main

// cluster_uncommitted_publish_test.go — CLU-010: a publication observes only
// COMPLETED durable mutations. The running-policy doors apply a mutation,
// persist it, and roll it back when the write fails. A publication that runs
// between the apply and the rollback captures a state that never committed:
// the deletion of the last rule (policy_rules: [], authoritative — every data
// plane wipes its rules) or a phantom added rule. Nothing republishes after
// the rollback, so the fleet keeps enforcing a change the control plane
// refused. The running store's commit lock is held across apply → persist →
// rollback, and the capture takes it, so the publication waits for the
// outcome.

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// cuuPublishWait bounds how long a test lets a publication run while a
// mutation is blocked in its persist. Unfixed, the publication completes at
// once (it never waits for the mutation); fixed, it blocks on the commit lock
// until the persist returns, and the test then releases the persist.
const cuuPublishWait = time.Second

// cuuBlockRunningPersist makes the next running-policy persists wait for
// release and then fail (a pre-replacement write failure: the door rolls the
// mutation back). entered is signalled once per persist that reached the seam.
func cuuBlockRunningPersist(t *testing.T) (entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{}, 8)
	gate := make(chan struct{})
	prev := persistRunningPolicy
	persistRunningPolicy = func() error {
		in <- struct{}{}
		<-gate
		return errors.New("injected running-policy persist failure")
	}
	released := false
	release = func() {
		if !released {
			released = true
			close(gate)
		}
	}
	t.Cleanup(func() {
		release()
		persistRunningPolicy = prev
	})
	return in, release
}

// cuuPublishDuring runs an unrelated publication while edit is blocked in its
// persist, then releases the persist (which fails) and waits for both. It
// reports whether the publication completed while the mutation was
// uncommitted.
func cuuPublishDuring(t *testing.T, entered <-chan struct{}, release func(), edit func() *httptest.ResponseRecorder) (completedEarly bool, w *httptest.ResponseRecorder) {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- edit() }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("the edit never reached its persist")
	}
	pub := make(chan error, 1)
	go func() { pub <- publishCurrentConfigSnapshot() }()
	select {
	case err := <-pub:
		completedEarly = true
		if err != nil {
			t.Logf("publication during the edit: %v", err)
		}
	case <-time.After(cuuPublishWait):
	}
	release()
	w = <-done
	if !completedEarly {
		if err := <-pub; err != nil {
			t.Logf("publication after the edit: %v", err)
		}
	}
	return completedEarly, w
}

// TestClusterUncommittedPublish_FailedDeleteOfLastRuleNeverWipesDataPlanes is
// the Codex P1 reproducer: the control plane runs exactly one rule and a data
// plane holds it. An operator deletes it; the write fails and the deletion
// is rolled back. A publication that ran meanwhile must not have committed
// policy_rules: [], and after a real poll the data plane must still hold the
// rule.
func TestClusterUncommittedPublish_FailedDeleteOfLastRuleNeverWipesDataPlanes(t *testing.T) {
	cspControlPlane(t)
	rule := ppCreate(t, "cuu-only")
	dp, poll := cspDataPlane(t)
	poll()
	if n := len(policyStore.List()); n != 1 {
		t.Fatalf("control: the data plane holds %d rules, want 1", n)
	}

	entered, release := cuuBlockRunningPersist(t)
	early, w := cuuPublishDuring(t, entered, release, func() *httptest.ResponseRecorder {
		return ppDo(apiPolicyDelete, "DELETE", "/api/policy?id="+rule.ID, nil)
	})
	if w.Code < 500 {
		t.Fatalf("control: the delete with a failed persist answered %d (%s), want a 5xx rollback", w.Code, w.Body.String())
	}
	if n := len(policyStore.List()); n != 1 {
		t.Fatalf("control: after the rolled-back delete the control plane runs %d rules, want 1", n)
	}
	if served := ppServedRules(t); served == "" {
		t.Errorf("the fleet is served policy_rules: [] for a deletion that was rolled back (publication completed during the persist: %v)", early)
	}
	cuuWantDataPlaneRules(t, dp, poll, 1)
}

// cuuWantDataPlaneRules polls (the data plane shares this process's running
// store) and requires the data plane to be at the committed version holding
// want rules.
func cuuWantDataPlaneRules(t *testing.T, dp *DataPlaneClient, poll func(), want int) {
	t.Helper()
	poll()
	if got := dp.lastVersion.Load(); got != globalConfigStore.Version() {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, globalConfigStore.Version())
	}
	if n := len(policyStore.List()); n != want {
		t.Errorf("a data plane that polled holds %d rule(s), want %d: a mutation the control plane rolled back reached the fleet", n, want)
	}
}

// TestClusterUncommittedPublish_FailedFirstAddNeverReachesDataPlanes: the
// phantom-add variant. The control plane runs no rules; an operator adds one,
// the write fails and the add is rolled back. A publication that ran
// meanwhile must not have shipped the rule, and after a real poll the data
// plane must hold none.
func TestClusterUncommittedPublish_FailedFirstAddNeverReachesDataPlanes(t *testing.T) {
	cspControlPlane(t)
	if n := len(policyStore.List()); n != 0 {
		t.Fatalf("control: the control plane starts with %d rules, want 0", n)
	}
	dp, poll := cspDataPlane(t)
	poll()

	entered, release := cuuBlockRunningPersist(t)
	early, w := cuuPublishDuring(t, entered, release, func() *httptest.ResponseRecorder {
		return ppDo(apiPolicyCreate, "POST", "/api/policy", ppRule("cuu-phantom"))
	})
	if w.Code < 500 {
		t.Fatalf("control: the create with a failed persist answered %d (%s), want a 5xx rollback", w.Code, w.Body.String())
	}
	if served := ppServedRules(t); served != "" {
		t.Errorf("the fleet is served [%s] for a create that was rolled back (publication completed during the persist: %v)", served, early)
	}
	cuuWantDataPlaneRules(t, dp, poll, 0)
}

// cuuRollbackHolders returns, for every non-test root file, the functions
// that call restoreAfterFailedPersist (a running-policy rollback) and
// whether each takes the running store's commit lock (a commitMu.Lock call
// in the same body).
func cuuRollbackHolders(fset *token.FileSet, files map[string]*ast.File) map[string]bool {
	out := map[string]bool{}
	for name, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			rolls, locks := false, false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "restoreAfterFailedPersist":
					rolls = true
				case "Lock":
					if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "commitMu" {
						locks = true
					}
				}
				return true
			})
			if rolls && fd.Name.Name != "restoreAfterFailedPersist" {
				out[filepath.Base(name)+":"+fd.Name.Name] = locks
			}
		}
	}
	return out
}

// TestClusterUncommittedPublish_Wall_RunningRollbacksHoldTheCommitLock pins
// the structure behind the two reproducers for every running-policy path
// that rolls back a failed persist, including the draft activation, whose
// write has no seam: each holds the running store's commit lock across
// apply → persist → rollback, which the capture (SnapshotForPublish) takes.
func TestClusterUncommittedPublish_Wall_RunningRollbacksHoldTheCommitLock(t *testing.T) {
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		files[p] = f
	}
	holders := cuuRollbackHolders(fset, files)
	if len(holders) < 2 {
		t.Fatalf("found %d running-policy rollback site(s) (%v), want at least the live mutation and the draft activation", len(holders), holders)
	}
	var names []string
	for n := range holders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if !holders[n] {
			t.Errorf("%s rolls the running policy back after a failed persist without holding policyStore.commitMu: "+
				"a publication in between captures a mutation that never committed", n)
		}
	}
	const control = `package main
func good() { policyStore.commitMu.Lock(); defer policyStore.commitMu.Unlock(); policyStore.restoreAfterFailedPersist(nil, false) }
func bad() { policyStore.mu.Lock(); policyStore.restoreAfterFailedPersist(nil, false) }
func other() { policyStore.commitMu.Lock() }
`
	cf, err := parser.ParseFile(fset, "control.go", control, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := cuuRollbackHolders(fset, map[string]*ast.File{"control.go": cf})
	if len(got) != 2 || !got["control.go:good"] || got["control.go:bad"] {
		t.Errorf("control: the wall classified %v, want good=true bad=false only", got)
	}
}
