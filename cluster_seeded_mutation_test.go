package main

// cluster_seeded_mutation_test.go — CLU-010 (seeded defaults, Codex P1 on
// #2216): an operator change to a SEEDED, unproven list is a change like any
// other. It must prove the list, persist it and publish it. The fenced v2
// "replace hosts" door left the seeded taxonomy unproven, so the edit lived
// only in memory: the unproven-save guard skipped the write, the capture
// published the taxonomy as absent, and a restart lost the edit.

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestClusterSeededDefaults_FencedEditOfSeededCategoryPersistsAndPropagates:
// a fresh control plane with no categories file (the built-in taxonomy is
// seeded); a fenced v2 PUT replaces the hosts of the seeded "Social Media"
// category through the real handler, with no signed generation serving. The
// file must exist, a restart must keep the edit, and a data plane must
// receive it on a real poll.
func TestClusterSeededDefaults_FencedEditOfSeededCategoryPersistsAndPropagates(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "url_categories.json")
	installView(t, nil) // the signed feed is disabled: the built-in row is locally editable
	csdStartURLCategories(t, path)
	dpOwn := catStore.All() // the data plane's own (seeded) taxonomy
	dp, poll := csdDataPlane(t)
	csdWantServed(t, "url_categories", false, "fresh control plane (seed only)")
	poll()

	const host = "csd-edit.example"
	hasEdit := func() bool {
		e := catStore.GetByName("Social Media")
		return e != nil && slices.Contains(e.Hosts, host)
	}
	w := doURLCat(t, "PUT", "/api/urlcat?name=Social%20Media&ifRevision="+catStore.ContentFingerprint(),
		map[string]any{"hosts": []string{host}})
	if w.Code != http.StatusOK {
		t.Fatalf("fenced PUT = %d: %s", w.Code, w.Body.String())
	}
	if !hasEdit() {
		t.Fatal("control: the accepted edit is not in memory")
	}
	if _, auth := catStore.AllForPublish(); !auth {
		t.Error("the operator's edit of a seeded category left the taxonomy unproven")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the operator's edit was not persisted (%v): a restart loses it", err)
	}
	csdWantServed(t, "url_categories", true, "after the fenced edit")

	catStore.ReplaceAll(dpOwn) // the separate data plane, still on its seed
	committed := globalConfigStore.Version()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	if !hasEdit() {
		t.Error("the data plane did not receive the operator's edit of a seeded category")
	}

	csdStartURLCategories(t, path) // control-plane restart
	if !hasEdit() {
		t.Error("a control-plane restart lost the operator's edit of a seeded category")
	}
	if _, auth := catStore.AllForPublish(); !auth {
		t.Error("after a restart the edited taxonomy is unproven")
	}
}
