package main

// PR3b (durability plan): the SSL-bypass and file-block REMOVE doors report a
// failed save with the 2E-A response. The two ADD doors are flipped in the
// PR1 characterization table. Each door runs on a broken path (500, the
// `.unpersisted` audit, no config version, the removal still applied in
// memory) and on a healthy one (negative control: 204, the normal audit, a
// version, and the removal on disk after a fresh reload).

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileblock"
)

type removeDoorCase struct {
	name   string
	store  durStore
	seed   func(t *testing.T)
	call   func(t *testing.T, actor string) *httptest.ResponseRecorder
	action string
	// gone reports whether the removed item is absent from a fresh reload.
	gone func(t *testing.T, path string) bool
}

func removeDoorCases() []removeDoorCase {
	return []removeDoorCase{
		{
			name: "ssl bypass remove", store: durStoreSSLBypass(),
			seed: func(t *testing.T) {
				if err := sslBypass.Add(durSSLPattern); err != nil {
					t.Fatal(err)
				}
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiSSLBypass, durReq(t, http.MethodDelete, "/api/ssl-bypass?pattern="+durSSLPattern, actor, nil))
			},
			action: "ssl_bypass.remove",
			gone: func(t *testing.T, path string) bool {
				fresh := &SSLBypassMatcher{}
				if err := fresh.Load(path); err != nil {
					t.Fatalf("reload ssl bypass: %v", err)
				}
				return !slices.Contains(fresh.List(), durSSLPattern)
			},
		},
		{
			name: "file-block extension remove", store: durStoreFileBlock(),
			seed: func(*testing.T) { fileBlocker.Add(durFBExt) },
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiFileblock, durReq(t, http.MethodDelete, "/api/fileblock?ext="+durFBExt, actor, nil))
			},
			action: "fileblock.remove",
			gone: func(_ *testing.T, path string) bool {
				fresh := fileblock.NewBlocker()
				fresh.SetPath(path)
				return !slices.Contains(fresh.List(), durFBExt)
			},
		},
	}
}

func runRemoveDoor(t *testing.T, c removeDoorCase, path string) (rec *httptest.ResponseRecorder, audit string, version bool) {
	t.Helper()
	durIsolateCommon(t)
	c.store.bind(t, path)
	c.seed(t)
	if !c.store.live() {
		t.Fatal("setup: the seeded item is not live")
	}
	actor := durActor()
	since := time.Now().UnixMilli()
	before := configVersions.Seq()
	rec = c.call(t, actor)
	return rec, durAuditAction(actor, since), configVersions.Seq() > before
}

func TestSSLBypassFileBlockRemoveDoors_FailedSaveReports2EA(t *testing.T) {
	for _, c := range removeDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			rec, audit, version := runRemoveDoor(t, c, durBrokenPath(t, c.store.file))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500 over the failed save; body=%q", rec.Code, rec.Body.String())
			}
			if want := c.action + ".unpersisted"; audit != want {
				t.Errorf("audit = %q, want %q", audit, want)
			}
			if version {
				t.Error("a config version was committed over a store write that never landed")
			}
			if c.store.live() {
				t.Error("the removal is not applied in memory: 2E-A must keep enforcement unchanged")
			}
		})
	}
}

func TestSSLBypassFileBlockRemoveDoors_HealthySaveUnchanged(t *testing.T) {
	for _, c := range removeDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			path := durHealthyPath(t, c.store.file)
			rec, audit, version := runRemoveDoor(t, c, path)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204; body=%q", rec.Code, rec.Body.String())
			}
			if audit != c.action || !version {
				t.Errorf("audit = %q version = %v, want %q and a version", audit, version, c.action)
			}
			if c.store.live() || !c.gone(t, path) {
				t.Errorf("removal live=%v on-disk=%v, want both", !c.store.live(), c.gone(t, path))
			}
		})
	}
}
