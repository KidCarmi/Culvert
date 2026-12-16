package main

// PR3a (durability plan): every operator door on the blocklist store reports a
// failed save with the 2E-A response instead of a 200. The two doors the PR1
// characterization table already covers (add, mode) are flipped there; this
// file covers the remaining six. Each door runs twice:
//
//   - broken path: 500, the `<action>.unpersisted` audit, NO config version,
//     and the change still applied in memory (2E-A changes the response, not
//     enforcement);
//   - healthy path (negative control): the door's normal status and audit, a
//     version exactly where the door took one before, and the change on disk
//     after a fresh reload — so the 500 above is caused by the failed write,
//     not by the door change.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

const (
	blDoorFeedURL  = "https://feeds.example/pr3a.txt"
	blDoorHost     = "pr3a-door.example"
	blDoorOrphan   = "pr3a-orphan.example"
	blDoorFeedHost = "pr3a-feed.example"
)

type blDoorCase struct {
	name    string
	seed    func(t *testing.T)
	call    func(t *testing.T, actor string) *httptest.ResponseRecorder
	status  int    // healthy status
	action  string // healthy audit action
	version bool   // the door commits a config version on success
	// applied reports whether the door's change holds in s (memory or a
	// fresh reload from disk).
	applied func(s *blocklist.Store) bool
}

func blDoorCases() []blDoorCase {
	notBlocked := func(h string) func(s *blocklist.Store) bool {
		return func(s *blocklist.Store) bool { return !s.IsBlocked(h) }
	}
	return []blDoorCase{
		{
			name: "remove",
			seed: func(*testing.T) { bl.AddManual(blDoorHost) },
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(blocklistDelete, durReq(t, http.MethodDelete, "/api/blocklist?host="+blDoorHost, actor, nil))
			},
			status: http.StatusNoContent, action: "blocklist.remove", version: true,
			applied: notBlocked(blDoorHost),
		},
		{
			name: "bulk remove",
			seed: func(*testing.T) { bl.AddManual(blDoorHost) },
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(blocklistDelete, durReq(t, http.MethodDelete, "/api/blocklist", actor, map[string]any{"hosts": []string{blDoorHost}}))
			},
			status: http.StatusOK, action: "blocklist.bulk_remove", version: true,
			applied: notBlocked(blDoorHost),
		},
		{
			name: "cleanup unattributed",
			seed: func(t *testing.T) {
				syncer := newTestBlocklistSyncer(t)
				syncer.SetFeed(blDoorFeedURL, 0) // the door refuses without a feed
				swapFeedSyncer(t, syncer)
				bl.MergeFromLines([]string{blDoorOrphan}, "") // pre-attribution import
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(blocklistDelete, durReq(t, http.MethodDelete, "/api/blocklist?scope=unattributed", actor, nil))
			},
			status: http.StatusOK, action: "blocklist.cleanup.unattributed", version: true,
			applied: notBlocked(blDoorOrphan),
		},
		{
			name: "feed delete with purge",
			seed: func(t *testing.T) {
				syncer := newTestBlocklistSyncer(t)
				syncer.SetFeed(blDoorFeedURL, 0)
				swapFeedSyncer(t, syncer)
				swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
				bl.MergeFromLines([]string{blDoorFeedHost}, blDoorFeedURL)
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(blocklistFeedDelete, durReq(t, http.MethodDelete, "/api/blocklist/feed?url="+blDoorFeedURL+"&purge=entries", actor, nil))
			},
			status: http.StatusOK, action: "blocklist.feed.delete", version: false,
			applied: notBlocked(blDoorFeedHost),
		},
		{
			name: "exception add",
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiBlocklistExceptions, durReq(t, http.MethodPost, "/api/blocklist/exceptions", actor, map[string]any{"host": blDoorHost}))
			},
			status: http.StatusOK, action: "blocklist.exception.add", version: false,
			applied: func(s *blocklist.Store) bool { return slices.Contains(s.ListExceptions(), blDoorHost) },
		},
		{
			name: "exception remove",
			seed: func(*testing.T) { bl.AddException(blDoorHost) },
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiBlocklistExceptions, durReq(t, http.MethodDelete, "/api/blocklist/exceptions?host="+blDoorHost, actor, nil))
			},
			status: http.StatusOK, action: "blocklist.exception.remove", version: false,
			applied: func(s *blocklist.Store) bool { return !slices.Contains(s.ListExceptions(), blDoorHost) },
		},
	}
}

// runBLDoor binds a fresh blocklist persisting at path, seeds it, runs the
// door and returns the response, the audit action, and whether a version was
// committed.
func runBLDoor(t *testing.T, c blDoorCase, path string) (rec *httptest.ResponseRecorder, audit string, version bool) {
	t.Helper()
	durIsolateCommon(t)
	durStoreBlocklist().bind(t, path)
	if c.seed != nil {
		c.seed(t)
	}
	actor := durActor()
	since := time.Now().UnixMilli()
	before := configVersions.Seq()
	rec = c.call(t, actor)
	return rec, durAuditAction(actor, since), configVersions.Seq() > before
}

func TestBlocklistDoors_FailedSaveReports2EA(t *testing.T) {
	for _, c := range blDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			rec, audit, version := runBLDoor(t, c, durBrokenPath(t, "blocklist.txt"))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500 over the failed save; body=%q", rec.Code, rec.Body.String())
			}
			if want := c.action + ".unpersisted"; audit != want {
				t.Errorf("audit = %q, want %q", audit, want)
			}
			if version {
				t.Error("a config version was committed over a store write that never landed")
			}
			if !c.applied(bl) {
				t.Error("the change is not live in memory: 2E-A must keep enforcement unchanged")
			}
		})
	}
}

func TestBlocklistDoors_HealthySaveUnchanged(t *testing.T) {
	for _, c := range blDoorCases() {
		t.Run(c.name, func(t *testing.T) {
			path := durHealthyPath(t, "blocklist.txt")
			// A live node has its main file; Load applies the sidecars
			// (exceptions, manual) only once it opens it.
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			rec, audit, version := runBLDoor(t, c, path)
			if rec.Code != c.status {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, c.status, rec.Body.String())
			}
			if audit != c.action {
				t.Errorf("audit = %q, want %q", audit, c.action)
			}
			if version != c.version {
				t.Errorf("version committed = %v, want %v", version, c.version)
			}
			fresh := blocklist.New()
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload: %v", err)
			}
			if !c.applied(bl) || !c.applied(fresh) {
				t.Errorf("change live=%v on-disk=%v, want both", c.applied(bl), c.applied(fresh))
			}
		})
	}
}
