package main

// blocklist_local_intel_test.go — owner decision 2 of 2026-12-19 (CFG-001):
// a managed data plane may keep local intelligence (its own blocklist feeds)
// only as independently attributed entries that cannot weaken the control
// plane's policy. Removing a local feed and purging its entries must never
// remove an entry the control plane supplies, even one the feed also listed.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalIntel_FeedPurgeOnManagedDataPlaneKeepsControlPlaneEntries(t *testing.T) {
	const feedURL = "https://local.feed/list.txt"
	ensureBlocklistStartupTestLogger(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	bmsSwapBL(t, newProcessBlocklist())
	if err := bl.Load(filepath.Join(t.TempDir(), "blocklist.txt")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("load: %v", err)
	}
	ppSetRole(t, "data-plane")
	applySnapshotBlocklist(ConfigSnapshot{Version: 2, BlockedHosts: []string{"cp.example", "*.cpwild.example"},
		BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}})

	bs := newBlocklistSyncer(bl)
	swapFeedSyncer(t, bs)
	bs.SetFeed(feedURL, time.Hour)
	// The feed's sync result, applied exactly as the syncer applies it.
	bl.MergeFromLines([]string{"cp.example", "*.cpwild.example", "local.example"}, feedURL)

	w := ppDo(apiBlocklistFeed, "DELETE", "/api/blocklist/feed?purge=entries&url="+url.QueryEscape(feedURL), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE /api/blocklist/feed answered %d %q", w.Code, w.Body.String())
	}
	// The DELETE starts a detached admin-settings save that reads the feed
	// syncer; drain it before this test's cleanup restores that global.
	adminSettingsSaveWG.Wait()
	var resp struct {
		Purged int `json:"purged"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Purged != 1 {
		t.Errorf("purged = %d (%v), want 1: only the feed's own entry", resp.Purged, err)
	}
	for _, h := range []string{"cp.example", "x.cpwild.example"} {
		if !bl.IsBlocked(h) {
			t.Errorf("%s is ALLOWED on the managed data plane after a local feed purge: the control plane blocks it", h)
		}
	}
	if bl.IsBlocked("local.example") {
		t.Error("control: the local feed's own entry must be purged with it")
	}
}
