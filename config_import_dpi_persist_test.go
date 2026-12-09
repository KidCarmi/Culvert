package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestImport_DPIPersistFailureIsReportedNotSilent pins the 2E-A durability
// truth on the config-import door: when the DPI envelope cannot be written,
// the patterns still apply in memory (more scanning is the safe direction),
// but the answer must not claim a durable import that reverts on restart.
// Before the fix the Save error was discarded and the import reported a
// clean success.
func TestImport_DPIPersistFailureIsReportedNotSilent(t *testing.T) {
	keepDefaultPolicyAction(t)
	snapshotPolicyStoreForTest(t)
	snapshotConfigVersionsDir(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))

	// A regular file used as the parent directory: the write fails even
	// for root, where a permission-based trick would not.
	notADir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := dpiScanner
	fresh := newContentScanner(1 << 20)
	fresh.SetPath(filepath.Join(notADir, "content_scan.json"))
	dpiScanner = fresh
	t.Cleanup(func() { dpiScanner = orig })

	const pattern = "culvert-import-dpi-persist-[0-9]+"
	backup := map[string]any{
		"version": 1, "exportedAt": "2026-03-03T00:00:00Z",
		"contentScanPatterns": []string{pattern},
	}
	w := httptest.NewRecorder()
	apiConfigImport(w, jsonReq("POST", "/api/config/import", backup))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d; body %s", w.Code, w.Body.String())
	}
	var resp struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(dpiScanner.List(), pattern) {
		t.Fatalf("pattern not applied in memory: %v", dpiScanner.List())
	}
	for _, s := range resp.Warnings {
		if strings.Contains(s, "DPI") && strings.Contains(s, "not persisted") {
			return
		}
	}
	t.Fatalf("persist failure not reported; warnings = %q", resp.Warnings)
}
