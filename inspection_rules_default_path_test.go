package main

// inspection_rules_default_path_test.go — nightly QA edge case: the shipped
// single-node deployment (docker-compose.yml's command, no -config) gives the
// inspection-rules loader NO ssl_bypass_file / dpi_file, and there is no CLI
// flag for either. The SSL-bypass list and the DPI pattern list were therefore
// in-memory only: POST /api/ssl-bypass and the DPI pattern API answered 200
// (SaveErr on an empty path is a silent no-op), audited the change and saved
// a config version, and the next container restart dropped every entry. The
// backup artifact list already names <dataDir>/ssl_bypass.json and
// <dataDir>/dpi_patterns.json, which nothing ever wrote on a default install.

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// bootInspectionRulesForTest runs the real startup shim against fc with
// dataDir pointed at dir, on fresh stores — one simulated process start.
func bootInspectionRulesForTest(t *testing.T, dir string, fc *FileConfig) {
	t.Helper()
	resetInspectionStores(t)
	initSSLBypassAndDPI(&startupState{fc: fc})
}

func withDataDirForInspectionTest(t *testing.T) string {
	t.Helper()
	ensureTestLogger(t)
	dir := t.TempDir()
	orig := dataDir
	dataDir = dir
	t.Cleanup(func() { dataDir = orig })
	return dir
}

// A default boot (no config file at all) must persist operator edits to the
// data dir, at the exact paths the backup artifact list archives, so they
// survive a restart.
func TestInspectionRules_DefaultBootPersistsOperatorEditsAcrossRestart(t *testing.T) {
	dir := withDataDirForInspectionTest(t)

	// Boot 1: the shipped compose command — no -config, so an empty FileConfig.
	bootInspectionRulesForTest(t, dir, &FileConfig{})
	if err := sslBypass.Add("*.bank.example"); err != nil {
		t.Fatalf("ssl bypass add: %v", err)
	}
	if err := sslBypass.SaveErr(); err != nil {
		t.Fatalf("ssl bypass save: %v", err)
	}
	if err := dpiScanner.Add("CONFIDENTIAL-[0-9]+"); err != nil {
		t.Fatalf("dpi add: %v", err)
	}
	if err := dpiScanner.Save(); err != nil {
		t.Fatalf("dpi save: %v", err)
	}

	for _, name := range []string{"ssl_bypass.json", "dpi_patterns.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s was not written under the data dir (the backup artifact path): %v", name, err)
		}
	}

	// Boot 2: a container restart.
	bootInspectionRulesForTest(t, dir, &FileConfig{})
	if got := sslBypass.List(); !slices.Contains(got, "*.bank.example") {
		t.Errorf("SSL bypass entry lost across restart on a default boot: got %v", got)
	}
	if got := dpiScanner.List(); !slices.Contains(got, "CONFIDENTIAL-[0-9]+") {
		t.Errorf("DPI pattern lost across restart on a default boot: got %v", got)
	}
}

// Negative control: an explicitly configured file still wins over the default.
func TestInspectionRules_ExplicitFileStillWins(t *testing.T) {
	dir := withDataDirForInspectionTest(t)
	fc := &FileConfig{}
	fc.Proxy.SSLBypassFile = filepath.Join(dir, "custom-bypass.json")
	fc.Proxy.ContentScanFile = filepath.Join(dir, "custom-dpi.json")

	got := resolveInspectionRulesConfig(fc, dir)
	if got.SSLBypassFile != fc.Proxy.SSLBypassFile || got.ContentScanFile != fc.Proxy.ContentScanFile {
		t.Fatalf("explicit paths not honoured: %+v", got)
	}
}

// Negative control: an operator who seeds patterns from config.yaml WITHOUT a
// file keeps today's documented in-memory mode ("set ssl_bypass_file for
// dynamic management"), so a config.yaml edit still takes effect at the next
// boot instead of being shadowed by a seeded file.
func TestInspectionRules_ConfigPatternsWithoutFileStayInMemory(t *testing.T) {
	dir := withDataDirForInspectionTest(t)
	fc := &FileConfig{}
	fc.Proxy.SSLBypassPatterns = []string{"*.seed.example"}
	fc.Proxy.ContentScanPatterns = []string{"SEED"}

	bootInspectionRulesForTest(t, dir, fc)
	if got := sslBypass.List(); !slices.Contains(got, "*.seed.example") {
		t.Fatalf("seed bypass pattern not applied: %v", got)
	}
	for _, name := range []string{"ssl_bypass.json", "dpi_patterns.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s created for a config-seeded, file-less boot (err=%v)", name, err)
		}
	}
}
