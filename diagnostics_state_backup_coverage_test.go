package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fixedStatePath is a backupCoveredStateFile whose store persists to p.
func fixedStatePath(setting, p, builtIn string) backupCoveredStateFile {
	return backupCoveredStateFile{Setting: setting, Path: func() string { return p }, BuiltInDefault: builtIn}
}

// The coverage decision itself: only a non-empty path that is not one of the
// data dir's archived names is reported, with the setting and the base name
// only.
func TestStatePathsOutsideBackup_ReportsOnlyUnarchivedConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	cases := []struct {
		name string
		file backupCoveredStateFile
		want bool
	}{
		{"archived name in the data dir", fixedStatePath("proxy.ssl_bypass_file", filepath.Join(dir, "ssl_bypass.json"), ""), false},
		{"archived name reached through a relative path", fixedStatePath("proxy.dpi_file", "dpi_patterns.json", ""), false},
		{"archived name with a redundant element", fixedStatePath("proxy.dpi_file", filepath.Join(dir, ".", "dpi_patterns.json"), ""), false},
		{"in memory", fixedStatePath("proxy.ssl_bypass_file", "", ""), false},
		{"built-in default exempted", fixedStatePath("proxy.url_categories_file", urlCategoriesDefaultPath, urlCategoriesDefaultPath), false},
		{"other name in the data dir", fixedStatePath("proxy.ssl_bypass_file", filepath.Join(dir, "ssl-bypass.json"), ""), true},
		{"another owner's artifact name is still archived", fixedStatePath("proxy.dpi_file", filepath.Join(dir, "policy.json"), ""), false},
		{"outside the data dir", fixedStatePath("proxy.dpi_file", filepath.Join(t.TempDir(), "dpi_patterns.json"), ""), true},
		{"configured categories outside", fixedStatePath("proxy.url_categories_file", "/srv/cats.json", urlCategoriesDefaultPath), true},
		{"a directory artifact is not a file artifact", fixedStatePath("proxy.policy_file", filepath.Join(dir, "config_versions"), ""), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := statePathsOutsideBackup(dir, []backupCoveredStateFile{tc.file})
			if (len(got) == 1) != tc.want || len(got) > 1 {
				t.Fatalf("outside = %q, want reported=%v", got, tc.want)
			}
			if tc.want && (!strings.HasPrefix(got[0], tc.file.Setting+" (") || strings.Contains(got[0], string(filepath.Separator))) {
				t.Errorf("entry %q must name the setting and the base name only (no directory layout)", got[0])
			}
		})
	}
}

// The default deployment (no -config) reports nothing: every listed store
// that has a file persists to its own archived name. Mutation control: the
// same boot with the SSL-bypass file renamed is reported.
func TestCheckStateFilesOutsideBackup_DefaultDeploymentIsSilent(t *testing.T) {
	dir := withDataDirForInspectionTest(t)
	bootInspectionRulesForTest(t, dir, &FileConfig{})
	for _, row := range checkStateFilesOutsideBackup() {
		for _, f := range []string{"proxy.ssl_bypass_file", "proxy.dpi_file"} {
			if strings.Contains(row.Message, f) {
				t.Errorf("default deployment reports %s outside the backup: %q", f, row.Message)
			}
		}
	}

	fc := &FileConfig{}
	fc.Proxy.SSLBypassFile = filepath.Join(dir, "bypass-list.json")
	bootInspectionRulesForTest(t, dir, fc)
	rows := checkStateFilesOutsideBackup()
	idx := slices.IndexFunc(rows, func(r OperatorContractCheck) bool { return r.Code == stateFileOutsideBackupCode })
	if idx < 0 || rows[idx].Status != diagWarn || !strings.Contains(rows[idx].Message, "proxy.ssl_bypass_file (bypass-list.json)") {
		t.Fatalf("a renamed SSL-bypass file is not reported: %+v", rows)
	}
	if strings.Contains(rows[idx].Message, "proxy.dpi_file") {
		t.Errorf("the DPI list still at its artifact is reported: %q", rows[idx].Message)
	}
	contract := buildOperatorContract()
	if !slices.ContainsFunc(contract.Checks, func(c OperatorContractCheck) bool { return c.Code == stateFileOutsideBackupCode }) {
		t.Error("the row is not part of the operator contract (buildOperatorContract)")
	}
}
