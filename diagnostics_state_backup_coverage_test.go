package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/urlcat"
)

// fixedStatePath is a backupCoveredStateFile whose store persists to p.
func fixedStatePath(setting, p, builtIn string) backupCoveredStateFile {
	return backupCoveredStateFile{Setting: setting, Path: func() string { return p }, BuiltInDefault: builtIn}
}

// The coverage decision itself: only a non-empty path that is not one of the
// data dir's archived names is reported, with the setting and the base name
// only. Each case runs in its own working directory: the data dir where a
// relative archived name must resolve to the artifact, and a SEPARATE
// directory everywhere else, as in the image (WORKDIR /app, data dir /data),
// so a CWD-relative built-in default really is outside the data dir and only
// its exemption keeps it unreported.
func TestStatePathsOutsideBackup_ReportsOnlyUnarchivedConfiguredPaths(t *testing.T) {
	dir := t.TempDir()
	elsewhere := t.TempDir()
	cases := []struct {
		name string
		cwd  string
		file backupCoveredStateFile
		want bool
	}{
		{"archived name in the data dir", elsewhere, fixedStatePath("proxy.ssl_bypass_file", filepath.Join(dir, "ssl_bypass.json"), ""), false},
		{"archived name reached through a relative path", dir, fixedStatePath("proxy.dpi_file", "dpi_patterns.json", ""), false},
		{"archived name with a redundant element", elsewhere, fixedStatePath("proxy.dpi_file", filepath.Join(dir, ".", "dpi_patterns.json"), ""), false},
		{"in memory", elsewhere, fixedStatePath("proxy.ssl_bypass_file", "", ""), false},
		{"categories built-in default exempted", elsewhere, fixedStatePath("proxy.url_categories_file", urlCategoriesDefaultPath, urlCategoriesDefaultPath), false},
		{"cluster built-in default exempted", elsewhere, fixedStatePath("cluster.state_db / -cluster-db", clusterDBDefaultPath, clusterDBDefaultPath), false},
		// Negative control for the two exemptions above: the same
		// CWD-relative path without the exemption IS outside the backup.
		{"the same CWD default without an exemption", elsewhere, fixedStatePath("proxy.url_categories_file", urlCategoriesDefaultPath, ""), true},
		{"other name in the data dir", elsewhere, fixedStatePath("proxy.ssl_bypass_file", filepath.Join(dir, "ssl-bypass.json"), ""), true},
		{"another owner's artifact name is still archived", elsewhere, fixedStatePath("proxy.dpi_file", filepath.Join(dir, "policy.json"), ""), false},
		{"outside the data dir", elsewhere, fixedStatePath("proxy.dpi_file", filepath.Join(t.TempDir(), "dpi_patterns.json"), ""), true},
		{"configured categories outside", elsewhere, fixedStatePath("proxy.url_categories_file", "/srv/cats.json", urlCategoriesDefaultPath), true},
		{"configured cluster state outside", elsewhere, fixedStatePath("cluster.state_db / -cluster-db", "/var/lib/culvert/cluster.json", clusterDBDefaultPath), true},
		{"a directory artifact is not a file artifact", elsewhere, fixedStatePath("proxy.policy_file", filepath.Join(dir, "config_versions"), ""), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(tc.cwd)
			got := statePathsOutsideBackup(dir, []backupCoveredStateFile{tc.file})
			if (len(got) == 1) != tc.want || len(got) > 1 {
				t.Fatalf("outside = %+v, want reported=%v", got, tc.want)
			}
			if !tc.want {
				return
			}
			// Setting names may hold a "/" ("proxy.policy_file / -policy");
			// the file part after them must not.
			file, named := strings.CutPrefix(got[0].Desc, tc.file.Setting+" (")
			if !named || strings.Contains(file, string(filepath.Separator)) {
				t.Errorf("entry %q must name the setting and the base name only (no directory layout)", got[0].Desc)
			}
		})
	}
}

// stateOwnerPaths is one persistence path per admin-managed store the row
// checks, other than the SSL-bypass and DPI lists (those boot through the
// production shim, bootInspectionRulesForTest).
type stateOwnerPaths struct {
	Policy, FileProfiles, Blocklist, Categories, ClusterDB, IdPProfiles, UIUsers, CABundle string
}

// pointStateOwnersForTest makes each owner the row reads persist to p and
// restores the previous owners (and the roster path) when the test ends.
func pointStateOwnersForTest(t *testing.T, p stateOwnerPaths) {
	t.Helper()
	origPolicy, origProfiles, origBL, origCat := policyStore, globalProfileStore, bl, catStore
	origClusterDB, origIdP, origCA := clusterDBPathGlobal, idpRegistry, caRuntime.path
	cfg.mu.Lock()
	origUsers := cfg.uiUsersFile
	cfg.uiUsersFile = p.UIUsers
	cfg.mu.Unlock()
	t.Cleanup(func() {
		policyStore, globalProfileStore, bl, catStore = origPolicy, origProfiles, origBL, origCat
		clusterDBPathGlobal, idpRegistry, caRuntime.path = origClusterDB, origIdP, origCA
		cfg.mu.Lock()
		cfg.uiUsersFile = origUsers
		cfg.mu.Unlock()
	})

	policyStore = &PolicyStore{path: p.Policy}
	globalProfileStore = &FileProfileStore{}
	globalProfileStore.SetPath(p.FileProfiles)
	bl = blocklist.New()
	_ = bl.Load(p.Blocklist) //nolint:errcheck // a missing file still sets the path, which is all the row reads
	catStore = urlcat.New(nil)
	if err := catStore.Load(p.Categories); err != nil {
		t.Fatalf("categories path %q: %v", p.Categories, err)
	}
	clusterDBPathGlobal = p.ClusterDB
	idpRegistry = &IdPRegistry{live: map[string]IdentityProvider{}, path: p.IdPProfiles}
	caRuntime.path = p.CABundle
}

// archivedStateOwnerPaths points every owner at its archived name under root.
func archivedStateOwnerPaths(root string) stateOwnerPaths {
	return stateOwnerPaths{
		Policy:       filepath.Join(root, "policy.json"),
		FileProfiles: filepath.Join(root, "fileprofiles.json"),
		Blocklist:    filepath.Join(root, "blocklist.txt"),
		Categories:   filepath.Join(root, "categories.json"),
		ClusterDB:    filepath.Join(root, "cluster.json"),
		IdPProfiles:  filepath.Join(root, "idp_profiles.json"),
		UIUsers:      filepath.Join(root, "ui_users.json"),
		CABundle:     filepath.Join(root, "ca.bundle"),
	}
}

// checkStateFilesOutsideBackup is the row exactly as buildOperatorContract
// adds it for an administrator: one warn row, or none.
func checkStateFilesOutsideBackup() []OperatorContractCheck {
	admin, _ := stateFileOutsideBackupContractRows()
	if admin.Status == diagOK {
		return nil
	}
	return []OperatorContractCheck{admin}
}

// adminStateBackupRow returns the admin row, or nil when the contract has none.
func adminStateBackupRow(t *testing.T) *OperatorContractCheck {
	t.Helper()
	rows := checkStateFilesOutsideBackup()
	if len(rows) > 1 {
		t.Fatalf("more than one %s row: %+v", stateFileOutsideBackupCode, rows)
	}
	if len(rows) == 0 {
		return nil
	}
	if rows[0].Code != stateFileOutsideBackupCode || rows[0].Status != diagWarn {
		t.Fatalf("unexpected row: %+v", rows[0])
	}
	return &rows[0]
}

// Every store the row covers, by the setting an operator would change. The
// names are spelled out here (not read from backupCoveredStateFiles) so that
// deleting an entry from that list fails this test.
var everyStateOwner = []struct {
	setting string
	set     func(p *stateOwnerPaths, outside string)
	fc      func(fc *FileConfig, outside string)
}{
	{setting: "proxy.ssl_bypass_file", fc: func(fc *FileConfig, o string) { fc.Proxy.SSLBypassFile = filepath.Join(o, "ssl_bypass.json") }},
	{setting: "proxy.dpi_file", fc: func(fc *FileConfig, o string) { fc.Proxy.ContentScanFile = filepath.Join(o, "dpi_patterns.json") }},
	{setting: "proxy.policy_file / -policy", set: func(p *stateOwnerPaths, o string) { p.Policy = filepath.Join(o, "policy.json") }},
	{setting: "proxy.fileprofiles_file / -fileprofiles-file", set: func(p *stateOwnerPaths, o string) { p.FileProfiles = filepath.Join(o, "fileprofiles.json") }},
	{setting: "proxy.blocklist / -blocklist", set: func(p *stateOwnerPaths, o string) { p.Blocklist = filepath.Join(o, "blocklist.txt") }},
	{setting: "proxy.url_categories_file", set: func(p *stateOwnerPaths, o string) { p.Categories = filepath.Join(o, "categories.json") }},
	{setting: "cluster.state_db / -cluster-db", set: func(p *stateOwnerPaths, o string) { p.ClusterDB = filepath.Join(o, "cluster.json") }},
	{setting: "proxy.idp_profiles_file / -idp-profiles-file", set: func(p *stateOwnerPaths, o string) { p.IdPProfiles = filepath.Join(o, "idp_profiles.json") }},
	{setting: "-ui-users-file", set: func(p *stateOwnerPaths, o string) { p.UIUsers = filepath.Join(o, "ui_users.json") }},
	{setting: "proxy.ca_path / -ca-path", set: func(p *stateOwnerPaths, o string) { p.CABundle = filepath.Join(o, "ca.bundle") }},
}

// Each owner pointed at its own archived NAME but in a directory other than
// the data dir is reported, by its setting and alone; every other owner stays
// at its artifact. The base name is the archived one on purpose: a check that
// compared base names only would miss every case.
func TestCheckStateFilesOutsideBackup_NamesEachOwnerOutsideTheDataDir(t *testing.T) {
	for _, owner := range everyStateOwner {
		t.Run(owner.setting, func(t *testing.T) {
			dir := withDataDirForInspectionTest(t)
			t.Chdir(t.TempDir())
			outside := t.TempDir()
			fc := &FileConfig{}
			paths := archivedStateOwnerPaths(dir)
			if owner.fc != nil {
				owner.fc(fc, outside)
			} else {
				owner.set(&paths, outside)
			}
			bootInspectionRulesForTest(t, dir, fc)
			pointStateOwnersForTest(t, paths)

			row := adminStateBackupRow(t)
			if row == nil {
				t.Fatalf("%s outside the data dir is not reported", owner.setting)
			}
			if !strings.Contains(row.Message, owner.setting+" (") || !strings.HasPrefix(row.Message, "1 admin-managed") {
				t.Errorf("row does not name exactly %s: %q", owner.setting, row.Message)
			}
		})
	}
}

// With every owner outside the data dir at once, every setting appears.
func TestCheckStateFilesOutsideBackup_NamesEveryOwnerOutsideTheDataDir(t *testing.T) {
	dir := withDataDirForInspectionTest(t)
	t.Chdir(t.TempDir())
	outside := t.TempDir()
	fc := &FileConfig{}
	var paths stateOwnerPaths
	for _, owner := range everyStateOwner {
		if owner.fc != nil {
			owner.fc(fc, outside)
		} else {
			owner.set(&paths, outside)
		}
	}
	bootInspectionRulesForTest(t, dir, fc)
	pointStateOwnersForTest(t, paths)

	row := adminStateBackupRow(t)
	if row == nil {
		t.Fatal("no row with every owner outside the data dir")
	}
	for _, owner := range everyStateOwner {
		if !strings.Contains(row.Message, owner.setting+" (") {
			t.Errorf("row omits %s: %q", owner.setting, row.Message)
		}
	}
	if len(everyStateOwner) != len(backupCoveredStateFiles()) {
		t.Errorf("the row checks %d stores but this test names %d: add the new store here", len(backupCoveredStateFiles()), len(everyStateOwner))
	}
}

// The shipped default deployment (docker-compose.yml: no -config, every state
// flag at /data/<artifact>, no -cluster-db) reports no row at all. The working
// directory is a separate directory, as the image's /app is not /data, so the
// two CWD-relative built-in defaults (categories.json, cluster.json) are
// really outside the data dir: only their exemptions keep this silent.
// Mutation control: the same boot with the SSL-bypass file renamed is
// reported.
func TestCheckStateFilesOutsideBackup_DefaultDeploymentIsSilent(t *testing.T) {
	dir := withDataDirForInspectionTest(t)
	t.Chdir(t.TempDir())
	bootInspectionRulesForTest(t, dir, &FileConfig{})
	paths := archivedStateOwnerPaths(dir)
	paths.Categories = urlCategoriesDefaultPath
	paths.ClusterDB = clusterDBDefaultPath
	pointStateOwnersForTest(t, paths)
	if row := adminStateBackupRow(t); row != nil {
		t.Fatalf("the default deployment reports a row: %q", row.Message)
	}

	fc := &FileConfig{}
	fc.Proxy.SSLBypassFile = filepath.Join(dir, "bypass-list.json")
	bootInspectionRulesForTest(t, dir, fc)
	row := adminStateBackupRow(t)
	if row == nil || !strings.Contains(row.Message, "proxy.ssl_bypass_file (bypass-list.json)") {
		t.Fatalf("a renamed SSL-bypass file is not reported: %+v", row)
	}
	if !strings.HasPrefix(row.Message, "1 admin-managed") {
		t.Errorf("only the SSL-bypass list moved, but the row names more: %q", row.Message)
	}
	contract := buildOperatorContract()
	if !slices.ContainsFunc(contract.Checks, func(c OperatorContractCheck) bool { return c.Code == stateFileOutsideBackupCode }) {
		t.Error("the row is not part of the operator contract (buildOperatorContract)")
	}
}
