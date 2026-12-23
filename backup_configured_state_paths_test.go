package main

// backup_configured_state_paths_test.go — ADR-0066: a state file the admin API
// writes must survive the product's own backup → restore → boot, on the
// configuration an operator actually runs.
//
// backup.go archives a FIXED list of data-dir-relative names
// (defaultBackupArtifacts), and restore writes back only what the archive
// carries. A configured state path that is not one of those names is silently
// absent from every backup. The shipped config.example.yaml pointed
// ssl_bypass_file and dpi_file at /data/ssl-bypass.json and
// /data/content-scan.json — inside the data dir, but not the archived
// ssl_bypass.json / dpi_patterns.json — so an operator who copied the example
// lost both lists on the first restore, with every edit answered 200,
// audited and versioned before that.
//
// The round trip below drives only production code: the startup shim
// (initSSLBypassAndDPI, through resolveInspectionRulesConfig), the admin API
// handlers, runBackup and runRestoreCommit into a fresh data dir.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/configver"
)

// shippedDataDir is the data dir every shipped example and image assumes
// (defaultDataDir, the image's VOLUME): example paths are written against it.
const shippedDataDir = "/data"

// rebaseShippedPath maps an example path under /data onto dir, the data dir of
// the simulated node. A path outside /data is returned unchanged (relative
// paths then resolve against the per-boot working directory).
func rebaseShippedPath(p, dir string) string {
	if rel, ok := strings.CutPrefix(p, shippedDataDir+"/"); ok {
		return filepath.Join(dir, rel)
	}
	return p
}

// loadShippedExampleConfig parses the repository's config.example.yaml through
// the production loader (validation and the deprecated-key reconciliation
// included). The path is resolved before any test changes directory.
func loadShippedExampleConfig(t *testing.T) *FileConfig {
	t.Helper()
	path, err := filepath.Abs("config.example.yaml")
	if err != nil {
		t.Fatalf("resolve config.example.yaml: %v", err)
	}
	fc, err := loadFileConfig(path)
	if err != nil {
		t.Fatalf("load shipped config.example.yaml: %v", err)
	}
	return fc
}

// exampleInspectionConfigOn returns a FileConfig holding exactly the shipped
// example's (ex) inspection-rules settings, rebased onto the node's data dir.
func exampleInspectionConfigOn(ex *FileConfig, dir string) *FileConfig {
	fc := &FileConfig{}
	fc.Proxy.SSLBypassFile = rebaseShippedPath(ex.Proxy.SSLBypassFile, dir)
	fc.Proxy.SSLBypassPatterns = ex.Proxy.SSLBypassPatterns
	fc.Proxy.ContentScanFile = rebaseShippedPath(ex.Proxy.ContentScanFile, dir)
	fc.Proxy.ContentScanPatterns = ex.Proxy.ContentScanPatterns
	return fc
}

// bootInspectionNode is one process start of a node whose data dir is dir:
// a fresh working directory (nothing CWD-relative carries over), the config
// versions store under the data dir, and fresh inspection owners loaded by
// the production shim from the configuration cfgFor(dir) yields.
func bootInspectionNode(t *testing.T, dir string, cfgFor func(dir string) *FileConfig) {
	t.Helper()
	t.Chdir(t.TempDir())
	dataDir = dir
	versions := filepath.Join(dir, "config_versions")
	if err := os.MkdirAll(versions, 0o700); err != nil {
		t.Fatalf("config versions dir: %v", err)
	}
	configVersions = configver.New(versions, 0)
	bootInspectionRulesForTest(t, dir, cfgFor(dir))
}

// adminWriteInspectionLists adds one SSL-bypass pattern and one DPI pattern
// through the admin API handlers, as the GUI does, and requires both writes to
// be accepted.
func adminWriteInspectionLists(t *testing.T, bypass, dpi string) {
	t.Helper()
	w := httptest.NewRecorder()
	apiSSLBypass(w, jsonReq(http.MethodPost, "/api/ssl-bypass", map[string]any{"pattern": bypass}))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/ssl-bypass %q: %d %s", bypass, w.Code, strings.TrimSpace(w.Body.String()))
	}
	w = httptest.NewRecorder()
	apiContentScan(w, jsonReq(http.MethodPost, "/api/dpi", map[string]any{"pattern": dpi}))
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/dpi %q: %d %s", dpi, w.Code, strings.TrimSpace(w.Body.String()))
	}
}

// backupRestoreInspectionRoundTrip boots a node on cfgFor, writes both lists
// through the admin API, takes a backup with the production --backup code,
// restores it with the production --restore --confirm code into a FRESH data
// dir (a new host or volume), boots that node on the same configuration and
// returns what its owners hold.
func backupRestoreInspectionRoundTrip(t *testing.T, cfgFor func(dir string) *FileConfig, bypass, dpi string) (gotBypass, gotDPI []string) {
	t.Helper()
	ensureTestLogger(t)
	prevDir, prevVersions := dataDir, configVersions
	t.Cleanup(func() { dataDir, configVersions = prevDir, prevVersions })

	source := t.TempDir()
	bootInspectionNode(t, source, cfgFor)
	adminWriteInspectionLists(t, bypass, dpi)
	// The written values are durable on the source node (the precondition:
	// a loss below is the backup's, not the write's).
	bootInspectionNode(t, source, cfgFor)
	if !slices.Contains(sslBypass.List(), bypass) || !slices.Contains(dpiScanner.List(), dpi) {
		t.Fatalf("precondition: a restart of the source node does not hold the accepted writes (bypass %v, dpi %v)", sslBypass.List(), dpiScanner.List())
	}

	archive := filepath.Join(t.TempDir(), "culvert-backup.tar.gz")
	if err := runBackup(archive, source); err != nil {
		t.Fatalf("backup: %v", err)
	}
	target := t.TempDir()
	if out, err := captureStdout(t, func() error {
		return runRestoreCommit(archive, target, "", restoreOpts{Mode: modeFull})
	}); err != nil {
		t.Fatalf("restore commit into a fresh data dir: %v\n%s", err, out)
	}
	bootInspectionNode(t, target, cfgFor)
	return sslBypass.List(), dpiScanner.List()
}

// The shipped example configuration: what an operator who copies it runs. Its
// SSL-bypass and DPI lists must come back from a backup.
func TestBackupRestore_ShippedExampleConfigKeepsInspectionLists(t *testing.T) {
	const noInspectHost, dpiSig = "*.bkp-example.test", "BKP-EXAMPLE-[0-9]+"
	ex := loadShippedExampleConfig(t)
	gotBypass, gotDPI := backupRestoreInspectionRoundTrip(t, func(dir string) *FileConfig {
		return exampleInspectionConfigOn(ex, dir)
	}, noInspectHost, dpiSig)
	if !slices.Contains(gotBypass, noInspectHost) {
		t.Errorf("restored node on the shipped config.example.yaml lost the SSL bypass list: holds %q, want %q (ssl_bypass_file is not a backup artifact)", gotBypass, noInspectHost)
	}
	if !slices.Contains(gotDPI, dpiSig) {
		t.Errorf("restored node on the shipped config.example.yaml lost the DPI pattern list: holds %q, want %q (dpi_file is not a backup artifact)", gotDPI, dpiSig)
	}
}

// Positive control: the default deployment (no -config) persists both lists
// at the archived names, so the same round trip keeps them. Proves the round
// trip itself carries state, so a loss above is the configuration's.
func TestBackupRestore_DefaultDeploymentKeepsInspectionLists(t *testing.T) {
	const noInspectHost, dpiSig = "*.bkp-default.test", "BKP-DEFAULT-[0-9]+"
	gotBypass, gotDPI := backupRestoreInspectionRoundTrip(t, func(string) *FileConfig { return &FileConfig{} }, noInspectHost, dpiSig)
	if !slices.Contains(gotBypass, noInspectHost) || !slices.Contains(gotDPI, dpiSig) {
		t.Fatalf("default deployment lost state across backup/restore: bypass %q, dpi %q", gotBypass, gotDPI)
	}
}

// Negative control and the remaining gap: a configured state path the backup
// does not archive (here the example's former values, inside the data dir
// under other names) loses the list on restore. Backup deliberately archives
// only its fixed names and restore writes nowhere else; the operator-contract
// row state_file_outside_backup is what tells such an operator.
func TestBackupRestore_ConfiguredPathOutsideArtifactsLosesListAndIsReported(t *testing.T) {
	const noInspectHost, dpiSig = "*.bkp-outside.test", "BKP-OUTSIDE-[0-9]+"
	cfgFor := func(dir string) *FileConfig {
		fc := &FileConfig{}
		fc.Proxy.SSLBypassFile = filepath.Join(dir, "ssl-bypass.json")
		fc.Proxy.ContentScanFile = filepath.Join(dir, "content-scan.json")
		return fc
	}
	ensureTestLogger(t)
	prevDir, prevVersions := dataDir, configVersions
	t.Cleanup(func() { dataDir, configVersions = prevDir, prevVersions })
	bootInspectionNode(t, t.TempDir(), cfgFor)
	rows := checkStateFilesOutsideBackup()
	if len(rows) != 1 || rows[0].Code != "state_file_outside_backup" || rows[0].Status != diagWarn {
		t.Fatalf("a node on configured non-artifact paths must report one state_file_outside_backup warn row, got %+v", rows)
	}
	for _, key := range []string{"proxy.ssl_bypass_file", "proxy.dpi_file"} {
		if !strings.Contains(rows[0].Message, key) {
			t.Errorf("row does not name %s: %q", key, rows[0].Message)
		}
	}

	gotBypass, gotDPI := backupRestoreInspectionRoundTrip(t, cfgFor, noInspectHost, dpiSig)
	if slices.Contains(gotBypass, noInspectHost) || slices.Contains(gotDPI, dpiSig) {
		t.Fatalf("a configured path outside the backup artifacts survived backup/restore (bypass %q, dpi %q): the round trip no longer distinguishes archived from unarchived state", gotBypass, gotDPI)
	}
}

// Guard on every shipped example: each state path config.example.yaml sets
// for an admin-API-managed store resolves (through the production resolvers)
// to one of the data dir's backup artifacts. This is the static form of the
// round trip above, and it covers the stores the round trip does not boot.
func TestShippedExampleConfig_ManagedStatePathsAreBackupArtifacts(t *testing.T) {
	ex := loadShippedExampleConfig(t)
	backed := map[string]bool{}
	for _, a := range defaultBackupArtifacts(shippedDataDir) {
		backed[a.SrcPath] = true
	}
	insp := resolveInspectionRulesConfig(ex, shippedDataDir)
	cat := resolveURLCategoriesStartupConfig(ex, shippedDataDir, "", "", "")
	fb := resolveFileBlockStartupConfig(ex, "", shippedDataDir)
	cl := resolveClusterStartupConfig(ex, shippedDataDir, clusterCLIFlags{})
	paths := map[string]string{
		"proxy.ssl_bypass_file":     insp.SSLBypassFile,
		"proxy.dpi_file":            insp.ContentScanFile,
		"proxy.url_categories_file": cat.CatPath,
		"proxy.fileprofiles_file":   fb.ProfilesPath,
		"proxy.idp_profiles_file":   ex.Proxy.IdPProfilesFile,
		"proxy.policy_file":         ex.Proxy.PolicyFile,
		"proxy.blocklist":           ex.Proxy.Blocklist,
		"proxy.ca_path":             ex.Proxy.CAPath,
		// The cluster CA pair is created beside the state file
		// (clusterCADir), so this one path decides whether cluster.json AND
		// cluster-ca.crt/.key are archived.
		"cluster.state_db": cl.ClusterDBPath,
	}
	for key, p := range paths {
		if p == "" {
			continue // in-memory or not configured: not a backup-coverage question
		}
		if !backed[p] {
			t.Errorf("config.example.yaml %s resolves to %q, which no backup archives (artifacts are fixed names under %s)", key, p, shippedDataDir)
		}
	}
}

// The shipped deployments' command lines: every admin-managed state file the
// image CMD, docker-compose.yml and docker-compose.ha.yml point a flag at is a backup artifact of
// /data, so the default deployments never raise state_file_outside_backup.
func TestShippedDeployments_StateFlagsAreBackupArtifacts(t *testing.T) {
	backed := map[string]bool{}
	for _, a := range defaultBackupArtifacts(shippedDataDir) {
		backed[a.SrcPath] = true
	}
	// Exec-form ("-policy", "/data/policy.json") and shell-form
	// (-policy /data/policy.json) command lines; the value must be absolute.
	flagPair := regexp.MustCompile(`-(policy|blocklist|fileprofiles-file|ui-users-file|idp-profiles-file|ca-path|cluster-db)"?,?\s+"?(/[^"\s]+)`)
	for _, file := range []string{"Dockerfile", "docker-compose.yml", "docker-compose.ha.yml"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		matches := flagPair.FindAllStringSubmatch(string(body), -1)
		if len(matches) == 0 {
			t.Fatalf("%s: no state-file flag found; the guard would be vacuous", file)
		}
		for _, m := range matches {
			if !backed[m[2]] {
				t.Errorf("%s passes -%s %q, which no backup archives", file, m[1], m[2])
			}
		}
	}
}
