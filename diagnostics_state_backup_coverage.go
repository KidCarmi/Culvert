package main

// diagnostics_state_backup_coverage.go — operator-contract row for an
// admin-API-managed state file that no backup contains (ADR-0066).
//
// backup.go archives a FIXED list of names under the data directory
// (defaultBackupArtifacts) and restore writes back only what the archive
// carries, never outside the data directory. A store whose file the operator
// pointed anywhere else — another directory, or the data directory under a
// different name (the shipped config.example.yaml once used
// /data/ssl-bypass.json and /data/content-scan.json) — keeps working, answers
// every admin edit 200, and is silently absent from every backup: the first
// restore loses it. This row names such stores so the loss is visible before
// it happens.
//
// Report-only and WARN: it never changes readiness and refuses nothing. A
// configuration that was valid stays valid; refusing one at startup would
// stop a working node over a backup gap, so this change only reports it
// (CHANGELOG.md and docs/OPERATIONS.md, "state_file_outside_backup", say
// so). Pure memory: it reads each owner's current path and the static
// artifact list, never the disk. The message carries setting names and base
// names only (the report is viewer-readable and must not disclose the
// directory layout).

import (
	"fmt"
	"path/filepath"
	"strings"
)

// stateFileOutsideBackupCode is the row's stable code.
const stateFileOutsideBackupCode = "state_file_outside_backup"

// backupCoveredStateFile is one admin-API-managed store whose file location
// the operator can configure.
type backupCoveredStateFile struct {
	// Setting names the configuration that chooses the path.
	Setting string
	// Path returns the store's current persistence path ("" when it keeps
	// its state in memory, which is a persistence question, not a backup one).
	Path func() string
	// BuiltInDefault, when set, is a path the store uses when nothing is
	// configured; it is not reported (see the URL categories entry).
	BuiltInDefault string
}

// backupCoveredStateFiles lists the stores the row checks: every backup
// artifact (defaultBackupArtifacts) whose path the operator can choose. Each
// reads its owner at call time, so a swapped owner is the one inspected.
// Artifacts at a fixed name under the data directory (category_groups.json,
// pac_config.json, admin_settings.json, ...) cannot drift and are not listed;
// sidecars follow their main file (policy.json.meta, blocklist.txt.mode/
// .manual/.exceptions), and the cluster CA files and provenance keyring are
// created beside cluster.json, so the main file's entry covers them.
//
// Two stores have a CWD-relative built-in default, outside the data directory
// in the shipped image (WORKDIR /app, data dir /data), and only an
// operator-configured path is reported for them:
//
//   - URL categories ("categories.json"): EVERY default deployment's categories
//     are outside the backup. That is a known, separately documented gap
//     (docs/OPERATIONS.md §4, "What's inside /data"); reporting it here would
//     turn every default deployment's report to warn, which is an owner
//     decision that belongs with the fix for that default.
//   - Cluster state ("cluster.json"): the shipped docker-compose.yml and the
//     Dockerfile CMD pass no -cluster-db, so every default deployment holds
//     this value. On a standalone or data-plane node the file holds no
//     enrolled node or token (the shutdown flush writes the empty state;
//     tokens are refused off a control plane, apiClusterTokenCreate) and no
//     cluster CA or provenance keyring is created beside it (control-plane and
//     HA activation create those). Reporting it would warn on every such node,
//     which has nothing to restore. A control plane on
//     this default does lose its CA and roster on restore; moving it is not a
//     setting change but a stop-and-move of the state file, CA files and
//     keyring together (the legacy-directory fallback, chooseClusterCADir,
//     never looks in the working directory once the path names a directory),
//     so it is the documented upgrade step in CHANGELOG.md and
//     docs/OPERATIONS.md §4, not a row.
func backupCoveredStateFiles() []backupCoveredStateFile {
	return []backupCoveredStateFile{
		{Setting: "proxy.ssl_bypass_file", Path: func() string { return sslBypass.Path() }},
		{Setting: "proxy.dpi_file", Path: func() string { return dpiScanner.Path() }},
		{Setting: "proxy.policy_file / -policy", Path: func() string { return policyStore.Path() }},
		{Setting: "proxy.fileprofiles_file / -fileprofiles-file", Path: func() string { return globalProfileStore.Path() }},
		{Setting: "proxy.blocklist / -blocklist", Path: func() string { return bl.Path() }},
		{Setting: "proxy.url_categories_file", Path: func() string { return catStore.Path() }, BuiltInDefault: urlCategoriesDefaultPath},
		// Set once at startup (loadClusterIdentity), read unlocked like every
		// other reader of it.
		{Setting: "cluster.state_db / -cluster-db", Path: func() string { return clusterDBPathGlobal }, BuiltInDefault: clusterDBDefaultPath},
		{Setting: "proxy.idp_profiles_file / -idp-profiles-file", Path: func() string { return idpRegistry.Path() }},
		{Setting: "-ui-users-file", Path: func() string { p, _ := cfg.rosterPersistTarget(); return p }},
		// Published once at startup (initRootCA), read unlocked like the CA
		// upload and rotation paths do.
		{Setting: "proxy.ca_path / -ca-path", Path: func() string { return caRuntime.path }},
	}
}

// absOrClean makes p comparable with an artifact path: absolute when the
// working directory is known (the store resolves a relative path against it),
// otherwise just cleaned.
func absOrClean(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return filepath.Clean(p)
}

// statePathsOutsideBackup returns, for each store in files whose current path
// is not one of dir's backup artifacts, "<setting> (<base name>)".
func statePathsOutsideBackup(dir string, files []backupCoveredStateFile) []string {
	backed := map[string]bool{}
	for _, a := range defaultBackupArtifacts(dir) {
		if !a.IsDir {
			backed[absOrClean(a.SrcPath)] = true
		}
	}
	var outside []string
	for _, f := range files {
		p := f.Path()
		if p == "" || (f.BuiltInDefault != "" && p == f.BuiltInDefault) {
			continue
		}
		if !backed[absOrClean(p)] {
			outside = append(outside, fmt.Sprintf("%s (%s)", f.Setting, filepath.Base(p)))
		}
	}
	return outside
}

// checkStateFilesOutsideBackup contributes one warn row while any
// admin-managed store persists to a file no backup archives, and nothing
// otherwise (the default deployments persist every listed store to its
// artifact).
func checkStateFilesOutsideBackup() []OperatorContractCheck {
	if dataDir == "" {
		return nil
	}
	outside := statePathsOutsideBackup(dataDir, backupCoveredStateFiles())
	if len(outside) == 0 {
		return nil
	}
	return []OperatorContractCheck{{
		Code:   stateFileOutsideBackupCode,
		Status: diagWarn,
		Message: fmt.Sprintf("%d admin-managed state file(s) are not in any backup: --backup archives fixed names in the data directory only, "+
			"so a restore brings these stores back empty or at their defaults although every edit was accepted: %s",
			len(outside), strings.Join(outside, ", ")),
		OperatorAction: "Stop the process, move each named file to its archived name in the data directory (ssl_bypass.json, dpi_patterns.json, " +
			"policy.json, fileprofiles.json, blocklist.txt, categories.json, cluster.json, idp_profiles.json, ui_users.json, ca.bundle) " +
			"together with its sidecars (policy: <file>.meta; blocklist: <file>.mode, <file>.manual, <file>.exceptions and <file>.sources; " +
			"cluster state: cluster-ca.crt, cluster-ca.key, cluster-ca.kek, provenance-keyring.json and, on an HA node, ha_config.json " +
			"from the same directory), point the setting there and start it again; until then back these files up separately. " +
			"See docs/OPERATIONS.md §4.",
	}}
}
