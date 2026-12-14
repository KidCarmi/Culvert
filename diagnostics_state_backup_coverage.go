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
//
// The -ui-users-file entry is admin-roster posture (whether the roster file
// survives a restore), so it is admin-only like every other roster-derived
// row (SEC-DIAG-ROSTER-1, operator-contract roster wall). The admin and
// viewer renderings come from ONE read (appendStateFileOutsideBackupRow);
// the viewer rendering omits that entry, and redactContractForRole drops the
// row below admin when nothing else is outside, because the row's mere
// presence, or its count, would otherwise disclose the roster state.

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
	// AdminRoster marks the admin roster file: reported to administrators
	// only (see the file comment).
	AdminRoster bool
}

// stateOutsideEntry is one store whose file no backup archives.
type stateOutsideEntry struct {
	// Desc is "<setting> (<base name>)".
	Desc string
	// AdminRoster is the store's AdminRoster flag.
	AdminRoster bool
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
		{Setting: "-ui-users-file", Path: func() string { p, _ := cfg.rosterPersistTarget(); return p }, AdminRoster: true},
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

// statePathsOutsideBackup returns each store in files whose current path is
// not one of dir's backup artifacts.
func statePathsOutsideBackup(dir string, files []backupCoveredStateFile) []stateOutsideEntry {
	backed := map[string]bool{}
	for _, a := range defaultBackupArtifacts(dir) {
		if !a.IsDir {
			backed[absOrClean(a.SrcPath)] = true
		}
	}
	var outside []stateOutsideEntry
	for _, f := range files {
		p := f.Path()
		if p == "" || (f.BuiltInDefault != "" && p == f.BuiltInDefault) {
			continue
		}
		if !backed[absOrClean(p)] {
			outside = append(outside, stateOutsideEntry{Desc: fmt.Sprintf("%s (%s)", f.Setting, filepath.Base(p)), AdminRoster: f.AdminRoster})
		}
	}
	return outside
}

// readStateFilesOutsideBackup is the row's single read: every listed store,
// the admin roster file included, whose file no backup archives. Nil without
// a data directory.
func readStateFilesOutsideBackup() []stateOutsideEntry {
	if dataDir == "" {
		return nil
	}
	return statePathsOutsideBackup(dataDir, backupCoveredStateFiles())
}

// appendStateFileOutsideBackupRow renders the row for administrators and
// below admin from one read: it appends the admin row to *checks while it is
// not ok (the row is absent while every listed store is archived) and returns
// the viewer rendering, which omits the admin roster file. The admin row is
// appended here, not returned, so buildOperatorContract takes both renderings
// in one statement; redactContractForRole drops the row below admin when the
// viewer rendering is ok.
func appendStateFileOutsideBackupRow(checks *[]OperatorContractCheck) OperatorContractCheck {
	outside := readStateFilesOutsideBackup()
	*checks = append(*checks, rowUnlessOK(stateFileOutsideBackupRow(outside, true))...)
	return stateFileOutsideBackupRow(outside, false)
}

// stateFileOutsideBackupRow renders outside as the row; withRoster false
// leaves the admin roster file out. Ok (no message) when nothing remains.
func stateFileOutsideBackupRow(outside []stateOutsideEntry, withRoster bool) OperatorContractCheck {
	var named []string
	for _, e := range outside {
		if withRoster || !e.AdminRoster {
			named = append(named, e.Desc)
		}
	}
	if len(named) == 0 {
		return OperatorContractCheck{Code: stateFileOutsideBackupCode, Status: diagOK,
			Message: "Every admin-managed state file checked is a backup artifact"}
	}
	return OperatorContractCheck{
		Code:   stateFileOutsideBackupCode,
		Status: diagWarn,
		Message: fmt.Sprintf("%d admin-managed state file(s) are not in any backup: --backup archives fixed names in the data directory only, "+
			"so a restore brings these stores back empty or at their defaults although every edit was accepted: %s",
			len(named), strings.Join(named, ", ")),
		OperatorAction: "Stop the process, move each named file to its archived name in the data directory (ssl_bypass.json, dpi_patterns.json, " +
			"policy.json, fileprofiles.json, blocklist.txt, categories.json, cluster.json, idp_profiles.json, ui_users.json, ca.bundle) " +
			"together with its sidecars (policy: <file>.meta; blocklist: <file>.mode, <file>.manual, <file>.exceptions and <file>.sources; " +
			"cluster state: cluster-ca.crt, cluster-ca.key, cluster-ca.kek, provenance-keyring.json and, on an HA node, ha_config.json " +
			"from the same directory), point the setting there and start it again; until then back these files up separately. " +
			"See docs/OPERATIONS.md §4.",
	}
}

// rowUnlessOK is row as the rows the contract carries: none while it is ok.
func rowUnlessOK(row OperatorContractCheck) []OperatorContractCheck {
	if row.Status == diagOK {
		return nil
	}
	return []OperatorContractCheck{row}
}

// stateBackupRowBelowAdmin is the state_file_outside_backup row a non-admin
// receives: the viewer rendering built from the same read. An ok rendering
// (only the admin roster file is outside), or a contract built without one,
// is returned ok, and redactContractForRole drops it (droppedBelowAdmin).
func stateBackupRowBelowAdmin(viewer *OperatorContractCheck) OperatorContractCheck {
	if viewer != nil && viewer.Status != diagOK {
		return *viewer
	}
	return OperatorContractCheck{Code: stateFileOutsideBackupCode, Status: diagOK}
}

// droppedBelowAdmin reports a row redactContractForRole removes below admin:
// an ok state_file_outside_backup row, which the contract never carries for an
// administrator (the row is added only while something is outside).
func droppedBelowAdmin(row OperatorContractCheck) bool {
	return row.Code == stateFileOutsideBackupCode && row.Status == diagOK
}
