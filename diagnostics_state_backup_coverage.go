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
// Report-only and WARN: it never changes readiness and refuses nothing (a
// configuration that was valid stays valid; whether to refuse it is an owner
// decision recorded in the ADR-0066 status). Pure memory: it reads each
// owner's current path and the static artifact list, never the disk. The
// message carries setting names and base names only (the report is
// viewer-readable and must not disclose the directory layout).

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

// backupCoveredStateFiles lists the stores the row checks. Each reads its
// global at call time, so a swapped owner is the one inspected.
//
// URL categories: the built-in default is CWD-relative ("categories.json",
// /app in the shipped image), outside the data directory, so EVERY default
// deployment's categories are outside the backup. That is a known, separately
// documented gap (docs/OPERATIONS.md §4, "What's inside /data"); reporting it
// here would turn every default deployment's report to warn, which is an owner
// decision that belongs with the fix for that default. Until then only an
// operator-configured categories path is reported.
func backupCoveredStateFiles() []backupCoveredStateFile {
	return []backupCoveredStateFile{
		{Setting: "proxy.ssl_bypass_file", Path: func() string { return sslBypass.Path() }},
		{Setting: "proxy.dpi_file", Path: func() string { return dpiScanner.Path() }},
		{Setting: "proxy.policy_file / -policy", Path: func() string { return policyStore.Path() }},
		{Setting: "proxy.fileprofiles_file / -fileprofiles-file", Path: func() string { return globalProfileStore.Path() }},
		{Setting: "proxy.blocklist / -blocklist", Path: func() string { return bl.Path() }},
		{Setting: "proxy.url_categories_file", Path: func() string { return catStore.Path() }, BuiltInDefault: urlCategoriesDefaultPath},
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
		OperatorAction: "Point each named setting at its archived name in the data directory (ssl_bypass.json, dpi_patterns.json, policy.json, " +
			"fileprofiles.json, blocklist.txt, categories.json), copying the current file there first, and restart; " +
			"until then back these files up separately. See docs/OPERATIONS.md §4.",
	}}
}
