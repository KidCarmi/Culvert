package main

import "testing"

// TestAuditPin_ImportMergeAddsSSLBypass pins apiConfigImport's merge-mode
// `for _, p := range b.SSLBypass { sslBypass.Add(p) }` loop (ui_config.go): a
// merge import ADDS the backup's bypass patterns alongside the live ones.
//
// Previously reached only through export-then-import round trips such as
// TestUpstreamV2_ExportIsCredentialFreeAndRoundTrips: they re-import the live
// export in merge mode, and its bypass list is whatever earlier tests left in
// the process-wide matcher, so the loop ran only when that list was non-empty.
// The pin owns the bypass matcher, data dir, config store and policy store
// through covIsoImportEnv.
func TestAuditPin_ImportMergeAddsSSLBypass(t *testing.T) {
	covIsoImportEnv(t)
	if err := sslBypass.Add("existing-bypass.example"); err != nil {
		t.Fatalf("seed bypass: %v", err)
	}
	covIsoImport(t, "/api/config/import", map[string]any{
		"version":   1,
		"sslBypass": []string{"merged-a.example", "merged-b.example"},
	})
	got := sslBypass.List()
	if len(got) != 3 {
		t.Fatalf("bypass list after merge import = %v, want the existing pattern plus the two imported", got)
	}
	for _, h := range []string{"existing-bypass.example", "merged-a.example", "merged-b.example"} {
		if !sslBypass.Matches(h) {
			t.Fatalf("bypass list after merge import = %v, %q does not match", got, h)
		}
	}
}
