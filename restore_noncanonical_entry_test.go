package main

// restore_noncanonical_entry_test.go — a backup tarball entry whose name is
// not in canonical form ("data/./ui_users.json", "data//ca.bundle") must be
// refused by readTarball.
//
// Every restore decision keys on the EXACT canonical tar path:
// validateTier1Artifacts looks up files["data/ui_users.json"] and
// files["data/ca.bundle"], restoreMode.fromTarball compares against
// "data/ca.bundle" and the cluster CA pair, and analyzeCommit's TOTP-rollback
// and removed-users guards read files["data/ui_users.json"]. stageArtifacts,
// however, writes through filepath.Join, which cleans the name — so a
// non-canonical alias of a Tier-1 file skipped every validator and guard and
// was still staged over the canonical file. A roster that fails to parse was
// committed into /data, leaving the node with no loadable admin account.
// runBackup only ever emits canonical "data/<rel>" names, so refusing the
// alias costs a genuine backup nothing.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// aliasEntry repacks src with the entry canonical renamed to alias, carrying
// body, and a self-consistent manifest (so the archive fails, if at all, on the
// entry name rather than on presence or checksum).
func aliasEntry(t *testing.T, src, canonical, alias string, body []byte) string {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "alias.tar.gz")
	repackTarball(t, src, dest, func(files map[string][]byte, order *[]string) {
		delete(files, canonical)
		files[alias] = body
		renamed := false
		for i, n := range *order {
			if n == canonical {
				(*order)[i] = alias
				renamed = true
			}
		}
		if !renamed {
			*order = append(*order, alias)
		}
		rebuildManifest(t, files, *order)
	})
	return dest
}

func TestRestoreCommit_NonCanonicalRosterAliasRefused(t *testing.T) {
	for _, alias := range []string{"data/./ui_users.json", "data//ui_users.json"} {
		t.Run(alias, func(t *testing.T) {
			src, currentDir, _, _ := makeCommitFixture(t, 0)
			before, err := os.ReadFile(filepath.Join(currentDir, "ui_users.json"))
			if err != nil {
				t.Fatalf("read current roster: %v", err)
			}
			dest := aliasEntry(t, src, "data/ui_users.json", alias, []byte("not json"))
			var out string
			out, err = captureStdout(t, func() error {
				return runRestoreCommit(dest, currentDir, "",
					restoreOpts{Mode: modeFull, AcceptDPReenrollment: true})
			})
			if err == nil {
				t.Errorf("restore of a non-canonical %q entry must be refused; it committed\nstdout: %s", alias, out)
			}
			after, rerr := os.ReadFile(filepath.Join(currentDir, "ui_users.json"))
			if rerr != nil {
				t.Fatalf("read roster after restore: %v", rerr)
			}
			if !bytes.Equal(after, before) {
				t.Errorf("live ui_users.json was replaced through the unvalidated alias %q: now %q", alias, after)
			}
		})
	}
}

func TestReadTarball_NonCanonicalEntryNamesRejected(t *testing.T) {
	src := makeValidBackup(t)
	for _, alias := range []string{
		"data/./ui_users.json",
		"data//ui_users.json",
		"data/sub//x.json",
	} {
		t.Run(alias, func(t *testing.T) {
			dest := tarballWithEntry(t, alias)
			_, _, err := readTarball(dest, "")
			if err == nil || !strings.Contains(err.Error(), "non-canonical") {
				t.Errorf("readTarball(%q) = %v; want a non-canonical entry refusal", alias, err)
			}
		})
	}
	// Positive control: a genuine backup still reads.
	if _, _, err := readTarball(src, ""); err != nil {
		t.Fatalf("genuine backup must still read: %v", err)
	}
}
