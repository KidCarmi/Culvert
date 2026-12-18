package blocklist

// AddManual / AddManualBulk durability tests, moved in-package from package
// main's blocklist_addmanual_persist_test.go with the extraction (ADR-0002,
// store.go decomposition Phase A). See the original file header for the
// "manual entries lost across restart" gap these pin: AddManual must persist
// to the MAIN blocklist file (not just the .manual sidecar) because Load
// reads the main file into the enforcement maps IsBlocked consults.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestBlocklist_AddManual_PersistsMainFile pins the durability contract:
// after AddManual returns, a fresh Blocklist instance loading from the
// same path must enforce the entry. Without the production fix (Save()
// in AddManual), the main file is empty / stale, Load reads no exact
// entries, and IsBlocked returns false — the test fails with the
// intended "did not survive reload" diagnostic.
func TestBlocklist_AddManual_PersistsMainFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	// First instance: create the main file (empty) so the reload's Load
	// call doesn't fail on os.Open. Real production flow starts from an
	// existing file (initial Save at startup); we mirror that.
	b1 := freshBLWithSidecars(path)
	b1.Save()

	const host = "manual-persist.example"
	b1.AddManual(host)

	// Fresh instance reads the same path. Mirrors process restart.
	b2 := freshBLWithSidecars(path)
	if err := b2.Load(path); err != nil {
		t.Fatalf("reload Load(%q): %v", path, err)
	}
	if !b2.IsBlocked(host) {
		t.Fatalf("AddManual entry %q did not survive reload — main blocklist file was not persisted (IsBlocked checks b.exact/wildcards, not the .manual sidecar)", host)
	}
}

// TestBlocklist_AddManual_WildcardPersistsMainFile is the wildcard arm of
// the same contract — wildcards go into b.wildcards and travel through
// the same main-file save/load cycle, so the durability requirement is
// symmetric with the exact-host case.
func TestBlocklist_AddManual_WildcardPersistsMainFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	b1 := freshBLWithSidecars(path)
	b1.Save()

	const wildcard = "*.manual-persist.example"
	const matched = "child.manual-persist.example"
	b1.AddManual(wildcard)

	b2 := freshBLWithSidecars(path)
	if err := b2.Load(path); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	if !b2.IsBlocked(matched) {
		t.Fatalf("wildcard AddManual entry %q did not survive reload — main blocklist file was not persisted", wildcard)
	}
}

// TestBlocklist_AddManual_DuplicateNoCorruption guards the "preserve
// existing behavior for duplicates" non-regression: calling AddManual
// twice for the same host must leave a single entry on disk and remain
// idempotent on reload. The added Save() must not corrupt the main file
// or duplicate lines.
func TestBlocklist_AddManual_DuplicateNoCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	b := freshBLWithSidecars(path)
	b.Save()

	const host = "dup.example"
	b.AddManual(host)
	b.AddManual(host)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read main file: %v", err)
	}
	// Count occurrences of the host on its own line. Save() writes one
	// line per map key, so duplicates collapse via the map — there must
	// be exactly one.
	got := 0
	for _, line := range splitLines(string(data)) {
		if line == host {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("AddManual duplicate produced %d %q lines in main file; want 1 (map keys must dedupe; data=%q)", got, host, string(data))
	}
}

// TestBlocklist_AddManualBulk_PersistsAllInOneSave pins the save-once
// contract added per the Codex P2 review on PR #283: a batch of N hosts
// (mixed exact + wildcard) goes through AddManualBulk and the whole set
// survives reload via IsBlocked. Each entry must end up in the main file,
// not just the .manual sidecar.
func TestBlocklist_AddManualBulk_PersistsAllInOneSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	b := freshBLWithSidecars(path)
	b.Save()

	batch := []string{
		"bulk-a.example",
		"bulk-b.example",
		"*.bulk-wild.example",
	}
	if got := b.AddManualBulk(batch); got != 3 {
		t.Fatalf("AddManualBulk returned %d; want 3", got)
	}

	b2 := freshBLWithSidecars(path)
	if err := b2.Load(path); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	for _, h := range []string{"bulk-a.example", "bulk-b.example", "child.bulk-wild.example"} {
		if !b2.IsBlocked(h) {
			t.Errorf("bulk entry %q did not survive reload — main file save-once is broken", h)
		}
	}
}

// TestBlocklist_AddManualBulk_EmptyIsNoOp pins the "no disk write on
// empty input" contract: AddManualBulk with no hosts (nil, empty, or
// all-blank slice) must not touch the main file or the .manual sidecar.
// The on-disk content captured before the call must match the content
// after.
func TestBlocklist_AddManualBulk_EmptyIsNoOp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	b := freshBLWithSidecars(path)
	b.Save()

	// CHAOS-147 / CLU-010 R2: a Save of an empty, unproven list writes
	// nothing, so the baseline here is legitimately an ABSENT file (an empty
	// main file would make the next start parse an unrestored list as an
	// authoritative empty one and publish a fleet-wide clear). The property
	// under test is unchanged — an empty-input bulk must leave the on-disk
	// state exactly as it found it — so both reads tolerate absence and the
	// comparison still pins any write this call makes.
	readMain := func(when string) []byte {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			t.Fatalf("read main %s: %v", when, err)
		}
		return data
	}
	before := readMain("before")

	for _, batch := range [][]string{nil, {}, {"", "   ", "\t"}} {
		if got := b.AddManualBulk(batch); got != 0 {
			t.Fatalf("AddManualBulk(%v) returned %d; want 0", batch, got)
		}
	}

	after := readMain("after")
	if !bytes.Equal(before, after) {
		t.Fatalf("empty-input AddManualBulk mutated main file:\nbefore=%q\nafter =%q", string(before), string(after))
	}
}

// TestBlocklist_AddManualBulk_DuplicateNoCorruption pins the within-batch
// dedupe contract on three axes simultaneously:
//  1. Return count is 1 — "added" reflects unique normalized entries
//     ACTUALLY stored by this call (b.manual flipped false→true), not
//     raw non-empty input count. Caller surfaces this as the API
//     response's "added" field and the audit "N host(s)" detail, so
//     inflating it on within-batch duplicates would mislead operators.
//  2. Disk has exactly one line — map keys dedupe; saveManual + Save
//     write each key once regardless of how many times it appeared in
//     input.
//  3. The entry survives reload via IsBlocked — the line that DID land
//     on disk is the right one, in the right map, and is honored after
//     a fresh Blocklist.Load.
func TestBlocklist_AddManualBulk_DuplicateNoCorruption(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blocklist.txt")

	b := freshBLWithSidecars(path)
	b.Save()

	const host = "bulk-dup.example"
	got := b.AddManualBulk([]string{host, host, host})
	if got != 1 {
		t.Fatalf("AddManualBulk([%q, %q, %q]) returned %d; want 1 (unique normalized entries stored, not raw input count)", host, host, host, got)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read main: %v", err)
	}
	hostLines := 0
	for _, line := range splitLines(string(data)) {
		if line == host {
			hostLines++
		}
	}
	if hostLines != 1 {
		t.Fatalf("AddManualBulk duplicate produced %d %q lines on disk; want 1 (data=%q)", hostLines, host, string(data))
	}

	b2 := freshBLWithSidecars(path)
	if err := b2.Load(path); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	if !b2.IsBlocked(host) {
		t.Fatalf("duplicate-input AddManualBulk entry %q did not survive reload — the deduped line on disk must still be enforced", host)
	}
}
