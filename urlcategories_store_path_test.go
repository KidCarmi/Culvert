package main

// urlcategories_store_path_test.go — the Layer-1 URL category store
// (catStore, admin-managed and policy-relevant) must live on the data-dir
// surface that --backup archives and a container recreate preserves.
//
// Nightly QA edge-case pass: the default store path was the CWD-relative
// "categories.json", which in the shipped image is /app/categories.json — the
// container's writable layer. Every `docker compose up -d` onto a new image
// (the installer's and the maintenance agent's upgrade path) recreated the
// container and silently discarded every admin category edit, and --backup
// (which reads <dataDir>/categories.json) never captured the store at all.

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestURLCategories_DefaultStoreIsOnTheBackupSurface is a differential check
// between two owners: the store path the startup slice resolves with no
// url_categories_file configured, and the path the backup artifact list reads.
func TestURLCategories_DefaultStoreIsOnTheBackupSurface(t *testing.T) {
	dir := t.TempDir()
	got := resolveURLCategoriesStartupConfig(&FileConfig{}, dir, "", "", "").CatPath

	backedUp := false
	for _, a := range defaultBackupArtifacts(dir) {
		if a.SrcPath == got {
			backedUp = true
			break
		}
	}
	if !backedUp {
		t.Fatalf("default URL category store %q is not an artifact --backup archives under data dir %q; "+
			"admin category edits are lost on container recreate and absent from every backup", got, dir)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("default URL category store %q is CWD-relative (the image's writable /app layer)", got)
	}
}

// TestURLCategories_LegacyCWDStoreMigrates: a deployment whose admin edits
// live in the legacy CWD-relative file (a bare-metal run, or a container
// restarted in place) keeps them when the default moves under the data dir.
// The legacy file is copied, never moved, so a downgraded binary still reads it.
func TestURLCategories_LegacyCWDStoreMigrates(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(t.TempDir(), "categories.json")
	body := []byte(`[{"name":"QA-Custom","hosts":["qa-custom.example"],"builtIn":false}]`)
	if err := os.WriteFile(legacy, body, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sub", "categories.json") // parent does not exist yet

	migrated, err := migrateLegacyCategoryStore(path, legacy)
	if err != nil || !migrated {
		t.Fatalf("migrate = (%v, %v), want (true, nil)", migrated, err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("migrated store = (%q, %v), want the legacy bytes", got, err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy file must be left in place: %v", err)
	}

	cs := newCategoryStore(nil)
	if err := cs.Load(path); err != nil {
		t.Fatalf("load migrated store: %v", err)
	}
	if cat, _, ok := cs.LookupHost("qa-custom.example"); !ok || cat != "QA-Custom" {
		t.Fatalf("LookupHost = (%q, %v), want the custom category to survive the migration", cat, ok)
	}
}

// TestURLCategories_ExistingStoreIsNeverOverwritten: once the data-dir store
// exists it is authoritative; a stale legacy file must not replace it.
func TestURLCategories_ExistingStoreIsNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "categories.json")
	legacy := filepath.Join(t.TempDir(), "categories.json")
	if err := os.WriteFile(path, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(`[{"name":"Stale","hosts":["stale.example"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	migrated, err := migrateLegacyCategoryStore(path, legacy)
	if err != nil || migrated {
		t.Fatalf("migrate = (%v, %v), want (false, nil)", migrated, err)
	}
	if got, _ := os.ReadFile(path); string(got) != `[]` {
		t.Fatalf("existing store overwritten: %q", got)
	}
}

// TestURLCategories_ConfiguredFileHasNoLegacyMigration: an explicit
// url_categories_file is the operator's choice; nothing is migrated into it.
func TestURLCategories_ConfiguredFileHasNoLegacyMigration(t *testing.T) {
	fc := &FileConfig{}
	fc.Proxy.URLCategoriesFile = "/etc/culvert/cats.json"
	got := resolveURLCategoriesStartupConfig(fc, t.TempDir(), "", "", "")
	if got.CatPath != "/etc/culvert/cats.json" || got.LegacyCatPath != "" {
		t.Fatalf("configured file resolved to (%q, legacy %q), want (/etc/culvert/cats.json, \"\")", got.CatPath, got.LegacyCatPath)
	}
}
