package main

// seeded_lists_test.go — CLU-010 seeded-configuration adoption end to end
// (seeded_lists.go, seeded_adoptions.go, ui_seeded_lists.go): a YAML seed is
// published as absent and never written; POST /api/cluster/seeded-lists/adopt
// (admin, fenced on the fingerprint read from GET) makes it fleet authority
// as it stands, audits, versions and publishes; the provenance survives a
// restart and re-proves a list whose store keeps no file.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// sltControlPlane is an isolated control plane whose seeded owners started
// fresh under a temp data dir, with its own adoption store. Every global it
// swaps is restored.
func sltControlPlane(t *testing.T) string {
	t.Helper()
	cspControlPlane(t)
	dir := csdIsolate(t)
	origDPI, origAdoptions := dpiScanner, seededAdoptions
	origNow, origWrite := seededAdoptionNow, seededAdoptionsWrite
	origFBSeed := fileBlockSeedFromConfig.Load()
	t.Cleanup(func() {
		dpiScanner, seededAdoptions = origDPI, origAdoptions
		seededAdoptionNow, seededAdoptionsWrite = origNow, origWrite
		fileBlockSeedFromConfig.Store(origFBSeed)
	})
	csdStartAllFresh(t, dir)
	sltRestart(t, dir)
	return dir
}

// sltRestart models the start-up of the stores this feature adds to the
// seeded set and the adoption step: a fresh SSL-bypass matcher and DPI
// scanner seeded from configuration, then initSeededAdoptions.
func sltRestart(t *testing.T, dir string) {
	t.Helper()
	sltRestartWith(t, inspectionRulesConfig{
		SSLBypassFile:       filepath.Join(dir, "ssl_bypass.json"),
		SSLBypassPatterns:   []string{"*." + sltHost(t)},
		ContentScanFile:     filepath.Join(dir, "dpi.json"),
		ContentScanPatterns: []string{`slt-secret-\d+`},
	})
}

func sltRestartWith(t *testing.T, cfg inspectionRulesConfig) {
	t.Helper()
	ensureTestLogger(t)
	sslBypass = &SSLBypassMatcher{}
	dpiScanner = &ContentScanner{}
	ccpMust(t, loadInspectionRules(cfg))
	seededAdoptions = &seededAdoptionStore{}
	initSeededAdoptions(nil)
}

// sltHost is a per-test host, so each test's seed (and its fingerprint, audit
// detail and provenance) is unique in the shared audit ring.
func sltHost(t *testing.T) string {
	return strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name())) + ".example"
}

func sltStatus(t *testing.T, list string) seededListStatus {
	t.Helper()
	rec := httptest.NewRecorder()
	apiSeededLists(rec, withRole(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/cluster/seeded-lists", http.NoBody), RoleViewer))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET seeded-lists = %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Lists []seededListStatus `json:"lists"`
	}
	ccpMust(t, json.Unmarshal(rec.Body.Bytes(), &body))
	for _, row := range body.Lists {
		if row.List == list {
			return row
		}
	}
	t.Fatalf("GET seeded-lists has no %s row: %s", list, rec.Body.String())
	return seededListStatus{}
}

func sltAdopt(t *testing.T, role UIRole, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/cluster/seeded-lists/adopt", bytes.NewBufferString(body))
	apiSeededListAdopt(rec, withRole(req, role))
	return rec
}

func sltAdoptBody(list, fp string) string {
	b, _ := json.Marshal(map[string]string{"list": list, "fingerprint": fp})
	return string(b)
}

func sltResult(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	ccpMust(t, json.Unmarshal(rec.Body.Bytes(), &m))
	return m
}

// TestSeededLists_YAMLSeedIsPublishedAbsentAndNeverWritten: the owner
// decision. A control plane that seeded SSL-bypass and DPI patterns from its
// configuration neither publishes nor persists them.
func TestSeededLists_YAMLSeedIsPublishedAbsentAndNeverWritten(t *testing.T) {
	dir := sltControlPlane(t)
	for _, f := range []string{"ssl_bypass_patterns", "dpi_patterns"} {
		csdWantServed(t, f, false, "a control plane that seeded "+f+" from its configuration")
	}
	if _, err := os.Stat(filepath.Join(dir, "ssl_bypass.json")); !os.IsNotExist(err) {
		t.Errorf("the YAML seed was written to the SSL-bypass file (stat err %v)", err)
	}
	row := sltStatus(t, "ssl_bypass_patterns")
	if !row.Seeded || row.Proven || row.Source != seedSourceYAML || row.Entries != 1 || row.Adoption != nil {
		t.Errorf("status = %+v; want seeded from yaml-seed, unproven, one entry, no adoption", row)
	}
}

func TestSeededLists_AdoptRequiresAdmin(t *testing.T) {
	sltControlPlane(t)
	fp := sltStatus(t, "ssl_bypass_patterns").Fingerprint
	for _, role := range []UIRole{RoleViewer, RoleOperator} {
		if rec := sltAdopt(t, role, sltAdoptBody("ssl_bypass_patterns", fp)); rec.Code != http.StatusForbidden {
			t.Errorf("POST adopt as %v = %d, want 403", role, rec.Code)
		}
	}
	if sltStatus(t, "ssl_bypass_patterns").Proven {
		t.Fatal("a refused (403) adoption proved the list")
	}
	rec := httptest.NewRecorder()
	apiSeededLists(rec, withRole(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/cluster/seeded-lists", http.NoBody), RoleAdmin))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST on the status route = %d, want 405", rec.Code)
	}
}

// TestSeededLists_AdoptProvesWritesAuditsVersionsAndPublishes: the door's
// whole effect, in order.
func TestSeededLists_AdoptProvesWritesAuditsVersionsAndPublishes(t *testing.T) {
	dir := sltControlPlane(t)
	seededAdoptionNow = func() string { return "2026-12-05T10:00:00Z" }
	row := sltStatus(t, "ssl_bypass_patterns")
	versionsBefore := len(configVersions.List())

	rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", row.Fingerprint))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST adopt = %d %s", rec.Code, rec.Body.String())
	}
	if res := sltResult(t, rec); res["changed"] != true || res["adopted"] != true {
		t.Fatalf("result = %v; want adopted and changed", res)
	}

	// Proven, written through the owner's durable path.
	if !sslBypass.EmptyAuthoritative() {
		t.Fatal("the adopted list is not authority")
	}
	data, err := os.ReadFile(filepath.Join(dir, "ssl_bypass.json"))
	ccpMust(t, err)
	var onDisk []string
	ccpMust(t, json.Unmarshal(data, &onDisk))
	if want := []string{"*." + sltHost(t)}; !slices.Equal(onDisk, want) {
		t.Fatalf("the SSL-bypass file holds %v, want the adopted seed %v", onDisk, want)
	}

	// Audit (unique content: this test's fingerprint) and a configuration version.
	wantDetail := "source=yaml-seed fingerprint=" + row.Fingerprint
	if !auditHasObject(seededAdoptAction, "ssl_bypass_patterns", wantDetail) {
		t.Errorf("no %s audit entry with detail %q", seededAdoptAction, wantDetail)
	}
	if len(configVersions.List()) <= versionsBefore || !configVersionSaved(seededAdoptAction) {
		t.Errorf("no configuration version with action %s was saved", seededAdoptAction)
	}

	// Provenance, durable.
	raw, err := os.ReadFile(filepath.Join(dir, "seeded_adoptions.json"))
	ccpMust(t, err)
	var f seededAdoptionsFile
	ccpMust(t, json.Unmarshal(raw, &f))
	want := seededListAdopted{List: "ssl_bypass_patterns", Source: seedSourceYAML, Actor: "unknown", AdoptedAt: "2026-12-05T10:00:00Z", Fingerprint: row.Fingerprint, Persistence: seededPersistenceFile}
	if f.SchemaVersion != seededAdoptionsSchema || len(f.Adoptions) != 1 || f.Adoptions[0] != want {
		t.Fatalf("provenance file = %s; want one record %+v", raw, want)
	}

	// Published: the list now reaches data planes; DPI (not adopted) stays absent.
	csdWantServed(t, "ssl_bypass_patterns", true, "after the adoption")
	csdWantServed(t, "dpi_patterns", false, "an unadopted seed after another list's adoption")
	if got := sltStatus(t, "ssl_bypass_patterns"); !got.Proven || got.Seeded || got.Adoption == nil || *got.Adoption != want {
		t.Errorf("status after adoption = %+v", got)
	}
}

func TestSeededLists_StaleFingerprintIs409AndChangesNothing(t *testing.T) {
	dir := sltControlPlane(t)
	cur := sltStatus(t, "ssl_bypass_patterns").Fingerprint
	stale := seedFingerprint([]string{"*.other.example"})
	rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", stale))
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST adopt with a stale fingerprint = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if res := sltResult(t, rec); res["error"] != "stale_fingerprint" || res["current_fingerprint"] != cur {
		t.Fatalf("409 body = %v; want stale_fingerprint and the current fingerprint", res)
	}
	if sslBypass.EmptyAuthoritative() {
		t.Fatal("a fenced-out adoption proved the list")
	}
	for _, name := range []string{"ssl_bypass.json", "seeded_adoptions.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("a fenced-out adoption wrote %s (stat err %v)", name, err)
		}
	}
	if auditHasObject(seededAdoptAction, "ssl_bypass_patterns", "source=yaml-seed fingerprint="+stale) {
		t.Error("a fenced-out adoption was audited as an adoption")
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "after a fenced-out adoption")
}

// TestSeededLists_RepeatAndAlreadyProven: the decision for an already-proven
// list. Repeating the recorded adoption with the same fingerprint is an
// idempotent 200 (changed=false; nothing audited, versioned or published);
// any other proven list (an operator change, or a parsed file) is 409
// already_authoritative — there is nothing to adopt.
func TestSeededLists_RepeatAndAlreadyProven(t *testing.T) {
	sltControlPlane(t)
	fp := sltStatus(t, "ssl_bypass_patterns").Fingerprint
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", fp)); rec.Code != http.StatusOK {
		t.Fatalf("first adoption = %d %s", rec.Code, rec.Body.String())
	}
	versions := len(configVersions.List())
	rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", fp))
	if rec.Code != http.StatusOK || sltResult(t, rec)["changed"] != false {
		t.Fatalf("repeated adoption = %d %s; want 200 changed=false", rec.Code, rec.Body.String())
	}
	if got := len(configVersions.List()); got != versions {
		t.Errorf("an idempotent repeat saved a configuration version (%d -> %d)", versions, got)
	}

	// The DPI list proven by an operator change: nothing to adopt.
	dpiFP := sltStatus(t, "dpi_patterns").Fingerprint
	ccpMust(t, dpiScanner.Add(`slt-operator-\d+`))
	rec = sltAdopt(t, RoleAdmin, sltAdoptBody("dpi_patterns", dpiFP))
	if rec.Code != http.StatusConflict || sltResult(t, rec)["error"] != "already_authoritative" {
		t.Fatalf("adopting an operator-proven list = %d %s; want 409 already_authoritative", rec.Code, rec.Body.String())
	}
}

func TestSeededLists_RefusesUnknownEmptyAndContentBodies(t *testing.T) {
	sltControlPlane(t)
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("no_such_list", "sha256:00")); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown list = %d, want 400", rec.Code)
	}
	fp := sltStatus(t, "ssl_bypass_patterns").Fingerprint
	// The door accepts no list content: an extra field is refused.
	body := `{"list":"ssl_bypass_patterns","fingerprint":"` + fp + `","patterns":["*.injected.example"]}`
	if rec := sltAdopt(t, RoleAdmin, body); rec.Code != http.StatusBadRequest {
		t.Errorf("a body carrying list content = %d, want 400", rec.Code)
	}
	if rec := sltAdopt(t, RoleAdmin, `{"list":"ssl_bypass_patterns"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("a body without a fingerprint = %d, want 400", rec.Code)
	}
	if sslBypass.EmptyAuthoritative() {
		t.Fatal("a refused body proved the list")
	}

	// An unproven EMPTY list seeded nothing: adopting it would publish a clear.
	sltRestartWith(t, inspectionRulesConfig{SSLBypassFile: filepath.Join(t.TempDir(), "ssl_bypass.json")})
	empty := sltStatus(t, "ssl_bypass_patterns")
	if empty.Seeded {
		t.Fatalf("an unproven empty list reports seeded: %+v", empty)
	}
	rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", empty.Fingerprint))
	if rec.Code != http.StatusConflict || sltResult(t, rec)["error"] != "not_seeded" {
		t.Fatalf("adopting an unproven empty list = %d %s; want 409 not_seeded", rec.Code, rec.Body.String())
	}
}

// TestSeededLists_ProvenanceSurvivesRestart: a file-backed list is proven
// after a restart by its parsed file; a list whose store keeps NO file is
// re-proven from the provenance record while the re-seeded contents still
// match its fingerprint, and stays unproven when the configuration changed.
func TestSeededLists_ProvenanceSurvivesRestart(t *testing.T) {
	dir := sltControlPlane(t)
	noFile := inspectionRulesConfig{SSLBypassPatterns: []string{"*." + sltHost(t)}}
	sltRestartWith(t, noFile)
	row := sltStatus(t, "ssl_bypass_patterns")
	if row.Persisted || !row.Seeded {
		t.Fatalf("in-memory SSL bypass: %+v", row)
	}
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", row.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body.String())
	}

	// Restart: the matcher re-seeds unproven; the record re-proves it.
	sltRestartWith(t, noFile)
	got := sltStatus(t, "ssl_bypass_patterns")
	if !got.Proven || got.Adoption == nil || got.Adoption.Fingerprint != row.Fingerprint {
		t.Fatalf("after a restart the adopted in-memory list is %+v; want proven by its recorded adoption", got)
	}
	if got.Adoption.Persistence != seededPersistenceMemory || got.Adoption.SupersededAt != "" {
		t.Fatalf("the in-memory adoption's record = %+v; want persistence memory, not superseded", *got.Adoption)
	}
	csdWantServed(t, "ssl_bypass_patterns", true, "an adopted in-memory list after a restart")

	// Restart with a changed configuration: the record no longer matches.
	sltRestartWith(t, inspectionRulesConfig{SSLBypassPatterns: []string{"*.changed-" + sltHost(t)}})
	if changed := sltStatus(t, "ssl_bypass_patterns"); changed.Proven || !changed.Seeded || changed.Adoption == nil {
		t.Fatalf("a changed seed after a restart = %+v; want unproven (the record kept as history)", changed)
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "a changed seed after a restart")

	// A record never re-proves a file-backed list whose file is gone.
	sltRestart(t, dir)
	fileRow := sltStatus(t, "dpi_patterns")
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("dpi_patterns", fileRow.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt dpi = %d %s", rec.Code, rec.Body.String())
	}
	ccpMust(t, os.Remove(filepath.Join(dir, "dpi.json")))
	sltRestart(t, dir)
	if gone := sltStatus(t, "dpi_patterns"); gone.Proven {
		t.Fatalf("a file-backed list whose file is gone was re-proven from its record: %+v", gone)
	}
}

// TestSeededLists_PersistFailureRollsBack: a provenance write that fails, or
// an owner save that fails after the record landed, answers 500 and leaves
// nothing changed (no authority, no record, no audit of an adoption).
func TestSeededLists_PersistFailureRollsBack(t *testing.T) {
	dir := sltControlPlane(t)
	fp := sltStatus(t, "ssl_bypass_patterns").Fingerprint

	seededAdoptionsWrite = func(string, []byte, os.FileMode) error { return errors.New("slt: provenance disk full") }
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", fp)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("adoption over a failing provenance write = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if sslBypass.EmptyAuthoritative() {
		t.Fatal("an adoption whose provenance failed proved the list")
	}
	seededAdoptionsWrite = fileutil.AtomicWrite

	// The owner's save fails (its directory is not there): the landed record
	// is rolled back.
	sltRestartWith(t, inspectionRulesConfig{
		SSLBypassFile:     filepath.Join(dir, "missing-subdir", "ssl_bypass.json"),
		SSLBypassPatterns: []string{"*." + sltHost(t)},
	})
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", fp)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("adoption over a failing owner save = %d %s, want 500", rec.Code, rec.Body.String())
	}
	if sslBypass.EmptyAuthoritative() {
		t.Fatal("an adoption whose owner save failed kept its authority")
	}
	if _, ok := seededAdoptions.get("ssl_bypass_patterns"); ok {
		t.Fatal("the provenance record of a failed adoption was not rolled back")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "seeded_adoptions.json"))
	ccpMust(t, err)
	if strings.Contains(string(raw), "ssl_bypass_patterns") {
		t.Fatalf("the provenance file still records the failed adoption: %s", raw)
	}
	if auditHasObject(seededAdoptAction, "ssl_bypass_patterns", "source=yaml-seed fingerprint="+fp) {
		t.Error("a failed adoption was audited as an adoption")
	}
	if !auditHasObject(seededAdoptAction+".unpersisted", "ssl_bypass_patterns", "adoption not persisted; nothing changed") {
		t.Error("the failed adoption left no unpersisted audit entry")
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "after a failed adoption")
}

// TestSeededLists_CorruptProvenanceRefusesAdoption: an unreadable provenance
// file is never overwritten with less than it held.
func TestSeededLists_CorruptProvenanceRefusesAdoption(t *testing.T) {
	dir := sltControlPlane(t)
	path := filepath.Join(dir, "seeded_adoptions.json")
	ccpMust(t, os.WriteFile(path, []byte("{not json"), 0o600))
	sltRestart(t, dir)
	fp := sltStatus(t, "ssl_bypass_patterns").Fingerprint
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", fp)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("adoption over a corrupt provenance file = %d %s, want 500", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(path)
	ccpMust(t, err)
	if string(raw) != "{not json" {
		t.Fatalf("the corrupt provenance file was overwritten: %s", raw)
	}
	if sslBypass.EmptyAuthoritative() {
		t.Fatal("an adoption refused by the provenance store proved the list")
	}
}

// TestSeededLists_BuiltinSeedAdoptionPublishes: a built-in seed (URL
// categories) is adoptable the same way, and is then published.
func TestSeededLists_BuiltinSeedAdoptionPublishes(t *testing.T) {
	dir := sltControlPlane(t)
	csdWantServed(t, "url_categories", false, "the built-in taxonomy before adoption")
	row := sltStatus(t, "url_categories")
	if !row.Seeded || row.Source != seedSourceBuiltin {
		t.Fatalf("url_categories status = %+v; want a built-in seed", row)
	}
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("url_categories", row.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body.String())
	}
	csdWantServed(t, "url_categories", true, "the adopted built-in taxonomy")
	if _, err := os.Stat(filepath.Join(dir, "url_categories.json")); err != nil {
		t.Fatalf("the adopted taxonomy was not written: %v", err)
	}
}

// TestSeededLists_ConfiguredFileBlockExtensionsAreASeed: extensions from the
// node's configuration are a YAML seed (owner decision), published absent and
// never written until adopted; adoption writes and publishes them.
func TestSeededLists_ConfiguredFileBlockExtensionsAreASeed(t *testing.T) {
	dir := sltControlPlane(t)
	fileBlocker = fileblock.NewBlocker()
	loadFileBlockerExtensions([]string{".sltcfg", ".sltcfg2"})
	csdWantServed(t, "file_block_extensions", false, "configured file-block extensions")
	row := sltStatus(t, "file_block_extensions")
	if !row.Seeded || row.Source != seedSourceYAML || row.Entries != 2 {
		t.Fatalf("file_block_extensions status = %+v; want a two-entry yaml-seed", row)
	}
	if _, err := os.Stat(filepath.Join(dir, "fileblock.json")); !os.IsNotExist(err) {
		t.Fatalf("the configured seed was written (stat err %v)", err)
	}
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("file_block_extensions", row.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body.String())
	}
	csdWantServed(t, "file_block_extensions", true, "adopted configured file-block extensions")
	reloaded := fileblock.NewBlocker()
	reloaded.SetPath(filepath.Join(dir, "fileblock.json"))
	got := reloaded.List()
	slices.Sort(got)
	if !reloaded.EmptyAuthoritative() || !slices.Equal(got, []string{".sltcfg", ".sltcfg2"}) {
		t.Fatalf("after a restart the file restores %v (authority %v)", got, reloaded.EmptyAuthoritative())
	}
}

// sltProvenanceRecord reads list's record from the durable provenance file as
// raw JSON fields (what a restart reads), or nil when the file has none.
func sltProvenanceRecord(t *testing.T, dir, list string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "seeded_adoptions.json"))
	ccpMust(t, err)
	var f struct {
		Adoptions []map[string]any `json:"adoptions"`
	}
	ccpMust(t, json.Unmarshal(raw, &f))
	for _, r := range f.Adoptions {
		if r["list"] == list {
			return r
		}
	}
	return nil
}

// TestSeededLists_FileBackedAdoptionIsNeverReplayed: Codex's scenario. YAML
// seed A is adopted into the SSL-bypass file, the list is then edited to B
// (saved there), and the file and its configured path are removed while the
// configuration keeps seed A. The record is history of a FILE-backed
// adoption: it must not re-prove A over the fleet's B without a fresh
// adoption (the re-seeded list stays unproven and is published absent).
func TestSeededLists_FileBackedAdoptionIsNeverReplayed(t *testing.T) {
	sltControlPlane(t)
	row := sltStatus(t, "ssl_bypass_patterns")
	if !row.Persisted || !row.Seeded {
		t.Fatalf("file-backed SSL bypass: %+v", row)
	}
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", row.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body.String())
	}
	ccpMust(t, sslBypass.Add("*.edited-"+sltHost(t)))
	ccpMust(t, sslBypass.SaveErr())

	sltRestartWith(t, inspectionRulesConfig{SSLBypassPatterns: []string{"*." + sltHost(t)}})
	got := sltStatus(t, "ssl_bypass_patterns")
	if got.Proven || !got.Seeded || got.Fingerprint != row.Fingerprint {
		t.Fatalf("after the file was removed the re-seeded list is %+v; want seed A unproven (a file-backed record is history)", got)
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "a re-seeded list whose adoption was file-backed")
}

// TestSeededLists_MemoryAdoptionSupersededByAFile: a memory adoption whose
// store later keeps a file is superseded durably (later edits live in the
// file); removing the file afterwards must not revive the old adoption.
func TestSeededLists_MemoryAdoptionSupersededByAFile(t *testing.T) {
	dir := sltControlPlane(t)
	seededAdoptionNow = func() string { return "2026-12-05T11:00:00Z" }
	noFile := inspectionRulesConfig{SSLBypassPatterns: []string{"*." + sltHost(t)}}
	sltRestartWith(t, noFile)
	row := sltStatus(t, "ssl_bypass_patterns")
	if rec := sltAdopt(t, RoleAdmin, sltAdoptBody("ssl_bypass_patterns", row.Fingerprint)); rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body.String())
	}
	if r := sltProvenanceRecord(t, dir, "ssl_bypass_patterns"); r == nil || r["superseded_at"] != nil {
		t.Fatalf("a fresh memory adoption's record = %v; want it, not superseded", r)
	}

	seededAdoptionNow = func() string { return "2026-12-05T12:00:00Z" }
	sltRestart(t, dir) // the store now keeps a file (the same seed, no file yet)
	if r := sltProvenanceRecord(t, dir, "ssl_bypass_patterns"); r == nil || r["superseded_at"] != "2026-12-05T12:00:00Z" {
		t.Fatalf("a memory record meeting a file-backed store = %v; want superseded_at persisted", r)
	}
	if got := sltStatus(t, "ssl_bypass_patterns"); got.Proven {
		t.Fatalf("a file-backed store was proven from a memory record: %+v", got)
	}

	sltRestartWith(t, noFile)
	if got := sltStatus(t, "ssl_bypass_patterns"); got.Proven {
		t.Fatalf("a superseded memory adoption re-proved the list after the file was removed: %+v", got)
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "a superseded memory adoption")
}

// TestSeededLists_LegacyRecordWithoutPersistenceIsNotReplayed: a record that
// does not say how the adoption was kept is never replayed (fail toward
// unproven: data planes keep their own list).
func TestSeededLists_LegacyRecordWithoutPersistenceIsNotReplayed(t *testing.T) {
	dir := sltControlPlane(t)
	fp := stringsFingerprint([]string{"*." + sltHost(t)})
	legacy := `{"schema_version":1,"adoptions":[{"list":"ssl_bypass_patterns","source":"yaml-seed","actor":"admin",` +
		`"adopted_at":"2026-12-01T00:00:00Z","fingerprint":"` + fp + `"}]}`
	ccpMust(t, os.WriteFile(filepath.Join(dir, "seeded_adoptions.json"), []byte(legacy), 0o600))

	sltRestartWith(t, inspectionRulesConfig{SSLBypassPatterns: []string{"*." + sltHost(t)}})
	got := sltStatus(t, "ssl_bypass_patterns")
	if got.Proven || !got.Seeded || got.Fingerprint != fp || got.Adoption == nil {
		t.Fatalf("a legacy record without persistence = %+v; want the seed unproven, the record kept", got)
	}
	csdWantServed(t, "ssl_bypass_patterns", false, "a legacy record without persistence")
}

// sltSeededSnapshotFields are the seedable lists, by wire field.
var sltSeededSnapshotFields = []string{
	"ssl_bypass_patterns", "dpi_patterns", "url_categories", "decryption_profiles",
	"file_profiles", "file_block_extensions", "threat_domain_allowlist",
}

// sltLeaderSnapshot is the snapshot a leader that adopted every seedable list
// publishes when its lists are exactly what this node seeded: this node's
// capture with each seeded list carried (non-nil) as this node holds it.
func sltLeaderSnapshot(t *testing.T) ConfigSnapshot {
	t.Helper()
	snap := CurrentConfigSnapshot()
	snap.SSLBypassPatterns, _ = sslBypass.ListForPublish()
	snap.DPIPatterns, _ = dpiScanner.ListForPublish()
	snap.URLCategories, _ = catStore.AllForPublish()
	snap.DecryptionProfiles, _ = globalDecryptionProfiles.ListForPublish()
	snap.FileProfiles, _ = globalProfileStore.ListForPublish()
	snap.FileBlockExtensions, _ = fileBlocker.ListForPublish()
	snap.ThreatDomainAllowlist, _ = globalThreatFeed.DomainAllowlistForPublish()
	raw, err := json.Marshal(snap) // over the wire, as a peer receives it
	ccpMust(t, err)
	var out ConfigSnapshot
	ccpMust(t, json.Unmarshal(raw, &out))
	return out
}

// TestSeededLists_PeerSnapshotOfTheSeedIsAuthority: an HA standby (or data
// plane) still holding its own unproven seeds applies a leader snapshot that
// carries each list, identical to the seed (the leader adopted it). A
// non-nil list in a peer snapshot IS the leader's authority — the leader
// publishes only proven lists — so the install must prove it even though the
// contents did not change; promoted, the node must publish every list, or
// newly joining data planes never receive the adopted lists.
func TestSeededLists_PeerSnapshotOfTheSeedIsAuthority(t *testing.T) {
	sltControlPlane(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	for _, f := range sltSeededSnapshotFields {
		csdWantServed(t, f, false, "a node on its own seeds")
	}
	if err := applyConfigSnapshot(sltLeaderSnapshot(t)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, f := range sltSeededSnapshotFields {
		csdWantServed(t, f, true, "a node that applied the leader's list identical to its seed")
	}
}

// TestSeededLists_PeerSnapshotAbsentListLeavesTheSeed (regression): a list the
// leader sends as absent (its own seed, unproven) leaves this node's seed
// untouched and unproven.
func TestSeededLists_PeerSnapshotAbsentListLeavesTheSeed(t *testing.T) {
	sltControlPlane(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	if err := applyConfigSnapshot(CurrentConfigSnapshot()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, f := range sltSeededSnapshotFields {
		csdWantServed(t, f, false, "a node that applied a snapshot without the list")
	}
	if got := sltStatus(t, "ssl_bypass_patterns"); !got.Seeded || got.Entries != 1 {
		t.Fatalf("the seed after an absent peer list = %+v; want it seeded and unchanged", got)
	}
}
