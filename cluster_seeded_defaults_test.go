package main

// cluster_seeded_defaults_test.go — CLU-010 (seeded defaults): a store that
// seeds built-in defaults because its file is missing restored nothing. Its
// list is not authority: the control plane publishes it as absent (the wire
// form of an unproven empty list), so data planes keep their copy, and the
// seed is never persisted where a later restart would parse it as a restored
// list. Every operator change, a deliberate reset to the defaults included,
// proves the list and propagates; a parsed file is authoritative.
//
// Each end-to-end test is an ESTABLISHED cluster: the operator customized the
// list and a data plane applied it through the real poll. The control plane
// then restarts twice with the owner's file gone (the seeder runs), publishes,
// and the data plane polls again (real fetchAndApply, full path). The data
// plane must still hold the customized list.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/catgroup"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/threatfeed"
	"github.com/KidCarmi/Culvert/internal/urlcat"
)

// csdServedRaw is the snapshot a full poll is answered with, as raw fields.
func csdServedRaw(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	snap := cspServed(t)
	raw, err := json.Marshal(snap)
	ccpMust(t, err)
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	return m
}

// csdWantServed requires the served snapshot to carry field (present) or to
// leave it absent (null), after a publish.
func csdWantServed(t *testing.T, field string, present bool, when string) {
	t.Helper()
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("%s: publish: %v", when, err)
	}
	v, ok := csdServedRaw(t)[field]
	got := ok && string(v) != "null"
	switch {
	case got && !present:
		t.Errorf("%s: the control plane serves %s=%s: seeded defaults published as authoritative content replace every data plane's list", when, field, csdShort(v))
	case !got && present:
		t.Errorf("%s: the control plane serves no %s: a proven list did not propagate", when, field)
	}
}

func csdShort(v json.RawMessage) string {
	if len(v) > 120 {
		return string(v[:120]) + "…"
	}
	return string(v)
}

// csdDataPlane is cspDataPlane whose poll always takes the FULL snapshot
// path, so every seeded owner's apply runs.
func csdDataPlane(t *testing.T) (dp *DataPlaneClient, poll func()) {
	t.Helper()
	dp, inner := cspDataPlane(t)
	return dp, func() {
		dp.mu.Lock()
		dp.deltaUnsupported = true
		dp.mu.Unlock()
		inner()
	}
}

// csdWantDataPlaneKeeps polls and requires the data plane to be at the
// committed version, still holding its customized list (keeps), and its
// last-known-good snapshot not to carry field.
func csdWantDataPlaneKeeps(t *testing.T, dp *DataPlaneClient, poll func(), field string, keeps func() bool) {
	t.Helper()
	committed := globalConfigStore.Version()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	if !keeps() {
		t.Errorf("after control-plane restarts that seeded %s defaults, a data plane that polled v%d lost its customized list: "+
			"the seed was published as authoritative content", field, committed)
	}
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	ccpMust(t, err)
	var m map[string]json.RawMessage
	ccpMust(t, json.Unmarshal(raw, &m))
	if v, ok := m[field]; ok && string(v) != "null" {
		t.Errorf("the data plane's last-known-good snapshot carries %s=%s: a restart would replay the seed", field, csdShort(v))
	}
}

// ── start-up models: each is the production start-up step for one owner ──

func csdStartURLCategories(t *testing.T, path string) {
	t.Helper()
	catStore = urlcat.New(urlcat.DefaultEntries()) // the package-level initial value
	ccpMust(t, catStore.Load(path))
	seedUT1CategoryNames()
}

// csdStartDecryptionProfiles mirrors loadURLCategories: a first run (no file)
// seeds the recommended-h2 on-ramp.
func csdStartDecryptionProfiles(t *testing.T, path string) {
	t.Helper()
	globalDecryptionProfiles = decryptprofile.New()
	_, statErr := os.Stat(path)
	firstRun := os.IsNotExist(statErr)
	if err := globalDecryptionProfiles.Load(path); err != nil {
		t.Fatalf("load decryption profiles: %v", err)
	}
	if firstRun {
		seedDefaultDecryptionProfiles()
	}
}

func csdStartFileProfiles(t *testing.T, path string) {
	t.Helper()
	globalProfileStore = &FileProfileStore{}
	ccpMust(t, globalProfileStore.Load(path))
}

// csdStartFileBlock runs the production extension seeding with no configured
// extensions (the built-in defaults) and the persisted file under dataDir.
func csdStartFileBlock() {
	fileBlocker = fileblock.NewBlocker()
	loadFileBlockerExtensions(nil)
}

func csdStartThreatFeed(path string) {
	globalThreatFeed = threatfeed.New()
	globalThreatFeed.Init(path, time.Hour)
}

// csdIsolate swaps every seeded owner for the test and restores it.
func csdIsolate(t *testing.T) string {
	t.Helper()
	origCat, origDP, origFP, origTF, origDir := catStore, globalDecryptionProfiles, globalProfileStore, globalThreatFeed, dataDir
	origCG := globalCategoryGroups
	t.Cleanup(func() {
		catStore, globalDecryptionProfiles, globalProfileStore, globalThreatFeed, dataDir = origCat, origDP, origFP, origTF, origDir
		globalCategoryGroups = origCG
	})
	// No category group from an earlier test may reference a category the
	// seeded taxonomy lacks (the publish validates the reference graph).
	globalCategoryGroups = catgroup.New()
	dir := t.TempDir()
	dataDir = dir
	return dir
}

// TestClusterSeededDefaults_URLCategoriesNeverOverwriteDataPlanes: the
// control plane restarts with url_categories.json gone; Load seeds the
// built-in taxonomy and start-up seeds the UT1 names.
func TestClusterSeededDefaults_URLCategoriesNeverOverwriteDataPlanes(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "url_categories.json")
	csdStartURLCategories(t, path)
	ccpMust(t, catStore.CreateDurable(nil, "csd-custom", []string{"csd-custom.example"}))
	csdWantServed(t, "url_categories", true, "established")
	dp, poll := csdDataPlane(t)
	poll()
	saved := catStore.All()
	if catStore.GetByName("csd-custom") == nil {
		t.Fatal("control: the established control plane has no customized category")
	}

	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		csdStartURLCategories(t, path)
		if _, auth := catStore.AllForPublish(); auth {
			t.Errorf("restart %d: the seeded taxonomy reports authority", restart)
		}
		csdWantServed(t, "url_categories", false, fmt.Sprintf("restart %d", restart))
	}
	catStore.ReplaceAll(saved) // the separate data plane's own taxonomy
	csdWantDataPlaneKeeps(t, dp, poll, "url_categories", func() bool { return catStore.GetByName("csd-custom") != nil })
}

// TestClusterSeededDefaults_DecryptionProfilesNeverOverwriteDataPlanes: the
// control plane restarts with its decryption-profiles file gone; start-up
// seeds recommended-h2.
func TestClusterSeededDefaults_DecryptionProfilesNeverOverwriteDataPlanes(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "decryption_profiles.json")
	csdStartDecryptionProfiles(t, path)
	ccpMust(t, globalDecryptionProfiles.MutateDurable(nil, func() error {
		_, err := globalDecryptionProfiles.Add(DecryptionProfile{Name: "csd-dp"})
		return err
	}))
	csdWantServed(t, "decryption_profiles", true, "established")
	dp, poll := csdDataPlane(t)
	poll()
	saved := globalDecryptionProfiles.List()
	if globalDecryptionProfiles.GetByName("csd-dp") == nil {
		t.Fatal("control: the established control plane has no customized profile")
	}

	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		csdStartDecryptionProfiles(t, path)
		if _, auth := globalDecryptionProfiles.ListForPublish(); auth {
			t.Errorf("restart %d: the seeded profile set reports authority", restart)
		}
		csdWantServed(t, "decryption_profiles", false, fmt.Sprintf("restart %d", restart))
	}
	globalDecryptionProfiles.ReplaceAll(saved) // the separate data plane's own profiles
	csdWantDataPlaneKeeps(t, dp, poll, "decryption_profiles", func() bool { return globalDecryptionProfiles.GetByName("csd-dp") != nil })
}

// TestClusterSeededDefaults_FileProfilesNeverOverwriteDataPlanes: the control
// plane restarts with its file-profiles file gone; Load seeds the built-ins.
func TestClusterSeededDefaults_FileProfilesNeverOverwriteDataPlanes(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "file_profiles.json")
	csdStartFileProfiles(t, path)
	_, err := globalProfileStore.Create("csd-fp", []string{".csd"})
	ccpMust(t, err)
	csdWantServed(t, "file_profiles", true, "established")
	dp, poll := csdDataPlane(t)
	poll()
	saved, _ := globalProfileStore.ListForPublish()
	if globalProfileStore.GetByName("csd-fp") == nil {
		t.Fatal("control: the established control plane has no customized profile")
	}

	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		csdStartFileProfiles(t, path)
		if _, auth := globalProfileStore.ListForPublish(); auth {
			t.Errorf("restart %d: the seeded profile set reports authority", restart)
		}
		csdWantServed(t, "file_profiles", false, fmt.Sprintf("restart %d", restart))
	}
	ccpMust(t, globalProfileStore.ReplaceAll(saved)) // the separate data plane's own profiles
	csdWantDataPlaneKeeps(t, dp, poll, "file_profiles", func() bool { return globalProfileStore.GetByName("csd-fp") != nil })
}

// TestClusterSeededDefaults_FileBlockExtensionsNeverOverwriteDataPlanes: the
// control plane restarts with fileblock.json gone and no configured
// extensions; start-up seeds the built-in blocked extensions.
func TestClusterSeededDefaults_FileBlockExtensionsNeverOverwriteDataPlanes(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "fileblock.json")
	csdStartFileBlock()
	fileBlocker.Add(".csd")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("control: the customized extension set was not persisted: %v", err)
	}
	csdWantServed(t, "file_block_extensions", true, "established")
	dp, poll := csdDataPlane(t)
	poll()
	saved := fileBlocker.List()

	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		csdStartFileBlock()
		if _, auth := fileBlocker.ListForPublish(); auth {
			t.Errorf("restart %d: the seeded extension set reports authority", restart)
		}
		csdWantServed(t, "file_block_extensions", false, fmt.Sprintf("restart %d", restart))
	}
	fileBlocker.ReplaceAll(saved) // the separate data plane's own set
	csdWantDataPlaneKeeps(t, dp, poll, "file_block_extensions", func() bool { return slices.Contains(fileBlocker.List(), ".csd") })
}

// TestClusterSeededDefaults_ThreatAllowlistNeverOverwritesDataPlanes: the
// control plane restarts with its threat-feed database gone; Init seeds the
// default domain allowlist, and the first sync persists the database.
func TestClusterSeededDefaults_ThreatAllowlistNeverOverwritesDataPlanes(t *testing.T) {
	cspControlPlane(t)
	path := filepath.Join(csdIsolate(t), "threatfeed.json")
	csdStartThreatFeed(path)
	ccpMust(t, globalThreatFeed.RemoveDomainAllowlist("pastebin.com")) // stricter than the default
	csdWantServed(t, "threat_domain_allowlist", true, "established")
	dp, poll := csdDataPlane(t)
	poll()
	saved := globalThreatFeed.DomainAllowlist()
	if globalThreatFeed.DomainAllowlisted("pastebin.com") {
		t.Fatal("control: the established control plane still allowlists pastebin.com")
	}

	ccpMust(t, os.Remove(path))
	for restart := 1; restart <= 2; restart++ {
		csdStartThreatFeed(path)
		csdWantServed(t, "threat_domain_allowlist", false, fmt.Sprintf("restart %d", restart))
		globalThreatFeed.Save() // the first sync persists the database
	}
	ccpMust(t, globalThreatFeed.SetDomainAllowlist(saved)) // the separate data plane's own allowlist
	csdWantDataPlaneKeeps(t, dp, poll, "threat_domain_allowlist", func() bool { return !globalThreatFeed.DomainAllowlisted("pastebin.com") })
}

// csdStartAllFresh starts every seeded owner on a first run.
func csdStartAllFresh(t *testing.T, dir string) {
	t.Helper()
	dataDir = dir
	csdStartURLCategories(t, filepath.Join(dir, "url_categories.json"))
	csdStartDecryptionProfiles(t, filepath.Join(dir, "decryption_profiles.json"))
	csdStartFileProfiles(t, filepath.Join(dir, "file_profiles.json"))
	csdStartFileBlock()
	csdStartThreatFeed(filepath.Join(dir, "threatfeed.json"))
}

var csdSeededFields = []string{"url_categories", "decryption_profiles", "file_profiles", "file_block_extensions", "threat_domain_allowlist"}

// TestClusterSeededDefaults_PromotedDataPlaneDoesNotPublishSeeds: a fresh
// control plane and a fresh data plane both run on seeds. The data plane
// applies a snapshot that omits the seeded lists; when it is promoted and
// publishes, its own seeds are not authority either.
func TestClusterSeededDefaults_PromotedDataPlaneDoesNotPublishSeeds(t *testing.T) {
	cspControlPlane(t)
	csdStartAllFresh(t, csdIsolate(t))
	for _, f := range csdSeededFields {
		csdWantServed(t, f, false, "fresh control plane")
	}
	_, poll := csdDataPlane(t)
	poll()
	// The data plane, promoted, publishes from the stores it holds.
	for _, f := range csdSeededFields {
		csdWantServed(t, f, false, "promoted data plane")
	}
}

// TestClusterSeededDefaults_FirstOperatorChangePropagates (positive control):
// on a fresh cluster the first operator change to a seeded list proves it,
// and a data plane still on its own seeds applies the control plane's list.
func TestClusterSeededDefaults_FirstOperatorChangePropagates(t *testing.T) {
	cspControlPlane(t)
	csdStartAllFresh(t, csdIsolate(t))
	dp, poll := csdDataPlane(t)
	poll()

	ccpMust(t, catStore.CreateDurable(nil, "csd-first", []string{"csd-first.example"}))
	ccpMust(t, globalDecryptionProfiles.MutateDurable(nil, func() error {
		_, err := globalDecryptionProfiles.Add(DecryptionProfile{Name: "csd-first"})
		return err
	}))
	_, err := globalProfileStore.Create("csd-first", []string{".first"})
	ccpMust(t, err)
	fileBlocker.Add(".first")
	ccpMust(t, globalThreatFeed.AddDomainAllowlist("csd-first.example"))
	for _, f := range csdSeededFields {
		csdWantServed(t, f, true, "after the first operator change")
	}

	// A separate data plane, freshly started on its own seeds, polls.
	csdStartAllFresh(t, t.TempDir())
	committed := globalConfigStore.Version()
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("the data plane is at v%d after the poll, the control plane committed v%d", got, committed)
	}
	for name, applied := range map[string]bool{
		"url_categories":          catStore.GetByName("csd-first") != nil,
		"decryption_profiles":     globalDecryptionProfiles.GetByName("csd-first") != nil,
		"file_profiles":           globalProfileStore.GetByName("csd-first") != nil,
		"file_block_extensions":   slices.Contains(fileBlocker.List(), ".first"),
		"threat_domain_allowlist": globalThreatFeed.DomainAllowlisted("csd-first.example"),
	} {
		if !applied {
			t.Errorf("%s: a data plane did not apply the control plane's first operator change", name)
		}
	}
}

// TestClusterSeededDefaults_ResetToDefaultsPropagatesAndSurvivesRestart
// (positive control): a deliberate reset to exactly the defaults is an
// operator change, so it propagates, and the file it persisted is parsed as
// authoritative after a restart.
func TestClusterSeededDefaults_ResetToDefaultsPropagatesAndSurvivesRestart(t *testing.T) {
	cspControlPlane(t)
	dir := csdIsolate(t)
	csdStartAllFresh(t, dir)

	ccpMust(t, catStore.CreateDurable(nil, "csd-reset", []string{"csd-reset.example"}))
	ccpMust(t, catStore.DeleteDurable(nil, "csd-reset"))
	ccpMust(t, globalDecryptionProfiles.MutateDurable(nil, func() error {
		_, err := globalDecryptionProfiles.Add(DecryptionProfile{Name: "csd-reset"})
		return err
	}))
	ccpMust(t, globalDecryptionProfiles.MutateDurable(nil, func() error { return globalDecryptionProfiles.Delete("csd-reset") }))
	p, err := globalProfileStore.Create("csd-reset", []string{".reset"})
	ccpMust(t, err)
	ccpMust(t, globalProfileStore.Delete(p.ID))
	fileBlocker.Add(".reset")
	fileBlocker.Remove(".reset")
	ccpMust(t, globalThreatFeed.RemoveDomainAllowlist("pastebin.com"))
	ccpMust(t, globalThreatFeed.AddDomainAllowlist("pastebin.com"))
	for _, f := range csdSeededFields {
		csdWantServed(t, f, true, "after a reset to the defaults")
	}

	// Restart: every list is read back from the file the reset persisted.
	csdStartURLCategories(t, filepath.Join(dir, "url_categories.json"))
	csdStartDecryptionProfiles(t, filepath.Join(dir, "decryption_profiles.json"))
	csdStartFileProfiles(t, filepath.Join(dir, "file_profiles.json"))
	csdStartFileBlock()
	csdStartThreatFeed(filepath.Join(dir, "threatfeed.json"))
	for _, f := range csdSeededFields {
		csdWantServed(t, f, true, "after a restart that parsed the reset")
	}
}

// csdWriteJSON writes v as JSON to path.
func csdWriteJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	ccpMust(t, err)
	ccpMust(t, os.WriteFile(path, data, 0o600))
}

// TestClusterSeededDefaults_LegacyThreatAllowlistSeedIsUnproven: an earlier
// build persisted the seeded allowlist with every sync, with no record of
// whether an operator ever set it. A database holding exactly the default
// allowlist and no provenance marker is a seed: it is published as absent. A
// database whose allowlist differs from the defaults is an operator's list.
func TestClusterSeededDefaults_LegacyThreatAllowlistSeedIsUnproven(t *testing.T) {
	cspControlPlane(t)
	dir := csdIsolate(t)
	seed := threatfeed.New()
	seed.Init("", time.Hour)
	defaults := seed.DomainAllowlist()

	path := filepath.Join(dir, "legacy_seed.json")
	csdWriteJSON(t, path, map[string]any{"urls": map[string]any{}, "domains": map[string]any{}, "domain_allowlist": defaults})
	csdStartThreatFeed(path)
	csdWantServed(t, "threat_domain_allowlist", false, "legacy database holding the default allowlist")

	custom := filepath.Join(dir, "legacy_custom.json")
	csdWriteJSON(t, custom, map[string]any{"urls": map[string]any{}, "domains": map[string]any{}, "domain_allowlist": defaults[1:]})
	csdStartThreatFeed(custom)
	csdWantServed(t, "threat_domain_allowlist", true, "legacy database holding a customized allowlist")
}

// TestClusterSeededDefaults_LegacySeedFilesStayAuthoritative pins the
// decision for the owners whose file cannot carry a provenance marker (a
// bare JSON list) or whose seed identity was random: a file an earlier build
// persisted with exactly the seed is parsed as authoritative, as before. It
// cannot be told apart from a deliberate reset to the defaults that this
// build persisted, which must stay authoritative across a restart.
func TestClusterSeededDefaults_LegacySeedFilesStayAuthoritative(t *testing.T) {
	cspControlPlane(t)
	dir := csdIsolate(t)

	// URL categories: the built-in taxonomy plus the UT1 names, as an earlier
	// build's first run wrote them.
	seedCats := urlcat.New(urlcat.DefaultEntries())
	catStore = seedCats
	seedUT1CategoryNames()
	catPath := filepath.Join(dir, "url_categories.json")
	csdWriteJSON(t, catPath, seedCats.All())
	csdStartURLCategories(t, catPath)
	csdWantServed(t, "url_categories", true, "legacy seed URL-category file")

	// File profiles: the built-ins.
	fresh := &FileProfileStore{}
	_ = fresh.Load(filepath.Join(dir, "never.json"))
	builtins, _ := fresh.ListForPublish()
	fpPath := filepath.Join(dir, "file_profiles.json")
	csdWriteJSON(t, fpPath, builtins)
	csdStartFileProfiles(t, fpPath)
	csdWantServed(t, "file_profiles", true, "legacy seed file-profile file")

	// File-block extensions: the built-in defaults.
	csdWriteJSON(t, filepath.Join(dir, "fileblock.json"), fileblock.DefaultBlockedExts)
	csdStartFileBlock()
	csdWantServed(t, "file_block_extensions", true, "legacy seed file-block file")

	// Decryption profiles: recommended-h2 with the random ID an earlier build
	// minted, which rules may reference.
	h2 := true
	dpPath := filepath.Join(dir, "decryption_profiles.json")
	csdWriteJSON(t, dpPath, map[string]any{"schema_version": 1, "version": 1,
		"profiles": []DecryptionProfile{{ID: "0a1b2c3d-4e5", Name: "recommended-h2", InspectHTTP2: &h2}}})
	csdStartDecryptionProfiles(t, dpPath)
	csdWantServed(t, "decryption_profiles", true, "legacy seed decryption-profile file")
}
