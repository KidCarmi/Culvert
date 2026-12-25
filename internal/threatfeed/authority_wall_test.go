package threatfeed

// authority_wall_test.go — CLU-010 authority wall (Codex P1 on #2216): every
// exported mutator of the domain allowlist, driven with a REAL change against
// the seeded, unproven allowlist (Init with no database), must leave it
// proven, persisted with its provenance marker and published. Every exported
// method of *Feed is enumerated by reflection and must be classified, so a
// new allowlist mutator cannot be added without being driven here.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

func awMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// awClassify requires every exported method of typ to be classified exactly
// once, and every classified name to exist.
func awClassify(t *testing.T, typ reflect.Type, mutators, others []string) {
	t.Helper()
	seen := map[string]int{}
	for _, n := range mutators {
		seen[n]++
	}
	for _, n := range others {
		seen[n]++
	}
	var missing []string
	for i := 0; i < typ.NumMethod(); i++ {
		name := typ.Method(i).Name
		switch seen[name] {
		case 0:
			missing = append(missing, name)
		case 2:
			t.Errorf("%s.%s is classified both as a mutator and as a non-mutator", typ, name)
		}
		delete(seen, name)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("exported methods of %s not classified: %s — drive each content mutator in the wall with a real change, or list it with the reason it changes no contents",
			typ, strings.Join(missing, ", "))
	}
	for n := range seen {
		t.Errorf("the wall classifies %s.%s, which does not exist (stale entry)", typ, n)
	}
}

func awKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func awSeeded(t *testing.T) (store *Feed, filePath string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "threatfeed.json")
	tf := New()
	tf.Init(path, time.Hour)
	if _, auth := tf.DomainAllowlistForPublish(); auth || len(tf.DomainAllowlist()) == 0 {
		t.Fatal("precondition: the seeded allowlist is empty or reports authority")
	}
	return tf, path
}

// awProven lists what is wrong with an allowlist a real change should have
// proven: publication and a persisted, marked list.
func awProven(tf *Feed, path string) []string {
	var errs []string
	if _, auth := tf.DomainAllowlistForPublish(); !auth {
		errs = append(errs, "DomainAllowlistForPublish reports no authority: the change is published as absent")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return append(errs, fmt.Sprintf("nothing persisted (%v): a restart loses the change", err))
	}
	var db feedDB
	if err := json.Unmarshal(data, &db); err != nil {
		return append(errs, fmt.Sprintf("the database does not parse: %v", err))
	}
	if db.DomainAllowlist == nil || !db.DomainAllowlistProven {
		errs = append(errs, "the database does not hold the allowlist as proven: a restart reverts to the seed")
	}
	return errs
}

var awMutators = map[string]func(t *testing.T, tf *Feed){
	"SetDomainAllowlist": func(t *testing.T, tf *Feed) { awMust(t, tf.SetDomainAllowlist([]string{"aw.example"})) },
	"SetDomainAllowlistFromPeer": func(t *testing.T, tf *Feed) {
		awMust(t, tf.SetDomainAllowlistFromPeer([]string{"aw.example"}))
	},
	"AddDomainAllowlist":    func(t *testing.T, tf *Feed) { awMust(t, tf.AddDomainAllowlist("aw.example")) },
	"RemoveDomainAllowlist": func(t *testing.T, tf *Feed) { awMust(t, tf.RemoveDomainAllowlist(tf.DomainAllowlist()[0])) },
}

var awNonMutators = map[string]string{
	"AllowlistMaskedTotal": "reader", "CheckDomain": "reader", "CheckRequestURL": "reader",
	"CheckURL": "reader", "DBPath": "reader", "DomainAllowlist": "reader", "DomainAllowlistForPublish": "reader",
	"DomainAllowlisted": "reader", "Enabled": "reader", "ExportDomains": "reader", "ExportURLs": "reader",
	"Health": "reader", "LoadErr": "reader", "Stats": "reader", "SyncInterval": "reader", "SyncStatus": "reader",
	"Init":                  "restores the database (proven or legacy seed) or seeds the defaults (unproven) — not a change",
	"ImportFeedData":        "feed data (URL and domain indicators), not the allowlist",
	"ApplyControlPlaneFeed": "feed data (URL and domain indicators, per-map presence), not the allowlist",
	"Sync":                  "fetches feed data; never changes the allowlist",
	"Start":                 "starts the sync loop; never changes the allowlist",
	"Save":                  "persists what is held; never changes contents",
	"SeedForTest":           "test seam: feed data", "SeedSyncFailureForTest": "test seam: sync status",
	"SeedSyncSuccessForTest": "test seam: sync status", "SetDBPathForTest": "test seam: the database path",
	"SetEnabledForTest":  "test seam: the enabled flag",
	"AdoptAllowlistSeed": "explicit seeded-list adoption (CLU-010): proves the seed as it stands, changes no contents (adopt_seed_test.go)",
	"SetSources":         "which lists are fetched and the URLhaus credential; not the allowlist, takes effect at the next sync",
	"ApplySources":       "which lists are fetched; removes the feed data of a list turned off, never the allowlist",
	"HoldSources":        "startup ordering gate for scheduled rounds; changes no contents",
	"ReleaseSources":     "startup ordering gate for scheduled rounds; changes no contents",
	"RefuseSources":      "startup ordering gate for scheduled rounds: the saved choice could not be READ, so the gate stays shut (CHAOS-152); changes no contents",
	"SourcesUnconfirmed": "reader",
	"Sources":            "reader", "SourceStatuses": "reader",
	"SetSourceURLsForTest": "test seam: the supplier URLs",
	"SetGenerations":       "wiring: injects the write-generation tracker (internal/storegen); changes no contents",
}

var awNoOps = map[string]func(t *testing.T, tf *Feed){
	"SetDomainAllowlist identical": func(t *testing.T, tf *Feed) { awMust(t, tf.SetDomainAllowlist(tf.DomainAllowlist())) },
	"AddDomainAllowlist existing":  func(t *testing.T, tf *Feed) { awMust(t, tf.AddDomainAllowlist(tf.DomainAllowlist()[0])) },
	"RemoveDomainAllowlist absent": func(t *testing.T, tf *Feed) { awMust(t, tf.RemoveDomainAllowlist("aw-absent.example")) },
}

func TestAuthorityWall_EveryMutatorProvesPersistsAndPublishes(t *testing.T) {
	awClassify(t, reflect.TypeOf((*Feed)(nil)), awKeys(awMutators), awKeys(awNonMutators))
	for name, mutate := range awMutators {
		t.Run(name, func(t *testing.T) {
			tf, path := awSeeded(t)
			before := tf.DomainAllowlist()
			mutate(t, tf)
			if slices.Equal(before, tf.DomainAllowlist()) {
				t.Fatalf("control: %s changed nothing — the driver is not a real change", name)
			}
			for _, e := range awProven(tf, path) {
				t.Errorf("%s on the seeded allowlist: %s", name, e)
			}
		})
	}
}

func TestAuthorityWall_NoOpKeepsSeededAllowlistUnproven(t *testing.T) {
	for name, noop := range awNoOps {
		t.Run(name, func(t *testing.T) {
			tf, _ := awSeeded(t)
			noop(t, tf)
			if _, auth := tf.DomainAllowlistForPublish(); auth {
				t.Errorf("%s changed nothing but proved the seeded allowlist", name)
			}
		})
	}
}

// awAddWithoutProof adds a domain and persists it without the proof.
func awAddWithoutProof(tf *Feed, domain string) {
	tf.mu.Lock()
	next := cloneAllowlist(tf.domainAllowlist)
	next[normaliseDomain(domain)] = true
	tf.domainAllowlist = next
	tf.publishLocked()
	tf.mu.Unlock()
	_ = tf.saveToDisk()
}

func TestAuthorityWall_DetectsAMutatorThatSkipsTheProof(t *testing.T) {
	tf, path := awSeeded(t)
	awAddWithoutProof(tf, "aw.example")
	if !tf.DomainAllowlisted("aw.example") {
		t.Fatal("control: the broken mutator changed nothing")
	}
	if len(awProven(tf, path)) == 0 {
		t.Fatal("the wall accepts a mutator that changes the allowlist without proving it")
	}
}
