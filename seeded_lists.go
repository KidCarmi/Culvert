package main

// seeded_lists.go — CLU-010 seeded-configuration adoption (owner decision:
// "YAML-seeded configuration must not automatically become fleet authority.
// Design an explicit adoption mechanism with persistence, provenance and
// backward compatibility."; design: docs/engineering/
// seeded-configuration-adoption.md).
//
// A seeded list is a ConfigSnapshot list whose current contents were
// installed at start-up because nothing was restored — the binary's built-in
// defaults, or this node's own configuration (YAML) — and that nothing has
// changed since. It is unproven: never written to its file, captured for the
// fleet as absent (wireList). An operator makes it fleet authority, exactly
// as it stands, with POST /api/cluster/seeded-lists/adopt
// (ui_seeded_lists.go), fenced on the fingerprint they read. The owner
// proves the list and persists it through its ordinary durable save
// (AdoptSeed); this file records the provenance (seeded_adoptions.json,
// including whether the adoption was kept in a file or in memory) and
// re-proves, at start-up, a list adopted in memory whose store still keeps
// no file.
//
// The table is the whole surface: one adapter per seedable list. Each
// adapter reads contents and authority from ONE owner accessor (the
// ...ForPublish pair the capture uses), so status never pairs contents with
// another moment's authority.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
)

// Seed sources recorded in provenance and shown in status.
const (
	seedSourceYAML    = "yaml-seed"
	seedSourceBuiltin = "builtin"
)

// fileBlockSeedFromConfig records whether start-up seeded the file-block
// extensions from this node's configuration (true) or from the built-in
// defaults (false). Written once by loadFileBlockerExtensions.
var fileBlockSeedFromConfig atomic.Bool

// seededListAdapter binds one seedable list to its owner.
type seededListAdapter struct {
	list string // the ConfigSnapshot wire field
	// source reports where the list's seed comes from on this node.
	source func() string
	// read returns the fingerprint of the current contents (as the capture
	// would publish them), the entry count and the authority, from one owner
	// read. ok is false when the owner carries no list on this node (the
	// threat feed disabled).
	read func() (fp string, entries int, proven, ok bool)
	// persisted reports whether the owner keeps the list in a file (an
	// adoption then writes it, and the parsed file proves it on every start).
	persisted func() bool
	// adopt proves the current contents through the owner's AdoptSeed,
	// fenced on want under the owner's own lock.
	adopt func(want string) (bool, error)
}

// seededListMismatchError is the adoption fence refusal: the list no longer
// holds the contents the operator read.
type seededListMismatchError struct{ current string }

func (e *seededListMismatchError) Error() string {
	return "seeded list changed since it was read (current fingerprint " + e.current + ")"
}

// fenceSeed returns the AdoptSeed check for want over contents v.
func fenceSeed[T any](want string, fp func(T) string) func(T) error {
	return func(cur T) error {
		if got := fp(cur); got != want {
			return &seededListMismatchError{current: got}
		}
		return nil
	}
}

// seedFingerprint is "sha256:" + the hex SHA-256 of v's canonical JSON.
func seedFingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil { // the contents are plain data; this cannot fail
		b = []byte(err.Error())
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// sortedFingerprint fingerprints a set held as an unordered slice.
func sortedFingerprint(v []string) string {
	s := slices.Clone(v)
	slices.Sort(s)
	if s == nil {
		s = []string{}
	}
	return seedFingerprint(s)
}

// stringsFingerprint fingerprints an ordered string list.
func stringsFingerprint(v []string) string {
	if v == nil {
		v = []string{}
	}
	return seedFingerprint(v)
}

func categoriesFingerprint(v []CategoryEntry) string { return seedFingerprint(v) }

func fileProfilesFingerprint(v []FileExtProfile) string { return seedFingerprint(v) }

// decryptionProfilesFingerprint leaves out the timestamps: the seed is
// stamped when each start installs it, and the contents are what matter.
func decryptionProfilesFingerprint(v []DecryptionProfile) string {
	c := slices.Clone(v)
	for i := range c {
		c[i].CreatedAt, c[i].UpdatedAt = "", ""
	}
	return seedFingerprint(c)
}

func staticSource(s string) func() string { return func() string { return s } }

func fileBlockSeedSource() string {
	if fileBlockSeedFromConfig.Load() {
		return seedSourceYAML
	}
	return seedSourceBuiltin
}

// seededListAdapters is the table, in display order. Built per call: the
// globals it reads are swapped by tests.
func seededListAdapters() []seededListAdapter {
	return []seededListAdapter{
		{
			list: "ssl_bypass_patterns", source: staticSource(seedSourceYAML),
			read: func() (string, int, bool, bool) {
				v, auth := sslBypass.ListForPublish()
				return stringsFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return sslBypass.Path() != "" },
			adopt:     func(want string) (bool, error) { return sslBypass.AdoptSeed(fenceSeed(want, stringsFingerprint)) },
		},
		{
			list: "dpi_patterns", source: staticSource(seedSourceYAML),
			read: func() (string, int, bool, bool) {
				v, auth := dpiScanner.ListForPublish()
				return stringsFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return dpiScanner.Path() != "" },
			adopt:     func(want string) (bool, error) { return dpiScanner.AdoptSeed(fenceSeed(want, stringsFingerprint)) },
		},
		{
			list: "file_block_extensions", source: fileBlockSeedSource,
			read: func() (string, int, bool, bool) {
				v, auth := fileBlocker.ListForPublish()
				return sortedFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return fileBlocker.Path() != "" },
			adopt:     func(want string) (bool, error) { return fileBlocker.AdoptSeed(fenceSeed(want, sortedFingerprint)) },
		},
		{
			list: "url_categories", source: staticSource(seedSourceBuiltin),
			read: func() (string, int, bool, bool) {
				v, auth := catStore.AllForPublish()
				return categoriesFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return catStore.Path() != "" },
			adopt:     func(want string) (bool, error) { return catStore.AdoptSeed(fenceSeed(want, categoriesFingerprint)) },
		},
		{
			list: "decryption_profiles", source: staticSource(seedSourceBuiltin),
			read: func() (string, int, bool, bool) {
				v, auth := globalDecryptionProfiles.ListForPublish()
				return decryptionProfilesFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return globalDecryptionProfiles.Path() != "" },
			adopt: func(want string) (bool, error) {
				return globalDecryptionProfiles.AdoptSeed(fenceSeed(want, decryptionProfilesFingerprint))
			},
		},
		{
			list: "file_profiles", source: staticSource(seedSourceBuiltin),
			read: func() (string, int, bool, bool) {
				v, auth := globalProfileStore.ListForPublish()
				return fileProfilesFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return globalProfileStore.Path() != "" },
			adopt: func(want string) (bool, error) {
				return globalProfileStore.AdoptSeed(fenceSeed(want, fileProfilesFingerprint))
			},
		},
		{
			list: "threat_domain_allowlist", source: staticSource(seedSourceBuiltin),
			read: func() (string, int, bool, bool) {
				if !globalThreatFeed.Enabled() {
					return "", 0, false, false
				}
				v, auth := globalThreatFeed.DomainAllowlistForPublish()
				return sortedFingerprint(v), len(v), auth, true
			},
			persisted: func() bool { return globalThreatFeed.DBPath() != "" },
			adopt: func(want string) (bool, error) {
				return globalThreatFeed.AdoptAllowlistSeed(fenceSeed(want, sortedFingerprint))
			},
		},
	}
}

// seededListAdapterFor returns the adapter for list.
func seededListAdapterFor(list string) (seededListAdapter, bool) {
	for _, a := range seededListAdapters() {
		if a.list == list {
			return a, true
		}
	}
	return seededListAdapter{}, false
}

// seededListStatus is one row of GET /api/cluster/seeded-lists.
type seededListStatus struct {
	List        string             `json:"list"`
	Available   bool               `json:"available"`
	Seeded      bool               `json:"seeded"`
	Source      string             `json:"source,omitempty"`
	Proven      bool               `json:"proven"`
	Entries     int                `json:"entries"`
	Fingerprint string             `json:"fingerprint,omitempty"`
	Persisted   bool               `json:"persisted"`
	Adoption    *seededListAdopted `json:"adoption,omitempty"`
}

// status reads one row. A list is seeded when it is unproven and holds
// entries: an unproven EMPTY list restored nothing and seeded nothing (it is
// not adoptable — adopting it would publish a clear).
func (a seededListAdapter) status() seededListStatus {
	fp, n, proven, ok := a.read()
	row := seededListStatus{List: a.list, Available: ok, Proven: proven, Entries: n, Fingerprint: fp}
	if !ok {
		row.Fingerprint = ""
		return row
	}
	row.Persisted = a.persisted()
	row.Seeded = !proven && n > 0
	if row.Seeded {
		row.Source = a.source()
	}
	if rec, found := seededAdoptions.get(a.list); found {
		row.Adoption = &rec
	}
	return row
}

// seededListStatuses returns every row, in table order.
func seededListStatuses() []seededListStatus {
	adapters := seededListAdapters()
	out := make([]seededListStatus, 0, len(adapters))
	for _, a := range adapters {
		out = append(out, a.status())
	}
	return out
}

// Adoption refusals the handler maps to responses.
var (
	errSeededListUnknown    = errors.New("unknown seeded list")
	errSeededListNotSeeded  = errors.New("list holds no start-up seed")
	errSeededListProven     = errors.New("list is already fleet authority")
	errSeededListProvenance = errors.New("seeded-list provenance store is unavailable")
)

// seededAdoptResult is a successful adoption (or the idempotent repeat).
type seededAdoptResult struct {
	Changed bool
	Record  seededListAdopted
}

// adoptSeededList makes list fleet authority as it stands, fenced on want.
// Order: provenance record (atomic) → owner adopt (prove + durable save);
// a failed owner save rolls the record back. The caller audits, versions
// and publishes only when Changed. Serialized by seededAdoptions.adoptMu.
func adoptSeededList(list, want, actor string) (seededAdoptResult, error) {
	a, ok := seededListAdapterFor(list)
	if !ok {
		return seededAdoptResult{}, errSeededListUnknown
	}
	seededAdoptions.adoptMu.Lock()
	defer seededAdoptions.adoptMu.Unlock()
	row := a.status()
	if !row.Available {
		return seededAdoptResult{}, errSeededListNotSeeded
	}
	if row.Proven {
		if rec := row.Adoption; rec != nil && rec.Fingerprint == want && row.Fingerprint == want {
			return seededAdoptResult{Record: *rec}, nil // idempotent repeat
		}
		return seededAdoptResult{}, errSeededListProven
	}
	if !row.Seeded {
		return seededAdoptResult{}, errSeededListNotSeeded
	}
	if row.Fingerprint != want {
		return seededAdoptResult{}, &seededListMismatchError{current: row.Fingerprint}
	}
	persistence := seededPersistenceMemory
	if row.Persisted {
		persistence = seededPersistenceFile
	}
	rec := seededListAdopted{
		List: list, Source: row.Source, Actor: actor, AdoptedAt: seededAdoptionNow(),
		Fingerprint: want, Persistence: persistence,
	}
	prev, err := seededAdoptions.put(rec)
	if err != nil {
		return seededAdoptResult{}, fmt.Errorf("%w: %w", errSeededListProvenance, err)
	}
	adopted, err := a.adopt(want)
	if err == nil && !adopted {
		err = errSeededListProven // proven by a change that won the owner's lock
	}
	if err != nil {
		if rerr := seededAdoptions.restore(list, prev); rerr != nil {
			logger.Printf("SeededLists: adoption of %q failed and its provenance record could not be rolled back: %q",
				sanitizeLog(list), sanitizeLog(rerr.Error()))
		}
		return seededAdoptResult{}, err
	}
	return seededAdoptResult{Changed: true, Record: rec}, nil
}
