package main

// seeded_adoptions.go — the durable provenance of seeded-list adoptions
// (CLU-010; seeded_lists.go): <data dir>/seeded_adoptions.json, one record
// per list (the latest adoption), written atomically. Absent file = no
// adoptions, the pre-adoption behaviour. Older binaries never read it.
//
// For a list whose store keeps a file, the adoption wrote that file and the
// parsed file proves the list on every later start; the record is history.
// For a list whose store keeps NO file, the record is the only durable
// proof: initSeededAdoptions re-proves the re-seeded list at start-up when
// its fingerprint still matches (a changed seed stays unproven). A record
// never re-proves a file-backed list whose file is gone: that is the "missing
// file restored nothing" case, and the list may have changed after the
// adoption.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

// seededAdoptionsSchema is the provenance file's schema version.
const seededAdoptionsSchema = 1

// seededListAdopted is one adoption's provenance.
type seededListAdopted struct {
	List        string `json:"list"`
	Source      string `json:"source"`
	Actor       string `json:"actor"`
	AdoptedAt   string `json:"adopted_at"`
	Fingerprint string `json:"fingerprint"`
}

type seededAdoptionsFile struct {
	SchemaVersion int                 `json:"schema_version"`
	Adoptions     []seededListAdopted `json:"adoptions"`
}

// seededAdoptionStore holds the records and their file.
type seededAdoptionStore struct {
	// adoptMu serializes adoptions end to end (status read, record, owner
	// adopt, rollback), so two operators cannot interleave on one list.
	adoptMu sync.Mutex

	mu      sync.Mutex
	path    string // "" = records held in memory only
	records map[string]seededListAdopted
	// loadErr is why an existing provenance file could not be used; while
	// set, put refuses (the file is never overwritten with less than it held).
	loadErr error
}

var seededAdoptions = &seededAdoptionStore{}

// seededAdoptionNow stamps a record (a seam for deterministic tests).
var seededAdoptionNow = func() string { return time.Now().UTC().Format(time.RFC3339) }

// seededAdoptionsWrite is the durable write (a seam for fault injection).
var seededAdoptionsWrite = fileutil.AtomicWrite

func seededAdoptionsPath() string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "seeded_adoptions.json")
}

// load binds the store to path and reads it. A missing file is no
// adoptions. An unreadable, corrupt or newer-schema file leaves the store
// empty and refusing writes, and is returned.
func (s *seededAdoptionStore) load(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path, s.records, s.loadErr = path, map[string]seededListAdopted{}, nil
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- fixed name under the data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = s.decodeLocked(data)
	}
	if err != nil {
		s.loadErr = fmt.Errorf("seeded adoptions: %w", err)
	}
	return s.loadErr
}

func (s *seededAdoptionStore) decodeLocked(data []byte) error {
	var f seededAdoptionsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if f.SchemaVersion > seededAdoptionsSchema {
		return fmt.Errorf("schema %d is newer than supported %d", f.SchemaVersion, seededAdoptionsSchema)
	}
	for _, r := range f.Adoptions {
		if r.List != "" {
			s.records[r.List] = r
		}
	}
	return nil
}

// get returns list's record.
func (s *seededAdoptionStore) get(list string) (seededListAdopted, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[list]
	return r, ok
}

// all returns every record, sorted by list.
func (s *seededAdoptionStore) all() []seededListAdopted {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]seededListAdopted, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].List < out[j].List })
	return out
}

// put records rec durably and returns the record it replaced (nil when
// none). On a failed write nothing changes.
func (s *seededAdoptionStore) put(rec seededListAdopted) (*seededListAdopted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	var prev *seededListAdopted
	if old, ok := s.records[rec.List]; ok {
		prev = &old
	}
	next := s.cloneLocked()
	next[rec.List] = rec
	if err := s.writeLocked(next); err != nil {
		return nil, err
	}
	s.records = next
	return prev, nil
}

// restore puts list's record back to prev (nil removes it), durably.
func (s *seededAdoptionStore) restore(list string, prev *seededListAdopted) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cloneLocked()
	if prev == nil {
		delete(next, list)
	} else {
		next[list] = *prev
	}
	if err := s.writeLocked(next); err != nil {
		return err
	}
	s.records = next
	return nil
}

func (s *seededAdoptionStore) cloneLocked() map[string]seededListAdopted {
	next := make(map[string]seededListAdopted, len(s.records)+1)
	for k, v := range s.records {
		next[k] = v
	}
	return next
}

// writeLocked writes records to the file (nothing when the store has no
// path). Caller holds mu.
func (s *seededAdoptionStore) writeLocked(records map[string]seededListAdopted) error {
	if s.path == "" {
		return nil
	}
	f := seededAdoptionsFile{SchemaVersion: seededAdoptionsSchema, Adoptions: make([]seededListAdopted, 0, len(records))}
	for _, r := range records {
		f.Adoptions = append(f.Adoptions, r)
	}
	sort.Slice(f.Adoptions, func(i, j int) bool { return f.Adoptions[i].List < f.Adoptions[j].List })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("seeded adoptions: encode: %w", err)
	}
	if err := seededAdoptionsWrite(s.path, data, 0o600); err != nil && !errors.Is(err, fileutil.ErrReplacedNotSynced) {
		return fmt.Errorf("seeded adoptions: write: %w", err)
	}
	return nil
}

// initSeededAdoptions loads the provenance file and re-proves the adopted
// lists whose store keeps no file. Runs in the store phase after every
// seeding step (URL categories, file blocking, SSL bypass and DPI, the
// threat feed), before the activation that publishes.
func initSeededAdoptions(_ *startupState) {
	path := seededAdoptionsPath()
	if err := seededAdoptions.load(path); err != nil {
		logger.Printf("SeededLists: cannot use %q (%q); no adoption is re-applied and new adoptions are refused until it is repaired or removed",
			sanitizeLog(filepath.Base(path)), sanitizeLog(err.Error()))
		return
	}
	reapplySeededAdoptions()
}

// reapplySeededAdoptions re-proves each adopted list whose store keeps no
// file and whose re-seeded contents still match the adoption's fingerprint.
func reapplySeededAdoptions() {
	for _, rec := range seededAdoptions.all() {
		a, ok := seededListAdapterFor(rec.List)
		if !ok {
			continue
		}
		row := a.status()
		if !row.Seeded || row.Persisted || row.Fingerprint != rec.Fingerprint {
			continue
		}
		if _, err := a.adopt(rec.Fingerprint); err != nil {
			logger.Printf("SeededLists: re-applying the adoption of %q failed: %q", sanitizeLog(rec.List), sanitizeLog(err.Error()))
			continue
		}
		logger.Printf("SeededLists: %q re-proven from its recorded adoption (no file keeps it)", sanitizeLog(rec.List))
	}
}
