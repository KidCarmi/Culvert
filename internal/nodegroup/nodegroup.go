// Package nodegroup is the node-group definition store: named collections of
// Data-Plane nodes matched by label selectors (geo-aware grouping, tiered
// routing, policy scoping), with atomic JSON persistence. It is extracted from
// package main per ADR-0002; the admin API handlers, the EnrolledNode-typed
// membership filter, and the globalNodeGroups singleton stay in main
// (nodegroup.go shim).
package nodegroup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// Group defines a named collection of Data Plane nodes matched by label
// selectors. Used for geo-aware grouping, tiered routing, and policy scoping.
type Group struct {
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	LabelSelector map[string]string `json:"label_selector"` // all must match
	Priority      int               `json:"priority,omitempty"`
	CreatedAt     string            `json:"created_at"`
}

// Store persists node group definitions to a JSON file.
type Store struct {
	mu     sync.RWMutex
	groups []Group
	path   string
	// emptyAuth: the current contents, EMPTY included, came from a parsed
	// file or a mutation in this process (EmptyAuthoritative).
	emptyAuth atomic.Bool
	// loadErr is why an existing store file could not be read or parsed by
	// NewStore (nil when it loaded or did not exist): the store then starts
	// empty while the file still holds groups (LoadErr).
	loadErr error
}

// LoadErr reports why the store file existed but could not be read or parsed
// when the store was created, or nil.
func (s *Store) LoadErr() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

// Path returns the persistence file ("" = in memory only).
func (s *Store) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// NewStore loads (or creates) a Store backed by path.
func NewStore(path string) *Store {
	s := &Store{path: path}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured store path
	switch {
	case err == nil:
		if err2 := json.Unmarshal(data, &s.groups); err2 != nil {
			obs.Printf("NodeGroups: failed to parse %q: %v", obs.Sanitize(path), err2)
			s.groups = nil
			s.loadErr = fmt.Errorf("parse node group store: %w", err2)
		} else {
			s.emptyAuth.Store(true)
		}
	case !errors.Is(err, os.ErrNotExist):
		obs.Printf("NodeGroups: could not read %q: %v — starting with no groups", obs.Sanitize(path), err)
		s.loadErr = err
	}
	if s.groups == nil {
		s.groups = []Group{}
	}
	// D1.1h: surface groups missing required fields. Loader keeps the
	// entry; warn so operators can spot match-nothing groups.
	for i, g := range s.groups {
		if g.Name == "" || len(g.LabelSelector) == 0 {
			obs.Printf("Loader: node_groups.json: group[%d] missing required field(s) at %q — keeping (D1.2-flag-F6)", i, obs.Sanitize(path))
		}
	}
	return s
}

// EmptyAuthoritative reports whether an EMPTY group set is a real state
// rather than a failed or missing restore: true once the store parsed its file, or once any
// mutation has changed the contents in this process (an empty set written
// over an empty one is not a change, CLU-010 R1). A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (s *Store) EmptyAuthoritative() bool { return s.emptyAuth.Load() }

// Get returns a copy of a named group and true if found.
func (s *Store) Get(name string) (Group, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// List returns a copy of all node groups.
func (s *Store) List() []Group {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Group, len(s.groups))
	copy(out, s.groups)
	return out
}

// ListForPublish returns List and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
func (s *Store) ListForPublish() ([]Group, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Group, len(s.groups))
	copy(out, s.groups)
	return out, s.emptyAuth.Load()
}

// Add validates and appends a new node group. A failed write is logged only;
// AddErr reports it.
func (s *Store) Add(g Group) (Group, error) {
	added, _, err := s.AddErr(g)
	return added, err
}

// AddErr is Add that also reports a failed write. err is a validation
// refusal: nothing changed. persistErr means the group IS applied in memory
// but did not reach disk, so a restart drops it.
func (s *Store) AddErr(g Group) (added Group, persistErr, err error) {
	if g.Name == "" {
		return Group{}, nil, fmt.Errorf("name is required")
	}
	if len(g.LabelSelector) == 0 {
		return Group{}, nil, fmt.Errorf("label_selector must not be empty")
	}
	// Validate label keys/values: DNS-like alphanumeric + dots/dashes/colons/underscores.
	for k, v := range g.LabelSelector {
		if k == "" {
			return Group{}, nil, fmt.Errorf("label key must not be empty")
		}
		if len(k) > 253 || len(v) > 253 {
			return Group{}, nil, fmt.Errorf("label key/value must be <= 253 characters")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.groups {
		if existing.Name == g.Name {
			return Group{}, nil, fmt.Errorf("group %q already exists", g.Name)
		}
	}
	g.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	s.groups = append(s.groups, g)
	s.emptyAuth.Store(true)
	return g, s.saveLockedErr(), nil
}

// Delete removes a node group by name. Returns true if found and removed. A
// failed write is logged only; DeleteErr reports it.
func (s *Store) Delete(name string) bool {
	found, _ := s.DeleteErr(name)
	return found
}

// DeleteErr is Delete that also reports a failed write: persistErr means the
// group IS removed in memory but still on disk, so a restart restores it.
func (s *Store) DeleteErr(name string) (found bool, persistErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, g := range s.groups {
		if g.Name == name {
			s.groups = append(s.groups[:i], s.groups[i+1:]...)
			s.emptyAuth.Store(true)
			return true, s.saveLockedErr()
		}
	}
	return false, nil
}

// Save persists the current groups to disk.
func (s *Store) Save() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.saveLocked()
}

// saveLocked writes groups to disk, logging a failure. Caller must hold at
// least a read lock.
func (s *Store) saveLocked() { _ = s.saveLockedErr() }

// saveLockedErr is saveLocked that also returns the failure. An in-memory
// store (path "") has nothing to persist. An unproven empty group set is
// never written (CLU-010 R2): the file would parse as an existing empty set
// and the next restart would publish it to data planes as a clear. Caller
// must hold at least a read lock.
func (s *Store) saveLockedErr() error {
	if s.path == "" {
		return nil
	}
	if len(s.groups) == 0 && !s.emptyAuth.Load() {
		return nil
	}
	data, err := json.MarshalIndent(s.groups, "", "  ")
	if err != nil {
		obs.Printf("NodeGroups: marshal error: %v", err)
		return fmt.Errorf("node groups: marshal: %w", err)
	}
	if err := fileutil.AtomicWrite(s.path, data, 0o600); err != nil {
		obs.Printf("NodeGroups: write error: %v", err)
		return fmt.Errorf("node groups: %w", err)
	}
	return nil
}

// ReplaceAll atomically replaces all groups as a local bulk install. Only a
// change asserts empty authority (CLU-010 R1): an empty set installed over an
// empty one keeps the authority the set had. The cluster snapshot apply uses
// ReplaceAllFromPeer.
func (s *Store) ReplaceAll(groups []Group) { s.replaceAll(groups, false) }

// ReplaceAllFromPeer is ReplaceAll for a group list received in a peer's
// configuration snapshot. A non-nil list in a peer snapshot IS the leader's
// authority: the leader publishes only a proven list and sends an unproven
// one as absent. So this install asserts authority whatever the set held, an
// empty list over an empty, unproven one included, and persists it, so a
// promoted standby publishes the leader's clear and a restart restores it.
// Only the snapshot-apply path calls it; a local rollback or import keeps the
// "only a change proves" rule (CLU-010 R1).
func (s *Store) ReplaceAllFromPeer(groups []Group) { s.replaceAll(groups, true) }

// replaceAll is ReplaceAll's body; peer asserts authority whatever the
// contents.
func (s *Store) replaceAll(groups []Group, peer bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if peer || len(s.groups) > 0 || len(groups) > 0 {
		s.emptyAuth.Store(true)
	}
	s.groups = make([]Group, len(groups))
	copy(s.groups, groups)
	s.saveLocked()
}

// MatchingGroups returns the names of groups whose label selectors are
// satisfied by the given labels map. A group matches when every key-value
// pair in its LabelSelector exists in labels.
func (s *Store) MatchingGroups(labels map[string]string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var names []string
	for _, g := range s.groups {
		if LabelsMatch(g.LabelSelector, labels) {
			names = append(names, g.Name)
		}
	}
	return names
}

// LabelsMatch returns true when every k/v in selector exists in labels.
func LabelsMatch(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}
