package main

// The ancestry record's application side (ADR-0064 part D, leader side):
// the lineage of this control-plane activation, the record file
// (ha_ancestry.json), and the rule that a commit's version is in the record
// before the commit is visible.
//
//   - A lineage is opened by every control-plane activation (boot, admin
//     enable: activateControlPlane), by every HA promotion before it takes
//     the lease or commits its epoch (promote: a demoted leader's Control
//     Plane is still running, so its promotion activates nothing), and by HA
//     genesis on a running control plane (EnableAsLeader). A restart that
//     resumes leadership commits on the boot lineage; it never opens a
//     second one.
//   - The lineage ends when this node stops leading (any role but leader, or
//     the undo of an activation): a commit made after that is recorded on no
//     lineage, so it can never read as an ancestor of what a later
//     activation holds.
//   - On a node whose persisted ha_config.json says HA is configured (or
//     cannot be read), a lineage or a commit that cannot be written durably
//     refuses: the activation does not lead, the commit is rejected. A
//     standalone node keeps today's log-and-continue.
//   - The version counter takes the record's highest known version as a
//     seed operand; data-plane reports never are one.
//
// Nothing reads the record yet beyond the counter: classification, arming
// and the standby's resync are later steps. A boot activation refused here
// leaves the node HA-gated, never an ungated standalone (cluster_startup.go).

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

const haAncestryFile = "ha_ancestry.json"

// ancestryWriteFile is the record's durable write; a test seam.
var ancestryWriteFile = atomicWriteFile

// ancestryRand is the lineage ID source; a test seam.
var ancestryRand = rand.Reader

// errVersionSpaceExhausted: the counter is at the top of its range. A commit
// is refused rather than wrapped (ADR-0064 part D, "The version counter").
var errVersionSpaceExhausted = errors.New("config version space exhausted: refusing to commit rather than wrap")

// errLineageNotPersisted: a strict activation whose lineage could not be
// written; the activation must not lead.
var errLineageNotPersisted = errors.New("ancestry: activation lineage not persisted")

// errAncestryNotPersisted: a commit refused because its version could not be
// written to the record on an HA-configured node.
var errAncestryNotPersisted = errors.New("ancestry record not persisted")

// versionPlus is the counter's only increment.
func versionPlus(v int64) (int64, error) {
	if v == math.MaxInt64 {
		return 0, errVersionSpaceExhausted
	}
	return v + 1, nil
}

// haPersistedConfigured reports whether this node's persisted HA intent says
// HA is configured. An unreadable or corrupt ha_config.json counts as
// configured: the strict rule applies whenever the node cannot show it is
// standalone.
func haPersistedConfigured() bool {
	cfg, err := loadHAConfig()
	switch {
	case err == nil:
		return cfg.Enabled
	case os.IsNotExist(err):
		return false
	default:
		return true
	}
}

// haConfiguredForAncestry is the predicate the record's strict rule reads; a
// test seam.
var haConfiguredForAncestry = haPersistedConfigured

// loadAncestryLocked reads the record at path. A missing file is an empty
// record. A record that cannot be read or decoded trusts nothing: it is
// replaced by an empty record whose horizon is floor (every version at or
// below it reads unknown, never evidence). Caller holds s.mu.
func (s *ConfigStore) loadAncestryLocked(path string, floor int64) {
	s.ancestryPath = path
	s.gate.load(publishGatePathFor(path))         // ADR-0064 part D6b: the gate lives beside the record
	s.loadPreservedLocked(preservedPathFor(path)) // part D7a: the preserved snapshot does too
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s.ancestry = ancestry.Record{}
		return
	}
	if err == nil {
		rec, derr := ancestry.Decode(data)
		switch {
		case derr != nil:
			err = derr
		case rec.State != ancestry.Normal:
			// A resync this node never finished: what the record says is not
			// known to describe the stores on disk. The versions it knew were
			// still issued: they stay the horizon (counter operand; an
			// absent lineage at or below them reads unknown).
			err = errors.New("record is mid-resync")
			floor = max(floor, rec.MaxLast())
		default:
			s.ancestry = rec
			return
		}
	}
	logger.Printf("ControlPlane: ancestry record %s unreadable (%v) — it trusts nothing but this activation", path, err)
	s.ancestry = ancestry.Record{Horizon: max(floor, 0)}
}

// writeAncestryLocked writes rec durably. Caller holds s.mu.
func (s *ConfigStore) writeAncestryLocked(rec ancestry.Record) error {
	data, err := ancestry.Encode(rec)
	if err != nil {
		return err
	}
	if err := ancestryWriteFile(s.ancestryPath, data, 0o600); err != nil {
		return err
	}
	s.resyncNotDurable = false
	return nil
}

// activateLineage opens a new lineage for this activation and writes it
// before returning. When strict (an HA-configured node, or HA genesis) a
// lineage that cannot be written is an error and nothing changes: the
// activation must not lead. Otherwise the failure is logged and the lineage
// is used in memory.
//
// A strict lineage stays strict for every commit on it: an HA genesis or a
// promotion commits its epoch before ha_config.json says HA is configured.
func (s *ConfigStore) activateLineage(reason string, strict bool) error {
	_, err := s.openLineage(reason, strict)
	return err
}

// openLineage is activateLineage returning the lineage it opened (zero when
// the store is not armed), so a caller that must later end it ends only its
// own (endLineageIf).
func (s *ConfigStore) openLineage(reason string, strict bool) (ancestry.Lineage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ancestryPath == "" {
		return ancestry.Lineage{}, nil // not armed (no control-plane persistence): nothing to record
	}
	var l ancestry.Lineage
	if _, err := ancestryRand.Read(l[:]); err != nil {
		return ancestry.Lineage{}, fmt.Errorf("ancestry: lineage ID: %w", err)
	}
	next := s.ancestry.Clone()
	if next.State != ancestry.Normal {
		// A resync this node never finished (a standby promoted mid-resync):
		// the new lineage trusts nothing but itself.
		next = ancestry.Record{Horizon: next.MaxLast()}
	}
	if err := next.Activate(l); err != nil {
		return ancestry.Lineage{}, err
	}
	next.Compact(nil)
	if err := s.writeAncestryLocked(next); err != nil {
		if strict {
			return ancestry.Lineage{}, fmt.Errorf("%w (%s): %w", errLineageNotPersisted, reason, err)
		}
		logger.Printf("ControlPlane: ancestry record write failed for %s (%v) — standalone, continuing", reason, err)
	}
	// ADR-0064 part D7a: a lineage replaced in place (an arming in place)
	// takes its last commit with it, as a demotion would: once the held
	// lineage changes, that commit is no longer on it, and a demotion before
	// the next commit would preserve nothing. A later capture replaces this
	// one; none is taken when no lineage was held (boot, promotion).
	if c := s.preserveCaptureLocked(); c != nil {
		s.preserve = c
	}
	s.ancestry, s.lineage, s.lineageStrict, s.following = next, l, strict, ancestry.Lineage{}
	logger.Printf("ControlPlane: activation lineage %s opened (%s)", l, reason)
	return l, nil
}

// recordCommitLocked puts version v in the record before the commit becomes
// visible. It returns an error only when the commit must be refused: on an
// HA-configured node, a record that cannot be written. Caller holds s.mu.
func (s *ConfigStore) recordCommitLocked(v int64) error {
	if s.ancestryPath == "" || s.lineage.IsZero() {
		return nil // not armed, or no activation (never a control plane)
	}
	next := s.ancestry.Clone()
	if err := next.Commit(s.lineage, v); err != nil {
		return fmt.Errorf("ancestry: %w", err)
	}
	if err := s.writeAncestryLocked(next); err != nil {
		if s.lineageStrict || haConfiguredForAncestry() {
			return fmt.Errorf("%w, commit refused: %w", errAncestryNotPersisted, err)
		}
		logger.Printf("ControlPlane: ancestry record write failed for version %d (%v) — standalone, continuing", v, err)
	}
	s.ancestry = next
	return nil
}

// openActivationLineage opens a control-plane activation's lineage. A
// promotion opened its lineage before taking the lease
// (openPromotionLineage); the activation it runs continues that lineage
// rather than closing it empty. No other activation finds one open: every
// path that stops leading ends it.
func openActivationLineage() error {
	if globalConfigStore.holdsLineage() {
		return nil
	}
	return globalConfigStore.activateLineage("control-plane activation", haConfiguredForAncestry())
}

// heldLineage is the lineage this node holds (zero when none).
func (s *ConfigStore) heldLineage() ancestry.Lineage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lineage
}

// ownsLineage reports whether text names an activation of this node: a
// lineage in its record, as a segment or tombstone this node opened (open or
// closed), never one it followed (capped). A record mid-resync owns nothing.
func (s *ConfigStore) ownsLineage(text string) bool {
	l, err := ancestry.ParseLineage(text)
	if err != nil || l.IsZero() {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ancestry.State != ancestry.Normal {
		return false
	}
	for i := range s.ancestry.Segments {
		if seg := &s.ancestry.Segments[i]; seg.Lineage == l {
			return seg.End != ancestry.Capped
		}
	}
	for i := range s.ancestry.Tombstones {
		if ts := &s.ancestry.Tombstones[i]; ts.Lineage == l {
			return ts.End != ancestry.Capped
		}
	}
	return false
}

// holdsLineage reports whether this node holds an open lineage.
func (s *ConfigStore) holdsLineage() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.lineage.IsZero()
}

// endLineage ends this node's activation as leader. The record keeps the
// segment as written (the next activation closes it); later commits are
// recorded on no lineage.
func (s *ConfigStore) endLineage() {
	s.mu.Lock()
	// Also forget any followed lineage: the next bundle after a role change
	// resyncs from scratch (ADR-0064 part D, "Resynchronising").
	s.lineage, s.lineageStrict, s.following = ancestry.Lineage{}, false, ancestry.Lineage{}
	s.mu.Unlock()
}

// endLineageIf ends the lineage only while it is still l: an attempt that
// opened l never ends a lineage a later attempt opened. A zero l is a no-op.
func (s *ConfigStore) endLineageIf(l ancestry.Lineage) {
	s.mu.Lock()
	if s.lineage == l { // a zero l matches only a zero lineage: nothing to end
		s.lineage, s.lineageStrict = ancestry.Lineage{}, false
	}
	s.mu.Unlock()
}

// ancestryRejectRemedy is the operator remedy for a commit the record
// refused, or "" when err is not one.
func ancestryRejectRemedy(err error) string {
	switch {
	case errors.Is(err, errAncestryNotPersisted):
		return "the HA ancestry record (" + haAncestryFile + ") could not be written; fix the data directory's storage, then publish again"
	case errors.Is(err, errVersionSpaceExhausted):
		return "the config version counter is at the top of its range; no configuration can be published"
	}
	return ""
}

// ancestryPathFor is the record's path beside the version floor.
func ancestryPathFor(dir string) string { return filepath.Join(dir, haAncestryFile) }
