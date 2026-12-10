package main

// The ancestry record's standby side (ADR-0064 part D, "Resynchronising"):
// what a standby's record says while, and after, it applies the leader's HA
// bundle.
//
//   - Before the first store mutation of the first bundle apply after
//     entering standby (and of any bundle from a lineage it does not follow),
//     the record is written durably with state resyncing: it trusts nothing.
//     If that write fails, the bundle is not applied.
//   - Only after the apply reached its durability point (it returned no
//     error, no mutating region was left open, every tracked store holds
//     what memory holds, and the standby bundle file a restart replays holds
//     this version durably) is the leader's record written, with the
//     leader's open segment capped at the bundle version just applied.
//     Otherwise the record stays resyncing, and the next bundle tries again.
//   - At boot, after the bundle file's replay, a followed record that trusts
//     more than the replay restored (a missing, skipped or older file) is
//     made resyncing: the node holds its own configuration, not the leader's
//     (settleStandbyBootAncestry).
//   - A leader that states no ancestry (an older build) leaves the record
//     resyncing: unknown, never evidence.
//
// The standby's own earlier segments play no part in what it follows
// (ADR-0064 part D, "Provenance argument"); the highest version they knew is
// kept as the followed record's horizon, so the counter never loses it and
// an absent lineage at or below it reads unknown rather than absent.
//
// A crash between the resyncing write and the follow write leaves a record
// that is mid-resync on disk, which the next load treats as trusting nothing
// (loadAncestryLocked): that is the interrupted-apply start guard for the
// standby path.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// standbyStoresDurable reports whether no mutating region is open and every
// tracked store holds what memory holds; a test seam.
var standbyStoresDurable = func() bool {
	return configSnapshotApplyDepth.Load() == 0 && configStoresDurableReport()
}

// standbyBundleFileHolds reports whether the standby bundle file, which is
// what a restart replays (ha_standby_bundle.go), durably holds version
// applied. It is not a storage-ledger target, so the ledger alone would
// follow a version a restart then rolls back. A test seam.
var standbyBundleFileHolds = func(applied int64) bool {
	st := haStandbyBundleStatusNow()
	return st.Durable && st.Version == applied
}

// standbyApplyDurable reports whether a bundle apply at version applied that
// returned success reached its durability point.
func standbyApplyDurable(applied int64) bool {
	return standbyStoresDurable() && standbyBundleFileHolds(applied)
}

// armAncestry arms the record at path on a store that does not hold one yet
// (a standby that has never been a control plane). The version floor is not
// armed: a standby issues no versions. A no-op on an armed store.
func (s *ConfigStore) armAncestry(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ancestryPath != "" {
		return
	}
	s.loadAncestryLocked(path, 0)
}

// bundleAncestry is what the leader states about its own record: the lineage
// the bundle's config was committed on, and that record. errNoLeaderAncestry
// when it states none.
func bundleAncestry(b *HAStateBundle) (ancestry.Lineage, ancestry.Record, error) {
	if b.Lineage == "" || len(b.Ancestry) == 0 {
		return ancestry.Lineage{}, ancestry.Record{}, errNoLeaderAncestry
	}
	if b.Config.Version != b.Version {
		// The cap would name a version other than the one the stores hold.
		return ancestry.Lineage{}, ancestry.Record{}, fmt.Errorf("ancestry: bundle version %d disagrees with its config version %d", b.Version, b.Config.Version)
	}
	l, err := ancestry.ParseLineage(b.Lineage)
	if err != nil {
		return ancestry.Lineage{}, ancestry.Record{}, fmt.Errorf("ancestry: bundle lineage: %w", err)
	}
	rec, err := ancestry.Decode(b.Ancestry)
	if err != nil {
		return ancestry.Lineage{}, ancestry.Record{}, fmt.Errorf("ancestry: bundle record: %w", err)
	}
	return l, rec, nil
}

var errNoLeaderAncestry = errors.New("the leader states no ancestry record (an older build)")

// beginStandbyResync runs before a bundle apply's first store mutation. A
// bundle from the lineage this standby already follows continues that
// lineage's linear history and needs no rewrite; any other bundle first makes
// the record trust nothing, durably. An error means the bundle must not be
// applied. Not armed: nothing to record.
func (s *ConfigStore) beginStandbyResync(leader ancestry.Lineage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ancestryPath == "" || !s.lineage.IsZero() {
		return nil // not armed, or leading (a promotion began): the record is this node's own
	}
	s.writePreservedLocked() // part D7a: before anything of the led activation is replaced
	if !leader.IsZero() && s.following == leader && s.ancestry.State == ancestry.Normal {
		return nil
	}
	next := s.ancestry.Clone()
	next.State = ancestry.Resyncing
	if s.ancestry.State != ancestry.Resyncing || s.resyncNotDurable {
		if err := s.writeAncestryLocked(next); err != nil {
			return fmt.Errorf("ancestry: record not marked resyncing: %w", err)
		}
	}
	s.ancestry, s.following = next, ancestry.Lineage{}
	return nil
}

// completeStandbyResync runs after a bundle apply succeeded. It writes the
// leader's record capped at applied when the apply reached its durability
// point and the leader stated a usable record; otherwise the record stays
// resyncing. It never fails the sync: a record that could not be written
// trusts nothing, which is the safe direction.
func (s *ConfigStore) completeStandbyResync(leader ancestry.Lineage, rec ancestry.Record, stated error, applied int64) {
	if s.ancestryArmed() == "" {
		return
	}
	if stated != nil {
		logStandbyResyncHeld(stated)
		return
	}
	if !standbyApplyDurable(applied) {
		logStandbyResyncHeld(errors.New("the applied bundle is not yet durable in every store and the standby bundle file"))
		return
	}
	if err := s.followLeader(rec, leader, applied); err != nil {
		logStandbyResyncHeld(err)
	}
}

func (s *ConfigStore) ancestryArmed() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ancestryPath
}

func logStandbyResyncHeld(why error) {
	logger.Printf("HA: ancestry record stays resyncing (trusts nothing): %v", why)
}

// followLeader writes the leader's record with lineage l capped at applied.
func (s *ConfigStore) followLeader(leader ancestry.Record, l ancestry.Lineage, applied int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lineage.IsZero() {
		// A promotion opened this node's lineage while the apply ran: a node
		// that leads follows no one, and its record keeps its own segment.
		return errors.New("this node holds its own lineage (a promotion began)")
	}
	next, err := ancestry.FollowLeader(leader, l, applied)
	if err != nil {
		return err
	}
	// The standby's own earlier versions are not ancestry of what it now
	// holds, but they were issued: keep the highest as the horizon (counter
	// operand; an absent lineage at or below it reads unknown).
	own := s.ancestry.MaxLast()
	if s.following == l {
		own = s.ancestry.Horizon // already carries this node's own history; the rest is the leader's
	}
	next.Horizon = max(next.Horizon, own)
	if s.following == l && recordsEqual(s.ancestry, next) {
		return nil // an unchanged poll writes nothing
	}
	if err := s.writeAncestryLocked(next); err != nil {
		return fmt.Errorf("ancestry: followed record not written: %w", err)
	}
	s.ancestry, s.following = next, l
	return nil
}

// settleStandbyBootAncestry runs at standby boot after the bundle file's
// replay (st is its outcome). A followed record (its newest segment is the
// leader's, capped) describes the leader's content only while the node holds
// it: when the replay did not restore a version at or above that cap, the
// node boots on its own configuration and the record is made resyncing. A
// record of this node's own leadership describes its own stores and is kept.
// A failed write still leaves memory resyncing (a promotion then trusts only
// itself) and is retried before the next bundle mutates a store
// (resyncNotDurable).
func (s *ConfigStore) settleStandbyBootAncestry(st haStandbyBundleStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ancestryPath == "" || !s.lineage.IsZero() || s.ancestry.State != ancestry.Normal {
		return
	}
	followedCap, followed := followedCeiling(s.ancestry)
	if !followed || (st.Replay == "replayed" && st.ReplayVersion >= followedCap) {
		return
	}
	next := s.ancestry.Clone()
	next.State = ancestry.Resyncing
	if err := s.writeAncestryLocked(next); err != nil {
		logger.Printf("HA: ancestry record not marked resyncing at boot (%v) — it trusts nothing in memory, and the next bundle writes the mark before it applies", err)
		s.resyncNotDurable = true
	}
	s.ancestry, s.following = next, ancestry.Lineage{}
	logger.Printf("HA: ancestry record trusts versions up to %d but the boot replay restored %q v%d — it trusts nothing until the next sync",
		followedCap, st.Replay, st.ReplayVersion)
}

// followedCeiling is the cap of the record's newest segment or tombstone
// when that one is capped (the record follows a leader), else false.
func followedCeiling(r ancestry.Record) (int64, bool) {
	var top int64
	var end ancestry.End
	for i := range r.Segments {
		if r.Segments[i].Last > top {
			top, end = r.Segments[i].Last, r.Segments[i].End
		}
	}
	for i := range r.Tombstones {
		if r.Tombstones[i].Last > top {
			top, end = r.Tombstones[i].Last, r.Tombstones[i].End
		}
	}
	return top, top > 0 && end == ancestry.Capped
}

func recordsEqual(a, b ancestry.Record) bool {
	ea, errA := ancestry.Encode(a)
	eb, errB := ancestry.Encode(b)
	return errA == nil && errB == nil && bytes.Equal(ea, eb)
}

// leaderAncestryForBundle is the published snapshot with the lineage it was
// committed on and the record, read in one critical section so the bundle
// never pairs a config with another commit's record. Lineage "" when this
// node holds no lineage (unarmed, or not leading).
func (s *ConfigStore) leaderAncestryForBundle() (snap ConfigSnapshot, lineage string, record json.RawMessage) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ancestryPath == "" || s.lineage.IsZero() {
		return s.snap, "", nil
	}
	l, rec := s.lineage, s.ancestry
	if pl, prec, ok := s.beforeFirstCommitLocked(); ok {
		l, rec = pl, prec
	}
	enc, err := ancestry.Encode(rec)
	if err != nil {
		logger.Printf("HA: ancestry record not encodable for the standby (%v) — the bundle states none", err)
		return s.snap, "", nil
	}
	return s.snap, l.String(), enc
}

// beforeFirstCommitLocked is the export of a lineage replaced in place that
// has committed nothing yet (an arming in place, ADR-0064 parts D6d and
// D7b): the published snapshot is still the replaced lineage's last commit,
// and the held lineage's empty segment cannot be followed at that version.
// The bundle then names the lineage the snapshot was committed on, with its
// segment presented as the one the snapshot ends (open, at exactly that
// version) and the empty segment left out, so a standby follows precisely
// what it applies, as before the replacement; the first commit on the held
// lineage exports it as usual. ok is false otherwise, including when the
// replaced segment was compacted into a tombstone (the bundle is then
// exported as held, and the standby resyncs until the first commit). Caller
// holds s.mu.
func (s *ConfigStore) beforeFirstCommitLocked() (ancestry.Lineage, ancestry.Record, bool) {
	held, prev := -1, -1
	committed, err := ancestry.ParseLineage(s.snap.Lineage)
	if err != nil || committed == s.lineage || s.ancestry.State != ancestry.Normal {
		return ancestry.Lineage{}, ancestry.Record{}, false
	}
	for i := range s.ancestry.Segments {
		switch s.ancestry.Segments[i].Lineage {
		case s.lineage:
			held = i
		case committed:
			prev = i
		}
	}
	if held < 0 || prev < 0 || s.ancestry.Segments[held].First != 0 ||
		s.ancestry.Segments[prev].End != ancestry.Closed || s.ancestry.Segments[prev].Last != s.snap.Version {
		return ancestry.Lineage{}, ancestry.Record{}, false
	}
	out := s.ancestry.Clone()
	out.Segments[prev].End = ancestry.Open
	out.Segments = append(out.Segments[:held], out.Segments[held+1:]...)
	return committed, out, true
}
