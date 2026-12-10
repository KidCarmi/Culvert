package main

// ADR-0064 part D7b — "a standby that states a lineage we do not know"
// (R2-H4a). A legacy split brain can heal by the other leader being
// reconfigured as this node's standby: its term is reseeded from ours and
// part C counts its poll as proof, so nothing else would arm. The standby
// therefore states its preserved snapshot's lineage, version and ancestry
// record on HASync (ha_preserved.go). When any lineage in that statement is
// in neither this leader's record nor its tombstones, the running leader arms
// in place — a new lineage and the arming, both durable — and only then
// acknowledges the tuple, so the standby stops stating it. A statement that
// cannot be read arms too: nothing then says the standby did not lead.
//
// The decision never fails the sync: an arming that cannot be written is
// logged, the tuple is not acknowledged, and the next poll decides again. A
// standby whose acknowledgement cannot be stored states the tuple again; this
// leader answers a statement it already armed for on the lineage it still
// holds without arming again, so one preservation arms at most once per
// activation.
//
// Deferred, with the serving rules and reconciliation: the counter jump above
// the stated last, and the standby as the previous leader for reconciliation.

import (
	"crypto/sha256"
	"encoding/json"
	"sync"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// publishGateArmStandbyUnknown is the reason of an arming in place on a
// standby's statement (prefixed publishGateArmInPlace).
const publishGateArmStandbyUnknown = "a standby states a lineage this node does not know"

// standbyStatementArmed is the last statement this leader armed for and the
// lineage it opened for it.
var standbyStatementArmed struct {
	mu      sync.Mutex
	key     [sha256.Size]byte
	lineage ancestry.Lineage
}

// answerPreservedStatement decides on a standby's preserved-snapshot
// statement and returns the acknowledgement to send, or nil. Only a leader
// holding a lineage decides; anything else (a standby, a revalidating node, a
// node with no ancestry persistence) answers nothing and arms nothing.
func answerPreservedStatement(raw json.RawMessage) *haPreservedAck {
	if len(raw) == 0 || string(raw) == "null" || !globalHA.IsLeader() || !globalConfigStore.holdsLineage() {
		return nil
	}
	var st haPreservedStatement
	readable := json.Unmarshal(raw, &st) == nil
	ack := statedAck(st, readable)
	if readable && globalConfigStore.knowsStatement(st) {
		return ack
	}
	standbyStatementArmed.mu.Lock()
	defer standbyStatementArmed.mu.Unlock()
	key := sha256.Sum256(raw)
	if key == standbyStatementArmed.key && globalConfigStore.heldLineage() == standbyStatementArmed.lineage {
		return ack // armed for it already, on the lineage still held
	}
	l, err := armInPlace(publishGateArmStandbyUnknown)
	if err != nil {
		logger.Printf("HA: a standby states a preserved lineage this node does not know (%q, version %d); "+
			"the arming was not written (%v) — not acknowledged, the next poll decides again",
			sanitizeLog(st.Lineage), st.Version, err)
		return nil
	}
	if !globalHA.IsLeader() {
		// Demoted meanwhile: the demotion ended the lineage it saw, not the
		// one opened here. A stored armed state is not in effect on a node
		// that does not lead.
		globalConfigStore.endLineageIf(l)
		return nil
	}
	standbyStatementArmed.key, standbyStatementArmed.lineage = key, l
	return ack
}

// statedAck is the acknowledgement of a statement: its tuple as stated, when
// it names one (a non-zero lineage, a positive version); nil otherwise, so the
// standby keeps stating it.
func statedAck(st haPreservedStatement, readable bool) *haPreservedAck {
	if !readable || st.Version <= 0 {
		return nil
	}
	if l, err := ancestry.ParseLineage(st.Lineage); err != nil || l.IsZero() {
		return nil
	}
	return &haPreservedAck{Lineage: st.Lineage, Version: st.Version}
}

// knowsStatement reports whether every lineage a statement names — the
// preserved lineage and each segment and tombstone of its record — is in
// this node's record as a segment or tombstone. A lineage, version or record
// that does not parse is not known; neither is anything while this node's
// record is resyncing. A lineage compacted into the horizon is forgotten, so
// it reads as not known: the safe direction.
func (s *ConfigStore) knowsStatement(st haPreservedStatement) bool {
	l, err := ancestry.ParseLineage(st.Lineage)
	if err != nil || l.IsZero() || st.Version <= 0 {
		return false
	}
	rec, err := ancestry.Decode(st.Record)
	if err != nil {
		return false
	}
	named := []ancestry.Lineage{l}
	for i := range rec.Segments {
		named = append(named, rec.Segments[i].Lineage)
	}
	for i := range rec.Tombstones {
		named = append(named, rec.Tombstones[i].Lineage)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ancestry.State != ancestry.Normal {
		return false
	}
	for _, n := range named {
		if !s.recordNamesLocked(n) {
			return false
		}
	}
	return true
}

// recordNamesLocked reports whether l is a segment or tombstone of this
// node's record, whatever its end. Caller holds s.mu.
func (s *ConfigStore) recordNamesLocked(l ancestry.Lineage) bool {
	for i := range s.ancestry.Segments {
		if s.ancestry.Segments[i].Lineage == l {
			return true
		}
	}
	for i := range s.ancestry.Tombstones {
		if s.ancestry.Tombstones[i].Lineage == l {
			return true
		}
	}
	return false
}
