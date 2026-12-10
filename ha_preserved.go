package main

// ADR-0064 part D7a — preservation. A leader that leaves the leader role keeps
// its last commit: the committed bytes with their own lineage, version, digest
// and tag, and its ancestry record as it stood then ("No relabelling",
// "Reconciliation"). The stored form is internal/preserved; this file owns
// when a commit is captured (setTopologyLocked, leaving the leader role), when
// it is written (beginStandbyResync, before the first resync mark replaces
// anything of the led activation), where (beside the ancestry record), the
// status, and the load.
//
// The capture runs under h.mu, so it only copies: no marshal, no disk. The
// bytes are re-marshalled at the write and preserved only when they hash to
// the digest the commit took (preserved.Encode checks it); the digest is
// checked, never recomputed or replaced. A node that committed nothing on a lineage it led in this process
// preserves nothing new and keeps the file it has. The write is best effort
// (the ADR's "a failed preserve leaves an older file"): it never holds the
// resync, and a stale file is shown as such by reconciliation, not trusted
// over a node's report.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/preserved"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

const (
	haPreservedFile    = "ha_preserved_snapshot.json"
	haPreservedAckFile = "ha_preserved_ack.json"
)

// preservedWriteFile writes the preserved snapshot durably. Test seam.
var preservedWriteFile = atomicWriteFile

// preservedPathFor is the preserved snapshot's path beside the ancestry record.
func preservedPathFor(ancestryPath string) string {
	return filepath.Join(filepath.Dir(ancestryPath), haPreservedFile)
}

// preservedAckPathFor is the leader's acknowledgement's path beside it.
func preservedAckPathFor(ancestryPath string) string {
	return filepath.Join(filepath.Dir(ancestryPath), haPreservedAckFile)
}

// preserveCapture is a led activation's last commit, copied at demotion.
type preserveCapture struct {
	snap    ConfigSnapshot
	lineage ancestry.Lineage
	digest  [provenance.DigestSize]byte
	tag     [provenance.TagSize]byte
	tagged  bool
	record  ancestry.Record
}

// preservedStatus is what the preserved-snapshot file holds.
type preservedStatus struct {
	present bool
	lineage ancestry.Lineage
	version int64
	tagged  bool
	record  []byte // the ancestry record's stored form, stated on HASync
	err     string
}

// endLedLineage is endLineage for a node leaving the leader role: it first
// captures the activation's last commit, when it is this node's own commit on
// the lineage it led. Copies only (it runs under h.mu).
func (s *ConfigStore) endLedLineage() {
	s.mu.Lock()
	if c := s.preserveCaptureLocked(); c != nil {
		s.preserve = c
	}
	s.lineage, s.lineageStrict, s.following = ancestry.Lineage{}, false, ancestry.Lineage{}
	s.mu.Unlock()
}

// preserveCaptureLocked copies the committed snapshot of the lineage this node
// holds, or nil when there is nothing of its own to preserve: no record, no
// lineage, no commit of its own (a zero digest), or a committed snapshot not
// on this lineage. Caller holds s.mu.
func (s *ConfigStore) preserveCaptureLocked() *preserveCapture {
	if s.ancestryPath == "" || s.lineage.IsZero() || s.digest == ([provenance.DigestSize]byte{}) ||
		s.snap.Version <= 0 || s.snap.Lineage != s.lineage.String() {
		return nil
	}
	return &preserveCapture{snap: s.snap, lineage: s.lineage, digest: s.digest, tag: s.tag, tagged: s.tagged, record: s.ancestry.Clone()}
}

// writePreservedLocked writes the pending capture, if any, and clears it.
// Best effort: a failure is logged and the file already there is kept. Caller
// holds s.mu.
func (s *ConfigStore) writePreservedLocked() {
	c := s.preserve
	if c == nil {
		return
	}
	s.preserve = nil
	enc, rec, err := encodePreserved(c)
	if err == nil {
		err = preservedWriteFile(preservedPathFor(s.ancestryPath), enc, 0o600)
	}
	if err != nil {
		logger.Printf("HA: the demoted leader's last commit (lineage %s, version %d) was not preserved (%v) — "+
			"the preserved snapshot already on disk, if any, is kept", c.lineage, c.snap.Version, err)
		return
	}
	s.preservedView = preservedStatus{present: true, lineage: c.lineage, version: c.snap.Version, tagged: c.tagged, record: rec}
	logger.Printf("HA: preserved the demoted leader's last commit (lineage %s, version %d)", c.lineage, c.snap.Version)
}

// encodePreserved is the stored form of c: its committed bytes, re-marshalled.
// preserved.Encode refuses bytes that do not hash to the digest the commit
// took, so only the committed bytes are ever kept.
func encodePreserved(c *preserveCapture) (enc, rec []byte, err error) {
	snap := c.snap
	snap.Digest, snap.ProvenanceTag = "", "" // as committed: the digest covers the bytes without either
	committed, err := json.Marshal(snap)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal: %w", err)
	}
	if rec, err = ancestry.Encode(c.record); err != nil {
		return nil, nil, err
	}
	enc, err = preserved.Encode(preserved.Snapshot{
		Lineage: c.lineage, Version: c.snap.Version, Digest: c.digest, Tag: c.tag, Tagged: c.tagged,
		Record: rec, Bytes: committed,
	})
	return enc, rec, err
}

// loadPreservedLocked reads what the preserved-snapshot file holds, for the
// status. A missing file is none; one that does not decode is reported.
// Caller holds s.mu.
func (s *ConfigStore) loadPreservedLocked(path string) {
	s.preserve, s.preservedView = nil, preservedStatus{}
	s.preservedAck = loadPreservedAck(preservedAckPathFor(path))
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		var p preserved.Snapshot
		if p, err = preserved.Decode(data); err == nil {
			s.preservedView = preservedStatus{present: true, lineage: p.Lineage, version: p.Version, tagged: p.Tagged, record: p.Record}
			return
		}
	}
	s.preservedView = preservedStatus{err: err.Error()}
	logger.Printf("HA: preserved snapshot %s unreadable (%v)", path, err)
}

// preservedSnapshotStatus is the HA status view of the preserved snapshot.
func (s *ConfigStore) preservedSnapshotStatus() map[string]any {
	s.mu.RLock()
	v := s.preservedView
	acked := s.preservedAckedLocked()
	s.mu.RUnlock()
	switch {
	case v.err != "":
		return map[string]any{"present": false, "error": v.err}
	case !v.present:
		return map[string]any{"present": false}
	}
	return map[string]any{"present": true, "lineage": hex.EncodeToString(v.lineage[:]), "version": v.version, "tagged": v.tagged,
		"acknowledged": acked}
}

// ── ADR-0064 part D7b: the standby states its preserved lineage ─────────────
//
// A standby states its preserved snapshot's tuple and ancestry record on every
// HASync poll until the leader acknowledges that tuple; the leader decides
// (ha_standby_preserved.go), durably, before it acknowledges. The
// acknowledgement is stored apart from the snapshot (ha_preserved_ack.json),
// so the multi-megabyte snapshot is never rewritten for it, and it names the
// tuple only: a new preservation is stated afresh.

// haPreservedStatement is the HASync request's "preserved" member.
type haPreservedStatement struct {
	Lineage string          `json:"lineage"`
	Version int64           `json:"version"`
	Record  json.RawMessage `json:"record"`
}

// haPreservedAck is the bundle's "preserved_ack" member: the tuple the
// leader decided on.
type haPreservedAck struct {
	Lineage string `json:"lineage"`
	Version int64  `json:"version"`
}

// preservedAckWriteFile writes the acknowledgement durably. Test seam.
var preservedAckWriteFile = atomicWriteFile

// loadPreservedAck reads the stored acknowledgement; a missing or unreadable
// one is none (the tuple is stated again: the safe direction).
func loadPreservedAck(path string) preserved.Ack {
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			logger.Printf("HA: preserved-snapshot acknowledgement %s unreadable (%v) — stating the snapshot again", path, err)
		}
		return preserved.Ack{}
	}
	a, err := preserved.DecodeAck(data)
	if err != nil {
		logger.Printf("HA: preserved-snapshot acknowledgement %s unreadable (%v) — stating the snapshot again", path, err)
		return preserved.Ack{}
	}
	return a
}

// preservedAckedLocked reports whether the leader acknowledged the preserved
// snapshot's tuple. Caller holds s.mu.
func (s *ConfigStore) preservedAckedLocked() bool {
	v := s.preservedView
	return v.present && s.preservedAck == preserved.Ack{Lineage: v.lineage, Version: v.version}
}

// preservedStatement is what this standby states on HASync: its preserved
// snapshot's tuple and record while present and not acknowledged, else nil.
func (s *ConfigStore) preservedStatement() *haPreservedStatement {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.preservedView
	if !v.present || s.preservedAckedLocked() {
		return nil
	}
	return &haPreservedStatement{Lineage: v.lineage.String(), Version: v.version, Record: json.RawMessage(v.record)}
}

// notePreservedAck records the leader's acknowledgement when it names the
// preserved snapshot's tuple; any other is ignored. Called only after the
// bundle's epoch is verified. A write failure is logged and the tuple is
// stated again on the next poll (the leader does not arm twice for it).
func (s *ConfigStore) notePreservedAck(ack *haPreservedAck) {
	if ack == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.preservedView
	if !v.present || s.ancestryPath == "" || s.preservedAckedLocked() ||
		ack.Lineage != v.lineage.String() || ack.Version != v.version {
		return
	}
	a := preserved.Ack{Lineage: v.lineage, Version: v.version}
	enc, err := preserved.EncodeAck(a)
	if err == nil {
		err = preservedAckWriteFile(preservedAckPathFor(s.ancestryPath), enc, 0o600)
	}
	if err != nil {
		logger.Printf("HA: the leader's acknowledgement of the preserved snapshot (lineage %s, version %d) was not stored (%v) — "+
			"stating it again", v.lineage, v.version, err)
		return
	}
	s.preservedAck = a
	logger.Printf("HA: the leader acknowledged the preserved snapshot (lineage %s, version %d)", v.lineage, v.version)
}
