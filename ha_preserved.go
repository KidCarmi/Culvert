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

const haPreservedFile = "ha_preserved_snapshot.json"

// preservedWriteFile writes the preserved snapshot durably. Test seam.
var preservedWriteFile = atomicWriteFile

// preservedPathFor is the preserved snapshot's path beside the ancestry record.
func preservedPathFor(ancestryPath string) string {
	return filepath.Join(filepath.Dir(ancestryPath), haPreservedFile)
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
	enc, err := encodePreserved(c)
	if err == nil {
		err = preservedWriteFile(preservedPathFor(s.ancestryPath), enc, 0o600)
	}
	if err != nil {
		logger.Printf("HA: the demoted leader's last commit (lineage %s, version %d) was not preserved (%v) — "+
			"the preserved snapshot already on disk, if any, is kept", c.lineage, c.snap.Version, err)
		return
	}
	s.preservedView = preservedStatus{present: true, lineage: c.lineage, version: c.snap.Version, tagged: c.tagged}
	logger.Printf("HA: preserved the demoted leader's last commit (lineage %s, version %d)", c.lineage, c.snap.Version)
}

// encodePreserved is the stored form of c: its committed bytes, re-marshalled.
// preserved.Encode refuses bytes that do not hash to the digest the commit
// took, so only the committed bytes are ever kept.
func encodePreserved(c *preserveCapture) ([]byte, error) {
	snap := c.snap
	snap.Digest, snap.ProvenanceTag = "", "" // as committed: the digest covers the bytes without either
	committed, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	rec, err := ancestry.Encode(c.record)
	if err != nil {
		return nil, err
	}
	return preserved.Encode(preserved.Snapshot{
		Lineage: c.lineage, Version: c.snap.Version, Digest: c.digest, Tag: c.tag, Tagged: c.tagged,
		Record: rec, Bytes: committed,
	})
}

// loadPreservedLocked reads what the preserved-snapshot file holds, for the
// status. A missing file is none; one that does not decode is reported.
// Caller holds s.mu.
func (s *ConfigStore) loadPreservedLocked(path string) {
	s.preserve, s.preservedView = nil, preservedStatus{}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		var p preserved.Snapshot
		if p, err = preserved.Decode(data); err == nil {
			s.preservedView = preservedStatus{present: true, lineage: p.Lineage, version: p.Version, tagged: p.Tagged}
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
	s.mu.RUnlock()
	switch {
	case v.err != "":
		return map[string]any{"present": false, "error": v.err}
	case !v.present:
		return map[string]any{"present": false}
	}
	return map[string]any{"present": true, "lineage": hex.EncodeToString(v.lineage[:]), "version": v.version, "tagged": v.tagged}
}
