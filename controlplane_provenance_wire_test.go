package main

// ADR-0064 part D4a: the committed snapshot's lineage, digest and provenance
// tag on the wire, control-plane side.

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

// withLineage gives s an open lineage (white-box: the store is not armed with
// an ancestry record here, and the wire does not depend on one).
func withLineage(s *ConfigStore, fill byte) ancestry.Lineage {
	var l ancestry.Lineage
	for i := range l {
		l[i] = fill
	}
	s.mu.Lock()
	s.lineage = l
	s.mu.Unlock()
	return l
}

// holdSigningRing makes this node hold ring as its keyring.
func holdSigningRing(t *testing.T, ring provenance.Ring) {
	t.Helper()
	freshKeyring(t)
	holdRing(globalProvenanceKeyring, t.TempDir(), ring)
}

// verifyServed checks that served carries the digest of committed's bytes and
// a tag over (lineage, version, digest) that ring verifies.
func verifyServed(t *testing.T, ring provenance.Ring, l ancestry.Lineage, committed, served ConfigSnapshot) {
	t.Helper()
	d := digestOf(t, committed)
	if served.Digest != hex.EncodeToString(d[:]) {
		t.Fatalf("served digest %q is not the committed bytes' %x", served.Digest, d)
	}
	tag, err := hex.DecodeString(served.ProvenanceTag)
	if err != nil || len(tag) != provenance.TagSize {
		t.Fatalf("served tag %q is not a tag (%v)", served.ProvenanceTag, err)
	}
	if !ring.Verify(tag, l, committed.Version, d) {
		t.Fatalf("the served tag does not verify for (%s, v%d)", l, committed.Version)
	}
}

// A commit is stamped with its lineage inside the committed bytes; the digest
// is over those bytes (no digest or tag in them); the served copy carries the
// digest and a tag the ring verifies.
func TestProvenanceWire_ACommitIsStampedAndTagged(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	ring := testRing(t, 4, 40)
	holdSigningRing(t, ring)
	l := withLineage(s, 0xa1)
	if err := s.Update(cpCommitSnapshot(60)); err != nil {
		t.Fatal(err)
	}
	committed, d := s.committedDigest()
	if committed.Lineage != l.String() {
		t.Fatalf("committed lineage %q, want %s", committed.Lineage, l)
	}
	if committed.Digest != "" || committed.ProvenanceTag != "" {
		t.Fatal("the committed bytes carry a digest or a tag")
	}
	if d != digestOf(t, committed) {
		t.Fatal("the digest is not over the committed bytes (with the lineage)")
	}
	verifyServed(t, ring, l, committed, s.servedSnapshot())
}

// A commit with no keyring is served with its digest and no tag; one on no
// lineage carries no lineage and no tag.
func TestProvenanceWire_UntaggedCommits(t *testing.T) {
	t.Run("no keyring", func(t *testing.T) {
		var epoch int64 = 3
		s := cpCommitFixture(t, &epoch)
		freshKeyring(t)
		withLineage(s, 0xb2)
		if err := s.Update(cpCommitSnapshot(61)); err != nil {
			t.Fatal(err)
		}
		served := s.servedSnapshot()
		if served.Digest == "" || served.ProvenanceTag != "" {
			t.Fatalf("digest %q tag %q: want a digest and no tag", served.Digest, served.ProvenanceTag)
		}
	})
	t.Run("no lineage", func(t *testing.T) {
		var epoch int64 = 3
		s := cpCommitFixture(t, &epoch)
		holdSigningRing(t, testRing(t, 5, 50))
		if err := s.Update(cpCommitSnapshot(62)); err != nil {
			t.Fatal(err)
		}
		served := s.servedSnapshot()
		if served.Lineage != "" || served.ProvenanceTag != "" || served.Digest == "" {
			t.Fatalf("lineage %q tag %q digest %q", served.Lineage, served.ProvenanceTag, served.Digest)
		}
	})
}

// A lineage opened between the stamp and the commit is a changed base: the
// attempt rebuilds, and the commit carries and is tagged with the new one.
func TestProvenanceWire_ALineageChangeBeforeTheCommitRestamps(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	ring := testRing(t, 6, 60)
	holdSigningRing(t, ring)
	withLineage(s, 0xc3)
	var next ancestry.Lineage
	attempts := 0
	_, err := s.commitPublish(publishPlan{
		kind: publishFull,
		build: func(cur committedView) (ConfigSnapshot, publishAct) {
			attempts++
			snap := cur.snap
			snap.RateLimitRPM = 555
			return snap, publishCommit
		},
		beforeCommit: func() {
			if attempts == 1 {
				next = withLineage(s, 0xd4)
			}
		},
		exhausted: errCPAddrOwnerChanged,
	})
	if err != nil || attempts != 2 {
		t.Fatalf("err=%v attempts=%d (want a rebuild)", err, attempts)
	}
	committed, _ := s.committedDigest()
	if committed.Lineage != next.String() {
		t.Fatalf("committed lineage %q, want the new %s", committed.Lineage, next)
	}
	verifyServed(t, ring, next, committed, s.servedSnapshot())
}

// A seeded (replicated) snapshot is not this node's commit: it is served with
// no digest and no tag, whatever it carried.
func TestProvenanceWire_ASeededSnapshotServesNoTuple(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	holdSigningRing(t, testRing(t, 7, 70))
	withLineage(s, 0xe5)
	if err := s.Update(cpCommitSnapshot(63)); err != nil {
		t.Fatal(err)
	}
	s.seedReplicatedSnapshot(ConfigSnapshot{Version: 9_000_000_000, Lineage: "ff", Digest: "aa", ProvenanceTag: "bb"})
	served := s.servedSnapshot()
	if served.Digest != "" || served.ProvenanceTag != "" {
		t.Fatalf("a seeded snapshot is served with digest %q tag %q", served.Digest, served.ProvenanceTag)
	}

	// A commit built from it (a promoted standby restamping its epoch) does not
	// carry the given digest or tag into its committed bytes.
	epoch = 4
	if err := s.RestampFenceEpoch(); err != nil {
		t.Fatal(err)
	}
	committed, d := s.committedDigest()
	if committed.Digest != "" || committed.ProvenanceTag != "" || committed.Lineage != withLineage(s, 0xe5).String() {
		t.Fatalf("committed from a seeded snapshot: lineage %q digest %q tag %q", committed.Lineage, committed.Digest, committed.ProvenanceTag)
	}
	if d != digestOf(t, committed) {
		t.Fatal("the digest is not over the committed bytes")
	}
}

// Every serving path carries the same tuple: the enrolled GetConfig cache, the
// unenrolled GetConfig, the delta remainder and the delta reply. The unchanged
// replies carry the committed version and lineage.
func TestProvenanceWire_EveryServingPathCarriesTheTuple(t *testing.T) {
	ip := "203.0.113.64"
	clearUnenrolledPull(ip)
	t.Cleanup(func() { clearUnenrolledPull(ip) })
	ring := testRing(t, 8, 80)
	holdSigningRing(t, ring)
	svc := setupDeltaStore(t)
	l := withLineage(globalConfigStore, 0xf6)
	for _, hosts := range [][]string{{"a.example"}, {"a.example", "b.example"}} {
		if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: hosts}); err != nil {
			t.Fatal(err)
		}
	}
	committed, _ := globalConfigStore.committedDigest()
	want := globalConfigStore.servedSnapshot()
	verifyServed(t, ring, l, committed, want)
	same := func(where string, got ConfigSnapshot) {
		t.Helper()
		if got.Lineage != want.Lineage || got.Digest != want.Digest || got.ProvenanceTag != want.ProvenanceTag {
			t.Fatalf("%s: tuple (%q,%q,%q), want (%q,%q,%q)", where,
				got.Lineage, got.Digest, got.ProvenanceTag, want.Lineage, want.Digest, want.ProvenanceTag)
		}
	}

	raw, err := gcMarshalCache.serve("")
	if err != nil {
		t.Fatal(err)
	}
	var enrolled ConfigSnapshot
	if err := json.Unmarshal(raw, &enrolled); err != nil {
		t.Fatal(err)
	}
	same("enrolled GetConfig", enrolled)

	raw, err = svc.GetConfig(deltaCtx(ip), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var unenrolled ConfigSnapshot
	if err := json.Unmarshal(raw, &unenrolled); err != nil {
		t.Fatal(err)
	}
	same("unenrolled GetConfig", unenrolled)

	reply := callDelta(t, svc, deltaCtx(ip), committed.Version-1)
	if reply.Mode != "delta" {
		t.Fatalf("mode %q, want delta", reply.Mode)
	}
	var rem ConfigSnapshot
	if err := json.Unmarshal(reply.Remainder, &rem); err != nil {
		t.Fatal(err)
	}
	same("delta remainder", rem)
	same("delta reply", ConfigSnapshot{Lineage: reply.TargetLineage, Digest: reply.TargetDigest, ProvenanceTag: reply.TargetTag})

	if u := callDelta(t, svc, deltaCtx(ip), committed.Version); u.Mode != "unchanged" || u.TargetLineage != l.String() {
		t.Fatalf("delta unchanged: mode %q lineage %q", u.Mode, u.TargetLineage)
	}
	req, _ := json.Marshal(getConfigRequest{KnownVersion: committed.Version})
	raw, err = svc.GetConfig(deltaCtx(ip), req)
	if err != nil {
		t.Fatal(err)
	}
	var unchanged configUnchangedReply
	if err := json.Unmarshal(raw, &unchanged); err != nil {
		t.Fatal(err)
	}
	if !unchanged.ConfigUnchanged || unchanged.CommittedVersion != committed.Version || unchanged.CommittedLineage != l.String() {
		t.Fatalf("unchanged reply %+v", unchanged)
	}
}

// The serve caches key on the tuple: the same version served first with a
// tuple and then without one (a seeded snapshot at that version) is not
// answered from the cached tagged bytes.
func TestProvenanceWire_TheCachesKeyOnTheTuple(t *testing.T) {
	holdSigningRing(t, testRing(t, 9, 90))
	setupDeltaStore(t)
	withLineage(globalConfigStore, 0x17)
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"a.example"}}); err != nil {
		t.Fatal(err)
	}
	committed, _ := globalConfigStore.committedDigest()
	raw, err := gcMarshalCache.serve("")
	if err != nil {
		t.Fatal(err)
	}
	var first ConfigSnapshot
	if err := json.Unmarshal(raw, &first); err != nil || first.ProvenanceTag == "" {
		t.Fatalf("first serve untagged (%v)", err)
	}
	if _, _, tag, err := gcDeltaRemainderCache.serve(committed.Version, "", true); err != nil || tag == "" {
		t.Fatalf("remainder: tag %q err %v", tag, err)
	}
	globalConfigStore.seedReplicatedSnapshot(committed) // same version, not this node's commit
	raw, err = gcMarshalCache.serve("")
	if err != nil {
		t.Fatal(err)
	}
	var second ConfigSnapshot
	if err := json.Unmarshal(raw, &second); err != nil || second.ProvenanceTag != "" || second.Digest != "" {
		t.Fatalf("the cache served the tagged bytes for a seeded snapshot (%v)", err)
	}
	rem, _, tag, err := gcDeltaRemainderCache.serve(committed.Version, "", true)
	var r ConfigSnapshot
	if err != nil || tag != "" || json.Unmarshal(rem, &r) != nil || r.ProvenanceTag != "" {
		t.Fatalf("the remainder cache served the tagged bytes for a seeded snapshot: tag %q err %v", tag, err)
	}
}
