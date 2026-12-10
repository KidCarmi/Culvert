package main

// ADR-0064 part D4b: the provenance tuple a data plane holds and states.
//
// A data plane stores the (lineage, version, digest, tag) of the snapshot it
// applied and echoes it on GetConfig, GetConfigDelta and the heartbeat. It
// holds no key and recomputes nothing: the tuple attests what the control
// plane committed and served, not what the node holds. Applying a snapshot or
// delta that carries no tag clears it. The durable copy is the last-good
// snapshot itself, which is persisted as served (tuple included) and seeds
// the tuple at start.

// dpProvenance is the tuple of the snapshot applied at Version; Lineage,
// Digest and Tag are empty when that snapshot was untagged.
type dpProvenance struct {
	Version              int64
	Lineage, Digest, Tag string
}

// dpProvenanceOf is the tuple a snapshot at version carries: all of it when
// tagged, none of it otherwise (an untagged apply clears the tuple).
func dpProvenanceOf(version int64, lineage, digest, tag string) *dpProvenance {
	if tag == "" {
		return &dpProvenance{Version: version}
	}
	return &dpProvenance{Version: version, Lineage: lineage, Digest: digest, Tag: tag}
}

// noteAppliedProvenance records the tuple of the snapshot just applied. It is
// stored before lastVersion advances, and stated only for its own version.
func (c *DataPlaneClient) noteAppliedProvenance(p *dpProvenance) {
	c.lastProvenance.Store(p)
}

// knownProvenanceFor is the tuple to state alongside version: empty when the
// held tuple belongs to another version (an apply in progress on the config
// goroutine while the heartbeat is built) or is untagged. A torn pair is thus
// never stated.
func (c *DataPlaneClient) knownProvenanceFor(version int64) knownProvenance {
	p := c.lastProvenance.Load()
	if p == nil || p.Version != version || version <= 0 {
		return knownProvenance{}
	}
	return knownProvenance{KnownLineage: p.Lineage, KnownDigest: p.Digest, KnownTag: p.Tag}
}

// seedAppliedFacts seeds the applied-version facts from the last-good snapshot
// the node is about to enforce (nil when there is none), so the first poll and
// heartbeat state what it already enforces: the version, the policy version
// and the provenance tuple the snapshot was served with.
func (c *DataPlaneClient) seedAppliedFacts(snap *ConfigSnapshot) {
	if snap == nil {
		return
	}
	c.noteAppliedProvenance(dpProvenanceOf(snap.Version, snap.Lineage, snap.Digest, snap.ProvenanceTag))
	c.lastVersion.Store(snap.Version)
	c.lastPolicyVersion.Store(snap.PolicyVersion)
}
