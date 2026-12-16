// Package ancestry is the HA ancestry record of ADR-0064 part D: which
// configuration versions, per control-plane lineage, are ancestors of the
// content a node holds now.
//
// # Why this exists
//
// A promoted node can hand a data plane older configuration at a higher
// version (a silent rollback) when the data plane applied versions the
// promoted node never replicated. Comparing version numbers cannot tell those
// versions apart from its own; an allowlist of what is provably an ancestor
// of this node's content can, and fails toward "keep your configuration".
//
// # Model
//
// A lineage is one activation of a control plane as leader (a random 128-bit
// ID). Within a lineage, versions form one linear history, so the ancestors
// a node holds on that lineage are a range. A Segment records the range
// (First..Last) and how its end is known:
//
//   - Open: this activation; Last is exact (written before the commit is
//     visible).
//   - Closed: Last is exact (this node's earlier activations, and closed
//     segments received from a leader).
//   - Capped: Last is a lower bound: the node stopped following that
//     lineage's leader at the version it had applied.
//
// Compaction keeps one segment per lineage, the newest MaxSegments plus the
// pinned ones and the open one. A compacted segment leaves a Tombstone with
// the same range and end; when tombstones overflow, the oldest is folded into
// the Horizon (the highest Last so dropped).
//
// Lookup classifies a reported (lineage, version) against the record. The
// verdict says nothing about a provenance tag or whether a gate is armed; the
// caller combines those (ADR-0064 part D, "Decision"). A segment that
// committed nothing has an exact Last of 0, so every version on it is above
// its end. Compaction only ever turns Ancestor into Unknown, and never turns
// Ancestor or Unknown into a verdict that can raise evidence; the one
// transition it allows beyond that is BeyondClosed (a contradiction: a valid
// tag there exists only after a restore, a memory revert or a key
// compromise) becoming Absent once the lineage itself is forgotten.
//
// # Boundary
//
// A leaf: standard library encoding only, no package state, no init, no
// goroutine, no I/O. The application (package main) owns the file, its
// durable writes, the lineage IDs and every decision built on a verdict.
package ancestry
