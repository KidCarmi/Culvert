// Package preserved is a demoted leader's preserved snapshot (ADR-0064 part
// D, "Reconciliation" and "No relabelling"): the committed bytes of its last
// commit, with their own lineage, version, digest and provenance tag, and the
// ancestry record as it stood at demotion.
//
// # Contract
//
//   - The bytes are the committed bytes exactly; Decode refuses a stored form
//     whose bytes do not hash (SHA-256) to its digest, so a decoded snapshot
//     is always the bytes its digest names. The digest is never recomputed
//     over a re-encode and never replaced.
//   - The tuple is the commit's own: there is no relabelling. Version is
//     positive and the lineage is not zero.
//   - The tag is optional (a commit made with no provenance key carries none);
//     this package never verifies it, the application does, against its ring.
//   - The record is carried as its stored form; the application decodes it.
//   - The stored form is versioned and decoded strictly: unknown fields, an
//     unknown version, trailing data or a malformed field are errors.
//   - An Ack is a leader's acknowledgement of one snapshot's tuple (lineage,
//     version), stored apart so the snapshot is never rewritten for it. It
//     acknowledges that tuple only; the same rules apply to its stored form.
//
// # Boundary
//
// A leaf: standard library only, no package state, no init, no goroutine, no
// clock and no file I/O. The application owns when a snapshot is preserved
// (a leader leaving the leader role, written before its first resync), where
// it is stored, how it is read back, tag verification, status, and every
// decision built on it.
package preserved
