// Package provenance is the configuration provenance tag of ADR-0064 part D:
// a MAC that proves a control plane holding the key committed a given
// (lineage, version, digest).
//
// # Why this exists
//
// A data plane reports which configuration it holds. Reports are untrusted:
// a numeric version match is not proof of lineage, and a report must never
// be able to make the control plane act on a version that was not really
// issued. A data plane therefore echoes the tag it was served with; the
// control plane verifies it. A valid tag proves the commit happened. An
// invalid or unverifiable tag is never evidence.
//
// # Contract
//
//   - Digest is SHA-256 over the exact committed bytes (with the digest and
//     tag fields empty). It is computed once, at commit, and only ever
//     recomputed over stored bytes, never over a re-encode.
//   - A tag is kid(4) || HMAC-SHA-256(K_kid, context || lineage(16) ||
//     version(8, big-endian) || digest(32)), compared with hmac.Equal and
//     tried against every ring key carrying that ID.
//   - A key's ID is the first 4 bytes of SHA-256 over its material. A new
//     key whose ID collides with one in the ring is regenerated.
//   - A ring is a bounded union (MaxKeys): a pinned key is never dropped;
//     beyond the bound the oldest unpinned key goes, which makes its tags
//     unverifiable (evidence becomes unknown, the safe way).
//
// # Boundary
//
// A leaf: standard-library crypto and encoding only, no package state, no
// init, no goroutine. Randomness and creation times are injected. The
// application owns where the ring is stored, how it is sealed for HA
// replication, and every decision built on a verification.
package provenance
