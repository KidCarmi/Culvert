// Package hafailover is the bounded in-memory history of HA role transitions
// shown on the HA panel and in the support bundle.
//
// # Contract
//
//   - A Ring holds at most MaxEvents transitions; recording past the bound
//     evicts the oldest. Role transitions are rare, so the bound exists only to
//     cap memory against a flap loop.
//   - A reason longer than MaxReasonBytes is cut at that many bytes and marked
//     with an ellipsis, so verbose lease errors cannot balloon a row.
//   - List returns a copy, newest first, and never nil.
//   - Volatile: nothing is persisted or synchronised. It records facts as they
//     happen and draws no conclusion about split-brain or causality.
//
// # Boundary
//
// A leaf: standard library only ("sync", "time"), no package state, no init, no
// goroutine, no clock of its own (the transition time is passed in). The zero
// Ring is ready to use and safe for concurrent use; its mutex is a leaf lock.
// The application owns which transitions are recorded, the role labels and
// reasons, and where the history is exposed.
package hafailover
