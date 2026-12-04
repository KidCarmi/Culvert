// Package storegen tracks, per configuration-store file, whether memory has
// changed since the last write of that file landed: a mutation generation
// and the generation the last landed write carried.
//
// # Why this exists
//
// A configuration commit records itself durable when every tracked store
// file holds what memory holds (the durability ledger). The ledger learns
// about a write only when it fails or lands, so a commit that captures a
// store's new memory while that store's save is still running is recorded
// durable, and stays so when the save then fails. Generations close that
// window: a store whose memory is ahead of its last landed write makes the
// commit not durable at once, before the save's outcome is known.
//
// # Contract
//
//   - Mutated(path) is called after every change to the store's memory,
//     while the store still holds its write lock (or before it releases the
//     state the change published).
//   - Capture(path) is called while the save serializes memory, under the
//     same lock that orders the save's snapshot after the mutations it
//     includes. The returned generation is what the write will hold.
//   - Saved(path, gen) is called after that write LANDED. A failed write
//     records nothing: the durability ledger already records the failure.
//   - Retain(paths) forgets every other path, for a store rebound to a new
//     file.
//   - Ahead() names the paths whose memory is ahead of the last landed
//     write. It never regresses a recorded save: Saved keeps the maximum.
//
// The Tracker is an instance owned and injected by the application; the
// package holds no state, starts no goroutine and imports nothing outside
// the standard library. A nil *Tracker is a valid no-op, so a store built
// without one (tests, a data plane that never commits) behaves as before.
//
// # What it does not see
//
// Two saves of one store that are not serialized can rename an older
// snapshot over a newer one. Saved keeps the newer generation, so the file
// is then behind memory without being reported. Stores must serialize their
// saves for the generation to describe the file; that is the store's own
// contract, not this package's.
package storegen
