// Package logcursor is the opaque keyset cursor of the Monitor history page
// (GET /api/logs?source=store&cursor=..., ADR-FE-002).
//
// # Contract
//
//   - A cursor is base64url(JSON{v, ts, seq, fp}). ts/seq name a history-entry
//     position; fp is the fingerprint of the query the cursor was issued for.
//     No datastore key bytes or paths are exposed.
//   - Decode is bounded (MaxLen is checked before base64), accepts version 1
//     with a positive ts only, and refuses a cursor whose fingerprint differs
//     from the current query or whose ts lies outside the request's time
//     window. A forged cursor can only reposition pagination inside the window
//     and filters the request already reads.
//   - Fingerprint covers the time window and every filter parameter, and not
//     limit or cursor: page size may change between pages.
//
// # Boundary
//
// A leaf: standard library only, no package state, no init, no goroutine, no
// clock, no I/O. The application owns the HTTP handler, the page size limits,
// the time-window parsing and the store query.
package logcursor
