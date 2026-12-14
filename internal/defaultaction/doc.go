// Package defaultaction owns the default policy action: what happens to a
// request that matches no access rule.
//
// # Contract
//
//   - Word is the live value. It packs the action and its change signal into
//     one atomic word: bit 0 is the allow flag, bits 1 and up a set counter.
//     The counter exists because the action alone is two-state, so "the same
//     value before and after" cannot prove it held throughout an interval
//     (ABA). It shares the action's word because two separate atomics left a
//     window in which a descheduled setter had published the new action but
//     not the new signal (Codex round 19). Every Set strictly increases the
//     word, so a loaded word is at once the current action and a fencing
//     revision that any later Set invalidates. The zero value is deny at
//     revision 0, the fail-closed default.
//   - Reads are one atomic load: no lock, no indirection. The request path
//     reads the word on every request that matches no rule.
//   - Decide is the single validator of a stored or submitted value, and it
//     is pure. Only the exact strings "allow" and "deny" are canonical. Every
//     other string ("", "Allow", " allow", the legacy "block") decides deny
//     and is reported non-canonical. Nothing is ever reinterpreted as allow.
//
// # Boundary
//
// A leaf: "sync/atomic" only, no package state, no init, no goroutine. The
// application owns the live Word, when a value is applied, the empty-value
// rule of each door (admin settings and snapshots keep the current action
// for an absent value; startup derives an empty one from the rule count,
// POL-002), and every effect of a non-canonical value: the record fenced on
// the published word, the per-source counter, the log, the diagnostics row
// and keeping the raw value in admin_settings.json (POL-007).
package defaultaction
