// Package gatealert is the alert engine of the publication gate's aggregate
// conditions (ADR-0064 part D5b, "Alerts", R1-L2): when to page, when to
// recover, and the text.
//
// # Contract
//
//   - One page on entering a condition, with the node count; no re-page while
//     it stays present or flaps.
//   - Recovery only after the condition has stayed clear for ClearFor; a
//     reappearance restarts that period.
//   - A page is latched only when it is deliverable (an enabled webhook
//     subscribes to its event). An undeliverable page is not spent: the
//     condition stays unpaged and the next evaluation tries again. A
//     condition that clears unpaged sends no recovery.
//   - Paged now: not ancestry and contradiction, the two conditions that mean
//     something on an unarmed gate. The armed-gate conditions land with
//     arming, on this engine.
//
// # Boundary
//
// A leaf: standard library only, no package state, no init, no goroutine, no
// clock of its own (the time is passed in). The application owns the report
// table and the freshness window that produce the counts, when evaluations
// run, which events have subscribers, and dispatch.
package gatealert
