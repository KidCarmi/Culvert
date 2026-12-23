package session

// revocation_forget.go — CHAOS-141. The clock a DESTRUCTIVE eviction is
// allowed to believe.
//
// # THE DEFECT
//
// This package asked one question where it has two, and answered both with the
// host's wall clock:
//
//	must this revocation be HONOURED right now?   → revocationLive(now, exp)
//	may this revocation be FORGOTTEN for good?    → the same predicate
//
// The first MUST be the wall clock. SEC-REVEXP-1 (revocation_expiry.go) made
// it `Decode`'s acceptance test transposed, so a revocation is honoured for
// exactly as long as some cookie could still be accepted; both sides read
// `time.Now()`, and that contract is unchanged by this file.
//
// The second must not be, because a wall clock can STEP. `time.Now()` is not a
// measurement of elapsed time: chrony stepping a drifted container host, a VM
// resumed onto a host with a bad TSC, a dead RTC, or an operator correcting a
// wrong year all move it by arbitrary amounts in either direction. A forward
// step past a revocation's expiry made every live entry look expired, and the
// eviction sites then DELETED them:
//
//   - sweepLocked, over both maps (revocation_bounds.go)
//   - tokenRevokedLocked / userRevokedLocked, the lazy evictions on the proxy
//     authentication hot path (session.go)
//
// Nothing in the product had to do anything for that to fire. `Count()` and
// `UserCount()` sweep, and they are on every Prometheus scrape, on the cluster
// API and on the revocation health plane; the lazy evictions are reached by
// every authenticated request through `Decode` → `StatusFor`. The loss then
// propagated out of memory on its own: `exportPersisted` rewrites the on-disk
// file from the swept view, and the DP sync round plus the Control Plane
// aggregator REPLACE this node's published contribution with it.
//
// When the clock was then corrected, `Decode` accepted the cookie again — on
// the same wall clock, re-evaluated per request — while the revocation that
// refused it was gone from memory, from disk and from every peer. A session an
// operator logged out, or a DELETED account's session, authenticated again.
//
// # WHY THIS IS THE PACKAGE'S OWN DOCTRINE, NOT A NEW RULE
//
// revocation_bounds.go already states it: "Evicting a revocation entry
// resurrects a revoked session — a fail-OPEN failure of a security control, so
// a cap here is not free the way a cap on a cache is." `probePersistPath`
// states the same thing about I/O: an UNREADABLE revocations file is not
// rewritten, because "a write attempt is the one action that could destroy
// it."
//
// Both reason about inputs the package already distrusts — a peer's bytes, a
// faulty mount, its own entry count. Neither asked whether the CLOCK driving
// the destruction could be wrong. It can, and it is the only input to an
// eviction.
//
// # THE FIX
//
// A delete now needs TWO clocks to agree, and the second one cannot be
// stepped. Go's `time.Now()` carries a monotonic reading alongside the wall
// reading, and subtracting two such readings measures elapsed time with the
// monotonic clock — immune to any wall-clock step. Capturing the pair once, at
// package init, turns that into a wall reading a step cannot move:
//
//	monotonicWall(now) = (wall at start) + (monotonic elapsed since start)
//
// i.e. what the wall clock WOULD read had it never been stepped since this
// process started. An entry may be forgotten only when it is expired on both
// readings, so:
//
//   - a forward step makes entries unhonoured (correct — Decode refuses them
//     too) but NOT forgettable, and a correction restores them intact;
//   - a backward step changes nothing: the wall reading still says live, and
//     retention is the safe direction;
//   - a host suspend leaves the monotonic reading behind the wall, which
//     RETAINS entries for longer — again the safe direction;
//   - genuine elapsed time advances both, so ordinary eviction is byte-for-
//     byte what it was. revocationForgettable is revocationExpired plus one
//     comparison on a value with no lock, no syscall and no allocation.
//
// It is deliberately NOT a tolerance window or a skew constant. A margin has
// to be guessed, and the guess is wrong for the clock error that matters: a
// host booting with a dead RTC is not an hour out, it is years. The monotonic
// reading needs no margin because it is not an estimate of the error — it is a
// measurement that the error cannot reach.
//
// # WHAT THIS DOES NOT COVER
//
// A process that BOOTS with an already-fast clock has no pre-step reading to
// compare against: `monotonicWall` and `time.Now()` agree at init, by
// construction. `LoadRevocations` → `mergeUntrusted` then declines the file's
// entries on the admission test (correct in itself — an entry Decode will not
// honour protects nothing and would fill the untrusted cap), and the next save
// rewrites the file without them. Closing that needs a reference this process
// does not have at boot; it is recorded as a residual rather than guessed at
// here.

import "time"

// revocationClockBase pins the wall and monotonic readings of one instant, at
// package init, before any revocation exists. It is the origin monotonicWall
// measures from; nothing else reads it.
//
// It is intentionally captured here and not lazily on first use: a lazy
// capture would be taken AFTER a boot-time clock step, and the whole point is
// to hold a reading from before any step this process can observe.
var revocationClockBase = time.Now()

// revocationMonotonicWall maps a wall reading to the monotonically
// corroborated wall reading of the same instant — see the file comment.
//
// It is a var because no test can step the host's clock, and a clock step is
// the entire failure mode. A test replaces it to state "the wall clock is D
// ahead of the time this process has actually measured", which is exactly what
// a forward step leaves behind, and restores it on cleanup.
var revocationMonotonicWall = func(now time.Time) time.Time {
	// now.Sub(revocationClockBase) uses the monotonic readings both values
	// carry, so it is elapsed time and not a difference of wall clocks. Add
	// puts that elapsed time back on the START wall reading.
	return revocationClockBase.Add(now.Sub(revocationClockBase))
}

// revocationForgettable reports whether a revocation recorded with expiry exp
// may be DELETED at now.
//
// It is strictly stronger than revocationExpired: an entry is forgettable only
// when it is expired on the wall clock AND on a reading no wall-clock step can
// move. The two differ only while this process's wall clock disagrees with the
// time it has measured — which is precisely when a destructive eviction must
// not be trusted.
//
// Call sites that merely need to know whether an entry is still in force keep
// using revocationLive / revocationExpired: this function answers a different
// question and must never stand in for that one. Honouring an entry is
// reversible; deleting it is not.
func revocationForgettable(now, exp time.Time) bool {
	return revocationExpired(now, exp) && revocationExpired(revocationMonotonicWall(now), exp)
}
