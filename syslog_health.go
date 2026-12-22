package main

// syslog_health.go — the SIEM/syslog forwarding feed's delivery plane
// (CHAOS-81).
//
// # Why this file exists
//
// `internal/syslog` carries the customer's SECURITY RECORD off the box: every
// `auditEvent` (store.go audit hook, `WriteAudit`) and every request-log entry
// (`WriteRequest`). For a great many enterprises the SIEM is the
// record of RECORD — the local JSONL file is rotated at 50 MB with one archive
// and is never collected — so a collector that stops receiving is a hole in the
// compliance trail, not a monitoring inconvenience. That is the CWE-778 /
// A09:2021 class `internal/audit`'s own header names, and the class CHAOS-61
// closed for the DP→CP audit push queue with the recorded reasoning that a
// queue "dropped with no counter, metric or log line".
//
// The syslog feed was three hundred lines below that same contract.
//
//   - `Drops()` reached EXACTLY ONE consumer in the whole tree: `GET
//     /api/syslog`, an admin-only JSON blob. No Prometheus series, so no
//     alerting rule could exist. No `/healthz` field, where its two siblings
//     (`auditLogWriteErrors`, `auditClusterPushDrops`) both report. No alert.
//     No log line — the drain goroutine drops silently, by construction.
//
//   - The one operator-contract row that exists, `syslog_feed`, is a pure
//     function of two strings set ONCE at init (`globalSyslog == nil ||
//     syslogConfigured != syslogConfiguredAddr`) and never consults delivery at
//     all. It was built for the boot-time connect failure, which is real but
//     narrow — the collector has to be down in the exact window the proxy
//     starts. The common case is the collector going away during weeks of
//     uptime, and for that case the row returned `ok` with the message
//     **"remote syslog/SIEM forwarding is active"**. Measured against the
//     pre-fix tree: 49 of 49 audit lines dropped, row still `ok`, still
//     "active". A health surface asserting a false statement is worse than no
//     surface, because it is the one an auditor is shown.
//
//   - Even the admin blob could not answer the question. `Drops()` is
//     CUMULATIVE with no time axis: `drops: 40213` cannot distinguish a feed
//     that is dark right now from one that healed last Tuesday. CHAOS-59
//     settled that shape for the threat feed — freshness needs a last-success
//     timestamp, staleness needs a duration.
//
// # What this file adds
//
// The same shape threatfeed_health.go, socks5_health.go and storage_health.go
// use, and deliberately no new operator vocabulary beyond one event name:
//
//   - /metrics — culvert_syslog_{up,delivered_total,drops_total,panics_total,
//     last_success_timestamp_seconds,stale_seconds,degraded,queue_depth},
//     emitted ONLY when a collector is configured.
//   - /healthz — `syslogDrops`, added only when non-zero, never failing the
//     probe (the addRequestLogHealth precedent exactly).
//   - /api/diagnostics — the existing `syslog_feed` row, extended to consult
//     live delivery instead of only init-time state.
//   - alerts — `syslog_feed_down`, fire-once per episode, recovered on
//     OBSERVED evidence (a delivered line), never on elapsed time.
//   - the process log — onset immediately, then rate-limited, then one recovery
//     line naming the suppressed count.
//
// # Deliberate decisions
//
// **Degradation is a DURATION, not a count.** A single dropped line is a
// transient: the reconnect state machine absorbs one, and a gateway under load
// can overflow the 2048-slot queue during a collector GC pause without anything
// being wrong. Paging on `drops > 0` would page on every such blip. The
// predicate is "no line has been DELIVERED for syslogDegradedAfter while lines
// were being dropped" — the CHAOS-54 rule (a duration, not a count) applied to
// a loss counter rather than an accept-error counter.
//
// **The predicate cannot fire on an idle node.** It requires drops to have
// occurred; a gateway with no traffic produces no lines, drops nothing, and is
// reported healthy, which is correct — there is no evidence either way and
// inventing a fault from silence is how a health plane loses its audience.
//
// **Recovery is on OBSERVED evidence only.** Elapsed time never clears the
// episode: a feed that stopped dropping because nothing is being logged looks
// identical to a feed that started delivering again. This is the discipline
// ca_health.go and storage_health.go both record by name. The consequence,
// stated plainly because it is the real cost: a node whose collector was fixed
// while the node was idle stays reported as degraded until it delivers one
// line. `POST /api/syslog/test` is the operator's way to produce that evidence
// on demand, and the row's OperatorAction says so.
//
// **No /readyz row and no /healthz failure.** A node whose SIEM feed is down is
// proxying perfectly: policy, category, DPI, AV, CDR and the LOCAL audit JSONL
// are all untouched. Failing readiness would eject a healthy gateway from the
// load balancer over its logging plane — converting a compliance gap into a
// traffic outage, which is the trade §19 refused for the category store, §25
// for the admin UI listener, and §27 for the threat feed. Same answer here.
//
// **UDP claims less than TCP and says so.** `udp://` is the DEFAULT when the
// operator omits a scheme. A connected UDP socket's write almost always
// succeeds regardless of whether anything is listening (an ICMP port-unreachable
// surfaces, at best, on a LATER write), so on UDP `Delivered` means "this
// kernel accepted the datagram", not "the SIEM received it". The plane
// therefore cannot detect a dark UDP collector, and every surface that reports
// a UDP feed as delivering is making that weaker claim. This is a property of
// the protocol, not a defect to fix here; it is recorded so nobody reads a
// green `culvert_syslog_up` on UDP as proof the SIEM has the events. Operators
// who need delivery evidence must use `tcp://`.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/syslog"
)

const (
	// syslogDegradedAfter is how long the feed must go without a DELIVERED
	// line, while lines are being dropped, before it counts as down.
	//
	// Five minutes, chosen against the engine's own reconnect state machine:
	// deliverLine retries at most every 5 s, so by the time this fires the
	// writer has failed roughly sixty bounded reconnect attempts. That is no
	// longer a blip, and it is short enough that an operator hears about a SIEM
	// outage inside one monitoring interval rather than at the next audit.
	syslogDegradedAfter = 5 * time.Minute

	// syslogLogInterval rate-limits the drop log line: the onset immediately,
	// then at most one line per interval, then one recovery line naming the
	// suppressed count.
	//
	// This is not cosmetic. The drop observer runs once per LOST LINE on the
	// drain goroutine, and during a collector outage that is the full
	// request-log rate — an unrated line would push the process log through
	// internal/logsink at exactly the rate the SIEM feed is failing, which is
	// the CHAOS-54 accept-loop defect (a mitigation that is itself a
	// write-amplification fault) rebuilt one subsystem over.
	syslogLogInterval = 5 * time.Minute
)

// syslogHealthRecord is the process-wide record of the SIEM feed's delivery
// health.
//
// It holds only what the engine cannot: the install-time reference (so a feed
// that has NEVER delivered has an age to measure), the fire-once alert latch,
// and the log rate gate. Counters, the last-success timestamp and the bounded
// failure reason are read live from the Writer's own Stats snapshot, so there
// is exactly one source of truth and no chance of the two drifting.
type syslogHealthRecord struct {
	mu sync.Mutex

	// configured is false until a Writer is installed. Every surface reports
	// the feature as absent then, rather than exporting a zero that is
	// indistinguishable from a broken feed — the CHAOS-54 rule.
	configured bool

	// installedAt anchors the never-delivered age measurement.
	installedAt time.Time

	// target is the operator-facing collector address of the INSTALLED
	// Writer, kept to name the transport in the UDP caveat and to compare
	// against the operator's intent. Never reaches an alert Detail.
	target string

	// intendedTarget is the collector the operator has ASKED for, recorded
	// whether or not a Writer could be installed for it (CHAOS-81 P1-F).
	//
	// Every surface in this file used to gate on `configured`, which is set
	// only once a Writer exists — so a node whose collector was unreachable at
	// boot exported NO culvert_syslog_* series at all. The documented paging
	// rule is `culvert_syslog_up == 0`, and an absent series cannot satisfy
	// it: the one node whose SIEM feed never came up was also the one node
	// monitoring could not see, while a node that connected and then died was
	// fully visible. That is the emission rule of this file (never export a
	// zero for a feature nobody asked for) applied to the wrong question —
	// "is there a Writer" instead of "did an operator ask for one".
	//
	// It duplicates the package-level syslogConfiguredAddr, deliberately: that
	// variable is a plain string read by checkSyslogFeed from handler
	// goroutines and written by the admin plane, whereas this record is read
	// from the DRAIN goroutine (syslogFeedState via noteSyslogDelivery) and so
	// must be mutex-guarded. Both are set at the same four sites. Repointing
	// checkSyslogFeed's init-time branches at this record — which would remove
	// the duplication AND that variable's own unsynchronised read/write pair —
	// is recorded as a follow-up rather than folded in here.
	intendedTarget string
	// intentAt anchors the age of an UNMET intent, which has no install and no
	// delivery to measure from.
	intentAt time.Time
	// dialVerdictBy is the instant by which the dial that is DECIDING the
	// recorded intent must have returned. While it is in the future the intent
	// is pending, not unmet.
	//
	// Both boot paths record the intent and then dial SYNCHRONOUSLY, and the
	// dial takes up to syslog.DialTimeout. The watchdog is already running by
	// then, so a tick landing inside that dial used to page `syslog_feed_down`
	// — and log that "the collector could not be connected 0s ago and nothing
	// retries" — for a collector that connects a moment later. Installing the
	// writer clears the latch but cannot retract the webhook (Codex P2, PR
	// #1494).
	//
	// It is a DEADLINE rather than a flag on purpose. A flag a caller forgets
	// to clear is a latch that makes the feed permanently unpageable — the
	// fail-OPEN failure this plane keeps recording. A deadline expires on its
	// own, so the worst a missed resolver can cost is one grace period of
	// delay, and freshness stays EVALUATED rather than latched (CHAOS-61's
	// rule, which this file applies everywhere else).
	dialVerdictBy time.Time

	// retiredDelivered/retiredDrops/retiredPanics carry the totals of every
	// Writer this process has displaced, so the exported counters are
	// PROCESS-lifetime rather than per-Writer (Codex P2, PR #1494).
	//
	// InitSyslog installs a brand-new Writer on a runtime re-point and its
	// counters start at zero — so `culvert_syslog_drops_total` DECREASED
	// without a process restart, which is the one thing a Prometheus counter
	// may not do (`rate()` reads a decrease as a counter reset and discards
	// the interval). It also erased the loss history from `/healthz` and
	// turned the `syslog_feed` row's "N dropped since startup" back to clean —
	// at exactly the moment an operator re-points the collector to REMEDIATE
	// an outage, i.e. the evidence vanishes when it is most wanted. This
	// change's own P1-F comment argued that counters must not go backwards,
	// and the re-point path was doing precisely that one function away.
	//
	// Labelling the series by target was the alternative and is rejected: the
	// label value would be an operator-supplied address, which is the
	// unbounded-label-set defect this sweep records elsewhere (WK-12/RS-5).
	//
	// The fold is taken in TWO parts, and the second part is not optional.
	// This note used to record the gap as a bounded residual — "a displaced
	// Writer is closed ASYNCHRONOUSLY, so anything it records after this
	// snapshot is not carried … it can only UNDER-count at a generation
	// boundary". Measuring it instead of reasoning about it showed the
	// estimate was wrong by up to the whole history: against the real disable
	// path with a dead collector, of 2000 events the Writer counted all 2000
	// and the exported total was short by between 32 and 1999 — one trial
	// reported ZERO drops for a feed that had just lost everything, because
	// the drain had barely started flushing when the fold ran. That is the
	// loss-history erasure this very field was added to prevent, re-entering
	// from the WRITE side.
	//
	// So a Writer that is not yet SEALED when it is displaced is tracked in
	// `retiring`, and its delta is folded on every read until its drain has
	// exited. Sealing publishes the Writer's cumulative snapshot, and the
	// settle that observes it folds THAT and untracks the Writer; anything
	// the Writer records afterwards is charged to LateDrops by the engine
	// instead, so each loss lands in exactly one of the two.
	retiredDelivered uint64
	retiredDrops     uint64
	retiredPanics    uint64
	// retiring holds displaced Writers whose drains had not finished when
	// their totals were first folded. See retiredDrops and
	// settleRetiredSyslogWritersLocked.
	retiring []retiringSyslogWriter
	// writer is the Writer this record describes. Publication of the active
	// writer and installation of this record are one serialized transition
	// (syslogPublishMu), so writer == syslogHandle() whenever neither is
	// mid-update.
	writer *syslogWriter

	// gen is a monotonic identity for the DEGRADED VERDICT this record can
	// carry, bumped by every transition that INVALIDATES such a verdict: an
	// install, a disable, a test reset — and a delivery that ENDS the episode.
	// A snapshot captures it and the commit half compares it, which is the
	// direct statement of "the thing I described is still true to describe".
	//
	// The recovery case was missing and it was the worst of the four, because
	// its failure is SILENCE rather than noise. noteSyslogDeliveryRecovered
	// clears `alerted` without replacing anything the record describes, so a
	// generation keyed on "the record was replaced" accepted a snapshot taken
	// moments before it: the commit paged a feed that had just recovered AND
	// re-set the latch. The delivery observer is edge-triggered — it fires on
	// a drop and once on the recovery edge, never on an ordinary success — so
	// with the episode already over nothing clears that latch again, and the
	// NEXT genuine outage reaches `alertNow = !alerted` as false and pages
	// nobody (Codex P2, PR #1494; reproduced in all three steps).
	//
	// So the generation is defined by what it PROTECTS, not by what changed:
	// the staleness check is its only consumer, and every transition that can
	// falsify a degraded snapshot has to move it.
	//
	// It replaces a pointer comparison against `writer`, which answered the
	// same question everywhere EXCEPT the one case that matters most: a boot
	// dial that failed leaves `writer == nil`, and `noteSyslogForwardingDisabled`
	// also sets `writer = nil`, so `syslogHealth.writer != snap.writer` is
	// `nil != nil` — false. A snapshot taken while a collector was configured
	// and unreachable therefore committed into the record of a feed the
	// operator had just TURNED OFF: it fired `syslog_feed_down` for a disabled
	// feature and, worse, set `alerted` on the fresh record, so the next time
	// forwarding is enabled its first real outage is silent (Codex P2,
	// PR #1494). That is exactly the P1-G defect the pointer check was added
	// to close, surviving in the one shape a pointer cannot distinguish.
	//
	// A counter is not a proxy for the claim the way the pointer was — it IS
	// "the record changed" — and it subsumes the pointer check rather than
	// sitting beside it, so there is no second predicate to drift.
	//
	// noteSyslogIntent deliberately does NOT bump it: recording an intent
	// changes what the operator ASKED for, and a pending unmet-degraded
	// verdict stays TRUE across it — which is the test, now that the rule is
	// "does this falsify a degraded snapshot" rather than "did the record
	// change". Suppressing there would only delay a legitimate page to the
	// next 30 s watchdog tick.
	gen uint64

	alerted    bool
	logAt      time.Time
	suppressed int64
}

var syslogHealth syslogHealthRecord

// syslogHealthNow is the clock seam. Tests drive degradation deterministically
// instead of sleeping past a five-minute threshold.
//
// Held atomically rather than as a plain var for the same reason as the
// engine's: syslogFeedState is reached from the DRAIN GOROUTINE (via
// noteSyslogDelivery) as well as from HTTP handler goroutines, so a test
// replacing a bare function value races the delivery path — which the
// concurrent-repoint gate catches under -race. Production never writes it and
// pays one atomic load.
var syslogNowFn atomic.Pointer[func() time.Time]

func syslogHealthNow() time.Time {
	if p := syslogNowFn.Load(); p != nil {
		return (*p)()
	}
	return time.Now()
}

// setSyslogHealthNowForTest replaces the clock seam. Test-only.
func setSyslogHealthNowForTest(fn func() time.Time) {
	if fn == nil {
		syslogNowFn.Store(nil)
		return
	}
	syslogNowFn.Store(&fn)
}

// fireSyslogFeedDownAlert delivers the `syslog_feed_down` alert.
//
// Package-level seam so tests observe transitions synchronously rather than
// racing the process-global alerts sink (the -count/-shuffle determinism class
// the CI gate catches). HasSubscriber-gated for the reason documented on
// fireStorageWriteAlert: with no webhook configured — the default posture, and
// the state of every test binary — this must not spawn a goroutine at all.
//
// The Detail carries the engine's BOUNDED reason class, never the collector
// address or a transport error: Dispatch dedups on event+Detail, and a dial
// error embeds the ephemeral local port, so a per-failure-unique Detail would
// defeat the dedup window by construction and evict real threat alerts from the
// 500-entry retry queue (WK-12/RS-5).
var fireSyslogFeedDownAlert = func(detail string) {
	if !alertStore().HasSubscriber("syslog_feed_down") {
		return
	}
	go fireAlert("syslog_feed_down", AlertPayload{
		Detail: detail,
		Source: "syslog",
	})
}

// noteSyslogWriterInstalled records a freshly installed Writer and arms the
// delivery observer on it. Called from InitSyslog, so it covers the startup
// path, the persisted-settings path and the live admin re-point identically.
//
// The episode state is reset: a new collector is a new question, and carrying
// the previous target's alert latch forward would suppress the first page for
// the new one.
func noteSyslogWriterInstalled(sw *syslogWriter, target string) {
	if sw == nil {
		return
	}
	syslogHealth.mu.Lock()
	if syslogHealth.writer != sw {
		retireSyslogWriterLocked(syslogHealth.writer)
	}
	syslogHealth.configured = true
	syslogHealth.installedAt = syslogHealthNow()
	syslogHealth.target = target
	syslogHealth.writer = sw
	syslogHealth.gen++
	// The dial returned, successfully: whatever grace was open belongs to a
	// question this install has just answered.
	//
	// HYGIENE, not a fix for an observable defect, and worth saying so rather
	// than leaving a reader to assume otherwise: the block below forces
	// intendedTarget == target, so after ANY install syslogIntentUnmet
	// short-circuits before it ever consults this deadline. Removing this line
	// changes no surface today (measured by mutation). It is kept so a stale
	// deadline cannot survive into a state where the predicate's order makes
	// it matter again.
	syslogHealth.dialVerdictBy = time.Time{}
	// An installed Writer IS a satisfied intent, whatever was recorded before.
	// Without this the admin re-point path — which never calls
	// noteSyslogIntent, because it refuses a failed dial with a 400 — would
	// leave the PREVIOUS target recorded as the intent and report the new,
	// working collector as unmet.
	if syslogHealth.intendedTarget != target {
		syslogHealth.intendedTarget = target
		syslogHealth.intentAt = syslogHealth.installedAt
	}
	syslogHealth.alerted = false
	syslogHealth.logAt = time.Time{}
	syslogHealth.suppressed = 0
	syslogHealth.mu.Unlock()
	// A Writer exists again: events are no longer skipped for want of one.
	syslogIntentArmedWithoutWriter.Store(false)

	sw.SetDeliveryObserver(noteSyslogDelivery)
}

// retiringSyslogWriter is a displaced Writer whose totals have been folded
// into the process-lifetime accumulators but whose drain had not finished, so
// its counters can still move. `folded` is how much of it has been taken.
type retiringSyslogWriter struct {
	w      *syslogWriter
	folded syslogStats
}

// maxRetiringSyslogWriters bounds the tracking list. Retires are admin-rate
// and every read settles the list, so in practice it holds at most one entry;
// the cap exists so a pathological burst of re-points against a wedged
// collector cannot grow it without limit. Every retire settles the list
// first, so an evicted entry has just had its delta folded and loses only
// what it records after that — i.e. overflow degrades to exactly the pre-fix
// behaviour for that one Writer, never to a wrong number.
const maxRetiringSyslogWriters = 64

// retireSyslogWriterLocked folds a Writer's counters into the process-lifetime
// totals, and keeps tracking it until its drain has exited. Caller holds
// syslogHealth.mu.
//
// Stats() and Sealed() are lock-free reads of atomics, so calling them under
// this mutex adds no lock-order hazard: neither touches the Writer's own
// locks, and nothing reachable from here takes sendMu.
func retireSyslogWriterLocked(old *syslogWriter) {
	if old == nil {
		return
	}
	settleRetiredSyslogWritersLocked()
	// Mark BEFORE anything closes it: a loss landing after the seal but
	// before the mark is in neither the fold nor the late counter.
	old.MarkRetired()
	// ONE read, in the order that makes the pair safe without a lock. The
	// FinalStats-then-Stats pair this replaces could seal in between, folding
	// a live value that already included a loss charged to lateDrops and that
	// the next settle's smaller sealed snapshot would then reverse.
	//
	// It must stay lock-free: we hold syslogHealth.mu here, and the engine's
	// own drop path takes that mutex from under sendMu.RLock, so a lock in
	// CumulativeStats closes a three-way cycle. See CumulativeStats.
	st, sealed := old.CumulativeStats()
	syslogHealth.retiredDelivered += st.Delivered
	syslogHealth.retiredDrops += st.Drops
	syslogHealth.retiredPanics += st.Panics
	if sealed {
		return
	}
	if len(syslogHealth.retiring) >= maxRetiringSyslogWriters {
		syslogHealth.retiring = syslogHealth.retiring[1:]
	}
	syslogHealth.retiring = append(syslogHealth.retiring, retiringSyslogWriter{w: old, folded: st})
}

// settleRetiredSyslogWritersLocked folds what each tracked Writer has recorded
// since its last fold, and stops tracking the ones whose drains have exited.
// Caller holds syslogHealth.mu.
//
// It must run before any read of the retired totals, which is why there is
// exactly one such read (syslogFeedState) and it calls this first.
//
// The deltas are non-negative, and that rests on CumulativeStats rather than
// on a Writer's counters being monotonic. They are monotonic, but there are
// TWO cumulative values per Writer — the live counters and the sealed finals —
// and the live ones keep moving after the seal. Reading the pair with
// FinalStats-then-Stats could therefore fold a post-seal live value and have
// the next settle reverse it with the smaller sealed snapshot, making
// `culvert_syslog_drops_total` DECREASE. CumulativeStats reads the live value
// BEFORE the seal, which is what makes an unsealed answer provably no larger
// than the finals that follow, so a folded value is never succeeded by a
// smaller one (Codex P2, PR #1494).
func settleRetiredSyslogWritersLocked() {
	if len(syslogHealth.retiring) == 0 {
		return
	}
	// Indexed, not ranged by value: retiringSyslogWriter embeds a Stats and is
	// 144 bytes (the rangeValCopy convention).
	kept := 0
	for i := range syslogHealth.retiring {
		r := &syslogHealth.retiring[i]
		// The sealed snapshot, not the live counters: a stale handle can keep
		// recording losses on a sealed Writer, and every one of those is
		// already charged to LateDrops. Folding the live value here would
		// take them a second time and make the compliance-loss series
		// OVERSTATE, which is a false alarm on the one number an operator
		// pages from.
		cur, sealed := r.w.CumulativeStats()
		syslogHealth.retiredDelivered += cur.Delivered - r.folded.Delivered
		syslogHealth.retiredDrops += cur.Drops - r.folded.Drops
		syslogHealth.retiredPanics += cur.Panics - r.folded.Panics
		if sealed {
			continue
		}
		r.folded = cur
		if kept != i {
			syslogHealth.retiring[kept] = *r
		}
		kept++
	}
	syslogHealth.retiring = syslogHealth.retiring[:kept]
}

// syslogSkippedNoWriter counts events that reached the audit/request fan-out
// while an operator-configured collector had NO Writer at all — the boot dial
// failed, or forwarding was armed and never came up.
//
// Without it the compliance-loss series this file exists to publish reads ZERO
// throughout the worst outage it can report. P1-F made that state visible
// (`culvert_syslog_up 0`, a degraded row), but every event lost to it was
// skipped at `if sw := syslogHandle(); sw != nil` in store.go and charged to
// nothing: `culvert_syslog_drops_total` stayed 0, `/healthz` carried no
// `syslogDrops`, and an operator asking "how much did I lose?" was answered
// "nothing" while the answer was "everything" (Codex P2, PR #1494).
//
// A Writer's own counters cannot cover this: the loss happens because there is
// no Writer. It is therefore folded into the process-lifetime total, which is
// the one series that means "events that did not reach the SIEM".
var syslogSkippedNoWriter atomic.Uint64

// syslogIntentArmedWithoutWriter gates that counting. It is armed ONLY while an
// operator has asked for a collector and none is installed.
//
// The gate is not an optimisation, it is the same emission rule the metrics
// plane applies: a node that was never asked to forward anywhere is not losing
// anything by not forwarding, and counting there would accrue a large,
// permanent, meaningless "loss" on every appliance that does not use the
// feature. It also keeps the request path to one relaxed atomic load on the
// no-collector branch, which is the common case.
var syslogIntentArmedWithoutWriter atomic.Bool

// syslogSkipArmed samples whether a configured collector is currently unmet.
//
// The fan-outs must take this sample BEFORE they look for a Writer, and hand
// it to noteSyslogEventSkipped. Re-reading the flag at charge time loses the
// event: a goroutine can observe no Writer, be descheduled, and resume after a
// successful install has cleared the flag — its event reached no collector,
// but the fresh read says "not armed" and the loss is erased from
// culvert_syslog_drops_total and /healthz (Codex P2, PR #1494). Sampling first
// orders the two reads so that "there was a configured collector" is always
// observed no later than "there was no Writer", which is the pair the charge
// is a statement about.
func syslogSkipArmed() bool { return syslogIntentArmedWithoutWriter.Load() }

// noteSyslogEventSkipped charges one event that found no Writer to forward it.
// Called from the audit and request fan-outs in store.go with the arming state
// THEY observed (see syslogSkipArmed); a no-op unless a configured collector
// was unmet at that moment.
func noteSyslogEventSkipped(armed bool) {
	if armed {
		syslogSkippedNoWriter.Add(1)
	}
}

// noteSyslogIntent records that an operator has asked for a collector, BEFORE
// the dial that may or may not produce a Writer for it (CHAOS-81 P1-F).
//
// Called from the two startup paths that tolerate a failed connect — the
// YAML/flag slice and the persisted-admin-settings apply. The live admin
// re-point does not need it: it refuses a failed dial with a 400 and leaves
// the previous target in force, so intent there only ever moves on success.
//
// A repeat of the same target does not re-anchor intentAt: re-applying the
// same unreachable collector on the next boot is the same unmet intent, and
// restarting the clock would make an outage look newer than it is.
//
// It also opens the PENDING-DIAL grace, because both callers dial immediately
// and synchronously: until that dial returns there is no verdict to report,
// and reporting one anyway paged an outage for a collector that connected a
// moment later (see dialVerdictBy). The grace is a deadline derived from the
// engine's own dial budget, so a caller that never reports back costs at most
// one grace period of delay rather than a permanent unpageable feed.
//
// It does NOT re-anchor intentAt, and that interacts with the grace exactly as
// it should: re-applying the same unreachable target on the next boot keeps the
// outage's age while still allowing the fresh dial to decide it.
func noteSyslogIntent(target string) {
	if target == "" {
		return
	}
	now := syslogHealthNow()
	syslogHealth.mu.Lock()
	if syslogHealth.intendedTarget != target {
		syslogHealth.intendedTarget = target
		syslogHealth.intentAt = now
	}
	syslogHealth.dialVerdictBy = now.Add(syslogDialVerdictGrace)
	unmet := syslogHealth.writer == nil
	syslogHealth.mu.Unlock()
	syslogIntentArmedWithoutWriter.Store(unmet)
}

// noteSyslogDialResolved closes the pending-dial grace: the dial that
// noteSyslogIntent opened has returned without producing a Writer, so the
// intent is unmet NOW and every surface may say so.
//
// Correctness does not depend on it being called — the grace expires on its
// own — but promptness does: without it a boot dial that fails keeps the read
// surfaces (/healthz, GET /api/syslog, the contract row) reporting a
// not-yet-degraded feed for the rest of the grace, which is exactly when an
// operator looks. A successful dial needs no call: installing the Writer
// resolves the intent and clears the deadline itself.
func noteSyslogDialResolved() {
	syslogHealth.mu.Lock()
	syslogHealth.dialVerdictBy = time.Time{}
	syslogHealth.mu.Unlock()
}

// noteSyslogForwardingDisabled records that the operator turned forwarding off,
// so every surface reports the feature as ABSENT again rather than exporting
// stale zeros.
//
// Without it, disabling syslog cleared the writer handle but left the plane
// reporting `configured`, so a switched-off feed kept exporting
// `culvert_syslog_up 1` and a clean `syslog_feed` row forever — a green signal
// for a feature that is not running, which is the same class of false
// statement this whole file exists to remove, just in the other direction.
func noteSyslogForwardingDisabled() {
	syslogHealth.mu.Lock()
	// The operator withdrew the intent, so there is no dial left to wait for.
	syslogHealth.dialVerdictBy = time.Time{}
	retireSyslogWriterLocked(syslogHealth.writer)
	syslogHealth.configured = false
	syslogHealth.installedAt = time.Time{}
	syslogHealth.target = ""
	syslogHealth.intendedTarget = ""
	syslogHealth.intentAt = time.Time{}

	syslogHealth.writer = nil
	syslogHealth.gen++
	syslogHealth.alerted = false
	syslogHealth.logAt = time.Time{}
	syslogHealth.suppressed = 0
	syslogHealth.mu.Unlock()
	// The intent is gone, so nothing is left to be UNMET: a skipped event is
	// now the absence of a feature, not a loss. Without this an operator who
	// disables a collector that never connected keeps accruing "SIEM losses"
	// on every audit and request event for the life of the process — the
	// disable's own audit event first — and they surface the moment
	// forwarding is switched back on (Codex P2, PR #1494).
	syslogIntentArmedWithoutWriter.Store(false)
}

// syslogEvalInFlight collapses concurrent degradation evaluations to ONE.
//
// It is a claim, not a lock: a caller that loses the race does NOT wait for
// the winner, it returns having done nothing. That is safe because noteDrop
// has ALREADY recorded everything durable about the loss (the counter, the
// timestamp and the reason, all atomics) before it notifies. The evaluation
// is a pure READER asking "should I page now?", and the answer is a function
// of that recorded state plus the clock — so skipping a read loses nothing,
// and two independent drivers ask again regardless: every later drop, and
// the 30s watchdog. This is the same "freshness is EVALUATED, never latched"
// property the rest of this plane rests on, used here to make the read
// droppable.
var syslogEvalInFlight atomic.Bool

// noteSyslogDelivery is the delivery observer: called once per DROPPED line,
// and once when a delivery ends a failure episode.
//
// It must never call back into the Writer. It reads Stats (a lock-free atomic
// snapshot) and nothing else on that object.
//
// It does NOT run only on the drain goroutine, and the comment here said for
// several rounds that it did. A queue-full drop is charged by tryEnqueue on
// the CALLER's goroutine — an audit or request-log fan-out, i.e. a PROXY
// REQUEST goroutine — so during a sustained SIEM outage this observer is
// reached at the full request rate. Unguarded it then ran the entire
// health-plane snapshot inline: syslogFeedState takes the process-wide
// syslogHealth.mu, settles retired writers under it, and commitSyslogDegradation
// takes it a SECOND time, all while the caller still holds sendMu.RLock.
// Measured on a 4-core Xeon (medians of n=5), that made one drop cost 149 ns/op
// at GOMAXPROCS=1 and 268 ns/op at 4 — four cores delivering 0.56x the
// throughput of one, the throughput-ceiling shape internal/connlimit,
// internal/threatfeed and the IP filter each record. So precisely during the overload the whole asynchronous
// design exists to absorb ("a slow SIEM must cost drops, not proxy latency"),
// proxy requests serialized in the health plane instead of recording an atomic
// drop and moving on — and it was self-reinforcing, because the same cost on
// the drain goroutine slows the drain, which fills the queue, which puts more
// request goroutines on this path (Codex P2, PR #1494).
//
// A sequential caller is unaffected: the previous call released the claim, so
// it still evaluates exactly as before and every existing gate holds. Only
// CONCURRENT drops collapse, and they are asking a question whose answer
// cannot differ between them — degradation needs a non-zero consecutive-failure
// count (which the first drop already established) and an age threshold (a
// property of the clock, identical for both).
//
// The release is DEFERRED, not trailing: notifyDelivery contains a panicking
// observer, so a trailing Store would leave the claim held forever and the
// feed could never page again.
//
// The WATCHDOG's own call to evaluateSyslogDegradation is deliberately NOT
// claimed. It is the driver that exists so a node which went quiet mid-outage
// still pages, it runs once per 30s on one goroutine, and letting a burst of
// drops starve it would defeat the one thing it is for. The claim is about
// the request path, not about the evaluation.
func noteSyslogDelivery(delivered bool) {
	if delivered {
		noteSyslogDeliveryRecovered()
		return
	}
	if !syslogEvalInFlight.CompareAndSwap(false, true) {
		return
	}
	defer syslogEvalInFlight.Store(false)
	evaluateSyslogDegradation()
}

// evaluateSyslogDegradation fires the alert and the rate-limited log at most
// once per episode. Called from the drop observer (immediate on a busy node)
// and from the watchdog (so a node that went quiet mid-outage still pages).
func evaluateSyslogDegradation() {
	commitSyslogDegradation(syslogFeedState())
}

// commitSyslogDegradation is the commit half, split out so the stale-snapshot
// interleaving can be driven deterministically instead of raced: the window it
// closes is real but cannot be scheduled from a test through the public entry
// point.
func commitSyslogDegradation(snap syslogFeedSnapshot) {
	if !snap.Degraded {
		return
	}

	// CHAOS-118: the latch transition is a SCOPED critical section whose
	// release is deferred, not a Lock with a trailing Unlock. The watchdog
	// round that reaches here is now panic-guarded (runGuarded), and a guard
	// over a trailing Unlock is strictly worse than the crash it replaces: the
	// panic would be contained into a permanently held `syslogHealth.mu`,
	// which the drop observer on the LOGGING path, `/healthz` and every
	// diagnostics surface all take — no crash, no restart, no alert, and no
	// recovery path. The lock must therefore survive a panic anywhere in the
	// section, including syslogHealthNow (an injected clock in tests).
	//
	// The scope is a closure rather than a function-level defer BECAUSE the
	// work below it must NOT hold the lock: it formats operator prose and
	// calls Dispatch, which reaches a webhook. Promoting this to a
	// function-level defer would hold the health lock across that I/O and
	// invert the CHAOS-50 rule against holding one subsystem's lock into
	// another's call. The released-before-alert boundary is unchanged.
	shouldLog, alertNow, current := func() (shouldLog, alertNow, current bool) {
		syslogHealth.mu.Lock()
		defer syslogHealth.mu.Unlock()
		// The record may have been REPLACED since this snapshot was taken — an
		// admin re-point (noteSyslogWriterInstalled) or a disable
		// (noteSyslogForwardingDisabled), both of which reset the latch.
		// Committing here would page about the old feed and, worse, leave the NEW
		// record latched — silencing its first real outage. The replacement's own
		// evaluation reports it.
		//
		// Compared by GENERATION, not by writer pointer: a boot dial that failed
		// and a disabled feed both leave `writer == nil`, so the pointer form was
		// blind to precisely the transition an operator makes to REMEDIATE an
		// unreachable collector (Codex P2, PR #1494) — see syslogHealthRecord.gen.
		if syslogHealth.gen != snap.gen {
			return false, false, false
		}
		now := syslogHealthNow()
		shouldLog = syslogHealth.logAt.IsZero() || now.Sub(syslogHealth.logAt) >= syslogLogInterval
		if shouldLog {
			syslogHealth.logAt = now
		} else {
			syslogHealth.suppressed++
		}
		alertNow = !syslogHealth.alerted
		syslogHealth.alerted = true
		return shouldLog, alertNow, true
	}()
	if !current {
		return
	}

	// An UNMET intent gets its own sentence. The general one dates the outage
	// from the last delivery and names a drop count; with no Writer there has
	// never been a delivery and there are no drops to name, so it would read
	// "delivered nothing for 5m (0 events dropped, reason: unknown)" and send
	// an operator looking for a collector that is discarding events, when the
	// remedy is that no connection was ever made. The Detail stays BOUNDED —
	// two fixed sentences, an age and a count — so Dispatch's event+Detail
	// dedup still collapses repeats.
	logLine := fmt.Sprintf("WARN syslog: SIEM feed not delivering — no line has reached the collector for %s (%d lines dropped, last failure %q); audit and request events are NOT reaching the SIEM",
		snap.Age.Round(time.Second), snap.Drops, sanitizeLog(snap.Reason))
	detail := fmt.Sprintf(
		"the remote syslog/SIEM feed has delivered nothing for %s (%d events dropped, reason: %s); audit and request events are not reaching the collector while the node keeps proxying normally",
		snap.Age.Round(time.Second), snap.Drops, reasonOrUnknown(snap.Reason))
	if snap.IntentUnmet {
		// TWO shapes reach here and they need different sentences, because the
		// second one makes the first's wording FALSE.
		//
		//   - no Writer at all: nothing was ever connected, nothing is serving.
		//   - a Writer serving a SUPERSEDED target: a connection WAS
		//     established and something IS serving — the previous collector —
		//     so "no connection was ever established" is a false statement on
		//     an operator surface, in the alert this sweep added, and it sends
		//     them to debug a dial that succeeded (Codex P2, PR #1494).
		//
		// The branch asks the question the sentence makes a claim about —
		// IS A WRITER SERVING — and reads it off `snap.writer`, the field
		// this function already trusts for the P1-G staleness check above.
		//
		// `snap.Configured` is equivalent TODAY (the record sets `configured`
		// and `writer` together, in one critical section, at every install
		// and every clear) and was the first shape of this fix. It is a PROXY
		// for the claim rather than the claim, and this repo has already made
		// the move that would break it: CHAOS-66 records `configured` for
		// SOCKS5 BEFORE the first bind attempt, deliberately, so a listener
		// that has never come up is not reported as "not configured". Adopt
		// that here and the superseded-target sentence — "events are still
		// being delivered to the PREVIOUS target" — fires for a feed that
		// never connected: the exact false statement this branch was added to
		// remove, arriving from the other side. `syslogRecordWriterPairing`
		// walls the invariant separately, because `Configured` also means
		// "a writer exists" to the metrics plane and `/healthz`.
		//
		// Neither sentence names an address: Detail is the alert dedup key and
		// an operator-supplied target there is the WK-12/RS-5 unbounded-key
		// defect.
		//
		// The superseded-target case is deliberately NOT counted as drops.
		// Those events reached a collector; `culvert_syslog_drops_total` means
		// "did not reach the SIEM", and widening it to "did not reach the
		// CURRENTLY INTENDED SIEM" would conflate delivery-elsewhere with
		// destruction on the one series that measures compliance loss.
		if snap.writer != nil {
			logLine = fmt.Sprintf("WARN syslog: SIEM forwarding is serving a SUPERSEDED target — the collector configured %s ago could not be connected (the connection is retried automatically), so audit and request events are still going to the PREVIOUS collector, not the configured one",
				snap.Age.Round(time.Second))
			detail = fmt.Sprintf(
				"remote syslog/SIEM forwarding could not connect to the configured collector (%s ago) and is retrying automatically; events are still being delivered to the PREVIOUS target, so they are reaching a collector but not the one now configured",
				snap.Age.Round(time.Second))
		} else {
			logLine = fmt.Sprintf("WARN syslog: SIEM forwarding is configured but NOTHING is serving it — the collector could not be connected %s ago (the connection is retried automatically); audit and request events are NOT reaching the SIEM",
				snap.Age.Round(time.Second))
			detail = fmt.Sprintf(
				"remote syslog/SIEM forwarding is configured but no connection was ever established (%s ago); the node is retrying automatically, and audit and request events are not reaching the collector while it keeps proxying normally",
				snap.Age.Round(time.Second))
		}
	}

	if shouldLog && logger != nil {
		logger.Print(logLine)
	}
	if alertNow {
		fireSyslogFeedDownAlert(detail)
	}
}

// syslogDialVerdictGrace is how long a recorded intent may stay PENDING while
// the synchronous dial that decides it is in flight.
//
// Derived from the engine's own dial budget rather than chosen: syslog.NewWriter
// blocks on exactly one thing, the connect, and syslog.DialTimeout bounds it.
// The extra second covers the hostname lookup and scheduling around it. One
// fact, one source — TestChaos81_DialGraceIsDerivedFromTheEngineBudget pins
// the derivation so an engine change cannot silently leave a window open.
//
// It is deliberately far BELOW the watchdog's 30s tick, so suppressing a
// verdict for the duration of a dial never postpones a real page by a tick.
const syslogDialVerdictGrace = syslog.DialTimeout + time.Second

// syslogIntentUnmet reports whether an operator-configured collector is not
// the one being served: either nothing is serving at all, or what is serving
// is a target the operator has since moved on from.
//
// It is the ONE definition, shared by the snapshot and by the recovery path.
// Writing it twice is how the two came to disagree about whether a superseded
// writer's delivery ends an unmet intent's outage — two answers to one
// question, which this sweep records as the defect elsewhere. The pending-dial
// grace is folded in HERE for the same reason: spelling the conjunction at
// each consumer is how one answer becomes two.
//
// A VERDICT IN FLIGHT IS NOT A VERDICT. While `verdictBy` is in the future a
// dial recorded by noteSyslogIntent is still deciding this intent, so it is
// pending rather than unmet — see the dialVerdictBy field comment for the
// false page that cost.
func syslogIntentUnmet(described *syslogWriter, target, intended string, verdictBy, now time.Time) bool {
	if intended == "" {
		return false
	}
	if described != nil && target == intended {
		return false
	}
	return !now.Before(verdictBy)
}

// syslogIntentUnmetLocked is syslogIntentUnmet over the live record. Caller
// holds syslogHealth.mu.
func syslogIntentUnmetLocked() bool {
	return syslogIntentUnmet(syslogHealth.writer, syslogHealth.target, syslogHealth.intendedTarget,
		syslogHealth.dialVerdictBy, syslogHealthNow())
}

// noteSyslogDeliveryRecovered clears the episode on OBSERVED evidence — one
// line that actually reached the collector.
//
// Elapsed time never clears it, for the reason recorded in this file's header
// and by ca_health.go before it.
func noteSyslogDeliveryRecovered() {
	syslogHealth.mu.Lock()
	// A delivery by the writer we are SERVING is not evidence that the
	// collector the operator ASKED for is reachable. When a boot connects
	// target A and then fails to connect the persisted target B, A keeps its
	// delivery observer, so one of A's own transient episodes ending reached
	// here and cleared B's fire-once latch and logged that the feed was
	// delivering again — both false for B, and the watchdog then re-fired the
	// DOWN alert on its next tick, so the operator got a page every half
	// minute for as long as the mixed state lasted (Codex P2, PR #1494).
	//
	// The latch is not stranded by this: every transition that RESOLVES the
	// intent — an install that meets it, or a disable that withdraws it —
	// clears `alerted` itself.
	if syslogIntentUnmetLocked() {
		syslogHealth.mu.Unlock()
		return
	}
	wasAlerted := syslogHealth.alerted
	suppressed := syslogHealth.suppressed
	syslogHealth.alerted = false
	syslogHealth.logAt = time.Time{}
	syslogHealth.suppressed = 0
	// The episode is over, so every degraded snapshot taken before this
	// instant is now false. Advancing the generation is what makes the commit
	// half reject them; without it a watchdog snapshot caught moments ago
	// pages a recovered feed and re-latches it, and because this observer is
	// edge-triggered nothing clears that latch again — the next real outage
	// is silent (Codex P2, PR #1494). See syslogHealthRecord.gen.
	syslogHealth.gen++
	syslogHealth.mu.Unlock()

	if wasAlerted && logger != nil {
		logger.Printf("syslog: SIEM feed delivering again (%d suppressed drop log lines during the episode); events dropped while it was down are NOT replayed",
			suppressed)
	}
}

// syslogWatchdogInterval is how often the degradation transition is
// re-evaluated independently of traffic.
//
// It exists because THE OBSERVER IS DRIVEN BY DROPS, and drops are driven by
// traffic, which stops. A collector that dies, takes a couple of minutes of
// losses and then goes quiet (overnight, or a drained node) crosses the
// five-minute threshold with nothing left to call the evaluator: the metrics
// and the diagnostics row compute the truth on READ, but the `syslog_feed_down`
// alert and the warning log — the surfaces an operator is actually paged by —
// would never fire (Codex P1, PR #1494).
//
// This is the same answer CHAOS-23 reached for the release catalog: when the
// normal driver is not running, a standalone detection-only watchdog ticks at
// the same cadence so the state stays live. Thirty seconds is a tenth of the
// degradation window, so the alert lands within 10% of the threshold; the tick
// itself is one snapshot of atomics and a comparison.
const syslogWatchdogInterval = 30 * time.Second

// crashComponentSyslogHealth names the syslog/SIEM feed health watchdog in the
// crash plane (culvert_crash_records_total{component="syslog_health"}), so an
// operator can tell which background round failed.
const crashComponentSyslogHealth = "syslog_health"

// startSyslogHealthWatchdog re-evaluates the degradation transition on a timer.
// Started from the background-services slice, parented to the lifecycle ctx.
//
// Detection only: it fires the alert and the rate-limited log the drop observer
// would have fired, and touches nothing else. It no-ops entirely when no
// collector is configured, so a node that forwards nowhere pays one comparison
// per tick.
func startSyslogHealthWatchdog(ctx context.Context) {
	t := time.NewTicker(syslogWatchdogInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// CHAOS-118: per-ROUND guard, never per-goroutine. Go terminates
			// the process on an unrecovered panic in ANY goroutine and this
			// loop is `go`-detached from the background-services slice, so a
			// fault in one evaluation of a DETECTION-ONLY SIEM health check
			// was a total outage of the gateway it reports on — every
			// in-flight tunnel dropped. Keep-going is the safe answer here:
			// the round owns no lease and no durable queue, so a transient
			// fault costs one interval and self-heals on the next tick.
			runGuarded(crashComponentSyslogHealth, evaluateSyslogDegradation)
		}
	}
}

// syslogFeedSnapshot is the derived view every surface reads.
type syslogFeedSnapshot struct {
	// Configured is true once a Writer has been installed. Distinct from
	// Intended, which is true from the moment an operator asks for a
	// collector — including when the dial that would have produced the Writer
	// failed.
	Configured bool
	// Intended is true when an operator has configured a collector, whether or
	// not a Writer exists to serve it. It is what every EXPORT gates on: the
	// question monitoring asks is "was this feature asked for", not "did it
	// come up".
	Intended bool
	// IntentUnmet is true when a collector is configured and nothing is
	// serving it — either no Writer at all (the boot dial failed), or a Writer
	// still pointing at a PREVIOUS target because a later re-point failed.
	// A failed boot dial is retried in the background (syslog_intent_retry.go),
	// but there is no Writer whose transient could be waited out meanwhile: it
	// is reported as degraded immediately rather than after the window,
	// which is also what the `syslog_feed` contract row has always done for
	// the same condition.
	IntentUnmet bool
	// NeverDelivered is true when this Writer has never got a line out.
	NeverDelivered bool
	// Degraded is the paging predicate: lines are being lost AND nothing has
	// been delivered for syslogDegradedAfter.
	Degraded bool
	// Age is the time since the last delivered line, or since the Writer was
	// installed when nothing has ever been delivered.
	Age         time.Duration
	LastSuccess time.Time
	// Delivered/Drops/Panics are PROCESS-lifetime totals: the live Writer's
	// counters plus every displaced Writer's final ones. They must be
	// monotonic across a runtime re-point, which installs a fresh Writer whose
	// own counters start at zero — see retiredDrops on the health record.
	// Everything else in this snapshot describes the CURRENT Writer only
	// (NeverDelivered, ConsecutiveFailures, LastSuccess, FailingFor), because
	// those are statements about the episode in progress, not about history.
	Delivered uint64
	Drops     uint64
	Panics    uint64
	// WriterDrops is the CURRENT Writer's own drop count. Any sentence that
	// makes a claim about THIS target uses it; Drops (process-lifetime) is for
	// "in total since startup". Blaming a freshly re-pointed collector for the
	// losses of the one it replaced is the same false statement this file
	// exists to remove, arriving through the counter that fixed a different
	// one.
	WriterDrops uint64
	// ConsecutiveFailures is the count of losses since the last delivered
	// event — zero means the last thing this writer did was succeed.
	ConsecutiveFailures uint64
	Reason              string
	QueueDepth          int
	QueueCap            int
	// FailingFor is how long the CURRENT unresolved failure episode has
	// lasted (zero when ConsecutiveFailures is 0).
	FailingFor time.Duration
	// UDP records that this feed cannot prove delivery; see the header.
	UDP bool
	// Target is the collector actually being SERVED — the address of the
	// installed Writer — and "" when none is. IntendedTarget is the one the
	// operator asked for.
	//
	// Both are exposed so a reader can describe the two generations
	// SEPARATELY instead of pairing one of them with a verdict about the
	// other. GET /api/syslog used to read the serving address from
	// syslogConfiguredSnapshot (a different lock, therefore a different
	// generation) and the verdict from here, so a failed boot dial answered
	// `addr:""` beside `degraded:true` — which the legacy panel reads as "not
	// configured", clearing the operator's address out of the form and HIDING
	// the loss row on the one feed that is losing everything; and a boot that
	// connected A while intending B answered A beside B's verdict (Codex P2,
	// PR #1494).
	//
	// Read under the same lock as everything else here, so the pair and the
	// verdict are one generation by construction (round 9a's rule).
	Target         string
	IntendedTarget string

	// writer is the Writer this snapshot describes. Read by the wording branch
	// in commitSyslogDegradation, which makes a claim about whether anything
	// is SERVING the feed and so must branch on the field that IS that claim.
	writer *syslogWriter
	// gen is the record generation this snapshot was taken from. A caller that
	// SNAPSHOTS and then COMMITS a decision under the lock must check it still
	// holds: an admin re-point or a disable between the two replaces the
	// record, and a stale callback committing into it fires a page describing
	// the OLD feed AND sets the new record's fire-once latch — which then
	// suppresses the replacement's first real outage, because ordinary
	// deliveries do not invoke the observer and nothing else clears it
	// (Codex P1 then P2, PR #1494). See syslogHealthRecord.gen for why a
	// pointer comparison against `writer` was not sufficient.
	gen uint64
}

// syslogFeedIsUDP reports whether this feed cannot prove delivery.
//
// When a Writer EXISTS the transport is asked of the WRITER; the address
// string is only the fallback for a feed that has none. Both derivations agree
// today — `InitSyslog` is the sole installer and hands the record the same
// address it parsed the network from — and that is precisely why the string
// form is a latent trap rather than a live defect: it is a SECOND ANSWER to a
// question that already has one, and round 10's P2-14 is what happens when the
// two drift (the probe derived the same fact from the record's target and so
// could contradict every other surface). Two answers to one question is the
// defect; `TestChaos81_TransportClaimHasOneSource` walls the agreement, so a
// future installer that normalises or rewrites the address cannot silently
// make the contract row's UDP caveat wrong.
//
// The fallback is not a second answer: a feed with no Writer has no transport
// to ask, and the operator's intended address is the only thing that can
// describe what they asked for.
func syslogFeedIsUDP(described *syslogWriter, caveatTarget string) bool {
	if described != nil {
		return !described.DeliveryProvable()
	}
	return !strings.HasPrefix(strings.ToLower(caveatTarget), "tcp://")
}

// syslogFeedState derives the current posture from the Writer's own stats plus
// this file's install-time anchor.
//
// Evaluated on every read, never latched (the ca_health.go Usable() discipline)
// — so recovery needs no clearing path and a wedged feed keeps telling the
// truth without anything having to run.
//
// # Everything it reports comes from ONE generation
//
// The record, the retired totals, the installed Writer's own counters,
// syslogLateDrops() and syslogSkippedNoWriter are all captured under a single
// syslogHealth.mu acquisition. That is the lock every retirement holds — a
// retirement marks the Writer, seals it, folds its finals into retiredDrops
// and clears syslogHealth.writer in one critical section — and capturing
// under it is what makes the terms of the sum describe one instant.
//
// Two defects, both reached by splitting that read, are why this is spelled
// out (both Codex P2, PR #1494):
//
//   - The Writer was RE-LOADED here instead of taken from the record. A
//     re-point between the capture and the load retires the displaced
//     Writer's finals into a retiredDrops already copied, so its whole
//     generation vanishes from the sum and culvert_syslog_drops_total
//     DECREASES for that scrape — which Prometheus reads as a counter reset.
//     `described` and syslogHandle() are the same Writer in steady state,
//     because publication and health installation are one serialized
//     transition (P2-2); using the captured one makes the snapshot consistent
//     by construction rather than by timing, and it matches snap.writer,
//     which the degradation commit half compares against the live record.
//   - The Writer's counters were read AFTER the unlock. A disable landing in
//     that window retires and seals the captured Writer, and a request still
//     holding it charges its next loss to BOTH the Writer's live counters and
//     lateDrops — so the snapshot added each of them and reported one lost
//     event as Drops=2, which the next snapshot reversed to Drops=1 off the
//     smaller sealed finals. The comment this replaces claimed the two "can
//     never overlap"; that is true of a STATE and false of an INSTANT, since
//     the Writer need not be retired when captured, only by the time it is
//     read. Walled by
//     TestChaos81_TheLiveCountersAreCapturedUnderTheRetirementLock, because a
//     behavioural gate on this interleaving pins only the window it was
//     written against.
//
// Reading the counters under the lock is safe only because Stats() takes no
// Writer lock — pure atomic loads. See CumulativeStats on why nothing here may
// take one: the engine's delivery observer needs syslogHealth.mu itself.
func syslogFeedState() syslogFeedSnapshot {
	var (
		configured       bool
		installedAt      time.Time
		target           string
		described        *syslogWriter
		gen              uint64
		intendedTarget   string
		intentAt         time.Time
		dialVerdictBy    time.Time
		retiredDelivered uint64
		retiredDrops     uint64
		retiredPanics    uint64
		liveStats        syslogStats
		lateDrops        uint64
		skippedNoWriter  uint64
	)
	// CHAOS-118: a SCOPED critical section with a deferred release, not a Lock
	// with a trailing Unlock. This function is reached from the (now
	// panic-guarded) watchdog round via evaluateSyslogDegradation, and a guard
	// over a trailing Unlock contains the panic into a permanently held
	// `syslogHealth.mu` — which the engine's delivery observer on the LOGGING
	// path, `/healthz` and the diagnostics surfaces all take. That is a silent
	// unrecoverable wedge in place of a loud crash. Two calls in this section
	// can panic for reasons this function does not control:
	// settleRetiredSyslogWritersLocked walks the retirement list, and
	// described.Stats() is a method on a Writer handle.
	//
	// The capture variables are declared OUTSIDE so the post-unlock work below
	// is unchanged and still runs with the lock released: it calls
	// syslogFeedIsUDP, applyLiveWriterStats and finishUnmetSyslogIntent, and
	// holding the health lock across them would invert this file's own rule
	// that nothing here may take a Writer lock while holding `mu`.
	func() {
		syslogHealth.mu.Lock()
		defer syslogHealth.mu.Unlock()
		// The ONLY read of the retired totals, so the ONLY settle point: a
		// displaced Writer's final flush lands after its first fold, and without
		// this the exported drop total silently loses it (see retiredDrops).
		settleRetiredSyslogWritersLocked()
		configured = syslogHealth.configured
		installedAt = syslogHealth.installedAt
		target = syslogHealth.target
		described = syslogHealth.writer
		gen = syslogHealth.gen
		intendedTarget = syslogHealth.intendedTarget
		intentAt = syslogHealth.intentAt
		// Captured with the rest of the record: the deadline and the intent it
		// governs must come from ONE generation, or a re-point between two reads
		// pairs a fresh intent with an expired grace (round 9a's rule).
		dialVerdictBy = syslogHealth.dialVerdictBy
		retiredDelivered = syslogHealth.retiredDelivered
		retiredDrops = syslogHealth.retiredDrops
		retiredPanics = syslogHealth.retiredPanics
		// Captured here, NOT after the unlock: see "Everything it reports comes
		// from ONE generation" above. A non-nil `described` captured under this
		// lock is provably not yet retired, so none of its losses can also be in
		// lateDrops.
		if described != nil {
			liveStats = described.Stats()
		}
		lateDrops = syslogLateDrops()
		skippedNoWriter = syslogSkippedNoWriter.Load()
	}()

	// The caveat describes the transport the operator ASKED for when nothing
	// is installed — there is no Writer whose scheme could be reported.
	caveatTarget := target
	if caveatTarget == "" {
		caveatTarget = intendedTarget
	}
	udp := syslogFeedIsUDP(described, caveatTarget)
	now := syslogHealthNow()
	snap := syslogFeedSnapshot{
		writer:         described,
		gen:            gen,
		Configured:     configured,
		Intended:       intendedTarget != "",
		UDP:            udp,
		Target:         target,
		IntendedTarget: intendedTarget,
	}
	snap.IntentUnmet = syslogIntentUnmet(described, target, intendedTarget, dialVerdictBy, now)
	// Retired totals are carried even when no Writer is live, so a disabled or
	// failed-to-reconnect feed still reports the events it has already lost.
	snap.Delivered = retiredDelivered
	// Events that found no Writer at all belong to the process-lifetime total:
	// they did not reach the SIEM, and no Writer's counters can hold them.
	// syslogLateDrops() is the third term and is NOT optional: a loss charged
	// to a Writer whose finals were already folded is held by no counter this
	// sum would otherwise reach. Adding the engine-side counter without
	// folding it here would count the loss into a void — which is the very
	// defect the counter exists to close, committed inside its own fix, and
	// is why TestChaos81_LateDropsReachTheExportedTotal drives /metrics and
	// /healthz rather than the counter (Codex P2, PR #1494).
	snap.Drops = retiredDrops + skippedNoWriter + lateDrops
	snap.Panics = retiredPanics
	// The writer the RECORD describes, captured above under the same lock as
	// the retired totals — never a fresh syslogHandle() load. See the doc
	// comment for the scrape that decreased when this was re-loaded.
	sw := described
	if !configured || sw == nil {
		return finishUnmetSyslogIntent(snap, now, intentAt)
	}
	return finishUnmetSyslogIntent(applyLiveWriterStats(snap, liveStats, now, installedAt), now, intentAt)
}

// applyLiveWriterStats folds the CURRENT Writer's own counters and episode
// state into a snapshot that already carries the process-lifetime totals,
// and decides the degradation verdict.
//
// Split out of syslogFeedState for length, which is not the only reason to
// keep it separate: everything here describes the episode IN PROGRESS
// (NeverDelivered, ConsecutiveFailures, LastSuccess, FailingFor), whereas
// its caller assembles the history that outlives any one Writer. Carrying a
// predecessor's episode state forward would report a healthy replacement as
// broken from its first byte.
func applyLiveWriterStats(snap syslogFeedSnapshot, st syslogStats, now, installedAt time.Time) syslogFeedSnapshot {
	// `st` arrives already captured, under the lock that serialises
	// retirement, and this function must NOT re-read the Writer. Taking a
	// second read here is what let one lost event be counted twice: see the
	// capture in syslogFeedState.
	//
	// It is also still the LIVE counters rather than the sealed finals, and
	// deliberately so: the installed Writer's cumulative totals are folded
	// nowhere else, and switching to its seal would move its losses into the
	// "lost to an earlier target" bucket while it is still the current one.
	// The episode fields below have the same requirement for a different
	// reason — a Writer can be sealed while still installed (a drain that
	// exits under a published handle), and the degradation predicate has to
	// keep seeing it fail.
	snap.Delivered += st.Delivered
	snap.Drops += st.Drops
	snap.Panics += st.Panics
	snap.WriterDrops = st.Drops
	snap.ConsecutiveFailures = st.ConsecutiveFailures
	snap.Reason = st.LastFailureReason
	snap.QueueDepth = st.QueueDepth
	snap.QueueCap = st.QueueCap
	snap.LastSuccess = st.LastSuccess

	ref := st.LastSuccess
	if ref.IsZero() {
		snap.NeverDelivered = true
		ref = installedAt
	}
	if !ref.IsZero() {
		snap.Age = now.Sub(ref)
	}
	// A negative age means the clock moved backwards under us (NTP step, VM
	// restore). Report fresh rather than degraded: the line genuinely was
	// delivered, and paging on a clock correction is noise. Same call
	// threatFeedState makes, for the same reason.
	if snap.Age < 0 {
		snap.Age = 0
	}
	// Degradation requires BOTH halves: an UNRESOLVED failure, and no delivery
	// for the window.
	//
	// The failure half is ConsecutiveFailures, NOT the cumulative Drops
	// counter. Drops never resets, so keying on it meant that one transient
	// loss — a queue overflow during a collector GC pause, weeks ago — armed
	// the first half permanently; the node then only had to go quiet for five
	// minutes for Age to cross the threshold and every surface to report a
	// perfectly healthy feed as DOWN. A false page on a working SIEM, from a
	// blip that already healed (Codex P1, PR #1494). ConsecutiveFailures is
	// reset by the engine on every delivery, so it means what this predicate
	// needs it to mean: something is failing NOW.
	//
	// The age half still measures from the last DELIVERY, which is what makes
	// the pair unable to fire on an idle node: no traffic means no failures,
	// so the first half is false however old the last delivery is.
	//
	// And the failing episode ITSELF must have lasted the window. Timing only
	// from the last delivery meant a feed that had been healthy but idle for
	// longer than the window paged on the very next transient drop — the
	// episode was seconds old but Age was already past the threshold (Codex
	// P1, PR #1494). FailingSince is the first loss after the last delivery.
	if snap.ConsecutiveFailures > 0 && !st.FailingSince.IsZero() {
		snap.FailingFor = now.Sub(st.FailingSince)
		if snap.FailingFor < 0 {
			snap.FailingFor = 0
		}
	}
	snap.Degraded = snap.ConsecutiveFailures > 0 &&
		snap.Age >= syslogDegradedAfter &&
		snap.FailingFor >= syslogDegradedAfter
	return snap
}

// finishUnmetSyslogIntent overlays the unmet-intent verdict onto a snapshot.
//
// It runs on BOTH exits of syslogFeedState because the condition has two
// shapes: no Writer at all (the boot dial failed) and a Writer serving a
// target the operator has since moved away from (a later re-point failed).
// The second one still has live counters, and they are left untouched — the
// drops a displaced Writer recorded are real events that never reached any
// SIEM, and zeroing them would make culvert_syslog_drops_total go BACKWARDS,
// which breaks rate() on the one series that measures compliance loss.
//
// Only the verdict and the age are overlaid: the feed is DOWN, and it has been
// down for as long as the intent has gone unserved (the longer of that and any
// staleness the displaced Writer already reported, so an observed outage is
// never shortened by a fresher intent stamp).
func finishUnmetSyslogIntent(snap syslogFeedSnapshot, now time.Time, intentAt time.Time) syslogFeedSnapshot {
	if !snap.IntentUnmet {
		return snap
	}
	snap.Degraded = true
	snap.NeverDelivered = snap.LastSuccess.IsZero()
	if !intentAt.IsZero() {
		if age := now.Sub(intentAt); age > snap.Age {
			snap.Age = age
		}
	}
	if snap.Age < 0 {
		snap.Age = 0
	}
	return snap
}

// syslogUDPCaveat is the sentence appended wherever a UDP feed is reported as
// healthy. One string, so the two surfaces cannot drift.
const syslogUDPCaveat = " (UDP: delivery to the collector cannot be confirmed — only that this host sent the datagrams; use tcp:// for delivery evidence)"

// checkSyslogFeedDelivery is the delivery half of the `syslog_feed` operator
// contract row, consulted by checkSyslogFeed after its init-time branches.
//
// Severity policy:
//   - degraded → FAIL. Unlike a stale threat feed (a WARN, because the gateway
//     is still enforcing last-known-good intelligence), a dark SIEM feed means
//     the security record is being destroyed as it is produced — there is no
//     degraded-but-useful state to fall back on, and the events lost are gone
//     for good.
//   - dropping but recently delivered → WARN, naming the count. A transient
//     collector stall is worth seeing without being worth paging.
//   - clean → ok, carrying the cumulative drop count so a HISTORY of transient
//     loss stays visible after recovery.
func checkSyslogFeedDelivery() (OperatorContractCheck, bool) {
	return syslogFeedDeliveryRow(syslogFeedState())
}

// syslogFeedDeliveryRow is checkSyslogFeedDelivery's verdict over ONE
// snapshot, and reads nothing else. It is split out so every branch can be
// driven from a fixed snapshot: several are reachable through the live Writer
// only by racing its delivery and drop accounting (the "lost to an earlier
// target" arm was covered only by chaos gates whose drop count depends on when
// a queue fills — CI-REDESIGN §29).
func syslogFeedDeliveryRow(snap syslogFeedSnapshot) (OperatorContractCheck, bool) {
	if !snap.Configured {
		return OperatorContractCheck{}, false
	}
	if snap.Degraded {
		what := fmt.Sprintf("no event has reached the collector for %s", snap.Age.Round(time.Second))
		if snap.NeverDelivered {
			what = fmt.Sprintf("no event has EVER reached the collector since this target was configured %s ago", snap.Age.Round(time.Second))
		}
		dropped := snap.WriterDrops
		if dropped == 0 {
			dropped = snap.Drops
		}
		return OperatorContractCheck{
			Code:   "syslog_feed",
			Status: diagFail,
			Message: fmt.Sprintf("remote syslog/SIEM forwarding is DOWN: %s and %d event(s) have been dropped (last failure: %s). Audit and request events are not reaching the SIEM; the node keeps proxying normally and the local audit log is unaffected",
				what, dropped, reasonOrUnknown(snap.Reason)),
			OperatorAction: "Restore the collector (host/port, listener, network path, and for tcp:// the collector's connection limit), then confirm with the Send test event button (Settings → Syslog / SIEM Forwarding; POST /api/syslog/test for automation) — recovery is declared only on an event that actually reaches the collector, so a quiet node stays reported as down until one does. Events dropped while the feed was down are NOT replayed.",
		}, true
	}
	// Drops, but not degraded. Three DIFFERENT states reach here and only one
	// of them is "delivering with some history of loss" — saying that sentence
	// for the other two is the false statement this whole sweep exists to
	// remove, pointing at its own row (Codex P2, PR #1494).
	//
	// The second and third cases became reachable when the degradation window
	// moved from time-since-delivery to the failure EPISODE (P1-D): before
	// that, a feed failing right now on a node quiet for five minutes was
	// already FAIL, so this branch only ever saw healed history. Fixing the
	// window widened what this branch has to describe — a boundary moved in
	// one place has to be re-read everywhere downstream of it.
	if snap.Drops > 0 {
		switch {
		case snap.NeverDelivered && snap.WriterDrops > 0:
			// No delivery has EVER happened, so there is no "last event" to
			// date and no delivery to claim. Distinct from the degraded branch
			// only by how long it has been failing.
			return OperatorContractCheck{
				Code:   "syslog_feed",
				Status: diagWarn,
				Message: fmt.Sprintf("remote syslog/SIEM forwarding has NEVER delivered an event since this target was configured %s ago, and %d event(s) have already been dropped (last failure: %s)",
					snap.Age.Round(time.Second), snap.WriterDrops, reasonOrUnknown(snap.Reason)),
				OperatorAction: "Treat this as a misconfigured or unreachable target rather than a transient stall: check the host/port, that the collector is listening, the network path, and for tcp:// the collector's connection limit. Confirm with the Send test event button (Settings → Syslog / SIEM Forwarding; POST /api/syslog/test for automation). Nothing has reached the SIEM yet, and the dropped events are not replayed.",
			}, true

		case snap.NeverDelivered:
			// Nothing has gone wrong with THIS target yet — it simply has not
			// carried an event. The drops on the books belong to a Writer it
			// replaced, and the counters are process-lifetime by design (a
			// re-point must not reset the loss history), so the row reports
			// the history as history and does not blame the new collector for
			// it.
			return OperatorContractCheck{
				Code:   "syslog_feed",
				Status: diagWarn,
				Message: fmt.Sprintf("remote syslog/SIEM forwarding is connected; no event has been forwarded to this target yet. %d event(s) were lost to an earlier target in this process and are not replayed",
					snap.Drops),
				OperatorAction: "No action is needed for the current target — the loss predates it. Confirm the new collector with the Send test event button (Settings → Syslog / SIEM Forwarding; POST /api/syslog/test for automation); the earlier events are gone and are not re-sent.",
			}, true

		case snap.ConsecutiveFailures > 0:
			// Failing RIGHT NOW, just not for long enough to page. Reporting
			// "is delivering" here would describe the last success while the
			// current events are being destroyed.
			return OperatorContractCheck{
				Code:   "syslog_feed",
				Status: diagWarn,
				Message: fmt.Sprintf("remote syslog/SIEM forwarding is FAILING NOW: %d event(s) lost since the last delivery %s ago (failing for %s, %d dropped in total, last failure: %s). This is below the %s threshold that reports the feed down",
					snap.ConsecutiveFailures, snap.Age.Round(time.Second), snap.FailingFor.Round(time.Second),
					snap.Drops, reasonOrUnknown(snap.Reason), syslogDegradedAfter),
				OperatorAction: "The writer reconnects on its own and a single delivery ends the episode, so a short stall needs no action. If this persists it becomes a DOWN verdict; check collector ingest capacity, the listener and the network path now rather than after the threshold. Events lost during the stall are not replayed.",
			}, true

		default:
			// Delivering, with a healed history of loss — the only state the
			// original sentence was ever true for.
			return OperatorContractCheck{
				Code:   "syslog_feed",
				Status: diagWarn,
				Message: fmt.Sprintf("remote syslog/SIEM forwarding is delivering (last event %s ago, %d delivered) but %d event(s) have been dropped since startup (last failure: %s) — those events are not in the SIEM and are not replayed",
					snap.Age.Round(time.Second), snap.Delivered, snap.Drops, reasonOrUnknown(snap.Reason)),
				OperatorAction: "Transient collector stalls are absorbed by the writer's reconnect; a rising drop count means the collector is slower than this node's event rate. Check collector ingest capacity and the network path.",
			}, true
		}
	}
	msg := fmt.Sprintf("remote syslog/SIEM forwarding is active (%d events delivered, last %s ago)", snap.Delivered, snap.Age.Round(time.Second))
	if snap.NeverDelivered {
		msg = "remote syslog/SIEM forwarding is connected; no event has been forwarded yet"
	}
	if snap.UDP {
		msg += syslogUDPCaveat
	}
	return OperatorContractCheck{
		Code:    "syslog_feed",
		Status:  diagOK,
		Message: msg,
	}, true
}

// syslogWritePrometheus appends the culvert_syslog_* delivery series.
//
// Every series here is emitted ONLY when a collector is configured. A
// `culvert_syslog_up 0` on a node that forwards nowhere is indistinguishable
// from a node whose SIEM feed is dark, and the documented paging rule is
// `== 0` — so an unconditional gauge would page every deployment that does not
// use the feature. Same rule as the SOCKS5, cluster-CA, DNS and threat-feed
// gauges.
func syslogWritePrometheus(w *strings.Builder) {
	snap := syslogFeedState()
	// EITHER half admits the series. Configured alone was the gate, and it is
	// set only once a Writer exists — so the node whose collector was
	// unreachable at boot exported nothing, and `culvert_syslog_up == 0` could
	// not fire for precisely the feed that never came up (CHAOS-81 P1-F). The
	// emission rule is about whether the feature was ASKED for; an operator
	// who configured a collector has asked, and gets a truthful 0.
	if !snap.Configured && !snap.Intended {
		return
	}

	w.WriteString("\n# HELP culvert_syslog_up 1 when the remote syslog/SIEM feed is delivering, 0 when it has lost events and delivered nothing for the degradation window\n")
	w.WriteString("# TYPE culvert_syslog_up gauge\n")
	fmt.Fprintf(w, "culvert_syslog_up %d\n", boolGauge(!snap.Degraded))

	w.WriteString("\n# HELP culvert_syslog_degraded 1 when the remote syslog/SIEM feed has been losing events with no successful delivery for the degradation window\n")
	w.WriteString("# TYPE culvert_syslog_degraded gauge\n")
	fmt.Fprintf(w, "culvert_syslog_degraded %d\n", boolGauge(snap.Degraded))

	w.WriteString("\n# HELP culvert_syslog_delivered_total Events written to the remote syslog/SIEM collector socket\n")
	w.WriteString("# TYPE culvert_syslog_delivered_total counter\n")
	fmt.Fprintf(w, "culvert_syslog_delivered_total %d\n", snap.Delivered)

	// The compliance-critical series: every increment is one audit or request
	// event that exists nowhere in the SIEM and is never replayed.
	w.WriteString("\n# HELP culvert_syslog_drops_total Events lost before reaching the remote syslog/SIEM collector (collector down, queue overflow, writer closed, or no connection ever established)\n")
	w.WriteString("# TYPE culvert_syslog_drops_total counter\n")
	fmt.Fprintf(w, "culvert_syslog_drops_total %d\n", snap.Drops)

	w.WriteString("\n# HELP culvert_syslog_panics_total Events lost to a recovered panic in the syslog delivery goroutine\n")
	w.WriteString("# TYPE culvert_syslog_panics_total counter\n")
	fmt.Fprintf(w, "culvert_syslog_panics_total %d\n", snap.Panics)

	w.WriteString("\n# HELP culvert_syslog_last_success_timestamp_seconds Unix time of the last event delivered to the collector (0 = never)\n")
	w.WriteString("# TYPE culvert_syslog_last_success_timestamp_seconds gauge\n")
	fmt.Fprintf(w, "culvert_syslog_last_success_timestamp_seconds %d\n", unixOrZero(snap.LastSuccess))

	// Exported alongside the timestamp because the never-delivered case has no
	// timestamp to subtract from, and that is the case most worth alerting on.
	w.WriteString("\n# HELP culvert_syslog_stale_seconds Seconds since the last event was delivered to the collector (since the target was configured when none ever has)\n")
	w.WriteString("# TYPE culvert_syslog_stale_seconds gauge\n")
	fmt.Fprintf(w, "culvert_syslog_stale_seconds %d\n", int64(snap.Age.Seconds()))

	w.WriteString("\n# HELP culvert_syslog_queue_depth Events queued for delivery to the collector\n")
	w.WriteString("# TYPE culvert_syslog_queue_depth gauge\n")
	fmt.Fprintf(w, "culvert_syslog_queue_depth %d\n", snap.QueueDepth)
}

// syslogDropCount is the /healthz accessor. Zero when no collector is
// configured, so the field stays absent on a node that forwards nowhere.
func syslogDropCount() uint64 {
	snap := syslogFeedState()
	// `Configured || Intended` — the metrics plane's own predicate, for the
	// same reason: the question is whether an operator ASKED for a collector,
	// not whether one was successfully installed. Gating on Configured alone
	// omitted `syslogDrops` from /healthz for precisely the outage where every
	// event is being lost — a configured target whose dial never succeeded —
	// while /metrics reported the identical number (Codex P2, PR #1494).
	if !snap.Configured && !snap.Intended {
		return 0
	}
	return snap.Drops
}

// syslogDeliveryProbe sends one line and waits a bounded time for the drain
// goroutine to report an outcome for it. Used by POST /api/syslog/test.
//
// The endpoint previously called Write and answered {"ok": true} — which, once
// delivery became asynchronous, confirmed only that a channel send succeeded.
// It returned ok for a collector that had been dead for a week, and
// checkSyslogFeed's own OperatorAction pointed operators at it to "confirm
// connectivity". A probe that cannot fail is worse than no probe.
//
// Bounded at syslogProbeWait: the write path's own worst case is a 5 s write
// deadline plus a 5 s dial plus a 5 s write deadline, and an admin request must
// not be held for that. A probe that times out reports `unknown` rather than a
// failure — the line may yet be delivered, and claiming a failure we did not
// observe is the mistake this whole file exists to stop.
const syslogProbeWait = 3 * time.Second

func syslogDeliveryProbe(sw *syslogWriter) (outcome string, detail string) {
	if sw == nil {
		return "unconfigured", "no collector is configured"
	}
	// WriteProbe reports the outcome of THIS message, from the drain
	// goroutine. The first shape of this function compared writer-wide
	// Delivered/Drops counters around the write, which is not the same
	// question: on a gateway with concurrent audit and request traffic another
	// line's delivery lands between the snapshot and the read, so the probe
	// answered "delivered" while its own message was still queued behind a
	// collector about to drop it — and a drop could likewise be blamed on the
	// probe (Codex P1, PR #1494). An endpoint whose whole job is to be
	// believed may not infer its answer.
	ack, queued := sw.WriteProbe("Culvert syslog test message — connectivity probe")
	if !queued {
		return "dropped", "the test event could not be queued for delivery (" + reasonOrUnknown(sw.Stats().LastFailureReason) + ")"
	}

	// time.After, deliberately NOT the syslogHealthNow seam: this waits on real
	// socket I/O, not on a freshness computation, so it must advance even when
	// a test has frozen the clock to drive degradation — against a frozen seam
	// the wait would never expire and the probe would hang.
	select {
	case outcome := <-ack:
		if !outcome.Delivered {
			// The reason comes from the ACKNOWLEDGEMENT, stamped by the
			// Writer that actually refused the send — not from sw.Stats().
			// Same one-hop-short error as the transport above, one field
			// later: handOffQueued moves a queued line and its ack together,
			// so a successor can be the one that dropped it while sw never
			// attempted the send and reports `unknown` or an unrelated stale
			// class. Reading the writer-wide field would ALSO reintroduce the
			// round-7 defect this per-line ack exists to close, since a
			// concurrent line's failure can overwrite it between the drop and
			// the read (Codex P2, PR #1494).
			return "dropped", "the test event was lost before reaching the collector (" + reasonOrUnknown(outcome.Reason) + ")"
		}
		// The transport comes from the ACKNOWLEDGEMENT, which the Writer that
		// actually sent the line stamps — not from a target string read
		// separately (two reads of two different things: an admin re-point
		// between them made this endpoint describe a UDP datagram with the
		// TCP sentence), and not from `sw` either. `sw` is only the writer
		// the probe was HANDED: handOffQueued moves a queued line and its ack
		// together to a successor that may speak a different transport, so
		// asking `sw` was right one hop short of the sender (Codex P2,
		// PR #1494, two rounds running). The probe's whole job is to be
		// believed; it may not infer its transport any more than its outcome.
		if !outcome.Provable {
			return "sent", "datagram sent; UDP cannot confirm the collector received it — use tcp:// for delivery evidence"
		}
		return "delivered", "the collector accepted the test event"
	case <-time.After(syslogProbeWait):
		return "unknown", "no delivery outcome within the probe window; the event is still queued"
	}
}

// resetSyslogHealthForTest clears the record. Test isolation only.
//
// Fields are zeroed individually rather than by assigning a fresh struct: the
// mutex is a FIELD of the record, so replacing it wholesale under the lock
// would swap the held mutex for an unlocked zero value.
func resetSyslogHealthForTest() {
	syslogHealth.mu.Lock()
	syslogHealth.retiredDelivered = 0
	syslogHealth.retiredDrops = 0
	syslogHealth.retiredPanics = 0
	syslogHealth.retiring = nil
	syslogHealth.configured = false
	syslogHealth.installedAt = time.Time{}
	syslogHealth.target = ""
	syslogHealth.intendedTarget = ""
	syslogHealth.intentAt = time.Time{}
	syslogHealth.dialVerdictBy = time.Time{}

	syslogHealth.writer = nil
	syslogHealth.gen++
	syslogHealth.alerted = false
	syslogHealth.logAt = time.Time{}
	syslogHealth.suppressed = 0
	syslogHealth.mu.Unlock()
	syslogIntentArmedWithoutWriter.Store(false)
	syslogSkippedNoWriter.Store(0)
	// A boot dial a gate left pending would be picked up by the next gate
	// that runs the retry loop. Taken AFTER the health lock is released:
	// production takes syslogPublishMu and then syslogHealth.mu, never the
	// reverse.
	resetSyslogIntentRetryForTest()
	// A claim left set would make every later gate's drop a no-op — the
	// fence-pollution class this sweep has already been bitten by twice. It
	// cannot leak through the production path (the release is deferred), but
	// a gate that abandons a blocked evaluation can leave it held.
	syslogEvalInFlight.Store(false)
	// Process-lifetime by design, so a gate that produces one shifts the
	// exported drop total for every gate after it — see ResetLateDropsForTest.
	syslog.ResetLateDropsForTest()
	setSyslogHealthNowForTest(nil)
}

// syslogReasonClasses is the closed set the engine can report, mirrored here so
// a surface test can pin that no raw error string reaches an operator surface.
var syslogReasonClasses = []string{
	syslog.ReasonQueueFull,
	syslog.ReasonClosed,
	syslog.ReasonConnectFail,
	syslog.ReasonWriteFail,
	syslog.ReasonBackoff,
	syslog.ReasonPanic,
	syslog.ReasonFlushTimeout,
}
