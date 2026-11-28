package main

// ha_publish_gate.go — ADR-0064 part D: the publication safety gate of a
// PROMOTED control plane.
//
// A promoted standby seeds its config version above everything the old leader
// issued and publishes what it holds. A data plane that had applied versions
// the standby never replicated is then handed OLDER content at a HIGHER
// version: a silent rollback. This gate stops that without touching ADR-0005:
// it never blocks a commit into the ConfigStore (a promotion must commit a
// snapshot carrying its new epoch); it decides, per data plane, what is
// DISTRIBUTED, and whether operator mutations are accepted.
//
// Evidence, all of it already on the wire:
//
//	W   the replicated watermark: the highest leader version this node applied
//	    as a standby (replicatedLeaderConfigVersion at promotion).
//	P0  the first version this node committed as leader.
//	k   the version a data plane says it holds: known_version on GetConfig and
//	    GetConfigDelta, config_version on every heartbeat.
//
//	k <= W, or P0 <= k <= current   consistent with this node's lineage: served
//	                                exactly as before. A healthy failover never
//	                                leaves this row.
//	W < k < P0, or k > current      the data plane holds state this node does
//	                                not. It is answered "unchanged" (it keeps
//	                                what it has; it is never rolled back), the
//	                                evidence is recorded, and the gate HOLDS.
//
// While held: data planes consistent with this node keep being served (never
// frozen); a data plane that sends no version gets Unavailable (it keeps its
// last-good); operator mutations of distributed configuration are refused
// (ha_write_gate.go); the status carries the diff and one alert fires. A hold
// ends by reconciliation with the previous leader (ha_publish_reconcile.go) or
// by an explicit, audited operator release.
//
// The gate arms only on an HA promotion and is persisted, so a restart keeps
// both the bounds and the hold. A standalone or never-promoted control plane
// has no gate and behaves exactly as before.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const haPublishGateFile = "ha_publish_gate.json"

// maxPublishGateEvidence bounds the recorded per-node evidence.
const maxPublishGateEvidence = 256

// publishGateEvidence is one data plane's (or the previous leader's) report of
// a version this node cannot account for.
type publishGateEvidence struct {
	Node     string `json:"node"`                // node ID (heartbeat), "peer:<addr>" or "ip:<addr>"
	Version  int64  `json:"version"`             // the version it reports
	Epoch    int64  `json:"epoch,omitempty"`     // highest fencing epoch it observed (heartbeat)
	SyncedFP string `json:"synced_fp,omitempty"` // its blocklist fingerprint (heartbeat)
	Source   string `json:"source"`              // "heartbeat" | "get_config" | "get_config_delta" | "previous_leader"
	SeenAt   string `json:"seen_at"`             // RFC3339, last report
	// Implausible marks an other-lineage report so far above this node's
	// versions that no reservation is made for it (maxForeignReservationSpan):
	// the node is kept on its configuration, the counter does not move.
	Implausible bool `json:"implausible,omitempty"`
}

// publishGateState is the persisted gate. Guarded by publishGate.mu.
type publishGateState struct {
	Armed bool `json:"armed"`
	// Gaps are the version ranges (exclusive bounds) this lineage cannot
	// account for: one per promotion (its watermark, its first own version),
	// including those inherited from the leader this node replicated. A
	// reported version inside a gap is state this node does not hold.
	Gaps       []publishGateGap `json:"gaps,omitempty"`
	Watermark  int64            `json:"watermark"`       // W
	FirstOwn   int64            `json:"first_own"`       // P0
	Term       uint64           `json:"term"`            // leadership term the gate was armed for
	Epoch      int64            `json:"epoch,omitempty"` // fencing epoch at arming (0 in legacy mode)
	ArmedAt    string           `json:"armed_at"`
	Held       bool             `json:"held"`
	HeldSince  string           `json:"held_since,omitempty"`
	HoldReason string           `json:"hold_reason,omitempty"`
	Phase      string           `json:"phase,omitempty"` // "" | "reconciling" | "adopted" (reconciliation journal)
	ReleasedBy string           `json:"released_by,omitempty"`
	ReleasedAt string           `json:"released_at,omitempty"`
	Reconciled int64            `json:"reconciled_through,omitempty"` // last version adopted from the previous leader
	// ContentFP is this node's distributed content at arming: reconciliation
	// requires that it has committed nothing of its own since.
	ContentFP string `json:"content_fp,omitempty"`
	// ReconcileNote is why the last automatic reconciliation attempt did not
	// release the hold.
	ReconcileNote string `json:"reconcile_note,omitempty"`
	// AdoptingVersion is the preserved version an adoption in phase
	// "reconciling" is installing: the journal a crash resumes from.
	AdoptingVersion int64                 `json:"adopting_version,omitempty"`
	Evidence        []publishGateEvidence `json:"evidence,omitempty"`
	// Foreign is evidence ABOVE this node's current version: a version from a
	// lineage this node knows nothing about. The reporter keeps its
	// configuration (it is never rolled back) and the report is paged and
	// shown, but it is NOT a hold: one data plane must not freeze the cluster.
	Foreign []publishGateEvidence `json:"foreign,omitempty"`
	// Unreadable marks a gate reconstructed because this node's HA config says
	// a gate was armed and its file is missing or unreadable: fail closed.
	Unreadable bool `json:"unreadable,omitempty"`
	// Released are the reports an operator's release explicitly covered: that
	// node, at that version, may be served this node's configuration. Nothing
	// else is implied — the gaps stay open for every other node.
	Released []publishGateEvidence `json:"released,omitempty"`
	// ForeignRanges are version ranges this node's counter JUMPED over (a
	// release or an adoption publishes above every reported version). No
	// version in them was ever issued here, so a report from one is another
	// lineage, exactly like a report above the current version.
	ForeignRanges []publishGateGap `json:"foreign_ranges,omitempty"`
	// ForeignRaised is how far data-plane reports have moved this node's
	// version counter since the gate was armed. It is the budget that
	// maxForeignReservationSpan bounds: reports can never move the counter
	// further than that in total, whatever they claim and however often.
	ForeignRaised int64 `json:"foreign_raised,omitempty"`
}

// publishGateGap is one unaccounted version range, bounds exclusive.
type publishGateGap struct {
	Above int64  `json:"above"` // the watermark replicated before the promotion
	Below int64  `json:"below"` // the promotion's first own version
	Term  uint64 `json:"term"`
	// Synthetic marks the "everything is unaccounted for" gap of a gate whose
	// state file was lost: the one gap an operator's release of an unreadable
	// gate removes. Real gaps — this promotion's and inherited ones — stay.
	Synthetic bool `json:"synthetic,omitempty"`
}

// maxForeignRanges bounds the reserved-range list.
const maxForeignRanges = 32

// inheritedPublishGate is the gate of the leader this node last replicated
// from (carried in the HASync bundle). A standby that is promoted starts from
// it, so a hold — and every still-open gap — survives a second failover.
var inheritedPublishGate struct {
	mu sync.Mutex
	st *publishGateState
}

func setInheritedPublishGate(st *publishGateState) {
	inheritedPublishGate.mu.Lock()
	inheritedPublishGate.st = st
	inheritedPublishGate.mu.Unlock()
}

func takeInheritedPublishGateMemory() *publishGateState {
	inheritedPublishGate.mu.Lock()
	defer inheritedPublishGate.mu.Unlock()
	return inheritedPublishGate.st
}

// takeInheritedPublishGate is the gate of the leader this node replicated:
// from memory, or after a restart from the durable lineage record.
func takeInheritedPublishGate() *publishGateState {
	_, inherited, _ := appliedLeaderLineage()
	return inherited
}

var publishGate struct {
	mu sync.Mutex
	st publishGateState
	// loadedFrom is the gate file the in-memory state was read from ("": not
	// loaded). The state follows the file: a different data directory is a
	// different node's gate.
	loadedFrom string
	alerted    bool // fire-once per hold
	// notDurable: the last save failed. The in-memory state stays in force
	// and the save is retried on every later use; the status says so.
	notDurable bool
	// pendingPage is a hold page decided under the lock, dispatched after it
	// is released (the alert path must not run under a leaf lock).
	pendingPage string
	// pendingAudit is an audit detail decided under the lock (a hold released
	// because its evidence is gone), written after the lock is released.
	pendingAudit string
}

func haPublishGatePath() string {
	return filepath.Join(filepath.Dir(haConfigPath()), haPublishGateFile)
}

// loadPublishGateLocked reads the persisted gate once per gate file. A file
// that is missing or unreadable is "not armed" ONLY on a node whose HA config
// does not record an armed gate. Where it does — the node was promoted, and
// the bounds that say which data planes may be served are gone — the gate
// fails CLOSED: armed and held, with nothing servable until an operator
// decides (the actionable diff says the gate state is unreadable).
func loadPublishGateLocked() {
	path := haPublishGatePath()
	if publishGate.loadedFrom == path {
		if publishGate.notDurable {
			savePublishGateLocked() // retry a save that failed
		}
		return
	}
	publishGate.loadedFrom = path
	publishGate.st = publishGateState{}
	publishGate.alerted, publishGate.notDurable, publishGate.pendingPage = false, false, ""
	data, err := os.ReadFile(path)
	var st publishGateState
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	if err == nil {
		publishGate.st = st
		raiseFloorForReservationsLocked()
		return
	}
	if !haConfigRecordsArmedGate() {
		return // never promoted here: no gate
	}
	logger.Printf("HA: the publication gate state %s is missing or unreadable (%q) on a node whose HA config records an "+
		"armed gate — FAILING CLOSED: publication is held until an operator releases it", haPublishGateFile, sanitizeLog(err.Error()))
	now := time.Now().UTC().Format(time.RFC3339)
	publishGate.st = publishGateState{
		Armed: true, Held: true, Unreadable: true, ArmedAt: now, HeldSince: now,
		// With no bounds, every version below the current one is unaccounted for.
		Gaps:       []publishGateGap{{Above: 0, Below: globalConfigStore.Version() + 1, Synthetic: true}},
		HoldReason: "publication is held: the publication gate state on this promoted control plane is missing or unreadable, so it cannot tell which data planes it may serve",
	}
}

// haConfigRecordsArmedGate reports whether this node's persisted HA config
// says a publication gate was armed for its leadership.
func haConfigRecordsArmedGate() bool {
	cfg, err := loadHAConfig()
	return err == nil && cfg != nil && cfg.PublishGateArmed
}

func savePublishGateLocked() bool {
	data, err := json.MarshalIndent(publishGate.st, "", "  ")
	if err == nil {
		err = haWritePublishGate(haPublishGatePath(), data)
	}
	if err != nil {
		if !publishGate.notDurable {
			logger.Printf("HA: persisting the publication gate FAILED (%v) — it stays in force in memory and the save is retried; "+
				"a restart before it succeeds would lose it", err)
		}
		publishGate.notDurable = true
		return false
	}
	publishGate.notDurable = false
	return true
}

// haWritePublishGate writes the gate file. Test seam.
var haWritePublishGate = func(path string, data []byte) error { return atomicWriteFile(path, data, 0o600) }

// resetPublishGateForTest forgets the in-memory gate so the next use re-reads
// the (test-scoped) file.
func resetPublishGateForTest() {
	publishGate.mu.Lock()
	publishGate.st = publishGateState{}
	publishGate.loadedFrom = ""
	publishGate.alerted = false
	publishGate.mu.Unlock()
	setInheritedPublishGate(nil)
}

// armPublishGate records the bounds of a promotion BEFORE the node takes the
// leader role, and reports whether they are durable. watermark is what this
// node replicated as a standby; firstOwn the version its promotion committed.
// A promotion must not proceed on a gate that could not be persisted: a
// restart would then serve every data plane with no bounds at all.
func armPublishGate(watermark, firstOwn int64, term uint64, epoch int64) (durable bool) {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	loadPublishGateLocked()
	next := publishGateState{
		Armed: true, Watermark: watermark, FirstOwn: firstOwn, Term: term, Epoch: epoch,
		ArmedAt: time.Now().UTC().Format(time.RFC3339), ContentFP: contentFingerprint(globalConfigStore.Get()),
	}
	// Start from the previous leader's gate: its open gaps, and its hold with
	// the evidence, are still true of the fleet.
	if in := takeInheritedPublishGate(); in != nil && in.Armed {
		next.Gaps = append(next.Gaps, in.Gaps...)
		next.Foreign = append([]publishGateEvidence(nil), in.Foreign...)
		next.Released = append([]publishGateEvidence(nil), in.Released...)
		next.ForeignRanges = append([]publishGateGap(nil), in.ForeignRanges...)
		if in.Held {
			next.Held, next.HeldSince, next.Unreadable = true, in.HeldSince, in.Unreadable
			next.Evidence = append([]publishGateEvidence(nil), in.Evidence...)
		}
	}
	if firstOwn > watermark+1 {
		next.Gaps = append(next.Gaps, publishGateGap{Above: watermark, Below: firstOwn, Term: term})
	}
	publishGate.st = next
	if next.Held {
		publishGate.st.HoldReason = publishHoldReasonLocked()
	}
	publishGate.alerted = false
	if !savePublishGateLocked() {
		return false
	}
	logger.Printf("HA: publication gate armed for term %d (replicated watermark v%d, first own version v%d)", term, watermark, firstOwn)
	return true
}

// disarmPublishGate drops the gate when this node stops leading (it re-enters
// standby): the bounds describe a leadership that is over.
func disarmPublishGate() {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	loadPublishGateLocked()
	if !publishGate.st.Armed {
		return
	}
	publishGate.st = publishGateState{}
	publishGate.alerted = false
	_ = os.Remove(haPublishGatePath())
}

type publishGateVerdict int

const (
	gateServe       publishGateVerdict = iota // serve as usual
	gateKeepCurrent                           // answer "unchanged": the caller holds state this node lacks
	gateUnavailable                           // held, and the caller's state is unknown
)

// consistentLocked reports whether version k belongs to this node's lineage.
// inGap reports whether version k lies inside an unaccounted range.
func (st *publishGateState) inGap(k int64) bool {
	for i := range st.Gaps {
		if k > st.Gaps[i].Above && k < st.Gaps[i].Below {
			return true
		}
	}
	return false
}

// publishGateDecide classifies one data-plane report. node identifies the
// reporter for the diff; k is the version it holds; stated is false when the
// request carried no version at all (an older data-plane build).
func publishGateDecide(node, source string, k, epoch int64, fp string, stated bool) publishGateVerdict {
	if !publishGateApplies() {
		return gateServe
	}
	verdict, page, held := publishGateDecideLocked(node, source, k, epoch, fp, stated)
	if page != "" {
		pagePublishHold(page) // outside the gate lock
	}
	if detail := takePendingGateAudit(); detail != "" {
		auditSystem("cluster.ha-publish-release", "self", detail)
	}
	if held {
		ensurePublishReconcileLoop() // also resumes a hold loaded after a restart
	}
	return verdict
}

func publishGateDecideLocked(node, source string, k, epoch int64, fp string, stated bool) (verdict publishGateVerdict, page string, held bool) {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	loadPublishGateLocked()
	st := &publishGate.st
	defer func() { page, held, publishGate.pendingPage = publishGate.pendingPage, st.Held, "" }()
	if !st.Armed {
		return gateServe, "", false
	}
	pruneGateEvidenceLocked()
	if k <= 0 {
		return decideNoVersionLocked(node, stated), "", false
	}
	return decideVersionLocked(publishGateEvidence{Node: node, Version: k, Epoch: epoch, SyncedFP: fp, Source: source}), "", false
}

// decideNoVersionLocked handles a report that names no version. A node that
// SAYS it holds nothing (fresh enrolment) has nothing to roll back: it is
// served, hold or not, and any report recorded for it is resolved. A request
// that states no version at all (an older build) is an unknown state: during a
// hold it keeps its last-good.
func decideNoVersionLocked(node string, stated bool) publishGateVerdict {
	st := &publishGate.st
	if stated {
		resolveNodeReportsLocked(node)
		return gateServe
	}
	if st.Held {
		return gateUnavailable
	}
	return gateServe
}

// decideVersionLocked classifies a report that names a version.
//
// THE RULE: a recorded, unresolved report decides — that node keeps its
// configuration — BEFORE any version range is consulted. The ranges (gaps, the
// current version) move with every release, adoption and commit; a node that
// was recorded as holding state this node lacks does not stop holding it
// because a counter moved. A report is resolved only by an explicit release
// that covers it, an adoption that explains it, pruning (unenrolled or
// revoked), or the node stating that it holds nothing.
func decideVersionLocked(ev publishGateEvidence) publishGateVerdict {
	st := &publishGate.st
	switch {
	case releasedReportLocked(ev.Node, ev.Version):
		return gateServe // an operator's release covered exactly this report
	case updateRecordedLocked(st.Evidence, ev):
		return gateKeepCurrent
	case updateRecordedLocked(st.Foreign, ev):
		reserveForRecordedForeignLocked(ev.Node) // the lineage may have moved beyond what was reserved
		return gateKeepCurrent
	case st.inGap(ev.Version):
		recordGateEvidenceLocked(ev)
		return gateKeepCurrent
	case ev.Version > globalConfigStore.Version() || inRanges(st.ForeignRanges, ev.Version):
		recordForeignEvidenceLocked(ev)
		return gateKeepCurrent
	}
	return gateServe
}

// reserveForRecordedForeignLocked re-evaluates the reservation for a recorded
// other-lineage node whose report is above the counter and outside every
// reserved range (it moved on, or an earlier reservation could not be saved).
func reserveForRecordedForeignLocked(node string) {
	st := &publishGate.st
	for i := range st.Foreign {
		ev := &st.Foreign[i]
		if ev.Node != node || inRanges(st.ForeignRanges, ev.Version) || ev.Version <= globalConfigStore.Version() {
			continue
		}
		was := ev.Implausible
		if reserveForForeignLocked(ev) != was {
			savePublishGateLocked()
		}
	}
}

func inRanges(ranges []publishGateGap, k int64) bool {
	for i := range ranges {
		if k > ranges[i].Above && k < ranges[i].Below {
			return true
		}
	}
	return false
}

// updateRecordedLocked reports whether the node has an entry in evs, and keeps
// it current IN PLACE: a node that now reports a different version is still
// the node that was recorded — it stays sticky.
func updateRecordedLocked(evs []publishGateEvidence, ev publishGateEvidence) bool {
	for i := range evs {
		if evs[i].Node != ev.Node {
			continue
		}
		if evs[i].Version != ev.Version || (ev.SyncedFP != "" && evs[i].SyncedFP != ev.SyncedFP) {
			evs[i].Version, evs[i].Source = ev.Version, ev.Source
			if ev.SyncedFP != "" {
				evs[i].SyncedFP = ev.SyncedFP
			}
			if ev.Epoch != 0 {
				evs[i].Epoch = ev.Epoch
			}
			evs[i].SeenAt = time.Now().UTC().Format(time.RFC3339)
			if publishGate.st.Held {
				publishGate.st.HoldReason = publishHoldReasonLocked()
			}
			savePublishGateLocked()
		}
		return true
	}
	return false
}

// releasedReportLocked reports whether an operator's release covered this
// node at this version. An entry for the node at ANOTHER version is spent (the
// node has moved on) and is dropped.
func releasedReportLocked(node string, k int64) bool {
	st := &publishGate.st
	for i := range st.Released {
		if st.Released[i].Node != node {
			continue
		}
		if st.Released[i].Version == k {
			return true
		}
		st.Released = append(st.Released[:i:i], st.Released[i+1:]...)
		savePublishGateLocked()
		return false
	}
	return false
}

// resolveNodeReportsLocked drops every recorded report of a node that states
// it holds nothing, and releases a hold that has no evidence left.
func resolveNodeReportsLocked(node string) {
	st := &publishGate.st
	drop := func(evs []publishGateEvidence) []publishGateEvidence {
		out := make([]publishGateEvidence, 0, len(evs))
		for i := range evs {
			if evs[i].Node != node {
				out = append(out, evs[i])
			}
		}
		return out
	}
	before := len(st.Evidence) + len(st.Foreign) + len(st.Released)
	st.Evidence, st.Foreign, st.Released = drop(st.Evidence), drop(st.Foreign), drop(st.Released)
	if len(st.Evidence)+len(st.Foreign)+len(st.Released) == before {
		return
	}
	if st.Held && !st.Unreadable && len(st.Evidence) == 0 {
		st.Held, st.HoldReason, st.HeldSince, st.Phase, st.ReconcileNote = false, "", "", "", ""
		publishGate.alerted = false
		publishGate.pendingAudit = "the publication hold was released automatically: the last node that reported a version this " +
			"control plane never replicated now states that it holds no configuration"
	} else if st.Held {
		st.HoldReason = publishHoldReasonLocked()
	}
	savePublishGateLocked()
}

// recordForeignEvidenceLocked records a report above the current version. It
// is paged once and shown, and that node keeps its configuration, but it does
// not hold the cluster.
func recordForeignEvidenceLocked(ev publishGateEvidence) {
	st := &publishGate.st
	ev.SeenAt = time.Now().UTC().Format(time.RFC3339)
	if len(st.Foreign) >= maxPublishGateEvidence {
		return
	}
	cur := globalConfigStore.Version()
	st.Foreign = append(st.Foreign, ev)
	// This node must never issue a version number another lineage has used.
	// Reserve that lineage's numbers — up to a jump above the reported one —
	// and move the counter past them, so ordinary commits never walk through
	// them. The reservation is on disk before the counter moves. A report
	// beyond the plausibility budget reserves nothing and is paged as such.
	implausible := reserveForForeignLocked(&st.Foreign[len(st.Foreign)-1])
	savePublishGateLocked()
	if implausible {
		return
	}
	logger.Printf("HA: %q reports config version v%d, ABOVE anything this control plane has issued (v%d): it is on another "+
		"lineage. It keeps its configuration; publication is NOT held for it.", sanitizeLog(ev.Node), ev.Version, cur)
	publishGate.pendingPage = fmt.Sprintf("a data plane (%s) reports configuration version v%d, above anything this control plane "+
		"has issued; it keeps its configuration and is not served until that is resolved", ev.Node, ev.Version)
}

// maxForeignReservationSpan bounds how far data-plane reports can move this
// node's version counter, in total, per armed gate. A version is a number a
// data plane states about itself: unbounded, one compromised enrolled node
// reporting a version near MaxInt64 would push the counter to the top (or wrap
// it) and the fleet, which accepts only versions above its own, would stop
// taking configuration. Sixteen promotion jumps: a real other lineage is a
// control plane seeded from the wall clock in seconds and moved by 2^20 per
// promotion, so it sits within clock skew plus a few jumps of this one — 2^24
// covers some 194 days of skew or sixteen promotions — while the whole budget
// is under a hundredth of the wall-clock seed and 2^-39 of the version space.
const maxForeignReservationSpan = 16 * haPromotionVersionJump

// versionPlus is a + b for version arithmetic, REFUSING instead of wrapping:
// ok is false for a negative operand or a sum that leaves no room for the
// exclusive upper bound of a range (sum+1).
func versionPlus(a, b int64) (sum int64, ok bool) {
	if a < 0 || b < 0 || a > math.MaxInt64-1-b {
		return 0, false
	}
	return a + b, true
}

// reserveForForeignLocked reserves the numbers of the lineage ev reports and
// moves the counter above them — if that stays inside the budget. Beyond it
// (or beyond what int64 arithmetic can express) nothing moves: the entry is
// marked implausible and paged, and the node alone is kept on its
// configuration. The budget is cumulative and per gate, so neither one huge
// report nor many increasing ones can walk the counter. Reports whether the
// entry is implausible. Caller holds publishGate.mu and saves.
func reserveForForeignLocked(ev *publishGateEvidence) (implausible bool) {
	st := &publishGate.st
	cur := globalConfigStore.Version()
	target, ok := versionPlus(ev.Version, haPromotionVersionJump)
	if ok && target <= cur {
		ev.Implausible = false
		return false // nothing to skip
	}
	if !ok || target-cur > maxForeignReservationSpan-st.ForeignRaised {
		if !ev.Implausible {
			ev.Implausible = true
			logger.Printf("HA: %q reports config version v%d, implausibly far above this control plane's v%d — no version "+
				"is reserved for it and the version counter does not move. It keeps its configuration.",
				sanitizeLog(ev.Node), ev.Version, cur)
			publishGate.pendingPage = fmt.Sprintf("a data plane (%s) reports configuration version v%d, implausibly far above "+
				"this control plane's v%d; it keeps its configuration and needs re-enrolment or a wipe", ev.Node, ev.Version, cur)
		}
		return true
	}
	if reserveVersionsLocked(target) {
		st.ForeignRaised += target - cur
		ev.Implausible = false
	}
	return false
}

// reserveVersionsLocked moves the version counter to at least target and
// records the range it skips as another lineage's — durably, BEFORE the
// counter moves, and bounded by the counter's own previous value. It reports
// false when the reservation could not be persisted (the counter then did not
// move). Caller holds publishGate.mu.
func reserveVersionsLocked(target int64) bool {
	if target < 0 || target >= math.MaxInt64-1 {
		return false // target+1, the range's exclusive bound, must not wrap
	}
	refused := false
	globalConfigStore.raiseVersionReserving(target, func(prev int64) bool {
		st := &publishGate.st
		saved := append([]publishGateGap(nil), st.ForeignRanges...)
		st.ForeignRanges = mergeRanges(append(st.ForeignRanges, publishGateGap{Above: prev, Below: target + 1, Term: st.Term}))
		if savePublishGateLocked() {
			return true
		}
		st.ForeignRanges, refused = saved, true
		return false
	})
	return !refused
}

// mergeRanges sorts ranges, merges the ones that touch or overlap, and keeps
// the list bounded: beyond maxForeignRanges the two nearest are joined (their
// hull is reserved — the conservative direction).
func mergeRanges(rs []publishGateGap) []publishGateGap {
	sort.Slice(rs, func(i, j int) bool { return rs[i].Above < rs[j].Above })
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 && r.Above < out[n-1].Below {
			out[n-1].Below = max(out[n-1].Below, r.Below)
			continue
		}
		out = append(out, r)
	}
	for len(out) > maxForeignRanges {
		nearest := 1
		for i := 2; i < len(out); i++ {
			if out[i].Above-out[i-1].Below < out[nearest].Above-out[nearest-1].Below {
				nearest = i
			}
		}
		out[nearest-1].Below = out[nearest].Below
		out = append(out[:nearest], out[nearest+1:]...)
	}
	return out
}

// raiseFloorForReservationsLocked keeps the counter above every reserved
// range after a restart: a reservation is durable the moment it is made, the
// counter only with the next commit.
func raiseFloorForReservationsLocked() {
	floor := int64(0)
	for i := range publishGate.st.ForeignRanges {
		floor = max(floor, publishGate.st.ForeignRanges[i].Below-1)
	}
	if floor > 0 {
		globalConfigStore.raiseVersionAtLeast(floor)
	}
}

// ensureReservedVersionFloor loads the gate (once per gate file) before a
// publish, so the reservations of an earlier process are honoured before this
// one issues its first version.
func ensureReservedVersionFloor() {
	publishGate.mu.Lock()
	loadPublishGateLocked()
	publishGate.mu.Unlock()
}

// pruneGateEvidenceLocked drops evidence reported under a node ID that is no
// longer enrolled, or is revoked (decommissioned): a node that is gone cannot be
// rolled back, and must not keep the cluster held. Reports identified only by
// peer address are kept. A hold whose evidence is all gone is released.
func pruneGateEvidenceLocked() {
	st := &publishGate.st
	if len(st.Evidence) == 0 && len(st.Foreign) == 0 && len(st.Released) == 0 {
		return
	}
	enrolled := map[string]bool{}
	nodes := globalClusterStore.ListNodes()
	for i := range nodes {
		// A revoked node is a decommissioned one: it is refused everywhere
		// and will never be served again.
		enrolled[nodes[i].NodeID] = !globalClusterStore.IsRevoked(nodes[i].CertSerial)
	}
	keep := func(evs []publishGateEvidence) []publishGateEvidence {
		out := evs[:0]
		for i := range evs {
			if strings.Contains(evs[i].Node, ":") || enrolled[evs[i].Node] {
				out = append(out, evs[i])
			}
		}
		return out
	}
	before := len(st.Evidence) + len(st.Foreign) + len(st.Released)
	st.Evidence, st.Foreign, st.Released = keep(st.Evidence), keep(st.Foreign), keep(st.Released)
	if len(st.Evidence)+len(st.Foreign)+len(st.Released) == before {
		return
	}
	if st.Held && !st.Unreadable && len(st.Evidence) == 0 {
		st.Held, st.HoldReason, st.HeldSince, st.Phase, st.ReconcileNote = false, "", "", "", ""
		publishGate.alerted = false
		logger.Printf("HA: publication hold released — every node that was ahead has been removed from the cluster")
		publishGate.pendingAudit = "the publication hold was released automatically: every node that reported a version this " +
			"control plane never replicated is no longer enrolled or is revoked"
	} else if st.Held {
		st.HoldReason = publishHoldReasonLocked()
	}
	savePublishGateLocked()
}

// recordGateEvidenceLocked stores (or refreshes) one report and enters HOLD.
func recordGateEvidenceLocked(ev publishGateEvidence) {
	st := &publishGate.st
	ev.SeenAt = time.Now().UTC().Format(time.RFC3339)
	changed := false
	found := false
	for i := range st.Evidence {
		if st.Evidence[i].Node != ev.Node {
			continue
		}
		found = true
		if st.Evidence[i].Version != ev.Version || st.Evidence[i].SyncedFP != ev.SyncedFP {
			changed = true
		}
		if ev.Epoch == 0 {
			ev.Epoch = st.Evidence[i].Epoch
		}
		if ev.SyncedFP == "" {
			ev.SyncedFP = st.Evidence[i].SyncedFP
		}
		st.Evidence[i] = ev
		break
	}
	if !found && len(st.Evidence) < maxPublishGateEvidence {
		st.Evidence = append(st.Evidence, ev)
		changed = true
	}
	if !st.Held {
		st.Held = true
		st.HeldSince = ev.SeenAt
		st.ReleasedBy, st.ReleasedAt = "", ""
		changed = true
		logger.Printf("HA: PUBLICATION HELD — %q reports config version v%d, which this node never replicated "+
			"(watermark v%d, own versions from v%d). It keeps its configuration (answered \"unchanged\"), "+
			"consistent data planes keep being served, and configuration changes are refused until the state "+
			"is reconciled or an operator releases the hold.", sanitizeLog(ev.Node), ev.Version, st.Watermark, st.FirstOwn)
	}
	st.HoldReason = publishHoldReasonLocked()
	if changed {
		savePublishGateLocked()
	}
	if !publishGate.alerted {
		publishGate.alerted = true
		publishGate.pendingPage = st.HoldReason // dispatched by the caller after the lock is released
	}
}

func publishHoldReasonLocked() string {
	st := &publishGate.st
	if st.Unreadable {
		return "publication is held: the publication gate state on this promoted control plane is missing or unreadable, so it cannot tell which data planes it may serve"
	}
	maxV := int64(0)
	for i := range st.Evidence {
		if st.Evidence[i].Version > maxV {
			maxV = st.Evidence[i].Version
		}
	}
	return fmt.Sprintf("publication is held: %d node(s) report a configuration version this control plane never "+
		"replicated (up to v%d; replicated watermark v%d, own versions from v%d) — publishing would roll them back",
		len(st.Evidence), maxV, st.Watermark, st.FirstOwn)
}

// publishGateSnapshot returns a copy of the gate for status and tests.
func publishGateSnapshot() publishGateState {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	loadPublishGateLocked()
	return copyGateState(&publishGate.st)
}

// copyGateState returns st with every slice copied: the lists are edited in
// place under the lock, and a copy is read outside it.
func copyGateState(st *publishGateState) publishGateState {
	c := *st
	c.Evidence = append([]publishGateEvidence(nil), st.Evidence...)
	c.Foreign = append([]publishGateEvidence(nil), st.Foreign...)
	c.Released = append([]publishGateEvidence(nil), st.Released...)
	c.Gaps = append([]publishGateGap(nil), st.Gaps...)
	c.ForeignRanges = append([]publishGateGap(nil), st.ForeignRanges...)
	sort.Slice(c.Evidence, func(i, j int) bool { return c.Evidence[i].Node < c.Evidence[j].Node })
	return c
}

// addPublishGateStatus adds the actionable diff to an HA status response.
func addPublishGateStatus(resp map[string]any) {
	st := publishGateSnapshot()
	if !st.Armed || !publishGateApplies() {
		return
	}
	gate := map[string]any{
		"watermark": st.Watermark, "first_own_version": st.FirstOwn, "current_version": globalConfigStore.Version(),
		"term": st.Term, "held": st.Held, "gaps": st.Gaps, "durable": !publishGateNotDurable(),
	}
	if len(st.Foreign) != 0 {
		gate["other_lineage_nodes"] = st.Foreign // kept on their configuration; not a hold
	}
	// Both decide verdicts, so an operator must be able to see them.
	if len(st.Released) != 0 {
		gate["released_reports"] = st.Released // covered by a release or an adoption: served
	}
	if len(st.ForeignRanges) != 0 {
		gate["other_lineage_ranges"] = st.ForeignRanges // version ranges never issued here: a report from one is another lineage
	}
	if st.Unreadable {
		gate["state_unreadable"] = true
	}
	if st.Reconciled != 0 {
		gate["reconciled_through"] = st.Reconciled
	}
	if st.ReleasedBy != "" {
		gate["released_by"], gate["released_at"] = st.ReleasedBy, st.ReleasedAt
	}
	if st.Held {
		gate["held_since"] = st.HeldSince
		gate["ahead_nodes"] = st.Evidence
		gate["conflict"] = publishGateConflict(st.Evidence)
		gate["reconcile_note"] = st.ReconcileNote
		gate["action"] = "Automatic: this node keeps trying to adopt the previous leader's preserved configuration " +
			"(reconcile_note says why the last attempt did not). If that cannot succeed, release the hold: " +
			"POST /api/cluster/ha/publish-release (the listed nodes are then rolled back to this node's configuration)."
	}
	resp["publish_gate"] = gate
}

// publishGateConflict names an evidence set no single previous-leader state
// can explain: two blocklist fingerprints reported for one version.
func publishGateConflict(evs []publishGateEvidence) string {
	fps := map[int64]string{}
	for i := range evs {
		if evs[i].SyncedFP == "" {
			continue
		}
		if prev, ok := fps[evs[i].Version]; ok && prev != evs[i].SyncedFP {
			return fmt.Sprintf("two different blocklist fingerprints are reported for version v%d", evs[i].Version)
		}
		fps[evs[i].Version] = evs[i].SyncedFP
	}
	return ""
}

// publishGateForBundle is the gate as a standby must inherit it (nil: no gate).
func publishGateForBundle() *publishGateState {
	st := publishGateSnapshot()
	if !st.Armed {
		return nil
	}
	return &st
}

// releasePublishHold is the operator's exception path: accept THIS node's
// state as authoritative. The nodes ahead of it are then served and roll back.
// Idempotent: releasing a gate that is not held changes nothing.
func releasePublishHold(actor string) (cleared []publishGateEvidence, st publishGateState, err error) {
	publishResolveMu.Lock()
	defer publishResolveMu.Unlock()
	publishGate.mu.Lock()
	loadPublishGateLocked()
	g := &publishGate.st
	// Releasable: a hold, or recorded other-lineage nodes (which hold nothing
	// but are kept on their configuration until explicitly resolved).
	if !g.Armed || (!g.Held && len(g.Foreign) == 0) {
		st = copyGateState(g)
		publishGate.mu.Unlock()
		return nil, st, nil
	}
	// What this release covers, captured under the lock: exactly the reports
	// recorded now. A report that arrives while the release publishes is not
	// covered and stays.
	cleared = append(append([]publishGateEvidence(nil), g.Evidence...), g.Foreign...)
	unreadable := g.Unreadable
	// An implausible report bounds nothing: the release resolves the entry,
	// but never numbers its publish after a version no reservation was made for.
	maxV := int64(0)
	for i := range cleared {
		if !cleared[i].Implausible {
			maxV = max(maxV, cleared[i].Version)
		}
	}
	// A data plane ignores a snapshot whose version is not above its own, so
	// the release publishes ABOVE every covered version — and one more: the
	// commit records the counter as the delta's BASE, and a node that reports
	// maxV must not be offered a delta computed from THIS node's previous
	// content. The range the counter skips is reserved, durably, before it
	// moves, bounded by the counter's own previous value.
	target, sane := versionPlus(maxV, 1)
	reserved := sane && reserveVersionsLocked(target)
	publishGate.mu.Unlock()
	if !reserved {
		return nil, publishGateSnapshot(), fmt.Errorf("the version range this release skips could not be recorded durably; nothing was published")
	}
	// Outside the gate lock: the publish marshals a snapshot.
	if perr := publishCurrentConfigSnapshot(); perr != nil {
		return nil, publishGateSnapshot(), fmt.Errorf("publishing this node's configuration as authoritative failed: %w", perr)
	}

	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	g = &publishGate.st
	// The release resolves the covered reports and NOTHING else. The gaps, the
	// watermark and the first own version stay: a node that later reports a
	// version from the previous leader's lineage is still ahead of this one.
	g.Evidence, g.Foreign = withoutReports(g.Evidence, cleared), withoutReports(g.Foreign, cleared)
	g.Released = append(withoutNodes(g.Released, cleared), cleared...)
	if unreadable {
		// The operator has accepted this node's state in place of the bounds
		// that were lost: the SYNTHETIC "everything is unaccounted" gap goes.
		// Real gaps — this promotion's own, inherited ones — stay.
		kept := make([]publishGateGap, 0, len(g.Gaps))
		for i := range g.Gaps {
			if !g.Gaps[i].Synthetic {
				kept = append(kept, g.Gaps[i])
			}
		}
		g.Gaps, g.Unreadable = kept, false
	}
	g.Phase, g.AdoptingVersion, g.ReconcileNote = "", 0, ""
	if len(g.Evidence) == 0 {
		g.Held, g.HoldReason, g.HeldSince = false, "", ""
		publishGate.alerted = false
	} else {
		g.HoldReason = publishHoldReasonLocked()
	}
	g.ContentFP = contentFingerprint(globalConfigStore.Get())
	g.ReleasedBy, g.ReleasedAt = actor, time.Now().UTC().Format(time.RFC3339)
	savePublishGateLocked()
	return cleared, copyGateState(g), nil
}

// withoutReports returns evs minus the entries that match one of drop by node
// AND version (a node whose report changed meanwhile is not the covered one).
func withoutReports(evs, drop []publishGateEvidence) []publishGateEvidence {
	out := make([]publishGateEvidence, 0, len(evs))
	for i := range evs {
		covered := false
		for j := range drop {
			covered = covered || (drop[j].Node == evs[i].Node && drop[j].Version == evs[i].Version)
		}
		if !covered {
			out = append(out, evs[i])
		}
	}
	return out
}

// withoutNodes returns evs minus every entry of a node named in drop.
func withoutNodes(evs, drop []publishGateEvidence) []publishGateEvidence {
	out := make([]publishGateEvidence, 0, len(evs))
	for i := range evs {
		named := false
		for j := range drop {
			named = named || drop[j].Node == evs[i].Node
		}
		if !named {
			out = append(out, evs[i])
		}
	}
	return out
}

// haPromotionVersionJump separates a promoted node's own versions from the
// previous leader's lineage: more versions than a leader can commit between
// two standby syncs, so (watermark, first own version) is never empty and a
// version inside it can only be the previous leader's.
const haPromotionVersionJump = 1 << 20

// publishGateArming carries a promotion's bounds from its first commit to the
// moment the role is taken.
type publishGateArming struct {
	active    bool
	watermark int64
	prev      int64 // the version counter before the jump
	raised    int64 // the counter after the jump
	armed     bool
}

// beginPublishGateArming is called once the promotion is allowed to commit
// (the lease is acquired) and before its first commit: it captures the
// replicated watermark, jumps the version counter and asks the store to
// remember the first commit. Only the process's own HA state arms the gate.
func (h *HAState) beginPublishGateArming() *publishGateArming {
	if h != haTopologySource() {
		return &publishGateArming{}
	}
	// W is the last leader version this node fully APPLIED — not the highest
	// version it has merely SEEN in a bundle (replicatedLeaderConfigVersion,
	// advanced before the apply so the version floor clears it): a bundle
	// that failed to apply leaves the content one version behind the counter.
	w, _, known := appliedLeaderLineage()
	if !known {
		// A watermark with no record of the lineage behind it proves nothing:
		// fail closed — every earlier version is unaccounted for (gap from 0).
		logger.Printf("HA: this node's applied leader version v%d has no lineage record behind it — treating everything "+
			"it replicated as unaccounted for (the publication gate opens from version 0)", w)
		w = 0
	}
	// The promotion's first own version must be unmistakably above everything
	// the previous leader can have issued and everything already reported:
	// the wall-clock seed normally guarantees it, but a clock behind the old
	// leader's counter would number it watermark+1 — the very number of the
	// old leader's next, unreplicated version. Jump the counter instead.
	prev := globalConfigStore.Version()
	floor := max(w, prev, replicatedLeaderConfigVersion.Load())
	floor = inheritedVersionFloor(takeInheritedPublishGate(), floor)
	raised, ok := versionPlus(floor, haPromotionVersionJump)
	if !ok {
		raised = floor // no room for the jump: never wrap
		logger.Printf("HA: the version counter (v%d) leaves no room for the promotion jump", floor)
	}
	globalConfigStore.raiseVersionAtLeast(raised)
	globalConfigStore.markNextCommit()
	return &publishGateArming{active: true, watermark: w, prev: prev, raised: raised}
}

// inheritedVersionFloor raises floor above everything an inherited gate knows
// of: every reported version (other lineages included) and every version
// range reserved for another lineage.
func inheritedVersionFloor(in *publishGateState, floor int64) int64 {
	if in == nil {
		return floor
	}
	// An implausible report, or any value that leaves no room for the
	// promotion jump, bounds nothing: it must not carry the counter to the top.
	raise := func(v int64) {
		if _, ok := versionPlus(v, haPromotionVersionJump); ok {
			floor = max(floor, v)
		}
	}
	for _, evs := range [][]publishGateEvidence{in.Evidence, in.Foreign, in.Released} {
		for i := range evs {
			if !evs[i].Implausible {
				raise(evs[i].Version)
			}
		}
	}
	for i := range in.ForeignRanges {
		raise(in.ForeignRanges[i].Below - 1)
	}
	return floor
}

// armBeforeExposure arms and PERSISTS the gate after the promotion's commits
// and before the leader role becomes visible, so no data plane is ever served
// by an unarmed promoted node. False means the gate could not be made durable:
// the promotion must not proceed.
func (a *publishGateArming) armBeforeExposure(h *HAState, epoch int64) bool {
	if !a.active {
		return true
	}
	first := globalConfigStore.markedCommitVersion()
	if first == 0 {
		first = globalConfigStore.Version() + 1 // the promotion committed nothing: own versions start with the next commit
	}
	h.mu.RLock()
	term := h.term + 1
	if h.lease != nil {
		term = termFromEpoch(epoch)
	}
	h.mu.RUnlock()
	a.armed = armPublishGate(a.watermark, first, term, epoch)
	return a.armed
}

// finish runs when promote() returns. A promotion that did not make this node
// the leader leaves nothing behind: the gate it armed is dropped, and the
// version jump is undone when nothing was committed on it.
func (a *publishGateArming) finish(h *HAState) {
	if !a.active || h.IsLeader() {
		return
	}
	globalConfigStore.markedCommitVersion() // disarm the mark
	globalConfigStore.revertVersionRaise(a.prev, a.raised)
	if a.armed {
		disarmPublishGate()
	}
}

// armGateOrUndo is promote()'s step between the activation and the exposure.
func (h *HAState) armGateOrUndo(gate *publishGateArming, pc promoteContext, reason string, epoch int64) bool {
	if gate.armBeforeExposure(h, epoch) {
		return true
	}
	undoPromoteActivation(pc, reason)
	h.dropStagedGrant()
	h.promoted.Store(false)
	logger.Printf("HA: promote (%s): the publication gate could not be made durable — staying as standby", sanitizeLog(reason))
	return false
}

// publishGateForDataPlane applies the gate to one config request. It returns
// keep=true when the caller must be told to keep what it has, or a non-nil
// error when the caller's state is unknown during a hold.
func publishGateForDataPlane(node, source string, k int64, stated bool) (keep bool, err error) {
	switch publishGateDecide(node, source, k, 0, "", stated) {
	case gateKeepCurrent:
		return true, nil
	case gateUnavailable:
		return false, status.Errorf(codes.Unavailable, "configuration distribution is held on this control plane and this "+
			"request states no version — keeping the node on its current configuration")
	}
	return false, nil
}

// apiClusterHAPublishRelease handles POST /api/cluster/ha/publish-release: the
// operator accepts THIS node's configuration as authoritative and ends a
// publication hold. It is the exception path: the response and the audit entry
// carry the diff (which nodes were ahead, at which versions), it is idempotent,
// and it is refused while automatic reconciliation is still possible unless
// the request sets "force".
func apiClusterHAPublishRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireRole(w, r, RoleAdmin) {
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // an empty body is "not forced"
	}
	before := publishGateSnapshot()
	if !before.Armed || (!before.Held && len(before.Foreign) == 0) {
		jsonOK(w, map[string]any{"ok": true, "released": false, "held": false, "detail": "publication is not held and no node is recorded on another lineage"})
		return
	}
	if !haLeadershipHeld() {
		http.Error(w, "release refused: this node does not hold HA leadership", http.StatusConflict)
		return
	}
	if refuseReleaseWhileReconcilable(w, req.Force, &before) {
		return
	}
	// cleared is what the release ACTUALLY resolved, captured under its lock —
	// not the copy read above, which a concurrent adoption may have changed.
	cleared, after, err := releasePublishHold(sessionAdmin(r))
	if err != nil {
		http.Error(w, "release failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	released := cleared != nil || (before.Unreadable && !after.Unreadable)
	jsonOK(w, map[string]any{
		"ok": true, "released": released, "held": after.Held,
		"rolled_back_nodes": cleared, "published_version": globalConfigStore.Version(),
		"implausible_nodes": implausibleNodes(cleared),
	})
	if !released {
		return
	}
	diff, _ := json.Marshal(cleared)
	auditAdd(AuditEntry{
		TS:     time.Now().UnixMilli(),
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Actor:  sessionAdmin(r),
		Action: "cluster.ha-publish-release",
		Object: "self",
		Detail: fmt.Sprintf("operator released the publication hold (force=%v): this node's configuration was published as "+
			"authoritative at v%d; nodes rolled back: %s%s", req.Force, globalConfigStore.Version(),
			auditCutString(string(diff), 1500), implausibleNote(cleared)),
	})
}

// implausibleNodes lists the released nodes whose reported version was beyond
// the reservation budget. The publish is NOT numbered after them, so they
// will not accept it: they need re-enrolment or a wipe.
func implausibleNodes(cleared []publishGateEvidence) []string {
	nodes := []string{}
	for i := range cleared {
		if cleared[i].Implausible {
			nodes = append(nodes, cleared[i].Node)
		}
	}
	return nodes
}

func implausibleNote(cleared []publishGateEvidence) string {
	nodes := implausibleNodes(cleared)
	if len(nodes) == 0 {
		return ""
	}
	return fmt.Sprintf("; %d node(s) reported an implausible version and were resolved without being published above — "+
		"they need re-enrolment or a wipe: %s", len(nodes), auditCutString(strings.Join(nodes, ", "), 400))
}

// refuseReleaseWhileReconcilable answers 409 when an unforced release would
// discard state that automatic reconciliation could still adopt. Only a hold
// is protected: an unreadable gate can never be reconciled automatically, and
// other-lineage nodes are not a hold at all.
func refuseReleaseWhileReconcilable(w http.ResponseWriter, force bool, before *publishGateState) bool {
	if force || !before.Held || before.Unreadable || !haPreviousLeaderReachable() {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": "the previous leader is reachable, so its newer configuration can still be adopted automatically; " +
			"releasing now discards it. Repeat with {\"force\": true} to release anyway.",
		"code": "ha_reconciliation_possible", "ahead_nodes": before.Evidence,
	})
	return true
}

// auditCutString bounds a detail fragment.
func auditCutString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// haPreviousLeaderReachable reports whether the leader this node replaced
// answers on the cluster port — reconciliation with it is then still possible.
// Test seam.
var haPreviousLeaderReachable = func() bool {
	addr := globalHA.Status().PeerAddr
	if addr == "" {
		return false
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// pagePublishHold pages a publication hold once. A promotion (and so a hold)
// can precede the load of the persisted webhooks at start-up, so before the
// startup flush the page queues and is delivered only while the hold is still
// in force; afterwards it is dispatched off the caller's goroutine.
func pagePublishHold(reason string) {
	payload := AlertPayload{Event: "ha_resume_unfenced", Source: "ha",
		Detail: "publication held on the promoted control plane: " + reason}
	if !startupAlertsFlushed() {
		deferStartupAlertWhile("ha_resume_unfenced", payload, publishHoldInForce)
		return
	}
	go fireAlert("ha_resume_unfenced", payload)
}

// publishHoldInForce reports whether a gate hold is active. It must not take
// the gate lock's caller path: it is called by the startup alert flush.
func publishHoldInForce() bool {
	st := publishGateSnapshot()
	return st.Armed && st.Held
}

// publishGateApplies reports whether the gate is in force: only while this
// node is an HA LEADER. A gate file left by an earlier leadership does nothing
// on a node that is now standalone or a standby. Read before, never under, the
// gate lock (lock order: the gate lock is a leaf).
func publishGateApplies() bool {
	return haTopologySource().Status().Role == "leader"
}

// withPublishGate puts the publication gate in front of a config-serving
// handler (GetConfig, GetConfigDelta): a data plane holding a version this
// promoted node never replicated is told to keep what it has — it is never
// handed older content at a higher version — and a caller whose state is
// unknown during a hold gets Unavailable. Everyone else reaches the handler
// unchanged. The blanket "nothing may be distributed" refusal is the
// lifecycle gate's (nodeServingRefusal → haDistributionRefused).
func withPublishGate(source string, fn func(context.Context, json.RawMessage) (json.RawMessage, error)) func(context.Context, json.RawMessage) (json.RawMessage, error) {
	return func(ctx context.Context, req json.RawMessage) (json.RawMessage, error) {
		var stated struct {
			KnownVersion *int64 `json:"known_version"` // nil: the request states no version (an older build)
		}
		_ = json.Unmarshal(req, &stated) // tolerate empty/garbage: not stated
		var known struct{ KnownVersion int64 }
		if stated.KnownVersion != nil {
			known.KnownVersion = *stated.KnownVersion
		}
		node, authenticated := gateCallerIdentity(ctx)
		if !authenticated {
			// A bootstrap caller: its claim is ignored and the handler serves
			// it exactly as before (redacted, rate-limited).
			return fn(ctx, req)
		}
		keep, err := publishGateForDataPlane(node, source, known.KnownVersion, stated.KnownVersion != nil)
		switch {
		case err != nil:
			return nil, err
		case !keep:
			return fn(ctx, req)
		case source == "get_config_delta":
			_, epoch := globalConfigStore.committedVersionEpoch()
			return json.Marshal(getConfigDeltaReply{Mode: "unchanged", TargetVersion: known.KnownVersion, Epoch: epoch})
		}
		return json.Marshal(configUnchangedReply{ConfigUnchanged: true, Version: known.KnownVersion})
	}
}

// publishGateSources names the handlers the gate fronts and how their reports
// are labelled in the evidence.
var publishGateSources = map[string]string{"GetConfig": "get_config", "GetConfigDelta": "get_config_delta"}

// publishGated wraps fn with the publication gate when method serves
// configuration to data planes; any other handler is returned as it is.
func publishGated(method string, fn func(context.Context, json.RawMessage) (json.RawMessage, error)) func(context.Context, json.RawMessage) (json.RawMessage, error) {
	if src, ok := publishGateSources[method]; ok {
		return withPublishGate(src, fn)
	}
	return fn
}

func publishGateNotDurable() bool {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	return publishGate.notDurable
}

// haAppliedVersionFile holds, in ONE atomically written record, the last
// leader version this node fully applied as a standby (the publication gate's
// watermark) AND the gate of the leader it was applied from. They are one fact:
// a watermark without the gaps that leader had open says "I hold everything up
// to W" about a lineage that itself lacked versions — after a standby restart
// a double failover would then serve the nodes the previous leader was holding.
const haAppliedVersionFile = "ha_applied_version.json"

// haAppliedLineage is the durable record.
type haAppliedLineage struct {
	Applied int64 `json:"applied_leader_version"`
	// Recorded is true on every record this build writes: it says Inherited is
	// what the leader's gate WAS (nil: that leader had none), not "unknown".
	Recorded  bool              `json:"lineage_recorded"`
	Inherited *publishGateState `json:"inherited_gate,omitempty"`
}

var (
	appliedLeaderConfigVersion atomic.Int64
	// appliedLineageWritten is the JSON of the record last written, so the
	// file is rewritten only when the version or the inherited gate moves.
	appliedLineageWritten atomic.Pointer[string]
)

func haAppliedVersionPath() string {
	return filepath.Join(filepath.Dir(haConfigPath()), haAppliedVersionFile)
}

// noteAppliedLeaderLineage records, durably and atomically, the version of a
// bundle that was applied in full together with the gate it carried
// (syncFromLeader, beside markSyncOK). Written when either moves — the rate of
// configuration changes and of gate changes, not of sync rounds.
func noteAppliedLeaderLineage(v int64, gate *publishGateState) {
	if v > appliedLeaderConfigVersion.Load() {
		appliedLeaderConfigVersion.Store(v)
	}
	setInheritedPublishGate(gate)
	rec := haAppliedLineage{Applied: appliedLeaderConfigVersion.Load(), Recorded: true, Inherited: gate}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	now := haAppliedVersionPath() + "\n" + string(data) // per file: a different data directory is a different record
	if last := appliedLineageWritten.Load(); last != nil && *last == now {
		return
	}
	if err := atomicWriteFile(haAppliedVersionPath(), data, 0o600); err != nil {
		logger.Printf("HA: recording the applied leader version v%d and its gate failed: %v", v, err)
		return
	}
	appliedLineageWritten.Store(&now)
}

// appliedLeaderLineage is what this node knows of the lineage it replicated:
// the watermark, the leader's gate, and whether that gate is KNOWN. In the
// process that applied it, memory answers. After a restart the file does. A
// durable version with no lineage record behind it (a file from before the
// record existed, or a damaged one) is an UNKNOWN lineage: known=false, and
// the caller fails closed.
func appliedLeaderLineage() (w int64, inherited *publishGateState, known bool) {
	if v := appliedLeaderConfigVersion.Load(); v > 0 {
		return v, takeInheritedPublishGateMemory(), true
	}
	data, err := os.ReadFile(haAppliedVersionPath())
	if err != nil {
		return 0, nil, true // never applied anything: nothing to be wrong about
	}
	var rec haAppliedLineage
	if json.Unmarshal(data, &rec) != nil {
		return 0, nil, false
	}
	return rec.Applied, rec.Inherited, rec.Recorded
}

func takePendingGateAudit() string {
	publishGate.mu.Lock()
	defer publishGate.mu.Unlock()
	d := publishGate.pendingAudit
	publishGate.pendingAudit = ""
	return d
}

// publishResolveMu serializes the two ways a gate's evidence is resolved — the
// operator's release and the automatic adoption — so neither acts on a state
// the other is changing, and each audit entry describes what really happened.
var publishResolveMu sync.Mutex

// haBundleConfigAndGate captures the committed configuration and the gate as
// ONE consistent pair for an HA bundle: both are read under publishResolveMu,
// the boundary an adoption and a release hold while they apply, publish and
// update the gate. Read separately, an overlapping adoption could pair the
// pre-adoption configuration with the post-adoption gate — and the standby
// records that pair durably as its lineage. The hold is two cheap reads; the
// bundle is built outside it.
func haBundleConfigAndGate() (ConfigSnapshot, *publishGateState) {
	publishResolveMu.Lock()
	defer publishResolveMu.Unlock()
	cfg := globalConfigStore.Get()
	if hook := haBundleBetweenReads; hook != nil {
		hook()
	}
	return cfg, publishGateForBundle()
}

// haBundleBetweenReads, when non-nil, runs between the two reads of
// haBundleConfigAndGate. Test seam only.
var haBundleBetweenReads func()
