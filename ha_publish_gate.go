package main

// ADR-0064 part D6b: the publication gate's armed state, its triggers and its
// disarm. State only: nothing served depends on it yet. The serving rules on
// an armed gate (unknown and gap nodes answered unchanged, the hold), the
// unarmed rule and the fast path land with the release that clears what they
// keep, so no node is ever kept with no remedy.
//
// The state is internal/pubgate; this file owns where it is stored
// (ha_publish_gate.json beside the ancestry record), when it arms and disarms,
// the enrolled set and the classification it reads, auditing and status.
//
// The gate is in effect only while this node is the HA leader: a standby, a
// standalone node and a demoted leader have no armed gate whatever the file
// says, and their next leadership (a promotion, or HA genesis) writes it anew.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/halease"
	"github.com/KidCarmi/Culvert/internal/pubgate"
)

const haPublishGateFile = "ha_publish_gate.json"

// publishGateWriteFile is the gate's durable write; a test seam.
var publishGateWriteFile = atomicWriteFile

// errPublishGateNotPersisted: a strict arming whose state could not be
// written; the promotion must not proceed.
var errPublishGateNotPersisted = errors.New("publication gate: armed state not persisted")

// publicationGate is the gate's state and where it is stored.
type publicationGate struct {
	mu    sync.Mutex
	path  string // "" until the control-plane directory is known: in memory only
	state pubgate.State
	// loadErr is why the stored state could not be read; it clears on the next
	// successful write.
	loadErr error
	// pending: the lease grants whose arming decision is not durable yet
	// (ha_publish_gate_pending.go).
	pending leasePending
}

// livePublicationGate is the live store's gate.
func livePublicationGate() *publicationGate { return &globalConfigStore.gate }

// publishGatePathFor is the gate's path beside the ancestry record.
func publishGatePathFor(ancestryPath string) string {
	return filepath.Join(filepath.Dir(ancestryPath), haPublishGateFile)
}

// load reads the stored state at path, which every later write uses. It runs
// where the ancestry record is loaded (the caller holds the store's lock; the
// gate never takes it). A missing file is unarmed; one that cannot be read or
// decoded is reported in the status and read as unarmed (nothing depends on it
// yet; the step that adds the serving rules decides what an unreadable gate
// means).
func (g *publicationGate) load(path string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.path, g.state, g.loadErr = path, pubgate.State{}, nil
	g.loadPendingLocked()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		st, derr := pubgate.Decode(data)
		if derr == nil {
			g.state = st
			return
		}
		err = derr
	}
	g.loadErr = err
	logger.Printf("HA: publication gate state %s unreadable (%v) — read as unarmed", path, err)
}

// writeLocked stores st. Caller holds g.mu.
func (g *publicationGate) writeLocked(st pubgate.State) error {
	if g.path == "" {
		return nil
	}
	data, err := pubgate.Encode(st)
	if err != nil {
		return err
	}
	if err := publishGateWriteFile(g.path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", g.path, err)
	}
	g.loadErr = nil
	return nil
}

// snapshot is the stored state and the load error.
func (g *publicationGate) snapshot() (pubgate.State, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state, g.loadErr
}

// Why the gate is armed (pubgate.State.Reason).
const (
	publishGateArmPromotion = "promotion"
	// A lease resume (ADR-0064 part D6c, "When the gate is armed"): the
	// lease history key says another node was granted the lease after this
	// one, or a grant by this node ID that this node does not know, or it
	// cannot be read as either.
	publishGateArmResumeOtherHolder    = "lease resume after another holder"
	publishGateArmResumeUnknownLineage = "lease resume after a grant to a lineage this node does not know"
	publishGateArmResumeMalformed      = "lease resume: the lease history is unreadable"
	publishGateArmResumeUnrecorded     = "lease resume: the fencing backend does not record the lease history"
	publishGateArmResumeUndecided      = "lease resume after an earlier grant whose arming decision was not recorded"
	// A legacy resume on asserted authority (ADR-0064 part D6e): an
	// operator asserted that the standby is gone, so no evidence says the
	// standby did not lead meanwhile.
	publishGateArmAsserted = "legacy resume on an operator's assertion"
)

// arm arms the gate for activation l, durably before it returns: a state
// that cannot be written is an error and nothing changes, so the activation
// must not proceed (the rule for its lineage). The later triggers (a legacy
// resume on asserted authority, a standby stating an unknown lineage) add
// their reasons above.
//
// A zero l (a store with no ancestry persistence, which records no lineage)
// arms nothing.
func (g *publicationGate) arm(l ancestry.Lineage, src *pubgate.Source, reason string) error {
	if l.IsZero() {
		return nil
	}
	st := pubgate.Arm(l, src, reason, time.Now())
	g.mu.Lock()
	if err := g.writeLocked(st); err != nil {
		g.mu.Unlock()
		return fmt.Errorf("%w (%s): %w", errPublishGateNotPersisted, reason, err)
	}
	g.state = st
	g.mu.Unlock()
	from := "no followed lineage"
	if src != nil {
		from = fmt.Sprintf("promoted from lineage %s at version %d", ancestry.Lineage(src.Lineage), src.Cap)
	}
	logger.Printf("HA: publication gate armed (%s, lineage %s, %s)", reason, l, from)
	auditSystem("ha.publication_gate.arm", l.String(), reason+"; "+from)
	return nil
}

// disarmIf disarms the gate when it is still the one armed by lineage l at
// at (an arming in between is never disarmed by an older decision). The write
// is best effort: the gate is disarmed in memory either way. It reports
// whether it disarmed.
func (g *publicationGate) disarmIf(l ancestry.Lineage, at time.Time, reason string) bool {
	g.mu.Lock()
	if !g.state.Armed || g.state.Lineage != l || !g.state.At.Equal(at) {
		g.mu.Unlock()
		return false
	}
	st := pubgate.Disarm(reason, time.Now())
	if err := g.writeLocked(st); err != nil {
		logger.Printf("HA: publication gate state write failed on disarm (%v) — disarmed in memory", err)
	}
	g.state = st
	g.mu.Unlock()
	logger.Printf("HA: publication gate disarmed (%s)", reason)
	auditSystem("ha.publication_gate.disarm", l.String(), reason)
	return true
}

// undoArm disarms the gate a promotion armed for lineage l when that promotion
// did not complete.
func (g *publicationGate) undoArm(l ancestry.Lineage) {
	g.mu.Lock()
	st := g.state
	g.mu.Unlock()
	if st.Armed && st.Lineage == l {
		g.disarmIf(l, st.At, "the promotion that armed it did not complete")
	}
}

// forgetOnDemotion disarms in memory when this node stops leading. It runs
// under the HA lock, so it writes nothing: the stored state is not in effect
// on a node that does not lead, and the next leadership writes it anew.
func (g *publicationGate) forgetOnDemotion() {
	g.mu.Lock()
	if g.state.Armed {
		g.state = pubgate.Disarm("demotion", time.Now())
	}
	g.mu.Unlock()
}

// publicationGateLeader (whether this node is the HA leader, the only role in
// which the gate is in effect) and enrolledNodeIDs (the enrolled, non-revoked
// node IDs) are test seams: nil in production, where livePublishGateSeams
// derives both from the HA source and cluster store it resolves.
var (
	publicationGateLeader func() bool
	enrolledNodeIDs       func() []string
)

// publishGateSeams are the live inputs a disarm check reads: whether this node leads
// and the enrolled set. Resolved on the caller's goroutine, so a check that
// outlives its caller reads what it was started with.
type publishGateSeams struct {
	leader   func() bool
	enrolled func() []string
}

// livePublishGateSeams resolves globalHA (through haTopologySource) and
// globalClusterStore HERE, on the caller's goroutine, and closes over the
// objects, which lock for themselves: a check run later on another goroutine
// (maybeEvaluate's) never re-reads the globals. Capturing the functions alone
// is not enough, because a function that reads a global reads it when called.
func livePublishGateSeams() publishGateSeams {
	h, cs := haTopologySource(), globalClusterStore
	s := publishGateSeams{
		leader:   func() bool { return h != nil && h.IsLeader() },
		enrolled: func() []string { return enrolledNodeIDsOf(cs) },
	}
	if publicationGateLeader != nil {
		s.leader = publicationGateLeader
	}
	if enrolledNodeIDs != nil {
		s.enrolled = enrolledNodeIDs
	}
	return s
}

// effective is the state in effect: the stored state on the HA leader, unarmed
// elsewhere.
func (g *publicationGate) effective(leader func() bool) (pubgate.State, error) {
	st, err := g.snapshot()
	if st.Armed && !leader() {
		return pubgate.State{}, err
	}
	return st, err
}

// enrolledNodeIDsOf lists cs's enrolled, non-revoked node IDs.
func enrolledNodeIDsOf(cs *ClusterStore) []string {
	nodes := cs.ListNodes()
	ids := make([]string, 0, len(nodes))
	for i := range nodes {
		if nodes[i].Status == "revoked" || cs.IsRevoked(nodes[i].CertSerial) {
			continue
		}
		ids = append(ids, nodes[i].NodeID)
	}
	return ids
}

// trustedSeen is when each identity was last classified trusted, among the
// entries whose authenticating serial is still current.
func (t *dpClassTable) trustedSeen(current func(id, serial string) bool) map[string]time.Time {
	t.prune(current)
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]time.Time{}
	for id, e := range t.entries {
		if e.Class == classTrusted {
			out[id] = e.Seen
		}
	}
	return out
}

// disarmProgress is the effective state and, when armed, how many enrolled
// nodes there are and how many still block the automatic disarm.
func (g *publicationGate) disarmProgress(t *dpClassTable, in publishGateSeams) (st pubgate.State, enrolled, pending int, loadErr error) {
	st, loadErr = g.effective(in.leader)
	if !st.Armed {
		return st, 0, 0, loadErr
	}
	ids := in.enrolled()
	seen := t.trustedSeen(enrolledUnderSerial)
	pending = st.Pending(ids, func(id string) (time.Time, bool) { at, ok := seen[id]; return at, ok })
	return st, len(ids), pending, loadErr
}

// maybeDisarm disarms the gate, audited, once every enrolled node has been
// classified trusted since the arming (ADR-0064 part D, "Disarm"). Nothing is
// held and no report is recorded as evidence before the hold exists, so that
// is the whole condition. With no enrolled node it disarms at once.
func (g *publicationGate) maybeDisarm(t *dpClassTable, in publishGateSeams) {
	st, enrolled, pending, _ := g.disarmProgress(t, in)
	if !st.Armed || pending > 0 {
		return
	}
	g.disarmIf(st.Lineage, st.At, fmt.Sprintf("every enrolled data plane (%d) has reported a trusted version since the arming", enrolled))
}

// publicationGateStatusLines are the operator lines for the gate's state.
func publicationGateStatusLines(st pubgate.State, loadErr error, enrolled, pending int) []string {
	var lines []string
	if loadErr != nil {
		lines = append(lines, "the publication gate's stored state could not be read ("+loadErr.Error()+"): read as unarmed")
	}
	if !st.Armed {
		return lines
	}
	return append(lines, fmt.Sprintf(
		"the publication gate is armed since %s (%s): %d of %d enrolled data planes have reported a trusted version since; it disarms when all have (state only: nothing served depends on it yet)",
		st.At.UTC().Format(time.RFC3339), st.Reason, enrolled-pending, enrolled))
}

// promotionSource is the segment a promotion comes from: the record's newest
// segment or tombstone when it is capped (the record follows a leader, capped
// at the version this node applied). nil for a record that follows no leader
// (empty, resyncing, or this node's own leadership).
func (s *ConfigStore) promotionSource() *pubgate.Source {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ancestry.State != ancestry.Normal {
		return nil
	}
	var top ancestry.Segment
	for i := range s.ancestry.Segments {
		if s.ancestry.Segments[i].Last > top.Last {
			top = s.ancestry.Segments[i]
		}
	}
	for i := range s.ancestry.Tombstones {
		if s.ancestry.Tombstones[i].Last > top.Last {
			top = ancestry.Segment(s.ancestry.Tombstones[i])
		}
	}
	if top.End != ancestry.Capped || top.Last <= 0 {
		return nil
	}
	return &pubgate.Source{Lineage: top.Lineage, Cap: top.Last}
}

// resetForGenesis disarms a stored armed state at HA genesis: a new HA leader
// that is not a promotion starts unarmed. Best effort, like every disarm.
func (g *publicationGate) resetForGenesis() {
	g.mu.Lock()
	st := g.state
	g.mu.Unlock()
	if st.Armed {
		g.disarmIf(st.Lineage, st.At, "HA genesis: a new HA leader that is not a promotion starts unarmed")
	}
}

// publicationGateSource is the promoted-from segment in the status.
type publicationGateSource struct {
	Lineage    string `json:"lineage"`
	Cap        int64  `json:"cap"`
	WindowHigh int64  `json:"window_high"`
}

// addPublicationGateState fills the gate's state into the status.
func addPublicationGateState(out *dpClassStatus, g *publicationGate, t *dpClassTable) {
	st, enrolled, pending, loadErr := g.disarmProgress(t, livePublishGateSeams())
	if loadErr != nil {
		out.StateError = loadErr.Error()
	}
	if st.Armed {
		out.Armed = true
		out.ArmedAt = st.At.UTC().Format(time.RFC3339)
		out.ArmReason = st.Reason
		out.ArmedLineage = ancestry.Lineage(st.Lineage).String()
		if low, high, ok := st.Window(); ok {
			out.PromotedFrom = &publicationGateSource{Lineage: ancestry.Lineage(st.Source.Lineage).String(), Cap: low, WindowHigh: high}
		}
		out.DisarmEnrolled, out.DisarmPending = enrolled, pending
	}
	out.Lines = append(publicationGateStatusLines(st, loadErr, enrolled, pending), out.Lines...)
}

// resumeArmReason is why a lease-mode resume arms the gate, from what the lease
// history key held before this node's grant (ADR-0064 part D6c); "" when it
// does not arm. self is this node's candidate ID; own reports whether a
// history note names an activation of this node; pending, whether it names a
// grant of this node whose own decision was never recorded (its evidence is
// gone, so it arms).
//
// The ADR's rule is "arm iff the previous holder is another node, or its epoch
// is not the one this node last committed under". The second half is decided
// here by the note instead of a stored epoch: a grant to this node ID is this
// node's own only when it names a lineage this node activated. A grant this
// node never committed under but whose lineage it holds (a grant taken, then a
// crash before the commit) led nothing, so it does not arm; a grant naming a
// lineage this node never opened (a copy restored from its backup, or the
// copy this node was restored from) does. Strictly safer refinements:
//
//   - A history this node cannot read arms: the value is malformed, or the
//     backend refused the history key (an etcd role granted the lease key
//     alone), so nothing says no one else led. The gate disarms by itself
//     once every enrolled node has reported trusted since the arming.
//   - A grant recorded with no note (a build before this one) is not this
//     node's by name, so the first resume after the upgrade arms once.
//
// No previous value (a fresh cluster) does not arm.
func resumeArmReason(prev halease.Previous, self string, own, pending func(note string) bool) string {
	switch {
	case prev.Unrecorded:
		return publishGateArmResumeUnrecorded
	case !prev.Found:
		return ""
	case prev.Malformed:
		return publishGateArmResumeMalformed
	case prev.Holder != self:
		return publishGateArmResumeOtherHolder
	case pending(prev.Note):
		return publishGateArmResumeUndecided
	case !own(prev.Note):
		return publishGateArmResumeUnknownLineage
	}
	return ""
}

// armOnLeaseResume arms the gate for the lineage this node holds when a lease
// resume's history says so, durably before the leader role is visible. False
// means the gate could not be written and the resume must not proceed.
func (h *HAState) armOnLeaseResume(ev leaseGrantEvidence) bool {
	store, g := globalConfigStore, livePublicationGate()
	reason := h.leaseArmReason(ev, store, g)
	if reason != "" {
		if err := g.arm(store.heldLineage(), nil, reason); err != nil {
			logger.Printf("HA: leadership resume refused — %v", err)
			return false // the grant stays pending: a retry arms
		}
	}
	g.resolvePending()
	return true
}

// publishGateArmGenesis prefixes the reason of an arming made at HA genesis.
const publishGateArmGenesis = "HA genesis: "

// armOnGenesis is HA genesis's arming decision, taken from its own grant's
// evidence (CHAOS-146). ADR-0064 part D6b has genesis start unarmed because a
// new deployment has nothing to hold: on a fresh backend the grant reports no
// previous value and this arms nothing, so that case is unchanged. But
// `EnableAsLeader`'s only precondition is that THIS PROCESS holds no HA role,
// which the node-replacement runbook also satisfies — the former leader is
// gone, its data planes are still enrolled and still carry state from its
// lineage. The grant then reads exactly the previous value a resume arms on
// (`resumeArmReason`), and consumes it in the same transaction, so a genesis
// that ignored it would both start unarmed and destroy the evidence that says
// it must not.
//
// It reports whether the gate is armed, so the caller skips the genesis reset
// that would undo it, and the error of a write that refuses the enable. The
// pending record is cleared once the decision is durable, as a resume's is.
func (h *HAState) armOnGenesis(ev leaseGrantEvidence) (armed bool, err error) {
	store, g := globalConfigStore, livePublicationGate()
	if reason := h.leaseArmReason(ev, store, g); reason != "" {
		if err := g.arm(store.heldLineage(), nil, publishGateArmGenesis+reason); err != nil {
			logger.Printf("HA: enable refused — %v", err)
			return false, err // the grant stays pending: a retry arms
		}
		// Not `reason != ""` alone: a store with no ancestry persistence
		// records no lineage, and arm() then arms nothing.
		st, _ := g.snapshot()
		armed = st.Armed
	}
	g.resolvePending()
	return armed, nil
}

// leaseGrantEvidence is what a lease grant learned about the history before it
// (ADR-0064 part D6c/D6d): the previous value, the note this grant recorded,
// and whether that note's lineage was already pending before this attempt.
type leaseGrantEvidence struct {
	prev       halease.Previous
	note       string
	wasPending bool
}

// leaseArmReason is why a lease grant arms the gate, from its evidence: the
// resume rule (resumeArmReason), with "pending" read as the record stood
// before this attempt for the lineage this grant names.
func (h *HAState) leaseArmReason(ev leaseGrantEvidence, store *ConfigStore, g *publicationGate) string {
	h.mu.RLock()
	self := h.leaseCandidateID
	h.mu.RUnlock()
	pending := func(note string) bool {
		if note != "" && note == ev.note {
			return ev.wasPending
		}
		return g.pendingHolds(note)
	}
	return resumeArmReason(ev.prev, self, store.ownsLineage, pending)
}

// publishGateArmInPlace prefixes the reason of an arming made in place.
const publishGateArmInPlace = "in place: "

// armInPlace arms the gate for a leader that keeps running (ADR-0064 part D,
// "the running leader arms in place"): a new lineage, durable, then the
// arming for it, both before write authority returns. Later commits are on
// the new lineage; the one it replaces is closed at its last commit. It
// returns the lineage it opened.
func armInPlace(reason string) (ancestry.Lineage, error) {
	l, err := globalConfigStore.openLineage("publication gate armed in place ("+reason+")", true)
	if err != nil {
		return ancestry.Lineage{}, err
	}
	return l, livePublicationGate().arm(l, nil, publishGateArmInPlace+reason)
}

// recoveryArming is a lease recovery's decision from its grant's evidence
// (ADR-0064 part D6d): a grant after another holder (the resume rule) arms in
// place; either way the decision is durable before the pending record is
// cleared. False: the arming could not be written, so the recovered grant
// must not be installed.
func (h *HAState) recoveryArming(ev leaseGrantEvidence) bool {
	g := livePublicationGate()
	if reason := h.leaseArmReason(ev, globalConfigStore, g); reason != "" {
		if _, err := armInPlace(reason); err != nil {
			logger.Printf("HA: lease recovery not installing its grant — %v", err)
			return false // the grant stays pending: a later round arms
		}
	}
	g.resolvePending()
	return true
}
