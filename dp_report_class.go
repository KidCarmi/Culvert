package main

// ADR-0064 part D5a: classifying data-plane reports.
//
// A report is the (version, lineage, digest, tag) a data plane states on
// GetConfig, GetConfigDelta and the heartbeat (D4b). It is classified against
// this node's ancestry record and keyring, per the ADR's decision table:
//
//   - known_version 0: holds nothing.
//   - (lineage, version) inside the record: trusted. No tag is needed: a false
//     claim can only overwrite the claimant.
//   - a valid tag above a capped segment's or tombstone's last, or on a lineage
//     the record does not hold above its horizon: not ancestry.
//   - a valid tag above a closed (exact) last: a contradiction.
//   - everything else (no lineage, a missing or invalid tag outside the
//     record, an absent lineage at or below the horizon, a resyncing record):
//     unknown. Never evidence.
//
// This step only classifies and records. Nothing served changes: the unarmed
// rule ("a valid tag that is not ancestry is answered unchanged") lands with
// arming, because before arming every promotion would answer it to a data
// plane that applied a commit the standby never replicated, and no release
// exists yet to clear that node (recorded in the ADR status block).
//
// The table holds one in-memory entry per reporting identity, bounded, with an
// overflow counter; nothing is persisted and nothing is kept per version.

import (
	"context"
	"encoding/hex"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

// reportClass is a data-plane report's class (ADR-0064, "Decision").
type reportClass uint8

// Report classes.
const (
	classUnknown reportClass = iota
	classHoldsNothing
	classTrusted
	classNotAncestry
	classContradiction
)

func (c reportClass) String() string {
	switch c {
	case classHoldsNothing:
		return "holds_nothing"
	case classTrusted:
		return "trusted"
	case classNotAncestry:
		return "not_ancestry"
	case classContradiction:
		return "contradiction"
	default:
		return "unknown"
	}
}

// dpReport is what a data plane states about the version it holds.
type dpReport struct {
	Version int64
	knownProvenance
}

// reportClassifier holds what a report is classified against: the ancestry
// record's verdict and tag verification under the keyring.
type reportClassifier struct {
	lookup func(ancestry.Lineage, int64) ancestry.Verdict
	verify func(tag []byte, l ancestry.Lineage, v int64, digest [provenance.DigestSize]byte) bool
}

// liveReportClassifier classifies against this node's record and keyring.
func liveReportClassifier() reportClassifier {
	return reportClassifier{lookup: globalConfigStore.lookupAncestry, verify: globalProvenanceKeyring.verify}
}

// classify returns rep's class and whether it stated no lineage (an older
// build, or a node holding an untagged snapshot).
func (c reportClassifier) classify(rep dpReport) (class reportClass, lineageLess bool) {
	switch {
	case rep.Version == 0:
		return classHoldsNothing, false
	case rep.KnownLineage == "":
		return classUnknown, true
	}
	l, err := ancestry.ParseLineage(rep.KnownLineage)
	if err != nil {
		return classUnknown, false
	}
	switch c.lookup(l, rep.Version) {
	case ancestry.Ancestor:
		return classTrusted, false
	case ancestry.BeyondCapped, ancestry.Absent:
		if c.tagValid(rep, l) {
			return classNotAncestry, false
		}
	case ancestry.BeyondClosed:
		if c.tagValid(rep, l) {
			return classContradiction, false
		}
	}
	return classUnknown, false
}

// tagValid reports whether rep's tag verifies for its (lineage, version,
// digest). A malformed digest or tag is invalid.
func (c reportClassifier) tagValid(rep dpReport, l ancestry.Lineage) bool {
	digest, err := hex.DecodeString(rep.KnownDigest)
	if err != nil || len(digest) != provenance.DigestSize {
		return false
	}
	tag, err := hex.DecodeString(rep.KnownTag)
	if err != nil {
		return false
	}
	return c.verify(tag, l, rep.Version, [provenance.DigestSize]byte(digest))
}

// dpClassTableCap bounds the table: one entry per reporting identity.
const dpClassTableCap = 4096

// dpClassEntry is one identity's latest classified report.
type dpClassEntry struct {
	Class       reportClass
	LineageLess bool
	Version     int64
	Lineage     string
	// Serial is the certificate serial that authenticated the report; empty
	// for an unauthenticated (--cluster-insecure) identity. An entry whose
	// node now holds another serial (re-enrolled) or none is pruned: that
	// node must report again.
	Serial string
	Seen   time.Time
}

// dpClassTable is the in-memory per-identity table of classified reports.
type dpClassTable struct {
	mu       sync.Mutex
	entries  map[string]dpClassEntry
	overflow uint64 // reports from new identities refused while the table was full
}

var globalDPClassTable = &dpClassTable{entries: map[string]dpClassEntry{}}

// note records e for id, replacing what id had. A new identity is refused,
// and counted, while the table is full.
func (t *dpClassTable) note(id string, e dpClassEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.entries[id]; !ok && len(t.entries) >= dpClassTableCap {
		t.overflow++
		return
	}
	t.entries[id] = e
}

// reportIdentity is who a report is accounted to. An enrolled node whose
// current certificate authenticated the request is authenticated. Under
// --cluster-insecure a caller without a certificate is accounted to the node
// ID it states (the heartbeat) or to its address, never authenticated: its
// report can be classified, never be evidence (ADR-0064, "--cluster-insecure").
// Any other caller (an unenrolled bootstrap poll) is not recorded.
func reportIdentity(ctx context.Context, statedNodeID string) (id, serial string, ok bool) {
	if serial, has := peerCertSerial(ctx); has {
		nodeID, enrolled := globalClusterStore.EnrolledNodeForSerial(serial)
		return nodeID, serial, enrolled
	}
	if !clusterInsecure {
		return "", "", false
	}
	if statedNodeID != "" {
		return statedNodeID, "", true
	}
	if ip := peerSourceIP(ctx); ip != "" {
		return "ip:" + ip, "", true
	}
	return "", "", false
}

// noteDataPlaneReport classifies rep and records it for the caller's
// identity. It decides nothing about the reply.
func noteDataPlaneReport(ctx context.Context, statedNodeID string, rep dpReport) {
	id, serial, ok := reportIdentity(ctx, statedNodeID)
	if !ok {
		return
	}
	class, lineageLess := liveReportClassifier().classify(rep)
	globalDPClassTable.note(id, dpClassEntry{
		Class: class, LineageLess: lineageLess, Version: rep.Version,
		Lineage: rep.KnownLineage, Serial: serial, Seen: time.Now(),
	})
	globalPublicationGateAlerts.maybeEvaluate(globalDPClassTable, time.Now())
}

// prune drops authenticated entries whose node is no longer enrolled under
// the serial that authenticated them (removed, re-enrolled or revoked).
func (t *dpClassTable) prune(current func(id, serial string) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, e := range t.entries {
		if e.Serial != "" && !current(id, e.Serial) {
			delete(t.entries, id)
		}
	}
}

// enrolledUnderSerial reports whether id is enrolled under serial, not revoked.
func enrolledUnderSerial(id, serial string) bool {
	nodeID, ok := globalClusterStore.EnrolledNodeForSerial(serial)
	return ok && nodeID == id
}

// dpClassStatusNodeLimit bounds the per-node rows the status lists.
const dpClassStatusNodeLimit = 50

// dpClassNodeStatus is one non-trusted node in the status.
type dpClassNodeStatus struct {
	NodeID  string `json:"node_id"`
	Class   string `json:"class"`
	Version int64  `json:"version"`
	Lineage string `json:"lineage,omitempty"`
	Seen    string `json:"seen"`
}

// dpClassStatus is the publication gate's report-classification status.
type dpClassStatus struct {
	Armed bool `json:"armed"`
	// The gate's state (ADR-0064 part D6b); set only while armed, except
	// StateError.
	ArmedAt        string                 `json:"armed_at,omitempty"`
	ArmReason      string                 `json:"arm_reason,omitempty"`
	ArmedLineage   string                 `json:"armed_lineage,omitempty"`
	PromotedFrom   *publicationGateSource `json:"promoted_from,omitempty"`
	DisarmEnrolled int                    `json:"disarm_enrolled,omitempty"`
	DisarmPending  int                    `json:"disarm_pending,omitempty"`
	StateError     string                 `json:"state_error,omitempty"`

	Classes     map[string]int      `json:"classes"`
	LineageLess int                 `json:"lineage_less"`
	Overflow    uint64              `json:"overflow,omitempty"`
	Nodes       []dpClassNodeStatus `json:"nodes,omitempty"`
	Lines       []string            `json:"lines,omitempty"`
}

// status prunes stale identities and summarises the table: counts per class,
// the lineage-less aggregate, and the non-trusted nodes (bounded, by ID).
func (t *dpClassTable) status(current func(id, serial string) bool) dpClassStatus {
	t.prune(current)
	t.mu.Lock()
	defer t.mu.Unlock()
	st := dpClassStatus{Classes: map[string]int{}, Overflow: t.overflow}
	for id, e := range t.entries {
		st.Classes[e.Class.String()]++
		if e.LineageLess {
			st.LineageLess++
		}
		if e.Class == classTrusted || e.Class == classHoldsNothing {
			continue
		}
		st.Nodes = append(st.Nodes, dpClassNodeStatus{
			NodeID: id, Class: e.Class.String(), Version: e.Version,
			Lineage: e.Lineage, Seen: e.Seen.UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(st.Nodes, func(i, j int) bool { return st.Nodes[i].NodeID < st.Nodes[j].NodeID })
	if len(st.Nodes) > dpClassStatusNodeLimit {
		st.Nodes = st.Nodes[:dpClassStatusNodeLimit]
	}
	st.Lines = dpClassStatusLines(st)
	return st
}

// dpClassStatusLines are the operator-facing lines for the aggregate
// conditions the ADR names.
func dpClassStatusLines(st dpClassStatus) []string {
	var lines []string
	if n := st.Classes[classNotAncestry.String()]; n > 0 {
		lines = append(lines, plural(n, "data plane holds", "data planes hold")+
			" a tagged version that is not an ancestor of this control plane's configuration (a commit this node never received)")
	}
	if n := st.Classes[classContradiction.String()]; n > 0 {
		lines = append(lines, plural(n, "data plane holds", "data planes hold")+
			" a tag that contradicts the ancestry record (restore from backup, memory revert, or key compromise)")
	}
	if st.LineageLess > 0 {
		lines = append(lines, plural(st.LineageLess, "data plane states", "data planes state")+
			" no lineage (an older build or an untagged snapshot): an armed gate would keep it on its configuration until released")
	}
	if st.Overflow > 0 {
		lines = append(lines, "the classification table is full: reports from further nodes are not recorded")
	}
	return lines
}

// plural renders "1 <one>" or "n <many>".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// addPublicationGateStatus adds the gate's classification status to the HA
// status reply. The gate is never armed before the arming step.
func addPublicationGateStatus(resp map[string]any) {
	st := globalDPClassTable.status(enrolledUnderSerial)
	addPublicationGateState(&st, livePublicationGate(), globalDPClassTable)
	resp["publication_gate"] = st
	resp["preserved_snapshot"] = globalConfigStore.preservedSnapshotStatus() // ADR-0064 part D7a
	globalPublicationGateAlerts.maybeEvaluate(globalDPClassTable, time.Now())
}
