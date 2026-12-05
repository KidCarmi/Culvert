package main

// ADR-0064 part D5a: classifying data-plane reports, and recording them
// without changing what is served.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ancestry"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

// freshDPClassTable gives the test an empty classification table.
func freshDPClassTable(t *testing.T) {
	t.Helper()
	orig := globalDPClassTable
	globalDPClassTable = &dpClassTable{entries: map[string]dpClassEntry{}}
	t.Cleanup(func() { globalDPClassTable = orig })
}

func lineageOf(fill byte) ancestry.Lineage {
	var l ancestry.Lineage
	for i := range l {
		l[i] = fill
	}
	return l
}

// taggedReport is a report of (l, v) with a digest and the tag ring's signing
// key makes over them.
func taggedReport(t *testing.T, ring provenance.Ring, l ancestry.Lineage, v int64) dpReport {
	t.Helper()
	digest := provenance.Digest([]byte("committed bytes"))
	key, _ := ring.Signing()
	tag, err := provenance.Tag(key, l, v, digest)
	if err != nil {
		t.Fatal(err)
	}
	return dpReport{Version: v, knownProvenance: knownProvenance{
		KnownLineage: l.String(), KnownDigest: hex.EncodeToString(digest[:]), KnownTag: hex.EncodeToString(tag[:]),
	}}
}

// Every row of the decision table, against a fixed verdict and a verifier that
// accepts only the one valid tag.
func TestReportClass_TheDecisionTable(t *testing.T) {
	ring := testRing(t, 3, 30)
	l := lineageOf(0x11)
	valid := taggedReport(t, ring, l, 9)
	forged := valid
	forged.KnownTag = strings.Repeat("00", provenance.TagSize)
	badDigest := valid
	badDigest.KnownDigest = "zz"
	shortDigest := valid
	shortDigest.KnownDigest = "abcd"
	noTag := valid
	noTag.KnownTag = ""
	badLineage := valid
	badLineage.KnownLineage = "not-hex"

	cases := []struct {
		name        string
		verdict     ancestry.Verdict
		rep         dpReport
		want        reportClass
		lineageLess bool
	}{
		{"holds nothing", ancestry.Absent, dpReport{Version: 0, knownProvenance: valid.knownProvenance}, classHoldsNothing, false},
		{"no lineage", ancestry.Ancestor, dpReport{Version: 9}, classUnknown, true},
		{"malformed lineage", ancestry.Ancestor, badLineage, classUnknown, false},
		{"ancestor, no tag needed", ancestry.Ancestor, noTag, classTrusted, false},
		{"ancestor, forged tag", ancestry.Ancestor, forged, classTrusted, false},
		{"beyond capped, valid tag", ancestry.BeyondCapped, valid, classNotAncestry, false},
		{"absent, valid tag", ancestry.Absent, valid, classNotAncestry, false},
		{"beyond closed, valid tag", ancestry.BeyondClosed, valid, classContradiction, false},
		{"beyond capped, forged tag", ancestry.BeyondCapped, forged, classUnknown, false},
		{"absent, no tag", ancestry.Absent, noTag, classUnknown, false},
		{"beyond closed, forged tag", ancestry.BeyondClosed, forged, classUnknown, false},
		{"beyond capped, malformed digest", ancestry.BeyondCapped, badDigest, classUnknown, false},
		{"beyond capped, short digest", ancestry.BeyondCapped, shortDigest, classUnknown, false},
		{"unknown verdict, valid tag", ancestry.Unknown, valid, classUnknown, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := reportClassifier{
				lookup: func(gotL ancestry.Lineage, v int64) ancestry.Verdict {
					if gotL != l || v != 9 {
						t.Fatalf("looked up (%s, %d)", gotL, v)
					}
					return tc.verdict
				},
				verify: func(tag []byte, l ancestry.Lineage, v int64, d [provenance.DigestSize]byte) bool {
					return ring.Verify(tag, l, v, d)
				},
			}
			got, lineageLess := c.classify(tc.rep)
			if got != tc.want || lineageLess != tc.lineageLess {
				t.Fatalf("class %s lineage-less %v, want %s %v", got, lineageLess, tc.want, tc.lineageLess)
			}
		})
	}
}

// Against this node's real record and keyring: inside a segment is trusted, a
// valid tag above a capped segment or on an absent lineage is not ancestry,
// above a closed segment a contradiction, and a tag this ring did not make is
// unknown.
func TestReportClass_AgainstTheLiveRecordAndRing(t *testing.T) {
	ring := testRing(t, 5, 50)
	holdSigningRing(t, ring)
	setupDeltaStore(t)
	own, capped, absent := lineageOf(0x21), lineageOf(0x22), lineageOf(0x23)
	globalConfigStore.mu.Lock()
	globalConfigStore.ancestry = ancestry.Record{Segments: []ancestry.Segment{
		{Lineage: capped, First: 10, Last: 20, End: ancestry.Capped},
		{Lineage: own, First: 30, Last: 40, End: ancestry.Closed},
	}}
	globalConfigStore.mu.Unlock()
	c := liveReportClassifier()
	other := testRing(t, 6, 60)
	for _, tc := range []struct {
		name string
		rep  dpReport
		want reportClass
	}{
		{"own segment", taggedReport(t, ring, own, 35), classTrusted},
		{"capped segment", taggedReport(t, ring, capped, 20), classTrusted},
		{"above the cap", taggedReport(t, ring, capped, 21), classNotAncestry},
		{"absent lineage", taggedReport(t, ring, absent, 5), classNotAncestry},
		{"above a closed last", taggedReport(t, ring, own, 41), classContradiction},
		{"another ring's tag", taggedReport(t, other, capped, 21), classUnknown},
	} {
		if got, _ := c.classify(tc.rep); got != tc.want {
			t.Fatalf("%s: class %s, want %s", tc.name, got, tc.want)
		}
	}
	globalConfigStore.mu.Lock()
	globalConfigStore.ancestry.State = ancestry.Resyncing
	globalConfigStore.mu.Unlock()
	if got, _ := c.classify(taggedReport(t, ring, own, 35)); got != classUnknown {
		t.Fatalf("a resyncing record trusts nothing: class %s", got)
	}
}

// No ring held: a tag never verifies, so nothing is evidence.
func TestReportClass_NoRingVerifiesNothing(t *testing.T) {
	freshKeyring(t)
	ring := testRing(t, 7, 70)
	rep := taggedReport(t, ring, lineageOf(0x31), 4)
	tag, _ := hex.DecodeString(rep.KnownTag)
	d, _ := hex.DecodeString(rep.KnownDigest)
	if globalProvenanceKeyring.verify(tag, lineageOf(0x31), 4, [provenance.DigestSize]byte(d)) {
		t.Fatal("a tag verified with no ring held")
	}
	holdRing(globalProvenanceKeyring, t.TempDir(), ring)
	if !globalProvenanceKeyring.verify(tag, lineageOf(0x31), 4, [provenance.DigestSize]byte(d)) {
		t.Fatal("the held ring's tag does not verify")
	}
}

// enrolNode enrols id under serial (hex) in a fresh cluster store and returns
// a context authenticated by that certificate.
func enrolNode(t *testing.T, id string, serial int64) context.Context {
	t.Helper()
	s := big.NewInt(serial)
	globalClusterStore.mu.Lock()
	globalClusterStore.st.Nodes[id] = &EnrolledNode{NodeID: id, CertSerial: s.Text(16)}
	globalClusterStore.mu.Unlock()
	return ctxWithPeerCert(makeTestLeafCert(t, s))
}

// A report is recorded for the enrolled node whose certificate authenticated
// it, on GetConfig (the fast path included), GetConfigDelta and the heartbeat,
// and the reply is what it is today: classification serves nothing.
func TestReportClass_RecordedOnEveryRPCWithoutChangingTheReply(t *testing.T) {
	resetCPSecurityTestGlobals(t)
	freshDPClassTable(t)
	ring := testRing(t, 8, 80)
	holdSigningRing(t, ring)
	svc := setupDeltaStore(t, []string{"a.example"}, []string{"a.example", "b.example"})
	cur := globalConfigStore.Version()
	absent := lineageOf(0x41)
	ctx := enrolNode(t, "node-a", 0xa1)

	// A valid tag on a lineage this record does not hold, below the committed
	// version: not ancestry, and still served the full snapshot (no unarmed
	// rule yet).
	rep := taggedReport(t, ring, absent, cur-1)
	req, _ := json.Marshal(getConfigRequest{KnownVersion: rep.Version, knownProvenance: rep.knownProvenance})
	raw, err := svc.GetConfig(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	var full ConfigSnapshot
	if err := json.Unmarshal(raw, &full); err != nil || full.Version != cur {
		t.Fatalf("GetConfig no longer serves the snapshot (version %d, err %v)", full.Version, err)
	}
	assertEntry(t, "node-a", classNotAncestry, rep.Version)

	// The fast path records too.
	rep = taggedReport(t, ring, absent, cur)
	req, _ = json.Marshal(getConfigRequest{KnownVersion: cur, knownProvenance: rep.knownProvenance})
	raw, err = svc.GetConfig(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"config_unchanged":true`) {
		t.Fatalf("fast path reply %s", raw)
	}
	assertEntry(t, "node-a", classNotAncestry, cur)

	// GetConfigDelta: a node stating no lineage is recorded as lineage-less
	// unknown and gets the delta it gets today.
	if r := callDelta(t, svc, ctx, cur-1); r.Mode != "delta" {
		t.Fatalf("delta mode %q", r.Mode)
	}
	assertEntry(t, "node-a", classUnknown, cur-1)

	// The heartbeat, accounted to the node its certificate authenticates.
	rep = taggedReport(t, ring, absent, cur-1)
	report := MetricsReport{NodeID: "node-a", ConfigVersion: rep.Version, knownProvenance: rep.knownProvenance}
	body, _ := json.Marshal(report)
	if _, err := svc.PushMetrics(ctx, body); err != nil {
		t.Fatal(err)
	}
	assertEntry(t, "node-a", classNotAncestry, rep.Version)
}

func assertEntry(t *testing.T, id string, class reportClass, version int64) {
	t.Helper()
	globalDPClassTable.mu.Lock()
	e, ok := globalDPClassTable.entries[id]
	globalDPClassTable.mu.Unlock()
	if !ok || e.Class != class || e.Version != version {
		t.Fatalf("entry for %s: %+v (present %v), want %s at v%d", id, e, ok, class, version)
	}
}

// Who a report is accounted to: an unenrolled or revoked certificate and an
// unauthenticated caller outside --cluster-insecure are not recorded; under
// --cluster-insecure a caller is accounted to the node ID it states, or to its
// address, never with a serial (never evidence).
func TestReportClass_Identity(t *testing.T) {
	resetCPSecurityTestGlobals(t)
	enrolled := enrolNode(t, "node-b", 0xb1)
	if id, serial, ok := reportIdentity(enrolled, "spoofed"); !ok || id != "node-b" || serial != "b1" {
		t.Fatalf("enrolled: (%q, %q, %v)", id, serial, ok)
	}
	stranger := ctxWithPeerCert(makeTestLeafCert(t, big.NewInt(0xc1)))
	if _, _, ok := reportIdentity(stranger, "node-b"); ok {
		t.Fatal("an unenrolled certificate was recorded")
	}
	globalClusterStore.mu.Lock()
	globalClusterStore.st.Revoked = append(globalClusterStore.st.Revoked, RevokedCert{CertSerial: "b1", NodeID: "node-b"})
	globalClusterStore.mu.Unlock()
	if _, _, ok := reportIdentity(enrolled, ""); ok {
		t.Fatal("a revoked certificate was recorded")
	}
	if _, _, ok := reportIdentity(deltaCtx("198.51.100.7"), "node-x"); ok {
		t.Fatal("an unauthenticated caller was recorded outside --cluster-insecure")
	}
	orig := clusterInsecure
	t.Cleanup(func() { clusterInsecure = orig })
	clusterInsecure = true
	if id, serial, ok := reportIdentity(deltaCtx("198.51.100.7"), "node-x"); !ok || id != "node-x" || serial != "" {
		t.Fatalf("insecure, stated: (%q, %q, %v)", id, serial, ok)
	}
	if id, serial, ok := reportIdentity(deltaCtx("198.51.100.7"), ""); !ok || id != "ip:198.51.100.7" || serial != "" {
		t.Fatalf("insecure, address: (%q, %q, %v)", id, serial, ok)
	}
	if _, _, ok := reportIdentity(context.Background(), ""); ok {
		t.Fatal("insecure, no address: recorded")
	}
}

// The table is bounded: a new identity beyond the cap is counted, not
// stored, while a known one keeps being updated.
func TestReportClass_TheTableIsBounded(t *testing.T) {
	tab := &dpClassTable{entries: map[string]dpClassEntry{}}
	for i := 0; i < dpClassTableCap; i++ {
		tab.note("n"+big.NewInt(int64(i)).String(), dpClassEntry{Class: classTrusted})
	}
	tab.note("one-too-many", dpClassEntry{Class: classUnknown})
	if _, ok := tab.entries["one-too-many"]; ok || tab.overflow != 1 || len(tab.entries) != dpClassTableCap {
		t.Fatalf("overflow %d, entries %d", tab.overflow, len(tab.entries))
	}
	tab.note("n0", dpClassEntry{Class: classNotAncestry})
	if tab.entries["n0"].Class != classNotAncestry || tab.overflow != 1 {
		t.Fatal("a known identity was not updated while full")
	}
}

// The status prunes a node that is no longer enrolled under the serial that
// authenticated its report (removed, re-enrolled, revoked), keeps
// unauthenticated identities, and counts and lists by class.
func TestReportClass_Status(t *testing.T) {
	tab := &dpClassTable{entries: map[string]dpClassEntry{
		"kept":       {Class: classNotAncestry, Version: 7, Lineage: "aa", Serial: "1"},
		"reenrolled": {Class: classContradiction, Serial: "2"},
		"trusted":    {Class: classTrusted, Serial: "3"},
		"old-build":  {Class: classUnknown, LineageLess: true, Serial: "4"},
		"ip:x":       {Class: classContradiction},
	}}
	current := map[string]string{"kept": "1", "reenrolled": "22", "trusted": "3", "old-build": "4"}
	st := tab.status(func(id, serial string) bool { return current[id] == serial })
	if _, ok := tab.entries["reenrolled"]; ok {
		t.Fatal("a re-enrolled node's entry was kept")
	}
	if st.Armed || st.Classes["not_ancestry"] != 1 || st.Classes["contradiction"] != 1 ||
		st.Classes["trusted"] != 1 || st.Classes["unknown"] != 1 || st.LineageLess != 1 {
		t.Fatalf("status %+v", st)
	}
	var ids []string
	for _, n := range st.Nodes {
		ids = append(ids, n.NodeID+"="+n.Class)
	}
	if got := strings.Join(ids, ","); got != "ip:x=contradiction,kept=not_ancestry,old-build=unknown" {
		t.Fatalf("nodes %s", got)
	}
	lines := strings.Join(st.Lines, "\n")
	for _, want := range []string{"1 data plane holds a tagged version that is not an ancestor",
		"1 data plane holds a tag that contradicts", "1 data plane states no lineage"} {
		if !strings.Contains(lines, want) {
			t.Fatalf("lines missing %q:\n%s", want, lines)
		}
	}
	tab.overflow = 3
	if st := tab.status(func(string, string) bool { return true }); !strings.Contains(strings.Join(st.Lines, "\n"), "table is full") || st.Overflow != 3 {
		t.Fatalf("overflow not shown: %+v", st)
	}
}

// GET /api/cluster/ha carries the gate's classification status, and the reply
// matches the OpenAPI contract.
func TestReportClass_HAStatusCarriesIt(t *testing.T) {
	freshDPClassTable(t)
	globalDPClassTable.note("ip:y", dpClassEntry{Class: classNotAncestry, Version: 12, Lineage: lineageOf(0x51).String()})
	rec := httptest.NewRecorder()
	apiClusterHA(rec, viewerReqM(http.MethodGet, "/api/cluster/ha"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d", rec.Code)
	}
	if err := loadContract(t).ValidateJSONResponse("GET", "/api/cluster/ha", rec.Code, rec.Body.Bytes()); err != nil {
		t.Fatalf("response does not match the OpenAPI contract: %v", err)
	}
	var got struct {
		Gate dpClassStatus `json:"publication_gate"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Gate.Armed || got.Gate.Classes["not_ancestry"] != 1 || len(got.Gate.Nodes) != 1 ||
		got.Gate.Nodes[0].NodeID != "ip:y" || len(got.Gate.Lines) != 1 {
		t.Fatalf("publication_gate %+v", got.Gate)
	}
}

// The live pruning predicate: a node is current only while enrolled, not
// revoked, under the serial that authenticated its entry.
func TestReportClass_PrunesAgainstTheClusterStore(t *testing.T) {
	resetCPSecurityTestGlobals(t)
	enrolNode(t, "node-c", 0xc2)
	enrolNode(t, "node-d", 0xd1)
	tab := &dpClassTable{entries: map[string]dpClassEntry{
		"node-c": {Class: classNotAncestry, Serial: "c1"}, // re-enrolled since (now c2)
		"node-d": {Class: classNotAncestry, Serial: "d1"},
		"node-e": {Class: classNotAncestry, Serial: "e1"}, // removed
		"node-f": {Class: classNotAncestry, Serial: "d1"}, // another node's serial
	}}
	tab.status(enrolledUnderSerial)
	if len(tab.entries) != 1 {
		t.Fatalf("entries left %v, want only node-d", tab.entries)
	}
	if _, ok := tab.entries["node-d"]; !ok {
		t.Fatal("a current node was pruned")
	}
}

// The status lists at most dpClassStatusNodeLimit non-trusted nodes, the
// first by ID, while the counts cover them all.
func TestReportClass_TheNodeListIsBounded(t *testing.T) {
	tab := &dpClassTable{entries: map[string]dpClassEntry{}}
	for i := 0; i < dpClassStatusNodeLimit+5; i++ {
		tab.note(fmt.Sprintf("n%03d", i), dpClassEntry{Class: classUnknown})
	}
	st := tab.status(func(string, string) bool { return true })
	if len(st.Nodes) != dpClassStatusNodeLimit || st.Nodes[0].NodeID != "n000" ||
		st.Classes["unknown"] != dpClassStatusNodeLimit+5 {
		t.Fatalf("nodes %d (first %q), unknown %d", len(st.Nodes), st.Nodes[0].NodeID, st.Classes["unknown"])
	}
}
