package ancestry

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"math/rand"
	"strings"
	"testing"
)

func lin(n uint32) Lineage {
	var l Lineage
	binary.BigEndian.PutUint32(l[:4], n)
	l[15] = 0xA5 // never zero
	return l
}

func linIndex(l Lineage) uint32 { return binary.BigEndian.Uint32(l[:4]) }

func mustActivate(t *testing.T, r *Record, l Lineage, versions ...int64) {
	t.Helper()
	if err := r.Activate(l); err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if err := r.Commit(l, v); err != nil {
			t.Fatal(err)
		}
	}
}

// The decision table's inputs, one case per verdict path.
func TestLookup_EveryVerdict(t *testing.T) {
	a, b, c, gone, empty := lin(1), lin(2), lin(3), lin(9), lin(4)
	var leader Record
	mustActivate(t, &leader, a, 10, 11, 12)
	rec, err := FollowLeader(leader, a, 11) // capped at the applied watermark 11
	if err != nil {
		t.Fatal(err)
	}
	mustActivate(t, &rec, b, 20, 21) // this node later leads on b, then restarts
	mustActivate(t, &rec, empty)     // led, committed nothing, restarted
	mustActivate(t, &rec, c, 30)     // b is closed at 21; c is open at 30
	rec.Horizon = 5

	cases := []struct {
		name string
		l    Lineage
		v    int64
		want Verdict
	}{
		{"capped, inside", a, 11, Ancestor},
		{"capped, above the watermark", a, 12, BeyondCapped},
		{"capped, below its first", a, 9, Unknown},
		{"closed, inside", b, 20, Ancestor},
		{"closed, above its exact last", b, 22, BeyondClosed},
		{"open, inside", c, 30, Ancestor},
		{"open, above its exact last", c, 31, BeyondClosed},
		{"empty closed segment (exact last 0)", empty, 1, BeyondClosed},
		{"empty segment, zero version", empty, 0, Unknown},
		{"empty segment, negative version", empty, -1, Unknown},
		{"absent lineage above the horizon", gone, 6, Absent},
		{"absent lineage at the horizon", gone, 5, Unknown},
		{"zero lineage", Lineage{}, 30, Unknown},
		{"zero version", c, 0, Unknown},
		{"negative version", c, -1, Unknown},
		{"max version", c, math.MaxInt64, BeyondClosed},
	}
	for _, tc := range cases {
		if got := rec.Lookup(tc.l, tc.v); got != tc.want {
			t.Errorf("%s: Lookup(%d) = %d, want %d", tc.name, tc.v, got, tc.want)
		}
	}

	rec.State = Resyncing
	for _, tc := range cases {
		if got := rec.Lookup(tc.l, tc.v); got != Unknown {
			t.Errorf("resyncing, %s: %d, want Unknown (a resync trusts nothing)", tc.name, got)
		}
	}
}

func TestActivateAndCommit(t *testing.T) {
	var r Record
	if err := r.Activate(Lineage{}); err == nil {
		t.Error("a zero lineage was activated")
	}
	mustActivate(t, &r, lin(1))
	if got := r.Lookup(lin(1), 1); got != BeyondClosed {
		t.Errorf("an open segment that committed nothing (exact last 0) reads %d, want BeyondClosed", got)
	}
	if err := r.Commit(lin(1), 7); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit(lin(1), 7); err == nil {
		t.Error("a version not above the last was committed")
	}
	if err := r.Activate(lin(1)); err == nil {
		t.Error("a recorded lineage was activated again")
	}
	mustActivate(t, &r, lin(2))
	if r.Segments[0].End != Closed || r.Segments[1].End != Open {
		t.Fatalf("activation did not close the previous segment: %+v", r.Segments)
	}
	if err := r.Commit(lin(1), 8); err == nil {
		t.Error("a closed segment accepted a commit")
	}
	if err := r.Commit(lin(3), 8); err == nil {
		t.Error("an unknown lineage accepted a commit")
	}
	r.Tombstones = []Tombstone{{Lineage: lin(4), First: 1, Last: 1, End: Closed}}
	if err := r.Activate(lin(4)); err == nil {
		t.Error("a tombstoned lineage was activated again")
	}
}

func TestFollowLeader(t *testing.T) {
	var leader Record
	mustActivate(t, &leader, lin(1), 5)
	mustActivate(t, &leader, lin(2), 10, 11, 12)
	got, err := FollowLeader(leader, lin(2), 12)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Segments[1]; s.End != Capped || s.First != 10 || s.Last != 12 {
		t.Fatalf("capped segment = %+v", s)
	}
	if leader.Segments[1].End != Open {
		t.Fatal("FollowLeader changed the leader's record")
	}
	for name, tc := range map[string]struct {
		rec     Record
		l       Lineage
		applied int64
	}{
		"applied above the leader's last":  {leader, lin(2), 13},
		"applied below the leader's first": {leader, lin(2), 9},
		"lineage not open on the leader":   {leader, lin(1), 5},
		"lineage absent":                   {leader, lin(3), 5},
		"resyncing leader":                 {Record{State: Resyncing, Segments: leader.Segments}, lin(2), 12},
	} {
		if _, err := FollowLeader(tc.rec, tc.l, tc.applied); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var empty Record
	mustActivate(t, &empty, lin(4))
	if _, err := FollowLeader(empty, lin(4), 1); err == nil {
		t.Error("a leader segment that committed nothing was followed")
	}
}

func TestMaxLast(t *testing.T) {
	var r Record
	mustActivate(t, &r, lin(1), 40)
	mustActivate(t, &r, lin(2), 50)
	r.Tombstones = []Tombstone{{Lineage: lin(3), First: 60, Last: 70, End: Closed}}
	if got := r.MaxLast(); got != 70 {
		t.Fatalf("MaxLast = %d, want 70", got)
	}
	r.Horizon = 90
	if got := r.MaxLast(); got != 90 {
		t.Fatalf("MaxLast = %d, want the horizon 90", got)
	}
}

// 65 activations: the oldest unpinned segment becomes a tombstone; pinned
// and open segments stay; a tombstone answers exactly as its segment did.
func TestCompact_SegmentsBecomeTombstonesWithPins(t *testing.T) {
	var r Record
	for i := uint32(1); i <= MaxSegments+2; i++ {
		mustActivate(t, &r, lin(i), int64(i)*10, int64(i)*10+1)
	}
	before := r.Clone()
	pinned := lin(1)
	r.Compact(func(l Lineage) bool { return l == pinned })
	// The newest 64 stay, plus the pinned one outside them: only lineage 2,
	// outside the newest 64 and unpinned, is compacted.
	if len(r.Segments) != MaxSegments+1 || len(r.Tombstones) != 1 {
		t.Fatalf("segments=%d tombstones=%d", len(r.Segments), len(r.Tombstones))
	}
	if r.Segments[0].Lineage != pinned {
		t.Fatal("the pinned segment was compacted")
	}
	if r.Tombstones[0].Lineage != lin(2) {
		t.Fatalf("not the oldest unpinned segment: %+v", r.Tombstones)
	}
	// A decoded record may hold its open segment anywhere: oldest, it still
	// stays.
	openOldest := Record{Segments: append([]Segment{{Lineage: lin(1000), End: Open}}, before.Segments[:len(before.Segments)-1]...)}
	openOldest.Segments[len(openOldest.Segments)-1].End = Closed
	if err := openOldest.Validate(); err != nil {
		t.Fatal(err)
	}
	openOldest.Compact(nil)
	if openOldest.Segments[0].Lineage != lin(1000) {
		t.Fatal("an open segment outside the newest was compacted")
	}
	pinnedInside := before.Clone() // a pin inside the newest 64 does not make room for an older one
	pinnedInside.Compact(func(l Lineage) bool { return l == lin(30) })
	if len(pinnedInside.Segments) != MaxSegments || len(pinnedInside.Tombstones) != 2 {
		t.Fatalf("pin inside the newest: segments=%d tombstones=%d", len(pinnedInside.Segments), len(pinnedInside.Tombstones))
	}
	if r.Segments[len(r.Segments)-1].End != Open {
		t.Fatal("the open segment was compacted")
	}
	for i := uint32(1); i <= MaxSegments+2; i++ {
		for _, v := range []int64{int64(i)*10 - 1, int64(i) * 10, int64(i)*10 + 1, int64(i)*10 + 2} {
			if a, b := before.Lookup(lin(i), v), r.Lookup(lin(i), v); a != b {
				t.Errorf("lineage %d version %d: %d before compaction, %d after", i, v, a, b)
			}
		}
	}

	// Everything else pinned: nothing is compacted, not even the open segment
	// that is now the only candidate; the bound yields to the pins.
	all := before.Clone()
	open := lin(MaxSegments + 2)
	all.Compact(func(l Lineage) bool { return l != open })
	if len(all.Segments) != MaxSegments+2 || len(all.Tombstones) != 0 {
		t.Fatalf("pinned or open segments were compacted: segments=%d", len(all.Segments))
	}
}

// evidence reports whether a verdict can raise evidence (with a valid tag).
func evidence(v Verdict) bool { return v == BeyondCapped || v == Absent }

// allowed says which verdict transitions compaction may make (package doc).
func allowed(before, after Verdict) bool {
	switch before {
	case Ancestor:
		return after == Ancestor || after == Unknown
	case Unknown:
		return after == Unknown
	case BeyondCapped:
		return after == BeyondCapped || after == Unknown || after == Absent
	case BeyondClosed:
		return after == BeyondClosed || after == Unknown || after == Absent
	case Absent:
		return after == Absent || after == Unknown
	}
	return false
}

// versionOf is the first version activation k committed in the property run.
func versionOf(k uint32) int64 { return 101 + int64(k-1)*3 }

// growOne adds activation i: this node leading (an open segment that closes
// the previous one; every fifth commits nothing) or a followed leader (a
// capped segment).
func growOne(t *testing.T, r *Record, i uint32, followed bool) {
	t.Helper()
	l, v := lin(i), versionOf(i)
	if i%5 == 0 && !followed {
		mustActivate(t, r, l) // an activation that committed nothing
		return
	}
	if !followed {
		mustActivate(t, r, l, v, v+1)
		return
	}
	var leader Record
	mustActivate(t, &leader, l, v, v+1)
	next, err := FollowLeader(leader, l, v)
	if err != nil {
		t.Fatal(err)
	}
	for j := range r.Segments {
		if r.Segments[j].End == Open {
			r.Segments[j].End = Closed
		}
	}
	r.Segments = append(r.Segments, next.Segments...)
}

// checkCompaction compares every probed (lineage, version) before and after
// one compaction against the allowed transitions.
func checkCompaction(t *testing.T, before, after *Record, ks []uint32) {
	t.Helper()
	for _, k := range ks {
		for _, d := range []int64{-2, -1, 0, 1, 2, 1000} {
			ver := versionOf(k) + d
			a, b := before.Lookup(lin(k), ver), after.Lookup(lin(k), ver)
			switch {
			case !allowed(a, b):
				t.Fatalf("lineage %d v%d went %d -> %d", k, ver, a, b)
			case b == Ancestor && a != Ancestor:
				t.Fatalf("compaction trusted lineage %d v%d", k, ver)
			case evidence(b) && !evidence(a) && a != BeyondClosed: // the documented forgotten contradiction
				t.Fatalf("compaction created evidence for lineage %d v%d", k, ver)
			}
		}
	}
}

// probes are the lineages a check looks at: every one compaction just
// reached, plus a random sample of the rest.
func probes(rng *rand.Rand, i uint32) []uint32 {
	ks := make([]uint32, 0, 300)
	for k := i + 1; k >= 1 && k+80 > i; k-- {
		ks = append(ks, k)
	}
	for range 200 {
		ks = append(ks, rng.Uint32()%i+1)
	}
	return ks
}

// The owner's property (ADR-0064 test plan 6): over 4200 activations the
// trusted set only shrinks and compaction never creates evidence from a
// verdict that could not raise it (the one documented exception is a
// contradiction whose lineage is forgotten). Each compaction is checked
// against the record just before it; bounds are validated on every step.
func TestCompact_PropertyTrustedOnlyShrinksEvidenceNeverGrows(t *testing.T) {
	rng := rand.New(rand.NewSource(42)) //nolint:gosec // G404: deterministic test generator
	var r Record
	activations := uint32(MaxSegments + MaxTombstones + 40)
	for i := uint32(1); i <= activations; i++ {
		growOne(t, &r, i, i > 1 && rng.Uint32()%4 == 0)
		before := r.Clone()
		pinEvery := rng.Uint32()%50 + 7
		r.Compact(func(x Lineage) bool { return linIndex(x) < 256 && linIndex(x)%pinEvery == 0 })
		if err := r.Validate(); err != nil {
			t.Fatalf("activation %d: %v", i, err)
		}
		if i%97 == 0 || i+2 >= activations {
			checkCompaction(t, &before, &r, probes(rng, i))
		}
	}
	if len(r.Tombstones) != MaxTombstones || r.Horizon == 0 {
		t.Fatalf("the horizon was never reached: tombstones=%d horizon=%d", len(r.Tombstones), r.Horizon)
	}
	if got := r.Lookup(lin(1), versionOf(1)); got != Unknown {
		t.Fatalf("a lineage folded into the horizon reads %d, want Unknown", got)
	}
}

func TestEncodeDecode_RoundTrip(t *testing.T) {
	var r Record
	mustActivate(t, &r, lin(1), 3, 4)
	mustActivate(t, &r, lin(2), 9)
	r.Tombstones = []Tombstone{{Lineage: lin(7), First: 1, Last: 2, End: Capped}}
	r.Horizon = 1
	r.State = Resyncing
	data, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Encode(got)
	if !bytes.Equal(data, again) {
		t.Fatalf("round trip changed the record:\n%s\n%s", data, again)
	}
	if !strings.Contains(string(data), `"end":"capped"`) || !strings.Contains(string(data), `"state":"resyncing"`) {
		t.Fatalf("stored form not readable: %s", data)
	}
	empty, err := Encode(Record{})
	if err != nil || string(empty) != `{"format":1,"state":"normal","segments":[]}` {
		t.Fatalf("empty record = %s (%v)", empty, err)
	}
}

// A record Encode accepts, Decode accepts: a node never writes a file it
// cannot read back at the next start.
func TestEncode_RefusesWhatDecodeWould(t *testing.T) {
	var r Record
	for i := uint32(1); i <= MaxStoredSegments+1; i++ {
		r.Segments = append(r.Segments, Segment{Lineage: lin(i), First: 1, Last: 1, End: Closed})
	}
	if _, err := Encode(r); err == nil {
		t.Fatal("a record over MaxStoredSegments was encoded")
	}
	r.Segments = r.Segments[:MaxStoredSegments]
	data, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(data); err != nil {
		t.Fatalf("an encoded record at the bound does not decode: %v", err)
	}
}

func TestDecode_RefusesInvalidRecords(t *testing.T) {
	seg := func(l, end string, first, last int64) map[string]any {
		return map[string]any{"lineage": l, "first": first, "last": last, "end": end}
	}
	l1, l2 := lin(1).String(), lin(2).String()
	rec := func(state string, segs, tombs []map[string]any) string {
		b, _ := json.Marshal(map[string]any{"format": 1, "state": state, "segments": segs, "tombstones": tombs})
		return string(b)
	}
	many := make([]map[string]any, MaxStoredSegments+1)
	for i := range many {
		many[i] = seg(lin(uint32(i+1)).String(), "closed", 1, 1)
	}
	for name, data := range map[string]string{
		"not json":           `{`,
		"unknown format":     `{"format":2,"state":"normal","segments":[]}`,
		"missing format":     `{"state":"normal","segments":[]}`,
		"unknown state":      rec("trusting", nil, nil),
		"short lineage":      rec("normal", []map[string]any{seg("abcd", "open", 1, 1)}, nil),
		"non-hex lineage":    rec("normal", []map[string]any{seg(strings.Repeat("zz", 16), "open", 1, 1)}, nil),
		"zero lineage":       rec("normal", []map[string]any{seg(strings.Repeat("00", 16), "open", 1, 1)}, nil),
		"unknown end":        rec("normal", []map[string]any{seg(l1, "ajar", 1, 1)}, nil),
		"last below first":   rec("normal", []map[string]any{seg(l1, "closed", 5, 4)}, nil),
		"negative first":     rec("normal", []map[string]any{seg(l1, "closed", -1, 4)}, nil),
		"last without first": rec("normal", []map[string]any{seg(l1, "closed", 0, 4)}, nil),
		"two open":           rec("normal", []map[string]any{seg(l1, "open", 1, 1), seg(l2, "open", 2, 2)}, nil),
		"duplicate lineage":  rec("normal", []map[string]any{seg(l1, "closed", 1, 1)}, []map[string]any{seg(l1, "closed", 1, 1)}),
		"open tombstone":     rec("normal", nil, []map[string]any{seg(l1, "open", 1, 1)}),
		"too many segments":  rec("normal", many, nil),
		"negative horizon":   `{"format":1,"state":"normal","segments":[],"horizon":-1}`,
		"overflowing number": `{"format":1,"state":"normal","segments":[],"horizon":99999999999999999999}`,
		"upper-case lineage": rec("normal", []map[string]any{seg(strings.ToUpper(l1), "closed", 1, 1)}, nil),
	} {
		if _, err := Decode([]byte(data)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestParseLineage(t *testing.T) {
	var l Lineage
	for i := range l {
		l[i] = byte(0xA0 + i)
	}
	got, err := ParseLineage(l.String())
	if err != nil || got != l {
		t.Fatalf("round trip: %v %v", got, err)
	}
	for _, bad := range []string{"", "a0", strings.ToUpper(l.String()), l.String() + "00", "zz" + l.String()[2:], Lineage{}.String()} {
		if _, err := ParseLineage(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}
