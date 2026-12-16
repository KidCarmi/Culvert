package ancestry

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Retention bounds (ADR-0064 part D, "Retention and tombstones").
// MaxStoredSegments bounds a decoded record: pinned segments (the promotion
// source, inherited gates' capped segments, segments recorded reports refer
// to) may keep it above MaxSegments.
const (
	MaxSegments       = 64
	MaxTombstones     = 4096
	MaxStoredSegments = 1024
)

// Lineage identifies one activation of a control plane as leader. The zero
// value is not a lineage.
type Lineage [16]byte

// IsZero reports whether l is the zero value.
func (l Lineage) IsZero() bool { return l == Lineage{} }

// String is the lineage's hex form, as stored.
func (l Lineage) String() string { return hex.EncodeToString(l[:]) }

// End says how a segment's Last is known.
type End uint8

// Segment ends.
const (
	Open End = iota + 1
	Closed
	Capped
)

// State is the record's state word.
type State uint8

// Record states.
const (
	Normal State = iota
	// Resyncing: a bundle apply is in progress; nothing is trusted.
	Resyncing
)

// Segment is one lineage's ancestor range. First == 0 (with Last == 0) is an
// open segment that has committed nothing yet.
type Segment struct {
	Lineage Lineage
	First   int64
	Last    int64
	End     End
}

// Tombstone is a compacted segment: the same lineage, range and end.
type Tombstone Segment

// Record is the ancestry record. Segments and Tombstones are oldest first.
type Record struct {
	State      State
	Segments   []Segment
	Tombstones []Tombstone
	Horizon    int64
}

// Verdict is a reported (lineage, version) classified against a record.
type Verdict uint8

// Verdicts.
const (
	// Unknown: no conclusion (resyncing, zero lineage, a non-positive
	// version, below a known range, or a forgotten lineage at or below the
	// horizon). Never evidence.
	Unknown Verdict = iota
	// Ancestor: inside a segment or a tombstone's range.
	Ancestor
	// BeyondCapped: above the last of a capped segment or tombstone. Not an
	// ancestor of what this node holds.
	BeyondCapped
	// BeyondClosed: above the exact last of an open or closed segment or
	// tombstone. A contradiction of the record.
	BeyondClosed
	// Absent: a lineage in neither segments nor tombstones, above the
	// horizon. Not an ancestor of what this node holds.
	Absent
)

// Clone returns a deep copy.
func (r Record) Clone() Record {
	c := r
	c.Segments = append([]Segment(nil), r.Segments...)
	c.Tombstones = append([]Tombstone(nil), r.Tombstones...)
	return c
}

// Lookup classifies (l, v).
func (r *Record) Lookup(l Lineage, v int64) Verdict {
	if r.State != Normal || l.IsZero() || v <= 0 {
		return Unknown
	}
	if i := r.segmentIndex(l); i >= 0 {
		return classify(r.Segments[i], v)
	}
	if i := r.tombstoneIndex(l); i >= 0 {
		return classify(Segment(r.Tombstones[i]), v)
	}
	if v <= r.Horizon {
		return Unknown
	}
	return Absent
}

func classify(s Segment, v int64) Verdict {
	switch {
	case v < s.First:
		return Unknown
	case v <= s.Last:
		return Ancestor
	case s.End == Capped:
		return BeyondCapped
	default:
		return BeyondClosed
	}
}

func (r *Record) segmentIndex(l Lineage) int {
	for i := range r.Segments {
		if r.Segments[i].Lineage == l {
			return i
		}
	}
	return -1
}

func (r *Record) tombstoneIndex(l Lineage) int {
	for i := range r.Tombstones {
		if r.Tombstones[i].Lineage == l {
			return i
		}
	}
	return -1
}

// Activate opens a segment for a new activation l. Any open segment (an
// earlier activation of this node) is closed at its exact Last. l must not
// already be in the record.
func (r *Record) Activate(l Lineage) error {
	if l.IsZero() {
		return errors.New("ancestry: zero lineage")
	}
	if r.segmentIndex(l) >= 0 || r.tombstoneIndex(l) >= 0 {
		return fmt.Errorf("ancestry: lineage %s already recorded", l)
	}
	for i := range r.Segments {
		if r.Segments[i].End == Open {
			r.Segments[i].End = Closed
		}
	}
	r.Segments = append(r.Segments, Segment{Lineage: l, End: Open})
	return nil
}

// Commit records version v as committed on the open segment l. v must be
// above the segment's Last.
func (r *Record) Commit(l Lineage, v int64) error {
	i := r.segmentIndex(l)
	if i < 0 || r.Segments[i].End != Open {
		return fmt.Errorf("ancestry: lineage %s has no open segment", l)
	}
	s := &r.Segments[i]
	if v <= s.Last {
		return fmt.Errorf("ancestry: version %d is not above %d", v, s.Last)
	}
	if s.First == 0 {
		s.First = v
	}
	s.Last = v
	return nil
}

// FollowLeader returns the record a node holds after durably applying the
// bundle at version applied of leader lineage l: the leader's record with
// l's open segment capped at applied. The receiving node's own record plays
// no part (ADR-0064 part D, "Provenance argument").
func FollowLeader(leader Record, l Lineage, applied int64) (Record, error) {
	if leader.State != Normal {
		return Record{}, errors.New("ancestry: leader record is resyncing")
	}
	if err := leader.Validate(); err != nil {
		return Record{}, err
	}
	out := leader.Clone()
	i := out.segmentIndex(l)
	if i < 0 || out.Segments[i].End != Open {
		return Record{}, fmt.Errorf("ancestry: leader record has no open segment for %s", l)
	}
	s := &out.Segments[i]
	if s.First == 0 || applied < s.First || applied > s.Last {
		return Record{}, fmt.Errorf("ancestry: applied version %d outside the leader's segment %d..%d", applied, s.First, s.Last)
	}
	s.Last, s.End = applied, Capped
	return out, nil
}

// MaxLast is the highest version the record knows was issued: a version
// counter operand.
func (r *Record) MaxLast() int64 {
	m := r.Horizon
	for i := range r.Segments {
		m = max(m, r.Segments[i].Last)
	}
	for i := range r.Tombstones {
		m = max(m, r.Tombstones[i].Last)
	}
	return m
}

// Compact enforces the retention bounds: the newest MaxSegments segments
// stay, and so do the open segment and every segment for which pinned
// reports true; the rest become tombstones, oldest first. Beyond
// MaxTombstones the oldest tombstones fold into the horizon.
func (r *Record) Compact(pinned func(Lineage) bool) {
	if newest := len(r.Segments) - MaxSegments; newest > 0 {
		kept := r.Segments[:0:0]
		for i, s := range r.Segments {
			if i < newest && s.End != Open && (pinned == nil || !pinned(s.Lineage)) {
				r.Tombstones = append(r.Tombstones, Tombstone(s))
				continue
			}
			kept = append(kept, s)
		}
		r.Segments = kept
	}
	if n := len(r.Tombstones) - MaxTombstones; n > 0 {
		for _, t := range r.Tombstones[:n] {
			r.Horizon = max(r.Horizon, t.Last)
		}
		r.Tombstones = append(r.Tombstones[:0:0], r.Tombstones[n:]...)
	}
}

// Validate checks the record's invariants.
func (r *Record) Validate() error {
	if r.State != Normal && r.State != Resyncing {
		return fmt.Errorf("ancestry: state %d", r.State)
	}
	if r.Horizon < 0 {
		return errors.New("ancestry: negative horizon")
	}
	if len(r.Segments) > MaxStoredSegments || len(r.Tombstones) > MaxTombstones {
		return fmt.Errorf("ancestry: %d segments or %d tombstones exceed the bounds", len(r.Segments), len(r.Tombstones))
	}
	seen := make(map[Lineage]struct{}, len(r.Segments)+len(r.Tombstones))
	open := 0
	for i := range r.Segments {
		s := r.Segments[i]
		if err := validRange(s, seen); err != nil {
			return err
		}
		if s.End == Open {
			open++
		}
	}
	if open > 1 {
		return fmt.Errorf("ancestry: %d open segments", open)
	}
	for i := range r.Tombstones {
		t := Segment(r.Tombstones[i])
		if t.End == Open {
			return errors.New("ancestry: open tombstone")
		}
		if err := validRange(t, seen); err != nil {
			return err
		}
	}
	return nil
}

func validRange(s Segment, seen map[Lineage]struct{}) error {
	if s.Lineage.IsZero() {
		return errors.New("ancestry: zero lineage")
	}
	if _, dup := seen[s.Lineage]; dup {
		return fmt.Errorf("ancestry: lineage %s recorded twice", s.Lineage)
	}
	seen[s.Lineage] = struct{}{}
	if s.End < Open || s.End > Capped {
		return fmt.Errorf("ancestry: lineage %s: end %d", s.Lineage, s.End)
	}
	if s.First < 0 || s.Last < s.First || s.First == 0 && s.Last != 0 {
		return fmt.Errorf("ancestry: lineage %s: range %d..%d", s.Lineage, s.First, s.Last)
	}
	return nil
}

// Wire form. Lineages are hex strings; ends and the state are words, so the
// file is readable and a new value is refused rather than misread.

const recordFormat = 1

type wireSegment struct {
	Lineage string `json:"lineage"`
	First   int64  `json:"first"`
	Last    int64  `json:"last"`
	End     string `json:"end"`
}

type wireRecord struct {
	Format     int           `json:"format"`
	State      string        `json:"state"`
	Segments   []wireSegment `json:"segments"`
	Tombstones []wireSegment `json:"tombstones,omitempty"`
	Horizon    int64         `json:"horizon,omitempty"`
}

func endWord(e End) string {
	switch e {
	case Open:
		return "open"
	case Closed:
		return "closed"
	case Capped:
		return "capped"
	}
	return ""
}

func parseEnd(w string) (End, error) {
	switch w {
	case "open":
		return Open, nil
	case "closed":
		return Closed, nil
	case "capped":
		return Capped, nil
	}
	return 0, fmt.Errorf("ancestry: end %q", w)
}

func toWire(s Segment) wireSegment {
	return wireSegment{Lineage: s.Lineage.String(), First: s.First, Last: s.Last, End: endWord(s.End)}
}

// ParseLineage parses a lineage's canonical form (String): 32 lowercase hex
// digits, nonzero.
func ParseLineage(text string) (Lineage, error) {
	var l Lineage
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != len(l) || hex.EncodeToString(b) != text {
		return l, fmt.Errorf("ancestry: lineage %q", text)
	}
	copy(l[:], b)
	if l.IsZero() {
		return l, errors.New("ancestry: zero lineage")
	}
	return l, nil
}

func fromWire(w wireSegment) (Segment, error) {
	var s Segment
	var err error
	if s.Lineage, err = ParseLineage(w.Lineage); err != nil {
		return s, err
	}
	if s.End, err = parseEnd(w.End); err != nil {
		return s, err
	}
	s.First, s.Last = w.First, w.Last
	return s, nil
}

// Encode validates r and returns its stored form.
func Encode(r Record) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	w := wireRecord{Format: recordFormat, State: "normal", Segments: []wireSegment{}, Horizon: r.Horizon}
	if r.State == Resyncing {
		w.State = "resyncing"
	}
	for i := range r.Segments {
		w.Segments = append(w.Segments, toWire(r.Segments[i]))
	}
	for i := range r.Tombstones {
		w.Tombstones = append(w.Tombstones, toWire(Segment(r.Tombstones[i])))
	}
	return json.Marshal(w)
}

// Decode parses and validates a stored record. A record it cannot read is an
// error, never an empty record: the caller decides what trusting nothing
// means.
func Decode(data []byte) (Record, error) {
	var w wireRecord
	if err := json.Unmarshal(data, &w); err != nil {
		return Record{}, fmt.Errorf("ancestry: %w", err)
	}
	if w.Format != recordFormat {
		return Record{}, fmt.Errorf("ancestry: format %d", w.Format)
	}
	r := Record{Horizon: w.Horizon}
	switch w.State {
	case "normal":
	case "resyncing":
		r.State = Resyncing
	default:
		return Record{}, fmt.Errorf("ancestry: state %q", w.State)
	}
	if len(w.Segments) > MaxStoredSegments || len(w.Tombstones) > MaxTombstones {
		return Record{}, errors.New("ancestry: record exceeds its bounds")
	}
	for _, ws := range w.Segments {
		s, err := fromWire(ws)
		if err != nil {
			return Record{}, err
		}
		r.Segments = append(r.Segments, s)
	}
	for _, ws := range w.Tombstones {
		s, err := fromWire(ws)
		if err != nil {
			return Record{}, err
		}
		r.Tombstones = append(r.Tombstones, Tombstone(s))
	}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}
