package pubgate

import (
	"strings"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	l1  = [16]byte{1}
	l2  = [16]byte{2}
	src = &Source{Lineage: l2, Cap: 41}
)

func TestArmAndDisarm(t *testing.T) {
	s := Arm(l1, src, "promotion", t0)
	if !s.Armed || s.Lineage != l1 || s.Reason != "promotion" || !s.At.Equal(t0) || *s.Source != *src {
		t.Fatalf("armed state %+v", s)
	}
	src.Cap = 99 // Arm copies the source
	if s.Source.Cap != 41 {
		t.Fatal("Arm kept a reference to the caller's source")
	}
	src.Cap = 41
	if lo, hi, ok := s.Window(); !ok || lo != 41 || hi != 41+Jump {
		t.Fatalf("window %d %d %v", lo, hi, ok)
	}
	d := Disarm("demotion", t0.Add(time.Hour))
	if d.Armed || d.Source != nil || d.Reason != "demotion" {
		t.Fatalf("disarmed state %+v", d)
	}
	if _, _, ok := d.Window(); ok {
		t.Fatal("an unarmed gate has a window")
	}
	if _, _, ok := Arm(l1, nil, "promotion", t0).Window(); ok {
		t.Fatal("a promotion with no source has a window")
	}
}

// Only a trusted classification seen at or after the arming counts; with no
// enrolled node nothing is pending; an unarmed gate has nothing pending.
func TestPending(t *testing.T) {
	s := Arm(l1, nil, "promotion", t0)
	seen := map[string]time.Time{
		"at-arming": t0,
		"after":     t0.Add(time.Second),
		"before":    t0.Add(-time.Second),
	}
	trusted := func(id string) (time.Time, bool) { at, ok := seen[id]; return at, ok }
	if n := s.Pending([]string{"at-arming", "after", "before", "never"}, trusted); n != 2 {
		t.Fatalf("pending %d, want 2 (before, never)", n)
	}
	if n := s.Pending(nil, trusted); n != 0 {
		t.Fatalf("pending %d with no enrolled node", n)
	}
	if n := Disarm("x", t0).Pending([]string{"never"}, trusted); n != 0 {
		t.Fatalf("an unarmed gate has %d pending", n)
	}
}

func TestStoredFormRoundTrips(t *testing.T) {
	for name, s := range map[string]State{
		"armed with source":    Arm(l1, src, "promotion", t0),
		"armed without source": Arm(l1, nil, "promotion", t0.Add(time.Nanosecond)),
		"disarmed":             Disarm("every enrolled data plane is trusted", t0),
	} {
		t.Run(name, func(t *testing.T) {
			b, err := Encode(s)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(b)
			if err != nil {
				t.Fatal(err)
			}
			if got.Armed != s.Armed || got.Lineage != s.Lineage || !got.At.Equal(s.At) || got.Reason != s.Reason ||
				(got.Source == nil) != (s.Source == nil) || (got.Source != nil && *got.Source != *s.Source) {
				t.Fatalf("round trip %+v -> %s -> %+v", s, b, got)
			}
		})
	}
	// A disarmed state stores no lineage or source.
	b, _ := Encode(State{Armed: false, Lineage: l1, Source: src, At: t0})
	if strings.Contains(string(b), "lineage") || strings.Contains(string(b), "source") {
		t.Fatalf("a disarmed state stored %s", b)
	}
}

func TestDecodeRejects(t *testing.T) {
	ok := `"at":"2026-12-05T10:00:00Z"`
	lin := `"lineage":"01000000000000000000000000000000"`
	for name, in := range map[string]string{
		"not json":         `{`,
		"no version":       `{` + ok + `}`,
		"future version":   `{"v":2,` + ok + `}`,
		"bad time":         `{"v":1,"at":"yesterday"}`,
		"armed no lineage": `{"v":1,"armed":true,` + ok + `}`,
		"short lineage":    `{"v":1,"armed":true,"lineage":"01",` + ok + `}`,
		"zero lineage":     `{"v":1,"armed":true,"lineage":"00000000000000000000000000000000",` + ok + `}`,
		"bad source":       `{"v":1,"armed":true,` + lin + `,"source":{"lineage":"zz","cap":3},` + ok + `}`,
		"source cap zero":  `{"v":1,"armed":true,` + lin + `,"source":{"lineage":"02000000000000000000000000000000","cap":0},` + ok + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			if s, err := Decode([]byte(in)); err == nil {
				t.Fatalf("accepted %s as %+v", in, s)
			}
		})
	}
	if s, err := Decode([]byte(`{"v":1,"armed":false,` + ok + `}`)); err != nil || s.Armed {
		t.Fatalf("a valid disarmed form: %+v %v", s, err)
	}
}
