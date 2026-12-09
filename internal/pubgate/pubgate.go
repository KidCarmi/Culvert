package pubgate

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Jump is the counter jump an arming makes above every trusted last it knows
// (ADR-0064 part D, "The version counter"); the diagnostic window's width.
const Jump int64 = 1 << 20

// formatVersion is the stored form's version.
const formatVersion = 1

// Source is the segment a promotion came from: the lineage this node followed
// and the version it had applied (a lower bound of what that leader issued).
type Source struct {
	Lineage [16]byte
	Cap     int64
}

// State is the gate's state. The zero value is unarmed.
type State struct {
	Armed bool
	// Lineage is the activation that armed the gate.
	Lineage [16]byte
	// At is when the gate last armed or disarmed.
	At time.Time
	// Reason is why it last armed or disarmed.
	Reason string
	// Source is the promoted-from segment; nil when the promotion followed no
	// lineage (an empty or resyncing record).
	Source *Source
}

// Arm returns the state armed by activation l at now for reason, with the
// promoted-from segment src (nil for none).
func Arm(l [16]byte, src *Source, reason string, now time.Time) State {
	var s *Source
	if src != nil {
		c := *src
		s = &c
	}
	return State{Armed: true, Lineage: l, At: now, Reason: reason, Source: s}
}

// Disarm returns the unarmed state at now for reason.
func Disarm(reason string, now time.Time) State {
	return State{At: now, Reason: reason}
}

// Window is the diagnostic window (cap, cap + Jump] of the promoted-from
// segment; ok is false when there is none.
func (s State) Window() (low, high int64, ok bool) {
	if !s.Armed || s.Source == nil {
		return 0, 0, false
	}
	return s.Source.Cap, s.Source.Cap + Jump, true
}

// Pending counts the enrolled nodes that block an automatic disarm: those with
// no trusted classification seen at or after the arming. trustedAt reports
// when a node was last classified trusted.
func (s State) Pending(enrolled []string, trustedAt func(nodeID string) (time.Time, bool)) int {
	if !s.Armed {
		return 0
	}
	n := 0
	for _, id := range enrolled {
		if at, ok := trustedAt(id); !ok || at.Before(s.At) {
			n++
		}
	}
	return n
}

// stored is the stored form.
type stored struct {
	V       int    `json:"v"`
	Armed   bool   `json:"armed"`
	Lineage string `json:"lineage,omitempty"`
	At      string `json:"at"`
	Reason  string `json:"reason,omitempty"`
	Source  *struct {
		Lineage string `json:"lineage"`
		Cap     int64  `json:"cap"`
	} `json:"source,omitempty"`
}

// Encode returns the stored form of s.
func Encode(s State) ([]byte, error) {
	st := stored{V: formatVersion, Armed: s.Armed, At: s.At.UTC().Format(time.RFC3339Nano), Reason: s.Reason}
	if s.Armed {
		st.Lineage = hex.EncodeToString(s.Lineage[:])
	}
	if s.Armed && s.Source != nil {
		st.Source = &struct {
			Lineage string `json:"lineage"`
			Cap     int64  `json:"cap"`
		}{hex.EncodeToString(s.Source.Lineage[:]), s.Source.Cap}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("pubgate: encode: %w", err)
	}
	return b, nil
}

// Decode parses a stored form.
func Decode(data []byte) (State, error) {
	var st stored
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("pubgate: decode: %w", err)
	}
	if st.V != formatVersion {
		return State{}, fmt.Errorf("pubgate: unknown format version %d", st.V)
	}
	at, err := time.Parse(time.RFC3339Nano, st.At)
	if err != nil {
		return State{}, fmt.Errorf("pubgate: time: %w", err)
	}
	s := State{Armed: st.Armed, At: at, Reason: st.Reason}
	if !st.Armed {
		return s, nil
	}
	if s.Lineage, err = parseLineage(st.Lineage); err != nil {
		return State{}, err
	}
	if st.Source != nil {
		l, err := parseLineage(st.Source.Lineage)
		if err != nil {
			return State{}, err
		}
		if st.Source.Cap <= 0 {
			return State{}, errors.New("pubgate: source cap must be positive")
		}
		s.Source = &Source{Lineage: l, Cap: st.Source.Cap}
	}
	return s, nil
}

func parseLineage(text string) ([16]byte, error) {
	var l [16]byte
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != len(l) {
		return l, fmt.Errorf("pubgate: malformed lineage %q", text)
	}
	copy(l[:], b)
	if l == ([16]byte{}) {
		return l, errors.New("pubgate: zero lineage")
	}
	return l, nil
}
