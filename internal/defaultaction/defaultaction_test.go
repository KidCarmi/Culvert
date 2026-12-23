package defaultaction

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// legacyParse, legacyEnforcedBit and legacyPublish are frozen copies of the
// decision as it stood in package main before it moved here
// (default_action_noncanonical.go parseDefaultAction, proxy.go
// publishDefaultPolicyAction, origin/main 6a2b9bf4c). Do not edit them: they
// are the oracle the differential tests compare Decide and Word against.
func legacyParse(s string) (string, bool) {
	switch s {
	case "allow", "deny":
		return s, true
	}
	return "", false
}

func legacyEnforcedBit(action string) uint64 {
	var allow uint64
	if action == "allow" {
		allow = 1
	}
	return allow
}

func legacyPublish(state *atomic.Uint64, action string) uint64 {
	allow := legacyEnforcedBit(action)
	for {
		old := state.Load()
		next := ((old>>1)+1)<<1 | allow
		if state.CompareAndSwap(old, next) {
			return next
		}
	}
}

// decideInputs is the generated input set: every string of length 0-4 over
// an alphabet of the canonical letters in both cases plus whitespace and
// control characters, every case spelling of "allow" and "deny" with and
// without surrounding whitespace, and hand-picked unknown and look-alike
// values.
func decideInputs() []string {
	alphabet := []string{"a", "l", "o", "w", "d", "e", "n", "y", "A", "L", "W", "D", "N", "Y", " ", "\t", "\n", "\x00"}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	var gen func(prefix string, n int)
	gen = func(prefix string, n int) {
		add(prefix)
		if n == 0 {
			return
		}
		for _, c := range alphabet {
			gen(prefix+c, n-1)
		}
	}
	gen("", 4)
	for _, word := range []string{"allow", "deny", "block"} {
		for mask := 0; mask < 1<<len(word); mask++ {
			var b strings.Builder
			for i, r := range word {
				if mask&(1<<i) != 0 {
					b.WriteString(strings.ToUpper(string(r)))
				} else {
					b.WriteRune(r)
				}
			}
			for _, wrap := range [][2]string{{"", ""}, {" ", ""}, {"", " "}, {"\t", "\n"}, {"", "\r\n"}, {"\u00a0", ""}, {"", "\u200b"}} {
				add(wrap[0] + b.String() + wrap[1])
			}
		}
	}
	for _, s := range []string{"permit", "true", "false", "1", "0", "yes", "no", "allowed", "denied", "allow,deny", "allow deny",
		"\"allow\"", "'deny'", "\uff41llow", "\u0430llow", "allow\x00", "deny\x00", "pass", "drop", "reject", "none", "null", "undefined"} {
		add(s)
	}
	return out
}

func TestDecide_DifferentialAgainstLegacy(t *testing.T) {
	inputs := decideInputs()
	if len(inputs) < 100000 {
		t.Fatalf("generated %d inputs, want a large set", len(inputs))
	}
	diffs := 0
	for _, raw := range inputs {
		action, noncanonical := Decide(raw)
		legacyAction, legacyOK := legacyParse(raw)
		bad := noncanonical == legacyOK ||
			(legacyOK && action.String() != legacyAction) ||
			uint64(action) != legacyEnforcedBit(raw)
		if bad {
			diffs++
			if diffs <= 10 {
				t.Errorf("Decide(%q) = %v,%v; legacy parse %q,%v enforced bit %d", raw, action, noncanonical, legacyAction, legacyOK, legacyEnforcedBit(raw))
			}
		}
	}
	t.Logf("compared %d inputs, %d differences", len(inputs), diffs)
}

// TestDecide_DifferentialDetectsADifferentDecision is the negative control:
// the comparison above must report every deliberately wrong decision.
func TestDecide_DifferentialDetectsADifferentDecision(t *testing.T) {
	wrong := map[string]func(string) (Action, bool){
		"case-insensitive allow": func(s string) (Action, bool) {
			if strings.EqualFold(s, "allow") {
				return Allow, false
			}
			return Decide(s)
		},
		"trims whitespace": func(s string) (Action, bool) { return Decide(strings.TrimSpace(s)) },
		"empty is canonical deny": func(s string) (Action, bool) {
			if s == "" {
				return Deny, false
			}
			return Decide(s)
		},
		"block reported canonical": func(s string) (Action, bool) {
			if s == "block" {
				return Deny, false
			}
			return Decide(s)
		},
		"non-canonical allows": func(s string) (Action, bool) {
			a, nc := Decide(s)
			if nc {
				return Allow, true
			}
			return a, nc
		},
	}
	inputs := decideInputs()
	for name, decide := range wrong {
		found := false
		for _, raw := range inputs {
			action, noncanonical := decide(raw)
			legacyAction, legacyOK := legacyParse(raw)
			if noncanonical == legacyOK || (legacyOK && action.String() != legacyAction) || uint64(action) != legacyEnforcedBit(raw) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: the differential found no difference", name)
		}
	}
}

func TestDecide_Semantics(t *testing.T) {
	for _, tc := range []struct {
		raw          string
		want         Action
		noncanonical bool
	}{
		{"allow", Allow, false}, {"deny", Deny, false},
		{"", Deny, true}, {"Allow", Deny, true}, {"ALLOW", Deny, true}, {" allow", Deny, true},
		{"allow ", Deny, true}, {"block", Deny, true}, {"Deny", Deny, true}, {"permit", Deny, true},
	} {
		if a, nc := Decide(tc.raw); a != tc.want || nc != tc.noncanonical {
			t.Errorf("Decide(%q) = %v,%v; want %v,%v", tc.raw, a, nc, tc.want, tc.noncanonical)
		}
	}
	if Allow.String() != "allow" || Deny.String() != "deny" || Action(2).String() != "deny" {
		t.Error("Action.String: want allow, deny, and deny for an unknown value")
	}
}

// TestWord_DifferentialAgainstLegacyPublish replays the same set sequence on
// the frozen legacy word and on Word: every published word and every read
// must be identical.
func TestWord_DifferentialAgainstLegacyPublish(t *testing.T) {
	var legacy atomic.Uint64
	var w Word
	if w.Load() != 0 || w.Allows() || w.Action() != Deny {
		t.Fatal("zero Word must be deny at revision 0")
	}
	inputs := decideInputs()
	for i, raw := range inputs {
		if i%7 == 3 {
			raw = "allow" // keep allow frequent so both bits are exercised
		}
		decided, _ := Decide(raw)
		got, want := w.Set(decided), legacyPublish(&legacy, raw)
		if got != want || w.Load() != legacy.Load() || w.Allows() != (legacy.Load()&1 == 1) || uint64(w.Action()) != legacy.Load()&1 {
			t.Fatalf("after %q: Word published %#x (load %#x), legacy %#x", raw, got, w.Load(), want)
		}
	}
}

func TestWord_SetIsFailClosedAndMonotonic(t *testing.T) {
	var w Word
	prev := w.Load()
	for _, a := range []Action{Allow, Deny, Allow, Allow, Action(2), Action(3), Deny} {
		got := w.Set(a)
		if got <= prev {
			t.Fatalf("Set(%d) published %#x after %#x: not strictly increasing", a, got, prev)
		}
		if w.Allows() != (a == Allow) {
			t.Fatalf("Set(%d): Allows() = %v; only exactly Allow allows", a, w.Allows())
		}
		prev = got
	}
}

func TestWord_ConcurrentSetsPublishDistinctIncreasingWords(t *testing.T) {
	var w Word
	const goroutines, each = 8, 2000
	words := make([][]uint64, goroutines)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			a := Deny
			if g%2 == 1 {
				a = Allow
			}
			for i := 0; i < each; i++ {
				words[g] = append(words[g], w.Set(a))
			}
		}(g)
	}
	wg.Wait()
	seen := map[uint64]bool{}
	for g := range words {
		for i, word := range words[g] {
			if seen[word>>1] {
				t.Fatalf("revision %d published twice", word>>1)
			}
			seen[word>>1] = true
			if i > 0 && word <= words[g][i-1] {
				t.Fatalf("goroutine %d saw a non-increasing word", g)
			}
			var wantBit uint64
			if g%2 == 1 {
				wantBit = 1
			}
			if word&1 != wantBit {
				t.Fatalf("goroutine %d published bit %d", g, word&1)
			}
		}
	}
	if got := w.Load() >> 1; got != goroutines*each {
		t.Fatalf("final revision %d; want %d", got, goroutines*each)
	}
}

func BenchmarkWord_Allows(b *testing.B) {
	var w Word
	w.Set(Allow)
	n := 0
	for b.Loop() {
		if w.Allows() {
			n++
		}
	}
	_ = n
}
