package urlcat

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/hostutil"
)

// A stored pattern is matched in the canonical form every query is matched
// in: hostutil.NormalizeHost of the pattern with surrounding whitespace
// trimmed. Hosts are stored verbatim by every bulk door, so the index key is
// the only place the two sides can be made to agree. Before patternKey used
// NormalizeHost, a Unicode IDN or whitespace-padded pattern was a dead pattern
// (indexed as written, probed as an A-label / trimmed name).

// canonPatterns are typed as an operator or a pasted list would have them.
var canonPatterns = []string{"bücher-pk.test", "  padded-pk.test ", "\tTabbed-PK.test\n", "ÜBER-PK.test."}

// canonProbes: every spelling of each pattern's destination must be a member.
func canonProbes() []string {
	var out []string
	for _, p := range canonPatterns {
		bare := strings.TrimSuffix(strings.TrimSpace(p), ".")
		n := hostutil.NormalizeHost(bare)
		out = append(out, bare, strings.ToUpper(bare)+".", n, "sub."+n)
	}
	return out
}

func assertCanonicalMembership(t *testing.T, s *Store, cat string, admin bool) {
	t.Helper()
	for _, h := range canonProbes() {
		if !s.MatchesHost(Category(cat), h) {
			t.Errorf("MatchesHost(%q, %q) = false; the stored pattern names this destination", cat, h)
		}
		if got, _, ok := s.LookupHost(h); !ok || got != cat {
			t.Errorf("LookupHost(%q) = (%q, %v); want (%q, true)", h, got, ok, cat)
		}
		if admin {
			if !s.MatchesHostAdmin(Category(cat), h) {
				t.Errorf("MatchesHostAdmin(%q, %q) = false", cat, h)
			}
			if got, _, ok := s.LookupHostAdmin(h); !ok || got != cat {
				t.Errorf("LookupHostAdmin(%q) = (%q, %v); want (%q, true)", h, got, ok, cat)
			}
		}
	}
	for _, h := range []string{"bucher-pk.test", "not-padded-pk.test", "unrelated.test"} {
		if s.MatchesHost(Category(cat), h) {
			t.Errorf("control: MatchesHost(%q, %q) = true", cat, h)
		}
	}
}

func TestPatternKey_EveryWriteDoorMatchesCanonically(t *testing.T) {
	t.Run("New/ReplaceAll", func(t *testing.T) {
		s := New([]*Entry{{Name: "Canon", Hosts: append([]string(nil), canonPatterns...)}})
		assertCanonicalMembership(t, s, "Canon", true)
		s.ReplaceAll([]Entry{{Name: "Canon2", Hosts: append([]string(nil), canonPatterns...), BuiltIn: true}})
		assertCanonicalMembership(t, s, "Canon2", false)
	})
	t.Run("Set", func(t *testing.T) {
		s := New(nil)
		s.SetPathForTest("")
		if err := s.Set("Canon", append([]string(nil), canonPatterns...), false); err != nil {
			t.Fatal(err)
		}
		assertCanonicalMembership(t, s, "Canon", true)
	})
	t.Run("Load", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "categories.json")
		body := `[{"name":"Canon","hosts":["bücher-pk.test","  padded-pk.test ","\tTabbed-PK.test\n","ÜBER-PK.test."]}]`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		s := New(nil)
		if err := s.Load(path); err != nil {
			t.Fatal(err)
		}
		assertCanonicalMembership(t, s, "Canon", true)
	})
	t.Run("AddHost", func(t *testing.T) {
		s := New([]*Entry{{Name: "Canon", Hosts: []string{}}})
		s.SetPathForTest("")
		for _, p := range canonPatterns {
			if err := s.AddHost("Canon", p); err != nil {
				t.Fatal(err)
			}
		}
		assertCanonicalMembership(t, s, "Canon", true)
	})
}

// Storage stays verbatim: only the index key is canonical, so matchedBy still
// reports the operator's pattern and the persisted form does not change.
func TestPatternKey_StoredPatternStaysVerbatim(t *testing.T) {
	s := New([]*Entry{{Name: "Canon", Hosts: []string{"bücher-pk.test"}}})
	if _, by, ok := s.LookupHost(hostutil.NormalizeHost("bücher-pk.test")); !ok || by != "bücher-pk.test" {
		t.Errorf("matchedBy = %q (ok=%v); want the verbatim pattern", by, ok)
	}
	if got := s.All()[0].Hosts[0]; got != "bücher-pk.test" {
		t.Errorf("stored host = %q; want it verbatim", got)
	}
}

// An empty or whitespace-only pattern names no host. Keyed as "", it would be
// reachable by the suffix walk of a query that still ends in a dot after
// NormalizeHost drops one.
func TestPatternKey_BlankPatternNamesNoHost(t *testing.T) {
	s := New([]*Entry{{Name: "Blank", Hosts: []string{"", "   ", "\t"}}})
	s.SetPathForTest("")
	if err := s.AddHost("Blank", "  "); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a..", "example.com..", "x.", "", "."} {
		if s.MatchesHost("Blank", h) {
			t.Errorf("MatchesHost(Blank, %q) = true; a blank pattern names no host", h)
		}
		if c, _, ok := s.LookupHost(h); ok {
			t.Errorf("LookupHost(%q) = %q; a blank pattern classifies nothing", h, c)
		}
	}
}

// RemoveHost finds a stored padded pattern by its trimmed name: it compares
// in the same canonical form the index keys.
func TestPatternKey_RemoveFindsPaddedPattern(t *testing.T) {
	s := New([]*Entry{{Name: "Canon", Hosts: []string{"  padded-pk.test "}}})
	s.SetPathForTest("")
	if err := s.RemoveHost("Canon", "padded-pk.test"); err != nil {
		t.Fatalf("RemoveHost by trimmed name: %v", err)
	}
	if s.MatchesHost("Canon", "padded-pk.test") {
		t.Error("removed pattern still matches")
	}
}
