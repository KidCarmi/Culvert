package sslbypass

import (
	"slices"
	"testing"
)

// CHAOS-153 — AddAll and ValidatePatterns are the all-or-nothing append and
// the pure pre-apply validator the three doors over this matcher need. set()
// already held the contract for a wholesale replace; a door appending a batch
// had only per-pattern Add, and a loop over Add leaves the patterns before the
// first bad one LIVE.

const badPattern = `~^(unclosed`

func TestAddAll_ABatchWithOneBadPatternInstallsNothing(t *testing.T) {
	var m Matcher
	if _, err := m.AddAll([]string{"keep.example.com"}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	n, err := m.AddAll([]string{"leak-a.example.com", badPattern, "leak-b.example.com"})
	if err == nil {
		t.Fatal("a batch carrying an uncompilable pattern must be refused")
	}
	if n != 0 {
		t.Errorf("a refused batch must report 0 appended, got %d", n)
	}
	got := m.List()
	if !slices.Equal(got, []string{"keep.example.com"}) {
		t.Errorf("a refused batch mutated the matcher: %v", got)
	}
	for _, leaked := range []string{"leak-a.example.com", "leak-b.example.com"} {
		if m.Matches(leaked) {
			t.Errorf("refused batch left %q matching — a live decryption bypass", leaked)
		}
	}
}

// The bad pattern LAST is the case a per-pattern loop gets wrong: everything
// before it is already installed by the time the error surfaces.
func TestAddAll_BadPatternLastStillInstallsNothing(t *testing.T) {
	var m Matcher
	if _, err := m.AddAll([]string{"a.example.com", "b.example.com", badPattern}); err == nil {
		t.Fatal("want refusal")
	}
	if got := m.List(); len(got) != 0 {
		t.Errorf("want an untouched matcher, got %v", got)
	}
}

func TestAddAll_AppendsAndCountsOnlyWhatIsNew(t *testing.T) {
	var m Matcher
	n, err := m.AddAll([]string{"a.example.com", `~^b\.example\.com$`})
	if err != nil || n != 2 {
		t.Fatalf("first batch: n=%d err=%v", n, err)
	}
	// Already-present patterns are no-ops, as in Add.
	n, err = m.AddAll([]string{"a.example.com", "c.example.com"})
	if err != nil {
		t.Fatalf("second batch: %v", err)
	}
	if n != 1 {
		t.Errorf("want 1 newly appended, got %d", n)
	}
	if got := m.List(); !slices.Equal(got, []string{"a.example.com", `~^b\.example\.com$`, "c.example.com"}) {
		t.Errorf("unexpected list: %v", got)
	}
	if !m.Matches("b.example.com") {
		t.Error("regex pattern appended by AddAll does not match")
	}
}

// A successful append asserts authority (as Add does), so a control plane
// captures it rather than publishing it as absent. A batch that appended
// NOTHING changed nothing and must not assert anything (CLU-010 R1).
func TestAddAll_AuthorityFollowsAnActualChange(t *testing.T) {
	var m Matcher
	if m.EmptyAuthoritative() {
		t.Fatal("a fresh matcher is unproven")
	}
	if _, err := m.AddAll(nil); err != nil {
		t.Fatalf("empty batch: %v", err)
	}
	if m.EmptyAuthoritative() {
		t.Error("a batch that appended nothing must not assert authority")
	}
	if _, err := m.AddAll([]string{"a.example.com"}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if !m.EmptyAuthoritative() {
		t.Error("an append that changed the list must assert authority, as Add does")
	}
}

func TestAddAll_RefusedBatchDoesNotAssertAuthority(t *testing.T) {
	var m Matcher
	if _, err := m.AddAll([]string{"a.example.com", badPattern}); err == nil {
		t.Fatal("want refusal")
	}
	if m.EmptyAuthoritative() {
		t.Error("a refused batch must leave the list unproven: it installed nothing")
	}
}

func TestValidatePatterns_JudgesWithoutInstalling(t *testing.T) {
	if err := ValidatePatterns([]string{"a.example.com", `~^ok$`}); err != nil {
		t.Errorf("valid patterns rejected: %v", err)
	}
	// Both "cleared" and "proved nothing" are the caller's decisions, not
	// compile errors.
	if err := ValidatePatterns(nil); err != nil {
		t.Errorf("nil list rejected: %v", err)
	}
	if err := ValidatePatterns([]string{}); err != nil {
		t.Errorf("empty list rejected: %v", err)
	}
	err := ValidatePatterns([]string{"fine.example.com", badPattern})
	if err == nil {
		t.Fatal("an uncompilable pattern must be reported")
	}
	// The error has to name the pattern: it is what an operator acts on.
	if want := badPattern; !contains(err.Error(), want) {
		t.Errorf("error must name the offending pattern %q: %v", want, err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
