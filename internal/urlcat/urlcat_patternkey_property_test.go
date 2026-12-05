package urlcat

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// The invariant package main's category-group short-circuit rests on: a host
// that is a MEMBER of any category is CLASSIFIED by the same tier. Both are
// read here through the public API only (MatchesHost/LookupHost and their
// admin twins), so the check does not share the index code it is checking.
//
// violations reports every (host, category) pair that breaks it.
func classificationCoverageViolations(s *Store, hosts []string) []string {
	var out []string
	for _, h := range hosts {
		_, _, classified := s.LookupHost(h)
		_, _, adminClassified := s.LookupHostAdmin(h)
		for _, e := range s.All() {
			if !classified && s.MatchesHost(Category(e.Name), h) {
				out = append(out, fmt.Sprintf("%q member of %q but LookupHost classifies nothing", h, e.Name))
			}
			if !adminClassified && s.MatchesHostAdmin(Category(e.Name), h) {
				out = append(out, fmt.Sprintf("%q admin member of %q but LookupHostAdmin classifies nothing", h, e.Name))
			}
		}
	}
	return out
}

// genTaxonomy draws a small taxonomy over a tiny label alphabet so patterns
// collide, nest and differ only by case or a trailing dot.
func genTaxonomy(r *rand.Rand) (entries []*Entry, hosts []string) {
	labels := []string{"a", "b", "ex", "Ex", "corp"}
	tlds := []string{"test", "example", "TEST"}
	name := func() string {
		n := 1 + r.Intn(3)
		parts := make([]string, 0, n+1)
		for i := 0; i < n; i++ {
			parts = append(parts, labels[r.Intn(len(labels))])
		}
		return strings.Join(append(parts, tlds[r.Intn(len(tlds))]), ".")
	}
	for c := 0; c < 1+r.Intn(4); c++ {
		e := &Entry{Name: fmt.Sprintf("Cat%d", c), BuiltIn: r.Intn(2) == 0}
		for i := 0; i < r.Intn(4); i++ {
			p := name()
			if r.Intn(3) == 0 {
				p += "."
			}
			e.Hosts = append(e.Hosts, p)
		}
		entries = append(entries, e)
	}
	for i := 0; i < 12; i++ {
		h := name()
		if r.Intn(4) == 0 {
			h += "."
		}
		hosts = append(hosts, h, "sub."+h)
	}
	return entries, hosts
}

func TestPatternKey_ClassificationCoversMembership(t *testing.T) {
	r := rand.New(rand.NewSource(20261129)) //nolint:gosec // G404: deterministic test generator
	const rounds = 3000
	checked := 0
	for i := 0; i < rounds; i++ {
		entries, hosts := genTaxonomy(r)
		s := New(entries)
		// The incremental fold (AddHost, the SaaS feed's path) must agree too.
		if len(entries) > 0 && r.Intn(2) == 0 {
			p := hosts[r.Intn(len(hosts))]
			if err := s.AddHost(entries[0].Name, p); err != nil {
				t.Fatalf("AddHost: %v", err)
			}
		}
		if v := classificationCoverageViolations(s, hosts); len(v) > 0 {
			t.Fatalf("round %d: %d violation(s), first: %s", i, len(v), v[0])
		}
		checked += len(hosts)
	}
	if checked == 0 {
		t.Fatal("vacuous: no host was checked")
	}
}

// CONTROL: the checker detects the split-key index this repository shipped
// until the fix (reverse key without the trailing-dot trim). Without this, a
// checker that could never fail would pass the property above.
func TestPatternKey_PropertyDetectsSplitKeys(t *testing.T) {
	s := New([]*Entry{{Name: "Dotted", Hosts: []string{"evil.example."}}})
	if v := classificationCoverageViolations(s, []string{"evil.example"}); len(v) != 0 {
		t.Fatalf("fixed index violates the property: %v", v)
	}
	// Re-key the reverse indices the old way.
	s.mu.Lock()
	for _, idx := range []map[string]patternRef{s.hostIndex, s.adminHostIndex} {
		for k, ref := range idx {
			delete(idx, k)
			idx[strings.ToLower(s.entries[ref.entry].Hosts[ref.host])] = ref
		}
	}
	s.mu.Unlock()
	if v := classificationCoverageViolations(s, []string{"evil.example"}); len(v) == 0 {
		t.Fatal("the property did not detect the pre-fix split-key index")
	}
}
