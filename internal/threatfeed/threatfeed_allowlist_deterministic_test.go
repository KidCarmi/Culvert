package threatfeed

// Deterministic fixture for sameAllowlist (equivalence-audit "pin each with an
// isolated test"). Its same-size-different-domains return was reached only
// when an earlier test in the same binary left an allowlist of exactly the
// seeded size behind, so whether it ran depended on test order.

import "testing"

// TestSameAllowlist_ComparesMembersNotJustSize pins every return: a size
// difference, an equal-size set with a different member, and an identical set.
func TestSameAllowlist_ComparesMembersNotJustSize(t *testing.T) {
	a := map[string]bool{"a.example": true, "b.example": true}
	if sameAllowlist(a, map[string]bool{"a.example": true}) {
		t.Error("sets of different sizes compared equal")
	}
	if sameAllowlist(a, map[string]bool{"a.example": true, "c.example": true}) {
		t.Error("equal-size sets with a different member compared equal: an edited allowlist would be treated as the seed")
	}
	if !sameAllowlist(a, map[string]bool{"b.example": true, "a.example": true}) {
		t.Error("identical sets compared unequal")
	}
}
