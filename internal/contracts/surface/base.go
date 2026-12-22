package surface

import (
	"fmt"
	"sort"
	"strings"
)

// compareBase: the base manifest is the reference. Coverage may grow freely;
// any weakening of a base capability needs a NEW amended/retired record whose
// digest the owner signed (ASTRA round 5: an unsigned record excuses nothing);
// the unclassified baseline may not gain entries or claims; debt may only
// shrink.
func compareBase(base, head *Manifest, tests *testChecker, approved map[string]bool, bindings *BindingsInput) []string {
	var p []string
	rs := newRecords(base, head, approved, bindings)
	hc := head.capabilityByID()
	for i := range base.Capabilities {
		b := &base.Capabilities[i]
		why := weakenings(b, hc[b.ID], tests)
		if len(why) == 0 || rs.excused[b.ID] {
			continue
		}
		for _, w := range why {
			p = append(p, fmt.Sprintf("%s: %s (%s)", b.ID, w, rs.note(b.ID)))
		}
	}
	p = append(p, baselineGrowth(base, head)...)
	return append(p, debtGrowth(base, head)...)
}

// weakenings lists the ways head capability h no longer upholds base b.
func weakenings(b, h *Capability, tests *testChecker) []string {
	if b.Class == ClassUnclassified {
		// Leaving the baseline (reclassification) is always allowed; within
		// it claims may only be removed (stale claims are caught by
		// discovery). Its surfaces and tests are irrelevant: it has none.
		return nil
	}
	if h == nil {
		return []string{"capability removed"}
	}
	var why []string
	if b.Class != h.Class {
		why = append(why, fmt.Sprintf("class changed %s -> %s", b.Class, h.Class))
	}
	for _, s := range sortedMapKeys(b.Surfaces) {
		if h.Surfaces[s] != b.Surfaces[s] {
			why = append(why, fmt.Sprintf("surface %s changed or removed (%q -> %q)", s, b.Surfaces[s], h.Surfaces[s]))
		}
	}
	for _, k := range sortedMapKeys(b.Tests) {
		if h.Tests[k] != b.Tests[k] {
			why = append(why, fmt.Sprintf("test %s changed or removed", k))
		}
		// The BASE test list is the reference: every test that protected
		// the capability must still exist and run.
		if msg := tests.check(b.Tests[k]); msg != "" {
			why = append(why, "base-registered test "+k+": "+msg)
		}
	}
	for _, c := range missingFrom(b.Claims, h.Claims) {
		why = append(why, "claim "+c+" moved off this capability")
	}
	return append(why, ownerAccessorChange(b, h)...)
}

// ownerAccessorChange: once the base names a capability's data-path owner,
// any change to it (a different, an added or a removed variable) is a
// weakening. The harness's effective-state accessors are checked against
// the HEAD list, so a pull request that points the list at another variable
// must carry an owner-approved record (design §16.6). Declaring it where the
// base had none adds a requirement and is free.
func ownerAccessorChange(b, h *Capability) []string {
	if len(b.OwnerAccessor) == 0 {
		return nil
	}
	bs, hs := append([]string{}, b.OwnerAccessor...), append([]string{}, h.OwnerAccessor...)
	sort.Strings(bs)
	sort.Strings(hs)
	if strings.Join(bs, "\x00") == strings.Join(hs, "\x00") {
		return nil
	}
	return []string{fmt.Sprintf("owner_accessor changed or removed (%q -> %q)", b.OwnerAccessor, h.OwnerAccessor)}
}

func baselineGrowth(base, head *Manifest) []string {
	var p []string
	bc := base.capabilityByID()
	for i := range head.Capabilities {
		h := &head.Capabilities[i]
		if h.Class != ClassUnclassified {
			continue
		}
		b := bc[h.ID]
		if b == nil || b.Class != ClassUnclassified {
			p = append(p, h.ID+": the unclassified baseline may not gain entries: classify the new declaration")
			continue
		}
		if grown := missingFrom(h.Claims, b.Claims); len(grown) > 0 {
			p = append(p, fmt.Sprintf("%s: the unclassified baseline may not gain claims (%s)", h.ID, strings.Join(grown, ", ")))
		}
	}
	return p
}

func debtGrowth(base, head *Manifest) []string {
	var p []string
	bd := base.debtByCapability()
	for _, d := range head.Debt {
		for _, m := range d.Missing {
			if !bd[d.Capability][m] {
				p = append(p, fmt.Sprintf("%s: debt grew: %q was not missing in the base (new capabilities must be complete)", d.Capability, m))
			}
		}
	}
	return p
}
