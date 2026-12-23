package surface

import "strings"

// Checker rules for the JSON store channel's declarations
// (discover_jsonstore.go).

// governedByRow reports a JSON store key of a struct a configSurfaces row
// binds: the row's surface declaration, which a capability must claim like
// any other, governs it.
func (c *checker) governedByRow(d Decl) bool {
	if d.Governor == "" {
		return false
	}
	_, ok := c.declByID[d.Governor]
	return ok
}

// secretClaims refuses a secret-bearing JSON store key in any class but
// secret (the frozen unclassified baseline cannot gain claims anyway).
func (c *checker) secretClaims(cp *Capability) {
	if cp.Class == ClassSecret || cp.Class == ClassUnclassified {
		return
	}
	for _, cl := range cp.Claims {
		if d, ok := c.declByID[cl]; ok && d.Secret {
			c.bad("%s: %s carries secret material: a capability claiming it must be of class %s, not %s", cp.ID, cl, ClassSecret, cp.Class)
		}
	}
}

// expansionKind is the channel an inventory-expansion entry belongs to: the
// JSON store channel for a key it found, otherwise the declaration kind.
func (c *checker) expansionKind(id string) string {
	if d, ok := c.declByID[id]; ok && d.Store != "" {
		return jsonStoreChannel
	}
	kind, _, _ := strings.Cut(id, ":")
	return kind
}
