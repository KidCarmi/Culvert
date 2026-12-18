package surface

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/goccy/go-yaml"
)

// Inventory expansions (design §16.7).
//
// A new discovery channel can find declarations no capability classifies yet.
// Listing them in the manifest would grow the debt or the unclassified
// baseline, which only shrink; leaving them out fails the gate on the channel's
// first pull request. An inventory expansion is the third state: a declaration
// the inventory now SEES but the owner has not classified, recorded outside the
// manifest in ExpansionsPath and never counted as debt or baseline.
//
// The file is narrow on purpose:
//
//   - governed: ExpansionsPath is on the governance surface
//     (governance_surface.go), so any change needs an owner approval signed by a
//     base key;
//   - only for the kinds in expansionKinds, a constant of the checker, so a pull
//     request cannot widen it without a governed checker change;
//   - only for a declaration discovery finds: an entry for one it does not find
//     is a stale claim;
//   - each entry has a base-manifest owner, a reason and an expiry inside the
//     approval horizon (MaxApprovalDays), checked against the trusted live clock
//     like an exemption;
//   - shrink-only and permanent: an entry the base already lists may be
//     removed but never changed, signed or not, and once the base has the
//     file it may not be deleted (it can shrink to "expansions: []").
//     Deleting it and re-creating it in a second signed pull request would
//     otherwise turn it into a bucket for new settings;
//   - added only with its channel: an entry the base does not list (in a
//     file the base has or lacks) is accepted only if the base revision does
//     not have that kind's discovery channel yet (expansionChannels), so only
//     the pull request that adds a channel can record that channel's first
//     findings, and each later channel adds its own kind's first findings to
//     the same file; to a file the base has, with the base's channels
//     unknown, nothing is added;
//   - an env_file declaration is never an expansion: it names a file whose
//     contents the checker cannot see, so it is an opaque channel;
//   - never double-counted: a declaration a capability or an exemption claims
//     cannot also be an expansion.

// ExpansionsPath is the inventory-expansion file. The checker reads it at this
// fixed path from the head tree and the base revision; neither the workflow nor
// a pull request chooses it.
const ExpansionsPath = "contracts/management-surface-expansions.yaml"

// expansionKinds are the declaration kinds an inventory expansion may list:
// the deployment channel, whose declarations are settings shipped artifacts
// pass that no product code reads, the legacy GUI channel, whose findings
// (legacy.go) predate it in the page, the installer channel, whose
// declarations are settings the installers handle that no product code
// reads, and the JSON store channel (expansionKind: a file declaration
// with a Store), whose persisted keys predate it.
var expansionKinds = map[string]bool{KindDeploy: true, KindLegacyGUI: true, KindInstaller: true, jsonStoreChannel: true}

// expansionChannels maps each expansion kind to the source file that adds its
// discovery channel. A base revision that has the file already discovers the
// kind, so a declaration of that kind appearing later must be classified (a
// legacy GUI finding: fixed). It is also the registry of the discovery
// channels that can report expansions.
var expansionChannels = map[string]string{
	KindDeploy:       "internal/contracts/surface/discover_deploy.go",
	KindLegacyGUI:    "internal/contracts/surface/frontend/legacy.js",
	KindInstaller:    "internal/contracts/surface/discover_installer.go",
	jsonStoreChannel: "internal/contracts/surface/discover_jsonstore.go",
}

// ExpansionsInput is the inventory-expansion file at the head and the base.
type ExpansionsInput struct {
	// Head is the head file; nil when the head has none.
	Head []byte
	// Base is the base file and BasePresent whether the base revision has one
	// (an empty base file is present, with no entries).
	Base        []byte
	BasePresent bool
	// BaseChannels reports, for each kind in expansionChannels, whether the
	// base revision has the kind's discovery channel; nil when the base is
	// not known.
	BaseChannels map[string]bool
}

// Expansion is one inventory-expansion entry.
type Expansion struct {
	ID      string `yaml:"id"`
	Owner   string `yaml:"owner"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires"`
}

type expansionsFile struct {
	Version    int         `yaml:"version"`
	Expansions []Expansion `yaml:"expansions"`
}

// parseExpansions decodes the file strictly: unknown fields, duplicate keys and
// a second document are errors.
func parseExpansions(b []byte) ([]Expansion, error) {
	var f expansionsFile
	dec := yaml.NewDecoder(bytes.NewReader(b), yaml.DisallowUnknownField(), yaml.Strict())
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("does not parse strictly: %s", firstLine(err.Error()))
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one YAML document")
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("version %d is not supported (want 1)", f.Version)
	}
	return f.Expansions, nil
}

// expansions validates the head file and records the valid entries in
// c.expanded. It runs after every capability and exemption has claimed.
func (c *checker) expansions() {
	c.expanded = map[string]bool{}
	x := c.in.Expansions
	if x == nil || x.Head == nil {
		c.expansionsDeleted(x)
		return
	}
	head, err := parseExpansions(x.Head)
	if err != nil {
		c.bad("%s %s", ExpansionsPath, err)
		return
	}
	var base map[string]Expansion
	if x.BasePresent {
		base = map[string]Expansion{}
		// An unparseable base lists nothing, so every head entry counts as
		// added: the failure is toward refusing.
		if list, err := parseExpansions(x.Base); err == nil {
			for _, e := range list {
				base[e.ID] = e
			}
		}
	}
	valid := map[string]*Expansion{}
	seen := map[string]bool{}
	for i := range head {
		e := &head[i]
		if seen[e.ID] {
			c.bad("%s: %s: duplicate inventory expansion", ExpansionsPath, e.ID)
			delete(valid, e.ID)
			continue
		}
		seen[e.ID] = true
		ok := c.expansionValid(e)
		if c.addable(e, x, base) && ok {
			valid[e.ID] = e
		}
	}
	for _, id := range sortedMapKeys(valid) {
		c.expanded[id] = true
		if c.in.ExpansionUses != nil {
			e := valid[id]
			*c.in.ExpansionUses = append(*c.in.ExpansionUses,
				fmt.Sprintf("%s (owner %s, expires %s): %s", id, e.Owner, e.Expires, e.Reason))
		}
	}
}

// expansionsDeleted refuses a head without the file when the base has it.
func (c *checker) expansionsDeleted(x *ExpansionsInput) {
	if x != nil && x.BasePresent {
		c.bad("%s: deleted, but the base has it: the file is permanent once merged (an owner signature does not lift this); "+
			"remove its entries instead, down to \"expansions: []\"", ExpansionsPath)
	}
}

// addable checks an entry against the base: one the base lists must be
// unchanged; one it does not list is accepted only while the base lacks the
// entry kind's discovery channel (the kind as expansionKind reads it, so a
// JSON store key is judged by the JSON store channel). With the base file
// present but its channels unknown, a new entry is refused.
func (c *checker) addable(e *Expansion, x *ExpansionsInput, base map[string]Expansion) bool {
	where := ExpansionsPath + ": " + e.ID
	kind := c.expansionKind(e.ID)
	if prev, ok := base[e.ID]; ok {
		if prev != *e {
			c.bad("%s: changed from the base entry: the file only shrinks; remove the entry or classify "+
				"the declaration in the manifest", where)
			return false
		}
		return true
	}
	switch {
	case x.BaseChannels[kind] && base == nil:
		c.bad("%s: the base already discovers %s declarations (it has %s), so this file can no longer be introduced: "+
			"classify the declaration in the manifest", where, kind, expansionChannels[kind])
		return false
	case x.BaseChannels[kind]:
		c.bad("%s: added to an inventory-expansion file the base already has, and the base already discovers %s "+
			"declarations (it has %s): the file only shrinks for a channel the base has (an owner signature does not "+
			"lift this); classify the declaration in the manifest", where, kind, expansionChannels[kind])
		return false
	case base != nil && x.BaseChannels == nil:
		c.bad("%s: added to an inventory-expansion file the base already has, and the base's discovery channels are "+
			"unknown: the file only shrinks (an owner signature does not lift this)", where)
		return false
	}
	return true
}

// expansionValid applies every rule to one entry and reports whether it holds.
func (c *checker) expansionValid(e *Expansion) bool {
	where := ExpansionsPath + ": " + e.ID
	n := len(c.problems)
	kind := c.expansionKind(e.ID)
	if !expansionKinds[kind] {
		c.bad("%s: kind %q cannot be an inventory expansion (only %s): classify it in the manifest",
			where, kind, strings.Join(sortedMapKeys(expansionKinds), ", "))
	}
	c.expansionDecl(e, where)
	if strings.TrimSpace(e.Reason) == "" || !contains(c.ref.Owners, e.Owner) {
		c.bad("%s: an inventory expansion needs a reason and an accountable owner from the base manifest", where)
	}
	c.expansionExpiry(where, e)
	if owner, ok := c.claimedBy[e.ID]; ok {
		c.bad("%s: also claimed by %s: a declaration is classified or an inventory expansion, never both", where, owner)
	}
	return len(c.problems) == n
}

// expansionExpiry checks an entry's expiry against the live clock.
func (c *checker) expansionExpiry(where string, e *Expansion) {
	switch msg := window(e.Expires, c.in.Today); {
	case msg == "":
	case strings.HasPrefix(msg, "has passed"):
		c.bad("%s: inventory expansion expired on %s: classify the declaration in the manifest", where, e.Expires)
	case strings.HasPrefix(msg, "is beyond"):
		c.bad("%s: inventory expansion expiry beyond the %d-day horizon", where, MaxApprovalDays)
	default:
		c.bad("%s: inventory expansion expiry %s", where, msg)
	}
}

// expansionDecl applies the rules about the listed declaration itself: it
// exists, is not an opaque env_file and no configSurfaces row governs it.
func (c *checker) expansionDecl(e *Expansion, where string) {
	d, ok := c.declByID[e.ID]
	switch {
	case !ok:
		c.bad("%s: discovery no longer finds this declaration (stale claim): remove the entry", where)
	case strings.HasPrefix(d.Key, "env_file:"):
		c.bad("%s: an env_file declaration names a file whose contents the checker cannot see (an opaque channel): "+
			"it cannot be an inventory expansion", where)
	case c.governedByRow(d):
		c.bad("%s: governed by its configSurfaces row (%s): it cannot also be an inventory expansion", where, d.Governor)
	}
}

// ExpansionChannels returns a copy of expansionChannels for the command,
// which looks each source file up in the base revision.
func ExpansionChannels() map[string]string {
	out := make(map[string]string, len(expansionChannels))
	for k, v := range expansionChannels {
		out[k] = v
	}
	return out
}
