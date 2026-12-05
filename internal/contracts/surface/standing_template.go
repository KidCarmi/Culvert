package surface

import (
	"fmt"
	"strings"
)

// A secret policy's scope is a claim template, not a pattern language (design
// §16.2 "claim_template"; W-PR2b security hardening, gap 3). A free regular
// expression's scope is not decidable from heuristics: any finite set of
// "match-all" probes is missed by a pattern such as `env:proxy:.{2,}`. A
// template's authorized set is exactly characterizable from its text, so
// breadth is refused by construction and the set is printed in the report.
// A template is <kind>:<component>:<name>:
//
//   - kind is a literal from the closed set templateKinds (the setting kinds
//     a secret can claim: env, flag, file);
//   - component is a literal naming a BASE product;
//   - name is literal characters of the kind's alphabet with at most one
//     `*`. Without `*` the template authorizes exactly one claim. With it, the
//     `*` matches one or more characters of the kind's wildcard alphabet only
//     (never `:`, `.`, `@` or `/`, so it cannot span a path segment or reach a
//     dynamic or alias site), and it must be anchored on BOTH sides by at
//     least minTemplateAnchor literal characters: a template names a family
//     within a namespace by its trailing word (for example `CULVERT_*_TOKEN`),
//     so a namespace alone (`CULVERT_*`) or a word alone (`*_TOKEN`, every
//     token of every subsystem) is refused.
//
// Matching is exact byte comparison: no case folding, no alternation, no
// repetition beyond the single wildcard.
const (
	minTemplateAnchor = 4
	maxTemplateLen    = 128
)

// templateKind is one declaration kind a template may name.
type templateKind struct {
	literal  string // characters a literal name segment may use
	wildcard string // characters the `*` matches (one or more)
	class    string // the wildcard alphabet as printed in the report
}

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
	anyLetters  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)

// templateKinds are the declaration kinds a secret policy may name, with the
// alphabet of their keys: env vars are upper-case names; flags are
// <set>:-<name> and config-file leaves <tag>:<path>, whose wildcard matches one
// name segment only.
var templateKinds = map[string]templateKind{
	KindEnv:  {literal: upperDigits, wildcard: upperDigits, class: "[A-Z0-9_]"},
	KindFlag: {literal: anyLetters + ".:-", wildcard: anyLetters, class: "[A-Za-z0-9_]"},
	KindFile: {literal: anyLetters + ".:-", wildcard: anyLetters, class: "[A-Za-z0-9_]"},
}

// claimTemplate is a parsed template.
type claimTemplate struct {
	kind, component string
	prefix, suffix  string // the literal name around the wildcard (prefix is the whole name without one)
	wild            bool
}

// parseClaimTemplate parses and bounds a template. tmpl is non-nil whenever
// the text is a well-formed template, even when its scope is refused, so a
// classification an unusable policy would have covered can still name it.
func parseClaimTemplate(text string, components []string) (tmpl *claimTemplate, problem string) {
	if strings.TrimSpace(text) == "" {
		return nil, "claim_template is required"
	}
	if len(text) > maxTemplateLen {
		return nil, fmt.Sprintf("claim_template is longer than %d bytes", maxTemplateLen)
	}
	kind, rest, ok1 := strings.Cut(text, ":")
	comp, name, ok2 := strings.Cut(rest, ":")
	if !ok1 || !ok2 {
		return nil, fmt.Sprintf("claim_template %q is not <kind>:<component>:<name>", text)
	}
	tk, ok := templateKinds[kind]
	if !ok {
		return nil, fmt.Sprintf("claim_template kind %q is not one a secret policy may name (env, flag, file)", kind)
	}
	if !contains(components, comp) {
		return nil, fmt.Sprintf("claim_template component %q is not a base product", comp)
	}
	if strings.Count(name, "*") > 1 {
		return nil, "claim_template has more than one *"
	}
	prefix, suffix, wild := strings.Cut(name, "*")
	for _, lit := range []string{prefix, suffix} {
		if !onlyRunes(lit, tk.literal) {
			return nil, fmt.Sprintf("claim_template name %q uses a character outside the %s name alphabet", name, kind)
		}
	}
	tmpl = &claimTemplate{kind: kind, component: comp, prefix: prefix, suffix: suffix, wild: wild}
	switch {
	case !wild && name == "":
		return nil, "claim_template names no declaration"
	case !wild:
		return tmpl, ""
	case len(prefix) < minTemplateAnchor || len(suffix) < minTemplateAnchor:
		return tmpl, fmt.Sprintf("claim_template %q is too broad: the * needs at least %d literal characters on each side (a namespace before it, a family word after it)", text, minTemplateAnchor)
	}
	return tmpl, ""
}

// matches reports whether the claim is in the template's set.
func (t *claimTemplate) matches(claim string) bool {
	kind, rest, ok1 := strings.Cut(claim, ":")
	comp, key, ok2 := strings.Cut(rest, ":")
	if !ok1 || !ok2 || kind != t.kind || comp != t.component {
		return false
	}
	if !t.wild {
		return key == t.prefix
	}
	if len(key) <= len(t.prefix)+len(t.suffix) || !strings.HasPrefix(key, t.prefix) || !strings.HasSuffix(key, t.suffix) {
		return false
	}
	return onlyRunes(key[len(t.prefix):len(key)-len(t.suffix)], templateKinds[t.kind].wildcard)
}

// describe is the template's exact authorized set, for the report.
func (t *claimTemplate) describe() string {
	head := t.kind + ":" + t.component + ":"
	if !t.wild {
		return "exactly " + head + t.prefix
	}
	return fmt.Sprintf("%s%s*%s where * is one or more of %s", head, t.prefix, t.suffix, templateKinds[t.kind].class)
}

func onlyRunes(s, alphabet string) bool {
	for _, r := range s {
		if !strings.ContainsRune(alphabet, r) {
			return false
		}
	}
	return true
}
