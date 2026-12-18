package surface

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

// Standing policies (design §16.2, owner decision D2): a signed, narrow,
// expiring pre-authorization of one mechanically checkable kind of
// low-requirement classification, so routine work does not wait on a
// per-entry signature.
//
// Authority comes only from the BASE revision AND is intrinsic to the policy,
// verified each time it is used. The command reads the policy files from the
// base commit's git objects, never from the pull request, so a policy added
// or changed in a pull request authorizes nothing in that run. A base policy
// authorizes only when an owner signature over its own content digest
// (StandingPolicyDigest, the file's exact bytes) verifies in THIS run against
// the BASE allowed signers in StandingPolicyNamespace: the trusted workflow
// runs verify-approvals.sh from the base checkout over the base checkout's
// contracts/standing-policies/<digest>.sig and passes the verified digests to
// the checker (-policy-signatures; required with -enforce). Merging a policy
// is not authority: adding or changing one is also a governance change, but
// while the gate is report-only (MSC_ENFORCE=false) nothing blocks that merge,
// so a policy merged without its signature stays powerless after enforcement
// is switched on.
//
// Owner-reviewable defaults (design §16.2, "Standing-policy defaults"):
//   - a secret policy's scope is claim_template, not a pattern language: a
//     literal kind (env, flag or file), a literal base product component and
//     a name of literal characters with at most one `*` that matches one or
//     more characters of the kind's name alphabet, anchored on each side by
//     at least minTemplateAnchor literal characters (standing_template.go).
//     The authorized set is exactly characterizable from the text, so it is
//     printed in the report (POLICY-SCOPE) with the discovered declarations
//     it covers;
//   - requires is a closed vocabulary of evidence the gate extracts itself
//     (requiresTerms); an unknown term invalidates the policy;
//   - a policy carries issued and expires; expires - issued is at most
//     maxPolicyMonths; it is valid only when issued <= d < expires holds at
//     BOTH the trusted live clock (the checker's -today: the runner's wall
//     clock in the workflow, the same date approval windows use) and the base
//     commit's committer date (policyClock). The live clock authorizes; the
//     author-controlled base date can only refuse more, so a stale or forged
//     base date never revives an expired policy. A historical run is
//     re-verified deterministically by passing its date as -today; a policy
//     has expired on its expires date (the same convention as
//     approval_expires);
//   - a dependency policy lists exact module paths (no patterns) and covers a
//     module only at a version the BASE go.sum of its product already holds.
//   - ids are unique. Every id a regular .yaml file asserts takes part in
//     duplicate detection, read by a lenient, non-decoding pass over the YAML
//     syntax tree (the top-level `id` scalar of every document) in addition to
//     strict decoding, so a twin that does not decode still disables the id;
//     a file whose asserted id cannot be read (not YAML, a non-scalar id, a
//     merge key) disables every policy (policyFileIDs).
//   - a covered classification needs no capability-digest approval, and it
//     skips its own approval_expires only when the policy provides an
//     effective, enforceable expiry at this check's live clock
//     (EnforceableExpiry, owner rule B); otherwise it needs a live one.
//
// Any defect makes the whole policy invalid: it authorizes nothing and is
// never partially applied. An expired or invalid BASE policy is a NOTE, not a
// PROBLEM (owner decision on W-PR2b, under D2's "no recurring bottleneck"):
// a merged policy's expiry date or defect must not block unrelated pull
// requests until the owner clears it. A
// classification that only that policy would have covered still needs a
// per-entry signature, and its PROBLEM names the policy. A policy a pull
// request adds or edits is a governance change, reported as one.

// StandingPoliciesDir holds the policies, one YAML document per file.
const StandingPoliciesDir = "contracts/standing-policies"

const (
	maxPolicyMonths = 12
)

// requiresTerms is the closed evidence vocabulary and the classes each term
// can be required for.
var requiresTerms = map[string][]string{
	// doc: the capability names an operator doc that exists in the tree.
	"doc": {ClassSecret, ClassDependency},
	// tests.redacted: the capability's "redacted" test is registered, not
	// recorded as debt, and resolves to a test that runs.
	"tests.redacted": {ClassSecret},
}

// preAuthorizable are the only classes a policy may grant (§16.2 rule 1).
var preAuthorizable = map[string]bool{ClassSecret: true, ClassDependency: true}

// PolicyFile is one entry under StandingPoliciesDir at the base revision.
type PolicyFile struct {
	Path string // repository-relative
	Mode string // git file mode
	Data []byte
}

// PolicyInput is what the standing-policy rule reads, all from the base.
type PolicyInput struct {
	Files []PolicyFile
	// BaseDate is the base commit's committer date (YYYY-MM-DD, UTC). It is
	// author-controlled, so it can only invalidate a policy; the live clock
	// (LoadPolicies' today) is what authorizes.
	BaseDate string
	// BaseGoSum is each base product module directory's go.sum.
	BaseGoSum map[string][]byte
	// Signed holds the policy digests (StandingPolicyDigest) whose owner
	// signatures the trusted workflow verified, in THIS run, against the BASE
	// allowed signers in StandingPolicyNamespace (verify-approvals.sh over the
	// base checkout's StandingPoliciesDir). nil means none were supplied, so
	// no policy authorizes.
	Signed map[string]bool
}

// StandingPolicyNamespace is the ssh-keygen -Y namespace a policy's owner
// signature is made in: distinct from ApprovalNamespace, so no approval
// signature can ever stand in for a policy signature or the reverse.
const StandingPolicyNamespace = "culvert-standing-policy"

// StandingPolicyDigest is the content digest a policy's owner signature signs:
// the exact bytes of the policy file, domain-separated from every other digest
// by its kind. Any byte change voids the signature.
func StandingPolicyDigest(data []byte) string {
	h := sha256.Sum256(data)
	return digestOf(struct{ Kind, Content string }{"standing-policy", hex.EncodeToString(h[:])})
}

// policySignatureRe names a signature file in StandingPoliciesDir:
// <digest>.sig, the file verify-approvals.sh reads.
var policySignatureRe = regexp.MustCompile(`^[0-9a-f]{32}\.sig$`)

// isPolicySignature reports a signature file directly in StandingPoliciesDir;
// it is not a policy.
func isPolicySignature(p string) bool {
	return path.Dir(p) == StandingPoliciesDir && policySignatureRe.MatchString(path.Base(p))
}

// PolicyGrant is what a policy authorizes.
type PolicyGrant struct {
	Class         string   `yaml:"class"`
	ClaimTemplate string   `yaml:"claim_template"`
	Requires      []string `yaml:"requires"`
	Modules       []string `yaml:"modules"`
}

// UnusablePolicy is a base policy that authorizes nothing: expired, invalid
// or a duplicate id.
type UnusablePolicy struct {
	// Message names the policy and why ("standing policy <path> (<id>)
	// authorizes nothing: <why>"); it is reported as a NOTE.
	Message string
	// grant is the policy as far as its grant could be read (class plus a
	// parsed claim_template or a module list), so a classification it would
	// have covered can name it; nil when unreadable.
	grant *StandingPolicy
	ref   string // "standing policy <path> (<id>)"
	why   string
}

// StandingPolicy is one parsed, valid policy.
type StandingPolicy struct {
	ID         string      `yaml:"id"`
	Issued     string      `yaml:"issued"`
	Expires    string      `yaml:"expires"`
	Authorizes PolicyGrant `yaml:"authorizes"`

	tmpl *claimTemplate
	// liveAt is the live clock LoadPolicies validated the policy's dates
	// against; "" for a policy that did not come through LoadPolicies.
	liveAt string
}

// EnforceableExpiry reports whether the policy provides an effective,
// enforceable expiration boundary at today (owner rule B), the only case in
// which a classification it authorizes may skip its own approval_expires:
// LoadPolicies validated its dates against this very live clock, today is
// before its expires, and expires - issued is at most maxPolicyMonths. The
// dates are re-read at use, so nothing set after loading widens it.
func (p *StandingPolicy) EnforceableExpiry(today string) bool {
	now, err1 := time.Parse(dateLayout, today)
	issued, err2 := time.Parse(dateLayout, p.Issued)
	expires, err3 := time.Parse(dateLayout, p.Expires)
	return p.liveAt != "" && p.liveAt == today && err1 == nil && err2 == nil && err3 == nil &&
		!issued.After(now) && now.Before(expires) && expires.After(issued) &&
		!expires.After(issued.AddDate(0, maxPolicyMonths, 0))
}

var (
	policyIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	modulePathRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)+(/[A-Za-z0-9._~-]+)*$`)
)

// LoadPolicies parses and validates the base policies. today is the live
// clock (RunInput.Today, the checker's -today: the runner's wall clock in the
// trusted workflow), the same date the approval windows use; components are
// the base products' components (for the match-all probe). Every expired,
// invalid or duplicate policy is unusable: it authorizes nothing.
func LoadPolicies(in *PolicyInput, today string, components []string) (valid []*StandingPolicy, unusable []UnusablePolicy) {
	if in == nil {
		return nil, nil
	}
	files := make([]PolicyFile, 0, len(in.Files))
	for _, f := range in.Files {
		if !isPolicySignature(f.Path) {
			files = append(files, f)
		}
	}
	clk, problem := newPolicyClock(in.BaseDate, today)
	if problem != "" {
		for _, f := range files {
			unusable = append(unusable, newUnusable(f.Path, nil, []string{problem}))
		}
		return nil, unusable
	}
	byID := map[string][]string{}
	var parsed []*StandingPolicy
	paths := map[*StandingPolicy]string{}
	var unreadable []string
	for _, f := range files {
		p, why := parsePolicy(f, clk, components)
		if p != nil {
			why = append(why, signatureProblem(f.Data, in.Signed)...)
		}
		// Every id a policy file asserts takes part in duplicate detection,
		// BEFORE and independent of strict decoding or any other validity
		// check (§16.2): a duplicate disables both twins even when one is
		// expired, invalid or does not decode at all, so a broken or expired
		// copy never leaves the other authorizing.
		ids, known := policyFileIDs(f, p)
		for _, id := range ids {
			byID[id] = appendUniq(byID[id], f.Path)
		}
		if !known {
			unreadable = append(unreadable, f.Path)
		}
		if len(why) > 0 {
			unusable = append(unusable, newUnusable(f.Path, p, why))
			continue
		}
		parsed = append(parsed, p)
		paths[p] = f.Path
	}
	for _, p := range parsed {
		switch dup := byID[p.ID]; {
		case len(unreadable) > 0:
			unusable = append(unusable, newUnusable(paths[p], p, []string{"the id asserted by " + strings.Join(unreadable, ", ") + " cannot be read, so no policy id is provably unique"}))
		case len(dup) > 1:
			unusable = append(unusable, newUnusable(paths[p], p, []string{"duplicate id, also in " + strings.Join(dup, ", ")}))
		default:
			p.liveAt = today
			valid = append(valid, p)
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].ID < valid[j].ID })
	sort.Slice(unusable, func(i, j int) bool { return unusable[i].Message < unusable[j].Message })
	return valid, unusable
}

func appendUniq(xs []string, x string) []string {
	if contains(xs, x) {
		return xs
	}
	return append(xs, x)
}

// policyFileIDs is every id a policy file asserts: the strictly decoded id
// (when decoding got that far) and, read leniently from the YAML syntax tree
// with nothing decoded into Go values, the top-level `id` scalar of EVERY
// document in the file. Only a regular .yaml/.yml file asserts ids.
//
// known is false when the file asserts an id that cannot be read: it is not
// YAML at all, or a top-level `id` key or value is not a plain scalar (an
// alias, a collection, a complex key) or a merge key (`<<`) could inject one.
// No policy id is then provably unique, so LoadPolicies disables EVERY
// policy (fail closed on authority; each is a NOTE, so nothing unrelated is
// blocked) until the file is fixed or removed. A file that asserts no id at
// all (no `id` key) collides with nothing.
func policyFileIDs(f PolicyFile, p *StandingPolicy) (ids []string, known bool) {
	if f.Mode != "100644" && f.Mode != "100755" {
		return nil, true
	}
	if ext := path.Ext(f.Path); ext != ".yaml" && ext != ".yml" {
		return nil, true
	}
	if p != nil && p.ID != "" {
		ids = append(ids, p.ID)
	}
	file, err := parser.ParseBytes(f.Data, 0, parser.AllowDuplicateMapKey())
	if err != nil {
		return ids, false
	}
	known = true
	for _, doc := range file.Docs {
		m, ok := unwrapNode(doc.Body).(*ast.MappingNode)
		if !ok {
			continue // not a mapping: it asserts no id
		}
		docIDs, docKnown := mappingIDs(m)
		for _, id := range docIDs {
			ids = appendUniq(ids, id)
		}
		known = known && docKnown
	}
	return ids, known
}

// mappingIDs is the `id` values a top-level mapping asserts; known is false
// when a key or an id value is not a plain scalar, or a merge key could
// inject one.
func mappingIDs(m *ast.MappingNode) (ids []string, known bool) {
	known = true
	for _, mv := range m.Values {
		if _, merge := unwrapNode(mv.Key).(*ast.MergeKeyNode); merge {
			known = false
			continue
		}
		key, ok := scalarText(mv.Key)
		if !ok {
			known = false
			continue
		}
		if key != "id" {
			continue
		}
		switch id, ok := scalarText(mv.Value); {
		case !ok:
			known = false
		case id != "":
			ids = append(ids, id)
		}
	}
	return ids, known
}

// unwrapNode strips tags and anchors, which do not change a scalar's text.
func unwrapNode(n ast.Node) ast.Node {
	for {
		switch x := n.(type) {
		case *ast.TagNode:
			n = x.Value
		case *ast.AnchorNode:
			n = x.Value
		default:
			return n
		}
	}
}

// scalarText is a plain scalar's text; ok is false for anything else.
func scalarText(n ast.Node) (string, bool) {
	switch x := unwrapNode(n).(type) {
	case nil:
		return "", true
	case *ast.NullNode:
		return "", true
	case *ast.StringNode:
		return x.Value, true
	case *ast.LiteralNode:
		return x.Value.Value, true
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.InfinityNode, *ast.NanNode:
		return x.GetToken().Value, true
	}
	return "", false
}

func newUnusable(file string, p *StandingPolicy, why []string) UnusablePolicy {
	ref := "standing policy " + file
	if p != nil && p.ID != "" {
		ref += " (" + p.ID + ")"
	}
	u := UnusablePolicy{ref: ref, why: strings.Join(why, "; ")}
	u.Message = ref + " authorizes nothing: " + u.why
	if p != nil && preAuthorizable[p.Authorizes.Class] && (p.tmpl != nil || len(p.Authorizes.Modules) > 0) {
		u.grant = p
	}
	return u
}

// signatureProblem: a base policy authorizes only when an owner signature over
// its own content digest verified in this run (design §16.2 rule 2; W-PR2b
// security hardening, gap 4). Merging is not authority: during report-only
// (MSC_ENFORCE=false) nothing blocks a merge, so a policy that reached the base
// without a signature must stay powerless after enforcement is switched on.
func signatureProblem(data []byte, signed map[string]bool) []string {
	d := StandingPolicyDigest(data)
	switch {
	case signed == nil:
		return []string{"no verified standing-policy signatures were supplied, so no policy authorizes"}
	case !signed[d]:
		return []string{fmt.Sprintf("no owner signature over its digest %s verifies against the base signers (namespace %s)", d, StandingPolicyNamespace)}
	}
	return nil
}

func parsePolicy(f PolicyFile, clk policyClock, components []string) (p *StandingPolicy, why []string) {
	if f.Mode != "100644" && f.Mode != "100755" {
		return nil, []string{fmt.Sprintf("not a regular file (git mode %s)", f.Mode)}
	}
	if ext := path.Ext(f.Path); ext != ".yaml" && ext != ".yml" {
		return nil, []string{"not a .yaml policy file"}
	}
	p = &StandingPolicy{}
	dec := yaml.NewDecoder(bytes.NewReader(f.Data), yaml.DisallowUnknownField(), yaml.Strict())
	if err := dec.Decode(p); err != nil {
		return nil, []string{"does not parse strictly: " + firstLine(err.Error())}
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return p, []string{"more than one YAML document"}
	}
	if !policyIDRe.MatchString(p.ID) {
		why = append(why, fmt.Sprintf("id %q is not a policy id", p.ID))
	}
	why = append(why, p.checkDates(clk)...)
	why = append(why, p.checkGrant(components)...)
	return p, why
}

// firstLine is the first line of a parser error (goccy appends a source
// excerpt on the following lines).
func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l)
}

// policyClock is the two dates a policy's validity is checked at (design
// §16.2 "Expiry and clock"):
//
//   - live, the trusted live clock: RunInput.Today, which the base-built
//     checker takes from the runner's wall clock (-today's default; the
//     trusted workflow never passes -today, so no pull request data can set
//     it). This is what AUTHORIZES: a policy must be in force now.
//   - base, the base commit's committer date. It is author-controlled and a
//     re-run reuses an old event's merge ref, so it is never trusted to make a
//     policy valid; it only refuses more: a policy issued after the commit
//     that carries it, or already expired when that commit was made, is
//     invalid too.
//
// A policy is valid only when issued <= d < expires holds for BOTH dates. For
// a deterministic, reproducible re-verification of a historical run, pass the
// original run's date as -today explicitly; the same base commit then yields
// the same verdict.
type policyClock struct {
	base, live time.Time
}

func newPolicyClock(baseDate, today string) (clk policyClock, problem string) {
	base, err := time.Parse(dateLayout, baseDate)
	if err != nil {
		return policyClock{}, fmt.Sprintf("the base commit date %q is not a date", baseDate)
	}
	live, err := time.Parse(dateLayout, today)
	if err != nil {
		return policyClock{}, fmt.Sprintf("the live clock (-today) %q is not a date", today)
	}
	return policyClock{base: base, live: live}, ""
}

// checkDates: issued <= d < expires for d in {base date, live clock}, and
// expires <= issued + 12 months.
func (p *StandingPolicy) checkDates(clk policyClock) []string {
	issued, err1 := time.Parse(dateLayout, p.Issued)
	expires, err2 := time.Parse(dateLayout, p.Expires)
	switch {
	case err1 != nil:
		return []string{fmt.Sprintf("issued %q is not a date (required)", p.Issued)}
	case err2 != nil:
		return []string{fmt.Sprintf("expires %q is not a date (required)", p.Expires)}
	}
	var why []string
	if !expires.After(issued) {
		why = append(why, "expires is not after issued")
	}
	if expires.After(issued.AddDate(0, maxPolicyMonths, 0)) {
		why = append(why, fmt.Sprintf("expires - issued is more than %d months", maxPolicyMonths))
	}
	for _, at := range []struct {
		name string
		date time.Time
	}{{"base commit date", clk.base}, {"live clock", clk.live}} {
		if issued.After(at.date) {
			why = append(why, fmt.Sprintf("issued after the %s %s", at.name, at.date.Format(dateLayout)))
		}
		if !expires.After(at.date) {
			why = append(why, fmt.Sprintf("expired on %s (%s %s)", p.Expires, at.name, at.date.Format(dateLayout)))
		}
	}
	return why
}

func (p *StandingPolicy) checkGrant(components []string) []string {
	g := &p.Authorizes
	if !preAuthorizable[g.Class] {
		return []string{fmt.Sprintf("class %q can never be pre-authorized (only secret and dependency; §16.2 rule 1)", g.Class)}
	}
	var why []string
	for _, term := range g.Requires {
		if classes, ok := requiresTerms[term]; !ok || !contains(classes, g.Class) {
			why = append(why, fmt.Sprintf("requires term %q is not evidence the gate extracts for class %s", term, g.Class))
		}
	}
	switch g.Class {
	case ClassSecret:
		if len(g.Modules) > 0 {
			why = append(why, "modules is only for a dependency policy")
		}
		// A well-formed template is kept even when its scope is refused, so a
		// classification this (unusable) policy would have covered can name it.
		tmpl, msg := parseClaimTemplate(g.ClaimTemplate, components)
		if msg != "" {
			why = append(why, msg)
		}
		p.tmpl = tmpl
	case ClassDependency:
		if g.ClaimTemplate != "" {
			why = append(why, "claim_template is not allowed on a dependency policy: list exact modules")
		}
		if len(g.Modules) == 0 {
			why = append(why, "a dependency policy needs modules")
		}
		for _, m := range g.Modules {
			if !modulePathRe.MatchString(m) {
				why = append(why, fmt.Sprintf("module %q is not an exact module path", m))
			}
		}
	}
	return why
}

// standingPolicy returns the valid policy that pre-authorizes cp entering its
// low-requirement class, or nil. A class change of an existing capability is
// never pre-authorized (§16.2 rule 1); a new capability, or new claims on a
// capability already in the class, may be.
func (c *checker) standingPolicy(b, cp *Capability) *StandingPolicy {
	if b != nil && b.Class != cp.Class {
		return nil
	}
	for _, p := range c.in.Policies {
		if p.Authorizes.Class == cp.Class && c.covers(p, cp) && c.evidence(p, cp) {
			return p
		}
	}
	return nil
}

func (c *checker) covers(p *StandingPolicy, cp *Capability) bool {
	if len(cp.Claims) == 0 {
		return false
	}
	for _, cl := range cp.Claims {
		switch p.Authorizes.Class {
		case ClassSecret:
			if p.tmpl == nil || !p.tmpl.matches(cl) {
				return false
			}
		case ClassDependency:
			if !c.moduleCovered(p, cl) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// moduleCovered: the claim is a module on the policy's list, discovered at a
// version the base go.sum of its product already holds.
func (c *checker) moduleCovered(p *StandingPolicy, claim string) bool {
	kind, rest, _ := strings.Cut(claim, ":")
	comp, mod, ok := strings.Cut(rest, ":")
	if kind != KindModule || !ok || !contains(p.Authorizes.Modules, mod) {
		return false
	}
	d, ok := c.declByID[claim]
	if !ok || d.Detail == "" {
		return false
	}
	for _, pr := range c.ref.Products {
		if pr.Component == comp {
			return goSumHas(c.in.BaseGoSum[pr.ModuleDir], mod, d.Detail)
		}
	}
	return false
}

// goSumHas reports a go.sum line for the module's content (not only its
// go.mod) at exactly version.
func goSumHas(sum []byte, mod, version string) bool {
	for _, l := range strings.Split(string(sum), "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && f[0] == mod && f[1] == version {
			return true
		}
	}
	return false
}

// evidence checks the policy's requires terms against cp.
func (c *checker) evidence(p *StandingPolicy, cp *Capability) bool {
	for _, term := range p.Authorizes.Requires {
		switch term {
		case "doc":
			file, _, _ := strings.Cut(cp.Doc, "#")
			if cp.Doc == "" {
				return false
			}
			if _, err := fs.Stat(c.in.Tree, file); err != nil {
				return false
			}
		case "tests.redacted":
			tr, ok := cp.Tests["redacted"]
			if !ok || c.debt[cp.ID]["tests.redacted"] || c.tests.check(tr) != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// unusableCover names the unusable base policies whose grant would have
// covered cp, for its PROBLEM line ("" when none).
func (c *checker) unusableCover(b, cp *Capability) string {
	if b != nil && b.Class != cp.Class {
		return ""
	}
	var named []string
	for _, u := range c.in.Unusable {
		if u.grant != nil && u.grant.Authorizes.Class == cp.Class && c.covers(u.grant, cp) {
			named = append(named, u.ref+" would cover it but authorizes nothing: "+u.why)
		}
	}
	if len(named) == 0 {
		return ""
	}
	return " (" + strings.Join(named, "; ") + ")"
}

// policyUse is the summary line listing one use (§16.2 rule 3).
func policyUse(p *StandingPolicy, cp *Capability) string {
	cl := append([]string{}, cp.Claims...)
	sort.Strings(cl)
	return fmt.Sprintf("POLICY %s authorizes %s (%s): %s", p.ID, cp.ID, cp.Class, strings.Join(cl, ", "))
}

// Scope is the exact set a valid policy authorizes and the discovered
// declarations inside it, for the report (design §16.2 rule 3: routine
// pre-authorization is auditable, so its breadth is visible in every run, not
// only at use).
func (p *StandingPolicy) Scope(decls []Decl) string {
	var set string
	switch p.Authorizes.Class {
	case ClassSecret:
		set = p.tmpl.describe()
	case ClassDependency:
		set = "modules " + strings.Join(p.Authorizes.Modules, ", ") + " at a version the base go.sum holds"
	}
	var in []string
	for i := range decls {
		d := &decls[i]
		id := d.ID()
		if (p.tmpl != nil && p.tmpl.matches(id)) || (p.Authorizes.Class == ClassDependency && d.Kind == KindModule && contains(p.Authorizes.Modules, d.Key)) {
			in = append(in, id)
		}
	}
	found := "none"
	if len(in) > 0 {
		found = strings.Join(in, ", ")
	}
	return fmt.Sprintf("POLICY-SCOPE %s (%s, expires %s): %s; discovered declarations in scope: %s", p.ID, p.Authorizes.Class, p.Expires, set, found)
}
