package compliance

import (
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// Registry file names, relative to the registry directory (compliance/).
const (
	PolicyFile     = "policy.yaml"
	ModulesFile    = "go-modules.yaml"
	SuppliersFile  = "suppliers.yaml"
	EgressFile     = "egress.yaml"
	ExceptionsFile = "exceptions.yaml"
	FindingsFile   = "findings.yaml"
)

// MaxExceptionDays bounds an exception's lifetime from its review date, so
// none can be permanent in effect.
const MaxExceptionDays = 366

const dateLayout = "2006-01-02"

// Policy is compliance/policy.yaml: what the gate allows and what it scans.
type Policy struct {
	Version  int           `yaml:"version"`
	Licenses LicensePolicy `yaml:"licenses"`
	// ModuleRoots lists every go.mod in the tree. A go.mod that is not listed
	// fails the gate, so a new build context cannot appear unclassified.
	ModuleRoots []ModuleRoot `yaml:"module_roots"`
	Egress      EgressPolicy `yaml:"egress"`
	// Profiles are the distribution profiles ReleaseBlockers evaluates.
	Profiles []Profile `yaml:"profiles"`
}

// LicensePolicy sorts SPDX identifiers into three sets.
type LicensePolicy struct {
	// Allowed may be linked and conveyed with a notice.
	Allowed []string `yaml:"allowed"`
	// Conditional may be linked while the stated condition holds.
	Conditional []ConditionalLicense `yaml:"conditional"`
	// Denied may not be linked into a product binary.
	Denied []string `yaml:"denied"`
}

// ConditionalLicense is a license allowed under a recorded condition.
type ConditionalLicense struct {
	SPDX      string `yaml:"spdx"`
	Condition string `yaml:"condition"`
}

// ModuleRoot is one go.mod.
type ModuleRoot struct {
	ID string `yaml:"id"`
	// Path is the go.mod path relative to the repository root.
	Path string `yaml:"path"`
	// Product is true when the module builds a binary customers receive; only
	// product roots have their requirements checked against the declarations.
	Product bool   `yaml:"product"`
	Note    string `yaml:"note"`
}

// EgressPolicy bounds the endpoint scan.
type EgressPolicy struct {
	// ExcludeDirs are directory prefixes the scan does not enter: code and
	// fixtures customers do not receive.
	ExcludeDirs []string `yaml:"exclude_dirs"`
	// Files are additional non-Go files scanned line by line (exact paths or
	// path.Match globs): Dockerfiles, compose files, installers.
	Files []string `yaml:"files"`
	// IgnoredHostSuffixes are placeholder hosts that name no real endpoint.
	IgnoredHostSuffixes []string `yaml:"ignored_host_suffixes"`
}

// Profile is a distribution profile: the channels it conveys and whether an
// unresolved commercial right refuses it.
type Profile struct {
	ID       string   `yaml:"id"`
	Channels []string `yaml:"channels"`
	// Strict profiles are refused while a conveyed supplier's commercial right
	// is anything other than established.
	Strict bool   `yaml:"strict"`
	Note   string `yaml:"note"`
}

// Modules is compliance/go-modules.yaml.
type Modules struct {
	Version int      `yaml:"version"`
	Modules []Module `yaml:"modules"`
}

// Module declares one Go module's license. Versions are deliberately absent:
// go.mod and go.sum pin them, and a version bump that keeps the license needs
// no registry edit. The deep check re-reads the license text of the exact
// version in use (ClassifyLicense).
type Module struct {
	Path    string `yaml:"path"`
	License string `yaml:"license"`
	// Modified records that Culvert ships a changed copy (a fork).
	Modified bool   `yaml:"modified"`
	Note     string `yaml:"note"`
}

// Suppliers is compliance/suppliers.yaml.
type Suppliers struct {
	Version   int        `yaml:"version"`
	Suppliers []Supplier `yaml:"suppliers"`
}

// Supplier is one external party whose software, data or service the product
// conveys or contacts.
type Supplier struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	// Kind: dataset, service, software, image, os.
	Kind    string `yaml:"kind"`
	Source  string `yaml:"source"`
	License string `yaml:"license"`
	// TermsURL is the authoritative upstream statement of terms.
	TermsURL string `yaml:"terms_url"`
	// UseMode: customer-download (the customer's node fetches from upstream),
	// embedded (Culvert ships a copy), culvert-mirror (Culvert re-hosts it),
	// customer-pull (a third-party image the customer pulls from upstream),
	// build-only, optional-integration.
	UseMode        string `yaml:"use_mode"`
	DefaultEnabled bool   `yaml:"default_enabled"`
	// CommercialUse and Redistribution: permitted, permitted-with-conditions,
	// requires-license, prohibited, unverified, not-applicable.
	CommercialUse  string `yaml:"commercial_use"`
	Redistribution string `yaml:"redistribution"`
	// ConditionsMet records whether the shipped product meets the conditions
	// of a permitted-with-conditions right today (the notice ships, the
	// attribution is displayed). A conditional right whose conditions are not
	// met is not an established right.
	ConditionsMet bool   `yaml:"conditions_met"`
	Attribution   string `yaml:"attribution"`
	// Images are the container image repositories (no tag) this supplier
	// publishes that a shipped compose file references.
	Images []string `yaml:"images"`
	// SourceObligation records a corresponding-source duty, if any.
	SourceObligation string   `yaml:"source_obligation"`
	Obligations      []string `yaml:"obligations"`
	// Channels are the distribution channels that convey or contact it.
	Channels []string `yaml:"channels"`
	Evidence []string `yaml:"evidence"`
	Reviewed string   `yaml:"reviewed"`
	Expires  string   `yaml:"expires"`
	Owner    string   `yaml:"owner"`
	// Approval: approved (rights established, evidence listed), baseline (a
	// tracked historical item, NOT an authorization), pending.
	Approval string `yaml:"approval"`
	Note     string `yaml:"note"`
}

// Egress is compliance/egress.yaml.
type Egress struct {
	Version int          `yaml:"version"`
	Hosts   []EgressHost `yaml:"hosts"`
}

// EgressHost declares one host a shipped file names.
type EgressHost struct {
	Host string `yaml:"host"`
	// Class: runtime, startup, install, update, feed-sync, cert-generation,
	// support, telemetry, optional-integration, fallback, build, reference.
	// `reference` is a host the product never dials: a link, an identifier, a
	// namespace.
	Class string `yaml:"class"`
	// Supplier is required for every class except reference.
	Supplier string `yaml:"supplier"`
	// DefaultOn says whether a fresh install contacts it with no operator act.
	DefaultOn bool `yaml:"default_on"`
	// Control says how the operator turns it off or redirects it.
	Control string `yaml:"control"`
	// SeenIn names the file that contains the host when the code writes it
	// without a scheme, where the URL scan cannot see it.
	SeenIn string `yaml:"seen_in"`
	Note   string `yaml:"note"`
}

// Exceptions is compliance/exceptions.yaml.
type Exceptions struct {
	Version    int         `yaml:"version"`
	Exceptions []Exception `yaml:"exceptions"`
}

// Exception suspends one PR-level check for one exact target, for a bounded
// time. It never applies to ReleaseBlockers.
type Exception struct {
	ID string `yaml:"id"`
	// Kind: module-license (Target is a module path), egress-host (Target is
	// a host).
	Kind       string `yaml:"kind"`
	Target     string `yaml:"target"`
	Reason     string `yaml:"reason"`
	Evidence   string `yaml:"evidence"`
	Owner      string `yaml:"owner"`
	ApprovedBy string `yaml:"approved_by"`
	Reviewed   string `yaml:"reviewed"`
	Expires    string `yaml:"expires"`
	Review     string `yaml:"review"`
}

// Findings is compliance/findings.yaml, the canonical finding register.
type Findings struct {
	Version  int       `yaml:"version"`
	Findings []Finding `yaml:"findings"`
}

// Finding is one verified exposure.
type Finding struct {
	ID string `yaml:"id"`
	// OriginalRef names the preliminary audit's findings this entry carries
	// ("R04" or "R04, R05"), or "none" for one the audit did not make. It must
	// agree with audit-map.yaml.
	OriginalRef string   `yaml:"original_ref"`
	Title       string   `yaml:"title"`
	Component   string   `yaml:"component"`
	Evidence    []string `yaml:"evidence"`
	Commit      string   `yaml:"commit"`
	Channels    []string `yaml:"channels"`
	Supplier    string   `yaml:"supplier"`
	Terms       string   `yaml:"terms"`
	SourceURL   string   `yaml:"source_url"`
	Verified    string   `yaml:"verified"`
	Obligations string   `yaml:"obligations"`
	Mitigations string   `yaml:"mitigations"`
	Exposure    string   `yaml:"exposure"`
	// Reachability says whether the exposure is reached in a shipped default.
	Reachability string `yaml:"reachability"`
	Distribution string `yaml:"distribution"`
	Severity     string `yaml:"severity"`
	Confidence   string `yaml:"confidence"`
	Remediation  string `yaml:"remediation"`
	Tests        string `yaml:"tests"`
	PR           string `yaml:"pr"`
	Closure      string `yaml:"closure"`
	External     string `yaml:"external"`
	Disposition  string `yaml:"disposition"`
}

// Registry is the whole of compliance/.
type Registry struct {
	Policy     Policy
	Modules    Modules
	Suppliers  Suppliers
	Egress     Egress
	Exceptions Exceptions
	Findings   Findings
	Audit      AuditMap
}

// Load reads and strictly parses every registry file from dir. An unknown key
// is an error: a misspelled field must not read as an absent one.
func Load(dir fs.FS) (*Registry, error) {
	var r Registry
	for _, f := range []struct {
		name string
		into any
	}{
		{PolicyFile, &r.Policy},
		{ModulesFile, &r.Modules},
		{SuppliersFile, &r.Suppliers},
		{EgressFile, &r.Egress},
		{ExceptionsFile, &r.Exceptions},
		{FindingsFile, &r.Findings},
		{AuditFile, &r.Audit},
	} {
		data, err := fs.ReadFile(dir, f.name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", f.name, err)
		}
		if err := yaml.UnmarshalWithOptions(data, f.into, yaml.DisallowUnknownField()); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f.name, err)
		}
	}
	return &r, nil
}

var (
	supplierKinds = set("dataset", "service", "software", "image", "os")
	useModes      = set("customer-download", "embedded", "culvert-mirror", "customer-pull", "build-only", "optional-integration")
	rightStates   = set("permitted", "permitted-with-conditions", "requires-license", "prohibited", "unverified", "not-applicable")
	approvals     = set("approved", "baseline", "pending")
	egressClasses = set("runtime", "startup", "install", "update", "feed-sync", "cert-generation", "support",
		"telemetry", "optional-integration", "fallback", "build", "reference")
	exceptionKinds = set("module-license", "egress-host")
	severities     = set("P0", "P1", "P2", "P3")
	confidences    = set("high", "medium", "low")
	// Dispositions is the closed vocabulary a finding may end in.
	dispositions = set("CONFIRMED", "PARTIALLY_CONFIRMED", "FALSE_POSITIVE", "ALREADY_REMEDIATED",
		"ENGINEERING_REMEDIATED", "VERIFIED_CLOSED", "EXTERNAL_LICENSE_REQUIRED", "LEGAL_REVIEW_REQUIRED",
		"OWNER_DECISION_REQUIRED", "NOT_APPLICABLE", "UNVERIFIED")
	// establishedRights are the only states a strict profile accepts.
	establishedRights = set("permitted", "permitted-with-conditions", "not-applicable")
	// conveyingModes are the use modes in which Culvert itself hands the
	// supplier's material to the customer.
	conveyingModes = set("embedded", "culvert-mirror")
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

func keys(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

type problems []string

func (p *problems) addf(format string, args ...any) { *p = append(*p, fmt.Sprintf(format, args...)) }

func (p *problems) require(where string, fields map[string]string) {
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.TrimSpace(fields[n]) == "" {
			p.addf("%s: %s is required", where, n)
		}
	}
}

func (p *problems) oneOf(where, field, value string, allowed map[string]bool) {
	if !allowed[value] {
		p.addf("%s: %s %q is not one of: %s", where, field, value, keys(allowed))
	}
}

func parseDate(s string) (time.Time, bool) {
	t, err := time.Parse(dateLayout, s)
	return t, err == nil
}

// Validate checks the registry's own soundness: complete records, closed
// vocabularies, resolvable references, and exceptions that are bounded and
// not expired on today. It reads nothing but the registry.
func Validate(r *Registry, today time.Time) []string {
	var p problems
	validatePolicy(&p, &r.Policy)
	validateModules(&p, r)
	supplierIDs := validateSuppliers(&p, r, today)
	validateEgress(&p, r, supplierIDs)
	validateExceptions(&p, r, today)
	validateFindings(&p, r, supplierIDs)
	validateAudit(&p, r)
	return p
}

func validatePolicy(p *problems, pol *Policy) {
	if pol.Version != 1 {
		p.addf("policy: version %d is not supported", pol.Version)
	}
	seen := map[string]string{}
	note := func(id, kind string) {
		if prev, dup := seen[id]; dup {
			p.addf("policy: license %q is both %s and %s", id, prev, kind)
		}
		seen[id] = kind
	}
	for _, id := range pol.Licenses.Allowed {
		note(id, "allowed")
	}
	for _, c := range pol.Licenses.Conditional {
		note(c.SPDX, "conditional")
		if strings.TrimSpace(c.Condition) == "" {
			p.addf("policy: conditional license %q states no condition", c.SPDX)
		}
	}
	for _, id := range pol.Licenses.Denied {
		note(id, "denied")
	}
	// The copyleft families whose linking into a proprietary-compatible
	// binary this gate exists to stop. Removing one from `denied` is a policy
	// weakening and must be done here, in code review, not in the registry.
	for _, id := range MandatoryDenied {
		if seen[id] != "denied" {
			p.addf("policy: license %q must stay in licenses.denied (it is %s)", id, orAbsent(seen[id]))
		}
	}
	ids := map[string]bool{}
	for _, m := range pol.ModuleRoots {
		where := "policy: module root " + m.Path
		p.require(where, map[string]string{"id": m.ID, "path": m.Path, "note": m.Note})
		if ids[m.ID] {
			p.addf("%s: duplicate id %q", where, m.ID)
		}
		ids[m.ID] = true
	}
	strict := false
	for _, pr := range pol.Profiles {
		where := "policy: profile " + pr.ID
		p.require(where, map[string]string{"id": pr.ID, "note": pr.Note})
		if len(pr.Channels) == 0 {
			p.addf("%s: no channels", where)
		}
		strict = strict || pr.Strict
	}
	if !strict {
		p.addf("policy: no strict profile is defined; commercial eligibility would never be checked")
	}
}

// MandatoryDenied are licenses the policy file may not move out of `denied`.
var MandatoryDenied = []string{
	"GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
	"AGPL-3.0-only", "AGPL-3.0-or-later",
	"LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
	"SSPL-1.0", "BUSL-1.1", "UNKNOWN",
}

func orAbsent(s string) string {
	if s == "" {
		return "absent"
	}
	return s
}

func validateModules(p *problems, r *Registry) {
	if r.Modules.Version != 1 {
		p.addf("go-modules: version %d is not supported", r.Modules.Version)
	}
	seen := map[string]bool{}
	prev := ""
	for _, m := range r.Modules.Modules {
		where := "go-modules: " + m.Path
		p.require(where, map[string]string{"path": m.Path, "license": m.License})
		if seen[m.Path] {
			p.addf("%s: declared twice", where)
		}
		seen[m.Path] = true
		if m.Path < prev {
			p.addf("%s: entries must be sorted by path (it follows %s)", where, prev)
		}
		prev = m.Path
		if m.Modified && strings.TrimSpace(m.Note) == "" {
			p.addf("%s: a modified module must say where the modifications are recorded", where)
		}
	}
}

func validateSuppliers(p *problems, r *Registry, today time.Time) map[string]*Supplier {
	ids := map[string]*Supplier{}
	for i := range r.Suppliers.Suppliers {
		s := &r.Suppliers.Suppliers[i]
		where := "suppliers: " + s.ID
		p.require(where, map[string]string{
			"id": s.ID, "name": s.Name, "source": s.Source, "license": s.License,
			"reviewed": s.Reviewed, "owner": s.Owner,
		})
		if ids[s.ID] != nil {
			p.addf("%s: duplicate id", where)
		}
		ids[s.ID] = s
		p.oneOf(where, "kind", s.Kind, supplierKinds)
		p.oneOf(where, "use_mode", s.UseMode, useModes)
		p.oneOf(where, "commercial_use", s.CommercialUse, rightStates)
		p.oneOf(where, "redistribution", s.Redistribution, rightStates)
		p.oneOf(where, "approval", s.Approval, approvals)
		if _, ok := parseDate(s.Reviewed); !ok && s.Reviewed != "" {
			p.addf("%s: reviewed %q is not a YYYY-MM-DD date", where, s.Reviewed)
		}
		if s.Expires != "" {
			if t, ok := parseDate(s.Expires); !ok {
				p.addf("%s: expires %q is not a YYYY-MM-DD date", where, s.Expires)
			} else if t.Before(today) {
				p.addf("%s: the record expired on %s and must be reviewed again", where, s.Expires)
			}
		}
		validateRights(p, where, s)
	}
	return ids
}

// validateRights checks one supplier's rights claims against each other.
func validateRights(p *problems, where string, s *Supplier) {
	if s.Approval == "approved" {
		validateApproval(p, where, s)
	}
	// Conveying copyleft software in binary form carries a source duty.
	// The record must say how it is met; an empty field would read as
	// "none applies".
	if conveyingModes[s.UseMode] && strings.Contains(s.License, "GPL") && strings.TrimSpace(s.SourceObligation) == "" {
		p.addf("%s: Culvert conveys %s software (%s) and the record has no source_obligation", where, s.License, s.UseMode)
	}
	if s.conditional() && len(s.Obligations) == 0 && strings.TrimSpace(s.Attribution) == "" {
		p.addf("%s: a conditional right must list its obligations or attribution", where)
	}
}

// validateApproval holds an `approved` record to its claim. An approval says
// rights are established: it needs the evidence and the authoritative terms,
// and it cannot coexist with a right that is not established or a condition
// the shipped product does not meet. That is exactly the grandfathering this
// register refuses.
func validateApproval(p *problems, where string, s *Supplier) {
	if len(s.Evidence) == 0 || strings.TrimSpace(s.TermsURL) == "" {
		p.addf("%s: approval \"approved\" needs evidence and terms_url", where)
	}
	if !establishedRights[s.CommercialUse] {
		p.addf("%s: approval \"approved\" contradicts commercial_use %q", where, s.CommercialUse)
	}
	if conveyingModes[s.UseMode] && !establishedRights[s.Redistribution] {
		p.addf("%s: approval \"approved\" contradicts redistribution %q for use_mode %s", where, s.Redistribution, s.UseMode)
	}
	if s.conditional() && !s.ConditionsMet {
		p.addf("%s: approval \"approved\" contradicts conditions_met: false", where)
	}
}

func validateEgress(p *problems, r *Registry, suppliers map[string]*Supplier) {
	seen := map[string]bool{}
	prev := ""
	for _, h := range r.Egress.Hosts {
		where := "egress: " + h.Host
		if h.Host == "" {
			p.addf("egress: an entry has no host")
			continue
		}
		if h.Host != strings.ToLower(h.Host) {
			p.addf("%s: hosts are written in lower case", where)
		}
		if seen[h.Host] {
			p.addf("%s: declared twice", where)
		}
		seen[h.Host] = true
		if h.Host < prev {
			p.addf("%s: entries must be sorted by host (it follows %s)", where, prev)
		}
		prev = h.Host
		p.oneOf(where, "class", h.Class, egressClasses)
		if h.Class == "reference" {
			if h.DefaultOn {
				p.addf("%s: a reference host is never dialed and cannot be default_on", where)
			}
			continue
		}
		if suppliers[h.Supplier] == nil {
			p.addf("%s: supplier %q is not in suppliers.yaml", where, h.Supplier)
		}
		if strings.TrimSpace(h.Control) == "" {
			p.addf("%s: control is required: say how the operator disables or redirects it", where)
		}
	}
}

func validateExceptions(p *problems, r *Registry, today time.Time) {
	seen := map[string]bool{}
	for i := range r.Exceptions.Exceptions {
		e := &r.Exceptions.Exceptions[i]
		where := "exceptions: " + e.ID
		p.require(where, map[string]string{
			"id": e.ID, "target": e.Target, "reason": e.Reason, "evidence": e.Evidence, "owner": e.Owner,
			"approved_by": e.ApprovedBy, "reviewed": e.Reviewed, "expires": e.Expires, "review": e.Review,
		})
		if seen[e.ID] {
			p.addf("%s: duplicate id", where)
		}
		seen[e.ID] = true
		p.oneOf(where, "kind", e.Kind, exceptionKinds)
		if strings.ContainsAny(e.Target, "*?") {
			p.addf("%s: target %q is a pattern; an exception names one exact target", where, e.Target)
		}
		reviewed, okR := parseDate(e.Reviewed)
		expires, okE := parseDate(e.Expires)
		if !okR || !okE {
			if e.Reviewed != "" && e.Expires != "" {
				p.addf("%s: reviewed and expires must be YYYY-MM-DD dates", where)
			}
			continue
		}
		if expires.Before(today) {
			p.addf("%s: expired on %s", where, e.Expires)
		}
		if expires.Sub(reviewed) > MaxExceptionDays*24*time.Hour {
			p.addf("%s: runs %s to %s, longer than %d days; exceptions are not permanent", where, e.Reviewed, e.Expires, MaxExceptionDays)
		}
	}
}

func validateFindings(p *problems, r *Registry, suppliers map[string]*Supplier) {
	seen := map[string]bool{}
	for i := range r.Findings.Findings {
		f := &r.Findings.Findings[i]
		where := "findings: " + f.ID
		p.require(where, map[string]string{
			"id": f.ID, "original_ref": f.OriginalRef, "title": f.Title, "component": f.Component,
			"commit": f.Commit, "verified": f.Verified, "exposure": f.Exposure, "reachability": f.Reachability,
			"remediation": f.Remediation,
		})
		if seen[f.ID] {
			p.addf("%s: duplicate id", where)
		}
		seen[f.ID] = true
		if len(f.Evidence) == 0 {
			p.addf("%s: evidence is required", where)
		}
		p.oneOf(where, "severity", f.Severity, severities)
		p.oneOf(where, "confidence", f.Confidence, confidences)
		p.oneOf(where, "disposition", f.Disposition, dispositions)
		if f.Supplier != "" && suppliers[f.Supplier] == nil {
			p.addf("%s: supplier %q is not in suppliers.yaml", where, f.Supplier)
		}
		// A closure is a claim about the product, not about paperwork.
		if f.Disposition == "VERIFIED_CLOSED" && (strings.TrimSpace(f.Closure) == "" || strings.TrimSpace(f.PR) == "") {
			p.addf("%s: VERIFIED_CLOSED needs the closing pr and independent closure evidence", where)
		}
		if f.Disposition == "ENGINEERING_REMEDIATED" && strings.TrimSpace(f.PR) == "" {
			p.addf("%s: ENGINEERING_REMEDIATED needs the remediating pr", where)
		}
		if (f.Disposition == "EXTERNAL_LICENSE_REQUIRED" || f.Disposition == "LEGAL_REVIEW_REQUIRED" ||
			f.Disposition == "OWNER_DECISION_REQUIRED") && strings.TrimSpace(f.External) == "" {
			p.addf("%s: %s needs `external`: who must do what", where, f.Disposition)
		}
	}
}

// conditional reports a right that holds only under conditions.
func (s *Supplier) conditional() bool {
	return s.CommercialUse == "permitted-with-conditions" || s.Redistribution == "permitted-with-conditions"
}

// Blocker is one reason a distribution profile is refused.
type Blocker struct {
	Profile  string
	Supplier string
	Reason   string
}

func (b Blocker) String() string {
	return fmt.Sprintf("profile %s: supplier %s: %s", b.Profile, b.Supplier, b.Reason)
}

// ReleaseBlockers evaluates one strict profile: every supplier that reaches
// one of the profile's channels must have an established commercial right,
// and one Culvert itself conveys must have an established redistribution
// right. Exceptions are not consulted: an engineering exception cannot create
// a third-party right. A supplier that is neither enabled by default nor
// conveyed by Culvert does not block: the operator who turns it on brings
// their own right to it.
func ReleaseBlockers(r *Registry, profileID string) ([]Blocker, error) {
	var prof *Profile
	for i := range r.Policy.Profiles {
		if r.Policy.Profiles[i].ID == profileID {
			prof = &r.Policy.Profiles[i]
		}
	}
	if prof == nil {
		return nil, fmt.Errorf("profile %q is not defined in %s", profileID, PolicyFile)
	}
	if !prof.Strict {
		return nil, nil
	}
	var out []Blocker
	for i := range r.Suppliers.Suppliers {
		out = append(out, supplierBlockers(prof, &r.Suppliers.Suppliers[i])...)
	}
	return out, nil
}

// supplierBlockers returns the reasons one supplier refuses a strict profile.
func supplierBlockers(prof *Profile, s *Supplier) []Blocker {
	channels := set(prof.Channels...)
	reached := false
	for _, c := range s.Channels {
		reached = reached || channels[c]
	}
	conveyed := conveyingModes[s.UseMode]
	if !reached || (!s.DefaultEnabled && !conveyed) {
		return nil
	}
	var out []Blocker
	if s.conditional() && !s.ConditionsMet {
		out = append(out, Blocker{prof.ID, s.ID, fmt.Sprintf("its license conditions are not met by the shipped product (%s)", s.Name)})
	}
	if !establishedRights[s.CommercialUse] {
		out = append(out, Blocker{prof.ID, s.ID, fmt.Sprintf("commercial_use is %s (%s)", s.CommercialUse, s.Name)})
	}
	if conveyed && !establishedRights[s.Redistribution] {
		out = append(out, Blocker{prof.ID, s.ID, fmt.Sprintf("Culvert conveys it (%s) and redistribution is %s", s.UseMode, s.Redistribution)})
	}
	return out
}
