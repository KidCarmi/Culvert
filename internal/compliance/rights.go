package compliance

import (
	"fmt"
	"strings"
	"time"
)

// Use is one way the product uses a supplier: one component, through one
// distribution channel, in one mode. Rights and the approval are stated here
// and nowhere else, so an approval of one use can never authorise another.
type Use struct {
	// Component names the exact thing: "ClamAV sidecar image pulled by
	// compose", "ClamAV image archive baked into the guest".
	Component string `yaml:"component"`
	// Channel is the distribution channel: source, binary, container, ova,
	// managed-service, internal.
	Channel string `yaml:"channel"`
	// Mode says who hands the material to whom; see useModes.
	Mode string `yaml:"mode"`
	// DefaultEnabled says whether the use happens with no operator act.
	DefaultEnabled bool `yaml:"default_enabled"`
	// CommercialUse and Redistribution: permitted, permitted-with-conditions,
	// requires-license, prohibited, unverified, not-applicable.
	CommercialUse  string `yaml:"commercial_use"`
	Redistribution string `yaml:"redistribution"`
	// ConditionsMet records whether the shipped product meets the conditions
	// of a permitted-with-conditions right today.
	ConditionsMet bool `yaml:"conditions_met"`
	// SourceObligation records how a corresponding-source duty is met.
	SourceObligation string `yaml:"source_obligation"`
	// Approval: approved (rights established for this use, evidence listed),
	// not-applicable (no third-party right is needed for this use, with a
	// verified determination), baseline (a tracked item, NOT an
	// authorization), pending (under review).
	Approval string `yaml:"approval"`
	// Determination says why no right is needed, for approval not-applicable.
	Determination string `yaml:"determination"`
	// VerifiedBy names the independent check behind an approval or a
	// determination: a test, a gate step or a signed document. It may not be
	// the record's own author restating the claim.
	VerifiedBy string   `yaml:"verified_by"`
	Evidence   []string `yaml:"evidence"`
	// Findings are the register entries that keep this use from approval.
	Findings []string `yaml:"findings"`
	Note     string   `yaml:"note"`
}

// The use modes. The first group hands the supplier's material to the
// customer from Culvert's own hand (conveyance); the second does not.
//
//	embedded                   shipped inside a Culvert artifact
//	offline-bundle             shipped in a bundle for installs with no network
//	update-bundle              shipped in an update Culvert distributes
//	rollback-image             an earlier artifact kept or re-delivered for rollback
//	culvert-mirror             re-hosted by Culvert for customers to fetch
//	managed-service            operated by Culvert on customers' behalf
//	customer-direct-download   the customer's node fetches it from the supplier
//	customer-provided-service  the customer brings their own account, key or instance
//	internal-development       Culvert's own engineers or CI use it
//	internal-qa                Culvert's own qualification uses it
//	build-only                 a build-host tool; nothing of it is delivered
var (
	conveyingModes = set("embedded", "offline-bundle", "update-bundle", "rollback-image", "culvert-mirror")
	useModes       = set("embedded", "offline-bundle", "update-bundle", "rollback-image", "culvert-mirror",
		"managed-service", "customer-direct-download", "customer-provided-service",
		"internal-development", "internal-qa", "build-only")
	useChannels = set("source", "binary", "container", "ova", "managed-service", "internal")
	approvals   = set("approved", "not-applicable", "baseline", "pending")
	// establishedRights are the only states an approval accepts.
	establishedRights = set("permitted", "permitted-with-conditions", "not-applicable")
)

// MaxApprovalDays bounds how long an approval stands from its review date.
const MaxApprovalDays = 366

// MandatoryStrictProfiles are the profiles the policy file must define, as
// strict, covering at least these channels and with no mode filter (except
// the internal profiles, whose mode filter is fixed here). They live in code
// so that relaxing a profile is a reviewed code change, not a registry edit.
var MandatoryStrictProfiles = []MandatoryProfile{
	{ID: "internal-development-live", Channels: []string{"internal"}, Modes: []string{"internal-development", "internal-qa"}},
	{ID: "internal-development-synthetic", Channels: []string{"internal"}, Modes: []string{"build-only"}},
	{ID: "customer-evaluation", Channels: []string{"binary", "container"}},
	{ID: "commercial-binary", Channels: []string{"binary"}},
	{ID: "commercial-container", Channels: []string{"container"}},
	{ID: "commercial-ova", Channels: []string{"container", "ova"}},
	{ID: "managed-service", Channels: []string{"managed-service"}},
}

// MandatoryProfile is one entry of MandatoryStrictProfiles.
type MandatoryProfile struct {
	ID       string
	Channels []string
	Modes    []string
}

// MandatoryProductRoots are the go.mod files that build what customers
// receive. The policy may not reclassify them as tooling.
var MandatoryProductRoots = []string{"go.mod", "cmd/culvert-maint/go.mod"}

// MandatoryEgressFiles are the non-Go files the endpoint scan must cover.
var MandatoryEgressFiles = []string{"Dockerfile", "docker-compose*.yml", "config.example.yaml", "scripts/install.sh"}

// AllowedEgressExcludes are the only directories the endpoint scan may skip:
// tests, tooling, documentation and the non-shipped commands. Adding a
// directory here is the reviewed way to narrow the scan.
var AllowedEgressExcludes = set("test", "tools", "docs", "roadmap", "frontend",
	"internal/compliance", "cmd/compliancecheck", "cmd/contractcheck", "cmd/cireport", "cmd/rootshard",
	"cmd/apibundle", "cmd/mcp-observe-acceptance", "internal/contracts", "internal/mcpacceptance")

// sameSet reports whether a names exactly the members of b, once each. A
// repeated member is a difference: [x, x] must not stand in for [x, y].
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	want, got := set(b...), set(a...)
	if len(got) != len(a) || len(want) != len(b) {
		return false
	}
	for v := range want {
		if !got[v] {
			return false
		}
	}
	return true
}

// validateProfiles holds the policy's profiles to MandatoryStrictProfiles.
func validateProfiles(p *problems, pol *Policy) {
	byID := map[string]*Profile{}
	for i := range pol.Profiles {
		pr := &pol.Profiles[i]
		where := "policy: profile " + pr.ID
		p.require(where, map[string]string{"id": pr.ID, "note": pr.Note})
		if byID[pr.ID] != nil {
			p.addf("%s: defined twice", where)
		}
		byID[pr.ID] = pr
		if len(pr.Channels) == 0 {
			p.addf("%s: no channels", where)
		}
		for _, c := range pr.Channels {
			p.oneOf(where, "channel", c, useChannels)
		}
		for _, m := range pr.Modes {
			p.oneOf(where, "mode", m, useModes)
		}
	}
	for _, want := range MandatoryStrictProfiles {
		pr := byID[want.ID]
		where := "policy: profile " + want.ID
		if pr == nil {
			p.addf("%s: is mandatory and missing", where)
			continue
		}
		if !pr.Strict {
			p.addf("%s: must be strict", where)
		}
		have := set(pr.Channels...)
		for _, c := range want.Channels {
			if !have[c] {
				p.addf("%s: must cover channel %s", where, c)
			}
		}
		if !sameSet(pr.Modes, want.Modes) {
			p.addf("%s: modes must be exactly [%s]; a mode filter narrows what the profile checks", where, strings.Join(want.Modes, ", "))
		}
	}
}

// validateScope stops the policy file from shrinking what the gate looks at.
func validateScope(p *problems, pol *Policy) {
	product := map[string]bool{}
	for _, m := range pol.ModuleRoots {
		if m.Product {
			product[m.Path] = true
		}
	}
	for _, path := range MandatoryProductRoots {
		if !product[path] {
			p.addf("policy: module root %s must be listed with product: true", path)
		}
	}
	files := set(pol.Egress.Files...)
	for _, f := range MandatoryEgressFiles {
		if !files[f] {
			p.addf("policy: egress.files must include %s", f)
		}
	}
	for _, d := range pol.Egress.ExcludeDirs {
		if !AllowedEgressExcludes[strings.Trim(d, "/")] {
			p.addf("policy: egress.exclude_dirs may not exclude %q; the directories the scan may skip are fixed in code (AllowedEgressExcludes)", d)
		}
	}
}

func validateSuppliers(p *problems, r *Registry, today time.Time) map[string]*Supplier {
	ids := map[string]*Supplier{}
	findings := map[string]bool{}
	for i := range r.Findings.Findings {
		findings[r.Findings.Findings[i].ID] = true
	}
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
		reviewed, okReviewed := parseDate(s.Reviewed)
		if !okReviewed && s.Reviewed != "" {
			p.addf("%s: reviewed %q is not a YYYY-MM-DD date", where, s.Reviewed)
		}
		var expires time.Time
		okExpires := false
		if s.Expires != "" {
			if expires, okExpires = parseDate(s.Expires); !okExpires {
				p.addf("%s: expires %q is not a YYYY-MM-DD date", where, s.Expires)
			} else if expires.Before(today) {
				p.addf("%s: the record expired on %s and must be reviewed again", where, s.Expires)
			}
		}
		if len(s.Uses) == 0 {
			p.addf("%s: no uses; say through which channel and in which mode the product uses it", where)
		}
		seen := map[string]bool{}
		for j := range s.Uses {
			u := &s.Uses[j]
			key := u.Component + "|" + u.Channel + "|" + u.Mode
			if seen[key] {
				p.addf("%s: use %s is listed twice", where, u.label())
			}
			seen[key] = true
			validateUse(p, where, s, u, findings)
			if u.Approval == "approved" {
				validateApprovalTerm(p, where, s, u, okExpires && okReviewed, expires.Sub(reviewed))
			}
		}
	}
	return ids
}

// validateApprovalTerm bounds how long an approval stands: upstream terms
// change, so an approved use is re-read at least every MaxApprovalDays.
func validateApprovalTerm(p *problems, where string, s *Supplier, u *Use, dated bool, term time.Duration) {
	switch {
	case !dated:
		p.addf("%s: %s is approved and the record has no expires date; an approval is re-read at least every %d days", where, u.label(), MaxApprovalDays)
	case term > MaxApprovalDays*24*time.Hour:
		p.addf("%s: %s is approved and the record runs %s to %s, longer than %d days", where, u.label(), s.Reviewed, s.Expires, MaxApprovalDays)
	}
}

func (u *Use) label() string {
	return fmt.Sprintf("%q (%s, %s)", u.Component, u.Channel, u.Mode)
}

// conditional reports a right that holds only under conditions.
func (u *Use) conditional() bool {
	return u.CommercialUse == "permitted-with-conditions" || u.Redistribution == "permitted-with-conditions"
}

func (u *Use) conveyed() bool { return conveyingModes[u.Mode] }

// validateUse checks one use's claims against each other.
func validateUse(p *problems, where string, s *Supplier, u *Use, findings map[string]bool) {
	where = where + ": use " + u.label()
	p.require(where, map[string]string{"component": u.Component})
	p.oneOf(where, "channel", u.Channel, useChannels)
	p.oneOf(where, "mode", u.Mode, useModes)
	p.oneOf(where, "commercial_use", u.CommercialUse, rightStates)
	p.oneOf(where, "redistribution", u.Redistribution, rightStates)
	p.oneOf(where, "approval", u.Approval, approvals)
	for _, id := range u.Findings {
		if !findings[id] {
			p.addf("%s: finding %q is not in %s", where, id, FindingsFile)
		}
	}
	// Culvert handing the material over IS redistribution. Calling it
	// not-applicable is how a customer-download record would be stretched to
	// cover a baked-in copy.
	if u.conveyed() && u.Redistribution == "not-applicable" {
		p.addf("%s: Culvert conveys it in this mode, so redistribution cannot be not-applicable", where)
	}
	if u.conveyed() && strings.Contains(s.License, "GPL") && strings.TrimSpace(u.SourceObligation) == "" {
		p.addf("%s: Culvert conveys %s software and the use has no source_obligation", where, s.License)
	}
	if u.conditional() && len(s.Obligations) == 0 && strings.TrimSpace(s.Attribution) == "" {
		p.addf("%s: a conditional right must list its obligations or attribution on the supplier", where)
	}
	switch u.Approval {
	case "approved":
		validateApproval(p, where, s, u)
	case "not-applicable":
		validateNotApplicable(p, where, u)
	}
}

// validateApproval holds an `approved` use to its claim. An approval says the
// rights for this use are established: it needs evidence, the authoritative
// terms and an independent check, and it cannot coexist with a right that is
// not established or a condition the shipped product does not meet.
func validateApproval(p *problems, where string, s *Supplier, u *Use) {
	if len(s.Evidence)+len(u.Evidence) == 0 || strings.TrimSpace(s.TermsURL) == "" {
		p.addf("%s: approval \"approved\" needs evidence and the supplier's terms_url", where)
	}
	if strings.TrimSpace(u.VerifiedBy) == "" {
		p.addf("%s: approval \"approved\" needs verified_by: the independent check that the claim holds", where)
	}
	if !establishedRights[u.CommercialUse] {
		p.addf("%s: approval \"approved\" contradicts commercial_use %q", where, u.CommercialUse)
	}
	if u.conveyed() && !establishedRights[u.Redistribution] {
		p.addf("%s: approval \"approved\" contradicts redistribution %q", where, u.Redistribution)
	}
	if u.conditional() && !u.ConditionsMet {
		p.addf("%s: approval \"approved\" contradicts conditions_met: false", where)
	}
	if len(u.Findings) > 0 {
		p.addf("%s: approval \"approved\" contradicts the open findings it lists (%s)", where, strings.Join(u.Findings, ", "))
	}
}

// validateNotApplicable holds a not-applicable determination to its claim: no
// third-party right is exercised by this use. It must say why and name the
// independent check, and it is not available where Culvert conveys the
// material or where the rights fields say a right is needed.
func validateNotApplicable(p *problems, where string, u *Use) {
	if strings.TrimSpace(u.Determination) == "" || strings.TrimSpace(u.VerifiedBy) == "" || len(u.Evidence) == 0 {
		p.addf("%s: approval \"not-applicable\" needs determination, verified_by and evidence", where)
	}
	if u.conveyed() {
		p.addf("%s: approval \"not-applicable\" is not available for a mode in which Culvert conveys the material", where)
	}
	if u.CommercialUse != "not-applicable" || u.Redistribution != "not-applicable" {
		p.addf("%s: approval \"not-applicable\" requires commercial_use and redistribution to be not-applicable too (they are %s and %s)",
			where, u.CommercialUse, u.Redistribution)
	}
}

// Blocker is one reason a profile is refused.
type Blocker struct {
	Profile  string
	Supplier string
	Use      string
	Reason   string
}

func (b Blocker) String() string {
	return fmt.Sprintf("profile %s: supplier %s: %s: %s", b.Profile, b.Supplier, b.Use, b.Reason)
}

func (r *Registry) profile(id string) (*Profile, error) {
	for i := range r.Policy.Profiles {
		if r.Policy.Profiles[i].ID == id {
			return &r.Policy.Profiles[i], nil
		}
	}
	return nil, fmt.Errorf("profile %q is not defined in %s", id, PolicyFile)
}

// covers reports whether the profile covers the use.
func (pr *Profile) covers(u *Use) bool {
	if !set(pr.Channels...)[u.Channel] {
		return false
	}
	return len(pr.Modes) == 0 || set(pr.Modes...)[u.Mode]
}

// ReleaseBlockers evaluates one profile. A strict profile is eligible only
// when every use it covers is decided: approved, or not-applicable with a
// verified determination. Anything else blocks, whatever the rights fields
// say: a baseline is a tracked item and never an authorization, and pending
// means nobody has decided. There is no exemption for a use that is off by
// default; it is decided like any other. Exceptions are not consulted: an
// engineering exception cannot create a third-party right.
func ReleaseBlockers(r *Registry, profileID string) ([]Blocker, error) {
	prof, err := r.profile(profileID)
	if err != nil {
		return nil, err
	}
	if !prof.Strict {
		return nil, nil
	}
	var out []Blocker
	covered := 0
	for i := range r.Suppliers.Suppliers {
		s := &r.Suppliers.Suppliers[i]
		for j := range s.Uses {
			u := &s.Uses[j]
			if !prof.covers(u) {
				continue
			}
			covered++
			if reason := u.undecided(); reason != "" {
				out = append(out, Blocker{Profile: prof.ID, Supplier: s.ID, Use: u.label(), Reason: reason})
			}
		}
	}
	// A commercial channel with no recorded use is an unexamined channel,
	// not a clean one. The synthetic profile is the exception by design: its
	// claim is exactly that no supplier is used.
	if covered == 0 && !set(prof.Modes...)["build-only"] {
		out = append(out, Blocker{Profile: prof.ID, Supplier: "-", Use: "-",
			Reason: "no supplier use is recorded for this profile's channels; an empty inventory is not an approval"})
	}
	return out, nil
}

// undecided returns why the use is not decided, or "".
func (u *Use) undecided() string {
	switch u.Approval {
	case "approved", "not-applicable":
		return ""
	}
	why := []string{fmt.Sprintf("approval is %s", u.Approval)}
	if !establishedRights[u.CommercialUse] {
		why = append(why, "commercial_use is "+u.CommercialUse)
	}
	if u.conveyed() && !establishedRights[u.Redistribution] {
		why = append(why, "redistribution is "+u.Redistribution)
	}
	if u.conditional() && !u.ConditionsMet {
		why = append(why, "licence conditions are not met by the shipped product")
	}
	if len(u.Findings) > 0 {
		why = append(why, "open: "+strings.Join(u.Findings, ", "))
	}
	return strings.Join(why, "; ")
}
