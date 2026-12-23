package compliance

import (
	"fmt"
	"regexp"
	"strings"
)

// QualificationFile is the supplier and technology qualification register.
const QualificationFile = "qualification.yaml"

// Qualifications is compliance/qualification.yaml.
//
// It answers a different question from suppliers.yaml. That file says whether
// Culvert MAY use a supplier in a given way (legal eligibility). This one says
// whether a component, incumbent or candidate, has been SHOWN to do the job
// (engineering qualification). Adoption needs both, and neither substitutes
// for the other.
type Qualifications struct {
	Version int             `yaml:"version"`
	Records []Qualification `yaml:"records"`
}

// Qualification is one component in one channel and mode: the incumbent, or
// a candidate measured against it.
type Qualification struct {
	ID string `yaml:"id"`
	// Role: incumbent or candidate.
	Role string `yaml:"role"`
	// Against names the incumbent record a candidate is measured against.
	Against string `yaml:"against"`
	// Supplier is the suppliers.yaml id; a candidate from a supplier the
	// product does not use yet names it in SupplierName instead.
	Supplier     string `yaml:"supplier"`
	SupplierName string `yaml:"supplier_name"`
	Component    string `yaml:"component"`
	Version      string `yaml:"version"`
	Channel      string `yaml:"channel"`
	Mode         string `yaml:"mode"`
	// Profile is the qualification profile: the release profile the record
	// would have to satisfy.
	Profile string `yaml:"profile"`
	// Decision is exactly one recommendation; see qualDecisions.
	Decision string `yaml:"decision"`
	// State is how far the work has actually gone; see qualStates. The
	// states are never collapsed into "done".
	State string `yaml:"state"`
	// Legal is this review's reading of commercial eligibility for a
	// candidate (an incumbent's is its use record in suppliers.yaml):
	// eligible, eligible-with-conditions, licence-required, not-eligible,
	// unverified.
	Legal string `yaml:"legal"`
	// The five engineering dimensions: pass, fail, partial, not-assessed.
	Security     string `yaml:"security"`
	Functional   string `yaml:"functional"`
	Performance  string `yaml:"performance"`
	Operational  string `yaml:"operational"`
	Distribution string `yaml:"distribution"`
	// Evidence lists what was read, built or run. Benchmark points at the
	// measured comparison; ArtifactDigest is the built thing that was tested.
	Evidence       []string `yaml:"evidence"`
	Benchmark      string   `yaml:"benchmark"`
	ArtifactDigest string   `yaml:"artifact_digest"`
	Date           string   `yaml:"date"`
	// Price is a published figure with its source, or QUOTE_REQUIRED.
	Price    string   `yaml:"price"`
	Blockers []string `yaml:"blockers"`
	// Requalify lists the events that void this record.
	Requalify []string `yaml:"requalify_on"`
	// ApprovedBy names the owner's adoption approval, for the last three states.
	ApprovedBy string `yaml:"approved_by"`
	// SupplierUse names, by its exact component text, the one supplier use
	// in suppliers.yaml that an adopted candidate relies on. It is what ties
	// an adoption to a specific legal decision instead of to any use the
	// same supplier happens to have approved in that channel.
	SupplierUse string `yaml:"supplier_use"`
	Summary     string `yaml:"summary"`
}

// qualStateOrder is the ladder. A record claims the highest rung it reached,
// and each rung demands the evidence of the ones below it.
var qualStateOrder = []string{
	"RESEARCHED", "IMPLEMENTED_AS_POC", "BUILT", "TESTED", "QUALIFIED",
	"APPROVED_FOR_ADOPTION", "MIGRATED", "VERIFIED_IN_RELEASE",
}

var (
	qualDecisions = set("KEEP", "KEEP_WITH_COMPLIANCE_CHANGES", "KEEP_WITH_COMMERCIAL_LICENSE",
		"MAKE_CUSTOMER_CONFIGURABLE", "QUALIFY_ALTERNATIVE", "REPLACE_AFTER_APPROVAL",
		"DEVELOP_PROPRIETARY_CAPABILITY", "HOLD", "REJECT")
	qualRoles    = set("incumbent", "candidate")
	qualLegal    = set("eligible", "eligible-with-conditions", "licence-required", "not-eligible", "unverified")
	qualResults  = set("pass", "fail", "partial", "not-assessed")
	sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// incumbentDecisions and candidateDecisions split the vocabulary: an
	// incumbent is kept or changed, a candidate is pursued or dropped.
	incumbentDecisions = set("KEEP", "KEEP_WITH_COMPLIANCE_CHANGES", "KEEP_WITH_COMMERCIAL_LICENSE",
		"MAKE_CUSTOMER_CONFIGURABLE", "REPLACE_AFTER_APPROVAL", "HOLD")
	candidateDecisions = set("QUALIFY_ALTERNATIVE", "REPLACE_AFTER_APPROVAL", "DEVELOP_PROPRIETARY_CAPABILITY", "HOLD", "REJECT")
)

func qualRank(state string) int {
	for i, s := range qualStateOrder {
		if s == state {
			return i
		}
	}
	return -1
}

func (q *Qualification) dimensions() map[string]string {
	return map[string]string{
		"security": q.Security, "functional": q.Functional, "performance": q.Performance,
		"operational": q.Operational, "distribution": q.Distribution,
	}
}

func validateQualifications(p *problems, r *Registry, suppliers map[string]*Supplier) {
	if r.Qualifications.Version != 1 {
		p.addf("qualification: version %d is not supported", r.Qualifications.Version)
	}
	byID := map[string]*Qualification{}
	for i := range r.Qualifications.Records {
		q := &r.Qualifications.Records[i]
		if byID[q.ID] != nil {
			p.addf("qualification: %s: duplicate id", q.ID)
		}
		byID[q.ID] = q
	}
	incumbentFor := map[string]string{}
	for i := range r.Qualifications.Records {
		q := &r.Qualifications.Records[i]
		where := "qualification: " + q.ID
		validateQualificationShape(p, where, q, r, suppliers)
		validateQualificationLadder(p, where, q)
		switch q.Role {
		case "incumbent":
			key := q.Component + "|" + q.Channel + "|" + q.Mode
			if other := incumbentFor[key]; other != "" {
				p.addf("%s: %s is already the incumbent for this component, channel and mode; one recommendation each", where, other)
			}
			incumbentFor[key] = q.ID
			if q.Against != "" {
				p.addf("%s: an incumbent is not measured against another record", where)
			}
		case "candidate":
			inc := byID[q.Against]
			if inc == nil || inc.Role != "incumbent" {
				p.addf("%s: against %q is not an incumbent record; a candidate is qualified against what it would replace", where, q.Against)
			}
		}
		validateAdoption(p, where, q, suppliers)
	}
}

func validateQualificationShape(p *problems, where string, q *Qualification, r *Registry, suppliers map[string]*Supplier) {
	p.require(where, map[string]string{
		"id": q.ID, "component": q.Component, "version": q.Version, "date": q.Date, "summary": q.Summary,
	})
	p.oneOf(where, "role", q.Role, qualRoles)
	p.oneOf(where, "channel", q.Channel, useChannels)
	p.oneOf(where, "mode", q.Mode, useModes)
	p.oneOf(where, "decision", q.Decision, qualDecisions)
	if qualRank(q.State) < 0 {
		p.addf("%s: state %q is not one of %s", where, q.State, strings.Join(qualStateOrder, ", "))
	}
	for name, v := range q.dimensions() {
		p.oneOf(where, name, v, qualResults)
	}
	if _, ok := parseDate(q.Date); !ok && q.Date != "" {
		p.addf("%s: date %q is not a YYYY-MM-DD date", where, q.Date)
	}
	if _, err := r.profile(q.Profile); err != nil {
		p.addf("%s: profile %q is not defined in %s", where, q.Profile, PolicyFile)
	}
	if len(q.Evidence) == 0 {
		p.addf("%s: no evidence; say what was read, built or run", where)
	}
	if len(q.Requalify) == 0 {
		p.addf("%s: requalify_on is empty; say what would void this record", where)
	}
	validateQualificationSupplier(p, where, q, suppliers)
	validateQualificationRole(p, where, q)
	validateQualificationPrice(p, where, q)
}

func validateQualificationSupplier(p *problems, where string, q *Qualification, suppliers map[string]*Supplier) {
	switch {
	case q.Supplier != "" && suppliers[q.Supplier] == nil:
		p.addf("%s: supplier %q is not in %s", where, q.Supplier, SuppliersFile)
	case q.Supplier == "" && strings.TrimSpace(q.SupplierName) == "":
		p.addf("%s: name the supplier (supplier, or supplier_name for one not used yet)", where)
	}
}

// validateQualificationRole splits the vocabulary: an incumbent is kept or
// changed and its legal standing is its use record; a candidate is pursued
// or dropped and carries this review's legal reading.
func validateQualificationRole(p *problems, where string, q *Qualification) {
	known := qualDecisions[q.Decision]
	switch q.Role {
	case "incumbent":
		if q.Supplier == "" {
			p.addf("%s: an incumbent is a supplier the product uses; it needs a %s id", where, SuppliersFile)
		}
		if known && !incumbentDecisions[q.Decision] {
			p.addf("%s: decision %s does not apply to an incumbent", where, q.Decision)
		}
		if q.Legal != "" {
			p.addf("%s: an incumbent's legal eligibility is its use record in %s, not a field here", where, SuppliersFile)
		}
	case "candidate":
		p.oneOf(where, "legal", q.Legal, qualLegal)
		if known && !candidateDecisions[q.Decision] {
			p.addf("%s: decision %s does not apply to a candidate", where, q.Decision)
		}
	}
	if (q.Decision == "HOLD" || q.Decision == "REJECT") && len(q.Blockers) == 0 {
		p.addf("%s: decision %s needs its blockers", where, q.Decision)
	}
}

func validateQualificationPrice(p *problems, where string, q *Qualification) {
	if strings.ContainsAny(q.Price, "$€£") && !strings.Contains(q.Price, "http") {
		p.addf("%s: a price needs the page it was published on; an unpublished price is QUOTE_REQUIRED", where)
	}
}

// validateQualificationLadder holds a state to what it claims. Nothing is
// QUALIFIED that was not built, and nothing is BUILT without the digest of
// the thing that was built.
func validateQualificationLadder(p *problems, where string, q *Qualification) {
	rank := qualRank(q.State)
	if rank < 0 {
		return
	}
	if rank >= qualRank("BUILT") && !sha256Digest.MatchString(q.ArtifactDigest) {
		p.addf("%s: state %s claims a built artifact; artifact_digest must be its sha256", where, q.State)
	}
	if rank >= qualRank("TESTED") && strings.TrimSpace(q.Benchmark) == "" {
		p.addf("%s: state %s claims a measured comparison; benchmark must point at it", where, q.State)
	}
	if rank < qualRank("TESTED") {
		for name, v := range q.dimensions() {
			if v == "pass" {
				p.addf("%s: %s is \"pass\" in state %s; nothing was tested, so it is not-assessed", where, name, q.State)
			}
		}
	}
	if rank >= qualRank("QUALIFIED") {
		for name, v := range q.dimensions() {
			if v != "pass" {
				p.addf("%s: state %s requires every dimension to pass; %s is %q", where, q.State, name, v)
			}
		}
		if len(q.Blockers) > 0 {
			p.addf("%s: state %s contradicts its open blockers", where, q.State)
		}
	}
	if rank >= qualRank("APPROVED_FOR_ADOPTION") && strings.TrimSpace(q.ApprovedBy) == "" {
		p.addf("%s: state %s needs approved_by: the owner's adoption approval", where, q.State)
	}
}

// validateAdoption is where the two registers meet. A replacement is
// recommended only for a candidate that is qualified, and adopted only when
// the supplier use it would create is also legally decided.
func validateAdoption(p *problems, where string, q *Qualification, suppliers map[string]*Supplier) {
	rank := qualRank(q.State)
	if q.Role == "candidate" && q.Decision == "REPLACE_AFTER_APPROVAL" && rank < qualRank("QUALIFIED") {
		p.addf("%s: REPLACE_AFTER_APPROVAL needs state QUALIFIED or later; it is %s. A candidate that only passes CI is QUALIFY_ALTERNATIVE", where, q.State)
	}
	if q.Role != "candidate" || rank < qualRank("APPROVED_FOR_ADOPTION") {
		return
	}
	s := suppliers[q.Supplier]
	if s == nil {
		p.addf("%s: state %s needs the candidate recorded as a supplier with an approved use; engineering qualification does not establish the right to use it", where, q.State)
		return
	}
	if strings.TrimSpace(q.SupplierUse) == "" {
		p.addf("%s: state %s needs supplier_use: the exact component of the %s use in %s that this adoption relies on", where, q.State, q.Supplier, SuppliersFile)
		return
	}
	for i := range s.Uses {
		u := &s.Uses[i]
		if u.Component != q.SupplierUse || u.Channel != q.Channel || u.Mode != q.Mode {
			continue
		}
		if u.Approval == "approved" || u.Approval == "not-applicable" {
			return
		}
	}
	p.addf("%s: state %s needs the %s/%s use %q of %s approved in %s; another approved use of the same supplier does not count, and legal eligibility and engineering qualification are separate requirements",
		where, q.State, q.Channel, q.Mode, q.SupplierUse, q.Supplier, SuppliersFile)
}

// UnreviewedSuppliers lists the suppliers with no qualification record, so
// that "not reviewed" is visible and never read as "kept".
func UnreviewedSuppliers(r *Registry) []string {
	seen := map[string]bool{}
	for i := range r.Qualifications.Records {
		seen[r.Qualifications.Records[i].Supplier] = true
	}
	var out []string
	for i := range r.Suppliers.Suppliers {
		if id := r.Suppliers.Suppliers[i].ID; !seen[id] {
			out = append(out, id)
		}
	}
	return out
}

func (q *Qualification) String() string {
	return fmt.Sprintf("%s %s [%s, %s]", q.ID, q.Component, q.Decision, q.State)
}
