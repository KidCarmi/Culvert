package compliance

import (
	"fmt"
	"sort"
	"strings"
)

// AuditFile maps the preliminary legal audit's findings onto this register.
const AuditFile = "audit-map.yaml"

// OriginalAuditFindings is how many findings the preliminary audit made
// (R01..R24). It lives in code so the map cannot be shortened in the registry
// to make an original finding disappear.
const OriginalAuditFindings = 24

// AuditMap is compliance/audit-map.yaml.
type AuditMap struct {
	Version int         `yaml:"version"`
	Source  AuditSource `yaml:"source"`
	// Originals has exactly one entry per original finding.
	Originals []Original `yaml:"originals"`
}

// AuditSource identifies the audit and the revisions it read.
type AuditSource struct {
	Report   string `yaml:"report"`
	Evidence string `yaml:"evidence"`
	Dated    string `yaml:"dated"`
	// Baseline names the exact revisions the audit read, so a disagreement
	// can be told apart from a tree that moved.
	Baseline []string `yaml:"baseline"`
	Limits   string   `yaml:"limits"`
}

// Original is one finding of the preliminary audit.
type Original struct {
	// Ref is R01..R24, the audit's own order.
	Ref      string `yaml:"ref"`
	Priority string `yaml:"priority"`
	Title    string `yaml:"title"`
	// Findings are the register entries that carry this original. One original
	// may map to several entries and several originals to one entry.
	Findings []string `yaml:"findings"`
	// Assessment is this review's position on the original conclusion.
	Assessment string `yaml:"assessment"`
	// Note says what was agreed, extended or challenged, and on what evidence.
	Note string `yaml:"note"`
}

// auditAssessments is the closed vocabulary of Original.Assessment:
//
//	agreed            the independent review reached the same conclusion
//	agreed-extended   same conclusion, with exposure the audit did not see
//	agreed-narrowed   the conclusion holds for less than the audit feared
//	challenged        the evidence contradicts part of the original conclusion
//	outside-code      a legal or commercial question the tree cannot settle;
//	                  the register records the facts the tree does show
var auditAssessments = set("agreed", "agreed-extended", "agreed-narrowed", "challenged", "outside-code")

var auditPriorities = set("P0", "P1", "P2")

// originalRef is the canonical identifier of the n-th original finding.
func originalRef(n int) string { return fmt.Sprintf("R%02d", n) }

// findingRefs splits a finding's original_ref into its identifiers. "none"
// marks a finding the audit did not make.
func findingRefs(s string) []string {
	if strings.TrimSpace(s) == "none" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// validateAudit holds the map to the audit: every original is present exactly
// once, every one is carried by at least one register entry, and the two
// files agree about which entry carries which original.
func validateAudit(p *problems, r *Registry) {
	a := &r.Audit
	if a.Version != 1 {
		p.addf("audit-map: version %d is not supported", a.Version)
	}
	p.require("audit-map: source", map[string]string{
		"report": a.Source.Report, "evidence": a.Source.Evidence, "dated": a.Source.Dated, "limits": a.Source.Limits,
	})
	if len(a.Source.Baseline) == 0 {
		p.addf("audit-map: source.baseline must name the revisions the audit read")
	}
	findings := map[string]*Finding{}
	for i := range r.Findings.Findings {
		findings[r.Findings.Findings[i].ID] = &r.Findings.Findings[i]
	}
	carried := map[string]map[string]bool{} // original ref -> finding ids, per the map
	for i := range a.Originals {
		o := &a.Originals[i]
		where := "audit-map: " + o.Ref
		if want := originalRef(i + 1); o.Ref != want {
			p.addf("%s: entry %d must be %s; the map lists every original once, in the audit's order", where, i+1, want)
		}
		p.require(where, map[string]string{"title": o.Title, "note": o.Note})
		p.oneOf(where, "priority", o.Priority, auditPriorities)
		p.oneOf(where, "assessment", o.Assessment, auditAssessments)
		if len(o.Findings) == 0 {
			p.addf("%s: no register entry carries it; an original finding may not be left uncovered", where)
		}
		carried[o.Ref] = map[string]bool{}
		for _, id := range o.Findings {
			if findings[id] == nil {
				p.addf("%s: finding %q is not in %s", where, id, FindingsFile)
				continue
			}
			carried[o.Ref][id] = true
		}
	}
	if len(a.Originals) != OriginalAuditFindings {
		p.addf("audit-map: %d originals are mapped; the audit made %d", len(a.Originals), OriginalAuditFindings)
	}
	validateFindingRefs(p, r, carried)
}

// validateFindingRefs checks the reverse direction: a finding's original_ref
// names exactly the originals the map assigns to it.
func validateFindingRefs(p *problems, r *Registry, carried map[string]map[string]bool) {
	for i := range r.Findings.Findings {
		f := &r.Findings.Findings[i]
		where := "findings: " + f.ID
		named := map[string]bool{}
		for _, ref := range findingRefs(f.OriginalRef) {
			named[ref] = true
			if carried[ref] == nil {
				p.addf("%s: original_ref %q is not an original finding in %s", where, ref, AuditFile)
			} else if !carried[ref][f.ID] {
				p.addf("%s: original_ref names %s, but %s does not list %s under it", where, ref, AuditFile, f.ID)
			}
		}
		refs := make([]string, 0, len(carried))
		for ref := range carried {
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs {
			if carried[ref][f.ID] && !named[ref] {
				p.addf("%s: %s lists it under %s, but its original_ref is %q", where, AuditFile, ref, f.OriginalRef)
			}
		}
	}
}
