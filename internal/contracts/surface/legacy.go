package surface

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The legacy GUI channel (design §16.7): the API calls, request-body keys
// and data-capability bindings of the legacy admin console, read by
// frontend/legacy.js from LegacyGUIPath and checked here against the
// registered routes and what their handlers decode (discover_routebody.go).
//
// What it reports:
//
//   - a call to a path no uiRoutes row serves (a disconnected control, such
//     as the CDR Audit tab's former GET /api/requests), a body key the handler
//     does not decode (accepted-but-ignored input, RC4), and a raw transport
//     outside the page's api()/apiFetch() helpers. Each is a finding with a
//     stable identity, "legacy-gui:<component>:route:<METHOD> <path>",
//     "…:field:<METHOD> <route>:<key>" or "…:bypass:<function>", which must
//     be fixed or listed as an inventory expansion (expansions.go) by the
//     pull request that adds this channel; a capability or an exemption can
//     never claim one. A later finding the base channel already sees must be
//     fixed.
//   - always problems, never expandable: a call the extractor cannot see (a
//     helper or transport used as a value, code built from strings), a page
//     it cannot read with certainty (a script that does not parse, an
//     external or unknown script), an extract that does not come from the
//     head's page (its SHA-256 differs), an extract with no legacy rows or no
//     call while the head has the page, and the page missing while the base
//     has it.
//   - notes: each call whose path is DYNAMIC (matched by site, like the
//     React channel), bounded exclusions, and the counts.
//
// Bounds: a value-dependent defect is invisible to key parity (the IP-filter
// "Off" radio posts ipFilterMode:"", a key the handler decodes; the handler
// once read "" as "unchanged", a behavioural finding, not a static one); a
// template path ("/api/x/{…}") is matched by its literal head; a DYNAMIC path
// or body is not compared.

// LegacyGUIPath is the page the legacy GUI channel reads, at a fixed path.
const LegacyGUIPath = "static/index.html"

// KindLegacyGUI is the kind of a legacy GUI finding's identity. Findings are
// not declarations a capability classifies; the kind exists so a finding can
// be an inventory expansion.
const KindLegacyGUI = "legacy-gui"

// LegacyGUI is the legacy part of the frontend extract.
type LegacyGUI struct {
	SHA256 string // of the page the extractor read; "" without a source row
	Units  int    // inline script blocks and handlers parsed
	Calls  []LegacyCall
	Bypass []LegacyBypass
	Hidden []string // "pos: reason"
	Issues []string // "pos: reason"
	Notes  []string // "pos: text"
}

// LegacyCall is one legacy API call.
type LegacyCall struct {
	Pos, Method, Path, Via string
	// Fields is the body's literal top-level keys; a DYNAMIC member means
	// more keys than these. BodyKind is "" (keys), "none", "DYNAMIC", "FORM"
	// or "RAW".
	Fields   []string
	BodyKind string
}

// LegacyBypass is one raw transport call outside the page's helpers.
type LegacyBypass struct {
	Pos, Transport, Func string
}

func (fe *Frontend) legacy() *LegacyGUI {
	if fe.Legacy == nil {
		fe.Legacy = &LegacyGUI{}
	}
	return fe.Legacy
}

// legacyRow reads one legacy-* row: kind, pos, a, b, detail, extra.
func (fe *Frontend) legacyRow(c []string) error {
	lg := fe.legacy()
	switch c[0] {
	case "legacy-source":
		if lg.SHA256 != "" {
			return errors.New("more than one legacy-source row")
		}
		n, err := strconv.Atoi(c[4])
		if err != nil || c[3] == "" || c[1] != LegacyGUIPath {
			return fmt.Errorf("malformed legacy-source row for %q", c[1])
		}
		lg.SHA256, lg.Units = c[3], n
	case "legacy-api":
		lg.Calls = append(lg.Calls, legacyCall(c))
	case "legacy-bypass":
		lg.Bypass = append(lg.Bypass, LegacyBypass{Pos: c[1], Transport: c[2], Func: c[4]})
	case "legacy-hidden":
		lg.Hidden = append(lg.Hidden, c[1]+": "+c[4])
	case "legacy-issue":
		lg.Issues = append(lg.Issues, c[1]+": "+c[4])
	case "legacy-note":
		lg.Notes = append(lg.Notes, c[1]+": "+c[4])
	case "legacy-binding":
		if c[3] == feDynamic {
			fe.Dynamic = append(fe.Dynamic, c[1])
		} else {
			fe.Bindings[c[3]] = append(fe.Bindings[c[3]], c[1])
		}
	default:
		return fmt.Errorf("unknown row kind %q", c[0])
	}
	return nil
}

func legacyCall(c []string) LegacyCall {
	lc := LegacyCall{Pos: c[1], Method: c[2], Path: c[3], Via: c[4]}
	switch c[5] {
	case "":
		lc.BodyKind = "none"
	case feDynamic, "FORM", "RAW":
		lc.BodyKind = c[5]
	default:
		lc.Fields = strings.Split(c[5], ",")
	}
	return lc
}

// LegacyInput is what the legacy check reads besides the extract.
type LegacyInput struct {
	Repo        string // the head tree
	BaseHasPage bool   // the base revision has LegacyGUIPath
	Component   string
	Decls       []Decl
	Bodies      map[string]*RouteBody
}

// LegacyResult is the legacy check's outcome.
type LegacyResult struct {
	// Findings are the expandable findings, as declarations of
	// KindLegacyGUI; Problems are never expandable.
	Findings []Decl
	Problems []string
	Notes    []string
	// Summary is the counts line of the report; "" when the channel had
	// nothing to read.
	Summary string
}

// legacyCounts are the report's counts.
type legacyCounts struct {
	calls, resolved, dynamic, template, unregistered, bypass, keys, keysUnread, bodiesUnchecked int
}

// CheckLegacy checks the legacy GUI part of the extract.
func CheckLegacy(fe *Frontend, in LegacyInput) LegacyResult {
	var r LegacyResult
	if fe == nil {
		// No extract (report-only, a missing input noted elsewhere): only the
		// page's removal is checked.
		if _, err := pageSHA256(in.Repo); errors.Is(err, fs.ErrNotExist) && in.BaseHasPage {
			r.Problems = append(r.Problems, LegacyGUIPath+" is missing but the base has it: the legacy GUI channel reads it at this fixed path, so removing or renaming it needs a governed change to the channel")
		}
		return r
	}
	lg := fe.Legacy
	if !legacyPresent(&r, lg, in) {
		return r
	}
	for _, s := range lg.Issues {
		r.Problems = append(r.Problems, "legacy GUI "+s+" (the page cannot be read with certainty)")
	}
	for _, s := range lg.Hidden {
		r.Problems = append(r.Problems, "legacy GUI "+s+" (a call the extractor cannot see)")
	}
	for _, s := range lg.Notes {
		r.Notes = append(r.Notes, "legacy GUI "+s)
	}
	findings := map[string]*Decl{}
	add := func(key, pos, detail string) {
		id := KindLegacyGUI + ":" + in.Component + ":" + key
		if d, ok := findings[id]; ok {
			d.Pos = mergePositions(d.Pos, pos)
			return
		}
		findings[id] = &Decl{Kind: KindLegacyGUI, Component: in.Component, Key: key, Pos: pos, Detail: detail}
	}
	var n legacyCounts
	m := newRouteMatcher(in.Decls, in.Component)
	for i := range lg.Calls {
		legacyCallFindings(&r, &n, m, &lg.Calls[i], in, add)
	}
	funcs := map[string]bool{}
	for _, b := range lg.Bypass {
		add("bypass:"+b.Func, b.Pos, "raw "+b.Transport+" outside the api()/apiFetch() helpers")
		funcs[b.Func] = true
	}
	n.bypass = len(lg.Bypass)
	if len(lg.Calls) == 0 && len(lg.Issues) == 0 {
		r.Problems = append(r.Problems, "legacy GUI "+LegacyGUIPath+": the extract has no API call: an empty channel is not coverage")
	}
	for _, id := range sortedMapKeys(findings) {
		r.Findings = append(r.Findings, *findings[id])
	}
	r.Summary = fmt.Sprintf("legacy GUI (%s, %d inline scripts): %d calls: %d resolved to a registered route (%d by a template head), %d DYNAMIC (matched by site), %d to an unregistered route; "+
		"%d raw-transport sites in %d functions; body keys: %d compared, %d not decoded by the handler, %d calls with a body not compared; findings: %d",
		LegacyGUIPath, lg.Units, n.calls, n.resolved, n.template, n.dynamic, n.unregistered, n.bypass, len(funcs), n.keys, n.keysUnread, n.bodiesUnchecked, len(r.Findings))
	return r
}

// legacyPresent binds the extract to the head's page; it reports whether
// the calls should be checked.
func legacyPresent(r *LegacyResult, lg *LegacyGUI, in LegacyInput) bool {
	sum, err := pageSHA256(in.Repo)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if in.BaseHasPage {
			r.Problems = append(r.Problems, LegacyGUIPath+" is missing but the base has it: the legacy GUI channel reads it at this fixed path, so removing or renaming it needs a governed change to the channel")
		}
		if lg != nil && len(lg.Issues) == 0 {
			r.Problems = append(r.Problems, "legacy GUI rows in the extract, but the head has no "+LegacyGUIPath)
		}
		if lg != nil {
			for _, s := range lg.Issues {
				r.Problems = append(r.Problems, "legacy GUI "+s)
			}
		}
		return false
	case err != nil:
		r.Problems = append(r.Problems, "legacy GUI: "+err.Error())
		return false
	case lg == nil || lg.SHA256 == "":
		r.Problems = append(r.Problems, "legacy GUI: the frontend extract has no legacy-source row for "+LegacyGUIPath+
			" (the legacy extractor did not run): its calls, body keys and bindings were not checked")
		return false
	case lg.SHA256 != sum:
		r.Problems = append(r.Problems, fmt.Sprintf("legacy GUI: the extract was read from a different %s (sha256 %s; the head has %s)", LegacyGUIPath, lg.SHA256, sum))
		return false
	}
	return true
}

// pageSHA256 hashes the head's page; a symlink or non-regular file there is
// an error, as it is for the extractor.
func pageSHA256(repo string) (string, error) {
	name := filepath.Join(repo, filepath.FromSlash(LegacyGUIPath))
	fi, err := os.Lstat(name)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", LegacyGUIPath)
	}
	b, err := os.ReadFile(name) // #nosec G304 -- fixed repository-relative path
	if err != nil {
		return "", fmt.Errorf("read %s: %w", LegacyGUIPath, err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// legacyCallFindings resolves one call's route and compares its body keys.
func legacyCallFindings(r *LegacyResult, n *legacyCounts, m *routeMatcher, c *LegacyCall, in LegacyInput, add func(key, pos, detail string)) {
	n.calls++
	if c.Path == feDynamic {
		n.dynamic++
		r.Notes = append(r.Notes, fmt.Sprintf("legacy GUI %s: %s DYNAMIC path via %s (matched by site, not by route)", c.Pos, c.Method, c.Via))
		return
	}
	base, _, _ := strings.Cut(c.Path, "?")
	if !m.match(c.Method, c.Path) {
		n.unregistered++
		add("route:"+c.Method+" "+base, c.Pos, "via "+c.Via+": no uiRoutes row serves it (disconnected control)")
		return
	}
	if strings.Contains(base, "{…}") {
		if !m.templateReaches(c.Method, base) {
			n.dynamic++
			r.Notes = append(r.Notes, fmt.Sprintf("legacy GUI %s: %s %s via %s: the template's literal head names no route (matched by site, not by route)", c.Pos, c.Method, c.Path, c.Via))
			return
		}
		n.template++
	}
	n.resolved++
	if len(c.Fields) == 0 {
		if c.BodyKind != "none" {
			n.bodiesUnchecked++
		}
		return
	}
	route, ok := m.resolve(c.Method, base)
	rb := in.Bodies[in.Component+":"+route]
	if !ok || rb == nil || rb.Opaque != "" {
		n.bodiesUnchecked++
		return
	}
	for _, f := range c.Fields {
		if f == feDynamic {
			continue
		}
		n.keys++
		if !rb.Fields[strings.ToLower(f)] {
			n.keysUnread++
			add("field:"+c.Method+" "+route+":"+f, c.Pos, "handler "+rb.Handler+" does not decode it ("+keyList(rb)+")")
		}
	}
}

func keyList(rb *RouteBody) string {
	if rb.Decodes == 0 {
		return "it decodes no JSON body"
	}
	ks := sortedMapKeys(rb.Fields)
	sort.Strings(ks)
	return "it decodes " + strings.Join(ks, ",")
}

// templateReaches reports whether a template call names a route, which is
// stricter than the frontend matcher's head-prefix rule: a subtree route
// serves the literal head, a route is exactly the head (the template only
// adds a query or a suffix), or a route pattern has a wildcard where the
// template has a value. A head that is only a prefix of route paths
// ("/api/" + name) names none, so the call is reported like a DYNAMIC path
// rather than counted as resolved.
func (m *routeMatcher) templateReaches(method, base string) bool {
	head, _, _ := strings.Cut(base, "{…}")
	if m.prefixMatch(method, head) {
		return true
	}
	want := wildcardPattern.ReplaceAllString(base, "{}")
	for k := range m.routes {
		km, kp, _ := strings.Cut(k, " ")
		if km != method && km != "ANY" && (km != "*" || method != feDynamic) {
			continue
		}
		if kp == head || wildcardPattern.ReplaceAllString(kp, "{}") == want {
			return true
		}
	}
	return false
}

var wildcardPattern = regexp.MustCompile(`\{[^}/]*\}`)

// resolve returns the uiRoutes path a literal or template call reaches: the
// exact row, else the longest subtree row serving it.
func (m *routeMatcher) resolve(method, base string) (string, bool) {
	if i := strings.Index(base, "{…}"); i >= 0 {
		base = base[:i]
	} else if m.routes[method+" "+base] || m.routes["ANY "+base] || m.routes["* "+base] {
		return base, true
	}
	best := ""
	for _, pr := range m.prefixes {
		pm, pp, _ := strings.Cut(pr, " ")
		if strings.HasPrefix(base, pp) && (pm == method || pm == "*" || method == feDynamic) && len(pp) > len(best) {
			best = pp
		}
	}
	return best, best != ""
}
