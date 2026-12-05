package main

// Cross-surface inputs: frontend bindings (TS compiler extractor) and OpenAPI
// capability annotations. Both are READ as data from the head tree.

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

type feRow struct{ kind, pos, method, path, detail string }

type frontend struct {
	calls    []feRow
	bindings map[string][]string // capability id → positions
	dynamic  []string
	tests    map[string]string // "file\x00title" → runs|skippable
	bypass   []string
}

func loadFrontend(file string) (*frontend, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fe := &frontend{bindings: map[string][]string{}, tests: map[string]string{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		for len(c) < 5 {
			c = append(c, "")
		}
		r := feRow{c[0], c[1], c[2], c[3], c[4]}
		switch r.kind {
		case "api":
			fe.calls = append(fe.calls, r)
		case "binding":
			if r.path == "DYNAMIC" {
				fe.dynamic = append(fe.dynamic, r.pos)
			} else {
				fe.bindings[r.path] = append(fe.bindings[r.path], r.pos)
			}
		case "test":
			fe.tests["frontend/"+r.pos+"\x00"+r.path] = r.method
		case "bypass":
			fe.bypass = append(fe.bypass, r.pos)
		}
	}
	return fe, sc.Err()
}

// checkFrontend: every GUI API call must reach a registered route (a
// disconnected control fails), every binding must name a capability whose
// class allows a GUI, and no control may bypass the gated client.
func checkFrontend(fe *frontend, head *Manifest, decls []Decl) []string {
	var p []string
	routes := map[string]bool{} // "METHOD path"
	prefixes := []string{}      // subtree routes ending in '/'
	for _, d := range decls {
		if d.Kind == "route" && d.Component == "proxy" && d.Detail == "uiRoutes" {
			routes[d.Key] = true
			m, path, _ := strings.Cut(d.Key, " ")
			routes["*"+" "+path] = true
			if m == "*" {
				routes["ANY "+path] = true
			}
			// A subtree route serves its own prefix only. The SPA shell "/"
			// (any method) would otherwise prefix-match every API call and
			// hide a disconnected control (found by negative control NC05a).
			if strings.HasSuffix(path, "/") && path != "/" {
				prefixes = append(prefixes, m+" "+path)
			}
		}
	}
	match := func(method, path string) bool {
		if path == "DYNAMIC" {
			return true // claimed by site in a full implementation; see limitations
		}
		base, _, _ := strings.Cut(path, "?")
		if strings.Contains(base, "{…}") {
			base = base[:strings.Index(base, "{…}")]
			for _, pr := range prefixes {
				m, pp, _ := strings.Cut(pr, " ")
				if strings.HasPrefix(base, pp) && (m == method || m == "*" || method == "DYNAMIC") {
					return true
				}
			}
			for k := range routes {
				_, pp, _ := strings.Cut(k, " ")
				if strings.HasPrefix(pp, base) {
					return true
				}
			}
			return false
		}
		if method == "DYNAMIC" {
			return routes["* "+base]
		}
		if routes[method+" "+base] || routes["ANY "+base] {
			return true
		}
		for _, pr := range prefixes {
			m, pp, _ := strings.Cut(pr, " ")
			if strings.HasPrefix(base, pp) && (m == method || m == "*") {
				return true
			}
		}
		return false
	}
	for _, c := range fe.calls {
		if !match(c.method, c.path) {
			p = append(p, fmt.Sprintf("frontend %s calls %s %s, which is not a registered admin route (disconnected control)", c.pos, c.method, c.path))
		}
	}
	for _, b := range fe.bypass {
		p = append(p, "frontend "+b+": direct fetch() bypasses the gated API client")
	}
	for _, d := range fe.dynamic {
		p = append(p, "frontend "+d+": data-capability is not a string literal")
	}
	byID := map[string]*Capability{}
	for i := range head.Capabilities {
		byID[head.Capabilities[i].ID] = &head.Capabilities[i]
	}
	for id, pos := range fe.bindings {
		c := byID[id]
		switch {
		case c == nil:
			p = append(p, fmt.Sprintf("frontend %s binds unknown capability %q", strings.Join(pos, ","), id))
		case contains(classes[c.Class].forbiddenSurfaces, "gui"):
			p = append(p, fmt.Sprintf("frontend %s exposes %s capability %s in the GUI (forbidden)", strings.Join(pos, ","), c.Class, id))
		}
	}
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		if g := c.Surfaces["gui"]; g != "" {
			if g != c.ID {
				p = append(p, c.ID+": gui surface must be the capability id (data-capability binding)")
			} else if len(fe.bindings[c.ID]) == 0 {
				p = append(p, c.ID+": gui surface declared but no control carries data-capability=\""+c.ID+"\"")
			}
		}
	}
	return p
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// checkOpenAPI walks the spec for x-culvert-capability annotations.
func checkOpenAPI(tree fs.FS, specPath string, head *Manifest) []string {
	b, err := fs.ReadFile(tree, specPath)
	if err != nil {
		return []string{"openapi spec unreadable: " + err.Error()}
	}
	var doc any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return []string{"openapi spec does not parse: " + err.Error()}
	}
	byID := map[string]*Capability{}
	for i := range head.Capabilities {
		byID[head.Capabilities[i].ID] = &head.Capabilities[i]
	}
	annotated := map[string]bool{}
	var p []string
	// A component reached through $ref from a response IS in that response
	// (ASTRA round 1): follow local references, keeping the response context,
	// with a stack guard against reference cycles.
	resolve := func(ref string) any {
		if !strings.HasPrefix(ref, "#/") {
			return nil
		}
		var cur any = doc
		for _, part := range strings.Split(ref[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			switch c := cur.(type) {
			case map[string]any:
				cur = c[part]
			case []any: // numeric JSON-pointer segment (ASTRA round 2)
				i, err := strconv.Atoi(part)
				if err != nil || i < 0 || i >= len(c) {
					return nil
				}
				cur = c[i]
			default:
				return nil
			}
		}
		return cur
	}
	onStack := map[string]bool{}
	var walk func(v any, trail string, inResp bool)
	walk = func(v any, trail string, inResp bool) {
		switch x := v.(type) {
		case map[string]any:
			if ref, ok := x["$ref"].(string); ok && inResp {
				target := resolve(ref)
				if target == nil {
					// Fail closed: a response reference the gate cannot
					// follow could hide anything (ASTRA round 2).
					p = append(p, fmt.Sprintf("openapi %s: response $ref %q cannot be resolved", trail, ref))
				}
				if target != nil && !onStack[ref] {
					onStack[ref] = true
					walk(target, trail+"->"+ref, true)
					delete(onStack, ref)
				}
			}
			if id, ok := x["x-culvert-capability"].(string); ok {
				annotated[id] = true
				c := byID[id]
				wo, _ := x["writeOnly"].(bool)
				switch {
				case c == nil:
					p = append(p, fmt.Sprintf("openapi %s: x-culvert-capability %q names no capability", trail, id))
				case c.Class == "internal_invariant" || c.Class == "break_glass":
					p = append(p, fmt.Sprintf("openapi %s: %s capability %s is exposed in the API schema", trail, c.Class, id))
				case c.Class == "secret" && !wo:
					p = append(p, fmt.Sprintf("openapi %s: secret %s is not writeOnly (it would be returned in responses)", trail, id))
				case c.Class == "secret" && inResp:
					p = append(p, fmt.Sprintf("openapi %s: secret %s appears in a response schema", trail, id))
				}
			}
			for k, vv := range x {
				walk(vv, trail+"/"+k, inResp || k == "responses")
			}
		case []any:
			for i, vv := range x {
				walk(vv, fmt.Sprintf("%s/%d", trail, i), inResp)
			}
		}
	}
	walk(doc, "", false)
	sort.Strings(p)
	p = uniqStrings(p)
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		if (c.Class == "customer_managed" || c.Class == "advanced_admin") && c.Surfaces["api_write"] != "" && !annotated[c.ID] {
			p = append(p, c.ID+": api_write declared but no OpenAPI property carries x-culvert-capability: "+c.ID)
		}
	}
	return p
}

func uniqStrings(xs []string) []string {
	var out []string
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}
