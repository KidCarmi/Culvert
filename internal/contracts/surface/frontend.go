package surface

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Frontend is the extract produced by frontend/extract.js (TypeScript
// compiler, run from the BASE branch with TypeScript pinned by the BASE
// lockfile). TSV columns: kind, file:line, method, path-or-value, detail.
type Frontend struct {
	Calls    []FrontendCall
	Bindings map[string][]string // capability id -> positions
	Dynamic  []string            // positions of non-literal data-capability values
	Tests    map[string]string   // frontendTestKey(file, title) -> runs|skippable
	Bypass   []string            // positions (and reason) of raw-transport use
	// Legacy is the legacy GUI channel (frontend/legacy.js, legacy.go); nil
	// when the extract has no legacy row. Its bindings are merged into
	// Bindings and Dynamic: a control of either GUI satisfies a gui surface.
	Legacy *LegacyGUI
}

// empty reports an extract with no rows at all.
func (fe *Frontend) empty() bool {
	return len(fe.Calls) == 0 && len(fe.Bindings) == 0 && len(fe.Dynamic) == 0 && len(fe.Tests) == 0 && len(fe.Bypass) == 0 && fe.Legacy == nil
}

// FrontendCall is one call into the gated API client.
type FrontendCall struct {
	Pos, Method, Path string
}

// The extractor's placeholder for a non-literal value.
const feDynamic = "DYNAMIC"

// LoadFrontend parses an extractor TSV. An unknown row kind is an error: a
// newer extractor must not have its findings silently dropped.
func LoadFrontend(r io.Reader) (*Frontend, error) {
	fe := &Frontend{Bindings: map[string][]string{}, Tests: map[string]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		for len(c) < 6 {
			c = append(c, "")
		}
		if err := fe.row(c); err != nil {
			return nil, fmt.Errorf("surface: frontend extract line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("surface: read frontend extract: %w", err)
	}
	return fe, nil
}

func (fe *Frontend) row(c []string) error {
	switch c[0] {
	case "api":
		fe.Calls = append(fe.Calls, FrontendCall{Pos: c[1], Method: c[2], Path: c[3]})
	case "binding":
		if c[3] == feDynamic {
			fe.Dynamic = append(fe.Dynamic, c[1])
		} else {
			fe.Bindings[c[3]] = append(fe.Bindings[c[3]], c[1])
		}
	case "test":
		fe.Tests[frontendTestKey("frontend/"+c[1], c[3])] = c[2]
	case "bypass":
		fe.Bypass = append(fe.Bypass, c[1]+": "+c[4])
	default:
		if strings.HasPrefix(c[0], "legacy-") {
			return fe.legacyRow(c)
		}
		return fmt.Errorf("unknown row kind %q", c[0])
	}
	return nil
}

// routeMatcher answers whether a GUI call reaches a registered uiRoutes row.
type routeMatcher struct {
	routes   map[string]bool // "METHOD path", "* path", "ANY path"
	prefixes []string        // "METHOD path/" subtree routes
}

func newRouteMatcher(decls []Decl, component string) *routeMatcher {
	m := &routeMatcher{routes: map[string]bool{}}
	for i := range decls {
		d := &decls[i]
		if d.Kind != KindRoute || d.Component != component || d.Detail != detailUIRoutes {
			continue
		}
		m.routes[d.Key] = true
		method, path, _ := strings.Cut(d.Key, " ")
		m.routes["* "+path] = true
		if method == "*" {
			m.routes["ANY "+path] = true
		}
		// A subtree route serves its own prefix only. The SPA shell "/"
		// (any method) would otherwise prefix-match every API call and hide
		// a disconnected control (found by negative control NC05a).
		if strings.HasSuffix(path, "/") && path != "/" {
			m.prefixes = append(m.prefixes, method+" "+path)
		}
	}
	sort.Strings(m.prefixes)
	return m
}

func (m *routeMatcher) prefixMatch(method, path string) bool {
	for _, pr := range m.prefixes {
		pm, pp, _ := strings.Cut(pr, " ")
		if strings.HasPrefix(path, pp) && (pm == method || pm == "*" || method == feDynamic) {
			return true
		}
	}
	return false
}

func (m *routeMatcher) match(method, path string) bool {
	if path == feDynamic {
		return true // a fully dynamic path is matched by site (design §13.2)
	}
	base, _, _ := strings.Cut(path, "?")
	if i := strings.Index(base, "{…}"); i >= 0 {
		// A template path: match its literal head against a subtree route or
		// any route under that head.
		head := base[:i]
		if m.prefixMatch(method, head) {
			return true
		}
		for k := range m.routes {
			if _, pp, _ := strings.Cut(k, " "); strings.HasPrefix(pp, head) {
				return true
			}
		}
		return false
	}
	if method == feDynamic {
		return m.routes["* "+base]
	}
	return m.routes[method+" "+base] || m.routes["ANY "+base] || m.prefixMatch(method, base)
}

// CheckFrontend checks the frontend extract: every GUI API call must reach a registered route (a
// disconnected control fails), no control may bypass the gated client, every
// binding must be a literal naming a capability whose class allows a GUI, and
// every declared gui surface must have a bound control.
func CheckFrontend(fe *Frontend, head *Manifest, decls []Decl, component string) []string {
	var p []string
	m := newRouteMatcher(decls, component)
	for _, c := range fe.Calls {
		if !m.match(c.Method, c.Path) {
			p = append(p, fmt.Sprintf("frontend %s calls %s %s, which is not a registered admin route (disconnected control)", c.Pos, c.Method, c.Path))
		}
	}
	for _, b := range fe.Bypass {
		p = append(p, "frontend "+b+": bypasses the gated API client")
	}
	for _, d := range fe.Dynamic {
		p = append(p, "frontend "+d+": data-capability is not a string literal")
	}
	byID := head.capabilityByID()
	for _, id := range sortedMapKeys(fe.Bindings) {
		pos := strings.Join(fe.Bindings[id], ",")
		c := byID[id]
		switch {
		case c == nil:
			p = append(p, fmt.Sprintf("frontend %s binds unknown capability %q", pos, id))
		case contains(classRules[c.Class].forbiddenSurfaces, SurfaceGUI):
			p = append(p, fmt.Sprintf("frontend %s exposes %s capability %s in the GUI (forbidden)", pos, c.Class, id))
		}
	}
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		g := c.Surfaces[SurfaceGUI]
		switch {
		case g == "":
		case g != c.ID:
			p = append(p, c.ID+": gui surface must be the capability id (data-capability binding)")
		case len(fe.Bindings[c.ID]) == 0:
			p = append(p, c.ID+": gui surface declared but no control carries data-capability=\""+c.ID+"\"")
		}
	}
	return uniqSorted(p)
}
