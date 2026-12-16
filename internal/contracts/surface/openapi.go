package surface

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

// AnnotationKey marks an OpenAPI property that carries a capability's value.
const AnnotationKey = "x-culvert-capability"

// openAPIWalk checks x-culvert-capability annotations over a parsed spec.
type openAPIWalk struct {
	doc       any
	byID      map[string]*Capability
	annotated map[string]bool
	onStack   map[string]bool
	problems  []string
}

// CheckOpenAPI validates the capability annotations of an OpenAPI document:
// an internal_invariant or break_glass capability is never annotated; a
// secret is writeOnly and never reachable from a response, following local
// $ref pointers (including array segments, ASTRA round 2) and failing closed
// on a response reference it cannot resolve; a managed capability with an
// api_write surface is annotated at least once.
func CheckOpenAPI(spec []byte, head *Manifest) []string {
	var doc any
	if err := yaml.Unmarshal(spec, &doc); err != nil {
		return []string{"openapi spec does not parse: " + err.Error()}
	}
	w := &openAPIWalk{doc: doc, byID: head.capabilityByID(), annotated: map[string]bool{}, onStack: map[string]bool{}}
	w.walk(doc, "", false)
	p := uniqSorted(w.problems)
	for i := range head.Capabilities {
		c := &head.Capabilities[i]
		if isManaged(c.Class) && c.Surfaces[SurfaceAPIWrite] != "" && !w.annotated[c.ID] {
			p = append(p, c.ID+": api_write declared but no OpenAPI property carries "+AnnotationKey+": "+c.ID)
		}
	}
	return p
}

// resolve follows a local JSON pointer ("#/a/b/0"), or returns nil.
func (w *openAPIWalk) resolve(ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	cur := w.doc
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			cur = c[part]
		case []any:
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

func (w *openAPIWalk) walk(v any, trail string, inResp bool) {
	switch x := v.(type) {
	case map[string]any:
		w.object(x, trail, inResp)
	case []any:
		for i, vv := range x {
			w.walk(vv, fmt.Sprintf("%s/%d", trail, i), inResp)
		}
	}
}

func (w *openAPIWalk) object(x map[string]any, trail string, inResp bool) {
	if ref, ok := x["$ref"].(string); ok && inResp {
		w.followRef(ref, trail)
	}
	if id, ok := x[AnnotationKey].(string); ok {
		w.annotation(id, x, trail, inResp)
	}
	for _, k := range sortedMapKeys(x) {
		w.walk(x[k], trail+"/"+k, inResp || k == "responses")
	}
}

// followRef: a component reached through $ref from a response IS in that
// response (ASTRA round 1); a cycle guard keeps the walk finite.
func (w *openAPIWalk) followRef(ref, trail string) {
	target := w.resolve(ref)
	if target == nil {
		// Fail closed: a response reference the gate cannot follow could
		// hide anything (ASTRA round 2).
		w.problems = append(w.problems, fmt.Sprintf("openapi %s: response $ref %q cannot be resolved", trail, ref))
		return
	}
	if w.onStack[ref] {
		return
	}
	w.onStack[ref] = true
	w.walk(target, trail+"->"+ref, true)
	delete(w.onStack, ref)
}

func (w *openAPIWalk) annotation(id string, x map[string]any, trail string, inResp bool) {
	w.annotated[id] = true
	c := w.byID[id]
	writeOnly, _ := x["writeOnly"].(bool)
	switch {
	case c == nil:
		w.problems = append(w.problems, fmt.Sprintf("openapi %s: %s %q names no capability", trail, AnnotationKey, id))
	case c.Class == ClassInternalInvariant || c.Class == ClassBreakGlass:
		w.problems = append(w.problems, fmt.Sprintf("openapi %s: %s capability %s is exposed in the API schema", trail, c.Class, id))
	case c.Class == ClassSecret && !writeOnly:
		w.problems = append(w.problems, fmt.Sprintf("openapi %s: secret %s is not writeOnly (it would be returned in responses)", trail, id))
	case c.Class == ClassSecret && inResp:
		w.problems = append(w.problems, fmt.Sprintf("openapi %s: secret %s appears in a response schema", trail, id))
	}
}
