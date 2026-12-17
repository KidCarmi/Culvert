package surface

import (
	"strings"
	"testing"
)

// routeBodyFixture is a miniature product whose uiRoutes handlers decode
// their bodies in each way discover_routebody.go models, and in ways it
// must refuse to read (opaque) rather than report keys it did not see.
const routeBodyFixture = `package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
)

type uiRouteMethod struct{ Method string }

type uiRouteMetadata struct {
	Path    string
	Handler string
	Methods []uiRouteMethod
}

var uiRoutes = []uiRouteMetadata{
	{Path: "/api/wrapped", Handler: "apiWrapped", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/direct", Handler: "apiDirect", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/held", Handler: "apiHeld", Methods: []uiRouteMethod{{Method: "PUT"}}},
	{Path: "/api/map", Handler: "apiMap", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/relay", Handler: "apiRelay", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/proxied", Handler: "apiProxied", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/form", Handler: "apiForm", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/ignores", Handler: "apiIgnores", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/custom", Handler: "apiCustom", Methods: []uiRouteMethod{{Method: "POST"}}},
	{Path: "/api/missing", Handler: "notAFunction", Methods: []uiRouteMethod{{Method: "POST"}}},
}

func routePaths() []string {
	out := make([]string, 0, len(uiRoutes))
	for i := range uiRoutes {
		out = append(out, uiRoutes[i].Path)
	}
	return out
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type Inner struct {
	Nested string ` + "`json:\"nested\"`" + `
}

type wrappedBody struct {
	Inner
	Mode    string ` + "`json:\"ipFilterMode\"`" + `
	Plain   int
	Skipped string ` + "`json:\"-\"`" + `
	hidden  string
}

func apiWrapped(w http.ResponseWriter, r *http.Request) {
	var b wrappedBody
	if decodeJSON(r, &b) != nil {
		return
	}
	_ = b.hidden
}

func apiDirect(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var b struct {
		Name string ` + "`json:\"name,omitempty\"`" + `
	}
	_ = json.Unmarshal(raw, &b)
}

type attempt struct {
	r   *http.Request
	req struct {
		Revision int ` + "`json:\"expected_revision\"`" + `
	}
}

func (a *attempt) decode() { _ = json.NewDecoder(a.r.Body).Decode(&a.req) }

func apiHeld(w http.ResponseWriter, r *http.Request) {
	a := &attempt{r: r}
	a.decode()
}

func apiMap(w http.ResponseWriter, r *http.Request) {
	var m map[string]any
	_ = decodeJSON(r, &m)
}

func apiRelay(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://127.0.0.1:1/x", r.Body)
	_ = req
}

func apiProxied(w http.ResponseWriter, r *http.Request) {
	(&httputil.ReverseProxy{}).ServeHTTP(w, r)
}

func apiForm(w http.ResponseWriter, r *http.Request) { _ = r.FormValue("x") }

func apiIgnores(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }

type custom struct{ A string }

func (c *custom) UnmarshalJSON([]byte) error { return nil }

func apiCustom(w http.ResponseWriter, r *http.Request) {
	var c custom
	_ = decodeJSON(r, &c)
}

var notAFunction = apiIgnores

func main() {
	mux := http.NewServeMux()
	for _, p := range routePaths() {
		mux.HandleFunc(p, apiIgnores)
	}
	_ = []any{apiWrapped, apiDirect, apiHeld, apiMap, apiRelay, apiProxied, apiForm, apiCustom, notAFunction}
}
`

// TestRouteBodies_DecodedKeysAndOpaqueReadings pins what discovery reads
// from a handler's body: keys through a decode wrapper (tags, embedded
// structs, untagged names; "-" and unexported fields excluded), through a
// raw read then json.Unmarshal, through a method of a struct holding the
// request, and "decodes no JSON body" only when the body is never touched.
// Every reading it cannot complete is opaque, never an empty key set.
func TestRouteBodies_DecodedKeysAndOpaqueReadings(t *testing.T) {
	dir := fxModule(t, map[string]string{"main.go": routeBodyFixture})
	inv, err := Discover(dir, fxProduct, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *RouteBody {
		rb := inv.RouteBodies["fx:"+path]
		if rb == nil {
			t.Fatalf("no route body for %s (have %v)", path, sortedMapKeys(inv.RouteBodies))
		}
		return rb
	}
	keys := func(path string, want ...string) {
		rb := get(path)
		if rb.Opaque != "" {
			t.Errorf("%s: opaque (%s), want keys %v", path, rb.Opaque, want)
			return
		}
		if got := strings.Join(sortedMapKeys(rb.Fields), ","); got != strings.Join(want, ",") {
			t.Errorf("%s: keys %q, want %q", path, got, strings.Join(want, ","))
		}
	}
	keys("/api/wrapped", "ipfiltermode", "nested", "plain")
	keys("/api/direct", "name")
	keys("/api/held", "expected_revision")
	keys("/api/ignores")
	if rb := get("/api/ignores"); rb.Decodes != 0 {
		t.Errorf("/api/ignores: %d decodes, want 0", rb.Decodes)
	}
	for path, why := range map[string]string{
		"/api/map":     "not a struct",
		"/api/relay":   "reads the request body raw",
		"/api/proxied": "does not analyse",
		"/api/form":    "form body",
		"/api/custom":  "its own UnmarshalJSON",
		"/api/missing": "not a function declaration",
	} {
		if rb := get(path); !strings.Contains(rb.Opaque, why) {
			t.Errorf("%s: opaque %q, want it to say %q", path, rb.Opaque, why)
		}
	}
}

// Every shipped build serves the legacy GUI, so a route body is read in each
// build variant. Bodies the variants agree on merge without an issue and
// read exactly as one variant reads them (each load resolves its own
// handlers, never one an earlier variant's load named); a body that differs
// in one variant is a discovery issue carrying that variant, never a silent
// choice of one key set. Loading linux/amd64 alone is the negative control.
func TestRouteBodies_BuildVariantsAgreeOrFailClosed(t *testing.T) {
	dir := fxModule(t, map[string]string{"main.go": routeBodyFixture})
	one, err := Discover(dir, fxProduct, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	both, err := Discover(dir, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	if len(both.RouteBodies) != len(one.RouteBodies) {
		t.Fatalf("route bodies: %d over two variants, %d over one", len(both.RouteBodies), len(one.RouteBodies))
	}
	for k, rb := range one.RouteBodies {
		if got := both.RouteBodies[k]; got == nil || !sameBody(rb, got) {
			t.Errorf("%s: two-variant reading %+v, one-variant reading %+v", k, got, rb)
		}
	}
	if hasProblem(both.Issues, "differs between build variants") {
		t.Fatalf("agreeing variants reported as different: %v", both.Issues)
	}

	plat := fxModule(t, map[string]string{
		"main.go": `package main

import (
	"encoding/json"
	"net/http"
)

type uiRouteMethod struct{ Method string }

type uiRouteMetadata struct {
	Path    string
	Handler string
	Methods []uiRouteMethod
}

var uiRoutes = []uiRouteMetadata{
	{Path: "/api/plat", Handler: "apiPlat", Methods: []uiRouteMethod{{Method: "POST"}}},
}

func apiPlat(w http.ResponseWriter, r *http.Request) {
	var b platBody
	_ = json.NewDecoder(r.Body).Decode(&b)
}

func main() { _ = uiRoutes; http.HandleFunc("/api/plat", apiPlat) }
`,
		"body_windows.go": "package main\n\ntype platBody struct {\n\tWinOnly string `json:\"win_only\"`\n}\n",
		"body_other.go":   "//go:build !windows\n\npackage main\n\ntype platBody struct {\n\tCommon string `json:\"common\"`\n}\n",
	})
	alone, err := Discover(plat, fxProduct, variantOptions(linuxAMD64))
	if err != nil {
		t.Fatal(err)
	}
	if hasProblem(alone.Issues, "differs between build variants") {
		t.Fatalf("negative control: one variant reported a difference: %v", alone.Issues)
	}
	split, err := Discover(plat, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	if !hasProblem(split.Issues, "route body of fx:/api/plat differs between build variants") ||
		!hasProblem(split.Issues, "(build variant(s): windows/amd64)") {
		t.Fatalf("a body that differs in the windows build is not an issue: %v", split.Issues)
	}
}
