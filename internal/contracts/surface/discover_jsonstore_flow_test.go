package surface

import (
	"strings"
	"testing"
)

// Fail-open controls for the JSON store tracer: in each fixture a persisted
// file reaches a decode through a write the tracer once dropped, so the site
// came out not persisted with no declaration and no issue. Each fixture's
// decode must now be persisted (its key declared under the file's store),
// or, where the flow cannot be modelled soundly, unresolved (an issue).

// jsonFlowPrelude is the shared head of every flow fixture.
const jsonFlowPrelude = `package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
)

var _ = bytes.MinRead
var _ = io.EOF

type Doc struct {
	Name string ` + "`json:\"name\"`" + `
}

type Envelope struct {
	Payload []byte
	Parts   map[string][]byte
}
`

// requirePersistedStore asserts every decode site in encl is persisted and
// the store's name key is declared.
func requirePersistedStore(t *testing.T, inv *Inventory, encl, store string) {
	t.Helper()
	var got []string
	for _, s := range inv.JSONSites {
		if s.Encl == encl {
			got = append(got, s.Class+"/"+s.Reason)
			if s.Class != JSONPersisted {
				t.Errorf("%s: classified %s/%s, want %s", encl, s.Class, s.Reason, JSONPersisted)
			}
		}
	}
	if len(got) == 0 {
		t.Errorf("%s: no decode site", encl)
	}
	if _, ok := declByID(inv, "file:fx:json:"+store+":name"); !ok {
		t.Errorf("%s: %s:name not declared: %v", encl, store, storeDecls(inv))
	}
}

// requireUnresolvedSite asserts the decode in encl is unresolved and an
// issue naming why says so.
func requireUnresolvedSite(t *testing.T, inv *Inventory, encl, why string) {
	t.Helper()
	found := false
	for _, s := range inv.JSONSites {
		if s.Encl == encl {
			found = true
			if s.Class != JSONUnresolved && s.Class != JSONPersisted {
				t.Errorf("%s: classified %s/%s, want unresolved (or persisted), never not persisted", encl, s.Class, s.Reason)
			}
		}
	}
	if !found {
		t.Errorf("%s: no decode site", encl)
	}
	if !hasProblem(inv.Issues, why) {
		t.Errorf("%s: no issue containing %q: %v", encl, why, inv.Issues)
	}
}

func flowInventory(t *testing.T, body string) *Inventory {
	t.Helper()
	dir := fxModule(t, map[string]string{"main.go": jsonFlowPrelude + body})
	return deployDiscover(t, dir)
}

// Finding 1: a parameter reassigned inside its function carries that write
// as well as what its callers pass.
func TestJSONStoreFlow_ReassignedParameter(t *testing.T) {
	inv := flowInventory(t, `
func load(b []byte) {
	b, _ = os.ReadFile("/data/state.json")
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() { load([]byte("{}")) }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/state.json")
}

// Finding 2: a package variable assigned in a function (plainly and from a
// tuple) carries those writes, not only its initializer.
func TestJSONStoreFlow_PackageVariableAssignment(t *testing.T) {
	inv := flowInventory(t, `
var raw = []byte("{}")
var tup = []byte("{}")

func refresh() {
	b, _ := os.ReadFile("/data/raw.json")
	raw = b
	tup, _ = os.ReadFile("/data/tup.json")
}

func decodeRaw() {
	var d Doc
	_ = json.Unmarshal(raw, &d)
}

func decodeTup() {
	var d Doc
	_ = json.Unmarshal(tup, &d)
}

func main() {
	refresh()
	decodeRaw()
	decodeTup()
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.decodeRaw", "/data/raw.json")
	requirePersistedStore(t, inv, "main.decodeTup", "/data/tup.json")
}

// Finding 3: a local struct built from a literal carries a later write to
// its field, and a write a pointer method makes through it.
func TestJSONStoreFlow_LocalStructFieldWrite(t *testing.T) {
	inv := flowInventory(t, `
func (e *Envelope) load() {
	e.Payload, _ = os.ReadFile("/data/method.json")
}

func direct() {
	b, _ := os.ReadFile("/data/env.json")
	env := Envelope{}
	env.Payload = b
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func viaMethod() {
	env := Envelope{}
	env.load()
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func intoMap() {
	b, _ := os.ReadFile("/data/part.json")
	env := Envelope{Parts: map[string][]byte{}}
	env.Parts["doc"] = b
	var d Doc
	_ = json.Unmarshal(env.Parts["doc"], &d)
}

func main() {
	direct()
	viaMethod()
	intoMap()
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.direct", "/data/env.json")
	requirePersistedStore(t, inv, "main.viaMethod", "/data/method.json")
	requirePersistedStore(t, inv, "main.intoMap", "/data/part.json")
}

// A struct field (not a local) assigned from a tuple carries that write.
func TestJSONStoreFlow_FieldTupleAssignment(t *testing.T) {
	inv := flowInventory(t, `
type holder struct{ b []byte }

func fill(h *holder) {
	h.b, _ = os.ReadFile("/data/holder.json")
}

func use(h *holder) {
	var d Doc
	_ = json.Unmarshal(h.b, &d)
}

func main() {
	h := &holder{}
	fill(h)
	use(h)
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.use", "/data/holder.json")
}

// A package variable initialized from a tuple carries that value.
func TestJSONStoreFlow_PackageTupleInitializer(t *testing.T) {
	inv := flowInventory(t, `
var gb, gerr = os.ReadFile("/data/global.json")

func main() {
	var d Doc
	_ = json.Unmarshal(gb, &d)
	_ = gerr
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.main", "/data/global.json")
}

// A package variable filled through its address in another function
// carries that fill.
func TestJSONStoreFlow_PackageVariableAddressFill(t *testing.T) {
	inv := flowInventory(t, `
var gbuf bytes.Buffer

func fill() {
	f, err := os.Open("/data/buffer.json")
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = io.Copy(&gbuf, f)
}

func use() {
	var d Doc
	_ = json.Unmarshal(gbuf.Bytes(), &d)
}

func main() {
	fill()
	use()
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.use", "/data/buffer.json")
}

// A closure decoding a variable its enclosing function assigned carries
// that assignment.
func TestJSONStoreFlow_ClosureCapture(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	b, _ := os.ReadFile("/data/captured.json")
	decode := func() {
		var d Doc
		_ = json.Unmarshal(b, &d)
	}
	decode()
}
`)
	requireNoIssues(t, inv)
	for _, s := range inv.JSONSites {
		if strings.HasPrefix(s.Encl, "main.main") && s.Class != JSONPersisted {
			t.Errorf("%s: classified %s/%s, want persisted", s.Encl, s.Class, s.Reason)
		}
	}
	if _, ok := declByID(inv, "file:fx:json:/data/captured.json:name"); !ok {
		t.Errorf("/data/captured.json:name not declared: %v", storeDecls(inv))
	}
}

// copy into a local buffer carries the copied bytes.
func TestJSONStoreFlow_CopyBuiltin(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	b, _ := os.ReadFile("/data/copied.json")
	dst := make([]byte, len(b))
	copy(dst, b)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.main", "/data/copied.json")
}

// A write through a pointer to a local cannot be followed soundly: the site
// is unresolved, never not persisted.
func TestJSONStoreFlow_PointerAliasIsUnresolved(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	b := []byte("{}")
	p := &b
	*p, _ = os.ReadFile("/data/alias.json")
	var d Doc
	_ = json.Unmarshal(b, &d)
}
`)
	requireUnresolvedSite(t, inv, "main.main", "address of b escapes")
}

// A Read(p) method fills its buffer from the reader.
func TestJSONStoreFlow_ReadMethodFill(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	f, err := os.Open("/data/read.json")
	if err != nil {
		return
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	var d Doc
	_ = json.Unmarshal(buf[:n], &d)
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.main", "/data/read.json")
}

// A local map written under another name cannot be followed soundly: the
// site is unresolved, never not persisted.
func TestJSONStoreFlow_MapAliasIsUnresolved(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	m := map[string][]byte{}
	alias := m
	alias["doc"], _ = os.ReadFile("/data/aliased.json")
	var d Doc
	_ = json.Unmarshal(m["doc"], &d)
}
`)
	requireUnresolvedSite(t, inv, "main.main", "map m is aliased")
}
