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
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
)

var _ = bytes.MinRead
var _ = io.EOF
var _ = binary.LittleEndian
var _ = os.Open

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
	inv := deployDiscover(t, dir)
	for _, is := range inv.Issues {
		if strings.Contains(is, "load error") {
			t.Fatalf("fixture does not compile: %s", is)
		}
	}
	return inv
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

// A local slice copied to another name shares its backing array: a fill
// through the alias is a fill of the slice.
func TestJSONStoreFlow_SliceAliasRead(t *testing.T) {
	inv := flowInventory(t, `
func load() {
	buf := make([]byte, 64)
	alias := buf
	f, _ := os.Open("/data/a.json")
	_, _ = f.Read(alias)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/a.json")
}

// copy and io.ReadFull into an alias, and an index write through it.
func TestJSONStoreFlow_SliceAliasCopyReadFullIndex(t *testing.T) {
	inv := flowInventory(t, `
func viaCopy() {
	src, _ := os.ReadFile("/data/copy.json")
	buf := make([]byte, len(src))
	alias := buf[:]
	copy(alias, src)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func viaReadFull() {
	f, _ := os.Open("/data/full.json")
	buf := make([]byte, 64)
	alias := buf
	_, _ = io.ReadFull(f, alias[:32])
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func viaIndex() {
	parts := make([][]byte, 1)
	alias := parts
	alias[0], _ = os.ReadFile("/data/index.json")
	var d Doc
	_ = json.Unmarshal(parts[0], &d)
}

func main() {
	viaCopy()
	viaReadFull()
	viaIndex()
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.viaCopy", "/data/copy.json")
	requirePersistedStore(t, inv, "main.viaReadFull", "/data/full.json")
	requirePersistedStore(t, inv, "main.viaIndex", "/data/index.json")
}

// A slice passed to an analysed function is filled through its parameter.
func TestJSONStoreFlow_SliceFilledByCallee(t *testing.T) {
	inv := flowInventory(t, `
func fill(p []byte) {
	f, _ := os.Open("/data/callee.json")
	_, _ = f.Read(p)
}

func load() {
	buf := make([]byte, 64)
	fill(buf)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/callee.json")
}

// A local slice stored into a field is written under the field's name: a
// fill through the field is a fill of the slice. Stored into a map element
// it is unresolved, never not persisted.
func TestJSONStoreFlow_SliceStoredInField(t *testing.T) {
	inv := flowInventory(t, `
func load() {
	buf := make([]byte, 64)
	env := &Envelope{}
	env.Payload = buf
	f, _ := os.Open("/data/stored.json")
	_, _ = f.Read(env.Payload)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/stored.json")
	inv = flowInventory(t, `
func load() {
	buf := make([]byte, 64)
	m := map[string][]byte{}
	m["b"] = buf
	f, _ := os.Open("/data/element.json")
	_, _ = f.Read(m["b"])
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { load() }
`)
	requireUnresolvedSite(t, inv, "main.load", "slice buf is aliased")
}

// A slice stored into a field by a literal is filled through that field in
// another function: by a local loaded from the field, and by an element
// write through it, and by passing the field to a function that fills its
// parameter. Each is a fill of the stored slice.
func TestJSONStoreFlow_SliceStoredInFieldFilledElsewhere(t *testing.T) {
	inv := flowInventory(t, `
func viaLoad() {
	buf := make([]byte, 64)
	env := &Envelope{Payload: buf}
	fillLoad(env)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func fillLoad(env *Envelope) {
	b := env.Payload[:32]
	f, _ := os.Open("/data/load.json")
	_, _ = f.Read(b)
}

func viaElem() {
	buf := make([]byte, 64)
	env := Envelope{Payload: buf}
	fillElem(&env)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func fillElem(env *Envelope) {
	raw, _ := os.ReadFile("/data/elem.json")
	env.Payload[0] = raw[0]
}

func viaCallee() {
	buf := make([]byte, 64)
	var env Envelope
	env.Payload = buf
	fillSlice(env.Payload)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func fillSlice(b []byte) {
	f, _ := os.Open("/data/callee-field.json")
	_, _ = f.Read(b)
}

func main() { viaLoad(); viaElem(); viaCallee() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.viaLoad", "/data/load.json")
	requirePersistedStore(t, inv, "main.viaElem", "/data/elem.json")
	requirePersistedStore(t, inv, "main.viaCallee", "/data/callee-field.json")
}

// A slice field decoded where it is read carries every fill through the
// field, not only the assignments to it.
func TestJSONStoreFlow_SliceFieldFilledInPlace(t *testing.T) {
	inv := flowInventory(t, `
type reader struct{ buf []byte }

func newReader() *reader { return &reader{buf: make([]byte, 64)} }

func (r *reader) fill() {
	f, _ := os.Open("/data/inplace.json")
	_, _ = f.Read(r.buf)
}

func (r *reader) load() {
	var d Doc
	_ = json.Unmarshal(r.buf, &d)
}

func main() { r := newReader(); r.fill(); r.load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/inplace.json")
}

// A local slice filled through an interface method of the product (the
// spool's backend.ReadAt) is written as every analysed implementation
// writes the parameter; with no analysed implementation it is unresolved.
func TestJSONStoreFlow_SliceFilledThroughInterface(t *testing.T) {
	inv := flowInventory(t, `
type backend interface {
	ReadAt(path string, off int64, buf []byte) (int, error)
}

type osBackend struct{}

func (osBackend) ReadAt(path string, off int64, buf []byte) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	return f.ReadAt(buf, off)
}

type store struct{ be backend }

func (s *store) load() {
	buf := make([]byte, 64)
	_, _ = s.be.ReadAt("/data/segment.json", 0, buf)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { s := &store{be: osBackend{}}; s.load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/segment.json")
	inv = flowInventory(t, `
type filler interface{ Fill(buf []byte) }

func load(f filler) {
	buf := make([]byte, 64)
	f.Fill(buf)
	var d Doc
	_ = json.Unmarshal(buf, &d)
}

func main() { load(nil) }
`)
	requireUnresolvedSite(t, inv, "main.load", "buf at main.go")
}

// The address of a field passed to an external function that is not a
// modelled reader: unresolved, never not persisted.
func TestJSONStoreFlow_FieldAddressToExternalIsUnresolved(t *testing.T) {
	inv := flowInventory(t, `
func load() {
	f, _ := os.Open("/data/binary.bin")
	env := Envelope{}
	_ = binary.Read(f, binary.LittleEndian, &env.Payload)
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func main() { load() }
`)
	requireUnresolvedSite(t, inv, "main.load", "Payload is filled through its address by encoding/binary.Read")
}

// The address of a local passed to such a function is unresolved too.
func TestJSONStoreFlow_LocalAddressToExternalIsUnresolved(t *testing.T) {
	inv := flowInventory(t, `
func load() {
	f, _ := os.Open("/data/binary.bin")
	var b []byte
	_ = binary.Read(f, binary.LittleEndian, &b)
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() { load() }
`)
	requireUnresolvedSite(t, inv, "main.load", "b at main.go")
}

// The address of a field passed to an analysed function is filled there.
func TestJSONStoreFlow_FieldAddressToCallee(t *testing.T) {
	inv := flowInventory(t, `
func readInto(dst *[]byte) {
	*dst, _ = os.ReadFile("/data/into.json")
}

func load() {
	env := Envelope{}
	readInto(&env.Payload)
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/into.json")
}

// Controls the tracer already followed: a bytes.Buffer field filled with
// ReadFrom, append from a file into a literal, a struct a helper returns, a
// slice element assignment and io.ReadAll through a function variable.
func TestJSONStoreFlow_FollowedControls(t *testing.T) {
	inv := flowInventory(t, `
type sink struct{ buf bytes.Buffer }

func viaReadFrom() {
	f, _ := os.Open("/data/readfrom.json")
	var s sink
	_, _ = s.buf.ReadFrom(f)
	var d Doc
	_ = json.Unmarshal(s.buf.Bytes(), &d)
}

func viaAppend() {
	b, _ := os.ReadFile("/data/append.json")
	out := []byte{}
	out = append(out, b...)
	var d Doc
	_ = json.Unmarshal(out, &d)
}

func helper() Envelope {
	b, _ := os.ReadFile("/data/helper.json")
	return Envelope{Payload: b}
}

func viaHelper() {
	env := helper()
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func viaElement() {
	parts := make([][]byte, 1)
	parts[0], _ = os.ReadFile("/data/element.json")
	var d Doc
	_ = json.Unmarshal(parts[0], &d)
}

var readAll = io.ReadAll

func viaFuncVar() {
	f, _ := os.Open("/data/funcvar.json")
	b, _ := readAll(f)
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() {
	viaReadFrom()
	viaAppend()
	viaHelper()
	viaElement()
	viaFuncVar()
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.viaReadFrom", "/data/readfrom.json")
	requirePersistedStore(t, inv, "main.viaAppend", "/data/append.json")
	requirePersistedStore(t, inv, "main.viaHelper", "/data/helper.json")
	requirePersistedStore(t, inv, "main.viaElement", "/data/element.json")
	requirePersistedStore(t, inv, "main.viaFuncVar", "/data/funcvar.json")
}

// A local that is itself a pointer to a struct reaches its fields through
// every copy of the pointer: a write through a copy (directly, through a
// copy of a copy, in a callee the copy is passed to, or through a struct or
// slice that holds it) reaches the decode of the original, and so does a
// write through a pointer the local was copied from (shared). Each site was
// once not persisted (embedded_or_constant) because the alias check looked
// through the pointer to the struct. Each case is its own fixture: every
// write of the field anywhere reaches an aliased local's decode.
func TestJSONStoreFlow_PointerStructAlias(t *testing.T) {
	const decode = `
	var d Doc
	_ = json.Unmarshal(s.Payload, &d)
}
`
	cases := []struct{ name, body string }{
		{"copy", `
func load() {
	s := &Envelope{}
	alias := s
	alias.Payload, _ = os.ReadFile("/data/copy.json")` + decode},
		{"double", `
func load() {
	s := &Envelope{}
	a := s
	b := a
	b.Payload, _ = os.ReadFile("/data/double.json")` + decode},
		{"callee", `
func fill(e *Envelope) {
	e.Payload, _ = os.ReadFile("/data/callee.json")
}

func load() {
	s := &Envelope{}
	alias := s
	fill(alias)` + decode},
		{"new", `
func load() {
	s := new(Envelope)
	alias := s
	alias.Payload, _ = os.ReadFile("/data/new.json")` + decode},
		{"field", `
type holder struct{ e *Envelope }

func load() {
	s := &Envelope{}
	h := holder{e: s}
	h.e.Payload, _ = os.ReadFile("/data/field.json")` + decode},
		{"slice", `
func load() {
	s := &Envelope{}
	xs := []*Envelope{s}
	xs[0].Payload, _ = os.ReadFile("/data/slice.json")` + decode},
		{"shared", `
var shared = &Envelope{}

func refresh() { shared.Payload, _ = os.ReadFile("/data/shared.json") }

func get() *Envelope { return shared }

func load() {
	refresh()
	s := get()` + decode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := flowInventory(t, tc.body+"\nfunc main() { load() }\n")
			requireNoIssues(t, inv)
			requirePersistedStore(t, inv, "main.load", "/data/"+tc.name+".json")
		})
	}
}

// A pointer field of a local struct copied out is written under another
// name: a write through the copy reaches a decode through the field. It was
// once not persisted because the copy-out check saw the pointee type.
func TestJSONStoreFlow_PointerFieldCopiedOut(t *testing.T) {
	inv := flowInventory(t, `
type ref struct{ P *[]byte }

func load() {
	r := ref{P: new([]byte)}
	p := r.P
	*p, _ = os.ReadFile("/data/ptrfield.json")
	var d Doc
	_ = json.Unmarshal(*r.P, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/ptrfield.json")
}

// A pointer local passed to an analysed function is written there: the
// callee's fill reaches a decode of the pointee. It was once not persisted
// because the by-reference check looked through the pointer to the struct.
func TestJSONStoreFlow_PointerLocalFilledByCallee(t *testing.T) {
	inv := flowInventory(t, `
func fillBuf(b *bytes.Buffer) {
	f, _ := os.Open("/data/buf.json")
	_, _ = b.ReadFrom(f)
}

func main() {
	b := &bytes.Buffer{}
	fillBuf(b)
	var d Doc
	_ = json.Unmarshal(b.Bytes(), &d)
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.main", "/data/buf.json")
}

// A copy of a local's address, written through and read through the
// original pointer, reaches the decode as well (it was unresolved through
// the escaping address before the pointer was recognised as aliased).
func TestJSONStoreFlow_PointerToLocalAlias(t *testing.T) {
	inv := flowInventory(t, `
func main() {
	x := Envelope{}
	p := &x
	q := p
	q.Payload, _ = os.ReadFile("/data/addr.json")
	var d Doc
	_ = json.Unmarshal(p.Payload, &d)
}
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.main", "/data/addr.json")
}

// A struct copied by value shares its reference-typed parts (maps,
// pointers, slices) with the original: a write through the copy's map
// field reaches a decode of the original's. Each case was once not
// persisted (embedded_or_constant): a value receiver, a by-value
// parameter, an assignment, a range value copy, a value returned by a
// callee, an outer struct holding the map in a nested struct, and a literal
// that embeds the struct.
func TestJSONStoreFlow_StructCopyByValue(t *testing.T) {
	const prelude = `
type Box struct{ Parts map[string][]byte }

type Outer struct {
	Name  string
	Inner Box
}
`
	const decode = `
	var d Doc
	_ = json.Unmarshal(b.Parts["k"], &d)
}
`
	cases := []struct{ name, body string }{
		{"receiver", `
func (c Box) put() { c.Parts["k"], _ = os.ReadFile("/data/receiver.json") }

func load() {
	b := Box{Parts: map[string][]byte{}}
	b.put()` + decode},
		{"param", `
func put(c Box) { c.Parts["k"], _ = os.ReadFile("/data/param.json") }

func load() {
	b := Box{Parts: map[string][]byte{}}
	put(b)` + decode},
		{"assign", `
func load() {
	b := Box{Parts: map[string][]byte{}}
	c := b
	c.Parts["k"], _ = os.ReadFile("/data/assign.json")` + decode},
		{"range", `
func load() {
	b := Box{Parts: map[string][]byte{}}
	for _, c := range []Box{b} {
		c.Parts["k"], _ = os.ReadFile("/data/range.json")
	}` + decode},
		{"return", `
func same(c Box) Box { return c }

func load() {
	b := Box{Parts: map[string][]byte{}}
	c := same(b)
	c.Parts["k"], _ = os.ReadFile("/data/return.json")` + decode},
		{"nested", `
func put(o Outer) { o.Inner.Parts["k"], _ = os.ReadFile("/data/nested.json") }

func load() {
	o := Outer{Inner: Box{Parts: map[string][]byte{}}}
	put(o)
	b := o.Inner` + decode},
		{"literal", `
func put(o Outer) { o.Inner.Parts["k"], _ = os.ReadFile("/data/literal.json") }

func load() {
	b := Box{Parts: map[string][]byte{}}
	put(Outer{Inner: b})` + decode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := flowInventory(t, prelude+tc.body+"\nfunc main() { load() }\n")
			requireNoIssues(t, inv)
			requirePersistedStore(t, inv, "main.load", "/data/"+tc.name+".json")
		})
	}
}

// Negative control: a struct of value fields only shares nothing with its
// copy, so a write through the copy is not a write of the original.
func TestJSONStoreFlow_ValueStructCopyIsNotAlias(t *testing.T) {
	inv := flowInventory(t, `
type Pair struct {
	Raw  string
	Size int
}

func put(c Pair) { c.Raw = mustRead("/data/copy.json") }

func mustRead(p string) string { b, _ := os.ReadFile(p); return string(b) }

func load() {
	b := Pair{Raw: "{}"}
	c := b
	c.Raw = mustRead("/data/assign.json")
	put(b)
	b.put()
	var d Doc
	_ = json.Unmarshal([]byte(b.Raw), &d)
}

func (c Pair) put() { c.Raw = mustRead("/data/receiver.json") }

func main() { load() }
`)
	requireNoIssues(t, inv)
	for _, s := range inv.JSONSites {
		if s.Encl == "main.load" && (s.Class != JSONNotPersisted || s.Reason != "embedded_or_constant") {
			t.Errorf("main.load: classified %s/%s %v, want not_persisted/embedded_or_constant", s.Class, s.Reason, s.Stores)
		}
	}
	if len(storeDecls(inv)) != 0 {
		t.Errorf("value copy writes attributed to the original: %v", storeDecls(inv))
	}
}

// A slice field of a local struct shares its backing array with whatever
// it is passed or loaded into: a callee's fill of the field passed by
// value, and a Read into a local loaded from it (by := and by var), reach
// a decode of the field. Each was once not persisted (embedded_or_constant).
func TestJSONStoreFlow_ValueStructSlicePart(t *testing.T) {
	const decode = `
	var d Doc
	_ = json.Unmarshal(b.Payload, &d)
}
`
	cases := []struct{ name, body string }{
		{"callee", `
func fill(p []byte) {
	src, _ := os.ReadFile("/data/callee.json")
	copy(p, src)
}

func load() {
	b := Envelope{Payload: make([]byte, 64)}
	fill(b.Payload)` + decode},
		{"define", `
func load() {
	b := Envelope{Payload: make([]byte, 64)}
	p := b.Payload
	f, _ := os.Open("/data/define.json")
	_, _ = f.Read(p)` + decode},
		{"var", `
func load() {
	b := Envelope{Payload: make([]byte, 64)}
	var p = b.Payload
	f, _ := os.Open("/data/var.json")
	_, _ = f.Read(p)` + decode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := flowInventory(t, tc.body+"\nfunc main() { load() }\n")
			requireNoIssues(t, inv)
			requirePersistedStore(t, inv, "main.load", "/data/"+tc.name+".json")
		})
	}
}

// A struct-typed field read and then selected into (b := o.Inner; b.Parts)
// takes every write of the selected sub-field: o.Inner.Parts[k] = e is
// recorded under Parts, not Inner. It was once not persisted.
func TestJSONStoreFlow_NestedFieldWriteReachesProjection(t *testing.T) {
	inv := flowInventory(t, `
type Box struct{ Parts map[string][]byte }

type Outer struct{ Inner Box }

func load() {
	o := &Outer{Inner: Box{Parts: map[string][]byte{}}}
	alias := o
	alias.Inner.Parts["k"], _ = os.ReadFile("/data/projected.json")
	b := o.Inner
	var d Doc
	_ = json.Unmarshal(b.Parts["k"], &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/projected.json")
}
