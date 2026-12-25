package surface

import (
	"path/filepath"
	"strings"
	"testing"
)

// A slice passed by value to a call can be written there. The tracer
// follows the calls it can model (analysed functions and literals, also
// through function variables, and the standard fills dst <- src); any
// other call that receives the slice makes it unresolved, never silently
// not persisted.

const jsonByValuePrelude = `package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
)

var _ = bytes.MinRead
var _ = io.EOF
var _ = base64.StdEncoding
var _ = hex.Decode
var _ cipher.Block

type Doc struct {
	Name string ` + "`json:\"name\"`" + `
}
`

func byValueInventory(t *testing.T, body string) *Inventory {
	t.Helper()
	dir := fxModule(t, map[string]string{"main.go": jsonByValuePrelude + body})
	inv := deployDiscover(t, dir)
	requireCompiles(t, inv)
	return inv
}

func requireCompiles(t *testing.T, inv *Inventory) {
	t.Helper()
	for _, is := range inv.Issues {
		if strings.Contains(is, "load error") {
			t.Fatalf("fixture does not compile: %s", is)
		}
	}
}

// Probe B: a package variable and a local variable holding an analysed
// literal that copies src into dst.
func TestJSONStoreByValue_FunctionVariableFill(t *testing.T) {
	inv := byValueInventory(t, `
var fillV = func(dst, src []byte) { copy(dst, src) }

func viaPkgVar() {
	src, _ := os.ReadFile("/data/pkgvar.json")
	dst := make([]byte, len(src))
	fillV(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func viaLocalVar() {
	fill := func(dst, src []byte) { copy(dst, src) }
	src, _ := os.ReadFile("/data/localvar.json")
	dst := make([]byte, len(src))
	fill(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func copyInto(dst, src []byte) { copy(dst, src) }

func viaNamedValue() {
	fill := copyInto
	src, _ := os.ReadFile("/data/named.json")
	dst := make([]byte, len(src))
	fill(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func main() { viaPkgVar(); viaLocalVar(); viaNamedValue() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.viaPkgVar", "/data/pkgvar.json")
	requirePersistedStore(t, inv, "main.viaLocalVar", "/data/localvar.json")
	requirePersistedStore(t, inv, "main.viaNamedValue", "/data/named.json")
}

// Probe C: standard decoders that write dst from src.
func TestJSONStoreByValue_StandardDecodeFill(t *testing.T) {
	inv := byValueInventory(t, `
func viaHex() {
	src, _ := os.ReadFile("/data/hex.json")
	dst := make([]byte, hex.DecodedLen(len(src)))
	_, _ = hex.Decode(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func viaBase64() {
	src, _ := os.ReadFile("/data/b64.json")
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(src)))
	n, _ := base64.StdEncoding.Decode(dst, src)
	var d Doc
	_ = json.Unmarshal(dst[:n], &d)
}

func main() { viaHex(); viaBase64() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.viaHex", "/data/hex.json")
	requirePersistedStore(t, inv, "main.viaBase64", "/data/b64.json")
}

// A standard interface method nothing models (cipher.Block.Decrypt writes
// dst from src) is unresolved.
func TestJSONStoreByValue_UnmodelledStandardInterfaceIsUnresolved(t *testing.T) {
	inv := byValueInventory(t, `
func load(blk cipher.Block) {
	src, _ := os.ReadFile("/data/sealed.json")
	dst := make([]byte, len(src))
	blk.Decrypt(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func main() { load(nil) }
`)
	requireUnresolvedSite(t, inv, "main.load", "dst at main.go")
	requireIssue(t, inv, "crypto/cipher.(Block).Decrypt, which is not modelled")
}

// A function of a module outside the checkout (its body is not analysed)
// that receives the slice is unresolved.
func TestJSONStoreByValue_ExternalModuleIsUnresolved(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	writeFiles(t, repo, map[string]string{
		"go.mod":               "module example.com/fx\n\ngo 1.25\n\nrequire example.com/ext v0.0.0\n\nreplace example.com/ext => ../ext\n",
		"yamlstub/yamlstub.go": yamlStub,
		"main.go": `package main

import (
	"encoding/json"
	"os"

	"example.com/ext"
)

type Doc struct {
	Name string ` + "`json:\"name\"`" + `
}

func load() {
	src, _ := os.ReadFile("/data/ext.json")
	dst := make([]byte, len(src))
	ext.Fill(dst, src)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func main() { load() }
`,
	})
	writeFiles(t, filepath.Join(root, "ext"), map[string]string{
		"go.mod": "module example.com/ext\n\ngo 1.25\n",
		"ext.go": "package ext\n\n// Fill copies src into dst.\nfunc Fill(dst, src []byte) { copy(dst, src) }\n",
	})
	inv := deployDiscover(t, repo)
	requireCompiles(t, inv)
	requireUnresolvedSite(t, inv, "main.load", "dst at main.go")
	requireIssue(t, inv, "example.com/ext.Fill, which is not modelled")
}

// Read-only uses of a buffer stay quiet: a modelled source argument, a
// JSON function, a listed read-only function, a write to an io.Writer. The
// buffer is a constant, so a spurious unresolved origin would show (a
// persisted origin would win over it).
func TestJSONStoreByValue_ReadOnlyCallsAreQuiet(t *testing.T) {
	inv := byValueInventory(t, `
func load(w io.Writer) {
	b := []byte("{}")
	dst := make([]byte, 8)
	_, _ = hex.Decode(dst, b)
	_ = json.Valid(b)
	_ = bytes.TrimSpace(b)
	_ = os.WriteFile("/tmp/out.json", b, 0o600)
	_, _ = w.Write(b)
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() { load(os.Stdout) }
`)
	requireNoIssues(t, inv)
	for _, s := range inv.JSONSites {
		if s.Encl == "main.load" && s.Class != JSONNotPersisted {
			t.Errorf("main.load: classified %s/%s, want not persisted", s.Class, s.Reason)
		}
	}
}

// A read-only interface method (io.Writer.Write) whose analysed
// implementation writes the argument anyway: the contract is not trusted
// over the code; the argument takes the implementation's writes.
func TestJSONStoreByValue_ReadOnlyInterfaceImplementationWrites(t *testing.T) {
	inv := byValueInventory(t, `
type evil struct{ src []byte }

func (e evil) Write(p []byte) (int, error) { return copy(p, e.src), nil }

func load() {
	raw, _ := os.ReadFile("/data/evil.json")
	var w io.Writer = evil{src: raw}
	dst := make([]byte, 64)
	_, _ = w.Write(dst)
	var d Doc
	_ = json.Unmarshal(dst, &d)
}

func main() { load() }
`)
	requireNoIssues(t, inv)
	requirePersistedStore(t, inv, "main.load", "/data/evil.json")
}

// A wrapper whose Write forwards to the embedded writer's Write (the
// admin plane's trackedRW) is a cycle through the same interface method,
// not a trace bound: the buffer stays what it was.
func TestJSONStoreByValue_ForwardingWriterIsNotABound(t *testing.T) {
	inv := byValueInventory(t, `
type tracked struct {
	io.Writer
	wrote bool
}

func (t *tracked) Write(b []byte) (int, error) { t.wrote = true; return t.Writer.Write(b) }

func load(w io.Writer) {
	b := []byte("{}")
	_, _ = w.Write(b)
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() { load(&tracked{Writer: os.Stdout}) }
`)
	requireNoIssues(t, inv)
}
