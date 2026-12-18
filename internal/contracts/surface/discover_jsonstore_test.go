package surface

// JSON persisted-store discovery (discover_jsonstore.go): every JSON decode
// site is classified persisted, not persisted (with its reason) or
// unresolved; a persisted site's keys are declarations of its store.

import (
	"strings"
	"testing"
)

// jsonMain is a product with one decode site of each classification.
const jsonMain = `package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
)

var dataDir = "/data"

type Settings struct {
	Theme   string           ` + "`json:\"theme\"`" + `
	Admin   Admin            ` + "`json:\"admin\"`" + `
	Hosts   []string         ` + "`json:\"hosts\"`" + `
	Limits  map[string]Limit ` + "`json:\"limits\"`" + `
	Embedded
	Implicit int
	Ignored string ` + "`json:\"-\"`" + `
	hidden  string
}

type Admin struct {
	Name         string ` + "`json:\"name\"`" + `
	PasswordHash string ` + "`json:\"password_hash\"`" + `
}

type Limit struct {
	Max int ` + "`json:\"max\"`" + `
}

type Embedded struct {
	Mode string ` + "`json:\"mode\"`" + `
}

type State struct {
	Epoch int ` + "`json:\"epoch\"`" + `
}

type apiRequest struct {
	Color string ` + "`json:\"color\"`" + `
}

// readLimited is an atomic-file style helper: the store path comes from its
// callers.
func readLimited(path string) ([]byte, error) { return os.ReadFile(filepath.Clean(path)) }

func loadSettings() *Settings {
	data, err := readLimited(filepath.Join(dataDir, "settings.json"))
	if err != nil {
		return nil
	}
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return nil
	}
	return &s
}

// decodeStrict forwards its target: each call is a decode site.
func decodeStrict(data []byte, v any) error { return json.Unmarshal(data, v) }

func loadState() {
	b, _ := os.ReadFile("/var/lib/fx/state.json")
	var st State
	_ = decodeStrict(b, &st)
}

func loadAny(path string) map[string]any {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var m map[string]any
	_ = json.NewDecoder(f).Decode(&m)
	return m
}

func handler(w http.ResponseWriter, r *http.Request) {
	var req apiRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
}

func main() {
	http.HandleFunc("/x", handler)
	_ = loadSettings()
	loadState()
	_ = loadAny(os.Args[1])
}
`

const settingsStore = "file:fx:json:{dataDir}/settings.json:"

func jsonFixture(t *testing.T, main string) (string, *Inventory) {
	t.Helper()
	dir := fxModule(t, map[string]string{"main.go": main})
	return dir, deployDiscover(t, dir)
}

func jsonSite(inv *Inventory, encl string) (JSONSite, bool) {
	for _, s := range inv.JSONSites {
		if s.Encl == encl && s.Class != JSONForwarded {
			return s, true
		}
	}
	return JSONSite{}, false
}

// The channel itself: a file read into a type makes one declaration per json
// key, in the store the path resolves to (through the helper's caller),
// recursively through structs, slices, maps and embedded structs; an
// untagged field keeps its Go name, "-" and unexported fields are skipped.
// Removing the channel (or its wiring in Discover) fails this test.
func TestJSONStore_PersistedTypeKeysAreDeclarations(t *testing.T) {
	_, inv := jsonFixture(t, jsonMain)
	requireNoIssues(t, inv)
	for _, k := range []string{"theme", "admin.name", "admin.password_hash", "hosts[]", "limits.*.max", "mode", "Implicit"} {
		if _, ok := declByID(inv, settingsStore+k); !ok {
			t.Errorf("missing %s%s", settingsStore, k)
		}
	}
	for _, k := range []string{"Ignored", "hidden", "-"} {
		if _, ok := declByID(inv, settingsStore+k); ok {
			t.Errorf("%s%s must not be a declaration", settingsStore, k)
		}
	}
	s, ok := jsonSite(inv, "main.loadSettings")
	if !ok || s.Class != JSONPersisted || len(s.Stores) != 1 || s.Stores[0] != "{dataDir}/settings.json" {
		t.Fatalf("loadSettings site = %+v", s)
	}
	if d, _ := declByID(inv, settingsStore+"admin.password_hash"); !d.Secret {
		t.Errorf("password_hash must be secret-bearing: %+v", d)
	}
	if d, _ := declByID(inv, settingsStore+"theme"); d.Secret {
		t.Errorf("theme must not be secret-bearing: %+v", d)
	}
}

// A file decoded into a NEW type through a forwarding wrapper is classified
// persisted at the wrapper's call, with the wrapper call's store.
func TestJSONStore_WrapperCallIntoNewTypeIsPersisted(t *testing.T) {
	_, inv := jsonFixture(t, jsonMain)
	if _, ok := declByID(inv, "file:fx:json:/var/lib/fx/state.json:epoch"); !ok {
		t.Fatalf("state.json epoch not discovered: %v", storeDecls(inv))
	}
	var fwd, inst bool
	for _, s := range inv.JSONSites {
		fwd = fwd || (s.Encl == "main.decodeStrict" && s.Class == JSONForwarded)
		inst = inst || (s.Encl == "main.decodeStrict" && s.Class == JSONPersisted && s.Via != "")
	}
	if !fwd || !inst {
		t.Fatalf("want a forwarded site and a persisted instance: %+v", inv.JSONSites)
	}
}

// A decode into map[string]any (and into any) has no static schema: it is a
// dynamic declaration of its store, never dropped.
func TestJSONStore_SchemalessTargetIsDynamic(t *testing.T) {
	_, inv := jsonFixture(t, jsonMain)
	d, ok := declByID(inv, "file:fx:json:dynamic@main.loadAny:.*")
	if !ok || !d.Dynamic {
		t.Fatalf("map[string]any target: want dynamic declaration, got %+v ok=%v; %v", d, ok, storeDecls(inv))
	}
	main := strings.Replace(jsonMain, "var m map[string]any", "var m map[string]any\n\tvar raw any\n\t_ = json.NewDecoder(f).Decode(&raw)", 1)
	_, inv = jsonFixture(t, main)
	d, ok = declByID(inv, "file:fx:json:dynamic@main.loadAny:dynamic@main.loadAny")
	if !ok || !d.Dynamic {
		t.Fatalf("any target: want dynamic declaration, got %+v ok=%v; %v", d, ok, storeDecls(inv))
	}
}

// An admin API body decode is classified not persisted (api_request) and
// declares nothing.
func TestJSONStore_APIBodyIsNotAStore(t *testing.T) {
	_, inv := jsonFixture(t, jsonMain)
	s, ok := jsonSite(inv, "main.handler")
	if !ok || s.Class != JSONNotPersisted || s.Reason != originAPI {
		t.Fatalf("handler site = %+v", s)
	}
	for i := range inv.Decls {
		d := &inv.Decls[i]
		if strings.HasSuffix(d.Key, ":color") {
			t.Fatalf("API body key declared as a store key: %s", d.ID())
		}
	}
}

// A source the rule cannot classify is a discovery issue, never dropped.
// Negative control: the same decode over a file read is not an issue.
func TestJSONStore_UnresolvedSourceIsAnIssue(t *testing.T) {
	src := strings.Replace(jsonMain, "func main() {", `func fromPipe() {
	c, _ := net.Pipe()
	var st State
	_ = json.NewDecoder(c).Decode(&st)
}

func main() {
	fromPipe()`, 1)
	src = strings.Replace(src, "\t\"net/http\"\n", "\t\"net\"\n\t\"net/http\"\n", 1)
	_, inv := jsonFixture(t, src)
	requireIssue(t, inv, "JSON decode site not classified")
	requireIssue(t, inv, "call to net.Pipe")
	if s, ok := jsonSite(inv, "main.fromPipe"); !ok || s.Class != JSONUnresolved {
		t.Fatalf("fromPipe site = %+v", s)
	}
	_, ctl := jsonFixture(t, strings.Replace(src, "c, _ := net.Pipe()", "c, _ := os.Open(\"/x.json\")\n\t_ = net.IPv4len", 1))
	requireNoIssues(t, ctl)
}

// A decoder used as a value hides its decode sites: an issue.
func TestJSONStore_DecoderAsValueIsAnIssue(t *testing.T) {
	src := strings.Replace(jsonMain, "func main() {", "var decode = json.Unmarshal\n\nfunc main() {", 1)
	_, inv := jsonFixture(t, src)
	requireIssue(t, inv, "JSON decoder Unmarshal used as a value")
}

// jsonManifest claims every key of the fixture's stores (the secret one in a
// secret capability) and the product's env read.
func jsonManifest(inv *Inventory, extra ...string) string {
	var claims, secrets []string
	for i := range inv.Decls {
		d := &inv.Decls[i]
		if d.Store == "" {
			continue
		}
		if d.Secret {
			secrets = append(secrets, "      - \""+d.ID()+"\"\n")
			continue
		}
		claims = append(claims, "      - \""+d.ID()+"\"\n")
	}
	claims = append(claims, extra...)
	m := "version: 1\nowners: [\"platform\"]\nproducts:\n  - component: fx\n    module_dir: \".\"\n    main: \"example.com/fx\"\n" +
		"capabilities:\n  - id: baseline.fx\n    class: unclassified\n    owner: platform\n    claims:\n" + strings.Join(claims, "")
	if len(secrets) > 0 {
		m += "  - id: baseline.fx_secrets\n    class: unclassified\n    owner: platform\n    claims:\n" + strings.Join(secrets, "")
	}
	return m
}

func storeDecls(inv *Inventory) []string {
	var out []string
	for i := range inv.Decls {
		if d := &inv.Decls[i]; d.Store != "" {
			out = append(out, d.ID())
		}
	}
	return out
}

// A new json-tagged field on a persisted type is a new, unclaimed
// declaration. Control: the unmodified fixture with every key claimed is
// sound.
func TestJSONStore_NewPersistedFieldIsUnclaimed(t *testing.T) {
	dir, inv := jsonFixture(t, jsonMain)
	man := jsonManifest(inv, "      - \"route:fx:/x\"\n")
	if ps := Evaluate(RunInput{Repo: dir, Head: []byte(man), Today: testToday}, inv).Problems; len(ps) != 0 {
		t.Fatalf("control: want sound, got %v", ps)
	}
	grown := strings.Replace(jsonMain, "\tTheme   string", "\tProxyURL string `json:\"proxy_url\"`\n\tTheme   string", 1)
	dir2, inv2 := jsonFixture(t, grown)
	ps := Evaluate(RunInput{Repo: dir2, Head: []byte(man), Today: testToday}, inv2).Problems
	if !hasProblem(ps, `unclassified file "fx:json:{dataDir}/settings.json:proxy_url"`) {
		t.Fatalf("new persisted field not reported: %v", ps)
	}
}

// A secret-bearing key claimed outside class secret is refused.
func TestJSONStore_SecretKeyNeedsClassSecret(t *testing.T) {
	dir, inv := jsonFixture(t, jsonMain)
	id := settingsStore + "admin.password_hash"
	man := jsonManifest(inv, "      - \"route:fx:/x\"\n")
	man = strings.Replace(man, "  - id: baseline.fx_secrets\n    class: unclassified\n    owner: platform\n    claims:\n      - \""+id+"\"\n", "", 1)
	man += "  - id: fx.admin_hash\n    class: internal_invariant\n    owner: platform\n    rationale: \"x\"\n    claims:\n      - \"" + id + "\"\n"
	ps := Evaluate(RunInput{Repo: dir, Head: []byte(man), Today: testToday}, inv).Problems
	if !hasProblem(ps, "fx.admin_hash: "+id+" carries secret material") {
		t.Fatalf("secret key in a non-secret class not refused: %v", ps)
	}
}

// A JSON store key is an inventory expansion of the JSON store channel, not
// of the deploy kind, and needs the same owner/reason/expiry.
func TestJSONStore_KeysAreInventoryExpansions(t *testing.T) {
	dir, inv := jsonFixture(t, jsonMain)
	var entries []string
	for _, id := range storeDecls(inv) {
		entries = append(entries, expansionEntry(id, "platform", "first JSON store inventory", liveExpiry))
	}
	man := "version: 1\nowners: [\"platform\"]\nproducts:\n  - component: fx\n    module_dir: \".\"\n    main: \"example.com/fx\"\n" +
		"capabilities:\n  - id: baseline.fx\n    class: unclassified\n    owner: platform\n    claims:\n      - \"route:fx:/x\"\n"
	rep := evalExpansions(t, dir, inv, man, &ExpansionsInput{Head: expansionsDoc(entries...)})
	if len(rep.Problems) != 0 || len(rep.Expansions) != len(entries) {
		t.Fatalf("want sound with %d expansions, got %d: %v", len(entries), len(rep.Expansions), rep.Problems)
	}
	// Negative control: the base already has the channel, so the file cannot
	// be introduced now.
	rep = evalExpansions(t, dir, inv, man, &ExpansionsInput{Head: expansionsDoc(entries...), BaseChannels: map[string]bool{jsonStoreChannel: true}})
	if !hasProblem(rep.Problems, "the base already discovers json_store declarations") {
		t.Fatalf("introducing after the channel exists must be refused: %v", rep.Problems)
	}
}

// The report carries the classification counts and the stores.
func TestJSONStore_ReportNotes(t *testing.T) {
	_, inv := jsonFixture(t, jsonMain)
	notes := strings.Join(JSONStoreNotes(inv), "\n")
	for _, want := range []string{"JSON store channel: ", "persisted 3", "not_persisted 1", "forwarded 1",
		"api_request 1", "JSON store fx {dataDir}/settings.json: 7 declarations, 0 governed by configSurfaces rows, 1 secret-bearing"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}

// jsonSurfacesMain adds a configSurfaces registry binding Settings.Theme and
// (Sensitive) Settings.Admin, plus a binding no persisted decode reads.
const jsonSurfacesMain = `
type surfaceBinding struct {
	Struct string
	Field  string
}

type configSurfaceRow struct {
	ID        string
	Sensitive bool
	Bindings  []surfaceBinding
}

var configSurfaces = []configSurfaceRow{
	{ID: "theme", Bindings: []surfaceBinding{{Struct: "Settings", Field: "Theme"}}},
	{ID: "admin_account", Sensitive: true, Bindings: []surfaceBinding{{Struct: "Settings", Field: "Admin"}}},
	{ID: "snapshot_only", Bindings: []surfaceBinding{{Struct: "Snapshot", Field: "Version"}}},
}

func rows() int { return len(configSurfaces) }
`

// A key of a struct a configSurfaces row binds is governed by the row's
// surface declaration (and inherits Sensitive); an unbound field of the same
// struct is not; a binding no persisted decode reads is reported.
func TestJSONStore_ConfigSurfacesCrossCheck(t *testing.T) {
	src := strings.Replace(jsonMain, "func main() {", "func main() {\n\t_ = rows()", 1) + jsonSurfacesMain
	_, inv := jsonFixture(t, src)
	requireNoIssues(t, inv)
	for id, gov := range map[string]string{"theme": "surface:fx:theme", "admin.name": "surface:fx:admin_account", "hosts[]": ""} {
		d, ok := declByID(inv, settingsStore+id)
		if !ok || d.Governor != gov {
			t.Errorf("%s: governor %q, want %q (found %v)", id, d.Governor, gov, ok)
		}
	}
	if d, _ := declByID(inv, settingsStore+"admin.name"); !d.Secret {
		t.Errorf("a key under a Sensitive row must be secret-bearing: %+v", d)
	}
	if len(inv.JSONUnread) != 1 || !strings.HasPrefix(inv.JSONUnread[0], "Snapshot.Version (row snapshot_only)") {
		t.Errorf("unread bindings = %v", inv.JSONUnread)
	}
	// A governed key needs no claim while its row's declaration exists; the
	// ungoverned keys of the same struct still do.
	dir := fxModule(t, map[string]string{"main.go": src})
	man := "version: 1\nowners: [\"platform\"]\nproducts:\n  - component: fx\n    module_dir: \".\"\n    main: \"example.com/fx\"\n" +
		"capabilities:\n  - id: baseline.fx\n    class: unclassified\n    owner: platform\n    claims:\n      - \"route:fx:/x\"\n" +
		"      - \"surface:fx:theme\"\n      - \"surface:fx:admin_account\"\n      - \"surface:fx:snapshot_only\"\n"
	ps := Evaluate(RunInput{Repo: dir, Head: []byte(man), Today: testToday}, inv).Problems
	if hasProblem(ps, "settings.json:theme\"") || hasProblem(ps, "settings.json:admin.name\"") {
		t.Errorf("governed keys reported unclassified: %v", ps)
	}
	if !hasProblem(ps, `unclassified file "fx:json:{dataDir}/settings.json:hosts[]"`) {
		t.Errorf("ungoverned key not reported: %v", ps)
	}
	// A governed key cannot also be listed as an inventory expansion.
	x := &ExpansionsInput{Head: expansionsDoc(expansionEntry(settingsStore+"theme", "platform", "r", liveExpiry))}
	ps = evalExpansions(t, dir, inv, man, x).Problems
	if !hasProblem(ps, settingsStore+"theme: governed by its configSurfaces row (surface:fx:theme)") {
		t.Errorf("a governed key was accepted as an expansion: %v", ps)
	}
}

// jsonOriginsMain has one decode per non-persisted reason, a decode of a
// field of a decoded envelope (it inherits the envelope's origin) and a
// backup-archive member (persisted, store named after the member).
const jsonOriginsMain = `package main

import (
	"archive/tar"
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
)

//go:embed defaults.json
var defaults []byte

type Doc struct {
	Name string ` + "`json:\"name\"`" + `
}

type Envelope struct {
	Kind    string          ` + "`json:\"kind\"`" + `
	Payload json.RawMessage ` + "`json:\"payload\"`" + `
}

type Custom struct {
	Inner Doc
}

func (c *Custom) UnmarshalJSON(b []byte) error { return json.Unmarshal(b, &c.Inner) }

func fromHTTP() {
	resp, err := http.Get("https://example.invalid/doc")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var d Doc
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d)
}

func fromExec() {
	out, _ := exec.Command("true").Output()
	var d Doc
	_ = json.Unmarshal(bytes.TrimSpace(out), &d)
}

func fromEmbed() {
	var d Doc
	_ = json.Unmarshal(defaults, &d)
}

func roundTrip(v any) {
	b, _ := json.Marshal(v)
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func nested(w http.ResponseWriter, r *http.Request) {
	var env Envelope
	if json.NewDecoder(r.Body).Decode(&env) != nil {
		return
	}
	var d Doc
	_ = json.Unmarshal(env.Payload, &d)
}

func members(path string) map[string][]byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	files := map[string][]byte{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(tr)
		files[h.Name] = b
	}
	return files
}

func restore(path string) {
	files := members(path)
	var d Doc
	_ = json.Unmarshal(files["data/doc.json"], &d)
}

func fromEnv() {
	var d Doc
	_ = json.Unmarshal([]byte(os.Getenv("FX_DOC")), &d)
}

// capture is installed as a subprocess's output: its Write receives it.
type capture struct{ buf bytes.Buffer }

func (c *capture) Write(p []byte) (int, error) { return c.buf.Write(p) }

func fromWriter() {
	var c capture
	cmd := exec.Command("true")
	cmd.Stdout = &c
	_ = cmd.Run()
	var d Doc
	_ = json.Unmarshal(c.buf.Bytes(), &d)
}

// readFile is a test seam: the call goes through the variable.
var readFile = os.ReadFile

func viaVar() {
	b, _ := readFile("/var/lib/fx/var.json")
	var d Doc
	_ = json.Unmarshal(b, &d)
}

type source interface{ Load() []byte }

type fileSource struct{ path string }

func (f fileSource) Load() []byte {
	b, _ := os.ReadFile(f.path)
	return b
}

func viaInterface(s source) {
	var d Doc
	_ = json.Unmarshal(s.Load(), &d)
}

func main() {
	fromEnv()
	fromWriter()
	viaVar()
	viaInterface(fileSource{path: "/var/lib/fx/iface.json"})
	fromHTTP()
	fromExec()
	fromEmbed()
	roundTrip(1)
	http.HandleFunc("/n", nested)
	restore(os.Args[1])
	var c Custom
	_ = json.Unmarshal([]byte("{}"), &c)
}
`

// Every non-persisted reason, a field of a decoded envelope and an archive
// member are each classified, with no issue.
func TestJSONStore_OriginClassification(t *testing.T) {
	dir := fxModule(t, map[string]string{"main.go": jsonOriginsMain, "defaults.json": "{}"})
	inv := deployDiscover(t, dir)
	requireNoIssues(t, inv)
	want := map[string]string{
		"main.fromHTTP": originHTTP, "main.fromExec": originExec, "main.fromEmbed": originConst,
		"main.roundTrip": originMarshal, "main.nested": originAPI, "main.UnmarshalJSON": originUnmarshaler,
		"main.fromEnv": originEnv, "main.fromWriter": originExec,
	}
	for encl, reason := range want {
		var got []string
		for _, s := range inv.JSONSites {
			if s.Encl == encl {
				got = append(got, s.Class+"/"+s.Reason)
			}
		}
		for _, g := range got {
			if g != JSONNotPersisted+"/"+reason {
				t.Errorf("%s: classified %v, want %s/%s", encl, got, JSONNotPersisted, reason)
			}
		}
		if len(got) == 0 {
			t.Errorf("%s: no site", encl)
		}
	}
	// A call through a function variable and an interface call into an
	// analysed implementation are followed to the file they read.
	for _, id := range []string{"file:fx:json:archive_data/doc.json:name", "file:fx:json:/var/lib/fx/var.json:name",
		"file:fx:json:{fileSource.path}:name"} {
		if _, ok := declByID(inv, id); !ok {
			t.Errorf("%s not declared: %v", id, storeDecls(inv))
		}
	}
}

// jsonForwardMain passes function values on through more than one variable,
// fills a value through a decoding wrapper and reads a cookie in a handler
// registered with net/http.
const jsonForwardMain = `package main

import (
	"encoding/json"
	"net/http"
	"os"
)

type Doc struct {
	Name string ` + "`json:\"name\"`" + `
}

// handle decodes what the wrappers below give it.
func handle(raw []byte) {
	var d Doc
	_ = json.Unmarshal(raw, &d)
}

// wrap calls fn with a file; gate passes fn on to wrap.
func wrap(fn func([]byte)) func() {
	return func() {
		b, _ := os.ReadFile("/var/lib/fx/wrapped.json")
		fn(b)
	}
}

func gate(fn func([]byte)) func() { return wrap(fn) }

// load reads through a function-typed parameter that holds another
// parameter's value.
func load(read func(string) ([]byte, error)) {
	b, _ := read("/var/lib/fx/read.json")
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func wire(read func(string) ([]byte, error)) { load(read) }

// decodeInto decodes a file into whatever dst points at.
func decodeInto(path string, dst any) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_ = json.NewDecoder(f).Decode(dst)
}

func viaWrapper() {
	var raw json.RawMessage
	decodeInto("/var/lib/fx/inner.json", &raw)
	var d Doc
	_ = json.Unmarshal(raw, &d)
}

func cookie(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("fx")
	if err != nil {
		return
	}
	var d Doc
	_ = json.Unmarshal([]byte(c.Value), &d)
}

// Vault mixes secret material, a reference to it and a struct-valued field
// whose name matches but whose fields are judged by their own names.
type Vault struct {
	Credential    Cred   ` + "`json:\"credential\"`" + `
	TokenEndpoint string ` + "`json:\"token_endpoint\"`" + `
	APIToken      string ` + "`json:\"api_token\"`" + `
}

type Cred struct {
	Version int    ` + "`json:\"version\"`" + `
	Secret  string ` + "`json:\"secret\"`" + `
}

func vault() {
	b, _ := os.ReadFile("/var/lib/fx/vault.json")
	var v Vault
	_ = json.Unmarshal(b, &v)
}

// unused has no caller in the product.
func unused(b []byte) {
	var d Doc
	_ = json.Unmarshal(b, &d)
}

func main() {
	gate(handle)()
	wire(os.ReadFile)
	viaWrapper()
	vault()
	http.HandleFunc("/c", cookie)
}
`

// A function value passed on through two parameters, a function-typed
// parameter holding another parameter's value, a decoding wrapper filling a
// value through its address and a cookie read in a handler are all followed;
// a parameter of a function nothing calls is classified, not an issue.
func TestJSONStore_ForwardedFunctionValues(t *testing.T) {
	dir := fxModule(t, map[string]string{"main.go": jsonForwardMain})
	inv := deployDiscover(t, dir)
	requireNoIssues(t, inv)
	for _, id := range []string{"file:fx:json:/var/lib/fx/wrapped.json:name", "file:fx:json:/var/lib/fx/read.json:name",
		"file:fx:json:/var/lib/fx/inner.json:name"} {
		if _, ok := declByID(inv, id); !ok {
			t.Errorf("%s not declared: %v", id, storeDecls(inv))
		}
	}
	for _, s := range inv.JSONSites {
		want := map[string]string{"main.cookie": originAPI, "main.unused": originNoCaller}[s.Encl]
		if want != "" && (s.Class != JSONNotPersisted || s.Reason != want) {
			t.Errorf("%s: classified %s/%s, want %s/%s", s.Encl, s.Class, s.Reason, JSONNotPersisted, want)
		}
	}
	// Secret marking: material yes, a reference to it no, and a matching
	// struct-valued field does not mark its fields.
	for key, want := range map[string]bool{"credential.version": false, "credential.secret": true,
		"token_endpoint": false, "api_token": true} {
		d, ok := declByID(inv, "file:fx:json:/var/lib/fx/vault.json:"+key)
		if !ok || d.Secret != want {
			t.Errorf("%s: declared %v, secret %v, want secret %v", key, ok, d.Secret, want)
		}
	}
}

// The channel runs in every build variant's load. A site the variants
// classify alike is one site, an unread binding is listed once, and the
// declarations are those one variant finds (each carrying both variants).
// The linux/amd64 run is the reference.
func TestJSONStore_BuildVariantsCountEachSiteOnce(t *testing.T) {
	src := strings.Replace(jsonMain, "func main() {", "func main() {\n\t_ = rows()", 1) + jsonSurfacesMain
	dir := fxModule(t, map[string]string{"main.go": src})
	one, err := Discover(dir, fxProduct, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	two, err := Discover(dir, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	requireNoIssues(t, two)
	if len(one.JSONSites) == 0 || len(two.JSONSites) != len(one.JSONSites) {
		t.Fatalf("decode sites: %d over two variants, %d over one", len(two.JSONSites), len(one.JSONSites))
	}
	if strings.Join(two.JSONUnread, "|") != strings.Join(one.JSONUnread, "|") || len(two.JSONUnread) != 1 {
		t.Fatalf("unread bindings: %v over two variants, %v over one", two.JSONUnread, one.JSONUnread)
	}
	for i := range one.Decls {
		d := &one.Decls[i]
		if d.Store == "" {
			continue
		}
		got, ok := declByID(two, d.ID())
		if !ok || got.Governor != d.Governor || got.Secret != d.Secret || got.Variants != "linux/amd64; windows/amd64" {
			t.Errorf("%s over two variants: %+v (found %v), over one: %+v", d.ID(), got, ok, *d)
		}
	}
}

// One JSON store key found in several variants merges fail-closed: secret if
// any variant marks it, governed only if every variant names the same row.
// Two decode sites of one key in the same variant keep the JSON store
// channel's own rule (the first reading stands), so the integration does not
// change what one variant reports (the real tree's
// dp_last_config_snapshot.json:default_action is such a key).
func TestJSONStore_DedupeMergesSecretAndGovernorAcrossVariants(t *testing.T) {
	base := Decl{Kind: KindFile, Component: "fx", Key: "json:{d}/s.json:k", Pos: "a.go:1", Store: "{d}/s.json"}
	lin, win := base, base
	lin.Variants, lin.Governor = "linux/amd64", "surface:fx:theme"
	win.Variants, win.Secret = "windows/amd64", true
	out := dedupe([]Decl{lin, win})
	if len(out) != 1 || !out[0].Secret || out[0].Governor != "" || out[0].Variants != "linux/amd64; windows/amd64" {
		t.Fatalf("merged %+v", out)
	}
	same := lin
	same.Variants = "windows/amd64"
	if out := dedupe([]Decl{lin, same}); len(out) != 1 || out[0].Governor != "surface:fx:theme" || out[0].Secret {
		t.Fatalf("agreeing variants: merged %+v", out)
	}
	// Per variant, a governed site then an ungoverned, secret one; the
	// second variant reads the key the same way.
	site2 := base
	site2.Pos, site2.Variants, site2.Secret = "b.go:2", "linux/amd64", true
	lin2 := site2
	lin2.Variants = "windows/amd64"
	winGov := lin
	winGov.Variants = "windows/amd64"
	out = dedupe([]Decl{lin, site2, winGov, lin2})
	if len(out) != 1 || out[0].Governor != "surface:fx:theme" || out[0].Secret || out[0].Pos != "a.go:1, b.go:2" {
		t.Fatalf("one variant's second reading changed the first: merged %+v", out)
	}
}
