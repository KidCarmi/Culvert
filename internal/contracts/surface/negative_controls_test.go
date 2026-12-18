package surface

// The static negative controls of design §8, ported from the prototype's
// run-static.sh (which mutated the real tree) to a miniature product under
// testdata/ncrepo: a proxy module with uiRoutes, configSurfaces, a mux, env
// reads and a decoded YAML file, plus a separate agent module with a decoded
// TOML file, a flag and its own routes. Each control applies one defect to a
// copy of the fixture and asserts the expected finding; the unmodified
// fixture and the owner-signed exemption (NC14c) must be sound. The fixture
// manifest is the BASE of every control.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const fixtureDir = "testdata/ncrepo"

// baseFrontend is the extract of a frontend that calls one registered route.
const baseFrontend = "api\tsrc/api/backups.ts:3\tPOST\t/api/backups\tapiRequest\n"

type control struct {
	id, defect string
	// want is a substring of an expected problem; "" means the result must
	// be sound (a positive control).
	want     string
	code     map[string]func(string) string // Go source edits: rediscover
	files    map[string]func(string) string // other file edits: reuse discovery
	manifest func(string) string
	frontend string // extra extractor rows
	approve  func(head *Manifest) []string
}

// invCache holds one discovery per distinct (Go source edit, scope): many
// controls share a code edit (auto_prune) or none, and only the manifest,
// frontend extract or a non-Go file differs between them.
var invCache = struct {
	sync.Mutex
	m map[string]*cachedInventory
}{m: map[string]*cachedInventory{}}

type cachedInventory struct {
	once sync.Once
	inv  *Inventory
	err  error
}

// fixtureInventory discovers a (possibly mutated) copy with the scope Run
// would use: the base manifest's products.
func fixtureInventory(t *testing.T, dir string, head []byte, codeKey string) *Inventory {
	t.Helper()
	products := fixtureProducts(t)
	if hm, err := ParseManifest(head); err == nil {
		bm, err := ParseManifest(fixtureManifest(t))
		if err != nil {
			t.Fatal(err)
		}
		products = Scope(hm, bm)
	}
	key := fmt.Sprintf("%s\x02%v", codeKey, products)
	invCache.Lock()
	e := invCache.m[key]
	if e == nil {
		e = &cachedInventory{}
		invCache.m[key] = e
	}
	invCache.Unlock()
	e.once.Do(func() { e.inv, e.err = Discover(dir, products, testOptions()) })
	if e.err != nil {
		t.Fatal(e.err)
	}
	return e.inv
}

func fixtureManifest(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixtureProducts(t *testing.T) []Product {
	t.Helper()
	m, err := ParseManifest(fixtureManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	return m.Products
}

// edit replaces the first occurrence of old and fails when it is absent, so a
// control can never pass by mutating nothing.
func edit(t *testing.T, s, old, repl string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("control anchor %q not found", old)
	}
	return strings.Replace(s, old, repl, 1)
}

func (c *control) run(t *testing.T) *Report {
	t.Helper()
	dir := copyTree(t, fixtureDir)
	var codeKey strings.Builder
	for _, name := range sortedMapKeys(c.code) {
		codeKey.WriteString(name + "\x00" + applyFileEdit(t, dir, name, c.code[name]) + "\x01")
	}
	for name, f := range c.files {
		applyFileEdit(t, dir, name, f)
	}
	base := fixtureManifest(t)
	head := string(base)
	if c.manifest != nil {
		head = c.manifest(head)
	}
	in := RunInput{Repo: dir, Head: []byte(head), Base: base, Today: testToday,
		Frontend: strings.NewReader(baseFrontend + c.frontend), Options: testOptions()}
	if c.manifest != nil && head == "" {
		in.Head = nil // the manifest was deleted
	}
	if spec, err := os.ReadFile(filepath.Join(dir, "api", "openapi", "openapi.yaml")); err == nil {
		in.OpenAPI = spec
	}
	if c.approve != nil {
		if hm, err := ParseManifest(in.Head); err == nil {
			in.Approved = c.approve(hm)
		}
	}
	return Evaluate(in, fixtureInventory(t, dir, in.Head, codeKey.String()))
}

func applyFileEdit(t *testing.T, dir, name string, f func(string) string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	old, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	out := f(string(old))
	writeFile(t, p, out)
	return out
}

func TestNegativeControls_UnmodifiedFixtureIsSound(t *testing.T) {
	t.Parallel()
	c := &control{}
	r := c.run(t)
	if !r.Sound() {
		t.Fatalf("unmodified fixture is not sound: %v", r.Problems)
	}
	// Non-vacuity: the fixture exercises every discovery channel.
	kinds := map[string]bool{}
	for i := range r.Declarations {
		d := &r.Declarations[i]
		kinds[d.Kind] = true
	}
	for _, k := range []string{KindEnv, KindFile, KindFlag, KindRoute, KindSurface, KindMain} {
		if !kinds[k] {
			t.Errorf("fixture discovered no %s declaration", k)
		}
	}
}

func TestNegativeControls(t *testing.T) {
	t.Parallel()
	for _, c := range negativeControls(t) {
		t.Run(c.id, func(t *testing.T) {
			t.Parallel()
			r := c.run(t)
			if c.want == "" {
				if !r.Sound() {
					t.Fatalf("%s (%s): positive control rejected: %v", c.id, c.defect, r.Problems)
				}
				return
			}
			if !hasProblem(r.Problems, c.want) {
				t.Fatalf("%s MISSED (%s): want a problem containing %q, got %v", c.id, c.defect, c.want, r.Problems)
			}
		})
	}
}

// Code edits shared by several controls.
func addAutoPrune(s string) string {
	return strings.Replace(s, "\tLogRetentionDays      int      `toml:\"log_retention_days\"`\n",
		"\tLogRetentionDays      int      `toml:\"log_retention_days\"`\n\tAutoPrune             bool     `toml:\"auto_prune\"`\n", 1)
}

func ncEnv(src string) map[string]func(string) string {
	return map[string]func(string) string{"zz_nc_env.go": func(string) string { return src }}
}

var autoPrune = map[string]func(string) string{"cmd/agent/config/config.go": addAutoPrune}

const exemptionAutoPrune = "exemptions:\n  - id: EX-001\n    claims: [\"file:maint:toml:auto_prune\"]\n    reason: \"later\"\n    owner: maintenance-agent\n    expires: \"2027-03-01\"\n"

func withCapability(t *testing.T, yaml string) func(string) string {
	return func(s string) string { return edit(t, s, "capabilities:\n", "capabilities:\n"+yaml) }
}

func negativeControls(t *testing.T) []control {
	t.Helper()
	cs := discoveryControls(t)
	cs = append(cs, requirementControls(t)...)
	cs = append(cs, exposureControls(t)...)
	cs = append(cs, coverageControls(t)...)
	cs = append(cs, exemptionControls(t)...)
	cs = append(cs, gateControls(t)...)
	if len(cs) != 41 {
		t.Fatalf("%d controls defined, want 41 (40 from the design plus NC15i)", len(cs))
	}
	return cs
}

// 1-2: new settings and env vars without registration.
func discoveryControls(t *testing.T) []control {
	t.Helper()
	return []control{
		{id: "NC01a", defect: "new TOML key auto_prune, unregistered", want: `unclassified file "maint:toml:auto_prune"`, code: autoPrune},
		{id: "NC01b", defect: "new nested YAML key turbo.level", want: `unclassified file "proxy:yaml:turbo.level"`,
			code: map[string]func(string) string{"config.go": func(s string) string {
				return edit(t, s, "type FileConfig struct {\n", "type FileConfig struct {\n\tTurbo struct {\n\t\tLevel int `yaml:\"level\"`\n\t} `yaml:\"turbo\"`\n")
			}}},
		{id: "NC02a", defect: "new env var, direct os.Getenv", want: `unclassified env "proxy:CULVERT_NC_DIRECT"`,
			code: ncEnv("package main\n\nimport \"os\"\n\nfunc ncDirect() string { return os.Getenv(\"CULVERT_NC_DIRECT\") }\n")},
		{id: "NC02b", defect: "env var read through an injected getenv parameter", want: `unclassified env "proxy:CULVERT_NC_INJECTED"`,
			code: ncEnv("package main\n\nimport \"os\"\n\nfunc ncRead(get func(string) string) string { return get(\"CULVERT_NC_INJECTED\") }\nfunc ncWire() string { return ncRead(os.Getenv) }\n")},
		{id: "NC02c", defect: "env reader smuggled through a struct field", want: `unclassified env "proxy:alias@`,
			code: ncEnv("package main\n\nimport \"os\"\n\nvar ncHolder = struct{ get func(string) string }{os.Getenv}\n\nfunc ncAliased() string { return ncHolder.get(\"CULVERT_NC_HIDDEN\") }\n")},
		{id: "NC02d", defect: "env name built at run time from a parameter", want: `unclassified env "proxy:dynamic@main.ncDyn"`,
			code: ncEnv("package main\n\nimport \"os\"\n\nfunc ncDyn(suffix string) string { return os.Getenv(\"CULVERT_\" + suffix) }\nfunc ncUse() string { return ncDyn(\"NC_X\") }\n")},
		{id: "NC02e", defect: "env name not a compile-time constant", want: `unclassified env "proxy:dynamic@main.ncDyn2"`,
			code: ncEnv("package main\n\nimport (\n\t\"os\"\n\t\"strings\"\n)\n\nfunc ncDyn2(n string) string { return os.Getenv(strings.ToUpper(n)) }\n")},
	}
}

// 3-5: customer-managed requirements and GUI wiring.
func requirementControls(t *testing.T) []control {
	t.Helper()
	autoPruneCap := "  - id: maint.recovery.auto_prune\n    class: customer_managed\n    owner: maintenance-agent\n    claims: [\"file:maint:toml:auto_prune\"]\n"
	logLevel := func(gui string) func(string) string {
		return func(s string) string {
			s = edit(t, s, "      - \"file:proxy:yaml:log_level\"\n", "")
			return withCapability(t, "  - id: proxy.logging.level\n    class: customer_managed\n    owner: control-plane\n    claims: [\"file:proxy:yaml:log_level\"]\n"+
				"    surfaces: {api_read: \"proxy:GET /api/settings/log-level\", api_write: \"proxy:PUT /api/settings/log-level\", effective_state: \"proxy:GET /api/settings/log-level\""+gui+"}\n")(s)
		}
	}
	return []control{
		{id: "NC03", defect: "customer_managed setting with no API", want: "auto_prune: customer_managed capability has no api_write surface",
			code: autoPrune, manifest: withCapability(t, autoPruneCap)},
		{id: "NC03b", defect: "new capability recorded as debt instead of built", want: "auto_prune: debt grew", code: autoPrune,
			manifest: func(s string) string {
				s = withCapability(t, autoPruneCap)(s)
				return edit(t, s, "debt:\n", "debt:\n  - capability: maint.recovery.auto_prune\n    root_cause: RC1\n    missing: [\"api_read\", \"api_write\", \"gui\", \"effective_state\", \"tests.applies\", \"tests.rbac\", \"tests.audit\", \"tests.persists\", \"tests.invalid\", \"tests.gui\"]\n")
			}},
		{id: "NC04a", defect: "customer_managed with API but no GUI", want: "proxy.logging.level: customer_managed capability has no gui surface", manifest: logLevel("")},
		{id: "NC04b", defect: "GUI surface declared, no control bound", want: `no control carries data-capability="proxy.logging.level"`,
			manifest: logLevel(", gui: \"proxy.logging.level\"")},
		{id: "NC05a", defect: "GUI control posts to an unregistered route", want: "calls PUT /api/maintenance-agent/policy, which is not a registered admin route",
			frontend: "api\tsrc/api/zz_nc.ts:3\tPUT\t/api/maintenance-agent/policy\tapiRequest\n"},
		{id: "NC05b", defect: "GUI control bound to a misspelled capability", want: `binds unknown capability "maint.recovery.resume_interupted_gate"`,
			frontend: "binding\tsrc/zz_nc.tsx:1\t\tmaint.recovery.resume_interupted_gate\t\n"},
	}
}

// 11-12: internal and secret controls exposed.
func exposureControls(t *testing.T) []control {
	t.Helper()
	internal := func(extra string) func(string) string {
		return func(s string) string {
			s = edit(t, s, "      - \"env:proxy:CULVERT_C2_ENFORCE\"\n", "")
			s = edit(t, s, "  - id: baseline.proxy.env\n    class: unclassified\n    owner: platform\n    claims:\n", "")
			return withCapability(t, "  - id: proxy.internal.c2_enforce\n    class: internal_invariant\n    owner: security\n    claims: [\"env:proxy:CULVERT_C2_ENFORCE\"]\n    rationale: \"route metadata enforcement mode\"\n"+extra)(s)
		}
	}
	openapiProbe := func(prop string) map[string]func(string) string {
		return map[string]func(string) string{"api/openapi/openapi.yaml": func(s string) string {
			return edit(t, s, "components:\n", "components:\n  x-nc-probe:\n    type: object\n    properties:\n"+prop)
		}}
	}
	return []control{
		{id: "NC11a", defect: "internal invariant given an API write surface", want: "internal_invariant capability must not have a api_write surface",
			manifest: internal("    surfaces: {api_write: \"proxy:PUT /api/settings/log-level\"}\n")},
		{id: "NC11b", defect: "internal invariant bound to a GUI control", want: "exposes internal_invariant capability proxy.internal.c2_enforce in the GUI",
			manifest: internal(""), frontend: "binding\tsrc/zz_nc.tsx:1\t\tproxy.internal.c2_enforce\t\n"},
		{id: "NC11c", defect: "operator-documented key misclassified as internal (to dodge surfaces)", want: "documented to operators in packaging/agent/config.example.toml",
			manifest: func(s string) string {
				s = edit(t, s, "      - \"file:maint:toml:interrupted_settle\"\n", "")
				return withCapability(t, "  - id: maint.recovery.settle\n    class: internal_invariant\n    owner: maintenance-agent\n    claims: [\"file:maint:toml:interrupted_settle\"]\n    rationale: \"timing invariant\"\n")(s)
			}},
		{id: "NC11d", defect: "internal invariant placed in the API schema", want: "internal_invariant capability proxy.internal.c2_enforce is exposed in the API schema",
			manifest: internal(""), files: openapiProbe("      c2:\n        type: string\n        x-culvert-capability: proxy.internal.c2_enforce\n")},
		{id: "NC12a", defect: "secret given a read surface", want: "secret capability must not have a api_read surface",
			manifest: func(s string) string {
				return edit(t, s, "  - id: proxy.secret.session_secret\n    class: secret\n    owner: security\n",
					"  - id: proxy.secret.session_secret\n    class: secret\n    owner: security\n    surfaces: {api_read: \"proxy:GET /api/session-secret\"}\n")
			}},
		{id: "NC12b", defect: "secret in an API schema without writeOnly", want: "secret proxy.secret.session_secret is not writeOnly",
			files: openapiProbe("      secret:\n        type: string\n        x-culvert-capability: proxy.secret.session_secret\n")},
	}
}

// 13: removed management coverage.
func coverageControls(t *testing.T) []control {
	t.Helper()
	backupsTest := func(f func(string) string) map[string]func(string) string {
		return map[string]func(string) string{"backups_api_test.go": f}
	}
	return []control{
		{id: "NC13a", defect: "operational action loses its API surface", want: "maint.action.backup: surface api_write changed or removed",
			manifest: func(s string) string { return edit(t, s, "      api_write: \"proxy:POST /api/backups\"\n", "") }},
		{id: "NC13b", defect: "customer_managed downgraded to readonly_state", want: "class changed customer_managed -> readonly_state",
			manifest: func(s string) string {
				return edit(t, s, "  - id: maint.recovery.runtime_recovery\n    class: customer_managed\n", "  - id: maint.recovery.runtime_recovery\n    class: readonly_state\n")
			}},
		{id: "NC13c", defect: "capability deleted from the manifest", want: "maint.action.rollback: capability removed",
			manifest: func(s string) string {
				s = edit(t, s, "  - id: maint.action.rollback\n    class: operational_action\n    owner: maintenance-agent\n    claims:\n      - \"route:maint:POST /v1/rollbacks\"\n", "")
				return edit(t, s, "  - capability: maint.action.rollback\n    root_cause: RC3-agent-actions-not-proxied\n    missing: [\"api_write\", \"tests.rbac\", \"tests.audit\"]\n", "")
			}},
		{id: "NC13d", defect: "registered RBAC test deleted/renamed", want: "TestAPIBackupsCreate_RequiresAdmin is not defined",
			files: backupsTest(func(s string) string {
				return edit(t, s, "func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {", "func testAPIBackupsCreateRequiresAdminRemoved(t *testing.T) {")
			})},
		{id: "NC13e", defect: "registered RBAC test made skippable", want: "TestAPIBackupsCreate_RequiresAdmin can skip itself",
			files: backupsTest(func(s string) string {
				return edit(t, s, "func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {", "func TestAPIBackupsCreate_RequiresAdmin(t *testing.T) {\n\tif true {\n\t\tt.Skip(\"flaky\")\n\t}")
			})},
		{id: "NC13f", defect: "test dropped from the manifest (function kept)", want: "maint.action.backup: test rbac changed or removed",
			manifest: func(s string) string {
				return edit(t, s, "    tests:\n      rbac: {file: \"backups_api_test.go\", name: \"TestAPIBackupsCreate_RequiresAdmin\"}\n", "")
			}},
	}
}

// 14: unapproved exemptions and baseline growth. Signature verification
// itself (a key outside the BASE allowed signers approves nothing) is
// TestApprovalSignatures; here the approvals list is what the trusted
// workflow would pass in after it.
func exemptionControls(t *testing.T) []control {
	t.Helper()
	ex := func(s string) string { return edit(t, s, "exemptions: []\n", exemptionAutoPrune) }
	signedOriginal := func(*Manifest) []string {
		m, err := ParseManifest([]byte(ex(string(fixtureManifest(t)))))
		if err != nil {
			t.Fatal(err)
		}
		return []string{ExemptionDigest(&m.Exemptions[0])}
	}
	return []control{
		{id: "NC14a", defect: "new exemption without owner approval", want: "EX-001: new or changed exemption without an owner approval", code: autoPrune, manifest: ex},
		{id: "NC14b", defect: "exemption 'approved' with a key not in the base signer list", want: "EX-001: new or changed exemption without an owner approval",
			code: autoPrune, manifest: ex, approve: func(*Manifest) []string { return nil }},
		{id: "NC14c", defect: "POSITIVE CONTROL: exemption with a valid owner signature passes", want: "", code: autoPrune, manifest: ex,
			approve: func(h *Manifest) []string { return []string{ExemptionDigest(&h.Exemptions[0])} }},
		{id: "NC14d", defect: "approved exemption widened after signing", want: "EX-001: new or changed exemption without an owner approval", code: autoPrune,
			manifest: func(s string) string {
				s = edit(t, s, "      - \"env:proxy:CULVERT_C2_ENFORCE\"\n", "")
				return edit(t, ex(s), "claims: [\"file:maint:toml:auto_prune\"]", "claims: [\"file:maint:toml:auto_prune\", \"env:proxy:CULVERT_C2_ENFORCE\"]")
			}, approve: signedOriginal},
		{id: "NC14e", defect: "exemption beyond the 180-day horizon", want: "exemption expiry beyond the 180-day horizon", code: autoPrune,
			manifest: func(s string) string { return edit(t, ex(s), "expires: \"2027-03-01\"", "expires: \"2028-01-01\"") }},
		{id: "NC14f", defect: "new key slipped into the frozen unclassified baseline", want: "unclassified baseline may not gain claims", code: autoPrune,
			manifest: func(s string) string {
				return edit(t, s, "      - \"file:maint:toml:log_retention_days\"\n", "      - \"file:maint:toml:log_retention_days\"\n      - \"file:maint:toml:auto_prune\"\n")
			}},
		{id: "NC14g", defect: "new setting declared 'bootstrap' to avoid API/GUI duties, unapproved", want: "entering low-requirement class bootstrap needs an owner approval",
			code: autoPrune, manifest: withCapability(t, "  - id: maint.recovery.auto_prune\n    class: bootstrap\n    owner: maintenance-agent\n    claims: [\"file:maint:toml:auto_prune\"]\n"+
				"    surfaces: {effective_state: \"proxy:GET /api/maintenance-agent\"}\n    doc: \"packaging/agent/config.example.toml\"\n    approval_expires: \"2027-01-15\"\n")},
	}
}

// 15: attempts to weaken or bypass the gate itself.
func gateControls(t *testing.T) []control {
	t.Helper()
	return []control{
		{id: "NC15a", defect: "PR adds itself to the owner list", want: "EX-002: exemption needs a reason and an accountable owner from the base manifest", code: autoPrune,
			manifest: func(s string) string {
				s = edit(t, s, "owners: [\"maintenance-agent\", \"control-plane\", \"security\", \"platform\"]", "owners: [\"maintenance-agent\", \"control-plane\", \"security\", \"platform\", \"me\"]")
				return edit(t, s, "exemptions: []\n", "exemptions:\n  - id: EX-002\n    claims: [\"file:maint:toml:auto_prune\"]\n    reason: \"mine\"\n    owner: me\n    expires: \"2027-01-01\"\n")
			}},
		{id: "NC15b", defect: "new binary declared a 'tool' in the same PR", want: "unclassified binary example.com/culvert/cmd/ncagent",
			code: map[string]func(string) string{"cmd/ncagent/main.go": func(string) string {
				return "package main\n\nimport \"os\"\n\nfunc main() { _ = os.Getenv(\"CULVERT_NC_AGENT\") }\n"
			}},
			manifest: func(s string) string {
				return edit(t, s, "tools:\n", "tools:\n  - path: \"example.com/culvert/cmd/ncagent\"\n    reason: \"just a tool\"\n")
			}},
		{id: "NC15c", defect: "invented class name", want: `class "customer_mgd" is not a known class`,
			manifest: func(s string) string { return edit(t, s, "class: break_glass", "class: customer_mgd") }},
		{id: "NC15d", defect: "misspelled manifest field (silently dropped requirement)", want: "manifest does not parse",
			manifest: func(s string) string {
				return edit(t, s, "    surfaces:\n      effective_state: \"proxy:GET /api/maintenance-agent\"\n", "    surface:\n      effective_state: \"proxy:GET /api/maintenance-agent\"\n")
			}},
		{id: "NC15e", defect: "route registered on the mux outside the uiRoutes table", want: `unclassified route "proxy:/api/nc-backdoor"`,
			code: map[string]func(string) string{"main.go": func(s string) string {
				return edit(t, s, "\tmux.HandleFunc(\"/\",", "\tmux.HandleFunc(\"/api/nc-backdoor\", func(http.ResponseWriter, *http.Request) {})\n\tmux.HandleFunc(\"/\",")
			}}},
		{id: "NC15f", defect: "GUI bypasses the gated API client", want: "direct fetch() outside the gated client: bypasses the gated API client",
			frontend: "bypass\tsrc/api/zz_nc.ts:1\t\t\tdirect fetch() outside the gated client\n"},
		{id: "NC15g", defect: "debt entry deleted without delivering the test", want: `proxy.secret.kek: secret capability has no "redacted" behavioural test`,
			manifest: func(s string) string {
				return edit(t, s, "  - capability: proxy.secret.kek\n    root_cause: RC5-contract-tests-unregistered\n    missing: [\"tests.redacted\"]\n", "")
			}},
		{id: "NC15h", defect: "manifest deleted", want: "manifest missing", manifest: func(string) string { return "" }},
		// Added with the production port: discovery scope comes from the
		// BASE manifest, so dropping a product from the head does not hide it.
		{id: "NC15i", defect: "product dropped from the head manifest to shrink discovery", want: `unclassified env "proxy:CULVERT_NC_DIRECT"`,
			code: ncEnv("package main\n\nimport \"os\"\n\nfunc ncDirect() string { return os.Getenv(\"CULVERT_NC_DIRECT\") }\n"),
			manifest: func(s string) string {
				return edit(t, s, "  - component: proxy\n    module_dir: \".\"\n    main: \"example.com/culvert\"\n", "")
			}},
	}
}
