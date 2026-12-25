package surface

// Executable regressions for the legacy GUI extractor (frontend/legacy.js),
// in the spirit of the ASTRA rounds: every way a call could be dropped is a
// negative control that must surface as a row the checker fails or reports.
// They run the real extractor under Node, so they need node and the
// TypeScript compiler (NODE_PATH, as the trusted job sets it, or the
// repository's frontend/node_modules); without them they skip.

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// legacyNode returns node and NODE_PATH, or skips.
func legacyNode(t *testing.T) (node, nodePath string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the legacy extractor cannot be exercised here")
	}
	nodePath = os.Getenv("NODE_PATH")
	if nodePath == "" {
		nodePath, _ = filepath.Abs("../../../frontend/node_modules")
	}
	probe := exec.CommandContext(context.Background(), node, "-e", `require("typescript")`) // #nosec G204 -- fixed probe
	probe.Env = append(os.Environ(), "NODE_PATH="+nodePath)
	if probe.Run() != nil {
		t.Skip("the TypeScript compiler is not resolvable (set NODE_PATH): the legacy extractor cannot be exercised here")
	}
	return node, nodePath
}

// runLegacyRepo runs legacy.js against repo and returns its raw TSV.
func runLegacyRepo(t *testing.T, repo string) string {
	t.Helper()
	node, nodePath := legacyNode(t)
	script, err := filepath.Abs("frontend/legacy.js")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), node, script, repo) // #nosec G204 -- fixed script, test-written tree
	cmd.Env = append(os.Environ(), "NODE_PATH="+nodePath, "NODE_OPTIONS=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("legacy.js failed: %v\n%s", err, stderr.String())
	}
	return string(out)
}

// legacyHelpers is the page's API helper section, in the shape of the real
// static/index.html (api() serialises object bodies, apiFetch() does not).
const legacyHelpers = `<script nonce="n">
const BASE = '';
async function api(path, opts={}) {
  const o = {...opts};
  if (o.body && typeof o.body === 'object') o.body = JSON.stringify(o.body);
  const r = await fetch(BASE + path, o);
  return r.json();
}
async function apiFetch(path, opts={}) {
  return fetch(BASE + path, opts);
}
</script>
`

// runLegacyPage runs the extractor on a page made of the helpers and body,
// and returns its rows.
func runLegacyPage(t *testing.T, body string) []string {
	t.Helper()
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, LegacyGUIPath), "<!doctype html>\n<html><body>\n"+legacyHelpers+body+"\n</body></html>\n")
	return strings.Split(strings.TrimSpace(runLegacyRepo(t, repo)), "\n")
}

func hasRow(rows []string, want string) bool {
	for _, r := range rows {
		if strings.Contains(r, want) {
			return true
		}
	}
	return false
}

func rowsOf(rows []string, kind string) []string {
	var out []string
	for _, r := range rows {
		if strings.HasPrefix(r, kind+"\t") {
			out = append(out, r)
		}
	}
	return out
}

// The positive baseline: helper calls with their method, literal path and
// body keys, a wrapper resolved at its callers, a pure path builder inlined,
// an appended query, a link, and positions that are lines of the HTML file
// (the helpers end on line 14, so the body's lines are known).
func TestLegacyExtract_CallsMethodsKeysAndHTMLLines(t *testing.T) {
	rows := runLegacyPage(t, `<a href="/api/linked">x</a>
<script>
async function load() { return api('/api/ok'); }
async function save(mode) { await api('/api/security', {method: 'POST', body: {ipFilterMode: mode, ipAdd: ''}}); }
function upstreamCall(method, path, body) { return apiFetch(path, {method, body: JSON.stringify(body)}); }
async function edit(id) { await upstreamCall('PUT', '/api/items/' + id, {name: 'x'}); }
function withVersion(p) { return p + '?v=' + 1; }
async function del() { await api(withVersion('/api/policy'), {method: 'DELETE'}); }
async function q(tenant) { var u = '/api/mcp/decisions?tenant=' + tenant; u += '&x=1'; return api(u); }
function download() { const a = document.createElement('a'); a.href = '/api/export?format=' + 'csv'; a.click(); }
</script>`)
	for _, want := range []string{
		"legacy-api\tstatic/index.html:15\tGET\t/api/linked\tmarkup href\t",
		"legacy-api\tstatic/index.html:17\tGET\t/api/ok\tapi\t",
		"legacy-api\tstatic/index.html:18\tPOST\t/api/security\tapi\tipAdd,ipFilterMode",
		"legacy-api\tstatic/index.html:20\tPUT\t/api/items/{…}\tupstreamCall>apiFetch\tname",
		"legacy-api\tstatic/index.html:22\tDELETE\t/api/policy?v=1\tapi\t",
		"legacy-api\tstatic/index.html:23\tGET\t/api/mcp/decisions?tenant={…}\tapi\t",
		"legacy-api\tstatic/index.html:24\tGET\t/api/export?format=csv\tnavigation (href)\t",
	} {
		if !hasRow(rows, want) {
			t.Errorf("missing row %q in:\n%s", want, strings.Join(rows, "\n"))
		}
	}
	if len(rowsOf(rows, "legacy-issue"))+len(rowsOf(rows, "legacy-hidden"))+len(rowsOf(rows, "legacy-bypass")) != 0 {
		t.Errorf("a clean page produced issue, hidden or bypass rows:\n%s", strings.Join(rows, "\n"))
	}
	if !hasRow(rows, "legacy-source\tstatic/index.html\t\t") {
		t.Errorf("no source row:\n%s", strings.Join(rows, "\n"))
	}
}

// Negative control: a raw transport outside the helpers is a bypass row
// (with its enclosing function) AND its call is still extracted.
func TestLegacyExtract_RawTransportIsBypassAndStillExtracted(t *testing.T) {
	rows := runLegacyPage(t, `<script>
async function logout() { await fetch('/api/auth/logout', {method: 'POST', body: JSON.stringify({all: true})}); }
async function qualified() { await window.fetch('/api/w'); await globalThis['fetch']('/api/g'); }
function stream() { return new EventSource('/api/events'); }
function beacon(d) { navigator.sendBeacon('/api/beacon', d); }
function xhr() { const x = new XMLHttpRequest(); x.open('PUT', '/api/xhr'); x.send(); }
</script>`)
	for _, want := range []string{
		"legacy-bypass\tstatic/index.html:16\tfetch\t\tlogout",
		"legacy-api\tstatic/index.html:16\tPOST\t/api/auth/logout\tfetch\tall",
		"legacy-bypass\tstatic/index.html:17\tfetch\t\tqualified",
		"legacy-api\tstatic/index.html:17\tGET\t/api/w\tfetch",
		"legacy-api\tstatic/index.html:17\tGET\t/api/g\tfetch",
		"legacy-bypass\tstatic/index.html:18\tEventSource\t\tstream",
		"legacy-api\tstatic/index.html:18\tGET\t/api/events\tEventSource",
		"legacy-bypass\tstatic/index.html:19\tsendBeacon\t\tbeacon",
		"legacy-api\tstatic/index.html:19\tPOST\t/api/beacon\tsendBeacon",
		"legacy-bypass\tstatic/index.html:20\tXMLHttpRequest\t\txhr",
		"legacy-api\tstatic/index.html:20\tPUT\t/api/xhr\tXMLHttpRequest",
	} {
		if !hasRow(rows, want) {
			t.Errorf("missing row %q in:\n%s", want, strings.Join(rows, "\n"))
		}
	}
}

// Negative control: a computed path is a DYNAMIC row, never dropped and
// never guessed; a computed method or body is DYNAMIC too.
func TestLegacyExtract_ComputedPathIsDynamicNotDropped(t *testing.T) {
	rows := runLegacyPage(t, `<script>
function target() { return location.hash.slice(1); }
async function a(state) { await api(target()); }
async function b(state) { await api(state.url, {method: state.m, body: state.body}); }
async function c(isNew) { await api(isNew ? '/api/a' : '/api/b'); }
</script>`)
	for _, want := range []string{
		"legacy-api\tstatic/index.html:17\tGET\tDYNAMIC\tapi\t",
		"legacy-api\tstatic/index.html:18\tDYNAMIC\tDYNAMIC\tapi\tDYNAMIC",
		"legacy-api\tstatic/index.html:19\tGET\tDYNAMIC\tapi\t",
	} {
		if !hasRow(rows, want) {
			t.Errorf("missing row %q in:\n%s", want, strings.Join(rows, "\n"))
		}
	}
}

// Negative controls (ASTRA style): every way of reaching a helper or a
// transport the extractor cannot follow is a legacy-hidden row, which the
// checker always fails.
func TestLegacyExtract_ObfuscatedCallsAreHidden(t *testing.T) {
	for name, tc := range map[string]struct{ js, want string }{
		"helper aliased":           {"const f = api; f('/api/x');", "api used as a value"},
		"helper in an array":       {"[api][0]('/api/x');", "api used as a value"},
		"helper in an object":      {"const o = {go: apiFetch}; o.go('/api/x');", "apiFetch used as a value"},
		"helper through a comma":   {"(0, api)('/api/x');", "api used as a value"},
		"helper passed along":      {"function call(fn) { return fn('/api/x'); } call(api);", "api used as a value"},
		"helper .call":             {"api.call(null, '/api/x');", "api used as a value"},
		"fetch aliased":            {"const g = fetch; g('/api/x');", "fetch used as a value"},
		"fetch .apply":             {"fetch.apply(window, ['/api/x']);", "fetch used as a value"},
		"window.fetch as a value":  {"const h = window.fetch; h('/api/x');", "window.fetch read as a value"},
		"window['fetch'] value":    {"const k = window['fetch']; k('/api/x');", "fetch read as a value"},
		"computed global member":   {"const n = 'fe' + 'tch'; window[n]('/api/x');", "computed member of window"},
		"wrapper aliased":          {"function get(u) { return api(u); } const g2 = get; g2('/api/x');", "get used as a value"},
		"eval":                     {"eval(\"api('/api/x')\");", "eval: code built from strings"},
		"Function constructor":     {"new Function(\"api('/api/x')\")();", "Function: code built from strings"},
		"string timer":             {"setTimeout(\"api('/api/x')\", 1);", "runs a string as code"},
		"window.eval":              {"window.eval(\"api('/api/x')\");", "eval: code built from strings"},
		"self['eval'] call":        {"self['eval'](\"api('/api/x')\");", "eval: code built from strings"},
		"window.setTimeout string": {"window.setTimeout(\"api('/api/x')\", 1);", "runs a string as code"},
		"window.api":               {"window.api('/api/x');", "window.api: a page helper or wrapper reached through the global object"},
		"globalThis['apiFetch']":   {"globalThis['apiFetch']('/api/x');", "globalThis.apiFetch: a page helper or wrapper"},
		"window.wrapper":           {"function get(u) { return api(u); } window.get('/api/x');", "window.get: a page helper or wrapper"},
		"dynamic import":           {"import('/evil.js');", "dynamic import()"},
		"script element":           {"document.body.appendChild(document.createElement('script'));", "creates a script element"},
		"computed tag":             {"function mk(t) { return document.createElement(t); } mk('scr' + 'ipt');", "creates an element whose tag is not a literal"},
		"document.write":           {"document.write('<script src=x><\\/script>');", "document.write"},
		"contextual fragment":      {"document.createRange().createContextualFragment('<b>x</b>');", "createContextualFragment"},
	} {
		t.Run(name, func(t *testing.T) {
			rows := runLegacyPage(t, "<script>\n"+tc.js+"\n</script>")
			if !hasRow(rowsOf(rows, "legacy-hidden"), tc.want) {
				t.Fatalf("want a hidden row %q, got:\n%s", tc.want, strings.Join(rows, "\n"))
			}
		})
	}
	// Controls: a function timer, a literal element and a shadowing local
	// that is not the helper are not hidden calls.
	rows := runLegacyPage(t, `<script>
setTimeout(() => api('/api/t'), 1);
window.setTimeout(() => 1, 5);
window.location.hash;
const div = document.createElement('div');
function f(api) { return api; }
if (typeof EventSource === 'undefined') {}
</script>`)
	if h := rowsOf(rows, "legacy-hidden"); len(h) != 0 {
		t.Fatalf("controls reported as hidden: %v", h)
	}
	if !hasRow(rows, "legacy-api\tstatic/index.html:16\tGET\t/api/t\tapi") {
		t.Fatalf("a call in a timer callback is not extracted:\n%s", strings.Join(rows, "\n"))
	}
}

// Negative controls: a page the extractor cannot read with certainty is a
// legacy-issue row, and nothing is extracted from a page with a script that
// does not parse (a partial reading is no reading).
func TestLegacyExtract_UnreadablePagesFailClosed(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"script does not parse":  {"<script>\nfunction broken( { api('/api/x');\n</script>", "script does not parse"},
		"module syntax":          {"<script>\nexport const x = 1;\n</script>", "uses module syntax in a classic script"},
		"external script":        {`<script src="evil.js"></script>`, `external script "evil.js" is not analysed`},
		"unknown script type":    {`<script type="text/x-later">api('/api/x')</script>`, "is not a type the extractor classifies"},
		"double-escaped script":  {"<script>\nvar s = '<!--<script>';\napi('/api/x');\n</script>\napi('/api/y');</script>", "the HTML script-data escape states"},
		"unterminated script":    {"<script>\napi('/api/x');\n", "unterminated script element"},
		"unterminated comment":   {"<!-- <script>api('/api/x')</script>", "unterminated HTML comment"},
		"srcdoc":                 {`<iframe srcdoc="<script>parent.api('/api/x')</script>"></iframe>`, "srcdoc attribute"},
		"inline handler parses":  {`<button onclick="fetch('/api/inline')">x</button>`, ""},
		"javascript: URL parses": {`<a href="javascript:fetch('/api/jsurl')">x</a>`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			rows := runLegacyPage(t, tc.body)
			if tc.want == "" {
				// An inline handler or javascript: URL is read as script:
				// its raw fetch is a bypass row and an extracted call.
				if len(rowsOf(rows, "legacy-bypass")) == 0 || len(rowsOf(rows, "legacy-issue")) != 0 {
					t.Fatalf("an inline script was not read:\n%s", strings.Join(rows, "\n"))
				}
				return
			}
			if !hasRow(rowsOf(rows, "legacy-issue"), tc.want) {
				t.Fatalf("want an issue row %q, got:\n%s", tc.want, strings.Join(rows, "\n"))
			}
			if tc.want == "script does not parse" && len(rowsOf(rows, "legacy-api")) != 0 {
				t.Fatalf("rows extracted from a page that does not parse:\n%s", strings.Join(rows, "\n"))
			}
		})
	}
	// The helpers missing or declared twice: no call can be resolved.
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, LegacyGUIPath), "<script>\nfetch('/api/x');\n</script>\n")
	if out := runLegacyRepo(t, repo); !strings.Contains(out, "helper api() is not declared as a top-level function") {
		t.Fatalf("a page without the helpers is not an issue:\n%s", out)
	}
	rows := runLegacyPage(t, "<script>\nasync function api(p) { return fetch(p); }\n</script>")
	if !hasRow(rowsOf(rows, "legacy-issue"), "helper api() is declared more than once") {
		t.Fatalf("a redeclared helper is not an issue:\n%s", strings.Join(rows, "\n"))
	}
}

// The channel's input missing, unreadable or empty: an issue row, which the
// checker fails (TestLegacy_FailsClosed covers its side).
func TestLegacyExtract_MissingOrEmptyPageIsAnIssue(t *testing.T) {
	repo := t.TempDir()
	if out := runLegacyRepo(t, repo); !strings.Contains(out, "legacy-issue\tstatic/index.html\t\t\tstatic/index.html is missing") {
		t.Fatalf("a missing page is not an issue:\n%s", out)
	}
	writeFile(t, filepath.Join(repo, "elsewhere.html"), legacyHelpers)
	if err := os.MkdirAll(filepath.Join(repo, "static"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../elsewhere.html", filepath.Join(repo, LegacyGUIPath)); err != nil {
		t.Fatal(err)
	}
	if out := runLegacyRepo(t, repo); !strings.Contains(out, "reached through a symlink: refused") {
		t.Fatalf("a symlinked page was followed:\n%s", out)
	}
	if err := os.Remove(filepath.Join(repo, LegacyGUIPath)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, LegacyGUIPath), "")
	if out := runLegacyRepo(t, repo); !strings.Contains(out, "no inline script: the legacy GUI channel found nothing to read") {
		t.Fatalf("an empty page is not an issue:\n%s", out)
	}
}

// data-capability bindings from markup, setAttribute, dataset and markup in
// strings; a non-literal value is DYNAMIC (the checker fails it).
func TestLegacyExtract_Bindings(t *testing.T) {
	rows := runLegacyPage(t, `<button data-capability="cap.markup">x</button>
<script>
function bind(el, v) {
  el.setAttribute('data-capability', 'cap.attr');
  el.dataset.capability = 'cap.dataset';
  el.innerHTML = '<select data-capability="cap.string"></select>';
  el.setAttribute('data-capability', v);
}
</script>`)
	for _, want := range []string{
		"legacy-binding\tstatic/index.html:15\t\tcap.markup\tmarkup",
		"legacy-binding\tstatic/index.html:18\t\tcap.attr\tsetAttribute",
		"legacy-binding\tstatic/index.html:19\t\tcap.dataset\tdataset.capability",
		"legacy-binding\tstatic/index.html:20\t\tcap.string\tmarkup in a string",
		"legacy-binding\tstatic/index.html:21\t\tDYNAMIC\tsetAttribute",
	} {
		if !hasRow(rows, want) {
			t.Errorf("missing row %q in:\n%s", want, strings.Join(rows, "\n"))
		}
	}
}

// The real static/index.html, read by the real extractor: the page parses
// with no issue and no hidden call; the CDR Audit tab's request-log read
// (GET /api/logs with a status filter, which replaced the unrouted
// GET /api/requests of RC4, design §3) is extracted with its query; the
// IP-filter save sends the ipFilterMode key; and the maintenance-agent
// editor's controls carry their capabilities' bindings.
func TestLegacyExtract_RealPage(t *testing.T) {
	rows := strings.Split(strings.TrimSpace(runLegacyRepo(t, "../../..")), "\n")
	if n := len(rowsOf(rows, "legacy-issue")) + len(rowsOf(rows, "legacy-hidden")); n != 0 {
		t.Fatalf("the real page has %d issue/hidden rows:\n%s", n, strings.Join(append(rowsOf(rows, "legacy-issue"), rowsOf(rows, "legacy-hidden")...), "\n"))
	}
	if n := len(rowsOf(rows, "legacy-api")); n < 300 {
		t.Fatalf("only %d calls extracted from the real page", n)
	}
	for _, want := range []string{
		"\tGET\t/api/logs?status={…}&limit=200\tapi\t",
		"\tPOST\t/api/security\tapi\tipFilterMode",
		"\tPUT\t/api/maintenance-agent/policy\tapiFetch\tconfirm,expected_revision,set,unset",
		"\t\tmaint.recovery.reconcile_on_startup\tsetAttribute",
		"\t\tmaint.recovery.resume_interrupted_gate\tsetAttribute",
		"\t\tmaint.recovery.runtime_recovery\tsetAttribute",
	} {
		if !hasRow(rows, want) {
			t.Errorf("the real page lacks %q", want)
		}
	}
}

// Negative controls: a wrapper or inlined builder that changes its own
// parameter (assignment, compound or logical assignment, destructuring,
// for-in/of, a closure, a write through arguments, or a property write on a
// body) must not be read as the caller's argument. The request it makes is
// not the argument's: it is DYNAMIC (matched by site), never the argument's
// path, method or keys reported as the actual request, which would let a
// registered route hide a disconnected control.
func TestLegacyExtract_MutatedParameterIsNotTheArgument(t *testing.T) {
	for name, tc := range map[string]struct{ js, forbid, want string }{
		"reassigned":         {"function get(u) { u = '/api/missing'; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"compound":           {"function get(u) { u += '/x'; return api(u); } get('/api/existing');", "\t/api/existing", "\tGET\tDYNAMIC\tget>api\t"},
		"logical assignment": {"function get(u) { u ??= '/api/missing'; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"in a branch":        {"function get(u, alt) { if (alt) { u = '/api/missing'; } return api(u); } get('/api/existing', true);", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"in a closure":       {"function get(u) { const f = () => { u = '/api/missing'; }; f(); return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"destructuring":      {"function get(u) { [u] = ['/api/missing']; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"for-of":             {"function get(u, list) { for (u of list) {} return api(u); } get('/api/existing', ['/api/missing']);", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"arguments write":    {"function get(u) { arguments[0] = '/api/missing'; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"arguments pattern":  {"function get(u) { [arguments[0]] = ['/api/missing']; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"arguments escape":   {"function reset(a) { a[0] = '/api/missing'; } function get(u) { reset(arguments); return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"default parameter":  {"function get(u = '/api/default') { u = '/api/missing'; return api(u); } get('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\tget>api\t"},
		"nested wrapper":     {"function inner(u) { u = '/api/missing'; return api(u); } function outer(p) { return inner(p); } outer('/api/existing');", "\t/api/existing\t", "\tGET\tDYNAMIC\touter>inner>api\t"},
		"inlined builder":    {"function build(p) { p = '/api/missing'; return p; } async function go() { await api(build('/api/existing')); }", "\t/api/existing\t", "\tGET\tDYNAMIC\tapi\t"},
		"method":             {"function call(m) { m = 'DELETE'; return api('/api/existing', {method: m}); } call('GET');", "\tGET\t/api/existing\t", "\tDYNAMIC\t/api/existing\tcall>api\t"},
		"body reassigned":    {"function post(b) { b = {other: 1}; return api('/api/existing', {method: 'POST', body: b}); } post({mine: 1});", "\tpost>api\tmine", "\tPOST\t/api/existing\tpost>api\tDYNAMIC"},
		"body property":      {"function post(b) { b.added = 1; return api('/api/existing', {method: 'POST', body: b}); } post({mine: 1});", "\tpost>api\tmine\n", "\tPOST\t/api/existing\tpost>api\tadded,mine"},
	} {
		t.Run(name, func(t *testing.T) {
			rows := runLegacyPage(t, "<script>\n"+tc.js+"\n</script>")
			api := rowsOf(rows, "legacy-api")
			if bad := rowsOf(rows, "legacy-issue"); len(bad) != 0 {
				t.Fatalf("issue rows: %v", bad)
			}
			if !hasRow(api, "static/index.html:16"+tc.want) {
				t.Errorf("want a row %q, got:\n%s", tc.want, strings.Join(api, "\n"))
			}
			if strings.Contains(strings.Join(api, "\n")+"\n", tc.forbid) {
				t.Errorf("the caller's argument is reported as the request (%q):\n%s", tc.forbid, strings.Join(api, "\n"))
			}
		})
	}
	// Controls: a parameter that is only read (arguments.length and
	// arguments[k] included), or a same-named parameter of another function
	// that is changed, keeps the caller's literal.
	rows := runLegacyPage(t, `<script>
function get(u) { let x; if (arguments.length > 1 && arguments[1]) { [x = arguments[0]] = []; } return api(u); } get('/api/existing');
function other(u) { u = '/api/missing'; return u; }
function post(b) { return api('/api/kept', {method: 'POST', body: b}); } post({mine: 1});
</script>`)
	for _, want := range []string{
		"legacy-api\tstatic/index.html:16\tGET\t/api/existing\tget>api\t",
		"legacy-api\tstatic/index.html:18\tPOST\t/api/kept\tpost>api\tmine",
	} {
		if !hasRow(rows, want) {
			t.Errorf("missing control row %q in:\n%s", want, strings.Join(rows, "\n"))
		}
	}
}
