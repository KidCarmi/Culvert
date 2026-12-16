package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/reqlog"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// ─────────────────────────────────────────────────────────────────────────────
// SWG-901 — SOCKS5 Stage-2 policy: shared helpers, the retired-key contract,
// metrics and ATYP counting. Enforcement semantics are pinned in
// socks5_policy_enforce_test.go and socks5_parity_test.go; the retirement of
// the shadow mode in socks5_shadow_retired_test.go.
// ─────────────────────────────────────────────────────────────────────────────

// installPolicyForTest replaces the rulebase and the default action, restoring
// both (conventions: rules and default action together).
func installPolicyForTest(t *testing.T, rules []PolicyRule, defaultAction string) {
	t.Helper()
	snapshotPolicyStoreForTest(t)
	prev := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(prev) })
	policyStore.ReplaceAll(rules)
	setDefaultPolicyAction(defaultAction)
}

// Test-side verdict labels (the metric's verdict label values).
const (
	socks5VerdictAllow = "allow"
	socks5VerdictBlock = "block"
)

// verdictLabel renders a verdict as the metric labels it.
func verdictLabel(v socks5Verdict) string {
	if v.refuse {
		return socks5VerdictBlock
	}
	return socks5VerdictAllow
}

// policyCounters is a point-in-time copy of the evidence counters, for deltas:
// decisions is indexed [refused][reason] (reason: rule, default,
// inspection_unsupported).
type policyCounters struct {
	decisions [2][3]int64
	atyp      [3]int64
}

func readPolicyCounters() policyCounters {
	var c policyCounters
	for v := range socks5PolicyDecisions {
		for r := range socks5PolicyDecisions[v] {
			c.decisions[v][r] = socks5PolicyDecisions[v][r].Load()
		}
	}
	for i := range socks5PolicyATYP {
		c.atyp[i] = socks5PolicyATYP[i].Load()
	}
	return c
}

func (c policyCounters) minus(o policyCounters) policyCounters {
	var d policyCounters
	for v := range c.decisions {
		for r := range c.decisions[v] {
			d.decisions[v][r] = c.decisions[v][r] - o.decisions[v][r]
		}
	}
	for i := range c.atyp {
		d.atyp[i] = c.atyp[i] - o.atyp[i]
	}
	return d
}

// startEchoServerForTest serves an echo on 127.0.0.1 and returns its port.
func startEchoServerForTest(t *testing.T) uint16 {
	t.Helper()
	ln, err := ctxListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return uint16(port) // #nosec G115 -- ephemeral port < 65536
}

// allowLoopbackSOCKS5ForTest lets the SOCKS5 SSRF guard admit the loopback echo
// server: loopback is dropped from the guard table and the guard's resolver
// answers 127.0.0.1 for any name (the dial itself still uses the OS resolver,
// which is why domain destinations in these tests are "localhost").
func allowLoopbackSOCKS5ForTest(t *testing.T) {
	t.Helper()
	t.Cleanup(ssrf.AllowLoopbackForTest())
	t.Cleanup(ssrf.SetLookupHostForTest(func(context.Context, string) ([]string, error) {
		return []string{"127.0.0.1"}, nil
	}))
}

// socks5RequestFrame encodes a no-auth CONNECT for host with the given ATYP.
func socks5RequestFrame(t *testing.T, atyp byte, host string, port uint16) []byte {
	t.Helper()
	req := []byte{0x05, 0x01, 0x00, atyp}
	switch atyp {
	case socks5ATYPIPv4:
		ip := net.ParseIP(host).To4()
		if ip == nil {
			t.Fatalf("%q is not an IPv4 literal", host)
		}
		req = append(req, ip...)
	case socks5ATYPIPv6:
		ip := net.ParseIP(strings.Trim(host, "[]")).To16()
		if ip == nil {
			t.Fatalf("%q is not an IPv6 literal", host)
		}
		req = append(req, ip...)
	default:
		req = append(req, byte(len(host))) // #nosec G115 -- test hosts are short
		req = append(req, host...)
	}
	return append(req, byte(port>>8), byte(port&0xff))
}

// socks5ConnectATYP performs the no-auth greeting and a CONNECT, returning the
// reply code and the open client connection (closed at test end).
func socks5ConnectATYP(t *testing.T, addr string, atyp byte, host string, port uint16) (byte, net.Conn) {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatalf("greeting read: %v", err)
	}
	if _, err := conn.Write(socks5RequestFrame(t, atyp, host, port)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("reply read: %v", err)
	}
	return reply[1], conn
}

// assertTunnelEchoes proves the tunnel carries bytes end to end.
func assertTunnelEchoes(t *testing.T, conn net.Conn) {
	t.Helper()
	const payload = "swg-901-shadow-payload"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("tunnel echoed %q, want %q", got, payload)
	}
}

// ── Differential: shadow verdict == CONNECT verdict ─────────────────────────

// differentialRules is one rulebase exercising wildcard/case/IP/IPv6/source/
// auth-source/unknown-action/empty-action matching. Installed directly (not via
// ReplaceAll) because the unknown-action row is exactly the shape ReplaceAll
// refuses, and the runtime still has to fail closed on one that got in.
func differentialRules() []*PolicyRule {
	return []*PolicyRule{
		{Priority: 1, Name: "d-drop-gambling", DestFQDN: "*.gambling.example", Action: ActionDrop},
		{Priority: 2, Name: "d-block-exact", DestFQDN: "blocked.example.com", Action: ActionBlockPage},
		{Priority: 3, Name: "d-allow-corp-src", SourceIP: "10.1.0.0/16", DestFQDN: "*.corp.example", Action: ActionAllow},
		{Priority: 4, Name: "d-drop-corp", DestFQDN: "*.corp.example", Action: ActionDrop},
		{Priority: 5, Name: "d-redirect", DestFQDN: "redirect.example", Action: ActionRedirect, RedirectURL: "https://portal.example.com/"},
		{Priority: 6, Name: "d-allow-okta", AuthSource: "okta", DestFQDN: "*.okta-only.example", Action: ActionAllow},
		{Priority: 7, Name: "d-unknown", DestFQDN: "weird.example", Action: PolicyAction("Quarantine")},
		{Priority: 8, Name: "d-empty-action", DestFQDN: "legacy-empty.example", Action: ""},
		{Priority: 9, Name: "d-drop-v6", DestFQDN: "2001:db8::66", Action: ActionDrop},
		{Priority: 10, Name: "d-allow-ip", DestFQDN: "198.51.100.7", Action: ActionAllow},
		{Priority: 11, Name: "d-allow-org", DestFQDN: "*.example.org", Action: ActionAllow},
		{Priority: 12, Name: "d-block-v4", DestFQDN: "203.0.113.50", Action: ActionBlockPage},
	}
}

// ── Non-accounting ─────────────────────────────────────────────────────────

// ruleMetHitsForTest reads ruleMet's hit cell for name (0 when unregistered).
func ruleMetHitsForTest(name string) int64 {
	ruleMet.mu.RLock()
	defer ruleMet.mu.RUnlock()
	if p := ruleMet.hits[name]; p != nil {
		return *p
	}
	return 0
}

// ── Default (no key) ───────────────────────────────────────────────────────

// TestSOCKS5PolicyMode_DefaultEnforces pins SWG-901: a node that configures
// the SOCKS5 listener is decided by Stage-2 policy with no setting at all.
// With a rule that drops every destination, both a domain and an IPv4
// destination are refused, the rule is charged, and the enforce series appear
// on /metrics. A mutant restoring an unenforced path serves them and fails here.
func TestSOCKS5PolicyMode_DefaultEnforces(t *testing.T) {
	setupProxyTest(t)
	_ = captureLoggerForTest(t)
	installSOCKS5PolicyMode("", true)
	resetSOCKS5PolicyListenerForTest()
	t.Cleanup(resetSOCKS5PolicyListenerForTest)
	noteSOCKS5PolicyListener(1080)
	installPolicyForTest(t, []PolicyRule{{Priority: 1, Name: "default-drop-all", DestFQDN: "*", Action: ActionDrop}}, "deny")
	t.Cleanup(reqlog.SwapRingForTest())
	allowLoopbackSOCKS5ForTest(t)
	port := startEchoServerForTest(t)
	ln := startSOCKS5Listener(t)

	for _, d := range []struct {
		atyp byte
		host string
	}{{socks5ATYPDomain, "localhost"}, {socks5ATYPIPv4, "127.0.0.1"}} {
		got := socks5Try(t, ln.Addr().String(), d.atyp, d.host, port)
		assertEnforceReply(t, got, socks5NoReply) // Drop: RST, as CONNECT drops
	}
	if hits := ruleHitsForTest(t, "default-drop-all"); hits < 2 {
		t.Errorf("the drop-all rule was charged %d time(s), want 2", hits)
	}
	if body := scrapeMetricsNoToken(t); !strings.Contains(body, `culvert_socks5_policy_decisions_total{mode="enforce"`) {
		t.Error("SOCKS5 must expose the enforce series on /metrics")
	}
}

// scrapeMetricsNoToken renders /metrics with the bearer token cleared.
func scrapeMetricsNoToken(t *testing.T) string {
	t.Helper()
	prev := metricsToken
	metricsToken = ""
	t.Cleanup(func() { metricsToken = prev })
	w := httptest.NewRecorder()
	handleMetrics(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("handleMetrics status = %d", w.Code)
	}
	return w.Body.String()
}

// ── ATYP ───────────────────────────────────────────────────────────────────

// TestSOCKS5PolicyHost_StripsIPv6Brackets pins the evaluator input form.
func TestSOCKS5PolicyHost_StripsIPv6Brackets(t *testing.T) {
	for in, want := range map[string]string{
		"[2001:db8::1]": "2001:db8::1",
		"[::1]":         "::1",
		"192.0.2.1":     "192.0.2.1",
		"example.com":   "example.com",
		"[":             "[",
		"[]":            "",
		"":              "",
	} {
		if got := socks5PolicyHost(in); got != want {
			t.Errorf("socks5PolicyHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestClassifySOCKS5Policy pins the verdict mapping, including the fail-closed
// unknown action and the empty action that canonicalizes to Allow.
func TestClassifySOCKS5Policy(t *testing.T) {
	cases := []struct {
		rule         *PolicyRule
		defaultAllow bool
		verdict      string
		reason       string
	}{
		{nil, true, socks5VerdictAllow, socks5ReasonDefault},
		{nil, false, socks5VerdictBlock, socks5ReasonDefault},
		{&PolicyRule{Action: ActionAllow}, false, socks5VerdictAllow, socks5ReasonRule},
		{&PolicyRule{Action: "allow"}, false, socks5VerdictAllow, socks5ReasonRule},
		{&PolicyRule{Action: ""}, false, socks5VerdictAllow, socks5ReasonRule},
		{&PolicyRule{Action: ActionDrop}, true, socks5VerdictBlock, socks5ReasonRule},
		{&PolicyRule{Action: ActionBlockPage}, true, socks5VerdictBlock, socks5ReasonRule},
		{&PolicyRule{Action: ActionRedirect}, true, socks5VerdictBlock, socks5ReasonRule},
		{&PolicyRule{Action: "Quarantine"}, true, socks5VerdictBlock, socks5ReasonRule},
	}
	for _, c := range cases {
		got := classifySOCKS5Policy(c.rule, c.defaultAllow)
		if verdictLabel(got) != c.verdict || got.reason != c.reason {
			t.Errorf("classify(%+v, defaultAllow=%v) = %s/%s, want %s/%s", c.rule, c.defaultAllow, verdictLabel(got), got.reason, c.verdict, c.reason)
		}
	}
}

// ── Log hygiene (SEC-SOCKS5-LOG-1 extended to the shadow line) ──────────────

// ── Configuration ──────────────────────────────────────────────────────────

func loadConfigForTest(t *testing.T, yaml string) (*FileConfig, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return loadFileConfig(path)
}

// TestSOCKS5Policy_MetricsExposition pins the series through the real /metrics
// handler: exactly the bounded label set, the mode label fixed at "enforce"
// (unchanged series identity for existing dashboards), no would_block verdict,
// and the counter values.
func TestSOCKS5Policy_MetricsExposition(t *testing.T) {
	resetSOCKS5PolicyListenerForTest()
	t.Cleanup(resetSOCKS5PolicyListenerForTest)
	noteSOCKS5PolicyListener(1080) // the families exist only on a node with the listener
	body := scrapeMetricsNoToken(t)
	c := readPolicyCounters()
	d := c.decisions
	series := func(verdict, reason string, n int64) string {
		return `culvert_socks5_policy_decisions_total{mode="enforce",verdict="` + verdict + `",reason="` + reason + `"} ` + strconv.FormatInt(n, 10)
	}
	for _, line := range []string{
		"# TYPE culvert_socks5_policy_decisions_total counter",
		series(socks5VerdictAllow, "rule", d[0][0]),
		series(socks5VerdictAllow, "default", d[0][1]),
		series(socks5VerdictBlock, "rule", d[1][0]),
		series(socks5VerdictBlock, "default", d[1][1]),
		series(socks5VerdictBlock, "inspection_unsupported", d[1][2]),
		"# TYPE culvert_socks5_requests_total counter",
		`culvert_socks5_requests_total{atyp="ipv4"} ` + strconv.FormatInt(c.atyp[0], 10),
		`culvert_socks5_requests_total{atyp="ipv6"} ` + strconv.FormatInt(c.atyp[1], 10),
		`culvert_socks5_requests_total{atyp="domain"} ` + strconv.FormatInt(c.atyp[2], 10),
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("/metrics missing %q", line)
		}
	}
	if n := strings.Count(body, "culvert_socks5_policy_decisions_total{"); n != 5 {
		t.Errorf("decisions series = %d, want exactly 5 (bounded labels)", n)
	}
	// Scoped to SOCKS5 series: other owners legitimately emit would_block
	// (the MCP shadow evaluator's outcome label), and whether their families
	// are present depends on which tests ran earlier in the process.
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "culvert_socks5_") && (strings.Contains(l, "would_block") || strings.Contains(l, `mode="shadow"`)) {
			t.Errorf("/metrics still carries a SOCKS5 shadow series: %q", l)
		}
	}
	if n := strings.Count(body, "culvert_socks5_requests_total{"); n != 3 {
		t.Errorf("requests series = %d, want exactly 3 (bounded labels)", n)
	}
}

// TestSOCKS5Policy_CountsATYP sends one CONNECT per address type and requires
// one count per type. The IPv6 destination may fail to dial on a runner without
// IPv6 loopback; it is counted at the policy stage, before the dial, and the
// test asserts only that it was not refused by policy (no 0x02).
func TestSOCKS5Policy_CountsATYP(t *testing.T) {
	setupProxyTest(t)
	captureLoggerForTest(t)
	installPolicyForTest(t, nil, "allow")
	t.Cleanup(reqlog.SwapRingForTest())
	allowLoopbackSOCKS5ForTest(t)
	port := startEchoServerForTest(t)
	ln := startSOCKS5Listener(t)

	for _, d := range []struct {
		atyp byte
		host string
		idx  int
	}{{socks5ATYPIPv4, "127.0.0.1", 0}, {socks5ATYPIPv6, "[::1]", 1}, {socks5ATYPDomain, "localhost", 2}} {
		before := readPolicyCounters()
		reply, _ := socks5ConnectATYP(t, ln.Addr().String(), d.atyp, d.host, port)
		if reply == 0x02 {
			t.Errorf("%s refused with 0x02 (ruleset) under default allow with no rules", d.host)
		}
		delta := readPolicyCounters().minus(before)
		var want [3]int64
		want[d.idx] = 1
		if delta.atyp != want {
			t.Errorf("ATYP 0x%02x (%s): atyp delta = %v, want %v", d.atyp, d.host, delta.atyp, want)
		}
		if delta.decisions[0][1] != 1 {
			t.Errorf("ATYP 0x%02x (%s): expected one allow/default decision, got %+v", d.atyp, d.host, delta.decisions)
		}
	}
}

// TestSOCKS5PolicyMode_ConfigKey pins load-time handling of the retired key:
// absent, empty and "enforce" load (enforce is inert); "shadow", "legacy" and
// any other value stop startup naming the key. Values are case-sensitive.
func TestSOCKS5PolicyMode_ConfigKey(t *testing.T) {
	cases := []struct{ name, yaml, wantErr string }{
		{"absent", "proxy:\n  socks5_port: 1080\n", ""},
		{"empty_string_is_absent", "proxy:\n  socks5_policy_mode: \"\"\n", ""},
		{"enforce_inert", "proxy:\n  socks5_policy_mode: enforce\n", ""},
		{"shadow_retired", "proxy:\n  socks5_policy_mode: shadow\n", `"shadow" was retired`},
		{"legacy_retired", "proxy:\n  socks5_policy_mode: legacy\n", `"legacy" was retired`},
		{"enforce_case_sensitive", "proxy:\n  socks5_policy_mode: Enforce\n", `got "Enforce"`},
		{"shadow_case_sensitive", "proxy:\n  socks5_policy_mode: Shadow\n", `got "Shadow"`},
		{"garbage", "proxy:\n  socks5_policy_mode: observe\n", `got "observe"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadConfigForTest(t, c.yaml)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) || !strings.Contains(err.Error(), socks5PolicyModeKey) {
				t.Fatalf("load error = %v, want one naming %s and containing %q", err, socks5PolicyModeKey, c.wantErr)
			}
		})
	}
}

// TestInstallSOCKS5PolicyMode pins the startup announcement: the enforce line
// when the listener is configured, nothing at all when it is not and the key
// is absent (an ordinary appliance's startup output is unchanged), and a
// "retired" line for any configured key, honoured or not.
func TestInstallSOCKS5PolicyMode(t *testing.T) {
	cases := []struct {
		raw      string
		listener bool
		wantLogs []string
	}{
		{"", true, []string{"inspection_unsupported"}},
		{"", false, nil},
		{"enforce", true, []string{"is retired and has no effect", "inspection_unsupported"}},
		{"enforce", false, []string{"is retired and has no effect"}},
		{"shadow", true, []string{"value shadow is not honoured", "inspection_unsupported"}},
		{"legacy", false, []string{"value legacy is not honoured"}},
	}
	for _, c := range cases {
		t.Run(c.raw+"/"+strconv.FormatBool(c.listener), func(t *testing.T) {
			sink := captureLoggerForTest(t)
			installSOCKS5PolicyMode(c.raw, c.listener)
			logs := sink.String()
			if len(c.wantLogs) == 0 && logs != "" {
				t.Fatalf("install logged %q; startup output must be unchanged", logs)
			}
			for _, want := range c.wantLogs {
				if !strings.Contains(logs, want) {
					t.Errorf("install log %q missing %q", logs, want)
				}
			}
		})
	}
}
