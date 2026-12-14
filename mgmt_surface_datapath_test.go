package main

// mgmt_surface_datapath_test.go — the data-path probes of the Management
// Surface Contract harness (ADR-0066 design §16.6, last row; product contract
// MGT-001).
//
// A capability that changes traffic handling declares Traffic in its binding
// row, and its engine a Probe: a request driven through main's production
// proxy handler (the handler buildAndStartProxyServer serves:
// routeProxyListenerBuiltin, then handleRequest) over a real listener, whose
// enforcement outcome is read off the wire and the request log, never off the
// owner. For such a row the harness requires (phase datapath) that the proxy
// does NOT enforce a Valid value before its accepted write and DOES after it,
// and it probes the proxy again after a restart of the default deployment and
// after a real data-plane apply.
//
// Why the owner accessor (Effective) is not enough: it calls the owning
// package directly (dpiScanner.Scan, sslBypass.Matches), so a proxy that
// stopped consulting the owner, or consults a stale copy of it, passes every
// other phase. Two self-test faults keep the probes honest:
//
//   - stale-datapath replaces the owner with a copy holding the engine's seed
//     for the duration of each probe, while it holds every accepted value
//     otherwise: a proxy that consults a stale owner. The datapath phase must
//     fail. Because the owner itself is replaced, a Probe that only read the
//     owner would fail too, so this fault alone cannot tell a real probe from
//     an owner read.
//   - unwired-proxy points the probe at a stand-in forward proxy that relays
//     without policy, SSL bypass, interception or DPI and writes no request
//     log, while the owner keeps every accepted value throughout. A Probe
//     that drives the request through the proxy it is given and reads the
//     outcome off the wire fails the datapath phase; a Probe that reads the
//     owner instead stays green, and the self-test fails for it.
//
// Everything here is test-side: the proxy, the CA and the origins are
// in-process, on loopback, and restored on cleanup.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// mgmtProbeSNI is the server name every probe handshake through an
// intercepted tunnel offers: the proxy mints its leaf for the SNI, and the
// client trusts ONLY the proxy CA, so a handshake that verifies proves the
// tunnel was intercepted (MITM), and one that does not was not.
const mgmtProbeSNI = "mgt001-probe.test"

// mgmtProbeOrigins are the loopback addresses the probes' TLS origins listen
// on. A CONNECT target must be dialable, so the SSL-bypass probe hosts are
// loopback IP literals (Linux routes all of 127.0.0.0/8 to lo): 127.0.0.1
// serves the DPI probe content, 127.0.0.2 and 127.0.0.3 are the SSL-bypass
// probe hosts.
var mgmtProbeOrigins = []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}

// mgmtPlainBody is what the default-action probe's HTTP origin answers.
const mgmtPlainBody = "mgt001 plain origin"

// mgmtProxy is the real proxy request path the data-path probes drive.
type mgmtProxy struct {
	addr    string                      // the proxy listener
	roots   *x509.CertPool              // the proxy CA only
	origins map[string]*httptest.Server // TLS origins by IP
	plain   *httptest.Server            // the default-action probe's HTTP origin
	// content is what every TLS origin answers: the probe stores it before
	// its request, so the origins never reflect request input. Shared by the
	// unwired view, whose probes are answered by the same origins.
	content *atomic.Pointer[[]byte]
	// unwired is the view of this fixture through the stand-in proxy of
	// self-test fault unwired-proxy (nil unless that fault is armed).
	unwired *mgmtProxy
}

// newMgmtProxy starts main's production proxy handler on a loopback listener,
// with a fresh in-memory proxy CA, TLS origins on mgmtProbeOrigins and one
// allow+inspect policy rule per origin, naming its exact IP: the probe hosts
// of the inspection rows are intercepted, and the default-action probe's host
// (localhost) matches no rule, so only the default action decides it.
//
// Stage-1 authentication: the session's accounts are admin-console accounts,
// which do not authenticate proxy traffic (owner Decision 2), so with the
// Default outcome the gateway refuses every probe with 407. The fixture
// configures the supported "unauthenticated access" posture instead (the
// default authentication outcome Exempt, restored on cleanup): requests carry
// no identity and Stage-2 policy (rules, then the default action) decides,
// which is exactly what the probes observe. The policy store and the default
// action are restored by the session's isolate.
func newMgmtProxy(t *testing.T) *mgmtProxy {
	t.Helper()
	allowLoopbackTunnel(t)
	_, roots := setupInspectCA(t)
	p := &mgmtProxy{roots: roots, origins: map[string]*httptest.Server{}, content: new(atomic.Pointer[[]byte])}
	cfg.mu.Lock()
	prevOutcome := cfg.defaultAuthOutcome
	cfg.defaultAuthOutcome = OutcomeExempt
	cfg.mu.Unlock()
	t.Cleanup(func() {
		cfg.mu.Lock()
		cfg.defaultAuthOutcome = prevOutcome
		cfg.mu.Unlock()
	})
	for _, ip := range mgmtProbeOrigins {
		p.origins[ip] = mgmtStartOrigin(t, ip, p.served)
	}
	p.plain = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, mgmtPlainBody)
	}))
	t.Cleanup(p.plain.Close)
	policyStore.ReplaceAll(nil)
	for i, ip := range mgmtProbeOrigins {
		policyStore.Add(PolicyRule{
			Priority: i + 1, Name: "mgt001-inspect-" + ip, DestFQDN: ip,
			Action: ActionAllow, SSLAction: SSLInspect, TLSSkipVerify: true, // the origins are self-signed
		})
	}
	p.addr = mgmtStartProxyListener(t)
	return p
}

// mgmtStartProxyListener serves the handler buildAndStartProxyServer builds
// for startProxy, and on cleanup waits (bounded) for every handler to return:
// httptest's Close does not wait for hijacked tunnels.
func mgmtStartProxyListener(t *testing.T) string {
	t.Helper()
	return mgmtServe(t, buildAndStartProxyServer(&startupState{fc: &FileConfig{}}).Handler)
}

// mgmtServe serves h on a loopback listener and on cleanup waits (bounded)
// for every handler to return.
func mgmtServe(t *testing.T, h http.Handler) string {
	t.Helper()
	var inFlight sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		defer inFlight.Done()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() { inFlight.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	return srv.Listener.Addr().String()
}

// served returns the content the probe stored for the origins (empty before
// any probe stored one).
func (p *mgmtProxy) served() []byte {
	if b := p.content.Load(); b != nil {
		return *b
	}
	return nil
}

// mgmtStartOrigin starts a self-signed TLS origin on ip that answers every
// request with content() as text/html (content the DPI stage scans).
func mgmtStartOrigin(t *testing.T, ip string, content func() []byte) *httptest.Server {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatalf("listen on %s for a probe origin: %v", ip, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(content())
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// tunnel opens a CONNECT tunnel to target through the proxy.
func (p *mgmtProxy) tunnel(target string) (net.Conn, error) {
	raw, err := dialTimeout(p.addr)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("write CONNECT: %w", err)
	}
	if err := readCONNECT200(raw); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return raw, nil
}

// handshake runs a client TLS handshake, offering sni and trusting only
// roots, over a fresh tunnel to target.
func (p *mgmtProxy) handshake(target, sni string, roots *x509.CertPool) (*tls.Conn, error) {
	raw, err := p.tunnel(target)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, &tls.Config{RootCAs: roots, ServerName: sni, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(context.Background()); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("client TLS handshake: %w", err)
	}
	return tc, nil
}

// inspectedGET has the origins serve content and fetches it from the origin
// on ip through an intercepted tunnel (the handshake verifies against the
// proxy CA alone, so the response passed through the proxy's inspection). It
// returns the response status and body.
func (p *mgmtProxy) inspectedGET(ip string, content []byte) (code int, body string, err error) {
	p.content.Store(&content)
	tc, err := p.handshake(p.origins[ip].Listener.Addr().String(), mgmtProbeSNI, p.roots)
	if err != nil {
		return 0, "", err
	}
	defer tc.Close()
	if _, err := fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", mgmtProbeSNI); err != nil {
		return 0, "", fmt.Errorf("write inspected request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return 0, "", fmt.Errorf("read inspected response: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, "", fmt.Errorf("read inspected body: %w", err)
	}
	return resp.StatusCode, string(raw), nil
}

// mgmtLogEntry waits (bounded) for a request-log entry that match accepts in
// the probe's own ring and returns it.
func mgmtLogEntry(match func(*LogEntry) bool) (LogEntry, bool) {
	deadline := time.Now().Add(3 * time.Second)
	for {
		entries := logGet()
		for i := range entries {
			if match(&entries[i]) {
				return entries[i], true
			}
		}
		if time.Now().After(deadline) {
			return LogEntry{}, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ── Probes ──────────────────────────────────────────────────────────────────

// mgmtDPIProbe fetches response content carrying v (and nothing else a bound
// pattern matches) from an intercepted origin through the proxy. The proxy's
// DPI stage blocks it when a pattern matching v is in force: the client reads
// the 403 inside the intercepted tunnel and the request log holds a
// DPI_BLOCKED entry naming the matched pattern, which the probe returns. ""
// means the content was delivered unblocked.
func mgmtDPIProbe(_ *testing.T, p *mgmtProxy, v string) string {
	defer reqlog.SwapRingForTest()()
	code, body, err := p.inspectedGET("127.0.0.1", mgmtDPIPayload(v))
	if err != nil {
		return "probe failed: " + err.Error()
	}
	switch {
	case code == http.StatusOK && body == string(mgmtDPIPayload(v)):
		return ""
	case code == http.StatusForbidden:
		e, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.Status == "DPI_BLOCKED" })
		if !ok {
			return fmt.Sprintf("403 %q without a DPI_BLOCKED request-log entry", body)
		}
		return e.ActionTaken
	}
	return fmt.Sprintf("unexpected response %d %q", code, body)
}

// mgmtSSLBypassProbe sends a CONNECT for the probe host of v to an origin the
// policy inspects, and reports whether the proxy tunnelled it without
// interception: v when the client's handshake fails against the proxy CA and
// succeeds against the origin's own certificate (a raw tunnel to the real
// origin), "" when it verifies against the proxy CA (intercepted), and a
// description of anything else.
func mgmtSSLBypassProbe(t *testing.T, p *mgmtProxy, v string) string {
	t.Helper()
	srv := p.origins[mgmtSSLBypassHost(t, v)]
	target := srv.Listener.Addr().String()
	tc, mitmErr := p.handshake(target, mgmtProbeSNI, p.roots)
	if mitmErr == nil {
		_ = tc.Close()
		return ""
	}
	tc, err := p.handshake(target, "example.com", upstreamCertPool(t, srv)) // httptest's certificate names example.com
	if err != nil {
		return fmt.Sprintf("neither intercepted (%v) nor tunnelled (%v)", mitmErr, err)
	}
	_ = tc.Close()
	return v
}

// mgmtDefaultActionProbe sends a plain HTTP request through the proxy to a
// host no policy rule names (localhost; the probe rules name IP literals), so
// only the default action decides it, and returns the action the proxy
// applied: "allow" when the origin's answer came back and the request log
// records the default-allow, "deny" when the proxy answered 403 and the
// request log records POLICY_DEFAULT_DENY, and a description of anything
// else (a rule that matched is not the default action).
func mgmtDefaultActionProbe(t *testing.T, p *mgmtProxy, _ string) string {
	t.Helper()
	defer reqlog.SwapRingForTest()()
	_, port, err := net.SplitHostPort(p.plain.Listener.Addr().String())
	if err != nil {
		t.Fatalf("default-action probe origin address: %v", err)
	}
	proxyURL := &url.URL{Scheme: "http", Host: p.addr}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:"+port+"/mgt001", http.NoBody)
	if err != nil {
		t.Fatalf("build default-action probe: %v", err)
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "probe failed: " + err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	switch {
	case resp.StatusCode == http.StatusOK && string(body) == mgmtPlainBody:
		if _, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.RuleMatched == "default-allow" }); ok {
			return "allow"
		}
		return "allowed without a default-allow request-log entry (a rule matched)"
	case resp.StatusCode == http.StatusForbidden:
		if _, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.Status == "POLICY_DEFAULT_DENY" }); ok {
			return "deny"
		}
		return "403 without a POLICY_DEFAULT_DENY request-log entry (a rule matched)"
	}
	return fmt.Sprintf("unexpected response %d %q", resp.StatusCode, strings.TrimSpace(string(body)))
}

// ── Harness hooks ───────────────────────────────────────────────────────────

// mgmtTrafficProblem is why a Traffic row cannot run its data-path proof
// ("" when it can): a row that declares it changes traffic handling must
// bind a probe through the real proxy, so the proof cannot be dropped by
// leaving the engine's Probe out.
func mgmtTrafficProblem(b *binding) string {
	if b.Traffic && b.Engine.Probe == nil {
		return b.Capability + ": the binding declares Traffic but its engine has no Probe: the data-path proof (design §16.6) cannot run"
	}
	return ""
}

// dataPath probes v through the real proxy. Armed with stale-datapath, the
// proxy reads, for the duration of the probe, a copy of the owner that holds
// the engine's seed only (what a proxy that consults a stale or unwired owner
// sees), while the owner itself keeps every accepted value. Armed with
// unwired-proxy, the probe is given the stand-in proxy instead of the real
// one, and the owner is left alone.
func (s *mgmtSession) dataPath(t *testing.T, b *binding, v string) string {
	t.Helper()
	p := s.proxy
	switch s.armedFault() {
	case mgmtFaultStaleDataPath:
		defer b.Engine.Hold()()
		mgmtInstallSeeded(t, b, t.TempDir())
	case mgmtFaultUnwiredProxy:
		if p.unwired == nil {
			t.Fatalf("%s: unwired-proxy is armed but the run started no stand-in proxy", b.Capability)
		}
		p = p.unwired
	}
	return b.Engine.Probe(t, p, v)
}

// ── Self-test fault unwired-proxy ───────────────────────────────────────────

// newMgmtUnwiredProxy starts the stand-in of self-test fault unwired-proxy
// and returns p's view through it: the same CA, origins and origin content,
// with the probes' requests sent to the stand-in instead of the proxy.
//
// The stand-in is a forward proxy with nothing of Culvert in it: it relays a
// CONNECT as a raw tunnel to the origin and a plain request to the plain
// origin, applies no policy, SSL bypass, interception or DPI, and writes no
// request log. What a real Probe then sees is what an unwired proxy does:
// every CONNECT tunnelled (SSL bypass: every probe host already "bypassed"
// before its write), no interception (DPI: the proxy-CA handshake fails), and
// a plain request answered with no default-action log entry. The stand-in
// reaches only the fixture's own origins, by the addresses it registered,
// and never dials a destination a request names.
func newMgmtUnwiredProxy(t *testing.T, p *mgmtProxy) *mgmtProxy {
	t.Helper()
	tunnels := map[string]string{}
	for _, srv := range p.origins {
		a := srv.Listener.Addr().String()
		tunnels[a] = a
	}
	plainAddr := p.plain.Listener.Addr().String()
	_, port, err := net.SplitHostPort(plainAddr)
	if err != nil {
		t.Fatalf("unwired proxy: plain origin address: %v", err)
	}
	plain := map[string]string{"localhost:" + port: plainAddr, plainAddr: plainAddr}
	addr := mgmtServe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			mgmtRelayTunnel(w, tunnels[r.Host])
			return
		}
		mgmtRelayPlain(w, r, plain[r.Host])
	}))
	return &mgmtProxy{addr: addr, roots: p.roots, origins: p.origins, plain: p.plain, content: p.content}
}

// mgmtRelayTunnel answers a CONNECT with 200 and splices the client to target
// until either side closes ("" refuses with 502: not a fixture origin).
func mgmtRelayTunnel(w http.ResponseWriter, target string) {
	if target == "" {
		http.Error(w, "not a probe origin", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	up, err := dialTimeout(target)
	if err != nil {
		http.Error(w, "dial origin", http.StatusBadGateway)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = up.Close()
		_ = conn.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
	<-done
	_ = up.Close()
	_ = conn.Close()
	<-done
}

// mgmtRelayPlain fetches the plain origin at target with the request's method
// and returns its answer as is ("" refuses with 502: not the fixture origin).
func mgmtRelayPlain(w http.ResponseWriter, r *http.Request, target string) {
	if target == "" {
		http.Error(w, "not the probe origin", http.StatusBadGateway)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+target+"/", http.NoBody)
	if err != nil {
		http.Error(w, "build origin request", http.StatusBadGateway)
		return
	}
	tr := &http.Transport{DisableKeepAlives: true} // Proxy nil: straight to the origin
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		http.Error(w, "origin request", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// mgmtProbeBefore requires that the proxy does not already enforce v before
// its write: otherwise the probe after it could not tell an applied write
// from one that never reached the data path.
func mgmtProbeBefore(t *testing.T, s *mgmtSession, b *binding, v string, rec *mgmtRecord) {
	t.Helper()
	if !b.Traffic {
		return
	}
	got := s.dataPath(t, b, v)
	rec.check(mgmtPhaseDataPath, got != v, "before the write of %q a request through the proxy already enforces it: the data-path probe could not tell", v)
}

// mgmtProbeEnforced requires a request through the proxy to enforce every
// value in force, recorded under phase.
func mgmtProbeEnforced(t *testing.T, s *mgmtSession, b *binding, phase, when string, values []string, rec *mgmtRecord) {
	t.Helper()
	if !b.Traffic {
		return
	}
	for _, v := range values {
		got := s.dataPath(t, b, v)
		rec.check(phase, got == v, "%s, a request through the proxy enforces %q for %q", when, got, v)
	}
}
