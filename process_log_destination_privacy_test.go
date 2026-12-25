package main

// Compliance finding F-020: with the destination-privacy posture on, the
// traffic record carries a keyed token, but the process log and the OTLP span
// still carried the destination in clear. These tests drive the production
// emitters, so they compile and FAIL against the code before the fix.

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	f020Host   = "clinic-portal.f020.example"
	f020Key    = "0123456789abcdef0123456789abcdef"
	f020Client = "198.51.100.7"
)

// f020PostureOn turns the posture on with a fixed key and returns the token
// the traffic record would carry for f020Host.
func f020PostureOn(t *testing.T) string {
	t.Helper()
	swapTrafficKey(t, []byte(f020Key))
	swapDecRedact(t, true)
	tok := pseudonymizeHost(f020Host)
	if !strings.HasPrefix(tok, "h_") {
		t.Fatalf("fixture: token %q is not a keyed pseudonym", tok)
	}
	return tok
}

func f020PolicyEmitters() map[string]func(host string) {
	return map[string]func(string){
		"allow": func(h string) {
			logPolicyAllow("r1", 10, f020Client, "CONNECT", h+":443", "dest=any", "req-1", "alice")
		},
		"block": func(h string) { logPolicyBlock("r1", 10, f020Client, h, "dest=any", "req-1", "alice") },
		"drop":  func(h string) { logPolicyDrop("r1", 10, f020Client, h, "dest=any", "req-1", "alice") },
		"redirect": func(h string) {
			logPolicyRedirect("r1", 10, f020Client, h, "https://portal.invalid/b", "dest=any", "req-1", "alice")
		},
	}
}

func TestF020_PolicyDecisionLine_CarriesTokenWhenPostureOn(t *testing.T) {
	tok := f020PostureOn(t)
	for name, emit := range f020PolicyEmitters() {
		out := captureLogger(t, func() { emit(f020Host) })
		if strings.Contains(out, f020Host) {
			t.Errorf("%s: process log carries the plaintext destination with the posture on: %s", name, out)
		}
		if !strings.Contains(out, `"`+tok+`"`) {
			t.Errorf("%s: process log does not carry the traffic-record token %q: %s", name, tok, out)
		}
		// Identity and client IP are outside the posture and must be untouched.
		if !strings.Contains(out, f020Client) || !strings.Contains(out, "identity=alice") {
			t.Errorf("%s: a field outside the posture changed: %s", name, out)
		}
	}
}

func TestF020_PolicyDecisionLine_PlaintextWhenPostureOff(t *testing.T) {
	swapDecRedact(t, false)
	for name, emit := range f020PolicyEmitters() {
		out := captureLogger(t, func() { emit(f020Host) })
		if !strings.Contains(out, f020Host) {
			t.Errorf("%s: posture off must log the destination as before: %s", name, out)
		}
	}
}

func TestF020_PolicyDecisionLine_FailsClosedWithoutKey(t *testing.T) {
	swapTrafficKey(t, nil)
	swapDecRedact(t, true)
	out := captureLogger(t, func() { f020PolicyEmitters()["allow"](f020Host) })
	if strings.Contains(out, f020Host) || !strings.Contains(out, `"`+redactedSentinel+`"`) {
		t.Errorf("posture on with no key must log the sentinel, never plaintext: %s", out)
	}
}

func TestF020_HTTPFileBlockLine_CarriesTokenWhenPostureOn(t *testing.T) {
	tok := f020PostureOn(t)
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+f020Host+"/dl/"+f020Host+"/setup.exe", http.NoBody)
	r.RemoteAddr = f020Client + ":40000"
	out := captureLogger(t, func() {
		serveHTTPFileBlock(httptest.NewRecorder(), r, ".exe", "resp cd", ProxyIdentity{})
	})
	if strings.Contains(out, f020Host) {
		t.Errorf("FILE_BLOCKED line carries the plaintext destination (host or path echo): %s", out)
	}
	if !strings.Contains(out, tok) {
		t.Errorf("FILE_BLOCKED line does not carry the token %q: %s", tok, out)
	}
}

func f020Span(host string) SpanRecord {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+"/", http.NoBody)
	return requestSpan(r, time.Now(), SSLBypass, nil, host+":8443", f020Client)
}

func TestF020_OTLPSpan_CarriesTokenWhenPostureOn(t *testing.T) {
	tok := f020PostureOn(t)
	sp := f020Span(f020Host)
	if sp.Host != tok {
		t.Errorf("span Host = %q with the posture on; want the traffic-record token %q", sp.Host, tok)
	}
	// Client IP is outside the posture: no setting covers it.
	if sp.ClientIP != f020Client {
		t.Errorf("span ClientIP = %q; want %q unchanged", sp.ClientIP, f020Client)
	}
}

func TestF020_OTLPSpan_PlaintextWhenPostureOff(t *testing.T) {
	swapDecRedact(t, false)
	if got, want := f020Span(f020Host).Host, f020Host+":8443"; got != want {
		t.Errorf("span Host = %q with the posture off; want %q unchanged", got, want)
	}
}

func TestF020_OTLPSpan_FailsClosedWithoutKey(t *testing.T) {
	swapTrafficKey(t, nil)
	swapDecRedact(t, true)
	if got := f020Span(f020Host).Host; got != redactedSentinel {
		t.Errorf("span Host = %q with the posture on and no key; want the sentinel", got)
	}
}

// f020RequestPathFiles are the files whose process-log lines name the
// destination of proxied traffic.
var f020RequestPathFiles = []string{
	"proxy.go", "proxy_http.go", "proxy_tunnel.go", "proxy_tunnel_h2.go", "socks5.go",
	"proxy_host_bounds.go", "cdr_proxy.go", "scanner.go", "security_scan.go", "geoip.go",
}

// A new log line that prints the destination through sanitizeLog, or prints a
// raw error beside a destination, bypasses the posture. This keeps the next
// such line from reintroducing the finding.
func TestF020_RequestPathLogLinesRouteDestinationThroughPosture(t *testing.T) {
	fset := token.NewFileSet()
	checked := 0
	for _, name := range f020RequestPathFiles {
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && f020IsLogCall(call) {
				checked++
				f020CheckLogCall(t, fset, call)
			}
			return true
		})
	}
	if checked < 50 {
		t.Fatalf("inspected only %d log calls — the selector drifted and this gate is vacuous", checked)
	}
}

// f020DestNames are the identifiers the request paths hold the destination in.
var f020DestNames = map[string]bool{
	"host": true, "r.Host": true, "hostOnly": true, "targetHost": true, "target": true, "ex.host": true,
}

func f020CheckLogCall(t *testing.T, fset *token.FileSet, call *ast.CallExpr) {
	t.Helper()
	namesDest := false
	var rawErr []string
	for _, arg := range call.Args[1:] {
		if id, ok := arg.(*ast.Ident); ok && f020IsErrName(id.Name) {
			rawErr = append(rawErr, id.Name)
		}
		fn, inner := f020SingleArgCall(arg)
		switch {
		case fn == "logDestHost":
			namesDest = true
		case fn == "sanitizeLog" && f020DestNames[f020ExprString(inner)]:
			t.Errorf("%s: sanitizeLog(%s) logs the destination outside the privacy posture; use logDestHost",
				fset.Position(arg.Pos()), f020ExprString(inner))
		}
	}
	if namesDest && len(rawErr) > 0 {
		t.Errorf("%s: raw %v logged beside a destination; the error text can embed the host — use logDestErr",
			fset.Position(call.Pos()), rawErr)
	}
}

func f020IsErrName(name string) bool {
	return name == "err" || name == "herr" || strings.HasSuffix(name, "Err")
}

// f020SingleArgCall returns the callee name and argument of a one-argument
// call to a plain identifier, or "" for anything else.
func f020SingleArgCall(e ast.Expr) (string, ast.Expr) {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", nil
	}
	fn, ok := call.Fun.(*ast.Ident)
	if !ok {
		return "", nil
	}
	return fn.Name, call.Args[0]
}

func f020IsLogCall(call *ast.CallExpr) bool {
	if len(call.Args) < 2 {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.SelectorExpr:
		x, ok := fn.X.(*ast.Ident)
		return ok && x.Name == "logger" && fn.Sel.Name == "Printf"
	case *ast.Ident:
		return fn.Name == "logWarnf" || fn.Name == "logErrorf"
	}
	return false
}

func f020ExprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return f020ExprString(v.X) + "." + v.Sel.Name
	}
	return ""
}
