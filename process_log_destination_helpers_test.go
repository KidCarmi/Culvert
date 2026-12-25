package main

// Unit tests for the process-log destination helpers (F-020). Kept apart from
// process_log_destination_privacy_test.go so that file still compiles against
// a tree without the helpers.

import (
	"errors"
	"strings"
	"testing"
)

func TestF020_Helpers_PostureOffIsByteIdentical(t *testing.T) {
	swapDecRedact(t, false)
	for _, h := range []string{"", f020Host, f020Host + ":8443", "[2001:db8::1]:443", "bad\nhost\x1b[0m"} {
		if got, want := logDestHost(h), sanitizeLog(h); got != want {
			t.Errorf("logDestHost(%q) = %q with the posture off; want sanitizeLog's %q", h, got, want)
		}
	}
	err := errors.New("dial tcp: lookup " + f020Host + ": no such host")
	if got := logDestErr(err, f020Host); got != err.Error() {
		t.Errorf("logDestErr = %q with the posture off; want the error text unchanged", got)
	}
	if got := logDestErr(nil, f020Host); got != "<nil>" {
		t.Errorf("logDestErr(nil) = %q; want what %%v prints for a nil error", got)
	}
	if got := logDestText("/a/"+f020Host+"/b", f020Host); got != "/a/"+f020Host+"/b" {
		t.Errorf("logDestText changed the text with the posture off: %q", got)
	}
}

func TestF020_Helpers_PostureOnScrubsHostFromErrorAndPath(t *testing.T) {
	tok := f020PostureOn(t)
	cases := []struct{ name, text, host string }{
		{"dns error", "dial tcp: lookup " + f020Host + ": no such host", f020Host},
		{"tls name error", "x509: certificate is valid for a.invalid, not " + f020Host, f020Host + ":443"},
		{"upper-case echo", "Get \"https://" + strings.ToUpper(f020Host) + "/\": EOF", f020Host},
		{"path echo", "/r/" + f020Host + "/x", f020Host},
	}
	for _, c := range cases {
		got := logDestErr(errors.New(c.text), c.host)
		if strings.Contains(strings.ToLower(got), f020Host) {
			t.Errorf("%s: plaintext destination survives: %q", c.name, got)
		}
		if !strings.Contains(got, tok) {
			t.Errorf("%s: token %q missing: %q", c.name, tok, got)
		}
	}
	if got := logDestHost(f020Host + ":8443"); got != tok {
		t.Errorf("logDestHost = %q; want the same token the traffic record carries (%q)", got, tok)
	}
}

// The SOCKS5 log-injection wall admits logDestHost as a sanitiser. That holds
// only while it scrubs control bytes under every posture state.
func TestF020_Helpers_LogDestHostIsALogSanitiser(t *testing.T) {
	const hostile = "evil.example\r\n[Culvert] FORGED\x1b[0m\x00"
	states := map[string]func(t *testing.T){
		"off":       func(t *testing.T) { swapDecRedact(t, false) },
		"on":        func(t *testing.T) { f020PostureOn(t) },
		"on-no-key": func(t *testing.T) { swapTrafficKey(t, nil); swapDecRedact(t, true) },
	}
	for name, set := range states {
		t.Run(name, func(t *testing.T) {
			set(t)
			got := logDestHost(hostile)
			for i := 0; i < len(got); i++ {
				if got[i] < 0x20 || got[i] == 0x7f {
					t.Fatalf("logDestHost returned control byte %#x: %q", got[i], got)
				}
			}
		})
	}
}

func TestF020_Helpers_FailClosedWithoutKey(t *testing.T) {
	swapTrafficKey(t, nil)
	swapDecRedact(t, true)
	if got := logDestHost(f020Host); got != redactedSentinel {
		t.Errorf("logDestHost = %q with no key; want the sentinel", got)
	}
	if got := logDestErr(errors.New("lookup "+f020Host+": no such host"), f020Host); strings.Contains(got, f020Host) {
		t.Errorf("logDestErr leaks the destination with no key: %q", got)
	}
}

// BenchmarkPolicyDecisionLine_PostureOn is BenchmarkPolicyDecisionLine_Current
// with the destination-privacy posture on: the one per-request line now pays a
// keyed HMAC for the host, as the traffic record already does. Posture off is
// BenchmarkPolicyDecisionLine_Current itself (one extra atomic load).
func BenchmarkPolicyDecisionLine_PostureOn(b *testing.B) {
	benchTrafficPostureOn(b)
	defer plSwapBenchLogger()()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plCurrentAllowLine(plRule, plPriority)
	}
}
