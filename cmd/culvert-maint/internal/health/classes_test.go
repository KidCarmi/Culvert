package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// readyServer answers /ready with code and body, /health with 200.
func readyServer(t *testing.T, code int, body string) *Probe {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return &Probe{BaseURL: mustParseURL(t, srv.URL), HealthPath: "/health", ReadyPath: "/ready",
		Budget: 400 * time.Millisecond, PollInterval: 100 * time.Millisecond, RequestTimeout: time.Second}
}

// TestProbe_ReadinessClasses (contract UPG-901): what each class of failing
// row does to a gate that the proxy answered 200.
func TestProbe_ReadinessClasses(t *testing.T) {
	for _, tc := range []struct {
		name               string
		code               int
		body               string
		ready              bool
		degraded, advisory []string
		detail             string
	}{
		{"all ok", 200, `{"status":"ready","checks":{"session_secret":{"status":"ok","class":"critical"}}}`,
			true, nil, nil, ""},
		{"degraded rows fail: completes, with a warning", 200,
			`{"status":"ready","checks":{"socks5":{"status":"fail","class":"degraded"},"cp_poll":{"status":"fail","class":"degraded"},"session_secret":{"status":"ok","class":"critical"}}}`,
			true, []string{"cp_poll", "socks5"}, nil, "WARNING degraded: cp_poll,socks5"},
		{"advisory row fails: completes, no warning", 200,
			`{"status":"ready","checks":{"policy_loaded":{"status":"fail","class":"advisory","detail":"no rules"}}}`,
			true, nil, []string{"policy_loaded"}, ""},
		{"a 200 that lists a failing critical row is not ready", 200,
			`{"status":"ready","checks":{"session_secret":{"status":"fail","class":"critical"}}}`,
			false, nil, nil, "critical row(s) failing: session_secret"},
		{"a proxy before classes: a failing row is a warning", 200,
			`{"status":"ready","checks":{"ca":{"status":"fail"}}}`,
			true, []string{"ca"}, nil, "WARNING degraded: ca"},
		{"not the readiness JSON: status code alone, as before", 200, "ok", true, nil, nil, ""},
		{"503 stays not ready", 503, `{"status":"not_ready","checks":{"startup":{"status":"fail","class":"critical"}}}`,
			false, nil, nil, "503"},
		{"a row name from the network is bounded", 200,
			`{"checks":{"bad\nname` + strings.Repeat("x", 100) + `":{"status":"fail","class":"degraded"}}}`,
			true, []string{"bad?name" + strings.Repeat("x", 56)}, nil, "bad?name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := readyServer(t, tc.code, tc.body).Run(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.ReadyOK != tc.ready || res.Failed() == tc.ready {
				t.Errorf("ReadyOK = %v, want %v (%s)", res.ReadyOK, tc.ready, res.ReadyDetail)
			}
			if !reflect.DeepEqual(res.Degraded, tc.degraded) || !reflect.DeepEqual(res.Advisory, tc.advisory) {
				t.Errorf("degraded %v advisory %v, want %v %v", res.Degraded, res.Advisory, tc.degraded, tc.advisory)
			}
			if !strings.Contains(res.ReadyDetail, tc.detail) {
				t.Errorf("detail %q does not contain %q", res.ReadyDetail, tc.detail)
			}
			if tc.detail == "" && strings.Contains(res.ReadyDetail, "WARNING") {
				t.Errorf("detail warns with nothing degraded: %q", res.ReadyDetail)
			}
		})
	}
}
