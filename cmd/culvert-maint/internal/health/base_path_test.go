package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// health_base_url is documented as the proxy endpoint the paths hang off, and
// config.example.toml says to change it when the proxy is "fronted by a TLS
// terminator" — which commonly routes by a path prefix. A base URL carrying a
// path must keep it: probing the host root instead hits the terminator's own
// routes (or nothing), so the upgrade health gate fails and an applied image is
// rolled back even though the proxy is healthy.
func TestProbe_BaseURLPathIsKept(t *testing.T) {
	for _, tc := range []struct {
		name, basePath, wantReady, wantHealth string
	}{
		{"prefix", "/culvert", "/culvert/ready", "/culvert/health"},
		{"prefix with trailing slash", "/culvert/", "/culvert/ready", "/culvert/health"},
		{"root slash", "/", "/ready", "/health"},
		{"no path", "", "/ready", "/health"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.URL.Path)
				mu.Unlock()
				if r.URL.Path != tc.wantReady && r.URL.Path != tc.wantHealth {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()
			p := Probe{
				BaseURL:        mustParseURL(t, srv.URL+tc.basePath),
				HealthPath:     "/health",
				ReadyPath:      "/ready",
				Budget:         time.Second,
				PollInterval:   50 * time.Millisecond,
				RequestTimeout: time.Second,
			}
			res, err := p.Run(context.Background())
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !res.ReadyOK || !res.HealthOK {
				t.Fatalf("base %q: want ready+health OK at %s and %s, got %+v; paths requested: %v",
					srv.URL+tc.basePath, tc.wantReady, tc.wantHealth, res, seen)
			}
		})
	}
}
