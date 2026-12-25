package otlp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/obs"
)

// A collector URL's credential must reach neither the process log nor
// lastError, not even through the error net/http builds for a failed push.
func TestCollectorCredentialStaysOutOfLogsAndErrors(t *testing.T) {
	endpoint := (&url.URL{
		Scheme: "http", User: url.UserPassword("tenant", "s3cret-user"),
		Host: "127.0.0.1:1", Path: "/ingest/s3cret-path", RawQuery: "api-key=s3cret-query",
	}).String()
	var mu sync.Mutex
	var lines []string
	obs.SetSink(func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() })
	t.Cleanup(func() { obs.SetSink(func(string) {}) })

	// A plain client, so the push gets as far as a refused connection.
	client := &http.Client{Timeout: 5 * time.Second}
	m := NewMetrics(nil)
	m.client = client
	s := NewSpans()
	s.client = client
	m.Configure(endpoint, nil)
	defer m.Stop()
	s.Configure(endpoint, nil)
	defer s.Stop()
	s.RecordSpan(SpanRecord{})

	for name, err := range map[string]error{"metrics": m.push(context.Background()), "traces": s.push(context.Background())} {
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Errorf("%s: the cause was lost: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: push error carries the credential: %v", name, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	log := strings.Join(lines, "\n")
	if strings.Count(log, "http://127.0.0.1:1 every") != 2 {
		t.Errorf("want both exporters to log where they send; log:\n%s", log)
	}
	if strings.Contains(log, "s3cret") {
		t.Errorf("the credential reached the process log:\n%s", log)
	}
}

func TestLogOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://u:p@otel.example:4318/x?k=v": "https://otel.example:4318",
		"http://bad host/s3cret":              "(unreadable endpoint)",
		"s3cret":                              "(unreadable endpoint)",
	} {
		if got := logOrigin(in); got != want {
			t.Errorf("logOrigin(%q) = %q, want %q", in, got, want)
		}
	}
}
