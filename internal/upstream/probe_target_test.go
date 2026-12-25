package upstream

// probe_target_test.go — compliance finding F-013.
//
// Health probes requested a hard-coded third-party URL through every parent
// proxy, with no way to change it. The target is now an operator setting
// (config.yaml upstream.health_probe_url) with the old URL as the default.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// probedURL runs one health check over a single managed parent and returns
// the URL the probe asked that parent for.
func probedURL(t *testing.T, p *Pool) string {
	t.Helper()
	if err := p.Configure(nil, 5, time.Minute); err != nil {
		t.Fatal(err)
	}
	doc := Document{Schema: DocumentSchema, Revision: 1, Entries: []ManagedEntry{
		{ID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Scheme: "http", Host: "parent.test", Port: 3128, Revision: 1, Source: SourceManaged},
	}}
	if err := p.SetDocument(doc); err != nil {
		t.Fatal(err)
	}
	prev := ProbeTransport
	t.Cleanup(func() { ProbeTransport = prev })
	var got string
	ProbeTransport = func(*url.URL) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			got = r.Method + " " + r.URL.String()
			return okResp(r, http.StatusOK), nil
		})
	}
	if sum := p.HealthCheck(ProbeManual); sum.Probed != 1 || sum.Healthy != 1 {
		t.Fatalf("health check summary = %+v, want one healthy probe", sum)
	}
	return got
}

func TestProbeTarget_DefaultIsUnchanged(t *testing.T) {
	p := &Pool{}
	if target, custom := p.ProbeTarget(); target != DefaultProbeTarget || custom {
		t.Fatalf("ProbeTarget() = %q custom=%v, want the default, not custom", target, custom)
	}
	if got, want := probedURL(t, p), "HEAD http://detectportal.firefox.com/success.txt"; got != want {
		t.Errorf("an unconfigured pool probed %q, want %q: the default must not change for existing installations", got, want)
	}
}

func TestProbeTarget_OperatorTargetIsWhatTheProbeRequests(t *testing.T) {
	p := &Pool{}
	if err := p.SetProbeTarget(" http://health.corp.example/ok "); err != nil {
		t.Fatal(err)
	}
	if target, custom := p.ProbeTarget(); target != "http://health.corp.example/ok" || !custom {
		t.Fatalf("ProbeTarget() = %q custom=%v", target, custom)
	}
	got := probedURL(t, p)
	if got != "HEAD http://health.corp.example/ok" {
		t.Errorf("probe requested %q, want the operator's target", got)
	}
	if strings.Contains(got, "detectportal") {
		t.Error("the built-in third-party target was still contacted after the operator replaced it")
	}
}

func TestProbeTarget_EmptyRestoresTheDefault(t *testing.T) {
	p := &Pool{}
	if err := p.SetProbeTarget("http://health.corp.example/ok"); err != nil {
		t.Fatal(err)
	}
	if err := p.SetProbeTarget("  "); err != nil {
		t.Fatal(err)
	}
	if target, custom := p.ProbeTarget(); target != DefaultProbeTarget || custom {
		t.Errorf("after clearing: %q custom=%v, want the default", target, custom)
	}
}

func TestProbeTarget_InvalidValueIsRefusedAndChangesNothing(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"https exercises a path the pool never chains", "https://health.corp.example/ok"},
		{"no scheme", "health.corp.example/ok"},
		{"other scheme", "ftp://health.corp.example/ok"},
		{"no host", "http:///ok"},
		{"credentials", "http://user:secret@health.corp.example/ok"},
		{"fragment", "http://health.corp.example/ok#x"},
		{"unparseable", "http://[::1"},
	} {
		p := &Pool{}
		if err := p.SetProbeTarget("http://kept.example/ok"); err != nil {
			t.Fatal(err)
		}
		err := p.SetProbeTarget(tc.raw)
		if err == nil {
			t.Errorf("%s: %q was accepted", tc.name, tc.raw)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the error repeats the credential: %v", tc.name, err)
		}
		if target, _ := p.ProbeTarget(); target != "http://kept.example/ok" {
			t.Errorf("%s: a refused value changed the target to %q", tc.name, target)
		}
	}
}

func TestProbeTarget_PrivateAddressIsAllowed(t *testing.T) {
	// The parent dials the target. A site that cannot reach the public default
	// must be able to name an internal one.
	for _, raw := range []string{"http://10.0.0.5/health", "http://[fd00::5]:8080/health", "http://probe.internal/"} {
		if _, err := ValidateProbeTarget(raw); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
}
