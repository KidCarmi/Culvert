package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/KidCarmi/Culvert/internal/secscan"
	"github.com/KidCarmi/Culvert/internal/threatfeed"
)

// ── Exact-URL threat intelligence on a TLS-inspected tunnel ──────────────────
//
// The feed's URL table was consulted only by preDispatchBlocked, for a
// plain-HTTP request. A CONNECT reaches that gate with a host and no URL, and
// the decrypted inner requests never return to it: runInspectExchange is their
// whole pipeline. So a listed https:// URL was matched by nothing.
//
// The domain half of the same feed row normally hides this (ingest files every
// URL row under its host too, and CheckDomain refuses the CONNECT). It stops
// hiding it on a host in the domain allowlist, which is the case the allowlist
// exists for and the one docs/operator/threat-feed-domain-allowlist.md
// promises stays covered: "the specific flagged URL stays blocked" and
// "URL-level enforcement resumes ... when SSL inspection is enabled".
//
// These drive runInspectExchange, the seam the HTTP/1.1 loop and the HTTP/2
// stream handler both run, so one gate covers both protocols.

// urlThreatExchange builds an inspected exchange on a tunnel authorized for
// host, requesting target (path and optional query). forwarded records whether
// the upstream was contacted.
func urlThreatExchange(host, target string) (ex *inspectExchange, forwarded *bool, spy *spyResponder) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+host+target, http.NoBody)
	req.RemoteAddr = "198.51.100.7:40000"
	didForward := false
	spy = &spyResponder{}
	ex = &inspectExchange{
		outer:     req,
		req:       req,
		host:      host,
		clientIP:  "198.51.100.7",
		id:        ProxyIdentity{ClientIP: "198.51.100.7"},
		responder: spy,
		roundTrip: func(*http.Request) (*http.Response, error) {
			didForward = true
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("payload")),
			}, nil
		},
		deliver: func(*http.Response) error { return nil },
	}
	return ex, &didForward, spy
}

// withAllowlistedHostURLFeed installs a feed holding one listed https:// URL on
// host, filed the way ingest files it (URL row plus its host row), with host in
// the domain allowlist. It asserts the precondition that makes the scenario
// real: the CONNECT for host is admitted.
func withAllowlistedHostURLFeed(t *testing.T, host, listedURL string) {
	t.Helper()
	prevScanner, prevFeed := globalSecScanner, globalThreatFeed
	tf := newEnabledFeed()
	tf.SeedForTest(map[string]string{listedURL: "urlhaus"}, map[string]string{host: "urlhaus"})
	if err := tf.SetDomainAllowlist([]string{host}); err != nil {
		t.Fatalf("SetDomainAllowlist: %v", err)
	}
	globalThreatFeed = tf
	globalSecScanner = newEnabledScanner(secscan.Deps{Feed: tf})
	t.Cleanup(func() { globalSecScanner, globalThreatFeed = prevScanner, prevFeed })

	if res := globalSecScanner.CheckDomain(host); res != nil {
		t.Fatalf("precondition: CONNECT to allowlisted %q would be refused (%+v); the scenario needs it admitted", host, res)
	}
}

// TestInspectURLThreat_ListedURLIsRefusedBeforeTheUpstreamIsContacted is the
// DEFECT GATE: a URL the feed lists, requested over an inspected tunnel to an
// allowlisted host, must be refused and must not be fetched.
func TestInspectURLThreat_ListedURLIsRefusedBeforeTheUpstreamIsContacted(t *testing.T) {
	const host = "files.example.com"
	withAllowlistedHostURLFeed(t, host, "https://"+host+"/dl/payload")
	logs := chaos66CaptureLog(t)

	for _, target := range []string{"/dl/payload", "/dl/payload?session=1", "/DL/Payload/"} {
		t.Run(target, func(t *testing.T) {
			blockedBefore := atomic.LoadInt64(&statBlocked)
			ex, forwarded, spy := urlThreatExchange(host, target)
			out := runInspectExchange(ex)

			if *forwarded {
				t.Errorf("the listed URL https://%s%s was fetched from the origin", host, target)
			}
			if out.kind != exBlocked {
				t.Errorf("kind = %v, want exBlocked", out.kind)
			}
			if spy.calls != 1 {
				t.Errorf("responder calls = %d, want exactly one block", spy.calls)
			}
			if got := atomic.LoadInt64(&statBlocked) - blockedBefore; got != 1 {
				t.Errorf("statBlocked moved by %d, want 1", got)
			}
		})
	}
	if line := logs.String(); !strings.Contains(line, "THREAT_BLOCKED url") || !strings.Contains(line, host) {
		t.Errorf("log = %q, want a THREAT_BLOCKED url line naming the host", line)
	}
}

// TestInspectURLThreat_UnlistedURLOnTheSameHostStillFlows is the NEGATIVE
// CONTROL: the allowlist's purpose is that the rest of the host keeps working.
func TestInspectURLThreat_UnlistedURLOnTheSameHostStillFlows(t *testing.T) {
	const host = "files.example.com"
	withAllowlistedHostURLFeed(t, host, "https://"+host+"/dl/payload")

	for _, target := range []string{"/", "/dl/other", "/dl/payload/more"} {
		ex, forwarded, spy := urlThreatExchange(host, target)
		out := runInspectExchange(ex)
		if !*forwarded || out.kind != exDelivered || spy.calls != 0 {
			t.Errorf("%s: forwarded=%v kind=%v blocks=%d, want an untouched delivery", target, *forwarded, out.kind, spy.calls)
		}
	}
}

// TestInspectURLThreat_SchemeIsTheTunnelsNotTheFeedRowsGuess pins that the
// lookup key is the URL actually being fetched (https, over this tunnel): an
// http:// row for the same host and path is a different URL and stays the
// plain-HTTP gate's business, exactly as an https:// row never matched there.
func TestInspectURLThreat_SchemeIsTheTunnelsNotTheFeedRowsGuess(t *testing.T) {
	const host = "files.example.com"
	withAllowlistedHostURLFeed(t, host, "http://"+host+"/dl/payload")

	ex, forwarded, spy := urlThreatExchange(host, "/dl/payload")
	if out := runInspectExchange(ex); !*forwarded || out.kind != exDelivered || spy.calls != 0 {
		t.Errorf("forwarded=%v kind=%v blocks=%d, want delivery: an http:// row must not match an https fetch", *forwarded, out.kind, spy.calls)
	}
}

// TestInspectURLThreat_IPv6TunnelHostIsLookedUpNotSkipped covers the one host
// shape that needs brackets to form a URL authority.
func TestInspectURLThreat_IPv6TunnelHostIsLookedUpNotSkipped(t *testing.T) {
	const host = "2001:4860:4860::8888"
	// Seeded under the key ingest files a bracketed-IPv6 row under.
	listed, _ := threatfeed.NormaliseURL("https://[" + host + "]/dl/payload")
	if listed == "" {
		t.Fatal("precondition: the feed did not normalise the IPv6 URL")
	}
	withAllowlistedHostURLFeed(t, host, listed)

	ex, forwarded, _ := urlThreatExchange("["+host+"]", "/dl/payload")
	ex.host = host // hostOnly is the bare address, as net.SplitHostPort yields it
	if out := runInspectExchange(ex); *forwarded || out.kind != exBlocked {
		t.Errorf("forwarded=%v kind=%v, want the listed URL on an IPv6 tunnel refused", *forwarded, out.kind)
	}
}
