package main

// A client on the node's own network segment can connect from its link-local
// address, which net.Conn reports with a zone: "fe80::1%eth0". An operator's
// entry or CIDR cannot carry one, so before admission.ParseClientAddr every
// IP-filter entry and every source condition was inert for such a client. That
// is fail-open for a blocklist entry, a Drop rule and a CredentialRequired
// rule.
//
// The other direction is deliberate and pinned here too: an entry that admits
// (an allowlist, an Allow rule, an Exempt rule) covers these clients as well.

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const linkLocalPeer = "fe80::1%eth0"

var linkLocalSourceCases = []struct {
	source string
	want   bool
}{
	{"fe80::1", true}, {"FE80:0::1", true}, {"fe80::/10", true}, {"fe80::/64", true}, {"::/0", true},
	{linkLocalPeer, true}, // names this interface
	{"fe80::1%eth1", false},
	{"fe80::2", false}, {"2001:db8::/32", false}, {"0.0.0.0/0", false},
}

func TestLinkLocalClient_SourceConditions(t *testing.T) {
	for _, c := range linkLocalSourceCases {
		t.Run(c.source, func(t *testing.T) {
			ps := &PolicyStore{}
			ps.ReplaceAll([]PolicyRule{{Priority: 1, Name: "ll", SourceIP: c.source, Action: ActionDrop}})
			if got := ps.Evaluate(linkLocalPeer, "", "unauth", "example.com", nil) != nil; got != c.want {
				t.Errorf("published access rule matched = %v, want %v", got, c.want)
			}
			// The form used by CDR rules and any rule that was never published.
			if got := matchSource(&PolicyRule{SourceIP: c.source}, linkLocalPeer, "", "", nil); got != c.want {
				t.Errorf("unpublished rule matched = %v, want %v", got, c.want)
			}
			if validateCIDROrIP(c.source) != nil {
				return // the sign-in rule door refuses a zoned subject
			}
			for _, outcome := range []AuthOutcome{OutcomeCredentialRequired, OutcomeExempt} {
				rule := authCRRuleForSubject(c.source)
				rule.Auth.Outcome = outcome
				published := &PolicyStore{}
				published.ReplaceAll([]PolicyRule{rule})
				want := OutcomeDefault
				if c.want {
					want = outcome
				}
				for form, rules := range map[string][]PolicyRule{"unpublished": {rule}, "published": published.List()} {
					if d := resolveAuthOutcomeFrom(rules, authCtxFor(linkLocalPeer)); d.Outcome != want {
						t.Errorf("%s sign-in rule outcome = %q, want %q", form, d.Outcome, want)
					}
				}
			}
		})
	}
}

// The same through the request handler, with the address as the kernel reports
// it: the blocklist and a Drop rule stop the request before the origin.
func TestLinkLocalClient_RequestPath(t *testing.T) {
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer origin.Close()

	for _, c := range []struct {
		name    string
		setup   func(t *testing.T)
		reaches bool
	}{
		{"control", func(*testing.T) {}, true},
		{"blocklist", func(t *testing.T) {
			if err := ipf.Add("fe80::/10"); err != nil {
				t.Fatal(err)
			}
			ipf.SetMode("block")
		}, false},
		{"drop rule", func(*testing.T) {
			policyStore.ReplaceAll([]PolicyRule{{Priority: 1, Name: "ll-drop", SourceIP: "fe80::/10", Action: ActionDrop}})
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			setupProxyTest(t)
			t.Cleanup(func() { setupProxyTest(t) })
			snapshotPolicyStoreForTest(t)
			setDefaultPolicyAction("allow")
			c.setup(t)
			before := hits.Load()
			r := makeRequest(origin.URL+"/", nil)
			r.RemoteAddr = "[" + linkLocalPeer + "]:40000"
			handleRequest(httptest.NewRecorder(), r)
			if got := hits.Load() > before; got != c.reaches {
				t.Errorf("request reached the origin = %v, want %v", got, c.reaches)
			}
		})
	}
}
