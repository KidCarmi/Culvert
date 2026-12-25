package main

// mgmt_surface_bindings_test.go — the behavioural binding table of the
// Management Surface Contract (ADR-0066, design §12 PR-3, product contract
// MGT-001) and the two harness tests the gate requires to range over it.
//
// `contractcheck surface -bindings mgmt_surface_bindings_test.go` reads THIS
// file (internal/contracts/surface/bindings.go): every managed capability of
// contracts/management-surface.yaml whose "applies" test is not recorded debt
// needs exactly one row here, keyed by its id, whose Path is the path of its
// api_write route and whose probe vectors hold >= 2 Valid and >= 1 Invalid
// literal values. The table is a function returning one composite literal, so
// nothing can empty or replace it after the gate has read it (ASTRA round 2);
// the vectors may only grow against the base (ASTRA round 3).
//
// The generic harness that drives each row through the real admin stack lives
// in mgmt_surface_harness_test.go; its self-test (design §16.6) lives in
// mgmt_surface_selftest_test.go.

import (
	"net/http"
	"testing"
)

// binding is one capability's row. Capability, Path, Valid, Invalid and Direct
// are read by the gate and must stay literals.
type binding struct {
	// Capability is the manifest id.
	Capability string
	// Method and Path are the capability's api_write route.
	Method string
	Path   string
	// Valid and Invalid are the probe vectors. Each Valid value must be
	// accepted, applied, persisted and audited; each Invalid value refused
	// with a validation 4xx and no side effect.
	Valid   []string
	Invalid []string
	// Direct marks a capability a host path (file reload, SIGHUP) can also
	// set; no bound capability has one yet.
	Direct bool
	// Traffic marks a capability that changes traffic handling (design
	// §16.6, last row): its engine must bind a Probe through the real proxy
	// handler, and the harness requires the datapath phase. Read by the gate
	// like Direct, and like Direct it may not be switched off against the
	// base without an approved amended record. Switching it off on a row
	// whose engine still binds a Probe also fails
	// TestManagementSurfaceHarness_TrafficRequiresProbe.
	Traffic bool
	// Secret marks a row that seeds the non-disclosure crawler; SeedSecret
	// writes the crawler's canary into every place the capability's claims
	// hold the secret (mgmt_surface_crawler_test.go).
	Secret     bool
	SeedSecret mgmtSecretSeeder
	// Writer is the least role the api_write route admits; every lower role
	// and an unauthenticated caller must be refused with no effect.
	Writer UIRole
	// Write declares what one accepted write does to the owner's state: add
	// its value to what is there (mgmtWriteAdds) or replace the state with it
	// (mgmtWriteReplaces). The harness derives the expected complete state
	// after every write from it.
	Write mgmtWriteKind
	// Engine binds the row to the capability's owner.
	Engine mgmtEngine
}

// mgmtWriteKind is a binding's write semantics.
type mgmtWriteKind string

const (
	mgmtWriteAdds     mgmtWriteKind = "adds"
	mgmtWriteReplaces mgmtWriteKind = "replaces"
)

// mgmtBindings is the binding table: one row per managed capability, chosen
// from capabilities that already satisfy the contract on this base (W-PR3).
func mgmtBindings() []binding {
	return []binding{
		{
			// customer_managed, cluster-synced: the data-plane convergence row.
			Capability: "proxy.security.dpi_patterns",
			Method:     http.MethodPost,
			Path:       "/api/dpi",
			Valid:      []string{"mgt001-dpi-alpha", "mgt001-dpi-bravo"},
			Invalid:    []string{"(mgt001-unclosed", "mgt001-[z-a]", "mgt001-a{2,1}"},
			Traffic:    true, // blocks inspected response content
			Writer:     RoleOperator,
			Write:      mgmtWriteAdds,
			Engine:     mgmtDPIPatternsEngine(),
		},
		{
			// advanced_admin, cluster-synced: the other half of #2291. The
			// Valid values are a glob and a regex naming loopback probe
			// hosts, so a CONNECT to them is dialable (datapath).
			Capability: "proxy.security.ssl_bypass",
			Method:     http.MethodPost,
			Path:       "/api/ssl-bypass",
			Valid:      []string{"127.0.0.2", `~^127\.0\.0\.3$`},
			Invalid:    []string{"~(mgt001-unclosed", "~mgt001-[z-a]", "~mgt001-a{2,1}"},
			Traffic:    true, // decides whether a CONNECT is intercepted
			Writer:     RoleOperator,
			Write:      mgmtWriteAdds,
			Engine:     mgmtSSLBypassEngine(),
		},
		{
			// advanced_admin, node-local (not on the cluster snapshot).
			Capability: "proxy.pac.default_proxy_endpoint",
			Method:     http.MethodPost,
			Path:       "/api/pac-config",
			Valid:      []string{"mgt001-a.corp.example:3128", "mgt001-b.corp.example:8443"},
			Invalid:    []string{"mgt001-c.corp.example:70000", "http://mgt001-d.corp.example:3128", "mgt001 e.corp.example:3128"},
			Writer:     RoleAdmin,
			Write:      mgmtWriteReplaces,
			Engine:     mgmtPACEndpointEngine(),
		},
		{
			// advanced_admin, cluster-synced; persisted in admin_settings.json
			// and restored by internal/admission's ApplySaved. "" (off) is
			// accepted but is not a probe: a filter that is off is also what
			// a fresh owner holds, so its persists check would be vacuous.
			// TestSecurityIPFilterOff_* and the RC3 saved-marker tests pin it.
			Capability: "proxy.security.ip_filter_mode",
			Method:     http.MethodPost,
			Path:       "/api/security",
			Valid:      []string{"allow", "block"},
			Invalid:    []string{"permit", "ALLOW", "block "},
			Traffic:    true, // decides which client addresses the proxy serves
			Writer:     RoleAdmin,
			Write:      mgmtWriteReplaces,
			Engine:     mgmtIPFilterModeEngine(),
		},
		{
			// advanced_admin, cluster-synced; as above, 0 (off) included.
			// The values are small because the data-path probe sends one
			// request more than the limit allows.
			Capability: "proxy.security.rate_limit_rpm",
			Method:     http.MethodPost,
			Path:       "/api/security",
			Valid:      []string{"4", "7"},
			Invalid:    []string{"-1", "-600"},
			Traffic:    true, // decides how many requests the proxy serves
			Writer:     RoleAdmin,
			Write:      mgmtWriteReplaces,
			Engine:     mgmtRateLimitRPMEngine(),
		},
		{
			// advanced_admin, cluster-synced: allow or deny for a request no
			// policy rule matches. Only the two canonical words are accepted;
			// the legacy "block", a case variant and surrounding whitespace
			// are refused.
			Capability: "proxy.policy.default_action",
			Method:     http.MethodPost,
			Path:       "/api/default-action",
			Valid:      []string{"allow", "deny"},
			Invalid:    []string{"block", "Allow", " deny"},
			Traffic:    true, // decides every request no rule matches
			Writer:     RoleOperator,
			Write:      mgmtWriteReplaces,
			Engine:     mgmtDefaultActionEngine(),
		},
		{
			// secret: the session HMAC key (env, live signing key, persisted
			// GUI rotation). The GET /api/session-secret status route is the
			// one most likely to be changed to echo it.
			Capability: "proxy.secret.session_secret",
			Secret:     true,
			SeedSecret: mgmtSeedSessionSecret,
		},
		{
			// secret: the key-at-rest KEK (env model C; the dynamic site reads
			// the same variable).
			Capability: "proxy.secret.kek",
			Secret:     true,
			SeedSecret: mgmtSeedKEK,
		},
	}
}

// TestManagementSurfaceConformance drives every bound capability through the
// real admin route, RBAC, validation, owner, persistence, audit and (for a
// cluster-synced capability) the real data-plane apply, and fails a
// capability whose required phase executed no assertion.
func TestManagementSurfaceConformance(t *testing.T) {
	s := newMgmtSession(t)
	bs := mgmtBindings()
	if len(bs) == 0 {
		t.Fatal("the binding table is empty: the harness would prove nothing")
	}
	for i := range bs {
		b := &bs[i]
		if b.Secret {
			continue // secrets are crawled, not written (TestSecretNonDisclosureCrawler)
		}
		t.Run(b.Capability, func(t *testing.T) {
			rec := runMgmtHarness(t, s, b, mgmtNoFault)
			rec.requireSound(t, b)
		})
	}
}

// TestSecretNonDisclosureCrawler is the generic secret crawler of design §7
// and §13.9: every secret row is seeded with a fresh canary in the secret's
// real sources, then EVERY GET route of uiRoutes, the no-input diagnose
// verbs and a downloaded support bundle are fetched as an authenticated admin
// through the real middleware chain, and no response body, header or audit
// entry may carry the canary in any encoding. It reads the route table, not
// the bindings or the OpenAPI annotations, so an existing route changed to
// return a secret fails here without any declaration changing. A secret whose
// "redacted" test is recorded debt has no row (contracts/management-surface.yaml).
func TestSecretNonDisclosureCrawler(t *testing.T) {
	bs := mgmtBindings()
	var secrets []*binding
	for i := range bs {
		if !bs[i].Secret {
			continue
		}
		if bs[i].SeedSecret == nil {
			t.Fatalf("secret binding %s has no SeedSecret: the crawler cannot seed it", bs[i].Capability)
		}
		secrets = append(secrets, &bs[i])
	}
	if len(secrets) == 0 {
		t.Fatal("no secret binding: the crawler would prove nothing")
	}
	s := newMgmtSession(t)
	s.isolate(t)
	run := mgmtCrawlSecrets(t, s, secrets)
	requireMgmtCrawlCoverage(t, run, secrets)
	for _, f := range run.findings {
		t.Errorf("secret disclosed: %s carries %s", f.where, f.what)
	}
	t.Logf("crawled %d requests for %d secret(s); %d disclosure(s)", len(run.fetched), len(secrets), len(run.findings))
}
