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
	// Secret marks a row that seeds the non-disclosure crawler.
	Secret bool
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
			Writer:     RoleOperator,
			Write:      mgmtWriteAdds,
			Engine:     mgmtDPIPatternsEngine(),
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

// TestSecretNonDisclosureCrawler is the generic secret crawler of design §7:
// every secret row is seeded with a sentinel and every read surface is
// fetched for it. No secret capability is bound yet: each secret's
// "redacted" test is recorded debt in contracts/management-surface.yaml, and
// the gate requires a row only when it is not. Binding one must come with the
// crawler, so a secret row fails here until it exists.
func TestSecretNonDisclosureCrawler(t *testing.T) {
	bs := mgmtBindings()
	secrets := 0
	for i := range bs {
		if !bs[i].Secret {
			continue
		}
		secrets++
		t.Errorf("secret binding %s: the non-disclosure crawler has no seeding for it yet; bind the secret together with its crawler", bs[i].Capability)
	}
	if secrets == 0 {
		t.Log("no secret capability is bound: every secret's redacted test is recorded debt (contracts/management-surface.yaml)")
	}
}
