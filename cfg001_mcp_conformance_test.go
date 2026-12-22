package main

// CFG-001 × MCP cpdp cross-contract conformance (owner decision 2026-12-19:
// the signed control-plane/data-plane snapshot contract in internal/mcp/cpdp
// stays the one authority for MCP state; CFG-001 must not duplicate it or
// compete with it).
//
// The split is derived from the authoritative tables, never from a hand list:
//
//   - the MCP admin writers are the uiRoutes rows of domain "mcp" with a
//     mutating method;
//   - the state the cpdp contract owns on a data plane rides the ConfigSnapshot
//     fields whose type is *cpdp.Envelope (applied only by applySnapshotMCP
//     after signature, epoch, revision and minimum-version checks);
//   - CFG-001's classification is the config-surface registry, its doors are
//     dpRouteGates, its whole-value paths are import, rollback and SIGHUP.
//
// The tests pin that each MCP writer answers to exactly one authority (cpdp,
// or node-local / evaluation-only per the HA write classification), that no
// CFG-001 table or whole-value path names or reaches cpdp-owned state, and
// that on a managed data plane every local MCP door leaves the signed state
// exactly as the control plane's envelope set it while a CP-signed envelope
// still applies and a forged one does not.

import (
	"bytes"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/mcp/cpdp"
	"github.com/KidCarmi/Culvert/internal/mcp/rollout"
)

// cfg001MCPDeferral is the stated reason CFG-001 does not gate an MCP writer.
const cfg001MCPDeferral = "owned by the MCP cpdp contract (internal/mcp/cpdp): signed CP→DP envelopes, not the CFG-001 registry"

// cpdpEnvelopeJSONFields returns the ConfigSnapshot JSON keys whose Go type is
// *cpdp.Envelope: the state the cpdp contract distributes.
func cpdpEnvelopeJSONFields(t *testing.T) map[string]string {
	t.Helper()
	envT := reflect.TypeOf((*cpdp.Envelope)(nil))
	st := reflect.TypeOf(ConfigSnapshot{})
	out := map[string]string{}
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		if f.Type != envT {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		out[name] = f.Name
	}
	if len(out) < 2 {
		t.Fatalf("found %d *cpdp.Envelope fields on ConfigSnapshot; the derivation is broken", len(out))
	}
	return out
}

// cpdpEnvelopeRowIDs returns the registry rows binding the cpdp envelope fields.
func cpdpEnvelopeRowIDs(t *testing.T) map[string]bool {
	t.Helper()
	byJSON := snapshotJSONRow(t)
	ids := map[string]bool{}
	for name := range cpdpEnvelopeJSONFields(t) {
		row := byJSON[name]
		if row == nil {
			t.Fatalf("cpdp envelope field %q is bound by no config-surface row", name)
		}
		ids[row.ID] = true
	}
	return ids
}

// mcpMutatingRoutePaths derives the MCP admin writers from uiRoutes.
func mcpMutatingRoutePaths(t *testing.T) []string {
	t.Helper()
	var out []string
	for i := range uiRoutes {
		rt := &uiRoutes[i]
		if (rt.Domain == "mcp") != strings.HasPrefix(rt.Path, "/api/mcp/") {
			t.Errorf("uiRoutes %q: domain %q and the /api/mcp/ prefix disagree; the MCP writer set cannot be derived", rt.Path, rt.Domain)
		}
		if rt.Domain != "mcp" {
			continue
		}
		for _, m := range rt.Methods {
			if m.Mutating {
				out = append(out, rt.Path)
				break
			}
		}
	}
	sort.Strings(out)
	if len(out) < 10 {
		t.Fatalf("only %d mutating MCP routes found; the derivation is broken", len(out))
	}
	return out
}

// Every MCP writer is outside CFG-001's door table and gate, and its HA write
// classification names only cpdp-envelope state (or none: node-local).
func TestCFG001MCP_EveryMCPWriterIsDeferredToCPDP(t *testing.T) {
	envRows := cpdpEnvelopeRowIDs(t)
	byJSON := snapshotJSONRow(t)
	for _, path := range mcpMutatingRoutePaths(t) {
		if g, ok := dpRouteGates[path]; ok {
			t.Errorf("dpRouteGates classifies MCP writer %q (%+v); it must not: %s", path, g, cfg001MCPDeferral)
		}
		for _, m := range dpMutatingMethods(t, path) {
			r, _ := http.NewRequestWithContext(t.Context(), m, path, http.NoBody)
			if rows := dpGatedRows(r); len(rows) > 0 {
				t.Errorf("CFG-001 gate refuses %s %s on a managed data plane (rows %v); %s", m, path, rows, cfg001MCPDeferral)
			}
		}
		class, ok := haRouteClasses[path]
		if !ok {
			t.Errorf("MCP writer %q has no HA write classification", path)
			continue
		}
		for _, c := range class.carries {
			name, isSnap := strings.CutPrefix(c, "snapshot:")
			if !isSnap {
				t.Errorf("MCP writer %q carries %q, outside the cpdp envelopes", path, c)
				continue
			}
			if row := byJSON[name]; row == nil || !envRows[row.ID] {
				t.Errorf("MCP writer %q carries snapshot field %q, which is not a cpdp envelope; "+
					"it would fall under CFG-001's registry authority as well as cpdp's", path, name)
			}
		}
	}
}

// The cpdp envelope rows are integrity metadata outside CFG-001's authority:
// not configuration, not on any whole-value surface, with no declared
// authority, and named by no CFG-001 table.
func TestCFG001MCP_EnvelopeRowsAreOutsideConfigAuthority(t *testing.T) {
	envRows := cpdpEnvelopeRowIDs(t)
	for id := range envRows {
		checkEnvelopeRowOutsideCFG001(t, configSurfaceByID(id))
	}
	for id, where := range cfg001NamedRows() {
		if envRows[id] {
			t.Errorf("%s names cpdp envelope row %q", where, id)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeOf(configBackup{}), reflect.TypeOf(AdminSettings{})} {
		if p := typeReachesMCPPackage(typ, map[reflect.Type]bool{}); p != "" {
			t.Errorf("%s reaches MCP type %s: a CFG-001 export/import/rollback/admin-settings path would carry MCP state", typ.Name(), p)
		}
	}
	excluded := false
	for i := range offRegistryRollbackExclusions {
		excluded = excluded || offRegistryRollbackExclusions[i].ID == "mcp_gateway_state"
	}
	if !excluded {
		t.Error("the rollback-scope answer no longer reports MCP state as outside configuration versions")
	}
}

func checkEnvelopeRowOutsideCFG001(t *testing.T, row *configSurfaceRow) {
	t.Helper()
	if row.Kind == kindConfig {
		t.Errorf("row %q is kindConfig: CFG-001 would classify cpdp-owned state", row.ID)
	}
	if row.Export || row.Import || row.Rollback || row.AdminDurable || row.Diffed {
		t.Errorf("row %q is on a CFG-001 whole-value surface (export/import/rollback/admin/diff)", row.ID)
	}
	if row.Authority != rowAuthorityUnset {
		t.Errorf("row %q declares a CFG-001 authority (%s); cpdp is its only authority", row.ID, row.Authority)
	}
	for _, b := range row.Bindings {
		if b.Struct != "ConfigSnapshot" || !b.AppliesOnDP || b.Apply != semNA {
			t.Errorf("row %q binding %+v: a cpdp envelope is consumed whole on the DP by applySnapshotMCP only", row.ID, b)
		}
	}
}

// cfg001NamedRows maps every registry row a CFG-001 door or the SIGHUP
// reload names to where it is named.
func cfg001NamedRows() map[string]string {
	named := map[string]string{}
	for path, g := range dpRouteGates {
		for _, id := range append(append([]string(nil), g.rows...), g.handlerRows...) {
			named[id] = "dpRouteGates[" + path + "]"
		}
	}
	for _, id := range hotReloadDistributedRows {
		named[id] = "hotReloadDistributedRows"
	}
	return named
}

// typeReachesMCPPackage returns the first type under internal/mcp reachable
// from t through fields, elements, keys and pointers, or "".
func typeReachesMCPPackage(t reflect.Type, seen map[reflect.Type]bool) string {
	if seen[t] {
		return ""
	}
	seen[t] = true
	if strings.Contains(t.PkgPath(), "/internal/mcp") {
		return t.String()
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		return typeReachesMCPPackage(t.Elem(), seen)
	case reflect.Map:
		if p := typeReachesMCPPackage(t.Key(), seen); p != "" {
			return p
		}
		return typeReachesMCPPackage(t.Elem(), seen)
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if p := typeReachesMCPPackage(t.Field(i).Type, seen); p != "" {
				return p
			}
		}
	}
	return ""
}

// cpdpDPState is the state the cpdp contract owns on a data plane for one
// capability: the signed active/previous snapshot, the trusted epoch, and the
// rollout mode and scope the envelope's signed rollout config committed.
type cpdpDPState struct {
	Active, Previous string
	Epoch            int64
	Mode, Desired    rollout.Mode
	ScopeHash        string
	Config           rollout.SignedConfig
}

func readCPDPDPState(t *testing.T, capb cpdp.Capability, rc rollout.Capability) cpdpDPState {
	t.Helper()
	a := globalMCPDistribution.dpApplierFor(capb)
	if a == nil {
		t.Fatalf("no DP applier for %s", capb)
	}
	st := getMCPRollout().stateFor(rc)
	return cpdpDPState{
		Active: a.ActiveHash(), Previous: a.PreviousHash(), Epoch: a.TrustedEpoch(),
		Mode: st.CurrentMode(), Desired: st.Desired(), ScopeHash: st.ScopeHash(), Config: st.CurrentConfig(),
	}
}

// cfg001MCPProbeBodies are meaningful write attempts at cpdp-owned state for
// the routes that take one; every other MCP writer is probed with {}.
func cfg001MCPProbeBodies(prevGW string) map[string]string {
	return map[string]string{
		"/api/mcp/rollback":             `{"capability":"gateway","target_hash":"` + prevGW + `","reason":"cfg001 probe"}`,
		"/api/mcp/rollout/transition":   `{"capability":"gateway","to_mode":"disabled","base_revision":2}`,
		"/api/mcp/rollout/scope":        `{"capability":"gateway","servers":["s1","s2"]}`,
		"/api/mcp/rollout/emergency":    `{"capability":"gateway","action":"clear"}`,
		"/api/mcp/publications":         `{"capability":"gateway","tenant":"t1","candidate":{},"expected_base":2}`,
		"/api/mcp/publication-decision": `{"request_id":"appr_x","tenant":"t1","action":"publish"}`,
	}
}

// On a managed data plane, every local MCP door — derived from uiRoutes,
// driven through the production middleware chain with an admin session —
// passes CFG-001's gate untouched and leaves the cpdp-owned state exactly as
// the control plane's signed envelopes set it. The cpdp layer remains the
// authority: a newer CP-signed envelope still applies, a forged one does not.
func TestCFG001MCP_ManagedDPLocalDoorsLeaveSignedStateToTheEnvelope(t *testing.T) {
	withFreshAPILimiter(t)
	fx := newE2EFixture(t)
	cli := fx.loginAs(e2eAdminUser, e2eAdminPass)
	signer, _ := mcpProdSetup(t)
	restoreMCPAdminConfig(t)
	swapClusterRole(t, "data-plane")

	applySnapshotMCP(ConfigSnapshot{
		MCPGatewaySnapshot:    mcpSignedGWEnv(t, signer, 1, mcpObserveRollout(rollout.CapabilityGateway)),
		MCPManagementSnapshot: mcpSignedMGEnv(t, signer, 1, mcpObserveRollout(rollout.CapabilityManagement)),
	})
	applySnapshotMCP(ConfigSnapshot{MCPGatewaySnapshot: mcpSignedGWEnv(t, signer, 2, mcpObserveRollout(rollout.CapabilityGateway))})
	gw0 := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway)
	mg0 := readCPDPDPState(t, cpdp.CapabilityManagement, rollout.CapabilityManagement)
	if gw0.Active == "" || gw0.Previous == "" || gw0.Mode != rollout.ModeObserve || mg0.Mode != rollout.ModeObserve {
		t.Fatalf("setup: CP-signed envelopes did not apply: gw=%+v mg=%+v", gw0, mg0)
	}

	bodies := cfg001MCPProbeBodies(gw0.Previous)
	for _, path := range mcpMutatingRoutePaths(t) {
		for _, m := range dpMutatingMethods(t, path) {
			code, body := cfg001MCPDo(t, cli, m, fx.srv.URL+path+"?tenant=t1&capability=gateway", bodies[path])
			if strings.Contains(body, "control-plane managed") {
				t.Errorf("%s %s answered with CFG-001's refusal (%d %q); %s", m, path, code, body, cfg001MCPDeferral)
			}
		}
	}
	if got := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway); !reflect.DeepEqual(got, gw0) {
		t.Errorf("a local MCP door changed the gateway's signed state on a managed DP:\n got %+v\nwant %+v", got, gw0)
	}
	if got := readCPDPDPState(t, cpdp.CapabilityManagement, rollout.CapabilityManagement); !reflect.DeepEqual(got, mg0) {
		t.Errorf("a local MCP door changed the management signed state on a managed DP:\n got %+v\nwant %+v", got, mg0)
	}

	cfg001MCPCheckEnvelopeAuthority(t, signer, gw0)
}

// cfg001MCPCheckEnvelopeAuthority: CFG-001 does not hold the CP's own apply
// back on a managed DP, and an envelope the DP does not trust changes nothing.
func cfg001MCPCheckEnvelopeAuthority(t *testing.T, signer cpdp.Signer, before cpdpDPState) {
	t.Helper()
	forger, err := cpdp.GenerateLocalSigner("mcp-k1") // same key id, key the DP does not trust
	if err != nil {
		t.Fatal(err)
	}
	applySnapshotMCP(ConfigSnapshot{MCPGatewaySnapshot: mcpSignedGWEnv(t, forger, 3, mcpObserveRollout(rollout.CapabilityGateway))})
	if got := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway); got.Active != before.Active {
		t.Errorf("an envelope signed by an untrusted key activated on a managed DP (%s -> %s)", before.Active, got.Active)
	}
	next := mcpSignedGWEnv(t, signer, 3, mcpObserveRollout(rollout.CapabilityGateway))
	applySnapshotMCP(ConfigSnapshot{MCPGatewaySnapshot: next})
	if got := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway); got.Active != next.ContentHash || got.Previous != before.Active {
		t.Errorf("the CP-signed envelope did not apply on a managed DP: active %s previous %s, want %s / %s",
			got.Active, got.Previous, next.ContentHash, before.Active)
	}
}

func cfg001MCPDo(t *testing.T, cli *http.Client, method, url, body string) (status int, respBody string) {
	t.Helper()
	if body == "" {
		body = `{}`
	}
	req, _ := http.NewRequestWithContext(t.Context(), method, url, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

// restoreMCPAdminConfig restores the process-wide MCP admin config store after
// a probe of PUT /api/mcp/config.
func restoreMCPAdminConfig(t *testing.T) {
	t.Helper()
	m := getMCPAdmin()
	prev := m.svc.Config.Current()
	t.Cleanup(func() {
		if err := m.svc.Config.Set(prev); err != nil {
			t.Errorf("restore MCP admin config: %v", err)
		}
	})
}

// Bounded local autonomy: the node-local emergency kill switch narrows only.
// Engaging it on a managed DP never changes the signed mode or scope; a
// CP-signed envelope keeps it engaged; clearing it returns exactly to the
// control plane's signed mode and scope, never beyond.
func TestCFG001MCP_ManagedDPKillSwitchNarrowsOnly(t *testing.T) {
	signer, _ := mcpProdSetup(t)
	swapClusterRole(t, "data-plane")
	applySnapshotMCP(ConfigSnapshot{MCPGatewaySnapshot: mcpSignedGWEnv(t, signer, 1, mcpObserveRollout(rollout.CapabilityGateway))})
	signed := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway)

	if err := getMCPRollout().emergencyDisable(rollout.CapabilityGateway, "cfg001-test"); err != nil {
		t.Fatal(err)
	}
	st := getMCPRollout().stateFor(rollout.CapabilityGateway)
	if !st.Killed() || !reflect.DeepEqual(readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway), signed) {
		t.Fatal("engaging the local kill switch must narrow without touching the signed state")
	}
	next := mcpSignedGWEnv(t, signer, 2, mcpObserveRollout(rollout.CapabilityGateway))
	applySnapshotMCP(ConfigSnapshot{MCPGatewaySnapshot: next})
	if !st.Killed() {
		t.Error("a CP-signed envelope lifted the data plane's local emergency stop")
	}
	if err := getMCPRollout().clearEmergency(rollout.CapabilityGateway); err != nil {
		t.Fatal(err)
	}
	got := readCPDPDPState(t, cpdp.CapabilityGateway, rollout.CapabilityGateway)
	if st.Killed() || got.Active != next.ContentHash || got.Mode != signed.Mode || got.ScopeHash != signed.ScopeHash {
		t.Errorf("clearing the local kill switch must return exactly to the signed state: %+v (signed mode %s scope %s)",
			got, signed.Mode, signed.ScopeHash)
	}
}
