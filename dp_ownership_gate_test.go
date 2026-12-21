package main

// CFG-001 door coverage on a managed data plane. Completeness is derived, not
// listed: the HA write classification (ha_write_classes.go) maps every
// distributed admin route to the ConfigSnapshot fields it writes, the
// registry maps each field to its row and the row's authority, so a route
// that writes a governed row and is missing from dpRouteGates fails here.

import (
	"bytes"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// snapshotJSONRow maps a ConfigSnapshot JSON key to the registry row binding it.
func snapshotJSONRow(t *testing.T) map[string]*configSurfaceRow {
	t.Helper()
	st := reflect.TypeOf(ConfigSnapshot{})
	out := map[string]*configSurfaceRow{}
	for i := range configSurfaces {
		row := &configSurfaces[i]
		for _, b := range row.Bindings {
			if b.Struct != "ConfigSnapshot" {
				continue
			}
			f, ok := st.FieldByName(b.Field)
			if !ok {
				t.Fatalf("row %q binds unknown ConfigSnapshot field %s", row.ID, b.Field)
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			out[name] = row
		}
	}
	return out
}

func TestDPOwnershipGate_EveryGovernedDistributedRouteIsClassified(t *testing.T) {
	byJSON := snapshotJSONRow(t)
	checked := 0
	for path, class := range haRouteClasses {
		var governed []string
		for _, c := range class.carries {
			name, ok := strings.CutPrefix(c, "snapshot:")
			if !ok {
				continue
			}
			row := byJSON[name]
			if row == nil {
				t.Errorf("haRouteClasses[%q] carries snapshot field %q that no registry row binds", path, name)
				continue
			}
			if row.Kind == kindConfig && row.controlPlaneGoverned() {
				governed = append(governed, row.ID)
			}
		}
		if len(governed) == 0 {
			continue
		}
		checked++
		if _, ok := dpRouteGates[path]; !ok {
			t.Errorf("route %q writes control-plane-governed rows %v but dpRouteGates does not classify it "+
				"(refuse it whole, name the rows its handler guards, or say why it is node-local)", path, governed)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d governed distributed routes found; the derivation is broken", checked)
	}
}

func TestDPOwnershipGate_TableIsWellFormed(t *testing.T) {
	idx := getC2Index()
	for path, g := range dpRouteGates {
		kinds := 0
		for _, set := range []bool{len(g.rows) > 0, g.handler != "", g.local != ""} {
			if set {
				kinds++
			}
		}
		if kinds != 1 {
			t.Errorf("dpRouteGates[%q] must be exactly one of whole/handler/local", path)
		}
		if (g.handler != "") != (len(g.handlerRows) > 0) {
			t.Errorf("dpRouteGates[%q]: a handler entry names the rows it guards, and only it", path)
		}
		for _, id := range append(append([]string(nil), g.rows...), g.handlerRows...) {
			row := configSurfaceByID(id)
			if row == nil || row.Kind != kindConfig || !row.controlPlaneGoverned() {
				t.Errorf("dpRouteGates[%q] names %q, which is not a control-plane-governed config row", path, id)
			}
		}
		meta, ok := idx.Lookup(path)
		if !ok || meta.Path != path {
			t.Errorf("dpRouteGates key %q is not a uiRoutes path", path)
			continue
		}
		mutating := false
		for _, m := range meta.Methods {
			mutating = mutating || m.Mutating
		}
		if !mutating {
			t.Errorf("dpRouteGates[%q]: uiRoutes declares no mutating method", path)
		}
	}
}

// dpMutatingMethods lists the concrete mutating methods uiRoutes declares
// for a path (MethodAny expands to every mutating method).
func dpMutatingMethods(t *testing.T, path string) []string {
	t.Helper()
	meta, ok := getC2Index().Lookup(path)
	if !ok {
		t.Fatalf("no uiRoutes entry for %q", path)
	}
	set := map[string]bool{}
	for _, m := range meta.Methods {
		if !m.Mutating {
			continue
		}
		if m.Method == MethodAny {
			for _, x := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				set[x] = true
			}
			continue
		}
		set[m.Method] = true
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// Every whole-route door, every mutating method, through the production
// middleware chain with a real admin session: 409 before the handler runs.
// No control plane is reachable during the test, as during an outage: the
// refusal depends on the node's role, never on the control plane answering.
func TestDPOwnershipGate_WholeRoutesRefuseThroughTheProductionChain(t *testing.T) {
	// ~100 mutating requests through the real chain would drain the
	// process-wide mutating apiLimiter bucket and 429 later e2e logins.
	withFreshAPILimiter(t)
	fx := newE2EFixture(t)
	cli := fx.loginAs(e2eAdminUser, e2eAdminPass)
	swapClusterRole(t, "data-plane")

	paths := make([]string, 0, len(dpRouteGates))
	for p, g := range dpRouteGates {
		if len(g.rows) > 0 {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		target := p
		if strings.HasSuffix(target, "/") {
			target += "gate-probe"
		}
		for _, m := range dpMutatingMethods(t, p) {
			req, _ := http.NewRequestWithContext(t.Context(), m, fx.srv.URL+target, bytes.NewBufferString(`{}`))
			req.Header.Set("Content-Type", "application/json")
			resp, err := cli.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", m, target, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "control-plane managed") {
				t.Errorf("%s %s on a managed DP = %d %q, want the 409 control-plane-managed refusal",
					m, target, resp.StatusCode, strings.TrimSpace(string(body)))
			}
		}
	}
}

// The role gates answer first: a viewer gets 403, never a 409 describing the
// node's cluster role. Off a managed data plane the gate is inert.
func TestDPOwnershipGate_RoleFirstAndInertOffDataPlane(t *testing.T) {
	// ~100 mutating requests through the real chain would drain the
	// process-wide mutating apiLimiter bucket and 429 later e2e logins.
	withFreshAPILimiter(t)
	fx := newE2EFixture(t)
	viewer := fx.loginAs(e2eViewUser, e2eViewPass)
	swapClusterRole(t, "data-plane")
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, fx.srv.URL+"/api/default-action", bytes.NewBufferString(`{"action":"allow"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := viewer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST /api/default-action on a managed DP = %d, want 403", resp.StatusCode)
	}

	for _, role := range []string{"standalone", "control-plane"} {
		r := httptestAdminPost(t, "/api/default-action")
		swapClusterRole(t, role)
		if rows := dpGatedRows(r); len(rows) == 0 {
			t.Fatalf("dpGatedRows found nothing for /api/default-action")
		}
		if isManagedDataPlane() {
			t.Fatalf("role %q reads as a managed data plane", role)
		}
	}
}

func httptestAdminPost(t *testing.T, path string) *http.Request {
	t.Helper()
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, path, http.NoBody)
	return adminCtx(r)
}

// The SIGHUP reload's distributed part writes only governed rows, so a
// managed data plane skips it whole; pinned so a new distributed reload
// field is classified before it ships.
func TestDPOwnershipGate_HotReloadDistributedRowsAreGoverned(t *testing.T) {
	la := localAuthority{managed: true}
	for _, id := range hotReloadDistributedRows {
		if la.mayChange(id) {
			t.Errorf("SIGHUP distributed row %q is node-owned; the whole-part skip on a managed DP would drop a node-owned reload", id)
		}
	}
	if _, governed := hotReloadDistributedGoverned(localAuthority{}); governed {
		t.Error("the SIGHUP distributed part reads as governed off a managed data plane")
	}
}
