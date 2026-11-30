package behave

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// binding is the controlled declaration path: one row per customer-managed
// capability. The static checker requires a row for every customer_managed /
// advanced_admin manifest entry (same id, same routes), so the generic
// harness below cannot silently skip a capability.
type binding struct {
	Capability string
	Path       string
	Field      string
	Valid      []any
	Invalid    []any
	Effective  func(*Plane) any
	Secret     bool
	// Direct marks a capability that a host path (file reload, SIGHUP) can
	// also set; the harness then proves that path validates and audits too.
	// It is a declared property, not inferred from the probe vectors (ASTRA
	// round 3: emptying Invalid used to disable the direct-path check).
	Direct bool
}

// mgmtBindings is a function returning a literal, not a variable, so no code
// can empty or replace the table after the gate has read it (ASTRA round 2).
func mgmtBindings() []binding {
	return []binding{
		{Capability: "maint.recovery.resume_interrupted_gate", Path: "/api/maint/policy", Field: "resume_interrupted_gate",
			Valid: []any{false, true}, Invalid: []any{"yes", 1},
			Effective: func(p *Plane) any { return p.Engine.Resume() }},
		{Capability: "maint.recovery.runtime_health_interval", Path: "/api/maint/policy", Field: "runtime_health_interval_s",
			Valid: []any{60, 5}, Invalid: []any{0, 4, 3601, -1, "30s"}, Direct: true,
			Effective: func(p *Plane) any { return p.Engine.Interval() }},
		{Capability: "support.upload_token", Path: "/api/maint/policy", Field: "upload_token",
			Valid: []any{"tok-SENTINEL-6f1c"}, Secret: true},
	}
}

func do(t *testing.T, h http.Handler, role, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	if role != "" {
		r.Header.Set("X-Role", role)
		r.Header.Set("X-User", role+"-user")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func num(v any) any { // JSON round-trip normalisation
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func eq(a, b any) bool { return reflect.DeepEqual(num(a), num(b)) }

func effectiveFromGET(t *testing.T, h http.Handler, field string) (configured, effective any, raw string) {
	w := do(t, h, "viewer", "GET", "/api/maint/policy", nil)
	var v map[string]map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return v["configured"][field], v["effective"][field], w.Body.String()
}

func TestManagementSurfaceConformance(t *testing.T) {
	for _, b := range mgmtBindings() {
		b := b
		t.Run(b.Capability, func(t *testing.T) {
			dir := t.TempDir()
			p := NewPlane(filepath.Join(dir, "settings.json"))
			h := p.Handler()

			// RBAC: anonymous and viewer writes are refused and change nothing.
			before := fmt.Sprint(p.Engine.Resume(), p.Engine.Interval())
			for role, want := range map[string]int{"": 401, "viewer": 403} {
				if w := do(t, h, role, "PUT", b.Path, map[string]any{b.Field: b.Valid[0]}); w.Code != want {
					t.Errorf("RBAC: %q write got %d, want %d", role, w.Code, want)
				}
			}
			if do(t, h, "", "GET", b.Path, nil).Code != 401 {
				t.Errorf("RBAC: anonymous read was not refused")
			}
			if after := fmt.Sprint(p.Engine.Resume(), p.Engine.Interval()); after != before {
				t.Errorf("RBAC: refused write changed the engine (%s -> %s)", before, after)
			}

			for _, v := range b.Valid {
				audits := len(p.Audit)
				if w := do(t, h, "admin", "PUT", b.Path, map[string]any{b.Field: v}); w.Code/100 != 2 {
					t.Fatalf("valid write %v refused: %d %s", v, w.Code, w.Body)
				}
				// Audit: exactly one entry naming the actor.
				if len(p.Audit) != audits+1 || p.Audit[len(p.Audit)-1].Actor != "admin-user" {
					t.Errorf("audit: write of %v produced no attributable audit entry", v)
				}
				if b.Secret {
					// Secrets: never echoed by any read surface.
					_, _, raw := effectiveFromGET(t, h, b.Field)
					if bytes.Contains([]byte(raw), []byte(fmt.Sprint(v))) {
						t.Errorf("secret: GET response contains the secret value")
					}
					continue
				}
				// API -> engine: the engine applies it; configured and effective are both reported.
				if got := b.Effective(p); !eq(got, v) {
					t.Errorf("applies: wrote %v, engine uses %v", v, got)
				}
				conf, eff, _ := effectiveFromGET(t, h, b.Field)
				if !eq(conf, v) || !eq(eff, v) {
					t.Errorf("configured/effective: wrote %v, GET reports configured=%v effective=%v", v, conf, eff)
				}
				// Persistence: survives a restart.
				if got := b.Effective(p.Restart()); !eq(got, v) {
					t.Errorf("persists: wrote %v, after restart engine uses %v", v, got)
				}
			}
			// Validation: invalid values are refused and leave the engine unchanged.
			if !b.Secret {
				last := b.Effective(p)
				for _, v := range b.Invalid {
					if w := do(t, h, "admin", "PUT", b.Path, map[string]any{b.Field: v}); w.Code != 400 {
						t.Errorf("invalid: %v accepted (%d)", v, w.Code)
					}
					if got := b.Effective(p); !eq(got, last) {
						t.Errorf("invalid: %v changed the engine to %v", v, got)
					}
				}
				// Unsupported direct path: the host reload path must enforce the same rules.
				if b.Direct {
					bad := -1
					audits := len(p.Audit)
					if err := p.DirectReload(Settings{Interval: &bad}); err == nil {
						t.Errorf("direct path: invalid value accepted outside the API")
					}
					ok := 30
					_ = p.DirectReload(Settings{Interval: &ok})
					if len(p.Audit) == audits {
						t.Errorf("direct path: a host reload changed the setting without an audit record")
					}
				}
				// GUI -> API -> engine: EXECUTE the request the control produces
				// (ASTRA round 1: inspecting it was not enough). Start from the
				// other valid value so a no-op cannot pass.
				if len(b.Valid) > 1 {
					do(t, h, "admin", "PUT", b.Path, map[string]any{b.Field: b.Valid[1]})
					m, path, body := GUIControl(b.Capability, b.Valid[0])
					if path != b.Path {
						t.Errorf("gui: control posts to %s, capability API is %s", path, b.Path)
					}
					if w := do(t, h, "admin", m, path, body); w.Code/100 != 2 {
						t.Errorf("gui: the control's request %s %s %v was refused: %d", m, path, body, w.Code)
					}
					if got := b.Effective(p); !eq(got, b.Valid[0]) {
						t.Errorf("gui: operating the control for %v left the engine at %v (request %s %s %v)", b.Valid[0], got, m, path, body)
					}
				}
			}
		})
	}
}

// Concurrency: racing writers leave configured == effective == persisted, and
// the final value is one that was written.
func TestManagementSurfaceConcurrentWrites(t *testing.T) {
	p := NewPlane(filepath.Join(t.TempDir(), "s.json"))
	h := p.Handler()
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			do(t, h, "admin", "PUT", "/api/maint/policy", map[string]any{"runtime_health_interval_s": 5 + v})
		}(i)
	}
	wg.Wait()
	conf, eff, _ := effectiveFromGET(t, h, "runtime_health_interval_s")
	if !eq(conf, eff) || !eq(p.Restart().Engine.Interval(), eff) {
		t.Fatalf("concurrent writes diverged: configured=%v effective=%v persisted=%v", conf, eff, p.Restart().Engine.Interval())
	}
}

// Secrets: a generic crawler, independent of bindings and annotations (ASTRA
// round 1). Every secret gets a sentinel; EVERY read route of the plane is
// fetched at the highest role; no response may contain a sentinel. A new
// route, or an existing one changed to echo a secret, is covered without anyone
// declaring it.
func TestSecretNonDisclosureCrawler(t *testing.T) {
	p := NewPlane(filepath.Join(t.TempDir(), "s.json"))
	h := p.Handler()
	var sentinels []string
	for _, b := range mgmtBindings() {
		if !b.Secret {
			continue
		}
		s := fmt.Sprintf("SENTINEL-%s-7d1e", b.Field)
		sentinels = append(sentinels, s)
		if w := do(t, h, "admin", "PUT", b.Path, map[string]any{b.Field: s}); w.Code/100 != 2 {
			t.Fatalf("seed %s: %d", b.Capability, w.Code)
		}
	}
	for _, route := range ReadRoutes() {
		body := do(t, h, "admin", "GET", route, nil).Body.String()
		for _, s := range sentinels {
			if strings.Contains(body, s) {
				t.Errorf("secret disclosed by GET %s", route)
			}
		}
	}
}
