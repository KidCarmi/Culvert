// Package behave is an isolated feasibility fixture for the behavioural half of
// the Management Surface Contract. fixture.go is a miniature management plane
// built on Culvert's patterns (handler-level role check, audit-then-version,
// persisted settings, an engine that reads an effective value, a GUI layer
// that maps controls to request fields, a startup-only direct path).
// harness_test.go is the GENERIC conformance harness: it knows nothing about
// any one setting; it iterates the binding table. Each DEFECT seeds one of
// the required negative controls so the harness can be shown to catch it.
package behave

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
)

// Defect selects a seeded bug (empty: correct implementation).
var Defect = os.Getenv("DEFECT")

type Role int

const (
	Anonymous Role = iota
	Viewer
	Operator
	Admin
)

// ---- engine: what the data path actually uses -----------------------------

type Engine struct {
	mu       sync.RWMutex
	resume   bool
	interval int
}

func (e *Engine) Resume() bool  { e.mu.RLock(); defer e.mu.RUnlock(); return e.resume }
func (e *Engine) Interval() int { e.mu.RLock(); defer e.mu.RUnlock(); return e.interval }

// ---- persisted configuration ----------------------------------------------

type Settings struct {
	Resume      *bool   `json:"resume_interrupted_gate,omitempty"`
	Interval    *int    `json:"runtime_health_interval_s,omitempty"`
	UploadToken *string `json:"upload_token,omitempty"`
}

type AuditEntry struct{ Actor, Action, Object string }

type Plane struct {
	mu       sync.Mutex
	path     string
	settings Settings
	Engine   *Engine
	Audit    []AuditEntry
	Versions int
}

func NewPlane(path string) *Plane {
	p := &Plane{path: path, Engine: &Engine{interval: 30}}
	p.load()
	return p
}

// Restart simulates a process restart: a new plane over the same file.
func (p *Plane) Restart() *Plane { return NewPlane(p.path) }

func (p *Plane) load() {
	b, err := os.ReadFile(p.path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &p.settings)
	if p.settings.Resume != nil {
		p.Engine.resume = *p.settings.Resume
	}
	if p.settings.Interval != nil {
		p.Engine.interval = *p.settings.Interval
	}
}

func (p *Plane) save() error {
	if Defect == "no-persist" {
		return nil
	}
	b, _ := json.Marshal(p.settings)
	return os.WriteFile(p.path, b, 0o600)
}

// DirectReload is a startup/host path (like SIGHUP or a hand-edited file):
// it must go through the same validation and audit as the API.
func (p *Plane) DirectReload(s Settings) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s.Interval != nil {
		if err := validInterval(*s.Interval); err != nil && Defect != "direct-bypass" {
			return err
		}
	}
	p.apply(s)
	if Defect != "direct-bypass" {
		p.Audit = append(p.Audit, AuditEntry{"host", "settings.reload", "file"})
	}
	return p.save()
}

func validInterval(v int) error {
	if v < 5 || v > 3600 {
		return errors.New("runtime_health_interval_s must be 5..3600")
	}
	return nil
}

func (p *Plane) apply(s Settings) {
	p.Engine.mu.Lock()
	defer p.Engine.mu.Unlock()
	if s.Resume != nil {
		p.settings.Resume = s.Resume
		if Defect != "no-apply" {
			p.Engine.resume = *s.Resume
		}
	}
	if s.Interval != nil {
		p.settings.Interval = s.Interval
		p.Engine.interval = *s.Interval
	}
	if s.UploadToken != nil {
		p.settings.UploadToken = s.UploadToken
	}
}

// ---- admin API --------------------------------------------------------------

func roleOf(r *http.Request) Role {
	switch r.Header.Get("X-Role") {
	case "viewer":
		return Viewer
	case "operator":
		return Operator
	case "admin":
		return Admin
	}
	return Anonymous
}

func requireRole(w http.ResponseWriter, r *http.Request, min Role) bool {
	if roleOf(r) == Anonymous {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return false
	}
	if roleOf(r) < min {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

// view is the GET shape: configured vs effective are distinct fields.
type view struct {
	Configured Settings `json:"configured"`
	Effective  struct {
		Resume   bool `json:"resume_interrupted_gate"`
		Interval int  `json:"runtime_health_interval_s"`
	} `json:"effective"`
	UploadTokenSet bool `json:"upload_token_set"`
}

func (p *Plane) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/maint/policy", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if !requireRole(w, r, Viewer) {
				return
			}
			p.mu.Lock()
			v := view{Configured: p.settings, UploadTokenSet: p.settings.UploadToken != nil}
			if Defect != "secret-leak" {
				v.Configured.UploadToken = nil
			}
			v.Effective.Resume, v.Effective.Interval = p.Engine.Resume(), p.Engine.Interval()
			p.mu.Unlock()
			_ = json.NewEncoder(w).Encode(v)
		case http.MethodPut:
			min := Admin
			if Defect == "no-rbac" {
				min = Viewer
			}
			if !requireRole(w, r, min) {
				return
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			var s Settings
			if err := dec.Decode(&s); err != nil {
				http.Error(w, "invalid JSON", http.StatusBadRequest)
				return
			}
			if s.Interval != nil && Defect != "no-validation" {
				if err := validInterval(*s.Interval); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			p.mu.Lock()
			p.apply(s)
			if Defect != "no-audit" {
				p.Audit = append(p.Audit, AuditEntry{r.Header.Get("X-User"), "maint.policy.update", "policy"})
			}
			p.Versions++
			err := p.save()
			p.mu.Unlock()
			if err != nil {
				http.Error(w, "persist failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	// A second read surface that has nothing to do with the secret: the
	// generic crawler must cover it although no binding names it.
	mux.HandleFunc("/api/maint/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		if !requireRole(w, r, Viewer) {
			return
		}
		p.mu.Lock()
		d := map[string]any{"upload_token_set": p.settings.UploadToken != nil, "audit_entries": len(p.Audit)}
		if Defect == "diag-leak" && p.settings.UploadToken != nil {
			d["upload_token"] = *p.settings.UploadToken
		}
		p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(d)
	})
	return mux
}

// ReadRoutes lists every GET route the plane serves. In Culvert this is the
// uiRoutes table, not a list the harness author chooses.
func ReadRoutes() []string { return []string{"/api/maint/policy", "/api/maint/diagnostics"} }

// ---- GUI layer --------------------------------------------------------------

// GUIControl is what a rendered control does when the operator changes it:
// the request it sends. In the real product this is exercised by a frontend
// test that drives the control carrying data-capability=<id> and intercepts
// the request; the fixture models only that contract.
func GUIControl(capability string, value any) (method, path string, body map[string]any) {
	field := map[string]string{
		"maint.recovery.resume_interrupted_gate": "resume_interrupted_gate",
		"maint.recovery.runtime_health_interval": "runtime_health_interval_s",
	}[capability]
	if Defect == "gui-wrong-field" && strings.HasSuffix(capability, "resume_interrupted_gate") {
		field = "runtime_health_interval_s"
	}
	method = http.MethodPut
	if Defect == "gui-wrong-method" {
		method = http.MethodGet
	}
	return method, "/api/maint/policy", map[string]any{field: value}
}
