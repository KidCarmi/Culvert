package main

// mgmt_surface_defaultaction_test.go — the engine and data-path probe of the
// Management Surface Contract binding row proxy.policy.default_action
// (ADR-0066, product contract MGT-001): what happens to a request no policy
// rule matches. The harness that drives it is mgmt_surface_harness_test.go.
//
// The owner is defaultPolicyActionState, an internal/defaultaction.Word in
// package main; admin_settings.json is its state file. Effective, State and
// Fingerprint read through that word only. Reload and ReloadState rebuild a
// fresh Word from the file with the owner's own pure decision
// (adminsettings.Load, defaultaction.Decide, Word.Set).
//
// The owner has two values and no empty state, which two of the harness's
// proofs would otherwise pass by coincidence:
//
//   - a fresh data plane could already hold the written action, so Install on
//     a directory with no state file starts it on the action the live owner
//     does not hold;
//   - every save rebuilds the file from the live owner, so a reader that read
//     the live owner would agree with the file.
//     TestManagementSurfaceDefaultAction_ReadersFollowTheFile moves the two
//     apart.

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/defaultaction"
	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// mgmtFreshDefaultAction is what a fresh process's owner enforces before any
// loader runs: the zero Word is deny.
const mgmtFreshDefaultAction = "deny"

// mgmtOtherAction is the canonical action that is not a.
func mgmtOtherAction(a string) string {
	if a == "allow" {
		return "deny"
	}
	return "allow"
}

// mgmtInstallDefaultAction points the admin-settings writer at dir and starts
// the owner from the file there: the zero word's deny, then main's
// applyAdminDefaultAction (what LoadAdminSettings applies the stored value
// with). With no file there it starts on the action the live owner does not
// hold (see the file comment). The path, the saved claims and the action are
// put back on cleanup.
func mgmtInstallDefaultAction(t *testing.T, dir string) []string {
	t.Helper()
	withAdminSettingsDurableState(t)
	path := filepath.Join(dir, mgmtAdminSettingsFile)
	withAdminSettingsPathForTest(t, path)
	prev := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(prev) })
	s, err := adminsettings.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		setDefaultPolicyAction(mgmtOtherAction(prev))
	case err != nil:
		t.Fatalf("load admin settings: %v", err)
	default:
		adminSettingClaims.Store(uint32(claimsFromAdminSettings(&s)))
		setDefaultPolicyAction(mgmtFreshDefaultAction)
		applyAdminDefaultAction(s.DefaultAction)
	}
	return []string{path}
}

// mgmtBootDefaultAction boots the owner as a fresh process of deployment s
// does, over the policy store of a default deployment, which holds no rule.
func mgmtBootDefaultAction(t *testing.T, s *startupState) {
	t.Helper()
	mgmtBootDefaultActionOver(t, s, nil)
}

// mgmtBootDefaultActionOver boots the owner over a policy store holding
// rules: the zero word, then main's two loaders of the action in start-up
// order, the config/derivation shim (an empty action derives allow with no
// rule and deny with rules, POL-002) and LoadAdminSettings at the production
// path. Everything else LoadAdminSettings restores is bound fresh and put
// back, as mgmtBootAdmission does; the caller restores the policy rules.
func mgmtBootDefaultActionOver(t *testing.T, s *startupState, rules []PolicyRule) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	withAdminSettingsDurableState(t)
	durRestoreRewriteLoadState(t)
	origCommit, origAction := requireCommitEnabled(), defaultPolicyAction()
	t.Cleanup(func() { setRequireCommit(origCommit); setDefaultPolicyAction(origAction) })
	setDefaultPolicyAction(mgmtFreshDefaultAction)
	policyStore.ReplaceAll(rules)
	initRewriteAndDefaultAction(s)
	LoadAdminSettings(resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath)
}

func mgmtDefaultActionEngine() mgmtEngine {
	return mgmtEngine{
		Install:   mgmtInstallDefaultAction,
		Boot:      mgmtBootDefaultAction,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"action": v} // the request the GUI control sends (setDefaultAction)
		},
		Effective:   func(string) string { return defaultPolicyActionState.Action().String() },
		Fingerprint: func() string { return defaultPolicyActionState.Action().String() },
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := &defaultaction.Word{}
			action, _ := defaultaction.Decide(s.DefaultAction)
			fresh.Set(action)
			return fresh.Action().String()
		},
		Audited: func(e *AuditEntry, v string) bool { return e.Action == "policy.default_action" && e.Object == v },
		Shadow: func() func() {
			// The owner is one process-wide word, not an object a copy can
			// stand in for: the write's apply is undone instead, after its
			// persist, audit and publish ran.
			live := defaultPolicyAction()
			return func() { setDefaultPolicyAction(live) }
		},
		Hold: func() func() {
			path, claims, action := currentAdminSettingsPath(), adminSettingClaims.Load(), defaultPolicyAction()
			return func() {
				adminSettingClaims.Store(claims)
				adminSettingsMu.Lock()
				adminSettingsPath = path
				adminSettingsMu.Unlock()
				setDefaultPolicyAction(action)
			}
		},
		// The action has two values, so the seed is the second probe: the
		// first write moves away from it and the second back.
		Seed:  []string{"deny"},
		State: func() []string { return []string{defaultPolicyActionState.Action().String()} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := &defaultaction.Word{}
			action, _ := defaultaction.Decide(s.DefaultAction)
			fresh.Set(action)
			return []string{fresh.Action().String()}
		},
		// No empty state: a refusal that destroys the owner's state flips it.
		Wipe: func() { setDefaultPolicyAction(mgmtOtherAction(defaultPolicyAction())) },
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			var s adminsettings.Settings
			if len(values) > 0 {
				s.DefaultAction = values[len(values)-1]
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
		Probe:  mgmtDefaultActionProbe,
	}
}

// ── Data-path probe ─────────────────────────────────────────────────────────

// mgmtDefaultActionProbe sends a CONNECT through the proxy for a probe origin
// by the name localhost, which no policy rule names (the probe rules name IP
// literals), so only the default action decides it. It returns the action the
// proxy applied: "allow" for a 200 with a default-allow request-log entry,
// "deny" for a 403 with a POLICY_DEFAULT_DENY one. Any other answer, or one
// without its entry (a rule matched, or nothing decided), is described.
func mgmtDefaultActionProbe(t *testing.T, p *mgmtProxy, _ string) string {
	t.Helper()
	defer reqlog.SwapRingForTest()()
	_, port, err := net.SplitHostPort(p.origins[mgmtProbeOrigins[0]].Listener.Addr().String())
	if err != nil {
		t.Fatalf("default-action probe origin address: %v", err)
	}
	target := net.JoinHostPort("localhost", port)
	conn, err := mgmtDialFrom(t.Context(), "127.0.0.1", p.addr)
	if err != nil {
		return "probe failed: " + err.Error()
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return "probe failed: " + err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "probe failed: " + err.Error()
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		if _, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.RuleMatched == "default-allow" }); ok {
			return "allow"
		}
	case http.StatusForbidden:
		if _, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.Status == "POLICY_DEFAULT_DENY" }); ok {
			return "deny"
		}
	}
	return fmt.Sprintf("status %d without the default action's request-log entry", resp.StatusCode)
}

// ── The readers follow the file ─────────────────────────────────────────────

// mgmtDefaultActionWitness is everything a reader must leave untouched: the
// whole packed word (its set counter moves on every set, even one that keeps
// the action) and POL-007's non-canonical record and per-source counters.
func mgmtDefaultActionWitness() string {
	return fmt.Sprintf("word=%d noncanonical=%p applied=%d,%d,%d", defaultPolicyActionState.Load(),
		noncanonicalDefaultActionState.Load(), noncanonicalDefaultActionApplied[0].Load(),
		noncanonicalDefaultActionApplied[1].Load(), noncanonicalDefaultActionApplied[2].Load())
}

// mgmtDefaultActionReaders are the two readers of the row's engine, as plain
// functions so a defective pair can stand in for them.
type mgmtDefaultActionReaders struct {
	one   func(t *testing.T, files []string, v string) string
	state func(t *testing.T, files []string) []string
}

// problems saves each action with main's own writer, moves the live owner to
// the other one without saving, and lists what the readers get wrong: an
// answer that is not the file's, or a write to the live owner.
func (r mgmtDefaultActionReaders) problems(t *testing.T) []string {
	t.Helper()
	files := mgmtInstallDefaultAction(t, t.TempDir())
	var problems []string
	for _, stored := range []string{"allow", "deny"} {
		setDefaultPolicyAction(stored)
		if err := SaveAdminSettings(); err != nil {
			t.Fatalf("save admin settings: %v", err)
		}
		setDefaultPolicyAction(mgmtOtherAction(stored))
		before := mgmtDefaultActionWitness()
		if got := r.one(t, files, stored); got != stored {
			problems = append(problems, fmt.Sprintf("Reload answers %q for a file that stores %q", got, stored))
		}
		if got := r.state(t, files); len(got) != 1 || got[0] != stored {
			problems = append(problems, fmt.Sprintf("ReloadState answers %q for a file that stores %q", got, stored))
		}
		if after := mgmtDefaultActionWitness(); after != before {
			problems = append(problems, fmt.Sprintf("reading the file wrote the live owner (%s -> %s)", before, after))
		}
	}
	return problems
}

// TestManagementSurfaceDefaultAction_ReadersFollowTheFile proves that the
// row's readers answer from the state file while the live owner holds the
// other action, and that they never write it. The defective readers are the
// negative controls: the same check must refuse each.
func TestManagementSurfaceDefaultAction_ReadersFollowTheFile(t *testing.T) {
	keepDefaultPolicyAction(t)
	e := mgmtDefaultActionEngine()
	for _, p := range (mgmtDefaultActionReaders{e.Reload, e.ReloadState}).problems(t) {
		t.Error(p)
	}
	for _, c := range []struct {
		name string
		r    mgmtDefaultActionReaders
	}{
		{"Reload reads the live owner", mgmtDefaultActionReaders{
			func(*testing.T, []string, string) string { return defaultPolicyAction() }, e.ReloadState,
		}},
		{"ReloadState reads the live owner", mgmtDefaultActionReaders{
			e.Reload, func(*testing.T, []string) []string { return []string{defaultPolicyAction()} },
		}},
		{"Reload applies to the live owner and puts it back", mgmtDefaultActionReaders{
			func(t *testing.T, files []string, v string) string {
				live, got := defaultPolicyAction(), e.Reload(t, files, v)
				setDefaultPolicyAction(got)
				setDefaultPolicyAction(live)
				return got
			}, e.ReloadState,
		}},
	} {
		if len(c.r.problems(t)) == 0 {
			t.Errorf("control %q was not detected", c.name)
		}
	}
}

// ── The empty value ─────────────────────────────────────────────────────────

// TestManagementSurfaceDefaultAction_EmptyValueThroughTheProxy pins, through
// main's production proxy handler, what a fresh process enforces for a
// request no rule matches when admin_settings.json leaves the default action
// empty (allow with no rule, deny with rules), and that an explicit stored
// value wins over the rule count either way (POL-002). The verdict is read
// off the wire and the request log, never off the owner.
func TestManagementSurfaceDefaultAction_EmptyValueThroughTheProxy(t *testing.T) {
	snapshotPolicyStoreForTest(t)
	keepDefaultPolicyAction(t)
	p := newMgmtProxy(t)
	unrelated := []PolicyRule{{Priority: 1, Name: "mgt001-unrelated", DestFQDN: "mgt001-unrelated.invalid", Action: ActionDrop}}
	for _, c := range []struct {
		name, stored string
		rules        []PolicyRule
		want         string
	}{
		{"empty with no rule allows", "", nil, "allow"},
		{"empty with a rule denies", "", unrelated, "deny"},
		{"explicit allow with a rule allows", "allow", unrelated, "allow"},
		{"explicit deny with no rule denies", "deny", nil, "deny"},
	} {
		t.Run(c.name, func(t *testing.T) {
			prev := dataDir
			t.Cleanup(func() { dataDir = prev })
			dataDir = t.TempDir()
			mgmtPersistAdmission(t, resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath, adminsettings.Settings{DefaultAction: c.stored})
			mgmtBootDefaultActionOver(t, mgmtDefaultDeployment(), c.rules)
			if got := policyStore.ConfiguredRuleCount(); got != len(c.rules) {
				t.Fatalf("booted over %d rules, want %d: the case would not test the rule count", got, len(c.rules))
			}
			if got := mgmtDefaultActionProbe(t, p, ""); got != c.want {
				t.Errorf("stored default_action %q over %d rule(s): a request no rule matches is %q through the proxy, want %q", c.stored, len(c.rules), got, c.want)
			}
		})
	}
}
