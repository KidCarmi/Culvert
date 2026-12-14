package main

// mgmt_surface_harness_test.go — the generic real-product harness of the
// Management Surface Contract (ADR-0066 PR-3, product contract MGT-001).
//
// For each row of mgmtBindings() it drives the REAL admin stack — an
// httptest.Server over uiMiddlewareChain (the production chain: panic
// recovery → uiIPGuardMiddleware → securityMiddleware → uiAuthMiddleware →
// uiMetadataEnforcement) around the wired mux (newE2EFixture),
// with real logins for every role — and proves, counting every executed
// assertion per phase. Every refusal phase starts from the engine's seeded,
// non-empty owner state, so a refusal that destroys state is visible:
//
//	rbac      an unauthenticated caller and every role below the writer are
//	          refused, with no change to the owner, its state file or the
//	          audit ring (byte-for-byte) — once with the C2 metadata gate
//	          enforcing and once in its break-glass shadow mode, so the
//	          handler's own requireRole is exercised
//	invalid   every declared Invalid value, sent as the declared writer, is
//	          refused with a validation 4xx, with no change to the owner, its
//	          state file or the audit ring
//	applies   every Valid value, sent as the declared writer (the least
//	          admitted role, not admin), is enforced by the data path, read
//	          through an accessor of the owning package (not the handler's
//	          response), and the live owner holds exactly the complete state
//	          the binding's write semantics (adds / replaces) predict
//	persists  a FRESH owner instance loaded from the state file enforces it
//	          and holds that complete expected state
//	audit     exactly one entry carrying the value, attributed to the writer's
//	          authenticated identity
//	restarts  on the SHIPPED DEFAULT DEPLOYMENT (no -config, the data dir
//	          the only durable state), booted through the production startup
//	          shim, the owner's state files are backup artifacts of the data
//	          dir, and after a restart (fresh owners, the same shim, nothing
//	          but the data dir carried over) it holds and enforces exactly
//	          what the admin API accepted before it
//	converges (cluster-synced rows) after EVERY accepted write, a new
//	          snapshot was published and, served by the real control-plane
//	          GetConfig and applied by the real data-plane fetchAndApply onto
//	          a fresh owner, enforces what the CP enforces
//	datapath  (rows that change traffic handling, design §16.6) a request
//	          driven through main's production proxy handler does NOT enforce
//	          each Valid value before its accepted write and DOES after it;
//	          the restarts and converges phases probe the proxy the same way
//	          (mgmt_surface_datapath_test.go)
//
// A capability whose required phase executed zero assertions fails. Faults for
// the self-test (mgmt_surface_selftest_test.go) wrap the accepted admin write
// (mgmtFault.around) or sit in two taps around the real chain (the session's
// outerTap and innerTap), all at the test side, so no production code carries
// a hook: this file is compiled by `go test` alone.
//
// Hermeticity: every global the run touches is swapped for a fresh instance
// and restored (the rollback-surface stores, admission owners, the cluster
// auth/last-good globals, the config store, the cluster store, the version
// directory, the audit ring and the admin API limiter). Audit is asserted on
// unique entry content inside a fresh ring, never on length deltas.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/admission"
	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/pac"
	"github.com/KidCarmi/Culvert/internal/scanner"
)

// Harness phases.
const (
	mgmtPhaseRBAC      = "rbac"
	mgmtPhaseInvalid   = "invalid"
	mgmtPhaseApplies   = "applies"
	mgmtPhasePersists  = "persists"
	mgmtPhaseRestarts  = "restarts"
	mgmtPhaseAudit     = "audit"
	mgmtPhaseConverges = "converges"
	mgmtPhaseDataPath  = "datapath"
)

// mgmtEngine binds a row to the capability's owner. Effective and Reload read
// through the owning data-path package (internal/scanner, internal/pac,
// internal/admission), never through the handler's response.
type mgmtEngine struct {
	// Install points the owner at a fresh store persisted under dir,
	// registers its restoration and returns the owner's state files.
	Install func(t *testing.T, dir string) (stateFiles []string)
	// Body is the api_write request body for probe value v.
	Body func(t *testing.T, s *mgmtSession, v string) any
	// Effective returns the value the data path enforces for probe v (v
	// itself when v is in force).
	Effective func(v string) string
	// Fingerprint summarises the owner's whole effective state.
	Fingerprint func() string
	// Reload loads a fresh owner from the state files and returns what it
	// would enforce for probe v.
	Reload func(t *testing.T, stateFiles []string, v string) string
	// Audited reports whether e records the accepted write of v.
	Audited func(e *AuditEntry, v string) bool
	// Shadow points the handler's owner at an un-enforced copy for the
	// duration of one request (fault injection: the apply is dropped while
	// persist, audit and publish still happen). It returns the restore.
	Shadow func() (restore func())
	// Hold captures the owner currently installed and returns the function
	// that reinstates it (the convergence phase swaps in a data-plane owner
	// between control-plane writes).
	Hold func() (reinstate func())
	// Seed is representative non-empty owner state, disjoint from the probe
	// vectors: every run starts from it, so a refusal or a write that
	// destroys existing state is visible.
	Seed []string
	// State and ReloadState return the owner's COMPLETE state as values (the
	// probe-value form): the live owner's, and a fresh owner's loaded from
	// the state files.
	State       func() []string
	ReloadState func(t *testing.T, stateFiles []string) []string
	// Wipe empties the live owner in place (fault injection: a refusal that
	// destroys state, e.g. dpiScanner.Set(nil) on a validation-error branch).
	Wipe func()
	// Persist writes durable owner state holding exactly values to the state
	// files (fault injection: a persist that drops earlier values).
	Persist func(t *testing.T, stateFiles []string, values []string)
	// Boot starts the owner the way the process start of the deployment s
	// describes does: it installs fresh, empty owner instances (registering
	// their restoration) and runs main's production startup shim for the
	// capability's slice on s, so the slice's resolver and loader, and the
	// shim's wiring of them, decide whether and where the owner persists.
	// Install, above, points the owner at a file the TEST chose, which is
	// why the persists phase alone could not see #2291 (a default boot kept
	// the DPI and SSL-bypass lists in memory only).
	Boot func(t *testing.T, s *startupState)
	// Durable returns the state files of the owner currently installed, or
	// none when it holds its state in memory only.
	Durable func() []string
	// Artifacts are the capability's OWN backup artifacts, as data-dir-relative
	// file names: a default boot must persist to exactly these (a state file
	// that is some other owner's artifact, e.g. the DPI list written to
	// ssl_bypass.json, would load as the wrong owner's state at the next boot).
	Artifacts []string
	// Relocate points fc at an operator-chosen state file under dir and
	// reports whether the slice has such a setting (self-test fault
	// state-outside-backup; nil when it has none).
	Relocate func(fc *FileConfig, dir string) bool
	// Synced marks a capability carried by the cluster ConfigSnapshot.
	Synced bool
	// Diverge moves the live owner away from v without saving: for an
	// owner with no empty state (a two-valued action), whose fresh instance
	// could already hold v. The persists phase reloads the files while the
	// live owner holds something else, so a reader that reads the live owner
	// instead of the files fails; the convergence phase starts the data
	// plane's fresh owner there, so its proof is never vacuous. nil when the
	// owner's fresh state is empty.
	Diverge func(v string)
	// Witness summarises every process-wide value a reader must leave
	// untouched, revision counters included, so a reader that writes the
	// live owner without changing its effective state is still seen (nil:
	// Fingerprint is the witness).
	Witness func() string
	// Probe drives a request through main's production proxy handler (p)
	// and returns what the proxy enforced for probe v (v itself when v is in
	// force), read off the wire and the request log, never off the owner.
	// Required when the binding declares Traffic (mgmtTrafficProblem).
	Probe func(t *testing.T, p *mgmtProxy, v string) string
}

// ── Session: the real admin stack with one login per role ──────────────────

// mgmtDPNodeID is the enrolled data-plane node of the convergence phase.
const mgmtDPNodeID = "mgt001-dp"

type mgmtSession struct {
	fx      *e2eFixture
	clients map[UIRole]*http.Client // "" is the unauthenticated caller
	dpCert  *x509.Certificate
	// armed is the self-test fault the two taps act on (a mgmtFault; empty
	// when disarmed), and armedRow the binding under test.
	armed    atomic.Value
	armedRow atomic.Pointer[binding]
	// proxy is the run's real proxy request path (Traffic rows; nil
	// otherwise).
	proxy *mgmtProxy
}

// newMgmtSession starts the full admin middleware chain over the wired mux
// and logs in once per role. Logins are mutating /api requests, so the admin
// API limiter is isolated first.
//
// The server is newE2EFixture's chain (what startUI assembles) with two
// test-side taps for the self-test: one outside the whole chain and one
// between the C2 metadata gate and the wired mux. Disarmed, both are
// pass-throughs; neither exists outside this file.
func newMgmtSession(t *testing.T) *mgmtSession {
	t.Helper()
	withFreshAPILimiter(t)
	fx := newE2EFixture(t)
	s := &mgmtSession{fx: fx}
	// uiMiddlewareChain is the production chain itself, so the taps can never
	// drift from what startUI runs: innerTap wraps the mux the chain is given
	// (inside the C2 metadata gate), outerTap wraps the whole chain.
	srv := httptest.NewServer(s.outerTap(uiMiddlewareChain(s.innerTap(d0WireMux(t)))))
	t.Cleanup(srv.Close)
	fx.srv = srv
	_, cert := newSAMLTestKeyPair(t, mgmtDPNodeID)
	s.dpCert = cert
	s.clients = map[UIRole]*http.Client{
		RoleAdmin:    fx.loginAs(e2eAdminUser, e2eAdminPass),
		RoleOperator: fx.loginAs(e2eOpUser, e2eOpPass),
		RoleViewer:   fx.loginAs(e2eViewUser, e2eViewPass),
		"":           fx.anonClient(),
	}
	return s
}

// armedFault is the fault the taps act on.
func (s *mgmtSession) armedFault() mgmtFault {
	f, _ := s.armed.Load().(mgmtFault)
	return f
}

// arm sets the fault the taps act on, and the row it targets, and returns the
// disarm.
func (s *mgmtSession) arm(f mgmtFault, b *binding) (disarm func()) {
	s.armedRow.Store(b)
	s.armed.Store(f)
	return func() {
		s.armed.Store(mgmtNoFault)
		s.armedRow.Store(nil)
	}
}

// outerTap wraps the whole chain. Armed with audit-on-refusal, every refusal
// (any status >= 400, including the auth middleware's 401 and the C2 gate's
// 403) appends an unrelated audit entry before its status is written.
func (s *mgmtSession) outerTap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.armedFault() == mgmtFaultAuditOnRefusal {
			w = &mgmtRefusalWriter{ResponseWriter: w, onRefusal: func() {
				auditEvent(r, "mgt001.fault", "refusal", "an entry a refused request must not leave")
			}}
		}
		next.ServeHTTP(w, r)
	})
}

// mgmtRefusalWriter runs onRefusal once when a refusal status is written, so
// its effect is in place before the client sees the status.
type mgmtRefusalWriter struct {
	http.ResponseWriter
	onRefusal func()
	fired     bool
}

func (w *mgmtRefusalWriter) WriteHeader(code int) {
	if code >= http.StatusBadRequest && !w.fired {
		w.fired = true
		w.onRefusal()
	}
	w.ResponseWriter.WriteHeader(code)
}

// innerTap sits between the C2 metadata gate and the wired mux, where the
// handler's own logic begins. Armed, it models a handler defect:
//
//	skip-handler-rbac     the handler sees an admin role whatever the session's
//	                      role is (its requireRole is bypassed)
//	destructive-refusal   a refusal of the row's write empties the live owner
//	                      before answering (dpiScanner.Set(nil) on the
//	                      validation-error branch)
//	handler-above-writer  the row's write requires admin (requireRole(RoleAdmin))
//	                      although the binding declares a lower writer
func (s *mgmtSession) innerTap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := s.armedRow.Load()
		f := s.armedFault()
		switch {
		case f == mgmtFaultSkipHandlerRBAC:
			r = r.WithContext(context.WithValue(r.Context(), uiRoleKey{}, RoleAdmin))
		case b == nil || r.Method != b.Method || r.URL.Path != b.Path:
			// Not the row's write.
		case f == mgmtFaultDestructiveRefusal:
			w = &mgmtRefusalWriter{ResponseWriter: w, onRefusal: b.Engine.Wipe}
		case f == mgmtFaultHandlerAboveWriter && !uiRole(r).HasRole(RoleAdmin):
			http.Error(w, "Forbidden: insufficient role", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// do sends one request through the real stack as role.
func (s *mgmtSession) do(t *testing.T, role UIRole, method, path string, body any) (code int, resp []byte) {
	t.Helper()
	rd := io.Reader(http.NoBody)
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s %s body: %v", method, path, err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, s.fx.srv.URL+path, rd)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := s.clients[role].Do(req)
	if err != nil {
		t.Fatalf("%s %s as %q: %v", method, path, role, err)
	}
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read %s %s response: %v", method, path, err)
	}
	return r.StatusCode, data
}

// cpCall is the data plane's transport: the REAL control-plane GetConfig,
// called as the enrolled node (peer certificate on the context).
func (s *mgmtSession) cpCall(ctx context.Context, method string, req json.RawMessage) (json.RawMessage, error) {
	if method != methodGetConfig {
		return nil, fmt.Errorf("mgt001 data plane: unexpected method %s", method)
	}
	ctx = peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{s.dpCert}},
	}})
	return (&controlPlaneServer{}).GetConfig(ctx, req)
}

// isolate swaps every global a harness run reaches for a fresh instance and
// restores it: the handler publishes and versions every accepted write, and
// the convergence phase runs the full snapshot apply.
func (s *mgmtSession) isolate(t *testing.T) {
	t.Helper()
	csrIsolateRollbackStores(t)
	withClusterAuthLastGoodGlobals(t) // idp, config/cluster stores, session key, auth settings, DP flags, dataDir
	bindFreshAdmissionOwners(t)
	resetConfigSnapshotApplyHealth(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	snapshotConfigVersionsDir(t)
	globalConfigStore = &ConfigStore{}
	globalClusterStore = newTestClusterStore(t)
	globalClusterStore.RegisterNode(&EnrolledNode{
		NodeID:     mgmtDPNodeID,
		Status:     "connected",
		CertSerial: s.dpCert.SerialNumber.Text(16),
	})
	t.Cleanup(audit.SwapRingForTest())
	withFreshAPILimiter(t)
	withC2Mode(t, c2ModeEnforce) // the production default; the rbac phase also probes shadow
	// The rules (snapshotPolicyStoreForTest, above) and the default action
	// are restored together: the data-path probes install their own rules.
	action := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(action) })
}

// ── Faults (self-test only) ────────────────────────────────────────────────

// mgmtFault names one defect injected into the admin write path.
type mgmtFault string

const (
	mgmtNoFault               mgmtFault = ""
	mgmtFaultDropApply        mgmtFault = "drop-apply"
	mgmtFaultDropPersist      mgmtFault = "drop-persist"
	mgmtFaultDropAudit        mgmtFault = "drop-audit"
	mgmtFaultDropPublish      mgmtFault = "drop-publish"
	mgmtFaultDropPublishFirst mgmtFault = "drop-publish-first"
	mgmtFaultAuditOnRefusal   mgmtFault = "audit-on-refusal"
	mgmtFaultSkipHandlerRBAC  mgmtFault = "skip-handler-rbac"
	// ASTRA round 2 on #2203.
	mgmtFaultDestructiveRefusal mgmtFault = "destructive-refusal"
	mgmtFaultPersistLatestOnly  mgmtFault = "persist-latest-only"
	mgmtFaultHandlerAboveWriter mgmtFault = "handler-above-writer"
	// #2291: the restart of the restarts phase boots on an empty data dir,
	// as if the owner's state lived outside the persistent volume.
	mgmtFaultEphemeralRestart mgmtFault = "ephemeral-restart"
	// The deployment's configuration points the owner at a file outside the
	// data dir's backup artifacts: the restart keeps it, so only the artifact
	// check can fail, which also proves Boot reads the deployment's
	// configuration through the production resolver.
	mgmtFaultStateOutsideBackup mgmtFault = "state-outside-backup"
	// Design §16.6, last row: the proxy request path reads a stale copy of
	// the owner (the seed only) while the owner itself holds every accepted
	// value, as a proxy that stopped consulting the live owner would.
	mgmtFaultStaleDataPath mgmtFault = "stale-datapath"
	// The probe is pointed at a stand-in forward proxy that relays without
	// any of Culvert's enforcement while the owner keeps every accepted
	// value: only a Probe that reads the outcome off the proxy it is given
	// can fail, so a Probe that reads the owner is caught.
	mgmtFaultUnwiredProxy mgmtFault = "unwired-proxy"
	// The engine's readers (Reload, ReloadState) are given a defect: they
	// answer from the live owner instead of the state files (caught by the
	// persists phase's divergence guard), or they write the live owner
	// while keeping its effective state (caught by its no-write guard).
	mgmtFaultReaderReadsLive mgmtFault = "reader-reads-live"
	mgmtFaultReaderApplies   mgmtFault = "reader-applies"
)

// around runs the i-th accepted admin write with the fault's effect removed:
//
//	drop-apply           the handler mutates an un-enforced copy of the owner
//	drop-persist         the owner's state files are put back as they were
//	persist-latest-only  the durable state is rewritten to hold only this
//	                     write's value (earlier saved values are dropped)
//	drop-audit           the handler's audit entry goes to a discarded ring
//	drop-publish         the handler publishes to a discarded config store
//	drop-publish-first   as drop-publish, for the first accepted write only
//
// audit-on-refusal, skip-handler-rbac, destructive-refusal and
// handler-above-writer act through the session's taps (armed for the whole
// run), ephemeral-restart and state-outside-backup in mgmtRestartPhase, and
// stale-datapath and unwired-proxy in the data-path probe
// (mgmtSession.dataPath), and reader-reads-live and reader-applies in the
// persists phase's readers (mgmtSession.reload), not here.
func (f mgmtFault) around(t *testing.T, b *binding, i int, stateFiles []string, write func()) {
	t.Helper()
	switch f {
	case mgmtNoFault, mgmtFaultAuditOnRefusal, mgmtFaultSkipHandlerRBAC,
		mgmtFaultDestructiveRefusal, mgmtFaultHandlerAboveWriter, mgmtFaultEphemeralRestart,
		mgmtFaultStateOutsideBackup, mgmtFaultStaleDataPath, mgmtFaultUnwiredProxy,
		mgmtFaultReaderReadsLive, mgmtFaultReaderApplies:
		write()
	case mgmtFaultPersistLatestOnly:
		write()
		b.Engine.Persist(t, stateFiles, []string{b.Valid[i]})
	case mgmtFaultDropApply:
		restore := b.Engine.Shadow()
		defer restore()
		write()
	case mgmtFaultDropPersist:
		saved := mgmtReadFiles(t, stateFiles)
		write()
		mgmtRestoreFiles(t, saved)
	case mgmtFaultDropAudit:
		restore := audit.SwapRingForTest()
		defer restore()
		write()
	case mgmtFaultDropPublish:
		mgmtDiscardPublish(write)
	case mgmtFaultDropPublishFirst:
		if i == 0 {
			mgmtDiscardPublish(write)
		} else {
			write()
		}
	default:
		t.Fatalf("unknown fault %q", f)
	}
}

// mgmtDiscardPublish runs write with the handler publishing to a discarded
// config store.
func mgmtDiscardPublish(write func()) {
	committed := globalConfigStore
	globalConfigStore = &ConfigStore{}
	defer func() { globalConfigStore = committed }()
	write()
}

// ── Record: executed assertions per phase ──────────────────────────────────

type mgmtRecord struct {
	counts   map[string]int
	failures map[string][]string
}

func newMgmtRecord() *mgmtRecord {
	return &mgmtRecord{counts: map[string]int{}, failures: map[string][]string{}}
}

// check counts one executed assertion of phase and records its failure.
func (r *mgmtRecord) check(phase string, ok bool, format string, args ...any) {
	r.counts[phase]++
	if !ok {
		r.failures[phase] = append(r.failures[phase], fmt.Sprintf(format, args...))
	}
}

// requiredPhases are the phases a row must execute.
func (b *binding) requiredPhases() []string {
	p := []string{mgmtPhaseRBAC, mgmtPhaseInvalid, mgmtPhaseApplies, mgmtPhasePersists, mgmtPhaseRestarts, mgmtPhaseAudit}
	if b.Engine.Synced {
		p = append(p, mgmtPhaseConverges)
	}
	if b.Traffic {
		p = append(p, mgmtPhaseDataPath)
	}
	return p
}

// requireSound fails t for every recorded failure and every required phase
// that executed no assertion (a vacuous proof).
func (r *mgmtRecord) requireSound(t *testing.T, b *binding) {
	t.Helper()
	t.Logf("%s: executed assertions per phase: %v", b.Capability, r.counts)
	for _, p := range r.unsound(b) {
		t.Error(p)
	}
}

// unsound lists every recorded failure and every required phase of b that
// executed no assertion.
func (r *mgmtRecord) unsound(b *binding) []string {
	var out []string
	for _, p := range b.requiredPhases() {
		if r.counts[p] == 0 {
			out = append(out, fmt.Sprintf("%s: phase %s executed no assertion: the proof would be vacuous", b.Capability, p))
		}
		for _, f := range r.failures[p] {
			out = append(out, fmt.Sprintf("%s [%s]: %s", b.Capability, p, f))
		}
	}
	return out
}

// ── The harness ────────────────────────────────────────────────────────────

// runMgmtHarness runs every phase of b against the real stack, with fault
// applied to each accepted admin write. Infrastructure errors fail t; contract
// failures are returned in the record (so the self-test can require them).
func runMgmtHarness(t *testing.T, s *mgmtSession, b *binding, fault mgmtFault) *mgmtRecord {
	t.Helper()
	if len(b.Valid) < 2 || len(b.Invalid) < 1 {
		t.Fatalf("%s: binding needs >= 2 Valid and >= 1 Invalid probe values", b.Capability)
	}
	if b.Write != mgmtWriteAdds && b.Write != mgmtWriteReplaces {
		t.Fatalf("%s: binding declares no write semantics (Write %q)", b.Capability, b.Write)
	}
	if msg := mgmtTrafficProblem(b); msg != "" {
		t.Fatal(msg)
	}
	s.isolate(t)
	if b.Engine.Synced {
		// A cluster-synced capability is written on the control plane: the
		// doors that publish through publishClusterSettingChange publish
		// only from it (policyPublishesFromThisNode).
		setClusterRoleForTest(t, "control-plane")
	}
	s.proxy = nil
	if b.Traffic {
		s.proxy = newMgmtProxy(t)
		if fault == mgmtFaultUnwiredProxy {
			s.proxy.unwired = newMgmtUnwiredProxy(t, s.proxy)
		}
	}
	dir := t.TempDir()
	files := mgmtInstallSeeded(t, b, dir)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("baseline publish: %v", err)
	}
	defer s.arm(fault, b)()
	rec := newMgmtRecord()
	mgmtRBACPhase(t, s, b, files, rec)
	// Each refusal phase starts from the seeded state: a refusal in the
	// phase before that emptied the owner must not leave this one probing
	// empty state again. Without a defect the reseed changes nothing.
	files = mgmtInstallSeeded(t, b, dir)
	mgmtInvalidPhase(t, s, b, files, rec)
	files = mgmtInstallSeeded(t, b, dir)
	for i := range b.Valid {
		published := globalConfigStore.Version()
		mgmtProbeBefore(t, s, b, b.Valid[i], rec)
		mgmtValidWrite(t, s, b, files, i, fault, rec)
		mgmtProbeEnforced(t, s, b, mgmtPhaseDataPath, fmt.Sprintf("after the accepted write of %q", b.Valid[i]), b.writtenInForce(i), rec)
		if b.Engine.Synced {
			// After EVERY accepted write, not once at the end: a later
			// publish would carry an earlier unpublished value and hide
			// a fleet left stale (ASTRA: drop-publish-first).
			mgmtConvergePhase(t, s, b, mgmtPhaseConverges, b.writtenInForce(i), published, rec)
		}
	}
	mgmtRestartPhase(t, s, b, fault, rec)
	return rec
}

// mgmtInstallSeeded installs, persisted under dir, a fresh owner holding the
// engine's Seed both durably and live, so the refusal probes and the first
// write run against representative non-empty state (ASTRA:
// destructive-refusal).
func mgmtInstallSeeded(t *testing.T, b *binding, dir string) []string {
	t.Helper()
	if len(b.Engine.Seed) == 0 {
		t.Fatalf("%s: the engine declares no seed state", b.Capability)
	}
	files := b.Engine.Install(t, dir)
	b.Engine.Persist(t, files, b.Engine.Seed)
	files = b.Engine.Install(t, dir) // a fresh owner loaded from the seeded files
	if got, want := mgmtSorted(b.Engine.State()), mgmtSorted(b.Engine.Seed); !slices.Equal(got, want) {
		t.Fatalf("%s: seeded owner holds %q, want %q", b.Capability, got, want)
	}
	return files
}

// writtenInForce are the Valid values the owner enforces after the i-th
// accepted write: every value written so far, or the latest one alone.
func (b *binding) writtenInForce(i int) []string {
	if b.Write == mgmtWriteReplaces {
		return b.Valid[i : i+1]
	}
	return b.Valid[:i+1]
}

// mgmtSorted returns a sorted copy of values.
func mgmtSorted(values []string) []string {
	out := append([]string(nil), values...)
	slices.Sort(out)
	return out
}

// expectedState is the owner's complete state after the i-th accepted write,
// derived from the binding's declared write semantics: the seed plus every
// value written so far, or the latest value alone.
func (b *binding) expectedState(i int) []string {
	if b.Write == mgmtWriteReplaces {
		return []string{b.Valid[i]}
	}
	return mgmtSorted(append(append([]string(nil), b.Engine.Seed...), b.Valid[:i+1]...))
}

// mgmtRoleUser is the e2e fixture's login for role.
func mgmtRoleUser(role UIRole) string {
	switch role {
	case RoleAdmin:
		return e2eAdminUser
	case RoleOperator:
		return e2eOpUser
	case RoleViewer:
		return e2eViewUser
	}
	return ""
}

// mgmtState is the owner's observable state: its effective fingerprint and
// its state files' bytes.
type mgmtState struct {
	fp    string
	files map[string]*[]byte
}

func mgmtCapture(t *testing.T, b *binding, files []string) mgmtState {
	t.Helper()
	return mgmtState{fp: b.Engine.Fingerprint(), files: mgmtReadFiles(t, files)}
}

func (a mgmtState) equal(b mgmtState) bool {
	if a.fp != b.fp || len(a.files) != len(b.files) {
		return false
	}
	for p, x := range a.files {
		y, ok := b.files[p]
		if !ok || (x == nil) != (y == nil) || (x != nil && !bytes.Equal(*x, *y)) {
			return false
		}
	}
	return true
}

// mgmtAuditFor returns the ring entries recording the accepted write of v.
func mgmtAuditFor(b *binding, v string) []AuditEntry {
	var out []AuditEntry
	entries := auditGet()
	for i := range entries {
		if b.Engine.Audited(&entries[i], v) {
			out = append(out, entries[i])
		}
	}
	return out
}

// mgmtAuditRing is the run's isolated audit ring, every entry and field, as
// bytes: a refused request must leave it byte-for-byte unchanged, not merely
// free of an entry shaped like the accepted write (ASTRA: audit-on-refusal).
func mgmtAuditRing(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(auditGet())
	if err != nil {
		t.Fatalf("marshal audit ring: %v", err)
	}
	return raw
}

// mgmtUnderC2Mode runs fn with the C2 metadata gate in mode, through the seam
// the C2 tests use (c2EnforceMode, as withC2Mode swaps it), and restores the
// previous mode. The gate reads the mode per request.
func mgmtUnderC2Mode(mode string, fn func()) {
	prev := c2EnforceMode
	c2EnforceMode = mode
	defer func() { c2EnforceMode = prev }()
	fn()
}

// mgmtRBACPhase probes every role below the writer twice: with the C2
// metadata gate enforcing (the default), and in its supported break-glass
// shadow mode (CULVERT_C2_ENFORCE=false), where only the handler's own
// requireRole stands between a lower role and the write (ASTRA:
// skip-handler-rbac).
func mgmtRBACPhase(t *testing.T, s *mgmtSession, b *binding, files []string, rec *mgmtRecord) {
	t.Helper()
	for _, mode := range []string{c2ModeEnforce, c2ModeShadow} {
		mgmtUnderC2Mode(mode, func() {
			for _, role := range []UIRole{"", RoleViewer, RoleOperator} {
				if role != "" && role.HasRole(b.Writer) {
					continue
				}
				mgmtRBACProbe(t, s, b, files, role, mode, rec)
			}
		})
	}
}

// mgmtRBACProbe sends one write as role and requires the refusal to leave the
// owner, its state file and the audit ring exactly as they were.
func mgmtRBACProbe(t *testing.T, s *mgmtSession, b *binding, files []string, role UIRole, mode string, rec *mgmtRecord) {
	t.Helper()
	v := b.Valid[0]
	label, want := string(role)+" (C2 "+mode+")", http.StatusForbidden
	if role == "" {
		label, want = "an unauthenticated caller (C2 "+mode+")", http.StatusUnauthorized
	}
	body := b.Engine.Body(t, s, v)
	before, ring := mgmtCapture(t, b, files), mgmtAuditRing(t)
	code, resp := s.do(t, role, b.Method, b.Path, body)
	rec.check(mgmtPhaseRBAC, code == want, "%s %s by %s: got %d, want %d (%s)", b.Method, b.Path, label, code, want, bytes.TrimSpace(resp))
	rec.check(mgmtPhaseRBAC, mgmtCapture(t, b, files).equal(before), "a refused write by %s changed the owner or its state file", label)
	rec.check(mgmtPhaseRBAC, b.Engine.Effective(v) != v, "a refused write by %s put %q in force", label, v)
	rec.check(mgmtPhaseRBAC, bytes.Equal(mgmtAuditRing(t), ring), "a refused write by %s changed the audit trail", label)
}

// mgmtValidationRefusal reports whether code is a validation refusal, not an
// authorization, routing, fence or rate refusal that would also leave the
// owner unchanged.
func mgmtValidationRefusal(code int) bool {
	switch code {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

func mgmtInvalidPhase(t *testing.T, s *mgmtSession, b *binding, files []string, rec *mgmtRecord) {
	t.Helper()
	for _, v := range b.Invalid {
		body := b.Engine.Body(t, s, v)
		before, ring := mgmtCapture(t, b, files), mgmtAuditRing(t)
		// As the declared writer: the refusal must come from validation,
		// not from a role check above the writer.
		code, resp := s.do(t, b.Writer, b.Method, b.Path, body)
		rec.check(mgmtPhaseInvalid, mgmtValidationRefusal(code), "invalid %q: got %d, want a validation 4xx (%s)", v, code, bytes.TrimSpace(resp))
		rec.check(mgmtPhaseInvalid, mgmtCapture(t, b, files).equal(before), "invalid %q changed the owner or its state file", v)
		rec.check(mgmtPhaseInvalid, bytes.Equal(mgmtAuditRing(t), ring), "invalid %q changed the audit trail", v)
	}
}

func mgmtValidWrite(t *testing.T, s *mgmtSession, b *binding, files []string, i int, fault mgmtFault, rec *mgmtRecord) {
	t.Helper()
	v := b.Valid[i]
	body := b.Engine.Body(t, s, v)
	var code int
	var resp []byte
	// As the binding's declared writer, its least admitted role (ASTRA:
	// handler-above-writer), not as admin.
	fault.around(t, b, i, files, func() {
		code, resp = s.do(t, b.Writer, b.Method, b.Path, body)
	})
	want := b.expectedState(i)
	rec.check(mgmtPhaseApplies, code/100 == 2, "valid %q as %s: got %d (%s)", v, b.Writer, code, bytes.TrimSpace(resp))
	got := b.Engine.Effective(v)
	rec.check(mgmtPhaseApplies, got == v, "valid %q accepted, but the data path enforces %q", v, got)
	live := mgmtSorted(b.Engine.State())
	rec.check(mgmtPhaseApplies, slices.Equal(live, want), "after valid %q the live owner holds %q, want %q", v, live, want)
	witness := b.witness()
	got = s.reload(t, b, files, v)
	rec.check(mgmtPhasePersists, got == v, "valid %q accepted, but a fresh owner loaded from disk enforces %q", v, got)
	// The COMPLETE reloaded state, not just the current probe (ASTRA:
	// persist-latest-only).
	durable := mgmtSorted(s.reloadState(t, b, files))
	rec.check(mgmtPhasePersists, slices.Equal(durable, want), "after valid %q a fresh owner loaded from disk holds %q, want %q", v, durable, want)
	// The no-write guard: reading the files back builds a fresh owner, it
	// never writes the live one.
	after := b.witness()
	rec.check(mgmtPhasePersists, after == witness, "reading the state files back after valid %q changed the live owner (%q -> %q): a reader must build a fresh owner", v, witness, after)
	if b.Engine.Diverge != nil {
		mgmtDivergedReload(t, s, b, files, v, want, rec)
	}
	mgmtAuditPhase(b, v, rec)
}

// mgmtDivergedReload is the persists phase's divergence guard: with the live
// owner moved away from v and nothing saved, a fresh owner loaded from the
// files must still enforce v and hold want. Every save rebuilds the files
// from the live owner, so without it a reader that read the live owner would
// pass. The live owner is put back afterwards.
func mgmtDivergedReload(t *testing.T, s *mgmtSession, b *binding, files []string, v string, want []string, rec *mgmtRecord) {
	t.Helper()
	reinstate := b.Engine.Hold()
	b.Engine.Diverge(v)
	moved := b.Engine.Effective(v) != v
	witness := b.witness()
	got := s.reload(t, b, files, v)
	durable := mgmtSorted(s.reloadState(t, b, files))
	after := b.witness()
	reinstate()
	rec.check(mgmtPhasePersists, moved, "Diverge left the live owner enforcing %q: the divergence guard would be vacuous", v)
	rec.check(mgmtPhasePersists, after == witness, "reading the state files back with the live owner moved away from %q changed the live owner (%q -> %q): a reader must build a fresh owner", v, witness, after)
	rec.check(mgmtPhasePersists, got == v && slices.Equal(durable, want),
		"with the live owner moved away from %q and nothing saved, a fresh owner loaded from disk enforces %q and holds %q, want %q and %q: the reader follows the live owner, not the files", v, got, durable, v, want)
}

// witness is the engine's no-write witness (Witness, or Fingerprint).
func (b *binding) witness() string {
	if b.Engine.Witness != nil {
		return b.Engine.Witness()
	}
	return b.Engine.Fingerprint()
}

// reload is the engine's Reload. Armed with reader-reads-live it answers
// from the live owner instead; armed with reader-applies it first writes the
// live owner without changing its effective state (the owner held and
// reinstated), as a reader that applied the files to the live owner would.
func (s *mgmtSession) reload(t *testing.T, b *binding, files []string, v string) string {
	t.Helper()
	switch s.armedFault() {
	case mgmtFaultReaderReadsLive:
		return b.Engine.Effective(v)
	case mgmtFaultReaderApplies:
		b.Engine.Hold()()
	}
	return b.Engine.Reload(t, files, v)
}

// reloadState is the engine's ReloadState, under the same reader faults.
func (s *mgmtSession) reloadState(t *testing.T, b *binding, files []string) []string {
	t.Helper()
	switch s.armedFault() {
	case mgmtFaultReaderReadsLive:
		return b.Engine.State()
	case mgmtFaultReaderApplies:
		b.Engine.Hold()()
	}
	return b.Engine.ReloadState(t, files)
}

// mgmtDefaultDeployment is the startup state of the shipped default
// deployment: docker-compose.yml's proxy service and the image CMD pass no
// -config, so loadFileConfigAndFlags yields an empty FileConfig, and the
// proxy listens on 8080. TestManagementSurfaceHarness_DefaultDeploymentPremise
// pins the premise against both files.
func mgmtDefaultDeployment() *startupState {
	return &startupState{fc: &FileConfig{}, pPort: 8080}
}

// bootExpectedState is the owner's complete state after every Valid value was
// accepted, starting from a default boot's empty owner.
func (b *binding) bootExpectedState() []string {
	if b.Write == mgmtWriteReplaces {
		return []string{b.Valid[len(b.Valid)-1]}
	}
	return mgmtSorted(b.Valid)
}

// mgmtRestartPhase proves the capability's lifecycle on the deployment
// customers run rather than on an owner the test pointed at a file: the
// persists phase passed for proxy.security.dpi_patterns while a default boot
// kept the list in memory, so every edit was answered 200, audited, versioned
// and lost at the next container restart (#2291).
//
// It boots the owner through the production startup shim with the data dir
// as the only durable state, requires every state file to be a backup
// artifact of that data dir (so a volume-only restart and a backup/restore
// carry it), writes every Valid value through the admin API as the declared
// writer, then restarts: fresh owner instances, the same shim, the same data
// dir, nothing else carried over. The rebooted owner must hold and enforce
// exactly what was accepted.
func mgmtRestartPhase(t *testing.T, s *mgmtSession, b *binding, fault mgmtFault, rec *mgmtRecord) {
	t.Helper()
	if b.Engine.Boot == nil || b.Engine.Durable == nil || len(b.Engine.Artifacts) == 0 {
		t.Fatalf("%s: the engine declares no production Boot/Durable/Artifacts: the restarts phase cannot run", b.Capability)
	}
	// Nothing but the data dir may carry state: not even the working
	// directory (the PAC slice reads a CWD-relative legacy file).
	t.Chdir(t.TempDir())
	prev := dataDir
	t.Cleanup(func() { dataDir = prev })
	dataDir = t.TempDir()
	deployment := mgmtDefaultDeployment()
	if fault == mgmtFaultStateOutsideBackup && !b.Engine.Relocate(deployment.fc, t.TempDir()) {
		t.Fatalf("%s: state-outside-backup needs a slice with an operator-chosen state file", b.Capability)
	}
	b.Engine.Boot(t, deployment)
	want := make([]string, 0, len(b.Engine.Artifacts))
	backed := map[string]bool{}
	for _, a := range defaultBackupArtifacts(dataDir) {
		backed[a.SrcPath] = true
	}
	for _, name := range b.Engine.Artifacts {
		p := filepath.Join(dataDir, name)
		rec.check(mgmtPhaseRestarts, backed[p], "%s is declared as the capability's artifact but is not a backup artifact of the data dir", name)
		want = append(want, p)
	}
	durable := mgmtSorted(b.Engine.Durable())
	rec.check(mgmtPhaseRestarts, slices.Equal(durable, mgmtSorted(want)),
		"a default boot persists to %q, want exactly the capability's backup artifacts %q (none: every accepted write lives in memory and is lost at the next restart)", durable, mgmtSorted(want))
	for _, v := range b.Valid {
		code, resp := s.do(t, b.Writer, b.Method, b.Path, b.Engine.Body(t, s, v))
		rec.check(mgmtPhaseRestarts, code/100 == 2, "valid %q as %s on a default boot: got %d (%s)", v, b.Writer, code, bytes.TrimSpace(resp))
	}
	accepted := b.bootExpectedState()
	live := mgmtSorted(b.Engine.State())
	rec.check(mgmtPhaseRestarts, slices.Equal(live, accepted), "on a default boot the live owner holds %q, want %q", live, accepted)
	if fault == mgmtFaultEphemeralRestart {
		dataDir = t.TempDir()
	}
	b.Engine.Boot(t, deployment)
	got := mgmtSorted(b.Engine.State())
	rec.check(mgmtPhaseRestarts, slices.Equal(got, accepted),
		"after a restart of the default deployment the owner holds %q, want %q (accepted before the restart)", got, accepted)
	for _, v := range accepted {
		eff := b.Engine.Effective(v)
		rec.check(mgmtPhaseRestarts, eff == v, "after a restart of the default deployment the data path enforces %q for accepted %q", eff, v)
	}
	mgmtProbeEnforced(t, s, b, mgmtPhaseRestarts, "after a restart of the default deployment", accepted, rec)
	if b.Engine.Synced {
		// A restarted control plane publishes what it loaded (start-up's
		// first publish), and the restored list must reach data planes as
		// authority (CLU-010: a parsed file proves it), not as absent.
		published := globalConfigStore.Version()
		if err := publishCurrentConfigSnapshot(); err != nil {
			t.Fatalf("%s: publish after the restart: %v", b.Capability, err)
		}
		mgmtConvergePhase(t, s, b, mgmtPhaseRestarts, accepted, published, rec)
	}
}

// mgmtNonEmpty returns the non-empty paths.
func mgmtNonEmpty(paths ...string) []string {
	var out []string
	for _, p := range paths {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// mgmtAuditPhase requires exactly one entry recording the accepted write of
// v, attributed to the declared writer's authenticated identity.
func mgmtAuditPhase(b *binding, v string, rec *mgmtRecord) {
	entries := mgmtAuditFor(b, v)
	rec.check(mgmtPhaseAudit, len(entries) == 1, "valid %q accepted with %d audit entries, want exactly 1", v, len(entries))
	if len(entries) == 1 {
		user := mgmtRoleUser(b.Writer)
		rec.check(mgmtPhaseAudit, strings.HasPrefix(entries[0].Actor, user+"@"), "audit entry for %q is attributed to %q, not the authenticated %s %s", v, entries[0].Actor, b.Writer, user)
	}
}

// mgmtConvergePhase proves the CP→DP path for the accepted writes so far:
// the write published a new snapshot, and that snapshot, served by the real
// GetConfig to an enrolled node and applied by the real fetchAndApply onto a
// fresh owner instance (the data plane's own store), enforces every written
// value and exactly what the control plane enforces. The control plane's
// owner is put back afterwards, so the next write lands on it.
func mgmtConvergePhase(t *testing.T, s *mgmtSession, b *binding, phase string, written []string, publishedBefore int64, rec *mgmtRecord) {
	t.Helper()
	cpFP := b.Engine.Fingerprint()
	cpVersion := globalConfigStore.Version()
	last := written[len(written)-1]
	rec.check(phase, cpVersion > publishedBefore, "accepted write %q published no new snapshot (version %d before and after)", last, cpVersion)
	defer b.Engine.Hold()()
	b.Engine.Install(t, t.TempDir()) // the data plane's owner starts empty
	if b.Engine.Diverge != nil {
		b.Engine.Diverge(last) // an owner with no empty state starts elsewhere
	}
	rec.check(phase, b.Engine.Fingerprint() != cpFP, "the data plane's fresh owner already matches the control plane (vacuous)")
	// The snapshot apply mutates ipf and rl IN PLACE (RISK-030): bind fresh
	// admission owners at the apply site so the restore never hands the next
	// test a mutated filter or limiter (TestSnapshotApplyFixture_Wall_*).
	bindFreshAdmissionOwners(t)
	dp := &DataPlaneClient{nodeID: mgmtDPNodeID, callForTest: s.cpCall}
	dp.fetchAndApply(t.Context())
	rec.check(phase, dp.lastVersion.Load() == cpVersion, "data plane applied version %d, control plane committed %d", dp.lastVersion.Load(), cpVersion)
	rec.check(phase, lastConfigSnapshotApplyOK(), "the data plane's snapshot apply was rejected")
	for _, v := range written {
		got := b.Engine.Effective(v)
		rec.check(phase, got == v, "after the write of %q the data plane does not enforce %q (enforces %q)", last, v, got)
	}
	rec.check(phase, b.Engine.Fingerprint() == cpFP, "data plane state %q != control plane state %q", b.Engine.Fingerprint(), cpFP)
	mgmtProbeEnforced(t, s, b, phase, fmt.Sprintf("on the data plane, after the write of %q", last), written, rec)
}

// ── State files ────────────────────────────────────────────────────────────

// mgmtReadFiles reads each file; a missing file maps to nil.
func mgmtReadFiles(t *testing.T, files []string) map[string]*[]byte {
	t.Helper()
	out := make(map[string]*[]byte, len(files))
	for _, p := range files {
		data, err := os.ReadFile(p) // #nosec G304 -- test-owned temp path
		switch {
		case errors.Is(err, fs.ErrNotExist):
			out[p] = nil
		case err != nil:
			t.Fatalf("read state file %s: %v", p, err)
		default:
			out[p] = &data
		}
	}
	return out
}

// mgmtRestoreFiles puts each file back as it was (removing one that did not
// exist).
func mgmtRestoreFiles(t *testing.T, saved map[string]*[]byte) {
	t.Helper()
	for p, data := range saved {
		if data == nil {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("remove state file %s: %v", p, err)
			}
			continue
		}
		if err := os.WriteFile(p, *data, 0o600); err != nil {
			t.Fatalf("restore state file %s: %v", p, err)
		}
	}
}

// ── Engine: DPI signature patterns (internal/scanner) ──────────────────────

// mgmtDPIPayload is response content carrying probe v and nothing else a
// bound pattern matches.
func mgmtDPIPayload(v string) []byte {
	return []byte("<html><body>mgt001 response body: " + v + " end</body></html>")
}

func mgmtDPIPatternsEngine() mgmtEngine {
	const file = "content_scan.json"
	return mgmtEngine{
		Install: func(t *testing.T, dir string) []string {
			t.Helper()
			path := filepath.Join(dir, file)
			orig := dpiScanner
			fresh := scanner.New(1 << 20)
			if err := fresh.Load(path); err != nil {
				t.Fatalf("load DPI scanner: %v", err)
			}
			dpiScanner = fresh
			t.Cleanup(func() { dpiScanner = orig })
			return []string{path}
		},
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"pattern": v} // the request the GUI control sends (addDpiPattern)
		},
		Effective: func(v string) string {
			matched, _ := dpiScanner.Scan(mgmtDPIPayload(v))
			return matched
		},
		Fingerprint: func() string { return strings.Join(dpiScanner.List(), "\n") },
		Reload: func(t *testing.T, files []string, v string) string {
			t.Helper()
			fresh := scanner.New(1 << 20)
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload DPI scanner: %v", err)
			}
			matched, _ := fresh.Scan(mgmtDPIPayload(v))
			return matched
		},
		Audited: func(e *AuditEntry, v string) bool { return e.Action == "dpi.add" && e.Detail == v },
		Shadow: func() func() {
			engine := dpiScanner
			shadow := scanner.New(1 << 20)
			_ = shadow.Set(engine.List())
			shadow.SetPath(engine.Path())
			dpiScanner = shadow
			return func() { dpiScanner = engine }
		},
		Hold: func() func() {
			cur := dpiScanner
			return func() { dpiScanner = cur }
		},
		Seed:  []string{"mgt001-dpi-seed"},
		State: func() []string { return dpiScanner.List() },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			fresh := scanner.New(1 << 20)
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload DPI scanner: %v", err)
			}
			return fresh.List()
		},
		Wipe:      func() { _ = dpiScanner.Set(nil) },
		Boot:      mgmtBootInspectionRules,
		Durable:   func() []string { return mgmtNonEmpty(dpiScanner.Path()) },
		Artifacts: []string{"dpi_patterns.json"},
		Relocate: func(fc *FileConfig, dir string) bool {
			fc.Proxy.ContentScanFile = filepath.Join(dir, "content_scan.json")
			return true
		},
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			fresh := scanner.New(1 << 20)
			if err := fresh.Set(values); err != nil {
				t.Fatalf("persist DPI patterns: %v", err)
			}
			fresh.SetPath(files[0])
			if err := fresh.Save(); err != nil {
				t.Fatalf("persist DPI patterns: %v", err)
			}
		},
		Synced: true,
		Probe:  mgmtDPIProbe,
	}
}

// mgmtBootInspectionRules boots the inspection-rules slice (the DPI and
// SSL-bypass lists) the way a fresh process does: both owners start as the
// globals' initial values (scanner.go, policy.go) and main's shim loads both.
func mgmtBootInspectionRules(t *testing.T, s *startupState) {
	t.Helper()
	dpi, bypass := dpiScanner, sslBypass
	dpiScanner, sslBypass = scanner.New(1<<20), &SSLBypassMatcher{}
	t.Cleanup(func() { dpiScanner, sslBypass = dpi, bypass })
	initSSLBypassAndDPI(s)
}

// ── Engine: default PAC proxy endpoint (internal/pac) ──────────────────────

// mgmtPACFallback is the request host /proxy.pac would fall back to; a
// configured endpoint must win over it.
const mgmtPACFallback = "mgt001-fallback.invalid"

// mgmtPACSplit splits a "host:port" probe at its last colon.
func mgmtPACSplit(v string) (host string, port int) {
	i := strings.LastIndex(v, ":")
	if i < 0 {
		return v, 0
	}
	p, err := strconv.Atoi(v[i+1:])
	if err != nil {
		return v, 0
	}
	return v[:i], p
}

// mgmtPACState is a legacy PAC config's complete state in probe form: its
// configured "host:port" endpoint (none when no host is configured) and any
// exclusion, which no probe writes.
func mgmtPACState(c pac.Config) []string {
	var out []string
	if c.ProxyHost != "" {
		out = append(out, c.ProxyHost+":"+strconv.Itoa(c.ProxyPort))
	}
	for _, e := range c.Exclusions {
		out = append(out, "exclusion:"+e)
	}
	return out
}

// mgmtPACEndpoint is the endpoint an artifact's first PROXY directive names.
func mgmtPACEndpoint(a pac.Artifact) string {
	if len(a.ProxyChain) == 0 {
		return ""
	}
	return strings.TrimPrefix(a.ProxyChain[0], "PROXY ")
}

func mgmtPACEndpointEngine() mgmtEngine {
	const file = "pac_config.json"
	return mgmtEngine{
		Install: func(t *testing.T, dir string) []string {
			t.Helper()
			path := filepath.Join(dir, file)
			origStore, origCache := pacStore, pacArtifactCache
			fresh := &PACStore{}
			if err := fresh.Load(path); err != nil {
				t.Fatalf("load PAC store: %v", err)
			}
			pacStore, pacArtifactCache = fresh, &pac.ArtifactCache{}
			t.Cleanup(func() { pacStore, pacArtifactCache = origStore, origCache })
			return []string{path}
		},
		Body: func(t *testing.T, s *mgmtSession, v string) any {
			t.Helper()
			// Echo the revision the API read surface hands out (2F-A fence),
			// so a refusal can only come from RBAC or validation.
			code, raw := s.do(t, RoleAdmin, http.MethodGet, "/api/pac-config", nil)
			var cur PACConfig
			if code != http.StatusOK || json.Unmarshal(raw, &cur) != nil {
				t.Fatalf("GET /api/pac-config: %d %s", code, raw)
			}
			host, port := mgmtPACSplit(v)
			return map[string]any{"proxyHost": host, "proxyPort": port, "exclusions": []string{}, "revision": cur.Revision}
		},
		Effective: func(string) string {
			// The artifact /proxy.pac serves (servePACFile's cache path).
			return mgmtPACEndpoint(pacArtifactCache.Legacy(pacStore, mgmtPACFallback))
		},
		Fingerprint: func() string { return pacStore.Compile(mgmtPACFallback).Digest },
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			fresh := &pac.Store{}
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload PAC store: %v", err)
			}
			return mgmtPACEndpoint(fresh.Compile(mgmtPACFallback))
		},
		Audited: func(e *AuditEntry, v string) bool {
			host, port := mgmtPACSplit(v)
			return e.Action == "pac.update" && e.Detail == fmt.Sprintf("host=%s port=%d exclusions=0", host, port)
		},
		Shadow: func() func() {
			engine := pacStore
			shadow := &PACStore{}
			shadow.Restore(engine.Snapshot())
			pacStore = shadow
			return func() { pacStore = engine }
		},
		Hold: func() func() {
			store, cache := pacStore, pacArtifactCache
			return func() { pacStore, pacArtifactCache = store, cache }
		},
		Seed:  []string{"mgt001-seed.corp.example:3128"},
		State: func() []string { return mgmtPACState(pacStore.Get()) },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			fresh := &pac.Store{}
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("reload PAC store: %v", err)
			}
			return mgmtPACState(fresh.Get())
		},
		Boot: func(t *testing.T, s *startupState) {
			t.Helper()
			// Every owner the PAC shim loads, as a fresh process holds them
			// (pac.go, pac_publish_api.go, pac_exceptions_api.go).
			store, cache, profiles := pacStore, pacArtifactCache, pacProfiles
			lifecycle, exceptions, legacyNewer := pacLifecycle, pacExceptions, pacLegacyNewerAtBoot.Load()
			pacStore, pacArtifactCache, pacProfiles = &PACStore{}, &pac.ArtifactCache{}, &pac.ProfileStore{}
			pacLifecycle, pacExceptions = &pac.LifecycleStore{}, &pac.ExceptionStore{}
			t.Cleanup(func() {
				pacStore, pacArtifactCache, pacProfiles = store, cache, profiles
				pacLifecycle, pacExceptions = lifecycle, exceptions
				pacLegacyNewerAtBoot.Store(legacyNewer)
			})
			initPAC(s)
		},
		Durable:   func() []string { return mgmtNonEmpty(pacStore.Path()) },
		Artifacts: []string{"pac_config.json"},
		Wipe: func() {
			st := pacStore.Snapshot()
			pacStore.Restore(pac.State{Path: st.Path, DefaultPort: st.DefaultPort, ModTime: st.ModTime})
		},
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			fresh := &pac.Store{}
			if err := fresh.Load(files[0]); err != nil {
				t.Fatalf("persist PAC config: %v", err)
			}
			c := pac.Config{Exclusions: []string{}}
			if len(values) > 0 {
				c.ProxyHost, c.ProxyPort = mgmtPACSplit(values[len(values)-1])
			}
			if err := fresh.Set(c); err != nil {
				t.Fatalf("persist PAC config: %v", err)
			}
		},
	}
}

// ── Engines: IP filter mode and per-IP rate limit (internal/admission) ─────
//
// Both capabilities are written by POST /api/security and persisted in
// admin_settings.json. A fresh owner is restored from that file by the
// admission owner's own restore decision (IPFilter.ApplySaved,
// RateLimiter.ApplySaved), the one LoadAdminSettings → applyAdminSecurity
// makes at boot, so the persists phase proves the product's decision rather
// than a mapping restated here.

// mgmtAdminSettingsFile is the admission owners' state file.
const mgmtAdminSettingsFile = "admin_settings.json"

// The IP filter engine's seeded list holds mgmtIPListed only; its mode is
// read with the request-path verdicts for a listed and an unlisted address,
// which must agree with it.
const (
	mgmtIPListed   = "192.0.2.10"
	mgmtIPUnlisted = "192.0.2.20"
)

// mgmtIPModeEnforced returns mode when the request path's verdicts for
// mgmtIPListed (listed, its entry present or not as inList says) and
// mgmtIPUnlisted (never an entry) are the ones mode prescribes: an allowlist
// admits exactly its entries, a blocklist everything but its entries, a
// disabled filter everything, an unknown mode nothing. Otherwise it returns
// mode marked as not enforced.
func mgmtIPModeEnforced(mode string, inList, listed, unlisted bool) string {
	known := mode == "allow" || mode == "block" || mode == ""
	if (mode == "allow" && listed == inList && !unlisted) || (mode == "block" && listed != inList && unlisted) ||
		(mode == "" && listed && unlisted) || (!known && !listed && !unlisted) {
		return mode
	}
	return mode + " (not enforced)"
}

// mgmtRatePerMinute is a limit in probe form: the requests-per-minute count,
// suffixed with the window when the window is not one minute.
func mgmtRatePerMinute(limit int, window string) string {
	if window == "1m0s" {
		return strconv.Itoa(limit)
	}
	return strconv.Itoa(limit) + "/" + window
}

// mgmtInstallAdmission binds fresh admission owners into ipf and rl, points
// the admin settings writer at dir, restores the owners from the file there
// through their own restore decision, and registers the restoration of all
// three. The node is made the control plane the convergence phase's data
// plane fetches from: POST /api/security publishes through
// publishClusterSettingChange, which publishes only from a control plane (a
// standalone node has no fleet to publish to).
func mgmtInstallAdmission(t *testing.T, dir string) []string {
	t.Helper()
	setClusterRoleForTest(t, "control-plane")
	path := filepath.Join(dir, mgmtAdminSettingsFile)
	withAdminSettingsPathForTest(t, path)
	filter, limiter := bindFreshAdmissionOwners(t)
	s, err := adminsettings.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		t.Fatalf("load admin settings: %v", err)
	default:
		_ = filter.ApplySaved(admission.SavedIPFilter{Mode: s.IPFilterMode, Entries: s.IPFilterList})
		_ = limiter.ApplySaved(admission.SavedRateLimit{RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
	}
	return []string{path}
}

// mgmtHoldAdmission captures the installed owners and settings path.
func mgmtHoldAdmission() func() {
	filter, limiter, path := ipf, rl, currentAdminSettingsPath()
	return func() {
		ipf, rl = filter, limiter
		adminSettingsMu.Lock()
		adminSettingsPath = path
		adminSettingsMu.Unlock()
	}
}

// mgmtPersistAdmission writes s as the admin settings file.
func mgmtPersistAdmission(t *testing.T, path string, s adminsettings.Settings) {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("persist admin settings: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("persist admin settings: %v", err)
	}
}

func mgmtIPFilterModeEngine() mgmtEngine {
	return mgmtEngine{
		Boot:      mgmtBootAdmission,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Install:   mgmtInstallAdmission,
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			return map[string]any{"ipFilterMode": v} // the request the GUI mode selector sends
		},
		Effective: func(string) string {
			return mgmtIPModeEnforced(ipf.Mode(), slices.Contains(ipf.List(), mgmtIPListed), ipf.Allowed(mgmtIPListed), ipf.Allowed(mgmtIPUnlisted))
		},
		Fingerprint: func() string {
			return ipf.Mode() + "|" + strings.Join(slices.Sorted(slices.Values(ipf.List())), ",")
		},
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewIPFilter()
			fresh.ApplySaved(admission.SavedIPFilter{Mode: s.IPFilterMode, Entries: s.IPFilterList})
			// Every state this engine persists lists mgmtIPListed (Persist
			// seeds it and no probe removes it), so the fresh owner is judged
			// with it listed: a restore that drops the entries fails here, not
			// only one that drops the mode.
			return mgmtIPModeEnforced(fresh.Mode(), true, fresh.Allowed(mgmtIPListed), fresh.Allowed(mgmtIPUnlisted))
		},
		Audited: func(e *AuditEntry, v string) bool {
			return e.Action == "security.update" && strings.HasPrefix(e.Detail, "mode="+v+" rpm=")
		},
		Shadow: func() func() {
			engine := ipf
			shadow := newIPFilter()
			shadow.Replace(engine.Mode(), engine.List())
			ipf = shadow
			return func() { ipf = engine }
		},
		Hold: mgmtHoldAdmission,
		// The mode has two writable values, so the seed is the second probe:
		// the first write moves away from it and the second back, each a
		// change the phases can see.
		Seed:  []string{"block"},
		State: func() []string { return []string{ipf.Mode()} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewIPFilter()
			fresh.ApplySaved(admission.SavedIPFilter{Mode: s.IPFilterMode, Entries: s.IPFilterList})
			return []string{fresh.Mode()}
		},
		Wipe: func() { ipf.Replace("", nil) },
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			s := adminsettings.Settings{IPFilterList: []string{mgmtIPListed}}
			if len(values) > 0 {
				s.IPFilterMode = values[len(values)-1]
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
	}
}

func mgmtRateLimitRPMEngine() mgmtEngine {
	return mgmtEngine{
		Boot:      mgmtBootAdmission,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Install:   mgmtInstallAdmission,
		Body: func(t *testing.T, _ *mgmtSession, v string) any {
			t.Helper()
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("rate limit probe %q: %v", v, err)
			}
			return map[string]any{"rateLimitRPM": n} // the request the GUI rate-limit control sends
		},
		Effective: func(string) string { return mgmtRatePerMinute(rl.Limit(), rl.Window().String()) },
		Fingerprint: func() string {
			return fmt.Sprintf("%d/%s/%t", rl.Limit(), rl.Window(), rl.Enabled())
		},
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewRateLimiter()
			fresh.ApplySaved(admission.SavedRateLimit{RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
			return mgmtRatePerMinute(fresh.Limit(), fresh.Window().String())
		},
		Audited: func(e *AuditEntry, v string) bool {
			return e.Action == "security.update" && strings.HasSuffix(e.Detail, " rpm="+v)
		},
		Shadow: func() func() {
			engine := rl
			shadow := newRateLimiter()
			shadow.Configure(engine.Limit(), engine.Window())
			shadow.ReplaceExemptions(engine.ListExemptions())
			rl = shadow
			return func() { rl = engine }
		},
		Hold:  mgmtHoldAdmission,
		Seed:  []string{"60"},
		State: func() []string { return []string{mgmtRatePerMinute(rl.Limit(), rl.Window().String())} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewRateLimiter()
			fresh.ApplySaved(admission.SavedRateLimit{RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
			return []string{mgmtRatePerMinute(fresh.Limit(), fresh.Window().String())}
		},
		Wipe: func() { rl.Configure(0, rl.Window()) },
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			var s adminsettings.Settings
			if len(values) > 0 {
				n, err := strconv.Atoi(values[len(values)-1])
				if err != nil {
					t.Fatalf("persist rate limit %q: %v", values[len(values)-1], err)
				}
				s.RateLimitRPM = n
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
	}
}

// mgmtBootAdmission boots the admission owners as a fresh process does:
// fresh owners, then the persistent-admin-state slice's resolver and
// LoadAdminSettings (applyAdminSecurity → ApplySaved).
func mgmtBootAdmission(t *testing.T, _ *startupState) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	withAdminSettingsPathForTest(t, currentAdminSettingsPath())
	durRestoreRewriteLoadState(t)
	origCommit, origAction := requireCommitEnabled(), defaultPolicyAction()
	t.Cleanup(func() { setRequireCommit(origCommit); setDefaultPolicyAction(origAction) })
	setClusterRoleForTest(t, "control-plane")
	LoadAdminSettings(resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath)
}
