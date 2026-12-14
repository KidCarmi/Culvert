package main

// mgmt_surface_selftest_test.go — the harness self-test of design §16.6
// (ADR-0066, product contract MGT-001): a harness that passes whatever the
// handler does proves nothing, so for every bound capability each defect is
// injected in turn and the harness must FAIL, in every phase that owns it:
//
//	drop-apply          → applies    (the owner the data path reads never changed)
//	drop-persist        → persists   (a fresh owner loaded from disk lacks it)
//	drop-audit          → audit      (no attributable entry)
//	audit-on-refusal    → rbac, invalid (a refused request left an audit entry)
//	skip-handler-rbac   → rbac       (the handler's own role check is bypassed;
//	                                  caught with the C2 gate in break-glass shadow)
//	drop-publish        → converges  (cluster-synced rows: the DP never receives it)
//	drop-publish-first  → converges  (the first accepted write is not published;
//	                                  a later publish would carry it)
//	destructive-refusal → rbac, invalid (a refusal empties the live owner)
//	persist-latest-only → persists   (additive rows: the durable state keeps
//	                                  only the latest write's value)
//	handler-above-writer → applies   (rows written below admin: the handler
//	                                  demands admin, refusing the declared writer)
//	ephemeral-restart   → restarts   (the default deployment's restart finds
//	                                  none of the accepted state: #2291)
//	state-outside-backup → restarts  (rows with an operator-chosen state file:
//	                                  the owner persists outside the data
//	                                  dir's backup artifacts; the restart
//	                                  keeps it, only the artifact check fails)
//	stale-datapath      → datapath   (Traffic rows: the proxy request path
//	                                  reads a copy of the owner holding the
//	                                  seed only, while the owner itself, and
//	                                  so every owner-accessor phase, holds
//	                                  every accepted value; design §16.6)
//	unwired-proxy       → datapath   (Traffic rows: the probe is given a
//	                                  stand-in forward proxy with no policy,
//	                                  bypass, interception or DPI while the
//	                                  owner keeps every accepted value, so a
//	                                  Probe that reads the owner instead of
//	                                  the proxy it is given stays green and
//	                                  this case fails)
//	reader-reads-live   → persists   (rows with Diverge: the reader answers
//	                                  from the live owner, not the files;
//	                                  the divergence guard moves the live
//	                                  owner away without saving)
//	reader-applies      → persists   (rows with Witness: the reader writes
//	                                  the live owner, keeping its effective
//	                                  state; the no-write guard sees it)
//
// The faults sit at the test side (mgmtFault.around and the session's taps):
// no production file carries a hook, and this file is compiled by `go test`
// alone, so nothing of it exists in a product build. It runs in the ordinary
// suite and therefore in the -race lane. Each case is a permanent regression
// of an ASTRA review finding against the harness.

import (
	"slices"
	"strings"
	"testing"
)

// mgmtSelfTestCase is one injected defect, the phases it must fail and the
// phases it must leave green (a defect only the named phase can see).
type mgmtSelfTestCase struct {
	fault  mgmtFault
	phases []string
	quiet  []string
}

// mgmtSelfTestCases lists the faults a row is subjected to.
func mgmtSelfTestCases(b *binding) []mgmtSelfTestCase {
	cases := []mgmtSelfTestCase{
		{mgmtFaultDropApply, []string{mgmtPhaseApplies}, nil},
		{mgmtFaultDropPersist, []string{mgmtPhasePersists}, nil},
		{mgmtFaultDropAudit, []string{mgmtPhaseAudit}, nil},
		{mgmtFaultAuditOnRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}, nil},
		{mgmtFaultSkipHandlerRBAC, []string{mgmtPhaseRBAC}, nil},
		{mgmtFaultDestructiveRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}, nil},
		{mgmtFaultEphemeralRestart, []string{mgmtPhaseRestarts}, nil},
	}
	if b.Write == mgmtWriteAdds {
		// Persisting only the latest value is correct for a replacing write.
		cases = append(cases, mgmtSelfTestCase{mgmtFaultPersistLatestOnly, []string{mgmtPhasePersists}, nil})
	}
	if b.Writer != RoleAdmin {
		// Requiring admin is the declared contract of an admin-written row.
		cases = append(cases, mgmtSelfTestCase{mgmtFaultHandlerAboveWriter, []string{mgmtPhaseApplies}, nil})
	}
	if b.Engine.Relocate != nil {
		cases = append(cases, mgmtSelfTestCase{mgmtFaultStateOutsideBackup, []string{mgmtPhaseRestarts}, nil})
	}
	if b.Engine.Synced {
		cases = append(cases,
			mgmtSelfTestCase{mgmtFaultDropPublish, []string{mgmtPhaseConverges}, nil},
			mgmtSelfTestCase{mgmtFaultDropPublishFirst, []string{mgmtPhaseConverges}, nil},
		)
	}
	if b.Traffic {
		// Every owner-accessor phase stays green: only a request through
		// the proxy can see a proxy that reads a stale owner.
		ownerPhases := []string{mgmtPhaseRBAC, mgmtPhaseInvalid, mgmtPhaseApplies, mgmtPhasePersists, mgmtPhaseAudit}
		cases = append(cases,
			mgmtSelfTestCase{mgmtFaultStaleDataPath, []string{mgmtPhaseDataPath}, ownerPhases},
			// stale-datapath replaces the owner itself during the probe, so
			// a Probe that read the owner would fail it too. Here the owner
			// is untouched: only a probe through the proxy can fail.
			mgmtSelfTestCase{mgmtFaultUnwiredProxy, []string{mgmtPhaseDataPath}, ownerPhases},
		)
	}
	// Every phase but persists stays green: only the readers are faulted.
	readerQuiet := []string{mgmtPhaseRBAC, mgmtPhaseInvalid, mgmtPhaseApplies, mgmtPhaseAudit}
	if b.Engine.Diverge != nil {
		cases = append(cases, mgmtSelfTestCase{mgmtFaultReaderReadsLive, []string{mgmtPhasePersists}, readerQuiet})
	}
	if b.Engine.Witness != nil {
		cases = append(cases, mgmtSelfTestCase{mgmtFaultReaderApplies, []string{mgmtPhasePersists}, readerQuiet})
	}
	return cases
}

// requireCaught requires rec, the run with c's fault, to fail every phase c
// names and to run every phase c must leave green with no failure. (Not
// named check: that is the assertion record's helper, and the surface gate
// refuses a second declaration of it, which could stand in for it.)
func (c *mgmtSelfTestCase) requireCaught(t *testing.T, b *binding, rec *mgmtRecord) {
	t.Helper()
	for _, phase := range c.phases {
		if len(rec.failures[phase]) == 0 {
			t.Errorf("%s: the harness stayed green in phase %s with the %s fault: it cannot detect that defect", b.Capability, phase, c.fault)
			continue
		}
		for _, f := range rec.failures[phase] {
			t.Logf("caught (%s): %s", phase, f)
		}
	}
	for _, phase := range c.quiet {
		if rec.counts[phase] == 0 || len(rec.failures[phase]) > 0 {
			t.Errorf("%s: phase %s must run and stay green with the %s fault (%d assertions, failures %q): the fault is not the defect it names", b.Capability, phase, c.fault, rec.counts[phase], rec.failures[phase])
		}
	}
}

func TestManagementSurfaceHarness_SelfTest(t *testing.T) {
	s := newMgmtSession(t)
	bs := mgmtBindings()
	synced, traffic := 0, 0
	for i := range bs {
		b := &bs[i]
		if b.Secret {
			continue
		}
		if b.Engine.Synced {
			synced++
		}
		if b.Traffic {
			traffic++
		}
		// Control: with no fault the same run is sound, so a failure below
		// is caused by the fault, not by the fixture.
		t.Run(b.Capability+"/no-fault", func(t *testing.T) {
			runMgmtHarness(t, s, b, mgmtNoFault).requireSound(t, b)
		})
		for _, c := range mgmtSelfTestCases(b) {
			t.Run(b.Capability+"/"+string(c.fault), func(t *testing.T) {
				c.requireCaught(t, b, runMgmtHarness(t, s, b, c.fault))
			})
		}
	}
	if synced == 0 {
		t.Fatal("no cluster-synced row is bound: the publish faults (and the data-plane convergence proof) would never run")
	}
	if traffic == 0 {
		t.Fatal("no Traffic row is bound: the data-path probe (and the stale-datapath and unwired-proxy faults) would never run")
	}
}

// TestManagementSurfaceHarness_TrafficRequiresProbe: a row that declares it
// changes traffic handling cannot run without a probe through the real proxy,
// so leaving the engine's Probe out fails the run instead of silently
// dropping the datapath phase; the phase is required of every Traffic row,
// so a probe that executes no assertion fails as vacuous; and a row whose
// engine binds a Probe must declare Traffic, so deleting Traffic from a row
// alone cannot drop its datapath phase either.
func TestManagementSurfaceHarness_TrafficRequiresProbe(t *testing.T) {
	bs := mgmtBindings()
	checked := 0
	// No row is skipped: every row is either a Traffic row, held to the
	// whole gate, or must not bind a Probe. Rows and engines are read-only
	// (the surface gate refuses a write to either), so the Probe-less row
	// is a separate value (mgmtUnprobed).
	for i := range bs {
		b := &bs[i]
		switch {
		case b.Traffic:
			checked++
			mgmtRequireTrafficGate(t, b)
		case b.Engine.Probe != nil:
			t.Errorf("%s: the engine binds a Probe but the row does not declare Traffic: its datapath phase would not run", b.Capability)
		}
	}
	if checked == 0 {
		t.Fatal("no Traffic row is bound: this check would be vacuous")
	}
}

// mgmtRequireTrafficGate requires, for Traffic row b, that the row itself
// passes the Probe gate and requires the datapath phase, that the same row
// without its Probe is refused, and that a run whose datapath phase executed
// no assertion (every other required phase executed one, through the
// record's own check) is judged vacuous in exactly that phase.
func mgmtRequireTrafficGate(t *testing.T, b *binding) {
	t.Helper()
	if msg := mgmtTrafficProblem(b); msg != "" {
		t.Errorf("bound row: %s", msg)
	}
	if !slices.Contains(b.requiredPhases(), mgmtPhaseDataPath) {
		t.Errorf("%s: Traffic row does not require the %s phase", b.Capability, mgmtPhaseDataPath)
	}
	unprobed := mgmtUnprobed(b)
	if unprobed.Engine.Probe != nil || mgmtTrafficProblem(&unprobed) == "" {
		t.Errorf("%s: a Traffic row without a Probe was accepted", b.Capability)
	}
	rec := newMgmtRecord()
	for _, p := range b.requiredPhases() {
		if p != mgmtPhaseDataPath {
			rec.check(p, true, "synthetic passing assertion")
		}
	}
	if got := rec.unsound(b); len(got) != 1 || !strings.Contains(got[0], "phase "+mgmtPhaseDataPath+" executed no assertion") {
		t.Errorf("%s: a Traffic row whose datapath phase executed no assertion is judged %q, want exactly the vacuous datapath phase", b.Capability, got)
	}
}

// mgmtUnprobed is row b with its engine's Probe left out: a new value, equal
// to b in every other field, built field by field because a binding row and
// its engine are read-only (the surface gate refuses a write to either, even
// to a copy). A field added to binding or mgmtEngine later must be added
// here too, or the copy leaves it zero.
func mgmtUnprobed(b *binding) binding {
	return binding{
		Capability: b.Capability, Method: b.Method, Path: b.Path,
		Valid: b.Valid, Invalid: b.Invalid,
		Direct: b.Direct, Traffic: b.Traffic,
		Secret: b.Secret, SeedSecret: b.SeedSecret,
		Writer: b.Writer, Write: b.Write,
		Engine: mgmtEngine{
			Install: b.Engine.Install, Body: b.Engine.Body,
			Effective: b.Engine.Effective, Fingerprint: b.Engine.Fingerprint,
			Reload: b.Engine.Reload, Audited: b.Engine.Audited,
			Shadow: b.Engine.Shadow, Hold: b.Engine.Hold, Seed: b.Engine.Seed,
			State: b.Engine.State, ReloadState: b.Engine.ReloadState,
			Wipe: b.Engine.Wipe, Persist: b.Engine.Persist, Boot: b.Engine.Boot,
			Durable: b.Engine.Durable, Artifacts: b.Engine.Artifacts,
			Relocate: b.Engine.Relocate, Synced: b.Engine.Synced,
			Diverge: b.Engine.Diverge, Witness: b.Engine.Witness,
		},
	}
}

// TestManagementSurfaceHarness_DefaultDeploymentPremise pins the deployment
// the restarts phase boots (mgmtDefaultDeployment) to the shipped one: the
// image CMD and every supervised culvert service of docker-compose.yml pass
// no -config, so the process starts from an empty FileConfig and the data dir
// is its only durable state. If a shipped deployment starts passing a config
// file, the phase must boot from that file instead; this test says so rather
// than letting the harness prove a deployment nobody runs.
func TestManagementSurfaceHarness_DefaultDeploymentPremise(t *testing.T) {
	_, cmd := dockerfileArgv(t)
	argvs := map[string][]string{"Dockerfile CMD": cmd}
	compose := 0
	for _, svc := range parseComposeFile(t, "docker-compose.yml") {
		if !svc.runsCulvert() || !svc.supervised() {
			continue
		}
		if argv, ok := svc.tokens("command"); ok {
			argvs[svc.id()] = argv
			compose++
		}
	}
	if len(cmd) == 0 || compose == 0 {
		t.Fatalf("found no shipped argv to check (image CMD %q, %d compose services): the premise would be vacuous", cmd, compose)
	}
	for where, argv := range argvs {
		for _, a := range argv {
			name := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
			if strings.HasPrefix(a, "-") && name == "config" {
				t.Errorf("%s passes %q: the shipped deployment now loads a config file, so mgmtDefaultDeployment (an empty FileConfig) no longer describes it", where, a)
			}
		}
	}
}
