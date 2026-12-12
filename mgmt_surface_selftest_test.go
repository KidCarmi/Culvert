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
//
// The faults sit at the test side (mgmtFault.around and the session's taps):
// no production file carries a hook, and this file is compiled by `go test`
// alone, so nothing of it exists in a product build. It runs in the ordinary
// suite and therefore in the -race lane. Each case is a permanent regression
// of an ASTRA review finding against the harness.

import (
	"strings"
	"testing"
)

// mgmtSelfTestCase is one injected defect and the phases it must fail.
type mgmtSelfTestCase struct {
	fault  mgmtFault
	phases []string
}

// mgmtSelfTestCases lists the faults a row is subjected to.
func mgmtSelfTestCases(b *binding) []mgmtSelfTestCase {
	cases := []mgmtSelfTestCase{
		{mgmtFaultDropApply, []string{mgmtPhaseApplies}},
		{mgmtFaultDropPersist, []string{mgmtPhasePersists}},
		{mgmtFaultDropAudit, []string{mgmtPhaseAudit}},
		{mgmtFaultAuditOnRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}},
		{mgmtFaultSkipHandlerRBAC, []string{mgmtPhaseRBAC}},
		{mgmtFaultDestructiveRefusal, []string{mgmtPhaseRBAC, mgmtPhaseInvalid}},
		{mgmtFaultEphemeralRestart, []string{mgmtPhaseRestarts}},
	}
	if b.Write == mgmtWriteAdds {
		// Persisting only the latest value is correct for a replacing write.
		cases = append(cases, mgmtSelfTestCase{mgmtFaultPersistLatestOnly, []string{mgmtPhasePersists}})
	}
	if b.Writer != RoleAdmin {
		// Requiring admin is the declared contract of an admin-written row.
		cases = append(cases, mgmtSelfTestCase{mgmtFaultHandlerAboveWriter, []string{mgmtPhaseApplies}})
	}
	if b.Engine.Relocate != nil {
		cases = append(cases, mgmtSelfTestCase{mgmtFaultStateOutsideBackup, []string{mgmtPhaseRestarts}})
	}
	if b.Engine.Synced {
		cases = append(cases,
			mgmtSelfTestCase{mgmtFaultDropPublish, []string{mgmtPhaseConverges}},
			mgmtSelfTestCase{mgmtFaultDropPublishFirst, []string{mgmtPhaseConverges}},
		)
	}
	return cases
}

func TestManagementSurfaceHarness_SelfTest(t *testing.T) {
	s := newMgmtSession(t)
	bs := mgmtBindings()
	synced := 0
	for i := range bs {
		b := &bs[i]
		if b.Secret {
			continue
		}
		if b.Engine.Synced {
			synced++
		}
		// Control: with no fault the same run is sound, so a failure below
		// is caused by the fault, not by the fixture.
		t.Run(b.Capability+"/no-fault", func(t *testing.T) {
			runMgmtHarness(t, s, b, mgmtNoFault).requireSound(t, b)
		})
		for _, c := range mgmtSelfTestCases(b) {
			t.Run(b.Capability+"/"+string(c.fault), func(t *testing.T) {
				rec := runMgmtHarness(t, s, b, c.fault)
				for _, phase := range c.phases {
					if len(rec.failures[phase]) == 0 {
						t.Errorf("%s: the harness stayed green in phase %s with the %s fault: it cannot detect that defect", b.Capability, phase, c.fault)
						continue
					}
					for _, f := range rec.failures[phase] {
						t.Logf("caught (%s): %s", phase, f)
					}
				}
			})
		}
	}
	if synced == 0 {
		t.Fatal("no cluster-synced row is bound: the publish faults (and the data-plane convergence proof) would never run")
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
