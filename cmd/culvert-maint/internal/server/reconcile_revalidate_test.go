package server

import (
	"fmt"
	"sync"
	"testing"

	"culvert-maint/internal/journal"
	"culvert-maint/internal/ops"
)

// ADR-0063 Phase 3b: adopt-only revalidation as exhaustive properties,
// checked against the resume decision as it was before this phase (copied
// verbatim below as the oracle), so every verdict on the operation's own
// fresh evidence is shown unchanged and the only new behaviour is
// revalidation (and the retirement of a revalidation that passed).

// resumeGateV2Phase3a is resumeGateV2 before Phase 3b (the oracle).
func resumeGateV2Phase3a(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
	if !in.ResumeEnabled || !resumableKind(in.Kind, in.Mode) || in.RollbackArmed ||
		(in.UpInterrupted && in.UpEvidence != upEvidenceAbsent) {
		return reconcileVerdictV2{}, false
	}
	id, ok := resumeIdentity(in, ids)
	if !ok {
		return reconcileVerdictV2{}, false
	}
	if in.ResumeAudited {
		return verdictResumeRetire, true
	}
	c := in.Ck
	if c.Present && c.Step == journal.StepGateTarget && c.Result == journal.CheckpointPassed &&
		normID(c.ImageID) == id && c.Epoch == in.Seen-1 {
		return verdictResumePassedRetire, true
	}
	if !c.Present {
		if in.Seen != 1 {
			return reconcileVerdictV2{}, false
		}
		return verdictResumeNotBegun, true
	}
	switch {
	case c.Step != journal.StepGateTarget, c.Result != "", normID(c.ImageID) != id,
		c.Epoch != in.Seen-1, c.Attempts < 1, c.Attempts >= resumeMaxGateRuns:
		return reconcileVerdictV2{}, false
	}
	return verdictResumeInterrupted, true
}

// ngBases: the resume-region bases, deduplicated on exactly the fields the
// resume functions read from a base (kind, mode, phase, armed, running, the
// identity view, the digest condition). Two bases equal on these get the same
// verdict from both functions for every NG dimension, so this loses nothing.
//
// resumeIdentity reads the base only. Where it fails, both functions answer
// "no" on every NG dimension (it is checked before anything the dimensions
// vary), so no property can be violated there; all bases where it holds are
// walked, and only ngIdentityFailControls of the others, so that the
// equivalence on them is still exercised. This keeps the walk inside the
// race-detector budget of the agent module's CI job.
const ngIdentityFailControls = 8

var ngBases = sync.OnceValue(func() []reconcileInputsV2 {
	seen := map[string]bool{}
	var out []reconcileInputsV2
	controls := 0
	for _, b := range resumeRegionBases() {
		ids := idsOf(&b)
		k := fmt.Sprintf("%s|%s|%s|%v|%v|%+v|%v", b.Kind, b.Mode, b.Phase, b.RollbackArmed, b.ContainerRunning, ids,
			digestListed(b.RunningDigests, b.TargetDigest))
		if seen[k] {
			continue
		}
		seen[k] = true
		if _, ok := resumeIdentity(&b, ids); !ok {
			if controls >= ngIdentityFailControls {
				continue
			}
			controls++
		}
		out = append(out, b)
	}
	return out
})

// forEachNGDims varies, over one resume-region base, everything the resume
// decision reads: the switch, interrupted_seen, the chain (broken, intact,
// beyond), the checkpoint (every step, attempts around the cap, epochs from
// negative to later than this start, every result, the target and another
// image), the :resumed entry, the attribution and the Compose evidence.
func forEachNGDims(base reconcileInputsV2, fn func(*reconcileInputsV2) bool) bool {
	tid := base.TargetLocalID
	evs := []upEvidence{upEvidenceNotRead, upEvidenceUnreadable, upEvidenceAbsent, upEvidencePresent}
	for _, on := range []bool{false, true} {
		for seen := 0; seen <= 3; seen++ {
			cks := ngCheckpoints(tid, seen)
			for _, chain := range []int{seen - 1, seen, seen + 1} {
				for _, ck := range cks {
					for _, audited := range []bool{false, true} {
						in := base
						in.ResumeEnabled, in.Seen, in.Chain, in.Ck, in.ResumeAudited = on, seen, chain, ck, audited
						if !forEachNGEvidence(in, evs, fn) {
							return false
						}
					}
				}
			}
		}
	}
	return true
}

// forEachNGEvidence: base with and without a death inside `compose up`
// attributed, for every Compose evidence value.
func forEachNGEvidence(base reconcileInputsV2, evs []upEvidence, fn func(*reconcileInputsV2) bool) bool {
	for _, cut := range []bool{false, true} {
		for _, ev := range evs {
			in := base
			in.UpInterrupted, in.UpEvidence = cut, ev
			if !fn(&in) {
				return false
			}
		}
	}
	return true
}

func ngCheckpoints(tid string, seen int) []ckFacts {
	cks := []ckFacts{{}}
	for _, step := range []string{journal.StepGateTarget, journal.StepGateRevalidate, journal.StepGatePrior} {
		for _, at := range []int{0, 1, resumeMaxGateRuns - 1, resumeMaxGateRuns} {
			for _, ep := range []int{-1, seen - 2, seen - 1, seen, seen + 1} {
				for _, res := range []string{"", journal.CheckpointPassed, "failed:unhealthy"} {
					for _, img := range []string{tid, "sha256:" + imgOther} {
						cks = append(cks, ckFacts{Present: true, Step: step, Attempts: at, Epoch: ep, Result: res, ImageID: img})
					}
				}
			}
		}
	}
	return cks
}

// ngViolation: the Phase 3b properties (NG1-NG10), on any resume function.
//
//nolint:cyclop // one flat list of independent properties reads best
func ngViolation(in *reconcileInputsV2, resume func(*reconcileInputsV2, v2ids) (reconcileVerdictV2, bool)) string {
	ids := idsOf(in)
	got, gok := resume(in, ids)
	want, wok := resumeGateV2Phase3a(in, ids)
	reval := got == verdictRevalidate
	revalCk := in.Ck.Present && in.Ck.Step == journal.StepGateRevalidate
	revalPass := got == verdictResumePassedRetire && revalCk
	id, idok := resumeIdentity(in, ids)
	switch {
	case wok && (!gok || got != want):
		return "NG1 a verdict of the resume decision before Phase 3b changed"
	case !gok:
		return ""
	case !wok && !reval && !revalPass:
		return "NG2 a new verdict other than revalidation or the retirement of a passed revalidation"
	case !in.ResumeEnabled:
		return "NG3 revalidation with resume_interrupted_gate off (an explicit false is honoured)"
	case (reval || revalPass) && in.Chain != in.Seen:
		return "NG4 revalidation, or its retirement, without an intact chain (a start since did not run converge with resume, D1; or a chain no writer produces)"
	case reval && in.UpEvidence != upEvidenceAbsent:
		return "NG5 revalidation without Compose shown finished, whatever the attribution"
	case in.RollbackArmed:
		return "NG6 a resume verdict on an armed record"
	case reval && in.Ck.Present && (in.Ck.Result != "" || in.Ck.Attempts < 1 || in.Ck.Attempts >= resumeMaxGateRuns ||
		in.Ck.Epoch < 0 || in.Ck.Epoch >= in.Seen):
		return "NG7 revalidation from a closed, capped, negative or future checkpoint"
	case reval && in.Ck.Present && in.Ck.Step != journal.StepGateTarget && !revalCk:
		return "NG8 revalidation from a checkpoint that is not the target's gate"
	case (got == verdictResumeInterrupted || got == verdictResumeNotBegun) && revalCk:
		return "NG9 a revalidation checkpoint laundered into a fresh (rollback-authorizing) resume"
	case !idok:
		return "NG10 a resume verdict without fresh identity"
	case revalPass && (in.Ck.Epoch != in.Seen-1 || normID(in.Ck.ImageID) != id):
		return "NG11 a passed revalidation from an earlier epoch, or on another image, retired (adopted)"
	case reval && !in.Ck.Present && in.Seen <= 1:
		return "NG12 revalidation without a checkpoint although no other start counted the record"
	}
	return ""
}

func TestReconcileRevalidate_ExhaustiveProperties(t *testing.T) {
	n, fails := 0, 0
	count := map[reconcileVerdictV2]int{}
	bases := ngBases()
	for _, base := range bases {
		forEachNGDims(base, func(in *reconcileInputsV2) bool {
			n++
			if v := ngViolation(in, resumeGateV2); v != "" {
				if fails < 10 {
					t.Errorf("PROPERTY %s\n input=%+v", v, *in)
				}
				fails++
			}
			if v, ok := resumeGateV2(in, idsOf(in)); ok {
				count[v]++
				if v == verdictResumePassedRetire && in.Ck.Step == journal.StepGateRevalidate {
					count[reconcileVerdictV2{actV2ResumeGate, "revalidation_passed_not_retired"}]++
				}
			}
			return true
		})
	}
	for _, v := range []reconcileVerdictV2{verdictRevalidate, verdictResumeInterrupted, verdictResumeNotBegun,
		verdictResumeRetire, verdictResumePassedRetire, {actV2ResumeGate, "revalidation_passed_not_retired"}} {
		if count[v] == 0 {
			t.Errorf("VACUOUS: verdict %v never produced", v)
		}
	}
	t.Logf("%d bases, %d inputs; verdicts %v; violations %d", len(bases), n, count, fails)
}

// revalidateMutants: resumeGateV2 with one Phase 3b condition dropped.
func revalidateMutants() map[string]func(*reconcileInputsV2, v2ids) (reconcileVerdictV2, bool) {
	return map[string]func(*reconcileInputsV2, v2ids) (reconcileVerdictV2, bool){
		"chain unchecked": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			x.Chain = x.Seen
			return resumeGateV2(&x, ids)
		},
		"a chain above the count read as intact": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Chain > x.Seen {
				x.Chain = x.Seen
			}
			return resumeGateV2(&x, ids)
		},
		"a passed revalidation's epoch and image unchecked": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if id, ok := resumeIdentity(&x, ids); ok && x.Ck.Step == journal.StepGateRevalidate && x.Ck.Result == journal.CheckpointPassed {
				x.Ck.Epoch, x.Ck.ImageID = x.Seen-1, "sha256:"+id
			}
			return resumeGateV2(&x, ids)
		},
		"revalidation with no checkpoint and no other start": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if !x.Ck.Present && x.Seen <= 0 && x.Chain == x.Seen {
				x.Seen, x.Chain = 2, 2
			}
			return resumeGateV2(&x, ids)
		},
		"Compose evidence unchecked": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if !x.UpInterrupted {
				x.UpEvidence = upEvidenceAbsent
			}
			return resumeGateV2(&x, ids)
		},
		"laundering (a revalidation read as gate:target)": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Step == journal.StepGateRevalidate {
				x.Ck.Step = journal.StepGateTarget
			}
			return resumeGateV2(&x, ids)
		},
		"cap ignored": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Present && x.Ck.Attempts >= resumeMaxGateRuns {
				x.Ck.Attempts = 1
			}
			return resumeGateV2(&x, ids)
		},
		"a future checkpoint accepted": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Present && x.Ck.Epoch >= x.Seen && x.Seen > 0 {
				x.Ck.Epoch = x.Seen - 2
			}
			return resumeGateV2(&x, ids)
		},
		"a closed revalidation run again": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Step == journal.StepGateRevalidate && x.Ck.Result != journal.CheckpointPassed {
				x.Ck.Result = ""
			}
			return resumeGateV2(&x, ids)
		},
		"revalidation from gate:prior": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Step == journal.StepGatePrior {
				x.Ck.Step = journal.StepGateRevalidate
			}
			return resumeGateV2(&x, ids)
		},
		"a passed revalidation retired with the chain broken": func(in *reconcileInputsV2, ids v2ids) (reconcileVerdictV2, bool) {
			x := *in
			if x.Ck.Step == journal.StepGateRevalidate && x.Ck.Result == journal.CheckpointPassed {
				x.Chain = x.Seen
			}
			return resumeGateV2(&x, ids)
		},
	}
}

func TestReconcileRevalidate_NegativeControls(t *testing.T) {
	for name, m := range revalidateMutants() {
		caught := false
		for _, base := range ngBases() {
			forEachNGDims(base, func(in *reconcileInputsV2) bool {
				caught = ngViolation(in, m) != ""
				return !caught
			})
			if caught {
				break
			}
		}
		if !caught {
			t.Errorf("mutant %q survived the NG properties", name)
		}
	}
}

// TestStaleResumeCandidate: `compose ps -a` is read on the stale path only for
// a record that could still be revalidated (review of #2201, finding 7): an
// intact chain, and no checkpoint after another start, or an open target gate
// or revalidation below the cap that is not this start's fresh evidence.
func TestStaleResumeCandidate(t *testing.T) {
	ck := func(step string, attempts, epoch int, result string) ckFacts {
		return ckFacts{Present: true, Step: step, Attempts: attempts, Epoch: epoch, Result: result, ImageID: "sha256:" + cfgNew}
	}
	for _, tc := range []struct {
		name        string
		seen, chain int
		ck          ckFacts
		want        bool
	}{
		{"no checkpoint, another start counted it", 2, 2, ckFacts{}, true},
		{"no checkpoint, this start only (fresh)", 1, 1, ckFacts{}, false},
		{"chain broken", 2, 1, ckFacts{}, false},
		{"chain above the count", 2, 3, ckFacts{}, false},
		{"stale open gate:target", 2, 2, ck(journal.StepGateTarget, 1, 0, ""), true},
		{"fresh open gate:target", 2, 2, ck(journal.StepGateTarget, 1, 1, ""), false},
		{"open revalidation", 2, 2, ck(journal.StepGateRevalidate, 1, 1, ""), true},
		{"closed revalidation", 2, 2, ck(journal.StepGateRevalidate, 1, 1, "failed:unhealthy"), false},
		{"passed revalidation", 2, 2, ck(journal.StepGateRevalidate, 1, 1, journal.CheckpointPassed), false},
		{"capped revalidation", 3, 3, ck(journal.StepGateRevalidate, resumeMaxGateRuns, 1, ""), false},
		{"gate:prior", 2, 2, ck(journal.StepGatePrior, 1, 0, ""), false},
	} {
		in := reconcileInputsV2{ResumeEnabled: true, Kind: ops.KindUpgradeApply, Phase: journal.PhaseRestarted,
			Seen: tc.seen, Chain: tc.chain, Ck: tc.ck}
		if got := staleResumeCandidate(&in); got != tc.want {
			t.Errorf("%s: candidate %v, want %v", tc.name, got, tc.want)
		}
	}
}
