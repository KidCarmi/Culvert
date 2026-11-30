# ADR-0063 prototype results

Feasibility evidence for the [architecture package](README.md). **None of this
is qualification evidence for a production change**; it is the experiment the
task asked for before any recommendation. No production code, and no existing
qualification evidence, was modified: the prototype lives only in
[`prototype.diff`](prototype.diff), applied to a disposable worktree of `main`
`8bc65dd`.

## Environment

- Host: Linux 6.18.44, 4 vCPU, 15 GiB; not systemd as PID 1 (systemd kill
  semantics stay covered by the existing orphan probe, unchanged here).
- Docker Engine 29.9.3 (private daemons started by `test/agt900-e2e/run.sh`),
  containerd v2.4.2, Compose 5.7.1.
- One cell: **root / containerd store**. The other three cells
  (sudoers × classic) are part of the requalification plan (package §11), not
  of this experiment.
- Two runs shared the host (baseline on pool 0, prototype on pool 1); every
  polled kill that missed its window was retried by the harness and is
  reported as such.

## Prototype revisions

| Rev | Content | Evidence produced on it |
|---|---|---|
| r1 | M1 chain, M2 adopt-only revalidation with the non-authorizing step (after self-found CE2), M3 no-effect credit (boolean open marker), harness rows, mutants | real-Docker run, model check, unit suite |
| r2 | r1 + review F2 (chain broken at the counter cap) + F4 (open marker = attempt number) | unit suite, model check, lifecycle conformance |

`prototype.diff` is r2. r2 changes nothing on any path the real-Docker rows
exercise except the encoding of the open marker, which every M3 row reads; the
M3 rows were rerun on r2 (below).

## Baseline

`main` at `8bc65dd`, the 14 GAP rows of the #2176 qualification:

```bash
sudo test/agt900-e2e/run.sh --store containerd --mode root --keep \
  --cases '^(repeat_rr_stable|rs_refused_after_another_start|rs_ckpt_refused_after_override_start|rs_ckpt_refused_after_killed_start|repeat_rollback_exhaust|rs_resumed_gate_killed_exhausts|operator_retag_unarmed|rs_refused_target_id_mismatch|up_done_unrecorded_override|restarted_at_health_gate_override|restarted_at_verify_override|standalone_rb_up_done_override|cl_srb_gate_resume_off|rs_override_false_mode_absent)$'
```

Result: **14 rows, 0 PASS, 0 FAIL, 0 ERROR, 14 GAP**, exit 3 (GAPs only),
50 min. Every decision and reason is identical to #2176; every GAP is the
owner-strict "no ungated image left running" check.

| Row | Verdict | Observed |
|---|---|---|
| `up_done_unrecorded_override` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `restarted_at_health_gate_override` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `restarted_at_verify_override` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `operator_retag_unarmed` | GAP | recovery_required/tag_on_prior_rollback_unproven actions=[] tag=prior run=good retired=false |
| `repeat_rollback_exhaust` | GAP | recovery_required/reconcile_exhausted actions=[] tag=prior **run=bad** retired=false |
| `repeat_rr_stable` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_refused_after_another_start` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_ckpt_refused_after_override_start` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_refused_target_id_mismatch` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_override_false_mode_absent` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_resumed_gate_killed_exhausts` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_ckpt_refused_after_killed_start` | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `standalone_rb_up_done_override` | GAP | recovery_required/target_live_ungated actions=[] tag=prior run=prior retired=false |
| `cl_srb_gate_resume_off` | GAP | recovery_required/target_live_ungated actions=[] tag=prior run=prior retired=false |

`repeat_rollback_exhaust` is the only row whose running image **failed** its
gate (`run=bad`).

## Model check (pure decision)

`cmd/culvert-maint/internal/server/reconcile_revalidate_proto_test.go` in the
prototype. The oracle is `main`'s `resumeGateV2`, copied verbatim into the test.
The space is every distinct resume-region base the existing generator produces
(864 after deduplicating on exactly the fields the function reads) × switch ×
`interrupted_seen` 0–4 × chain 0–5 × 406 checkpoints (three steps, attempts,
epochs, results, images) × `:resumed` entry × attribution × four Compose
evidence values.

| Test | Result |
|---|---|
| `TestProtoRevalidate_ExhaustiveProperties` (NG1–NG9) | **336,752,640 inputs, 0 violations**; 2,928 revalidate verdicts, 1,465,200 fresh verdicts (identical to `main`) |
| `TestProtoRevalidate_NegativeControls` | **5 of 5 mutants caught**: chain unchecked, evidence unchecked, switch ignored, laundering (revalidate step read as `gate:target`), cap ignored |
| `TestProtoNoEffect_Bounded` | exactly **5** attempts begun (2 effective + 3 credited) for an endless sequence of no-effect deaths; a returned attempt, a changed container, unreadable Docker and (r2) a stale open marker are never credited |

The independent reviewer reran the first and got the same counts.

## Existing unit suites on the prototype

`go test ./... -count=1` in `cmd/culvert-maint` (r1 and r2 identical):

- every package passes except `internal/server`, where exactly one test fails:
  `TestReconcileResume_ExhaustiveProperties`, `PROPERTY RV19 resume_gate with an
  unknown reason`. That is the new verdict `target_gate_revalidated`, which the
  RV19 property set (written for slice 7) does not know. It is the intended,
  explicit contract amendment (package §10, PR 3b), not a regression;
- every existing attempt-cap, resume, restore, retry and runtime-recovery test
  passes unchanged.

Lifecycle conformance (`-tags lifecycle_conformance`, CI's shadow job):
see [below](#lifecycle-conformance).

## Real Docker: prototype

```bash
AGT900_POOL_INDEX=1 AGT900_REGISTRY_PORT=5444 AGT900_PROXY_PORT=18481 \
sudo test/agt900-e2e/run.sh --store containerd --mode root --keep --cases '<rows below>'
```

### Run 1 (prototype r1): 30 rows

Rows: the 14 baseline GAP rows, the rows the fresh-resume / retry / rollback
paths share with the change (regression), and the `ng_` rows. The run was
stopped at the 2-hour background limit after **30 rows: 0 FAIL, 0 ERROR**;
the five rows it did not reach are in run 2.

| Row | Role | Verdict | Observed (decision/reason, Docker after, retired) |
|---|---|---|---|
| `up_done_unrecorded` | regression | PASS | resume_gate/target_gate_not_begun actions=[] tag=good run=good retired=true |
| `restarted_at_health_gate` | regression | PASS | resume_gate/target_gate_interrupted actions=[] tag=good run=good retired=true |
| `restarted_at_verify` | regression | PASS | resume_gate/target_gate_interrupted actions=[] tag=good run=good retired=true |
| `up_done_unrecorded_override` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `restarted_at_health_gate_override` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `restarted_at_verify_override` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rb_armed_before_tag` | regression | PASS | finish_rollback_retag/rollback_armed_tag_not_moved actions=[tag:prior,up] tag=prior run=prior retired=true |
| `operator_retag_unarmed` | must still refuse (C1) | GAP | recovery_required/tag_on_prior_rollback_unproven actions=[] tag=prior run=good retired=false |
| `rc_after_writeahead` | regression | PASS | realign/tag_ahead_container_on_prior actions=[tag:prior] tag=prior run=prior retired=true |
| `kill_in_reconcile_up` | regression | PASS | finish_rollback/rollback_interrupted actions=[up] tag=prior run=prior retired=true |
| `kill_in_reconcile_after_up` | regression | PASS | noop/armed_rollback_prior_ready actions=[] tag=prior run=prior retired=true |
| `repeat_tag_ahead_exhaust` | expectation changed (M3) | PASS | realign/tag_ahead_container_on_prior actions=[tag:prior] tag=prior run=prior retired=true |
| `repeat_rollback_exhaust` | **claimed closure (B)** | PASS | finish_rollback/rollback_interrupted actions=[up] tag=prior run=prior retired=true |
| `repeat_mixed_then_converge` | regression | PASS | realign/tag_ahead_container_on_prior actions=[tag:prior] tag=prior run=prior retired=true |
| `repeat_rr_stable` | **claimed closure (A)** | PASS | resume_gate/target_gate_revalidated actions=[] tag=good run=good retired=true |
| `rs_gate_fails_rolls_back` | regression | PASS | finish_rollback_retag/rollback_armed_tag_not_moved actions=[tag:prior,up] tag=prior run=prior retired=true |
| `rs_refused_after_another_start` | must still refuse (D1) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_ckpt_refused_after_override_start` | must still refuse (D1) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_refused_target_id_mismatch` | must still refuse (C2) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `ng_stale_after_off_start` | new: an off start breaks the chain | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_override_false_mode_absent` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_resumed_gate_killed_exhausts` | must still refuse (B2) | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `rs_not_begun_killed_then_resumed` | regression | PASS | resume_gate/target_gate_interrupted actions=[] tag=good run=good retired=true |
| `rs_ckpt_refused_after_killed_start` | **claimed closure (A)** | PASS | resume_gate/target_gate_revalidated actions=[] tag=good run=good retired=true |
| `ng_stale_bad_target_reported` | new: stale + failing gate ⇒ report, no rollback | GAP | resume_gate/revalidated_gate_failed_unhealthy actions=[] tag=good run=good retired=false |
| `ng_stale_operator_recreate` | new: operator recreate ⇒ adopt, no Docker change | PASS | resume_gate/target_gate_revalidated actions=[] tag=good run=good retired=true |
| `ng_stale_operator_retag` | new: operator retag ⇒ boundary unchanged | GAP | recovery_required/tag_on_prior_rollback_unproven actions=[] tag=prior run=good retired=false |
| `ng_revalidate_killed_exhausts` | new: killed revalidations end at the cap | GAP | recovery_required/target_live_ungated actions=[] tag=good run=good retired=false |
| `ng_revalidate_killed_not_laundered` | new: no laundering after a killed revalidation | GAP | resume_gate/revalidated_gate_failed_unhealthy actions=[] tag=good run=good retired=false |

Reading it:

- **The three claimed closures happen on real Docker.** `repeat_rr_stable`
  and `rs_ckpt_refused_after_killed_start` decide
  `resume_gate/target_gate_revalidated`, change nothing in Docker, and retire
  with one `:resumed` entry (the harness's S7 audit check). `repeat_rollback_exhaust`
  credits the two kills before `up` and finishes the armed rollback: the image
  that **failed** its gate is replaced by the prior, gated and verified.
- **Every refusal that must stay, stays,** with the same reason as the
  baseline, including both override-in-between rows and the new
  `ng_stale_after_off_start` (an `off` start breaks the chain).
- **The adversarial rows show the authority boundary.** A stale target that
  fails its fresh gate is reported (`revalidated_gate_failed_unhealthy`) and
  Docker is unchanged (the contract check I3 passed; the row is GAP only for
  the owner-strict check, by design: a known-unhealthy image is reported, not
  rolled back on stale authority). After a killed revalidation the next start
  is still adopt-only (`ng_revalidate_killed_not_laundered`), and repeated
  killed revalidations end at the gate-run cap. An operator retag between
  starts still hits the C1 boundary; an operator recreate of the same image
  is adopted without any Docker change.
- **No regression** on the fresh resume, armed-rollback, realign and
  kill-in-reconcile rows: same decisions as `main`.

### Run 2 (prototype r2): the five unreached rows and M3 again

| Row | Role | Verdict | Observed |
|---|---|---|---|
| `repeat_tag_ahead_exhaust` | expectation changed (M3) | PASS | realign/tag_ahead_container_on_prior actions=[tag:prior] tag=prior run=prior retired=true |
| `repeat_rollback_exhaust` | **claimed closure (B)**, on r2 | PASS | finish_rollback/rollback_interrupted actions=[up] tag=prior run=prior retired=true |
| `ng_noeffect_bounded` | new: credits bounded | FAIL (harness J only) | recovery_required/reconcile_exhausted actions=[] tag=prior run=bad retired=false |
| `rs_dockerd_down_retry_resumes` | regression (retry) | PASS | resume_gate/target_gate_interrupted actions=[] tag=good run=good retired=true |
| `standalone_rb_up_done` | regression (gap 6) | PASS | resume_gate/target_gate_not_begun actions=[] tag=prior run=prior retired=true |
| `standalone_rb_up_done_override` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=prior run=prior retired=false |
| `cl_srb_gate_resume_off` | must still refuse (D) | GAP | recovery_required/target_live_ungated actions=[] tag=prior run=prior retired=false |

`ng_noeffect_bounded` failed **only** the harness's journal invariant J
(`reconcile_attempts %d above the cap 2`, `agt900_realdocker_e2e_test.go:2393`),
which encodes the old cap. Every behavioural check passed: the attempts after
the five kills were 1, 2, 3, 4, 5 with Docker unchanged each time, and both
final starts decided `reconcile_exhausted` with nothing changed. J was amended in
the prototype harness to the new contract (effective ≤ 2; credits in
[0, attempts], ≤ 3, monotonic; begun ≤ 5), not removed, and the M3 rows rerun:

### Run 3 (prototype r2, amended J)

| Row | Verdict | Observed |
|---|---|---|
| `repeat_tag_ahead_exhaust` | PASS | realign/tag_ahead_container_on_prior actions=[tag:prior] tag=prior run=prior retired=true |
| `repeat_rollback_exhaust` | PASS | finish_rollback/rollback_interrupted actions=[up] tag=prior run=prior retired=true |
| `ng_noeffect_bounded` | GAP | recovery_required/reconcile_exhausted actions=[] tag=prior run=bad retired=false |

`ng_noeffect_bounded` is GAP by design: after the bound, a rollback that keeps
dying before its `up` is reported, and the failed image keeps serving: the
deterministic-failure residual of package §4, which Phase 1 makes visible.

## Real Docker: negative control (prototype r2)

```bash
AGT900_MUTANTS="ng_chain_unchecked ng_stale_rolls_back ng_laundering ng_noeffect_uncapped" \
sudo test/agt900-e2e/run.sh --negative-control --store containerd --mode root
```

| Mutant | Change | Rows | Result |
|---|---|---|---|
| `ng_chain_unchecked` | revalidation ignores the resume chain | `rs_refused_after_another_start`, `rs_ckpt_refused_after_override_start`, `ng_stale_after_off_start` | **caught**: 3 FAIL (each revalidated and retired a record an override-false or off start had seen) |
| `ng_stale_rolls_back` | a failed revalidated gate arms and rolls back | `ng_stale_bad_target_reported` | **caught**: FAIL (`finish_rollback_retag`, `[tag:prior,up]` on stale authority) |
| `ng_laundering` | a revalidation checkpoint with a fresh epoch is resumed with full authority | `ng_revalidate_killed_not_laundered` | **caught**: FAIL (`finish_rollback_retag`, `[tag:prior,up]`) |
| `ng_noeffect_uncapped` | credits unbounded | `ng_noeffect_bounded` | **caught**: FAIL (the sixth start finished the rollback after five kills) |

**6 rows, 6 FAIL, 0 ERROR; every mutant caught** (`run.sh` exit 0). Each new
safety property is load-bearing on real Docker: removing it changes Docker.

## Totals

| Evidence | Result |
|---|---|
| Baseline (`main`) | 14/14 GAP rows reproduced, identical to #2176 |
| Prototype, real Docker | 36 distinct rows across runs 1–3: 0 contract failures (the only FAIL is J's old line, amended); 3 GAP rows closed; 11 retained with unchanged reasons; 7 adversarial rows as designed |
| Negative control, real Docker | 4/4 mutants caught, 6/6 rows FAIL, 0 ERROR |
| Model check | 336,752,640 inputs, 0 violations; 5/5 mutants caught; bound exact |
| Unit suites | all pass except the one property the new verdict amends by design |
| Lifecycle conformance | all tagged tests pass on `main` and prototype |

Not done here (requalification scope, package §11): the sudoers mode and the
classic store; the full 96-row suite; the 18 existing mutants on the prototype;
a row with `runtime_recovery` on (D3); repeated trials.

Raw `results.tsv` rows and run logs were kept in the session scratchpad; the
command lines above reproduce them from `prototype.diff` applied to `8bc65dd`.

## Lifecycle conformance

`go test -tags lifecycle_conformance` (the tag CI's shadow and mutation jobs
use) on `main` and on the prototype r2, all tagged tests: the whole
`internal/lifecyclemodel` package, `TestModelConformance_ApplyFlow`,
`_CrashPoints`, `_ReconcileDecision`, `TestOrphanSurvival_CrashVectors`,
`_ReapedControl`, `TestOrphanClassifier_Later`: **all pass on both.**

What this does and does not show: no existing model property, crash vector or
orphan property is disturbed. It does **not** verify the new mechanisms:
`TestModelConformance_ReconcileDecision` pins the original V1 table, and the
lifecycle model knows neither revalidation nor attempt credits. Adding them
(with mutants) is PR 2a / PR 3b scope (package §10).
