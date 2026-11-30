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

PROTO_TABLE_PLACEHOLDER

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
