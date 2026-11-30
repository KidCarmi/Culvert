# ADR-0063 architecture package: next-generation autonomous recovery

- Status: **review package, no production change.** The proposed decision is
  [ADR-0063](../../adr/0063-authority-scoped-recovery-evidence.md). Nothing here
  may be implemented before that ADR is accepted.
- Baseline: `main` at `8bc65dd` (#2177; ADR-0062 closed, `resume_interrupted_gate`
  on by default under converge, #2162/#2163/#2176/#2177).
- Evidence: every claim below names the source line it rests on. Prototype
  code lives only in [`prototype.diff`](prototype.diff) (a disposable worktree,
  never merged); real-Docker and model-check results are in
  [`prototype-results.md`](prototype-results.md).

## Contents

1. [Current state, verified in code](#1-current-state-verified-in-code)
2. [Root cause of every GAP](#2-root-cause-of-every-gap)
3. [Evidence lifecycle and recovery states](#3-evidence-lifecycle-and-recovery-states)
4. [The ungated-image problem (operational risk)](#4-the-ungated-image-problem)
5. [Alternative architectures](#5-alternative-architectures)
6. [GAP-to-solution coverage matrix](#6-gap-to-solution-coverage-matrix)
7. [Safety invariants and counterexamples](#7-safety-invariants-and-counterexamples)
8. [Prototype results (summary)](#8-prototype-results-summary)
9. [Recommendation](#9-recommendation)
10. [Phased plan, PR boundaries, acceptance](#10-phased-plan)
11. [Requalification strategy](#11-requalification-strategy)
12. [Residual GAPs and their justification](#12-residual-gaps)
13. [Industry mechanisms consulted](#13-industry-mechanisms-consulted)

---

## 1. Current state, verified in code

### 1.1 What a "GAP" is

A GAP is not a contract failure. The real-Docker harness
(`cmd/culvert-maint/agt900_realdocker_e2e_test.go`) records three verdicts per
check: contract checks (FAIL when violated), and `gapCheck`s, owner-requested
properties stricter than AGT-900 (GAP when violated, line 1112). All 14 GAP rows
of the #2176 qualification fail one check only:

```go
// agt900_realdocker_e2e_test.go:1585-1590
gated := accepted || recStr(o.recBefore, "phase") == "verified"
res.gapCheck("OWNER no ungated image left running", gated, ...)
```

So every GAP is the same observable: **after the reconcile, the proxy runs an
image that no gate passed in this start or durably before it.** The AGT-900
contract permits this (it forbids *starting* such an image, not leaving one
running). The 14 differ only in *why* the reconcile refused to gate or replace
it.

I reproduced all 14 on real Docker at `8bc65dd` (root/containerd; Docker
29.9.3); verdicts and decisions are identical to #2176
([results](prototype-results.md#baseline)).

### 1.2 The mechanisms the GAPs touch

| Mechanism | Where | Semantics that matter here |
|---|---|---|
| `interrupted_seen` | `main.go:449` `reportInterrupted`; `terminal_record.go:263` | Incremented **best-effort by every start, in every mode** (off included), before the reconcile, in `initJournal`. It is the only "epoch". |
| Gate checkpoint | `journal/checkpoint.go` | `{step, attempts, epoch, result, image_id}`; `epoch` = `interrupted_seen` at begin; `attempts` written ahead, only raised. |
| Resume admission | `reconcile_resume.go:86` `resumeGateV2` | Fresh only: open `gate:target` with `epoch == seen-1`, or no checkpoint at `seen == 1`; `attempts < 2`; identity on fresh facts; no armed rollback; Compose shown finished after a cut `up`. |
| Resume failure | `reconcile_resume.go:209` `resumeFailed` | Writes result + `rollback_armed` fail-closed, then **rolls back in the same start** (#2051's T/T-armed finish). |
| Reconcile budget | `startup_reconcile.go:51,678` | `ReconcileAttempts`, written fail-closed before every Docker-changing plan, cap 2, one per start, **regardless of whether the attempt changed anything**. |
| Kept-record outcome | `startup_reconcile.go:887` `keepRecord` | Best-effort write of decision/outcome. A refusal is durable only if that write succeeds. |
| Container identity | `runner/reconcile_read.go:31` | `ContainerID` is read on every fact read but **never persisted and never decided on**. Identity is by image id only. |
| Command attribution | `main.go` `takeCommandIntents` | Consumed durably by the **first** start, before anything is decided (rule 2). |
| systemd | `packaging/.../culvert-maint.service` | `Restart=on-failure`, `RestartSec=5s`, **no `StartLimit*`**: a crash-looping agent is restarted indefinitely; the agent's own budgets are the only loop bound. `RuntimeDirectoryPreserve=yes`: `/run/culvert-maint` survives agent restarts, not reboots. |

### 1.3 Facts found during the assessment (not previously recorded)

1. **`recovery_required` never leaves the agent socket.** The main
   application's `/api/maintenance-agent` (`maint_agent_status_api.go:40-54`)
   passes through `runtime_health` and `runtime_recovery`, but not
   `recovery_required`, `reconcile` or `interrupted_operations`. The GUI
   (`static/index.html`) does not show them, and no alert pages them (the only
   agent alerts are `maint_agent_runtime_unhealthy` and
   `maint_agent_runtime_recovery`, both behind `runtime_health_interval`,
   default off). Today every one of the 14 refusals is visible only on
   `GET /v1/status` of the agent's local socket and in the audit log. This is
   the largest *operational* gap, independent of the 14 rows (§4).
2. **A resumed adoption removes runtime-recovery provenance.** AGT-010 takes
   its provenance from `installed.json` *or from a kept upgrade record whose
   `target_image_id` is the running image* (`runtime_recovery_admit.go:129`
   `keptUpgradeFor`). `noteInstalledBestEffort` (`runtime_provenance.go:17`)
   is called only from the forward upgrade flow. So when a resumed gate adopts
   a target of a record at `restarted` and retires the record, runtime
   recovery (if enabled) loses the one source it had for that image: a later
   runtime failure of that image is reported, not recovered. This is already
   the behaviour on `main` for every fresh resume of a `restarted` record
   since #2162, and it is recorded nowhere. It is a *contraction* of AGT-010
   coverage, not a safety defect, but any proposal that retires more records
   extends it (independent review F1; owner decision D3, now a prerequisite of
   Phase 3).
3. **Image ids are store-dependent.** With the containerd image store the
   image "ID" is the index/manifest digest (`moby/daemon/containerd/image.go:62`,
   `image_inspect.go:95`); with the classic store it is the config digest. A
   journal written before a store migration therefore contradicts Docker after
   it (`verified_target_id_mismatch`, `resumeIdentity` refusal). Safe direction;
   recorded as a residual (§12), not a proposed change.

---

## 2. Root cause of every GAP

Legend: **Refusal** = the condition in code that ends in `recovery_required`;
**Missing** = the evidence whose absence forces it; **Invariant** = what the
refusal protects; **Consequence** = what keeps serving.

### Group A — stale evidence and interrupted recovery

| Row | Sequence (harness) | Refusal (code) | Missing evidence | Invariant protected | Consequence |
|---|---|---|---|---|---|
| `repeat_rr_stable` | upgrade killed after `up` returned; two starts killed in their fact reads; third start | `resumeGateV2`: no checkpoint and `Seen != 1` (`reconcile_resume.go:100`) | evidence that every start since ran under a configuration that would itself have resumed (it cannot prove that no start *reported*: review F9; adopt-only is what makes a report by such a start harmless) | resume authority (which includes **rollback**) only on evidence no start has seen | ungated target (healthy in the row) serves; reported only on the socket |
| `rs_refused_after_another_start` | same crash; one start with explicit `resume_interrupted_gate = false` reported it; key removed; restart | same line | none is missing: the record **was** handed to the operator under an explicit operator choice | operator control: a report made because the operator asked for reports | same |
| `rs_ckpt_refused_after_override_start` | killed in the gate (open checkpoint, epoch 0); override-false start reported; key removed; restart | `c.Epoch != in.Seen-1` (`:107`) | as above | as above | same |
| `rs_ckpt_refused_after_killed_start` | killed in the gate; a default start killed in its fact read (counted, decided nothing); restart | `c.Epoch != in.Seen-1` | as above | resume authority only on unseen evidence | same |

**Common root cause.** `interrupted_seen` conflates three different facts:
"a start *observed* the record", "a start *published a decision* an operator
may act on", and "a start ran under a configuration that *forbade*
resumption". The epoch rule must treat all three as a hand-off because it
cannot tell them apart, and because resumption carries the full authority of
the operation, *including the rollback* a failed gate triggers.

What the existing model can and cannot distinguish (task §2A):

| Distinction | Today | Can be made sound? |
|---|---|---|
| stale observation vs invalidated fact | No: a stale checkpoint is discarded as a whole | **Yes**: identity, digest, Compose completion and gate result are *observation* facts, re-established by a fresh read; only the *authority to mutate* is lost with staleness |
| missing vs contradictory evidence | Partly (`invalid_record_ref`, `verified_target_id_mismatch` vs `target_live_ungated`) but both report the same reason in the resume path | Yes for reporting (C2 gets its own reason); never for acting on contradiction |
| historical authorization vs current eligibility | No | **Yes**: an operation's authority is historical; adoption needs only current facts + current configuration consent |
| interrupted verification vs interrupted side effect | Yes for `compose up` (intent + `created` leftover), no for the gate | Gate: only with a second failure domain (B2, §12) |
| reconstructable vs permanently lost | Not modelled | Identity, Compose state, health: reconstructable. Who moved a tag, whether a lost gate result was a failure, an operator's off-Docker decision: **permanently lost** |

### Group B — exhausted recovery attempts

| Row | Sequence | Refusal | Missing evidence | Invariant | Consequence |
|---|---|---|---|---|---|
| `repeat_rollback_exhaust` | inline rollback armed, tag on prior, failed-gate target running (T/P armed); two reconcile starts killed **before** their `compose up` (`up_before:1`); third start | `Attempts >= MaxAttempts` (`reconcile_decision_v2.go:282`) | that the two attempts changed nothing (Docker after the settle window is exactly what they acted from) | no unbounded recovery loop | **a known-failed image keeps serving** — the most severe of the 14 |
| `rs_resumed_gate_killed_exhausts` | killed in the original gate; resumed gate killed while probing; restart | `c.Attempts >= resumeMaxGateRuns` (`:107`) | whether the second run was killed, or failed with its result lost | no **gate shopping**: a target that failed a gate (result lost to a full disk, agent dead before the rollback moved the tag) must not be re-gated until a flapping target passes | ungated target (healthy in the row) serves |

**Root cause.** The budget counts *begun* attempts, not *outcomes*: an
attempt cut by a process death before any Docker change is charged exactly
like one that changed Docker or failed deterministically. Kubernetes Jobs make
the same distinction explicitly (`podFailurePolicy` `Ignore` on
`DisruptionTarget`: disruptions do not count toward `backoffLimit`, §13).

The two rows differ fundamentally:
- `repeat_rollback_exhaust`: "no effect" is **provable from Docker** (container
  id, image ids, tag unchanged after the settle window) plus the journal
  (write-ahead open, never closed by a live process).
- `rs_resumed_gate_killed_exhausts`: the step is a read. A run killed while
  probing and a run that **failed** but could not record it (full disk) leave
  the same durable trace (begin written, no result). With one failure domain
  (the state directory) no observer can tell them apart. This is an
  impossibility result (§7, CE7), not a missing implementation.

### Group C — image identity and external mutation

| Row | Sequence | Refusal | Missing | Invariant | Consequence |
|---|---|---|---|---|---|
| `operator_retag_unarmed` | killed after `up`; operator `docker tag <prior> culvert/proxy:pinned`; restart | `tag_on_prior_rollback_unproven` (`decideByIdentityV2`, before any resume) | **who** moved the tag; permanently lost (an unarmed agent rollback whose `rollback_armed` write failed is Docker-identical) | a manual change is evidence of state, never authorization; the agent never completes an operator's partial action | ungated target serves while the tag names the prior: the next `compose up` by anyone switches image |
| `rs_refused_target_id_mismatch` | killed in the gate; record's `target_image_id` rewritten to the prior's | `resumeIdentity`: recorded id ≠ live id | nothing is missing: the record **contradicts** Docker | contradictory evidence is never suppressed; an inconsistent record authorizes nothing | same as A |

Stronger immutable identity does not help either row. In the first, both
candidate actions are forbidden independently of identity: adopting needs the
tag back on the target (forbidden "moving the tag to the target at startup")
and finishing the rollback needs authorization the record does not hold. In
the second, a content-addressed re-derivation *would* prove the live image is
the pinned digest, but using it would retire (erase) a record whose
integrity is in question, including the `prior_ref` any later rollback would
use. Both are retained as boundaries (§12).

### Group D — explicit operator overrides (preserved)

`up_done_unrecorded_override`, `restarted_at_health_gate_override`,
`restarted_at_verify_override`, `standalone_rb_up_done_override`,
`cl_srb_gate_resume_off`, `rs_override_false_mode_absent`: refusal
`!in.ResumeEnabled`. Nothing proposed here reads, widens or bypasses an
explicit `false`: every new verdict requires `ResumeEnabled`, and a start
running under `false` breaks the evidence chain for later starts
(property NG3/NG4, mutant `ng_chain_unchecked`).

---

## 3. Evidence lifecycle and recovery states

### 3.1 Authority vs observation

The design separates what a record *authorizes* from what a start can
*observe*:

```mermaid
flowchart LR
  subgraph OP["Operation authority (historical)"]
    A1["upgrade admitted by operator"] --> A2["write-ahead barrier"]
    A2 --> A3["tag + up"]
    A3 --> A4["gate:target begun (epoch e)"]
  end
  subgraph OBS["Observation facts (re-establishable)"]
    O1["container, tag, TargetRef on one id"]
    O2["RepoDigests list the pinned digest"]
    O3["compose ps -a: no never-started proxy"]
    O4["fresh production gate result"]
  end
  A4 -- "fresh: no start since e" --> R["resume: adopt OR roll back"]
  A4 -- "stale, chain intact" --> V["revalidate: adopt only"]
  A4 -- "stale, chain broken\n(off / override-false / older / lost write)" --> X["report"]
  O1 & O2 & O3 & O4 --> R
  O1 & O2 & O3 & O4 --> V
```

### 3.2 Authority matrix (the core of the proposal)

| Evidence state | Fresh gate passes | Fresh gate fails |
|---|---|---|
| **Fresh** (no start since the evidence) | adopt (today) | arm + roll back in the same start (today) |
| **Stale, chain intact** (every start since ran converge with resume in effect) | **adopt (new)** | **report `revalidated_gate_failed_*` — never arm, never roll back (new)** |
| **Stale, chain broken** | report (today) | not run (today) |
| **Gate-run cap reached** | not run (today; B2 residual) | not run |
| explicit `false` | not run (Group D) | not run |

Adoption changes nothing in Docker, so in the *startup reconcile* it needs no
operation authority: only fresh observation facts and the *current* operator
configuration. Rollback changes Docker, so it needs the operation's authority,
which a hand-off may have transferred to the operator.

Two qualifications from the independent review:
- **Retiring is not free (F1).** A retired record stops being AGT-010
  provenance (§1.3-2). Phase 3 therefore depends on owner decision D3.
- **The scope is the startup reconcile (F1).** With `runtime_recovery` on, any
  *kept* upgrade record, including a `revalidated_gate_failed_*` one, already
  lets AGT-010 restore the prior at runtime after three not_ready samples, under
  its own owner-approved policy, fresh samples, gated restore image and data
  check. That is true on `main` for every kept record today and is not changed
  here; AS-1 does not claim otherwise.

### 3.3 Record lifecycle (image-change record, with the proposed transitions)

```mermaid
stateDiagram-v2
  [*] --> Danger: tag+up (barrier written)
  Danger --> GateOpen: gate:target begun (epoch e, attempts n)
  Danger --> Verified: gate+verify passed
  GateOpen --> Verified
  GateOpen --> Armed: gate failed (result + rollback_armed)
  Armed --> Retired: finish rollback (budget: effective <= 2, total <= 5)
  Verified --> Retired: adopt (fresh ready)
  GateOpen --> Retired: resume (fresh) passes
  GateOpen --> Armed: resume (fresh) fails
  GateOpen --> Revalidating: stale AND chain intact
  Danger --> Revalidating: stale AND chain intact (no checkpoint)
  Revalidating --> Retired: fresh gate passes (adopt, one :resumed entry)
  Revalidating --> KnownUnhealthy: fresh gate fails (no arm, no Docker change)
  Revalidating --> Revalidating: killed (step stays gate:target:revalidate; cap 2 runs)
  KnownUnhealthy --> [*]: operator
  GateOpen --> Reported: stale AND chain broken / cap / override
  Reported --> [*]: operator
```

`Revalidating` is sticky: its checkpoint step `gate:target:revalidate` never
authorizes a rollback at any later start, whatever its epoch (CE2).

### 3.4 Attempt classification (Group B)

```mermaid
flowchart TD
  S["start: record has reconcile_open=true from the last attempt"] --> R{"Docker readable\nafter settle?"}
  R -- no --> D["defer: no credit, open kept"]
  R -- yes --> B{"basis == fresh facts?\n(container id, running id,\nrunning, tag id)"}
  B -- no --> E["effectful or external change:\ncounted (effective)"]
  B -- yes --> C{"credits < 3?"}
  C -- yes --> N["cut with no effect:\ncredited (not effective)"]
  C -- no --> E
  E & N --> P{"effective < 2?"}
  P -- yes --> W["write-ahead (fail-closed):\ntotal+1, credits, basis, open=true"]
  P -- no --> X["reconcile_exhausted"]
  W --> A["plan steps (recheck before each)"]
  A -- "returns to a live process" --> K["open=false (counted)"]
```

---

## 4. The ungated-image problem

A refusal preserves recovery safety and leaves an image serving. That is a
separate operational risk, assessed per refusal state:

| Refusal state (rows) | Active image | Safe to keep serving under the contracts? | Read-only observation helps? | Containment/recovery under existing authorization? | Reporting today |
|---|---|---|---|---|---|
| `target_live_ungated` (A×4, B2, D×6) | **unverified** (never or partially gated) | Permitted by AGT-900; actual health unknown to the agent | **Yes**: one probe says ready / failing classes | None: rollback needs the operation's authority (fresh only) or is forbidden by `false` | socket + audit only |
| `tag_on_prior_rollback_unproven` (C1) | unverified, **tag diverged** | Permitted; latent hazard: any `compose up` (operator, installer) switches to the prior | Yes | None (operator intent) | socket + audit only; `operator_action` text warns |
| `target_live_ungated` after id contradiction (C2) | unverified; record integrity in question | Permitted | Yes | None | socket + audit only |
| `reconcile_exhausted` on armed T/P (B1 residual for an *effectful* deterministic failure) | **known unhealthy** (failed its gate) | Permitted by AGT-900 (never *starts* it); highest-severity state | Yes | Stopping it would interrupt traffic: not authorized; proposal makes this state reachable only after real failures | socket + audit only |
| `revalidated_gate_failed_*` (new) | **known unhealthy** (failed a fresh gate) | Permitted (nothing is started) | the gate *is* the observation | None by design (stale authority) | new reason, must alert |

Conclusions:
- The current reporting is **not sufficient**: a known-failed image can serve
  indefinitely with no page, no GUI indication and no main-application API
  field (§1.3-1). This is fixed by Phase 1 with no decision change.
- A one-shot, read-only readiness observation on a kept image record whose
  proxy runs (after the decision, never an input to it) turns "ungated" into
  "ungated, observed ready / observed failing critical rows". It must not be
  called a gate and must not retire anything; the harness's OWNER check keeps
  treating it as ungated.
- No automatic traffic interruption, stop, or unauthorized rollback is
  proposed. Making `runtime_health_interval` default-on (continuous
  observation, AGT-007) would also give `ungated`/`unhealthy` latched alerts,
  but adds Docker and proxy traffic on every install: an owner decision, not
  part of this proposal.

---

## 5. Alternative architectures

### Option 1 — Minimal extension: retune counters and caps

Count `interrupted_seen` only in starts that reach a decision; raise the
reconcile cap 2→4 and the gate-run cap 2→3.

- Closes on paper: `repeat_rr_stable`, `rs_ckpt_refused_after_killed_start`,
  `repeat_rollback_exhaust`, `rs_resumed_gate_killed_exhausts` (4).
- **Rejected on safety.** (a) A start that decided `recovery_required` and
  whose best-effort `keepRecord` write failed is indistinguishable from a
  killed start, so the full resume authority (rollback) would be reused after
  a hand-off (CE3); off-mode starts must still count, so the counter splits by
  mode anyway. (b) A raised cap charges effectful and no-effect attempts alike:
  a deterministic effectful failure now repeats 4 times (CE4). (c) A raised
  gate cap widens gate shopping (CE7). It is exactly "increase retry limits",
  which the task excludes.

### Option 2 — Authority-scoped evidence (recommended)

Four mechanisms, all inside the existing journal, decision function and
executor (no new store, daemon or dependency):

- **M1 resume chain** (`resume_chain` on the record): advanced in the *same
  write* as `interrupted_seen`, only by a start running converge with resume
  in effect, and only while unbroken. Any off start, override-false start or
  older agent whose count is written breaks it permanently; at the counter's
  cap every start breaks it (review F2). It records *configuration*, not the
  absence of a report (F9). A start whose own count write fails leaves no trace
  at all, exactly as for `main`'s epoch rule, so enforcing D1 through the chain
  is best-effort (F3); safety does not rest on it, because the stale path is
  adopt-only.
- **M2 revalidation** (new verdict `resume_gate/target_gate_revalidated`):
  stale evidence + intact chain + fresh identity + Compose shown finished
  (`compose ps -a` read on this path whatever the attribution says) + open or
  absent checkpoint below the cap. Adopt on pass; on failure record the
  result and report, **never arm or roll back**. Its checkpoint step
  `gate:target:revalidate` is permanently non-authorizing and older agents do
  not resume an unknown step.
- **M3 progress-aware budget**: `reconcile_open` + `reconcile_basis` written in
  the existing fail-closed write-ahead; an attempt still open at the next
  start whose basis equals the fresh facts after the settle window is
  credited as a no-effect interruption. Effective attempts ≤ 2 (unchanged),
  credits ≤ 3, so at most 5 attempts are ever begun.
- **M4 visibility**: `recovery_required`, the per-record reconcile result and a
  read-only readiness observation reach the main application, the GUI and a
  latched alert.

Closes 3 GAPs, reduces the consequence of all 14, no invariant weakened.

### Option 3 — Industry pattern: lease + commit-confirmed + operator acknowledgement

Modelled on Junos/IOS-XR `commit confirmed`, A/B boot counters (RAUC, U-Boot
`bootlimit`, Android `markBootSuccessful`) and Kubernetes
`observedGeneration` (§13): every ungated target is a *trial* with a durable
generation (lease); unless confirmed (a passing gate, or an operator `ack`)
within a deadline it is reverted automatically; an operator endpoint
`POST /v1/recovery/{op}/{ack|retry|abort}` resolves any refusal.

- Auto-revert closes every ungated row mechanically (14/14) but **is rejected**:
  it is availability-affecting automation without authorization (it would
  roll back under an explicit `false`, after an operator retag, on a
  contradicted record), and its deadline puts a wall clock in the safety
  argument (ADR-0062 rule 3).
- Without auto-revert, the operator endpoint closes no row autonomously; it
  converts A2/A3/B2/C/D into one-click operator decisions. Valuable, but it is
  new production authorization (a mutating agent API, RBAC, audit, GUI/API
  parity, main-app proxying): proposed as owner decision D5, not part of the
  autonomous architecture.
- The useful part, a lease generation, is what `interrupted_seen` already is;
  Option 2's chain is the `observedGeneration` idea applied per start.

### Option 4 (considered) — continuous gating by the runtime observer

Turn `runtime_health_interval` on by default and treat the observer's
`gated` sample as gate evidence. Rejected as a *recovery* mechanism: the
observer is non-mutating by contract (AGT-007) and has no operation; letting
its samples adopt records would bypass the explicit `false` (Group D) and the
chain. Kept only as a visibility option (§4).

### Evaluation

| Criterion | Option 1 | **Option 2** | Option 3 (auto-revert) | Option 3 (ack only) |
|---|---|---|---|---|
| GAPs safely resolved | 0 (4 unsafely) | **3** | 0 (14 unsafely) | 0 autonomously |
| Safety guarantees | weakened (CE3, CE4, CE7) | preserved; 3 new properties | weakened (override, retag) | preserved |
| Recovery determinism | same | same (pure decision; chain is a record fact) | adds a timer | same |
| Security | none | none (no new surface; Phase 1 adds read-only API fields) | none | new mutating API |
| Availability | better, unsafe | better (3 rows serve gated; B1 known-failed image replaced) | can interrupt service | operator-paced |
| Crash consistency | same | every new field written with an existing write; loss ⇒ more conservative | timer state | API idempotency |
| Backward compatibility | counter meaning changes | optional fields, no fence (§10.3) | new trial state needs fence | new API |
| Maintenance complexity | low | moderate (3 record fields, 1 verdict, 1 step name) | high | moderate |
| Implementation cost | 1 PR | 6–7 PRs incl. qualifications | many | 3–4 PRs |
| Testability | existing | exhaustive model + real Docker (prototyped) | timing-dependent | API tests |
| Sustainability | erodes the evidence model | **makes the authority model explicit** | adds a second recovery path | complements Option 2 |

---

## 6. GAP-to-solution coverage matrix

| # | GAP row | Group | O1 | **O2 mechanism** | O3 | Disposition |
|---|---|---|---|---|---|---|
| 1 | `repeat_rr_stable` | A | unsafe | **M1+M2** | unsafe | **Closed** (adopt-only) |
| 2 | `rs_ckpt_refused_after_killed_start` | A | unsafe | **M1+M2** | unsafe | **Closed** (adopt-only), **after D3** (its record is at `restarted`: AGT-010 provenance, review F1) |
| 3 | `repeat_rollback_exhaust` | B | unsafe | **M3** | unsafe | **Closed** (known-failed image replaced) |
| 4 | `rs_refused_after_another_start` | A | — | chain broken by the override start | ack | Retained (D1) |
| 5 | `rs_ckpt_refused_after_override_start` | A | — | chain broken by the override start | ack | Retained (D1) |
| 6 | `rs_resumed_gate_killed_exhausts` | B | unsafe | — (impossibility, CE7) | ack | Retained (D2 conditional) |
| 7 | `operator_retag_unarmed` | C | — | — | ack | Retained boundary |
| 8 | `rs_refused_target_id_mismatch` | C | — | — (own reason, M4) | ack | Retained boundary |
| 9–14 | six explicit-`false` rows | D | — | — | — | Retained (operator control) |
| all | consequence of every refusal | — | — | **M4** | — | visible in main app, GUI, alert |

Resolved together: 1 and 2 by the same pair (M1+M2). Independent mechanism: 3
(M3) shares nothing with M1/M2 and can ship separately. Must remain refusals:
4–14 (4 and 5 by owner policy D1, not safety; 6 by impossibility; 7, 8 by boundary; 9–14 by
operator control).

---

## 7. Safety invariants and counterexamples

### 7.1 Invariants

The task's non-negotiables, each with the mechanism or property that keeps it:

| Invariant | How it holds |
|---|---|
| No weakening of a refusal without an equal or stronger replacement | Every fresh-evidence verdict of `main`'s `resumeGateV2` is unchanged (NG1, 336,752,640 inputs; the scope is that function: M3 changes `reconcile_exhausted` by design, and the chain's upkeep is unit-tested, not model-checked, review F7). Revalidation only replaces a refusal with an *adopt-only* path; its failure branch is strictly weaker than today's fresh failure branch (no Docker change). |
| No unauthorized maintenance actions | Revalidation never mutates Docker (NG2, plan has no mutating step); M3 credits only provably no-effect attempts and acts through the unchanged plan/recheck executor. |
| No blind replay | Unchanged: plans re-decide from fresh facts before every step. |
| No bypass of explicit configuration | NG3 (switch), NG4 (chain broken by any override-false or off start); mutant `ng_chain_unchecked`. |
| No unbounded loops | Effective attempts ≤ 2, credits ≤ 3, total ≤ 5 (`TestProtoNoEffect_Bounded` exact; real Docker `ng_noeffect_bounded`); gate runs ≤ 2 across `gate:target` and `gate:target:revalidate` (`ng_revalidate_killed_exhausts`). |
| No trust in mutable tags | Unchanged: identity by image id + pinned digest + validated reference. |
| No adoption without health verification | Revalidation adopts only after a fresh production gate and verify, identical to resume. |
| No suppression of warnings/contradictions | C2 is refused; UPG-901 degraded warnings unchanged; new reasons are distinct, and Phase 1 surfaces them. |
| No weakening of security/availability contracts | No new mutating surface; Phase 1 adds read-only fields. |
| No expansion into AGT-010 | No provenance written. But retiring a `restarted` record *contracts* AGT-010 coverage (review F1, already true for `main`'s fresh resumes): Phase 3 may not land before D3 decides whether adoption transfers provenance to `installed.json`. |
| No regression in qualified behaviour | Prototype: all existing unit tests pass except the one exhaustive property the new verdict amends by design; real-Docker regression rows identical (§8). |

New properties introduced by the design:

- **AS-1 Authority scoping.** In the startup reconcile, a Docker-mutating plan
  may be derived from an operation's evidence only while no start since that
  evidence could have handed the record off. (AGT-010 runtime recovery is a
  separately authorized path with its own fresh evidence; see §3.2.)
- **AS-2 Non-laundering.** Evidence written by a start acting on stale
  evidence is permanently non-authorizing (step `gate:target:revalidate`).
- **AS-3 Monotone loss.** Loss of any new field (older agent, failed write,
  downgrade) yields a decision at least as conservative.
- **AS-4 Credit requires proof.** An attempt is credited only when its
  write-ahead is still open *for that attempt number* (`reconcile_open ==
  reconcile_attempts`, so an attempt an older agent began and could not close
  is never credited, review F4), Docker is readable after the settle window,
  and the proxy container and fixed tag are exactly at the recorded basis.
  This proves "proxy container and tag unchanged", not "nothing in the Compose
  project changed": `compose up -d` covers every service (review F6). Both
  imprecisions are bounded by the credit cap.

### 7.2 Counterexamples (each against a simpler design)

| # | Simplification | Counterexample | Outcome in Option 2 |
|---|---|---|---|
| CE1 | Ignore the epoch whenever Docker still matches | start S1 reports `target_live_ungated`; operator, off-Docker, decides to keep the target through business hours; restart S2 resumes, gate fails, **rolls back against the operator** | revalidation never rolls back |
| CE2 | Revalidation reuses the `gate:target` step | a killed revalidation stamps `epoch = seen`; the next start sees `epoch == seen-1` (fresh) and gets full authority: **stale authority laundered** (found while prototyping) | sticky `gate:target:revalidate`; NG8; real-Docker `ng_revalidate_killed_not_laundered`; mutant `ng_laundering` |
| CE3 | Count only starts that decided | S1 decides `recovery_required`, its best-effort `keepRecord` write fails, an operator acts; S2 cannot tell S1 from a killed start | no counter semantics change; chain is about configuration, and the stale path is adopt-only |
| CE4 | Raise the reconcile cap | an effectful deterministic failure (an `up` that fails each time after recreating) repeats N times | effectful attempts still capped at 2 |
| CE5 | Unbounded no-effect credit | a deterministic agent death before the mutation (panic in the recheck) under `Restart=on-failure` with no `StartLimit*` loops forever | credits ≤ 3; `ng_noeffect_bounded`, mutant `ng_noeffect_uncapped` |
| CE6 | Credit when Docker is unreadable or the basis is missing | no proof of no effect | never credited (AS-4) |
| CE7 | Raise the gate-run cap | gate failed, result lost to a full disk, agent died before the rollback's tag move: re-gating a flapping target until it passes adopts an image that failed. A killed run and a failed-unrecorded run leave identical traces in one failure domain | cap kept; D2 conditional |
| CE8 | Adopt after an operator retag (C1) when a fresh gate passes | requires moving the tag back to the target (forbidden) and overrides an operator's retag | refused (`ng_stale_operator_retag`) |
| CE9 | Ignore a recorded id that contradicts Docker if the digest matches (C2) | a forged or corrupted record is retired, erasing it, though its `prior_ref` may be forged too | refused |
| CE10 | Revalidate on the attribution's absence | the first (killed) start consumed the command intent; a later start has no attribution, so the "Compose finished" check would be skipped | `compose ps -a` required on the stale path whatever the attribution (NG5) |
| CE11 | Require the same container instance for adoption | an operator `compose up --force-recreate` of the same target image between starts would block adoption though nothing the agent attributes is involved | adoption needs no container identity (it changes nothing); documented, `ng_stale_operator_recreate` adopts |
| CE12 | Trust the chain from an older agent | an agent before ADR-0063 counts but does not advance the chain | chain broken permanently |
| CE13 | Use image ids across an image-store migration | classic→containerd changes what "image id" means | refused (safe direction); residual |

---

## 8. Prototype results (summary)

Full tables, commands and raw logs: [prototype-results.md](prototype-results.md).

- **Model check** (pure decision, prototype vs an embedded copy of `main`'s
  `resumeGateV2`): 336,752,640 inputs, 0 violations of NG1–NG9; 5 of 5
  mutants caught; attempt bound exact (5).
- **Existing unit suite** on the prototype: every test passes except
  `TestReconcileResume_ExhaustiveProperties`, which reports the new verdict as
  "unknown reason": the intended, explicit RV19 amendment.
- **Lifecycle conformance** (`-tags lifecycle_conformance`): all pass on both
  trees; the model does not yet know the new mechanisms (PR 2a/3b scope).
- **Real Docker** (root/containerd, Docker 29.9.3, Compose 5.7.1): baseline 14/14
  GAP reproduced; on the prototype, 36 distinct rows with 0 contract failures:
  the three claimed closures converge, the eleven retained refusals keep their
  reasons, the seven adversarial rows behave as designed (a stale target that
  fails its fresh gate is reported with Docker unchanged; no laundering after a
  killed revalidation; credits end at exactly 5 attempts). The one FAIL was the
  harness invariant J encoding the old cap; amended (not removed), it passes.
- **Real-Docker negative control**: 4/4 new mutants caught (6/6 rows FAIL).

---

## 9. Recommendation

Adopt **Option 2** as ADR-0063, in the order: visibility first, then the
progress-aware budget and the authority-scoped revalidation as independent
slices. It is the smallest coherent change that closes every GAP whose
refusal is caused by missing *reconstructable* evidence (three rows), and it
leaves every refusal whose evidence is permanently lost, contradictory, or an
expression of operator intent exactly as it is, but visible.

Owner decisions this package needs (none blocks Phases 1–3):

- **D1** A record reported under an explicit `false` (or in `off`): does it stay
  operator-owned after the key is removed? Recommended: **yes** (today's
  behaviour; rows 4–5 stay GAP).
- **D2** Accept `/run/culvert-maint` (tmpfs, `RuntimeDirectoryPreserve=yes`) as a
  second failure domain to allow one more gate run when the previous run
  provably ended without a failure in the same boot? Recommended: **not now**;
  revisit if field data shows repeated gate interruption.
- **D3 (prerequisite of Phase 3)** When a resumed or revalidated adoption
  retires a `restarted` record, should it *transfer* the AGT-010 provenance
  the record carried, by writing `installed.json` (op id, X, its ref and
  digest, replaced = the record's prior)? Recommended: **yes, as a transfer**:
  it grants AGT-010 exactly the (source op, X, R) authority the kept record
  already granted, no more; apply it to fresh resumes too, which removes the
  contraction `main` has today. Requires an AGT-010 amendment and a real-Docker
  row with `runtime_recovery` on.
- **D4** Should a durable `gate:target failed` result count as `rollback_armed`
  for finishing a rollback? Recommended: separate decision; no current GAP row.
- **D5** An operator `ack|retry|abort` endpoint for kept records (Option 3
  without auto-revert). Recommended: worth designing after Phase 1.
- **D6** Is revalidation governed by `resume_interrupted_gate` (proposed) or by
  its own switch? Recommended: the same switch: one operator concept ("may the
  agent gate an interrupted target"); an explicit `false` turns off both.

---

## 10. Phased plan

Each production PR is separate from its real-Docker qualification PR
(ADR-0062 owner decision 5). Order: **Phase 1 → (Phase 2 ∥ Phase 3)**. Phase 1
first so that every new reason is visible before any new verdict can produce it.

### Phase 1 — Visibility (no decision change). GAPs closed: none; consequence of all 14 reduced.

- **PR 1a (agent).** After the decision, for a kept image record with a
  running proxy, one read-only readiness probe recorded as
  `observed_readiness` (`ready`, `not_ready`, `critical_failing`,
  `degraded_failing`, `not_probed`) on the record's reconcile result. Never an
  input to any decision, never retires, never writes the checkpoint.
  C2 gets its own reason (`recorded_target_id_contradicts_docker`) in place of
  `target_live_ungated`.
- **PR 1b (main app).** `/api/maintenance-agent` passes through
  `recovery_required`, and per kept record: op id, kind, decision, reason,
  outcome, `observed_readiness` (closed sets, bounded strings, as
  `runtime_recovery`). Latched alert `maint_agent_recovery_required` (one page
  per (op, reason); a known-unhealthy reason is critical). Legacy Support
  panel row. Handler-level `requireRole` unchanged (read-only route).
- **PR 1c.** Real-Docker rows: each of the 14 GAP rows asserts the main-app field
  and the alert; observation rows for ready / critical-failing.
- Acceptance: unit tests failing without each passthrough; `contractcheck`
  amendment record for AGT-900 reporting; GUI/API parity.

### Phase 2 — Progress-aware budget (M3). GAP closed: `repeat_rollback_exhaust`.

- **PR 2a.** Lifecycle model: attempt classification and the termination bound
  as properties (each with a mutant), regenerated baseline.
- **PR 2b.** `reconcile_open`, `reconcile_basis`, `reconcile_noeffect`;
  `noEffectCredit`; write-ahead and `keepRecord` changes; status shows
  `attempts {begun, credited}`. AGT-900 amended: "after the attempt cap" means
  effective attempts; absolute bound 5.
- **PR 2c.** Real Docker: `repeat_rollback_exhaust` (now converges),
  `repeat_tag_ahead_exhaust` (expectation changes), `ng_noeffect_bounded`,
  mutant `ng_noeffect_uncapped`; `no_write_ahead` retargeted (its row
  `repeat_tag_ahead_exhaust` no longer exhausts). The harness's journal
  invariant J encodes the old cap (`reconcile_attempts ≤ 2`,
  `agt900_realdocker_e2e_test.go:2393`); it is amended, not removed, to
  effective attempts ≤ 2, credits in [0, attempts] and ≤ 3, begun ≤ 5, credits
  monotonic (found by the prototype run: `ng_noeffect_bounded` failed only J's
  old line).
- Closure evidence: the row PASSes (no GAP) in all four cells; the mutant FAILs;
  a second start changes nothing (E).

### Phase 3 — Authority-scoped revalidation (M1, M2). GAPs closed: `repeat_rr_stable`, `rs_ckpt_refused_after_killed_start`. Requires owner decision D3.

- **PR 3a.** `resume_chain` advanced with `interrupted_seen`; status shows it;
  nothing decides on it (record-and-report, as slice 3 did for checkpoints).
- **PR 3b.** Verdict `target_gate_revalidated`, step `gate:target:revalidate`
  (also taught to `reportGateCheckpoint`, which reports unknown steps as
  `unrecognised`, review F8), `revalidateFailed`, the stale-path
  `compose ps -a` read, D3's provenance transfer if approved; RV19 amended to
  RV19′ + NG properties and mutants (chain, evidence, switch, laundering, cap).
  AGT-900 forbidden clause "seen by another agent start since it began"
  amended to "…except an adopt-only revalidation when every start since ran
  converge with resume in effect; never a rollback on such evidence".
- **PR 3c.** Real Docker: the two closed rows, `rs_refused_after_another_start`
  and `rs_ckpt_refused_after_override_start` (still refused), the seven
  `ng_` rows, and a row with `runtime_recovery = "restore_last_gated"` proving
  that a revalidated-then-degraded target is still recovered at runtime (D3); mutants `ng_chain_unchecked`, `ng_stale_rolls_back`,
  `ng_laundering`; `rs_epoch_unchecked` re-expressed for the split condition.

### 10.3 Migration and compatibility

- All fields optional, `omitempty`; absent means today's behaviour.
- Records written before Phase 3 have `resume_chain` 0 and are never
  revalidated once seen (chain broken): no migration step, no surprise
  adoption of existing outstanding records.
- Downgrade: an older agent carries the keys (slice 2 lossless rewrite), never
  resumes the unknown step `gate:target:revalidate`, sees `reconcile_attempts`
  (monotonic total) ≥ 2 as exhausted, and does not advance the chain. Every
  outcome is the conservative one, so no new fence is needed (AS-3). An agent
  before slice 2 drops the keys: also conservative.
- Main-application closed reason sets must learn the new reasons in the same
  release, or they show as `unknown` (safe).

---

## 11. Requalification strategy

For every production phase, on the exact merge SHA:

1. Unit: `go test ./...` in `cmd/culvert-maint` (and root for Phase 1b); the
   amended exhaustive properties; every mutant of `reconcile_resume_test.go`
   and the new NG mutants.
2. Lifecycle model: regenerated baseline with its review block; termination
   property.
3. Real Docker: the **full** suite (96 rows today, plus the new rows) in all
   four cells (root/sudoers × containerd/classic), with the second-start
   no-change check after every converged row.
4. Negative control: all existing mutants (with `rs_epoch_unchecked` and
   `no_write_ahead` re-expressed) plus `ng_*`; each must FAIL its rows.
5. Systemd orphan probe on main (unchanged kill semantics).
6. `go run ./cmd/contractcheck impact -base origin/main`: AGT-900 amendment
   records with reasons; new reporting contract for Phase 1.
7. Row-expectation diff reviewed explicitly: only the rows listed in each
   phase may change. Harness invariants that encode a changed contract (J's
   attempt cap in Phase 2) are amended to the new contract, never deleted,
   and the amendment is reviewed like a contract change.

---

## 12. Residual GAPs

| Row(s) | Why it remains a refusal | What would change it |
|---|---|---|
| `rs_refused_after_another_start`, `rs_ckpt_refused_after_override_start` | **Retained by policy, not by safety necessity** (review F9). An intervening start ran under the operator's explicit `false`; adopt-only revalidation would be safe in Docker terms, but adopting a record the operator asked to have reported is an operator-intent question. The chain enforces it best-effort only (F3). | D1 (owner). |
| `rs_resumed_gate_killed_exhausts` | Impossibility under one failure domain: a killed gate run and a failed run whose result write failed are indistinguishable; re-gating risks adopting a target that failed (gate shopping). | D2: a second, independent failure domain (`/run`, same boot only). |
| `operator_retag_unarmed` | Who moved the tag is permanently lost; adoption needs a forbidden tag move; finishing needs authorization the record lacks. | Nothing autonomous. An operator decision API (D5). |
| `rs_refused_target_id_mismatch` | The record contradicts Docker; contradictory evidence authorizes nothing and is never erased. | Nothing; Phase 1 gives it its own reason. |
| six explicit-`false` rows | Operator control (Group D). | The operator. |
| image-store migration between crash and restart | Image ids change meaning (§1.3-3); refused in the safe direction. | Store-independent identity (manifest digest + store type), if field data warrants. |

Every residual is visible after Phase 1: in the main application, the GUI and
a latched alert, with a read-only readiness observation of the image that
keeps serving.

---

## 13. Industry mechanisms consulted

Primary sources, each checked by a research pass on 2026-11-30:

- Kubernetes Job `podFailurePolicy`: `Ignore` on `DisruptionTarget` "excludes
  Pod disruptions from being counted towards the `.spec.backoffLimit`";
  `FailJob` ends immediately — <https://kubernetes.io/docs/concepts/workloads/controllers/job/>.
  → M3: interruptions are not failures; budgets are per outcome class.
- Kubernetes Deployment `progressDeadlineSeconds` only *reports*
  `ProgressDeadlineExceeded`; "Higher level orchestrators can … rollback" —
  <https://kubernetes.io/docs/concepts/workloads/controllers/deployment/>.
  → a stall is reported, not acted on, by the layer without authority.
- systemd `StartLimitIntervalSec=`/`StartLimitBurst=` —
  <https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html>.
  → the shipped unit sets neither, so the agent must bound itself (CE5).
- U-Boot `bootcount`/`bootlimit`/`altbootcmd` —
  <https://docs.u-boot.org/en/latest/api/bootcount.html>; RAUC
  `BOOT_<slot>_LEFT` "decremented before starting the system and reset by rauc
  status mark-good" — <https://rauc.readthedocs.io/en/latest/integration.html>;
  Android A/B `markBootSuccessful` after `update_verifier` —
  <https://source.android.com/docs/core/ota/ab>.
  → attempts are spent *before* the try (our fail-closed write-ahead); "good"
  only after a health check in the new state.
- Raft §5.1 stale terms are rejected — <https://raft.github.io/raft.pdf>;
  Chubby §2.4 sequencers with lock generation numbers —
  <https://research.google.com/archive/chubby-osdi06.pdf>; Kubernetes
  `metadata.generation` / `observedGeneration` —
  <https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md>.
  → M1: authority carries a generation; a newer observer fences an older one.
- Junos `commit confirmed` (auto-rollback after 10 min unless confirmed) —
  <https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/junos-configuration-commit.html>;
  IOS-XR `commit confirmed` —
  <https://www.cisco.com/c/en/us/td/docs/iosxr/cisco8000/system-management/b-system-management/m-conf-mgmt-commands.html>.
  → Option 3; its auto-revert is rejected here (unauthorized, clock-based).
- Argo Rollouts: "Inconclusive runs causes a rollout to become paused …
  Manual intervention is then needed" —
  <https://argo-rollouts.readthedocs.io/en/stable/features/analysis/>;
  `FailureLimit`/`InconclusiveLimit` —
  <https://github.com/argoproj/argo-rollouts/blob/master/pkg/apis/rollouts/v1alpha1/analysis_types.go>.
  → B2: an unknown outcome is not a failure and not a success; it pauses for a
  human.
- Mohan, Lindsay, Obermarck, *Transaction Management in the R\* Distributed
  Database Management System*, ACM TODS 11(4) 1986, §3 presumed abort —
  <https://courses.cs.washington.edu/courses/cse444/21wi/papers/mohan86.pdf>.
  → never infer success from missing evidence (CE7).
- OCI image spec: digests are content identifiers; ImageID is no longer
  defined by the spec — <https://github.com/opencontainers/image-spec/blob/main/descriptor.md>,
  <https://github.com/opencontainers/image-spec/blob/main/config.md>; Moby
  containerd store `image.ID(img.Target.Digest)` —
  <https://github.com/moby/moby/blob/master/daemon/containerd/image.go>.
  → §1.3-3, CE13.

---

## 14. Independent review

An independent Opus reviewer, briefed to break the proposal and given the
code rather than these conclusions, checked every claim against the source
and reran the prototype's model check (same 336,752,640 inputs, 0 violations).
Its findings and their disposition:

| # | Finding | Severity | Disposition |
|---|---|---|---|
| F1 | Retiring a `restarted` record removes AGT-010 provenance; AS-1 is false for runtime recovery | blocking (Phase 3) | Accepted. Verified at `runtime_recovery_admit.go:129`. D3 is now a prerequisite of Phase 3; AS-1 scoped to the startup reconcile; the pre-existing `main` contraction recorded (§1.3-2) |
| F2 | At `maxInterruptedSeen` an ineligible start leaves the chain intact | should-fix | Accepted; prototype fixed (every start at the cap breaks the chain) |
| F3 | An ineligible start whose count write fails is invisible to the chain | should-fix | Accepted; text corrected; D1 enforcement best-effort (same envelope as `main`'s epoch rule) |
| F4 | A stale open marker (older agent began the next attempt, or the clear failed) credits a returned attempt | should-fix | Accepted; prototype fixed (`reconcile_open` = the attempt number); bound unchanged |
| F5 | Results file was missing | should-fix | Added ([prototype-results.md](prototype-results.md)) |
| F6 | AS-4 overstates "changed nothing" | note | Accepted; restated |
| F7 | Model-check claim broader than what was checked | note | Accepted; scoped |
| F8 | `/v1/status` shows the new step as `unrecognised` | note | Accepted; PR 3b scope |
| F9 | The chain records configuration, not the absence of a report; rows 4/5 are kept by policy | note | Accepted; §2, §5, §12 rewritten |

Verified sound by the reviewer: non-laundering (every checkpoint reader and
writer), monotone loss for the chain and the new step on `8bc65dd` and pre-slice-2
agents, the 5-attempt bound across mixed versions, flock before `initJournal`,
no config reload, the visibility findings, and the three boundary/impossibility
arguments (it additionally showed the agent itself can produce the
`operator_retag_unarmed` state, which strengthens that boundary).
