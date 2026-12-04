# ADR-0063: Authority-scoped recovery evidence for the maintenance agent

- Status: **Accepted** 2026-11-30 with the owner decisions and additional
  requirements recorded in [Owner direction](#owner-direction-2026-11-30),
  which amend the decision below where they differ. Each phase lands as its own
  production PR, separate from its real-Docker qualification. Analysis,
  alternatives, coverage and prototype evidence:
  [architecture package](../design/adr-0063/README.md).
- Numbering: 0064 is claimed by open PR #2171 and 0065 is on main; 0063 is free
  at `8bc65dd`.
- Builds on: [ADR-0062](0062-maintenance-agent-durable-lifecycle-execution.md)
  (closed 2026-11-29/30), contracts AGT-900, AGT-004, AGT-005, AGT-007, AGT-010,
  UPG-901.

## Question

After ADR-0062, 14 real-Docker rows still leave an image running that no gate
passed (`OWNER no ungated image left running`). Which of these refusals exist
only because the agent lacks evidence it could safely re-establish, and what
is the smallest change that removes those, without weakening any refusal that
protects operator intent, a lost fact or a contradiction?

## Answer in one paragraph

Three of the fourteen. The resume rule treats every later start as a possible
hand-off because `interrupted_seen` cannot tell "a start looked" from "a start
ran under a configuration that forbade resuming", and because resumption
carries the operation's full authority, including a rollback. The reconcile
budget charges an attempt cut before any Docker change exactly like one that
changed Docker. Separating **authority** (historical, transferable, lost with
staleness) from **observation** (re-establishable by a fresh read) fixes both:
stale evidence may still *adopt* a target that passes a fresh gate, because
adoption changes nothing in Docker, but it never authorizes a rollback; and an
attempt that provably changed nothing is an interruption, not a failure. The
other eleven refusals stay: two are hand-offs under an explicit operator
override, one is an impossibility under a single failure domain, two are
boundaries (an operator's partial action, a contradicted record), and six are
the explicit `false` itself. All of them become visible outside the agent
socket, which today they are not.

## Decision

Evolve the ADR-0062 journal, decision function and executor. No new store,
daemon, framework or dependency.

1. **Visibility first (M4).** `recovery_required` and each kept record's
   decision, reason and a read-only `observed_readiness` reach the main
   application's `/api/maintenance-agent`, the GUI and a latched alert
   `maint_agent_recovery_required`. The observation runs after the decision,
   never feeds it, and never retires a record. A record whose recorded target
   id contradicts Docker is reported under its own reason.
2. **Progress-aware budget (M3).** The existing fail-closed write-ahead also
   writes `reconcile_open = <this attempt's number>` and `reconcile_basis` (container id, running
   image id, running, tag image id). A later start that finds the attempt
   still open and, after the settle window, Docker exactly at that basis,
   credits it as a no-effect interruption (`reconcile_noeffect`). The cap
   applies to effective attempts (begun − credited, ≤ 2); credits are capped at
   3; at most 5 attempts are ever begun. Docker unreadable, basis missing or
   different: never credited.
3. **Resume chain (M1).** `resume_chain` advances in the same write as
   `interrupted_seen`, only in a start running converge with
   `resume_interrupted_gate` in effect, and only while equal to it. An `off`
   start, an override-`false` start or an older agent whose count is written
   breaks it for good, and so does every start at the counter's cap. It
   records configuration, not the absence of a report; a start whose own count
   write fails leaves no trace (as for the epoch rule on `main`), so it
   enforces owner decision D1 best-effort. Safety rests on (4) being adopt-only.
4. **Adopt-only revalidation (M2).** When resume evidence is stale (another
   start counted the record since it was written) and the chain is intact,
   fresh identity holds, `compose ps -a` shows no never-started proxy container
   (read on this path whatever the attribution says), and the gate-run cap is
   not reached: write a `gate:target:revalidate` checkpoint ahead
   (fail-closed), run a fresh production gate and verify, and adopt on success
   with one `:resumed` audit entry (reason `target_gate_revalidated`). On
   failure record the result and report `revalidated_gate_failed_<detail>`:
   **never arm, never roll back, never change Docker.** The step name is
   permanently non-authorizing; no later start may treat it as fresh.

## Invariants (in addition to ADR-0062's)

- **AS-1 Authority scoping.** In the startup reconcile, a Docker-mutating plan
  is derived from an operation's evidence only while no start since it could
  have handed the record off. AGT-010 runtime recovery, separately authorized
  by owner policy and its own fresh samples, may still act on any kept record,
  as it does on `main`.
- **AS-2 Non-laundering.** Evidence written on stale authority never becomes
  authorizing, whatever its epoch.
- **AS-3 Monotone loss.** Losing any new field (older agent, failed write,
  downgrade) yields a decision at least as conservative. Hence no new fence.
- **AS-4 Credit requires proof.** The open marker names the last attempt
  begun + readable Docker after the settle window + proxy container and fixed
  tag at the recorded basis (other Compose services are not part of the
  proof; the credit cap bounds that).

Every fresh-evidence verdict of `main`'s `resumeGateV2` is unchanged (the
prototype checked it on 336,752,640 inputs; Phase 3b's test walks 7,762,944
inputs over the deduplicated resume-region bases against a semantically
equivalent copy of the Phase 3a decision).

**Retiring is not free.** A kept upgrade record at `restarted` is AGT-010
provenance; retiring it on adoption contracts runtime-recovery coverage. This
is already true on `main` for fresh resumes (#2162). Phase 3 therefore waits for
owner decision D3 (recommended: adoption *transfers* the record's provenance to
`installed.json`, granting nothing new).

## GAPs

| Closed | Mechanism | Retained | Reason |
|---|---|---|---|
| `repeat_rr_stable` | M1+M2 | `rs_refused_after_another_start`, `rs_ckpt_refused_after_override_start` | owner policy D1 (an explicit override in between), not safety necessity |
| `rs_ckpt_refused_after_killed_start` | M1+M2, after D3 | `rs_resumed_gate_killed_exhausts` | killed vs failed-unrecorded gate indistinguishable in one failure domain (D2) |
| `repeat_rollback_exhaust` | M3 | `operator_retag_unarmed` | operator's partial action; who moved the tag is lost |
| | | `rs_refused_target_id_mismatch` | contradictory evidence |
| | | six explicit-`false` rows | operator control |

## Not doing

- No retry-limit increase, no counter reinterpretation (package §5 Option 1,
  counterexamples CE3, CE4, CE7).
- No automatic revert of an ungated target on a timer (Option 3; unauthorized,
  wall clock in the safety argument).
- No adoption by the runtime observer (AGT-007 stays non-mutating).
- No rollback on stale evidence; no completion of an operator's retag; no
  retirement of a contradicted record.
- No new `installed.json` provenance on resumed or revalidated adoption
  (would expand AGT-010): per owner decision D3 only the provenance the
  retired record already carried is transferred.

## Contract changes (each with an amendment record when implemented)

- AGT-900: "acting … after the attempt cap" → effective attempts, absolute bound
  5; "resuming … on a checkpoint … seen by another agent start since it began"
  gains the adopt-only revalidation exception; new forbidden transitions:
  "arming or rolling back on stale gate evidence", "treating a
  `gate:target:revalidate` checkpoint as fresh", "crediting an attempt without
  an open write-ahead and an identical basis after the settle window".
- Reporting (Phase 1): `recovery_required` and kept-record reasons in the main
  application API and a latched alert (new contract or AGT-001 amendment).

## Order of work

Phase 1 (visibility) → Phase 2 (budget) ∥ Phase 3 (chain, then revalidation;
after D3).
Each production PR separate from its four-cell real-Docker qualification.
Details, acceptance criteria and the requalification strategy: package §10–11.

## Review

An independent adversarial review (package §14) found one blocking issue
(F1, retirement removes AGT-010 provenance) and three correctness issues in
the prototype or the claims (F2 chain at the counter cap, F3 lost writes, F4
stale open marker). All four are accepted and reflected above; the prototype
carries the F2 and F4 fixes.

## Owner direction (2026-11-30)

Decisions:

- **D1 yes.** A record a start reported under an explicit `false` (or in
  `off`) stays the operator's: the resume chain breaks there and revalidation
  never adopts it. `rs_refused_after_another_start` and
  `rs_ckpt_refused_after_override_start` stay refusals by product policy.
- **D2 deferred.** No second failure domain for the gate-run cap without
  demonstrated operational need; `rs_resumed_gate_killed_exhausts` stays a
  refusal.
- **D3 yes.** On every adoption that retires an upgrade record carrying AGT-010
  provenance (fresh resume, revalidation, and adopt at `verified`), the
  provenance is transferred to `installed.json`, crash-consistently and
  without expanding recovery authority (below).
- **D4** investigated and designed separately; durable failure evidence must
  never resurrect expired mutation authority.
- **D5 yes.** A supported operator recovery workflow (ack / retry / abort, RBAC,
  audit, explicit authorization) is designed after Phase 1, as its own ADR.
- **D6 yes.** `resume_interrupted_gate` stays the governing control for resume
  and revalidation; an explicit `false` turns off both.

Additional requirements, and what each changes in the design:

1. **Visibility must not depend only on the main application.** The main
   application runs in the very proxy container whose image may be the ungated
   or failed one. Phase 1 therefore has an agent-side channel that works with
   the main application down: a durable `state_dir/recovery_status.json`
   written by every reconcile (atomic, bounded, ids and closed reasons only), a
   periodic journald WARNING while any record is kept, and
   `culvert-maint --recovery-status`, which reads that file with neither the
   agent nor the main application running (exit 0 clear, 2 recovery required,
   1 unknown). The main-application API, GUI and alert are added on top.
2. **Identical observed Docker state is not proof that no side effect
   occurred.** The no-effect credit is a *budget* decision, never a claim about
   history, and never a reason to skip or replay a step (every step still
   re-decides from fresh facts). Its proof obligation is scoped to what the
   agent can observe: the attempt never returned to a live process (attempt
   numbered open marker), Docker was readable after the settle window, and
   *every container of the Compose project* (`compose ps -a`: id, service,
   state) and the fixed tag are exactly at the attempt's recorded basis. That
   proves "no lasting change to agent-managed Docker state", not "nothing
   happened"; a transient effect fully undone (an operator moving the tag back)
   can be credited, bounded by the credit cap. No `compose ps -a` (sudoers file
   without the rule) means no credit.
3. **Never retire before the replacement provenance is durably committed and
   verified.** Retirement of a record that carries AGT-010 provenance, with the
   runtime health store on, is: (0) re-read Docker and require the container
   and the fixed tag on X; (1) write `installed.json` atomically (temp, fsync, rename, directory fsync)
   naming exactly the record's (op id, X, X's validated ref and digest,
   replaced = the record's prior id and ref); (2) read it back and require its
   authority fields (op id, kind, images, reference, digest) equal to that
   content; (3) audit; (4) remove the record. A failure at
   (0), (1) or (2) keeps the record (`provenance_transfer_failed`), so AGT-010 keeps
   its source. A crash anywhere leaves either the record or the committed file
   (or both, which name the same authority). Transfer happens only when the
   record itself satisfies AGT-010's kept-record predicate; a record that was not
   provenance creates none.
4. **Explicitly tested:** failed persistence (unwritable journal, unwritable
   `installed.json`, unwritable status file), interrupted provenance transfer
   (a kill between each step above), downgrade compatibility (records and files
   read by the `8bc65dd` agent), operator intervention between starts, and
   delayed Docker effects (a kill inside the reconcile's own `compose up`, held
   at the Docker API).
5. **Full four-cell real-Docker qualification** of the combined implementation
   (root/sudoers × containerd/classic), with every negative control and repeated
   crash-boundary trials.
6. **Operator-controlled refusals are supported product behaviour.** The
   qualification reports them as `REFUSAL` rows with an explicit expectation,
   not as engineering debt. The harness keeps the owner-strict check visible for
   rows whose refusal is not operator-controlled.

Implementation order (separate PRs): Phase 1 agent visibility; Phase 1
main-application visibility; Phase 2 progress-aware budget; Phase 3a provenance
transfer (D3, also fixes the existing `main` contraction for fresh resumes);
Phase 3b resume chain and revalidation; one four-cell qualification PR for the
combined implementation; D4 and D5 design documents.

## Owner decisions requested (superseded by the direction above)

D1 hand-off under explicit `false` stays operator-owned (recommended: yes);
D2 second failure domain for the gate-run cap (recommended: not now);
D3 adoption transfers AGT-010 provenance to `installed.json` (prerequisite of
Phase 3; recommended: yes, as a transfer, also for fresh resumes);
D4 durable failed gate result as rollback authority (separate decision);
D5 operator `ack|retry|abort` endpoint (design after Phase 1);
D6 revalidation governed by `resume_interrupted_gate` (recommended: yes).
