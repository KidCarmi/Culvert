# ADR-0063: Authority-scoped recovery evidence for the maintenance agent

- Status: **Proposed** (2026-11-30). Architecture only; no production change
  may land before this ADR is accepted. Analysis, alternatives, coverage and
  prototype evidence: [architecture package](../design/adr-0063/README.md).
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

Every fresh-evidence verdict of `main`'s `resumeGateV2` is unchanged (checked
exhaustively on 336,752,640 inputs against an embedded copy of it).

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
- No `installed.json` on resumed or revalidated adoption (would expand
  AGT-010; owner decision D3).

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

## Owner decisions requested

D1 hand-off under explicit `false` stays operator-owned (recommended: yes);
D2 second failure domain for the gate-run cap (recommended: not now);
D3 adoption transfers AGT-010 provenance to `installed.json` (prerequisite of
Phase 3; recommended: yes, as a transfer, also for fresh resumes);
D4 durable failed gate result as rollback authority (separate decision);
D5 operator `ack|retry|abort` endpoint (design after Phase 1);
D6 revalidation governed by `resume_interrupted_gate` (recommended: yes).
