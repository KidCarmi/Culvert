# ADR-0063 D4: durable gate-failure evidence as rollback authority

- Status: **design for review**, no production change (owner direction
  2026-11-30: "Investigate and design separately. Durable failure evidence
  must not resurrect expired mutation authority.").
- Context: [ADR-0063](../../adr/0063-authority-scoped-recovery-evidence.md)
  (KidCarmi/Culvert#2185), invariant AS-1 (authority scoping) and AS-2
  (non-laundering).

## Question

The agent writes a durable `gate:target` result `failed:<detail>` when an
upgrade's (or standalone image rollback's) target fails its health gate. Today
only the separate `rollback_armed` marker authorizes the startup reconcile to
finish the rollback. Can the failure result itself authorize it when the marker
is missing, and under what conditions does that authority expire?

## Facts in code (main e0677b0)

The inline rollback's write order (`handlers_upgrade_apply.go`,
`inline_rollback.go guardInlineRollback`, `gate_checkpoint.go endGateBestEffort`):

1. gate fails → `endGateBestEffort(gate:target, failed:<detail>)`, best-effort,
   "attempted before the rollback moves anything";
2. `rollback_pull`;
3. `armRollbackInJournal` (`rollback_armed`), best-effort, immediately before
   `rollback_restart` moves the tag;
4. tag → prior, `compose up`, `gate:prior`.

So a durable failure result without `rollback_armed` exists in exactly these
Docker states (T = failed target, P = prior):

| Case | How | Docker | Decided today |
|---|---|---|---|
| F1 | died between 1 and 3 (in the pull), or 3 failed and died before the tag | T/T | `target_live_ungated` (resume refuses: `Result != ""`) |
| F2 | 3 failed, tag moved, died before `up` | tag P, container T | `tag_on_prior_rollback_unproven` |
| F3 | 3 failed, tag and `up` done, died in `gate:prior` | P/P | `already_on_prior` → retired on a fresh ready probe |

F3 is already handled. F1 is the important case: **an image the agent itself
proved unhealthy keeps serving**, reported only as "ungated".

## Analysis

What the result proves: the agent ran the production gate on `image_id` and it
failed; under the operation's own contract the next step is the rollback. The
`rollback_armed` marker adds only "the rollback was about to move the tag". For
deciding *whether* to roll back, the failure result is the stronger fact.

What it does not prove: that the authority to act on it is still current.
The same staleness argument as ADR-0063's (AS-1) applies: a start that counted
the record since the failure may have reported it (`target_live_ungated`), and
an operator may have decided off-Docker to keep the target (for example a
known-degraded image preferred over a prior with a security defect). Rolling
back then would contradict the operator. So:

**D4-1. Freshness.** The result authorizes the rollback only while no start
has counted the record since the failed run began: `checkpoint.epoch ==
interrupted_seen - 1` at the deciding start (the epoch rule resume already
uses). A stale failure result authorizes nothing; it is reported, with the
known-unhealthy fact, not as "ungated".

**D4-2. Identity.** Only when the container and the fixed tag both run the
checkpoint's `image_id` (T/T on the failed image, F1), the record's references
validate, and the recorded prior is local and identical (`priorRestorable`).
The plan is the existing `finish_rollback_retag` on the same executor, budget and
rechecks. No new step, no new Docker command.

**D4-3. No laundering (AS-2).** The authority derives from the failure result
only. It is never derived from a checkpoint a revalidation wrote
(`gate:target:revalidate`, whose failure is report-only by design), never from a
resumed gate whose own `failed` write was lost, and never re-stamped: the
deciding start writes `rollback_armed` fail-closed before its first Docker
change, as `resumeFailed` already does. If that write fails, nothing changes in
Docker.

**D4-4. F2 stays a boundary (recommended).** With the tag on the prior and the
container on the target, nothing proves the agent moved the tag: an operator may
have retagged after the death. Although the failure result would authorize the
same rollback the operator's retag suggests, finishing it means completing a
change the agent cannot attribute to itself, which ADR-0062 rules out ("a hand
retag is evidence of state, never authorization"). Owner choice if desired:
allow F2 under D4-1 freshness, on the argument that the authority comes from
the agent's own fresh decision, not from the retag. Not recommended without a
real-Docker study of operator retag timing.

**D4-6. The operation must have authorized the rollback.** A failure result
proves the target failed; it does not prove the operation was allowed to roll
back. An upgrade submitted with `rollback_on_failure: false` writes the same
`gate:target / failed:*` result, and `rollbackDecision` (inline_rollback.go)
deliberately skips the rollback. The journal record does not carry that option
today, so freshness and identity cannot tell the two apart (found by review of
this document). Therefore:

- the forward upgrade records `rollback_on_failure` in its record, fail-closed,
  in the same write as its other pre-barrier fields (an additive key);
- D4-1's authority exists only when the record says `true`. `false` is the
  caller's explicit hand-off: reported `recovery_required / target_failed_gate`,
  Docker unchanged (D1 applies to the request option as to the config switch);
- a record without the key (written by an agent that predates it, or a lost
  field) carries no authority: reported the same way. Absence never reads as
  consent.

**D4-5. Runtime recovery is unchanged.** AGT-010 keeps its own provenance and
admission. A failure result is not provenance and does not widen runtime
recovery.

## Counterexamples considered

| # | Shortcut | Counterexample | Rule that blocks it |
|---|---|---|---|
| C1 | Treat any failure result as armed | start S1 reports `target_live_ungated`; operator keeps the degraded target on purpose; S2 rolls back | D4-1 |
| C2 | Use the result after a revalidation wrote a newer checkpoint | a revalidation's failure is stale-authority evidence by construction | D4-3 |
| C3 | Use a failure result whose `image_id` differs from what runs | the operator replaced the image after the failure | D4-2 |
| C4 | Act without writing `rollback_armed` first | a crash mid-plan leaves a record a later start cannot tell from an un-decided one | D4-3 |
| C5 | Finish F2 | an operator retag after the death is indistinguishable | D4-4 |
| C6 | Roll back on any fresh failure result | the upgrade was submitted with `rollback_on_failure: false`; the agent died after the result write, before terminal bookkeeping; the next start would roll back against the caller's explicit choice | D4-6 |

## Proposed change (not implemented)

- Decision: in `decideByIdentityV2`'s T/T branch, an unarmed record whose
  checkpoint is `gate:target`, `failed:*`, on the target id, with fresh epoch,
  and whose record says `rollback_on_failure: true`, decides `finish_rollback_retag / target_failed_gate_unarmed`; stale →
  `recovery_required / target_failed_gate` (known unhealthy, distinct from
  `target_live_ungated`); `rollback_on_failure` false or absent → the same
  report.
- Journal: an additive `rollback_on_failure` key written by the forward
  upgrade before the barrier. An older agent ignores it (it never acts on a
  failure result), so downgrade is unaffected.
- Executor: write `rollback_armed` fail-closed before the plan, then the
  unchanged plan.
- Contract: AGT-900 amendment ("finishing a rollback the journal does not prove
  armed" gains the fresh-failure exception; new forbidden transitions for stale
  failure evidence, for F2, and for acting on a failure result of an upgrade
  that opted out of rollback or did not record the choice).
- Model: properties "a stale failure result never moves Docker" and "an
  opted-out or unrecorded rollback choice never moves Docker", each with a
  mutant.
- Real Docker: rows for F1 fresh (rolled back), F1 stale (reported as known
  unhealthy, Docker unchanged), F2 (unchanged), the arm-write failure, F1
  fresh with `rollback_on_failure: false` (reported, Docker unchanged), and F1
  fresh on a record without the key (reported, Docker unchanged).

## Value and recommendation

No current qualification GAP row is in F1, so D4 closes no row. Its value is
operational: today an image the agent proved unhealthy can keep serving after an
arm write was lost or a death during the prior's pull. Recommended as a small
follow-up after Phase 3, limited to F1 with fresh evidence; F2 stays a boundary.
