# ADR-0067: Operator recovery workflow for kept maintenance records

- Status: **Proposed** (2026-11-30). Design only; nothing here is implemented.
- Owner direction (ADR-0063 decision D5, 2026-11-30): "Design a supported
  operator recovery workflow following Phase 1, including ack/retry/abort,
  RBAC, auditing and explicit authorization semantics."
- Builds on: [ADR-0063](0063-authority-scoped-recovery-evidence.md)
  (KidCarmi/Culvert#2185; Phase 1 visibility #2186/#2188), ADR-0062, contracts
  AGT-900, AGT-010, AGT-011. Follows the secure write-path pattern of
  `docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md` and the Management
  Surface Contract of ADR-0066 (both KidCarmi/Culvert#2182/#2183, open).
- Numbering: 0064 (#2171) and 0066 (#2182) are claimed by open PRs; 0065 is on
  main.

## Question

ADR-0063 keeps eleven refusals by design: an override-`false` hand-off (D1),
the gate-run cap (B2), an operator retag (C1), a record that contradicts Docker
(C2), and the explicit `false` itself. Each leaves a record that only an
operator can resolve, and today the only tools are SSH, raw `docker`, and
waiting for a later successful operation. What supported actions should an
operator have, and what authority does each carry?

## Principles

1. **An operator action is a new authorization, scoped to one record, one
   action and one revision.** It never revives the record's original authority
   and never widens what evidence must show: identity checks, settle window,
   rechecks before each Docker change, gates and verification all still apply.
2. **Durable before effective.** The authorization is written fail-closed into
   the record before anything acts on it, and consumed durably exactly once
   (the command-intent discipline of ADR-0062 rule 2): a crash never replays it,
   and a start that did not see it cannot act on it.
3. **Explicit configuration still wins.** `resume_interrupted_gate = false` and
   `reconcile_on_startup = "off"` stop the agent from acting *by itself*; an
   operator's per-record action is the operator acting, so it is allowed, and
   says so in the audit.
4. **Assume the main application may be compromised.** It runs in the proxy
   container whose image may be the one at fault. Every action is bounded to
   what an operator may legitimately choose, recorded by the agent against the
   verified peer UID, and visible without the main application (AGT-011).

## Actions

| Action | Effect | Docker | Record | Role |
|---|---|---|---|---|
| **ack** | The operator has seen the record. The episode's alert stops repeating, and status shows who acknowledged it and when. | none | kept; `ack {actor, at, revision}` | Operator |
| **retry** | One reconcile attempt now, on fresh facts, with the operator as authority (below). | only what that decision permits | kept until the attempt retires it | Admin |
| **abort** | The operator declares the record resolved outside the agent (for example after a manual rollback). It is retired with an audit entry; nothing in Docker changes. | none | retired | Admin, typed confirmation |

### Retry semantics

A retry writes `operator_authorization {action: retry, actor, at,
record_revision, request_id}` into the record, fail-closed, then runs the
normal startup-reconcile decision for that record under the maintenance lock,
as a `reconcile.operator` operation, with three differences only:

- **Fresh authority.** The authorization counts as fresh evidence for AS-1
  (ADR-0063): a stale gate checkpoint or a broken resume chain no longer limits
  the outcome to adopt-only, so a failed gate may lead to the rollback.
  **The operator, not the old operation, is the authority, and the audit says
  so.**
- **Budget.** One extra effective attempt beyond the cap, and one extra gate run
  beyond the gate-run cap. It is consumed when the attempt's write-ahead is
  durable and never refunded.
- **Never:**
  - adopt without a fresh gate;
  - move the tag to the target;
  - act on a record that contradicts Docker (`recorded_target_id_contradicts_docker`
    needs **abort**);
  - finish a change the agent cannot attribute to itself (C1 stays: retry decides
    `tag_on_prior_rollback_unproven` again);
  - restore under runtime recovery's rules (AGT-010 keeps its own admission).

A retry therefore turns a D1, B2 or Group A refusal into the decision a fresh
start would make, never into a decision no start could make.

### Abort semantics

The abort is deliberately weak in what it does and strong in what it records:

- it retires one record, after its terminal audit entry (ADR-0062 slice 1
  order);
- it changes nothing in Docker;
- it writes no provenance, so it never creates AGT-010 authority.

A record from a newer agent, or one with an open command intent, cannot be
aborted.

## API

Agent, on the Unix socket (peer-UID authenticated, as every agent route):

- `POST /v1/recovery/{op_id}/ack|retry|abort`, body `{expected_revision,
  request_id, claimed_actor, confirm}`.
- `expected_revision` is the record's content digest from `GET /v1/status`. A
  record that changed since answers `409 revision_changed`, so an action never
  lands on a different state than the one the operator saw.
- `request_id` is idempotent through the existing idempotency store.
- `abort` requires `confirm: "<op_id>"`.
- Responses: `202` with the operation id for retry; `200` for ack and abort;
  `404` no such record; `409` lock held or revision changed; `422` an action
  this record does not admit (with the reason); `503` audit or journal not
  writable.

Main application:

- `POST /api/maintenance-agent/recovery/{op_id}/{action}`;
- handler-level `requireRole(w, r, RoleOperator)` for ack and
  `requireRole(w, r, RoleAdmin)` for retry and abort, plus the `uiRoutes`
  entries (Mutating, AuditExpected);
- CSRF as for every mutating route;
- the GUI confirmation shows the record's kind, decision and reason, the
  observed readiness, and what the action will and will not do;
- abort uses typed confirmation of the op id.

## Audit

| Where | Actor | Entry |
|---|---|---|
| Main app | the authenticated human | `maint_agent.recovery.{ack,retry,abort}`, op id, revision, request id, outcome. `auditEvent` only: this is an operational action, not a configuration change, so no `saveConfigVersion` (a recorded exclusion, like CDR hygiene). |
| Agent | `uid=N` (SO_PEERCRED, verified) | `recovery.{ack,retry,abort}` with `claimed_actor` and `"claimed_actor_verified": false`; the retry's own `reconcile.operator` operation and its per-record `:reconciled` or `:resumed` entry carry `authority: operator`. |
| Agent log | — | one line per action, `%q` on every value. Visible on the host without the main application. |

## Threat model: a compromised main application

| Abuse | Bound |
|---|---|
| Hide a failed upgrade (abort) | Docker is unchanged and the agent records the abort against the peer UID. AGT-011's file and log show it, and `--recovery-status` reports it until an operator checks. A host that does not accept this sets `recovery_abort = "host_only"`, which refuses abort over the socket and leaves it to `culvert-maint --abort <op_id>` run on the host. |
| Force a rollback (retry) | Only what a fresh start would decide, with every gate and recheck. At worst the agent restores the prior image that last passed its gate, the same bound as an operator's legitimate choice. |
| Silence alerts (ack) | The ack is per record and per revision. A record that changes re-pages, and AGT-011's channels are not silenced. |
| Replay | `expected_revision` plus `request_id`, and the authorization is consumed durably once. |

## Phasing

1. **Agent actions and status**, including contract AGT-013, the authorization
   field and its consumption, and unit and model properties: "an authorization
   is used at most once" and "a retry never decides what no fresh start could".
2. **Main-application routes, RBAC, audit, GUI, OpenAPI** (GUI and API parity).
3. **Real-Docker qualification:** retry after D1, B2 and stale evidence; abort;
   a crash between the authorization write and its consumption; a compromised
   proxy's replay; a revision race.

## Not doing

- No bulk actions.
- No action that edits a record's content.
- No "force adopt" without a gate.
- No retry of a contradicted record.
- No action from the main application when the agent is unreachable: every
  action is the agent's.
