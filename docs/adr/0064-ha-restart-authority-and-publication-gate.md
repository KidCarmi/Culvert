# ADR-0064: HA restart authority (legacy) and the publication safety gate

- **Status:** Part C (legacy restart authority): **implemented**. Part D (the publication safety gate):
  **deferred** to a later PR behind the store-durability workstream; its design record is kept on
  draft PR #2146 and is not part of this change.
- **Builds on:** ADR-0004 (legacy HA), ADR-0005 (fencing lease; its commit semantics are NOT changed
  here), ADR-0065 (node lifecycle and the early listener), contract `CLU-004`.
- **Owner decision (C, verbatim, abridged):** "In legacy mode, a restarting leader must revalidate its
  authority before resuming leadership-dependent operations. Peer reachability alone must not be treated
  as proof of exclusive leadership. … If exclusive authority cannot be established in legacy mode, fail
  closed for leadership-dependent operations while preserving independent services wherever safe."
- **Owner decision (split, 2026-11-29):** durability comes before the gate. A review of the part D
  design found that it depends on store durability the code does not have (several configuration slices
  drop a failed save or live in memory only, and a standby does not persist the bundle it applied), so
  "content this node holds" cannot be established after a restart. Part C and the fixes that do not
  depend on the gate ship first.

## Two concepts

| Concept | Lease mode | Legacy mode |
|---|---|---|
| **LeadershipHeld** | the etcd lease (ADR-0005, unchanged) | restart revalidation (part C) |
| **PublishAuthorized** | the lease: a leader role without it distributes nothing (below); part D later | authorized; part D later |

`haLeadershipHeld()` and `haPublishAuthorized() (ok, reason)` (`ha_authority.go`) are the two predicates
the node-lifecycle surface reads. `haLeadershipHeld` now has its real answer: no HA role while the
persisted intent is undecided or a legacy restart is revalidating; otherwise the leader role and, in
lease mode, the fence. A promotion's own activation publish is the one publish made without it
(`haPromotionCommitting`, raised only around the activation; ADR-0005 requires that commit before the
role is taken).

**A leader role without the lease distributes nothing.** In lease mode a restarted leader whose resume
the lease denied, with no standby to join, keeps the leader role read-only (ADR-0005 S2).
`haLeadershipHeld` refuses that node's publishes; `haPublishAuthorized` (through
`haDistributionRefused`) refuses the other half — serving the snapshot it still holds. `GetConfig`,
`GetConfigDelta` and `HASync` answer `Unavailable` marked `CULVERT_PUBLISH_NOT_AUTHORIZED`; data planes
keep their last applied configuration, as on any failed poll; admin changes to distributed
configuration and a SIGHUP reload are refused by the same predicate. A standby classifies the answer as
a live leader holding, bounded by the starting grace so that a node which only ever refuses cannot
block a legacy failover for ever. The lease stays the authority: once the node holds it, it serves
again. The publication safety gate (part D) is to answer through the same predicate later.

## Part C — legacy restart revalidation

**Before.** `resumeLeadershipAttempt` read `role=leader` from `ha_config.json` and resumed. If the
standby had promoted while the node was down, both led.

**What can prove exclusive authority without a lease.** A standby that has not promoted runs no Control
Plane listener, so the restarted leader cannot ask it anything; an unanswered dial is equally a healthy
standby, a dead peer or a partition and proves nothing. The evidence that exists
(`legacyRestartAuthority`, `ha_legacy_authority.go`):

1. **No standby has ever synced from this leadership** — the durable `standby_synced` record is absent
   and no standby address is recorded. No other node holds this cluster's state or CA, and CLU-004
   forbids automatic promotion of a node that never synced. → authority established.
2. **The peer polls us.** A standby only calls `HASync` while it is a standby; a node that promoted
   stops. An authenticated `HASync` from the peer, received after this restart and at most
   `haStandbyPollFreshness` (30 s) old, is the peer's own statement that it is a standby. The request
   carries `role` and `term` (additive; a poll from an older build that states no role counts, a probe
   that states `revalidating` does not). → authority established.
3. **The peer leads.** The restarted node probes the configured peer with `HASync`. An answer as leader
   of **any** term means the peer promoted (its term may have been reseeded, so a lower term proves
   nothing either way). → the node joins it as standby automatically, with no operator act.
4. **An operator asserts it.** `POST /api/cluster/ha/promote` on a revalidating node resumes
   leadership, audited, with a warning in the response and the audit entry: nothing can show that the
   standby did not promote.
5. **None of these.** → authority NOT established. The node stays in the HA-gated state `ha_intent.go`
   defines: no HA role, leader-gated RPCs refused, CA issuance refused, `/healthz` 503, HA status
   `authority: revalidating` with a reason and an action. The attempt is retried with the existing
   capped backoff and paged once per episode (`ha_resume_unfenced`).

**The poll is answered at once; the resume runs in the background.** The poll that establishes
authority is answered `CULVERT_NODE_STARTING` immediately and the resume is started asynchronously
(`haResumeAsync`, serialized by `resumeAttemptMu`); the next poll is served. A standby counts a starting
answer as an answer (ADR-0065), so a slow resume never costs it a failed round. A leader that stays
"starting" is alive only for `haStartingGrace` (half the freshness window): after that the rounds count
again, the standby may fail over, and the late leader finds its peer leading and joins it (rule 3).

**Independent services stay available.** The proxy keeps enforcing its last configuration; admin reads,
authentication, diagnostics, support and the HA endpoints (where the recovery actions are) are never
refused.

**Distributed-configuration write hold** (`ha_write_gate.go`). While revalidating, mutations of the
domains a leader distributes (policy, security, settings, PAC, CDR, MCP, cluster, release) are refused
with 503 `ha_write_hold` and the reason. Identity-provider **profile** mutations are gated by HTTP
method (POST, PUT, PATCH, DELETE): their router is registered for every method under one entry, their
handlers publish, and their reads, the IdP login flows, discovery and connection tests stay open. A
SIGHUP configuration reload consults the same predicate (`haWriteHold`) and is refused with a log line.

**The `standby_synced` record** (rule 1 depends on it).

- It is written to `ha_config.json` **before the first bundle is answered**. The check and the save are
  one critical section (`standbySyncedMu`), and the in-memory flag is set only after the save, so an
  overlapping second `HASync` waits and no bundle leaves while the record is not on disk.
- It has its own outcome, separate from `standby_addr`: a standby that advertises no address still
  counts, and a failed address save never refuses a bundle (it is retried on the next sync).
- It is **scoped to the leadership it was recorded under** — the same HA token and term, as leader.
  Inside that scope no writer clears it; a promotion (new term), a fresh enable (new token) and the
  standby role inherit nothing.
- **Every writer of `ha_config.json` is serialized** (`haConfigWriteMu`). A writer that snapshots its
  state under the HA lock and writes after releasing it carries the role-transition generation it saw,
  and its write is dropped when a transition happened in between. A resume re-persists what it loaded
  **before** the leader role is visible; written after, that save overwrote the record made by the
  first sync the exposed leader served.
- A leader that cannot write it serves no bundle and answers `Unavailable` marked
  `CULVERT_LEADER_REFUSED`. A standby classifies that as an answered round, not bounded by the starting
  grace (the fault can outlast it and the leader is alive throughout), so a disk fault on a healthy
  leader does not promote its standby. A rejected HA token (`PermissionDenied`) is classified the same
  way: only a serving leader evaluates the token.

**Restart revalidation does not apply in lease mode.** The lease is the authority; none of the above applies to a resume that has
a lease provider.

**Residuals, stated.** A standby whose polls are all lost in transit while the leader hears them is
ADR-0004's asymmetric-partition case; only a fence closes it. Restoring an older `ha_config.json` loses
`standby_synced`, and the next restart then resumes by rule 1. An operator assertion is trusted.

## Part D — publication safety gate (deferred)

A promoted node can hand a data plane older configuration at a higher version. The gate that prevents
it was implemented and reviewed on #2146 and then redesigned as an allowlist over lineage and ancestry
records; that design is recorded there. It is deferred because it has to rest on durable stores, which
is a separate workstream. Nothing of it is in this change: no gate state, no evidence, no preserved
snapshots, no version jump on promotion, no release endpoint, and no change to what `GetConfig`,
`GetConfigDelta` or the heartbeat do.

## Compatibility

A legacy HA leader that restarts while its standby is down or partitioned no longer leads until the
standby polls it again (automatic) or an operator promotes it. The `role` and `term` fields of the
`HASync` request and `standby_synced` in `ha_config.json` are additive. An older standby is recognised
by its poll; an older standby that receives `CULVERT_LEADER_REFUSED` counts it as a failed round, as it
did the unmarked refusal before.
