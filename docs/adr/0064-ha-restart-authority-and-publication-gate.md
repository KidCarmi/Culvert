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
configuration (and the distributed part of a SIGHUP reload) are refused by the same predicate. A standby classifies the answer as
a live leader holding, bounded by the starting grace so that a node which only ever refuses cannot
block a legacy failover for ever. The lease stays the authority: once the node holds it, it serves
again. The publication safety gate (part D) is to answer through the same predicate later.

## Part C — legacy restart revalidation

**Before.** `resumeLeadershipAttempt` read `role=leader` from `ha_config.json` and resumed. If the
standby had promoted while the node was down, both led.

**Fail closed (owner decision).** Without a lease nothing outside the two nodes arbitrates, so a
restarting legacy leader **never resumes leadership by itself on time-based evidence**. An earlier round
let it re-decide on its own after a stalled step and accepted a standby's poll at any time; review then
found windows in which such a decision could take effect after the standby had promoted. Those
self-healing parts are removed. The node stays revalidating — answering polls "starting"/"proving",
holding distributed-configuration writes, distributing nothing — until one of the rules below resolves
it.

**What can prove exclusive authority without a lease.** A standby that has not promoted runs no Control
Plane listener, so the restarted leader cannot ask it anything; an unanswered dial is equally a healthy
standby, a dead peer or a partition and proves nothing. The evidence that exists
(`legacyDecide`, `ha_legacy_authority.go`):

1. **No standby has ever synced from this leadership** — the durable `standby_synced` record is absent
   and no standby address is recorded. No other node holds this cluster's state or CA, and CLU-004
   forbids automatic promotion of a node that never synced. → authority established.
2. **The peer polls us — early in the revalidation only.** *(To be replaced by the standby promise —
   see "Rule 2 redesign" below; this item describes the current code.)* A standby only calls `HASync` while it is a
   standby; a node that promoted stops. An authenticated `HASync` from the peer, at most
   `haStandbyPollFreshness` (30 s) old, is the peer's own statement that it is a standby — but it
   counts only inside **`haPollWindow` = 2 min** of this revalidation's first "proving" answer, and a
   decision resting on it must take effect within **`haPollCommitDeadline` = 3 min** of that answer.
   Later polls are not evidence, are answered with the plain starting status and start nothing; only
   rules 3 and 4 can then resolve the state. The request carries `role` and `term` (additive; a poll
   from an older build that states no role counts, a probe that states `revalidating` does not). →
   authority established.
   - *Why 2 min.* The standby restarts its starting grace (`haStartingGrace`, 5 min) once, at the first
     proving answer it receives, which is not before this node sent it; it cannot promote before
     `firstProving + 5 min` plus the three failed rounds it then counts (~15 s). A decision on a poll
     takes effect at the latest at `firstProving + window + freshness (30 s) + 30 s` for the resume's own
     steps = 3 min, leaving 2 min of margin. The window is still 24 sync intervals long, so a healthy
     standby that is up polls many times inside it. The window opens on the first poll, so a standby
     that was down from the start opens it when it returns. It matters only for a standby that polled
     and then left (or whose polls were answered while this node could not resume): its later polls are
     not evidence; if it has auto-failover it promotes after its grace and this node joins it (rule 3).
   - *A standby without automatic failover is accepted at any time.* Its poll states `auto_failover`
     (additive; a poll without it, from an older build, counts as auto-failover on — fail closed). A
     standby that states `false` cannot promote by itself, so its poll needs no window and its decision
     no deadline; a leader fault longer than the window then does not need an operator. Only an
     operator could promote it meanwhile, which is the operator's act.
   - *The window survives a restart of this node.* The standby restarts its grace once per unbroken
     run of starting answers, and rounds this node does not answer while it restarts do not end that
     run. So a second incarnation must not open a fresh window: the start is persisted
     (`ha_revalidation_start.json`, next to `ha_config.json`, scoped to the HA token's fingerprint and
     the term) **before** the first proving answer is sent, reused by a later incarnation of the same
     revalidation, and removed when the revalidation resolves (a resume, a join, a persisted role that
     is not leader). If it cannot be written the poll counts for nothing and is answered "starting"
     (fail closed). Wall-clock steps across a restart are a stated residual.
   - *An older-build standby* (its poll states no role) does not know the proving marker and never
     restarts its grace: it runs from the first "starting" answer this node's early listener gave it.
     Its window is measured from the earlier of this process's start and the start of the process
     that opened the window — no later than that first answer. A previous incarnation that answered
     only "starting" and never opened a window is not remembered (residual).
3. **The peer leads.** The restarted node probes the configured peer with `HASync`, stating the role
   `leader-revalidating`. A leader of this build answers that probe with its term alone — no state
   bundle, and the prober is not recorded as a standby; an older build answers with its whole bundle,
   so the probe has its **own** deadline: `scaledConfigDeadline` of the size of this node's own
   published snapshot (15 s base plus the size at a 512 KiB/s floor, capped at 300 s) — the best size
   estimate a restarted node has, since the data-plane size history the client's `callDeadline` scales
   from is empty on a restarted leader. It bypasses `callDeadline`. An answer as leader of **any** term means the peer promoted (its term may have been reseeded, so
   a lower term proves nothing either way). → the node joins it as standby automatically, with no
   operator act.
   - *An answer without a leader reply is not absence.* A standby that has not promoted runs no
     listener, so a peer whose Control Plane listener answers — `CULVERT_NODE_STARTING`,
     `CULVERT_LEADER_REFUSED`, `CULVERT_PUBLISH_NOT_AUTHORIZED`, `PermissionDenied`, anything a standby
     classifies as a live leader (`haLeaderAnswerOf`) — or that runs out of deadline or frame on an
     established connection, is **not gone** (`haPeerProbe.alive`). Only a peer that does not answer
     at all is.
4. **An operator asserts it.** `POST /api/cluster/ha/promote` on a revalidating node (the legacy HA
   panel offers it in the authority banner, behind the same confirmation as a manual promotion).
   - *The peer is still asked first.* An assertion says "the standby is gone"; a peer that answers is
     the proof that it is not. Rule 3 therefore runs before the assertion is applied: if the peer
     answers as leader of any term, the node joins it as standby and the request is refused with 409
     naming the peer and its term (audited). Joining rather than only refusing: it is what that
     evidence does without an operator, and a node left gated beside a peer it knows is leading serves
     nobody. If the peer answers **without** a leader reply (starting, refusing, slow), the request is
     refused with 409 asking for a retry once the peer has settled, and the node stays gated. The
     assertion applies only when the peer does not answer at all. A fresh standby poll beats the
     assertion: the node resumes on rule 2, keeping its term and its standby, and the response says the
     assertion was not applied.
   - *It starts a new leadership scope.* `standby_addr` and `standby_synced` are cleared and the term
     moves by **two**, and that config is persisted before the resume, under the role-transition
     generation the attempt started from (`saveConfigIfCurrent`: a fresh enable, which the API accepts
     during revalidation, that lands while the peer is probed is not overwritten). Without the new
     scope the resume restored both records under the same token and term, rule 1 never applied again,
     and a permanently gone standby meant an operator on every restart — the exception had become the
     routine. Now the next restart resumes by rule 1, until a standby syncs again and is recorded in the
     new scope.
   - *Why two.* A legacy standby seeded from term T promotes to exactly T+1 and can promote only once
     while this node is down. T+2 is strictly distinct from any term the peer can hold, so two leaders
     after a wrong assertion never report the same term on `/healthz` — the signal monitors use to see a
     split brain.
   - *The former standby stays a probe target.* Its address is kept as `former_standby_addr`, which
     later restarts still ask but which never counts as a standby that synced. A wrong assertion
     therefore heals: the peer that did promote is found leading on a later attempt and joined. A
     former standby that answers without leading makes the restart wait for it to settle — under the
     same rule as an assertion (below). A standby that
     returns as a standby polls, is served and is recorded, and the probe target is dropped.
   - *One rule for a peer that answers without leading, a rejected token included.* Rule 1 (a former
     standby) and the assertion treat every such answer the same: the peer is not gone. That includes
     `PermissionDenied`: a control plane that rejects this cluster's HA token was re-enabled under
     another token or runs with HA off, and either way it still serves data planes from that address,
     so resuming beside it is two control planes leading one fleet. Whether such a peer ever "settles"
     is outside this node's view, so the refusal (409, and the gated state's reason) names the exit that
     does not depend on it: **redeploy this node as a standby of the node that leads** (`--ha-join`).
     Taking HA off this node is safe only once that peer no longer serves this fleet: a node without
     `ha_config.json` comes up as a plain, ungated control plane, and beside a peer that still serves
     the fleet that is two control planes in front of it.
   - *It is spent.* The assertion is consumed by the attempt that reads it, whatever that attempt does:
     a resume that fails after the scope save does not move the term again on its retries.
   - It is audited with what it did and a warning in the response and the audit entry: nothing can
     show that an unreachable standby did not promote.
5. **None of these.** → authority NOT established. The node stays in the HA-gated state `ha_intent.go`
   defines: no HA role, leader-gated RPCs refused, CA issuance refused, `/healthz` 503, HA status
   `authority: revalidating` with a reason and an action. The attempt is retried with the existing
   capped backoff and paged once per episode (`ha_resume_unfenced`).

**The poll is answered at once; the resume runs in the background.** A poll inside the window is
answered immediately and the resume is started asynchronously (`haResumeAsync`, serialized
by `resumeAttemptMu`); the next poll is served. Polls that arrive while an attempt is already queued
coalesce onto it, so a hung resume does not pile up one goroutine per poll. The answer is the
`CULVERT_NODE_STARTING` status with an added marker, `CULVERT_LEADER_PROVING`, sent only while no attempt
a poll started has ended without a decision; after such a failure the leader answers the plain starting
status. **The proving answer is bounded.** A standby that knows the marker restarts its starting grace
once, at the first proving answer of a run: the leader heard it and is resuming because of it, so a long
boot that used the grace up must not let this very poll promote the standby — but a resume that then
keeps failing (a read-only disk) or hangs is bounded like any start-up, because a leader that serves no
data plane must not block failover for ever (the reason the grace exists). After the poll window every
poll gets the plain starting answer, so a node stuck past the window never extends the standby's grace:
the standby's single restart happened at the first proving answer, inside the window. A standby build
that does not know the marker reads "starting", as before. After `haStartingGrace` (half the freshness window) the
rounds count again, the standby may fail over, and the late leader finds its peer leading and joins it
(rule 3).

**The hold is armed at boot.** A readable persisted legacy leader arms the distributed-configuration
write hold (`haIntentGateState.bootHold`) in `startControlPlaneWithHAResume`, **before** the Control
Plane listener — and, when its first bind fails, the admin API — can take a request; the decision runs
only on the first observed bind. Without it, writes acknowledged during a delayed bind would be
overwritten when the decision joins a promoted peer. The boot hold gates the admin write gate and the
SIGHUP split only (the activation's initial publish of this node's own stores still commits); it is
disarmed when the decision resolves (`clearIntentUnknown`) or a role is taken.

**Independent services stay available.** The proxy keeps enforcing its last configuration; admin reads,
authentication, diagnostics, support and the HA endpoints (where the recovery actions are) are never
refused.

**Distributed-configuration write hold** (`ha_write_gate.go`, `ha_write_classes.go`). While
revalidating, mutations of routes classified **distributed** are refused with 503 `ha_write_hold` and the
reason. The class is per route, not per panel domain, because a domain mixes both: a route is
distributed when the state it writes is a `ConfigSnapshot` field or an `HAStateBundle` field (the
cluster store — tokens, revocations, labels, drain — and the cluster CA), and **node-local** otherwise —
this node's upstream proxy pool, log level, syslog, logger, metrics token, admin-UI allowlist, alert
webhooks, OCSP, YARA, scanner settings, certificate upload, the leaf-certificate cache, the CDR
instances file, release dispatch, and evaluation-only routes (simulations, validations, test sends).
Node-local routes stay writable: they are independent services. Tests cross-check the table: every
mutating route of the candidate domains is classified, every named field exists, every `ConfigSnapshot`
field is written by some distributed route (or is recorded as not route-written), and no node-local
handler **reaches** a publisher through any chain of calls (a name-based call graph of the package, so
an over-approximation: `/api/cluster/mode` is distributed because the control-plane activation it
starts publishes the snapshot; the HA recovery routes are the recorded exception, never held). An unclassified route of a candidate domain is held (fail closed).
Identity-provider **profile** mutations are gated by HTTP method (POST, PUT, PATCH, DELETE): their
router is registered for every method under one entry, their handlers publish, and their reads, the IdP
login flows, discovery and connection tests stay open.

An **HA standby is not held.** An earlier round refused every gated-domain mutation on a standby; that
blocked the standby's own settings (its log level while debugging a sync, its upstream proxy, its alert
webhooks), which no sync overwrites, and it was not an owner requirement. A standby accepts admin writes
as before this change.

A SIGHUP reload consults the predicate for its **distributed part only**, the same line the per-route
classes draw (blocklist, policy file,
default action, rate limit, IP filter, rewrite rules). Node-local settings — this node's upstream proxy
pool — are an independent service and are still applied; the log says which part was skipped and why.

**A publish refused for want of leadership is not a rejected snapshot.** With `haLeadershipHeld` real,
a standby, a revalidating node and a lease-mode leader in the moment before it self-fences have their
publishes refused. That refusal has its own wording and does not go through `rejectPublish`: it does
not page `config_snapshot_rejected` ("reduce the oversized collection"), since nothing is wrong with
the configuration. It stays visible as the last publish error on the status surface (an existing
contract test requires that), in its own words, until the next publish commits.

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
  **before** the leader role is visible (written after, that save overwrote the record made by the
  first sync the exposed leader served), **under the generation it started from**: an HA transition
  that claimed the node during the lease commit window has persisted its own config, and the resume's
  copy — the old token and peer — must not replace it. A stale or failed save aborts the resume; the
  error is never ignored.
- A leader that cannot write it serves no bundle and answers `Unavailable` marked
  `CULVERT_LEADER_REFUSED`. A standby classifies that as an answered round, not bounded by the starting
  grace (the fault can outlast it and the leader is alive throughout), so a disk fault on a healthy
  leader does not promote its standby. A rejected HA token (`PermissionDenied`) is classified the same
  way: only a serving leader evaluates the token.

**The commit rule** (`ha_leadership_commit.go`). A leadership decision is taken on evidence and then
committed, and between the two time passes (a probe on a slow link, a stalled disk, a lease
acquisition) while the world moves (an admin enables HA afresh, the standby promotes). One rule replaces
the per-race patches: **every step that commits a leadership decision re-checks it atomically with its
effect**, through one helper, `commitLeadershipDecision`, under the attempt's starting role-transition
generation:

- the generation is the one the attempt began with. Every HA role change goes through
  `setTopologyLocked`, which bumps it, so an unchanged generation also proves that no role was claimed;
- a state commit runs under `HAState.mu` and also requires no role held and no shutdown; a config commit
  runs under `haConfigWriteMu` (a transition that bumps the generation after the check persists its own
  config after this write);
- a decision with a deadline is applied only before it: a poll-based decision before
  `haPollCommitDeadline` after the first proving answer, an assertion within `haDecisionMaxAge` (60 s) of
  the probe that found the peer silent. A join (a step down), "no standby ever synced" and lease-mode
  decisions have none.

A refused commit has no effect and **the node stays revalidating**: nothing re-decides on its own (the
earlier "start over from fresh evidence" loop is removed). The retry loop keeps probing, so a peer that
promoted is joined; a fresh poll counts only inside the window; an assertion refused for a passed
deadline is lost and must be repeated on a fresh probe. The re-check reads only the attempt and
`HAState` fields, never `legacyAuthority.mu`, which stays a leaf (an earlier version took it under
`HAState.mu` and could deadlock against the assertion endpoint).

The commit points, each routed through the helper (a source-wall test checks it):

| Where | What it commits |
|---|---|
| `joinPromotedPeer` | adopting the peer and its token and entering standby — one critical section (`startAsStandby`'s precheck) |
| `persistAssertedScope` | persisting an assertion's new scope |
| `resumeAsLeader` → `persistResumeBeforeExposure` | persisting the config the resume leads under |
| `resumeAsLeader` → `commitResumeGrant` | committing a staged lease grant (lease mode) |
| `resumeAsLeader` (exposure) | exposing the leader role, token and term |
| `resumeAsLeader` → `resumeJoinForeignHolder` | adopting the config and entering standby against a foreign fence holder (lease mode) |

`resumeLeadershipAttempt`, `decideLeadershipResume`, `legacyDecide`, `legacyAssertionVerdict`,
`assertLegacyLeadership`, the poll path (`noteStandbyPollWhileRevalidating`, `recordWindowedPoll`,
`startProvingResume`, `runProvingResume`) and the assertion endpoint decide but commit nothing directly;
the source wall forbids every effect (config writes, role changes, standby entry, `EnableAsLeader`) in
them and requires every effect in a commit point to sit inside the helper's closure.

Two transitions outside the decision also respect the rule's generation: `EnableAsLeader` refuses under
`HAState.mu` when a role is already held (`errHARoleHeld`, 409 from `POST /api/cluster/ha`), so a fresh
enable can never replace a role a join or resume just took; and `startAsStandby` persists its config
under the generation of its own transition (`persistStandbyConfig` → `saveConfigIfCurrent`), so a
transition that overtakes it is not overwritten with the old token. In lease mode the decision rests on the
lease, which has its own checks, so the age bound does not apply there; the generation and claim checks
do. An unconditional `ResumeAsLeader` (no attempt) re-checks only its config save's generation and
shutdown, as before.

This closes the races found in review: a resume whose config save (or the step after it) stalled past
the grace, during which the standby promoted, then exposed the old leader role (the deadline has passed:
it is refused, the node stays revalidating, and the next attempt joins the promoted peer); a join whose
probe was in flight across a fresh HA enable, which restored the old token (the generation moved); and an
enable that lands after a join (refused under the lock).

**`/api/cluster/mode` is held while revalidating.** Its handler activates the control plane, which
publishes the snapshot, so it is classified distributed. That also blocks switching this node to
data-plane or standalone mode during the revalidation — a step down, but one the HA exit below covers.

**What an operator does when the standby is gone.**

1. Look at `GET /api/cluster/ha` (or the HA panel): `authority: revalidating`, with the reason.
2. If the standby is coming back: start it. If it polls inside the window this node resumes; if it
   promoted (auto-failover), this node joins it by itself. Nothing else to do.
3. If the standby is gone for good: **Assert leadership** (HA panel) or `POST /api/cluster/ha/promote`.
   This node asks the standby once more: it joins it if it leads, refuses (409) if it answers at all,
   and otherwise leads a new term (T+2) with the former standby kept as an address to ask on later
   restarts. Rebuild a standby afterwards.
4. If the peer answers but will never settle (re-keyed, running with HA off, or stuck in start-up):
   - while it still serves this fleet, **redeploy this node as its standby** (`--ha-join` with that
     node's address and HA token). That is the safe exit.
   - only once it no longer serves this fleet (repurposed or decommissioned) may HA be taken off this
     node: stop it, remove `ha_config.json` (next to the cluster DB in its data directory), start it
     again. Doing that while the peer still serves the fleet puts two control planes in front of it.
5. If the Control Plane listener never starts (the activation refused outright — an empty address, a
   listener already starting), the boot hold cannot clear: the node logs that distributed changes stay
   refused, and the exit is a restart with a working listener (fail closed).
6. Use the fencing lease (ADR-0005) where this is not acceptable: it is the supported way to get
   exclusive leadership without an operator.

### Rule 2 redesign: the standby promise (DESIGN — accepted for review, not yet implemented)

**Status.** Owner decision of round 7. This section specifies the replacement for the leader-side poll
window of rule 2 (above, and `ha_revalidation_window.go`). Until it is implemented, the text above
describes the code; once implemented, rule 2 above is rewritten to point here and the window text is
deleted.

**Why the window is replaced.** The window is the leader's estimate of a countdown that runs on the
standby (its starting grace, its failure count, its lease mode, its auto-failover setting, its own
restarts) and that the leader cannot observe. Every review round found another way the estimate and
the countdown diverge: a restart of either node (R6-1, C7-1), an abandoned poll (C7-2), a standby that
states one auto-failover setting and behaves by another (R7-1), an unreadable record (R7-2), a wall
clock read where a monotonic one was assumed (R7-3). The structural fix is to stop estimating and ask:
the only two nodes that can lead agree, explicitly and durably, that one of them will not promote for a
bounded time, and the other commits only inside that time, measured on its own clock.

#### The model

1. **Promise.** In legacy mode a revalidating leader that has a synced standby (rule 1 does not apply)
   asks it for a *promise*: "I will not promote — automatically, or on a manual promote of me — for D
   from the moment I grant this." D is a duration, not a timestamp: the standby measures it on its own
   monotonic clock from its grant, the leader measures its bound on its own monotonic clock from its
   request. No clock is ever compared across nodes.
2. **Grant.** The standby grants only while it is a standby that has not promoted and is not promoting,
   for a request authenticated with the cluster's HA token, from a leader of the scope it stands by for
   (below). It **persists the promise before it replies**. While a promise is valid it does not promote:
   automatic failover is blocked, and a manual promote of it is refused with 409 naming the promise and
   its remaining time, unless the operator passes an explicit, audited "break promise" override.
3. **Commit.** The leader resumes only on a promise it holds, and only while
   `now_mono < S + D − M`, where S is the leader's monotonic time when it *issued* the request (taken
   before the answer carrying it is returned, so S is not later than the real send) and M is a safety
   margin. The check runs inside the leadership commit helper (`commitLeadershipDecision`), at every
   commit point, as the decision's deadline. On commit the node leads normally; its next answer to the
   standby's poll is a bundle, which ends the standby's starting run, so the promise is simply left to
   expire — no renewal or handover message is needed.
4. **No promise, no resume.** Standby unreachable or down, request refused, an older standby build that
   does not know the request, a lease-mode standby, a standby that has promoted: the leader does not
   resume. It stays revalidating (held, no distribution), joins the peer if the peer leads (rule 3), or
   waits for an operator's assertion (rule 4). Rule 1 (no standby ever synced → resume at once), the
   join, the assertion with its probe and its scope (T+2, `former_standby_addr`) are unchanged.
5. **Lease mode** is unaffected: the lease is the authority; a lease-mode node neither asks for nor
   grants promises.

#### Why the request rides on the standby's poll

A standby that has not promoted runs **no** Control Plane listener (that is what makes an unanswered dial
meaningless, above). The leader therefore cannot call the standby. The standby calls the leader: every
sync interval (~5 s) it sends `HASync`. So the exchange is piggybacked, in the only direction that
exists:

1. The standby polls (`HASync`, authenticated by the HA token, as today).
2. The revalidating leader answers `Unavailable` with the starting marker (an older standby reads it as
   "starting", exactly as today) **plus a promise request**.
3. The standby verifies the request, persists the promise, and sends its **next** poll carrying the
   grant.
4. The leader verifies the grant, matches it to the request it issued at S, and starts the resume with
   the deadline `S + D − M`.

#### Wire change (additive)

- **Request** — in the leader's starting answer to `HASync` (status message, the established marker
  pattern; `CULVERT_NODE_STARTING` stays the prefix so older standbys are unaffected):
  `CULVERT_PROMISE_REQUEST nonce=<32 hex> term=<leader term> dur_ms=<D> mac=<64 hex>`, where
  `mac = HMAC-SHA256(key = the HA token's UTF-8 bytes, msg = "culvert-promise-request" || 0x00 ||
  nonce (16 raw bytes) || term (uint64, big-endian) || dur_ms (uint64, big-endian))`. The nonce comes
  from `crypto/rand`; MACs are compared with `hmac.Equal`. Fixed-width integers make the encoding
  unambiguous. The MAC is the
  leader's proof of the token: the standby verifies it before granting. (Today the standby authenticates
  only by sending the token; the leader never proves it. The promise is a commitment by the standby, so
  the requester must be authenticated too — "authenticated like HASync", in the direction that needs
  it.) `CULVERT_LEADER_PROVING` is retired.
- **Grant** — a new field in the standby's `HASync` request JSON:
  `"promise": {"nonce": "<the request's nonce>", "term": <the request's term>, "dur_ms": <D as
  granted>, "mac": "<64 hex>"}`, with the MAC built as for the request over the label
  `"culvert-promise-grant"`. A leader of an older build ignores the field. A grant with an unknown or
  superseded nonce, a bad MAC, `dur_ms` smaller than requested, or from a poller that is not the
  recorded standby (below) is ignored (no resume, no error to the standby).
- **Refusal** — the standby sends no `promise` field and an additive `"promise_refused": "<reason>"`
  (lease mode, promoted or promoting, term mismatch, cap reached, write failed). The leader keeps
  answering with the (same or a fresh) request and shows the reason in its HA status
  (`authority_reason`, `promise_status`). The standby's HA status shows the promise it holds and its
  remaining time (`promise_remaining_s`) and its last refusal (`promise_refused`).
- The poll's `auto_failover` field (round 6) is **removed**: nothing reads it.

#### Scope: which leader a standby promises to

The standby grants to a request whose MAC verifies with its own HA token (same cluster) and whose
`term` equals the term of the last bundle it **applied in this standby stint** (`appliedTerm`: set
when a bundle applies, reset to 0 in `startAsStandby`; never `h.term`, which a former leader carries
from its own leader role). If it has applied none in this stint (`appliedTerm == 0`, e.g. it
restarted, or just joined a promoted peer whose first bundle never applied), it grants on the token
alone: it polls only the leader address it is configured for, and it cannot have promoted in a stint
in which it never synced without an operator. A request whose `term` differs from a non-zero
`appliedTerm` is refused. The asserted scope (T+2) never needs a promise: it has no synced standby
(rule 1).

**The leader accepts a grant only from its recorded standby.** The poll's advertised `standby_addr`,
normalised against the observed peer exactly as the leader records it, must equal the persisted
`standby_addr`, and when that address's host is an IP literal the observed peer IP must match it. A
grant from any other poller (a second node deployed with the same token) does not count; for it the
rules fall back to the probe of the recorded standby.

#### The standby's state machine

States: `none` → `promised(nonce, expiry_mono, episode)` → `none` (expiry, or the episode ends).

- **One lock, `promiseMu`, makes granting and promoting mutually exclusive.** The grant holds it across
  "role == standby && !promoted && not lease mode → scope and cap → persist → set expiry". `promote()`
  **itself** — not `PromoteManually` or `onMaxFail`, so every caller (automatic, manual, planned,
  lease) is covered — takes `promiseMu` right after its once-guard CAS and, while a promise is valid,
  aborts (resetting `promoted`) unless it was called with `breakPromise`. Either order is safe: a grant
  that ran first is seen by the promote and stops it; a promote whose CAS ran first is seen by the
  grant (`promoted == true`) and refused. Lock order: `promiseMu` is never taken under `HAState.mu`.
- **Grant** (on a request in an answer to its poll): under `promiseMu`, with the preconditions above
  and a valid MAC, scope and cap: write `ha_promise.json` (next to `ha_config.json`, atomic write with
  fsync of file and directory: `{token_sha256, term, nonce, dur_ms}` — no timestamp), and **only after
  the write succeeds** set the in-memory expiry `now_mono + D` and send the grant on the next poll. A
  failed write refuses (no grant, `promise_refused: "write failed"`).
- **While promised:** no promotion (`promote()` refuses) and no `ha_manual_failover_required` page
  (`onMaxFail` logs the pending promise and its remaining time instead); the failure count still runs.
  A manual promote returns 409 `promise_pending` with the remaining time, unless the request carries
  `{"break_promise": true}`, which is audited (`cluster.ha-promote`, "PROMISE BROKEN") and promotes as
  today. A planned promotion (`PromoteRequested`) cannot arrive: a revalidating leader sends no bundle.
- **When a promise ends** (it expires without a sync), the failure count is reset to 0, so
  `haStandbyMaxFail` **fresh** failed rounds are needed before the standby promotes. `startingSince`
  (the grace clock) is not reset — a stuck leader cannot extend itself past the freshness window that
  way. Without this reset a failure count that ran up under the promise would promote on the first
  failed round after the expiry, beside a leader that committed inside its bound.
- **Renewal:** a request with the same nonce, or a fresh one, while promised renews: it is persisted
  again and the expiry extended to `now_mono + D`, in the same episode.
- **Episode and cap** — a stuck leader must not keep a standby from failing over for ever. The episode
  starts at the first grant of an unbroken starting run and ends when a sync applies (the leader
  resumed) or the standby promotes. *Promised time* is the monotonic time from the episode's first
  grant to the current expiry. A standby **with automatic failover** refuses a grant that would make it
  exceed `haStartingGrace` (5 min); the promise then expires within D, the failure count restarts (as
  above), and its ordinary grace/failure logic decides — it promotes **if it is still eligible** (its
  last sync inside `haPromoteFreshnessWindow`, 10 min; otherwise it pages for an operator, as today). A
  standby **without** automatic failover has no cap: it never promotes by itself, and a manual promote
  has the break-promise override.
- **Restart of the standby, and its boot ordering.** `startAsStandby` loads `ha_promise.json` under
  `promiseMu` **before** it sets the promote context and before the standby loop or the promote API can
  act. A file of its own scope (token fingerprint) means "promised": the expiry is `now_mono + D` (the
  full D from the load — no wall clock is consulted, so a restart can only lengthen the restraint, the
  safe direction), and a fresh episode starts (an availability, not a safety, residual). An unreadable
  or corrupt file is treated the same way (fail closed, bounded by D). A readable file of another token
  is not this cluster's and is removed.
- **End:** on expiry the file is removed; on a successful sync or on promotion it is removed at once.

#### The leader's side

- During revalidation every answer to an authenticated standby poll is the starting answer with a
  request. One request is outstanding at a time: `(nonce, S)`. A fresh request (new nonce, new S) is
  issued when `now_mono ≥ S + D − M` (the old one can no longer be used). S is read from the monotonic
  clock in the handler before it returns the answer.
- A poll from the recorded standby carrying a valid grant for the outstanding nonce records it and
  starts the resume (background, coalesced, as today) with the decision deadline `S + D − M`.
- **The grant is read before any probe and skips it**: a node that grants has not promoted. An attempt
  that is already probing when a grant arrives has its probe **cancelled** (the probe's context is
  registered while it runs), re-reads the grant and proceeds on it, so the retry loop never holds
  `resumeAttemptMu` across a probe while a grant waits. A peer found *leading* still wins (a join is a
  step down).
- **Steps between grant and exposure, and their latency** against `D − M = 45 s`: verifying the grant
  in the poll handler (microseconds); the coalesced resume taking `resumeAttemptMu` (immediate, or the
  time for a running probe to observe its cancellation — milliseconds); loading `ha_config.json`
  (milliseconds); `legacyDecide` reading the grant (no probe); `persistResumeBeforeExposure`, one
  fsync'd write (milliseconds to ~100 ms on a healthy disk); the exposure under `HAState.mu`
  (microseconds). A healthy leader commits in well under a second; only a stalled disk approaches the
  bound, and then the commit is refused.
- The commit helper refuses any commit after the deadline; the node then stays revalidating and the
  next poll carries a fresh request. There is no leader-side persistence: a restarted leader issues a
  new request with its own S; whatever promise the standby still holds only restrains it longer.
- **The clock argument.** The standby's grant happens after it received the request, which happened
  after the leader read S. So in real time the promise runs at least until `S + D` (minus the
  standby's clock-rate error over D). The leader commits at a real time not later than its local
  `S + D − M` (plus its own rate error). Monotonic clocks drift by parts per million; over D = 60 s that
  is microseconds. M covers the drift with orders of magnitude to spare, and also the time between the
  helper's check and the exposure under the same lock. Wall-clock steps, NTP slews and clock skew
  between the nodes are irrelevant: no timestamp crosses the wire.
- **After commit.** Once exposed, the leader serves the standby's next poll with a bundle; the
  standby's run ends and its failure count resets. The standby evaluates promotion only after a
  **failed** sync, so after the promise expires it can promote only if it can no longer reach a leader
  that is serving — the ordinary failure (the leader died) or ADR-0004's partition residual.

#### Values

- **D = 60 s.** Long enough for a poll round trip carrying the grant (one sync interval, ~5 s, plus an
  `HASync` deadline), the resume's own steps (config save, snapshot publish) and a margin; short enough
  that a leader that dies right after getting a promise holds the standby off for at most a minute.
- **M = 15 s.** Covers clock-rate drift (negligible), the check-to-exposure latency, and one sync
  interval of slack. The usable commit window is therefore `D − M = 45 s` from the request's issue.
- **Episode cap = `haStartingGrace` (5 min)** of promised time for an auto-failover standby — the same
  bound a leader stuck in start-up already has (ADR-0065), so the promise never extends the worst case
  of a dead leader beyond what exists today by more than one D.

#### Failure cases

| Case | Outcome |
|---|---|
| The answer carrying the request is lost | No grant; the next poll gets the request (same nonce until it is unusable). |
| The poll carrying the grant is lost or times out | The standby is restrained for D anyway (it persisted first); the leader re-requests; within the cap the standby renews. Safe: restraint without a commit. |
| A grant arrives after `S + D − M` | Ignored by the helper's deadline; a fresh request follows. |
| The standby crashes before persisting | No grant was sent; nothing to honour. |
| The standby crashes after persisting, before sending | On boot it honours the file for D from boot; the leader never received the grant, re-requests. |
| The leader crashes after receiving a grant (before or after commit) | The next incarnation issues its own request with its own S; the old promise only restrains the standby longer. If the first incarnation had exposed and served a bundle, the episode ended. **C7-1 cannot happen**: no state of the first incarnation is reused. |
| Two persisted leaders restart together | Neither is a standby; neither polls; no promise; both stay revalidating (TestScenario_SimultaneousRestart) — operator. |
| The operator promotes the standby during a promise | 409 `promise_pending` with the remaining time; with `break_promise` it promotes, audited, and the operator owns the risk (the leader may commit within its window). The 409 tells them how long to wait instead. A manual promote racing a grant is serialised by `promiseMu` inside `promote()`: never both. |
| The promise expires before the leader committed | The helper refuses the commit; the node stays revalidating; a fresh request follows (within the cap). |
| The standby is itself revalidating | Then it is a persisted *leader*, not a standby: it does not poll and cannot grant. Two revalidating leaders resolve as in the row above. |
| A standby that already promoted | It does not poll (a leader does not) and would refuse; the leader's probe finds it leading and joins (rule 3). |
| A lease-mode standby, legacy leader (mixed rollout) | It refuses (its promotion is lease-arbitrated; a promise cannot bind the lease). The leader stays revalidating; the lease decides. **R7-1's lease half cannot happen.** |
| New leader, older standby | The older standby ignores the request (it reads "starting", bounded by its grace) and never grants; the leader never resumes on rule 2 — it joins the standby once it promotes (auto-failover) or waits for an operator. Upgrade order: standby first. |
| Older leader, new standby | The older leader sends no request; the standby never grants; behaviour is exactly the older leader's. |
| An abandoned poll (C7-2) | Irrelevant to safety: the promise binds from the standby's persist, whether or not the standby ever reads the leader's answer. **C7-2 cannot happen.** |

#### Findings of round 7 under this design

- **R7-1** (no deadline on an `auto_failover=false` decision; a lease standby reporting `false`): the
  field and its exemption are removed. Every promise-based decision has the deadline `S + D − M`; a
  lease-mode standby never grants. *Impossible.*
- **R7-2** (an unreadable window record reopens the window): the window record is removed. The
  standby's promise file, if unreadable, restrains the standby for D (fail closed). *Impossible.*
- **R7-3** (wall clock within a process): the leader's bound and the standby's expiry are monotonic;
  across a standby restart D runs from boot. *Impossible.*
- **C7-1** (a resume that succeeded, then a crash, clears the window): the leader keeps no window; a new
  incarnation needs a new grant with its own S. *Impossible.*
- **C7-2** (an abandoned poll establishes leadership): the promise binds the standby whether or not it
  reads the answer. *Impossible.*
- R6-1 / R6-2 likewise: there is no leader-side window to reopen, and a no-failover standby grants
  without a cap.

#### What goes and what stays

**Removed** (code, tests and docs): `haPollWindow`, `haPollCommitDeadline`, `haStandbyPollFreshness`
and the poll-as-evidence fields (`standbyPollAt`, `pollBase`, `pollNoFailover`, `firstProvingAt`,
`windowOpener`); `ha_revalidation_window.go` with `ha_revalidation_start.json`, `clearRevalidationStart`
and the `haProcessStart` seam; `recordWindowedPoll`; the `auto_failover` poll field and its exemption;
the older-build process-start rule; `CULVERT_LEADER_PROVING` with `cpProvingPollStatus` and
`isCPLeaderProvingStatus`, `haAnsweredProving` (in `haLeaderAnswerOf` and `countSyncFailure`) and the
standby's `provingSeen` grace restart (the promise replaces the grace interplay: a valid promise blocks
promotion outright, and an expired one restarts the failure count under the ordinary bounded grace);
`proving.failed`; the tests of all of these (rounds 5 and 6 window tests, R6 reproducers) — replaced by
the plan below; the window text in rule 2, the Compatibility section, the operator guide, the
CHANGELOG and the CLU-004 amendment reason. **Kept:** the `req.Term > cfg.Term` filter in the poll
path — a poll stating a later term than this leader's comes from a standby of a later leader; it gets no
request.

**Kept**: rule 1 and the durable `standby_synced` record with `standbySyncedMu`; rule 3 (join) and the
probe with its own scaled deadline and the token rule; rule 4 (assertion, T+2, `former_standby_addr`,
one-shot, audited); `CULVERT_LEADER_REFUSED`; the boot write hold and the per-route write classes with
the SIGHUP split; the no-lease distribution refusal; the commit helper with its generation and claim
checks and its decision deadline (now the promise's bound, or the assertion's 60 s); `EnableAsLeader`'s
refusal over a held role; the standby save under its generation; the coalesced background resume; the
abandoned-poll context check (hardening only); the GUI assert control. The `role`/`term` poll fields
stay (the standby's term is the grant's scope).

#### Residual risks (legacy mode, stated plainly)

- **Legacy mode still cannot guarantee a single leader.** The promise makes the restart decision
  agreed rather than estimated, but: after the leader commits, an asymmetric partition (the standby
  cannot reach the serving leader) lets the standby promote once the promise expires — ADR-0004's
  partition case, closed only by a fence. A `break_promise` override is an operator-made split brain
  if the leader is in fact alive. The standby's promise file is local state: a restore of an older data
  directory on the standby can lose it (the standby then promotes on its ordinary grace).
- **Availability costs, by design.** No promise, no resume: a standby that is down, an older standby
  build, or a leader slower than `D − M` to commit means waiting for the standby's own promotion (then
  join) or for an operator. A stuck leader that keeps requesting holds an auto-failover standby for at
  most the cap plus D.
- **What an operator does when the standby is gone** is unchanged (above): wait if it is coming back; if
  it is gone for good, assert (the probe refuses if it answers); redeploy this node with `--ha-join` if
  the peer leads elsewhere; take HA off only once the peer no longer serves the fleet; use the lease
  where this is not acceptable.
- **A leader stuck while it holds promises.** A standby without automatic failover pages nothing while
  promised; the leader's `ha_resume_unfenced` page and HA status show it. The safe exit is to **stop
  the stuck leader and wait D** — the standby is then free, and promotes (automatic failover) or can be
  promoted by hand. `break_promise` against a leader that is alive but stuck is exactly the split brain
  this design prevents; use it only when the leader is known to be down.
- **`break_promise` is API-only** (`POST /api/cluster/ha/promote` with `{"break_promise": true}`): a
  GUI-parity exception recorded in the same way as the other break-glass HA actions. The legacy panel's
  promote shows the 409 with the remaining time and the API instruction; a one-click override in the GUI
  would make the split-brain path the easy one.

#### Test plan

Every fix gets a regression test and a negative control (disable only that fix, record the failure,
revert). Real paths: `gatedUnary("HASync", …)`, the real `standbyLoopState` with a scripted or
real-gRPC leader, `resumeLeadershipAttempt`, the commit helper.

- *Protocol*: the request rides on the starting answer and an older standby still reads "starting";
  the standby grants only after persisting (fault-inject the write: no grant); the MAC is verified both
  ways (wrong token: no grant / grant ignored); scope (term mismatch, term 0) as specified.
- *Standby restraint*: no automatic promotion and no manual-failover page while promised; manual
  promote → 409 with the remaining time; `break_promise` promotes and is audited; restraint survives a
  standby restart (D from boot) and an unreadable file (fail closed); cap for an auto-failover standby,
  none for a no-failover standby; episode ends on an applied sync.
- *Leader bound*: commit inside `S + D − M` succeeds; a stall in the save past the bound, and a stall
  between the save and the exposure, are refused (both stall positions, as in R5-3); a late grant is
  ignored; no promise → no resume (silent standby, refusing standby, older standby, lease-mode
  standby).
- *Round-7 reproducers*, rewritten against the promise: C7-1 (resume, crash, restart at t+5 s: the
  second incarnation needs its own grant and commits only inside its own bound), C7-2 (the grant
  arrives in a poll that the standby abandoned: still safe, the standby is restrained), R7-1 (a
  no-failover standby: bound applies; a lease-mode standby: refuses), R7-2 (corrupt promise file:
  restrained for D), R7-3 (a wall-clock step during the bound changes nothing — the test moves the wall
  clock, not the monotonic one).
- *End-to-end*: a two-node legacy pair through a leader restart (resume on the promise, the standby's
  first post-commit sync ends the episode), a leader crash after the grant (the standby promotes only
  after expiry plus its ordinary failure count), and a stuck leader (the standby promotes after the
  cap).
- *Unchanged rules*: rule 1, join, assertion (down → applies, answering → refused), boot hold, write
  classes, enable refusal, standby save guard — the existing tests stay and keep their negative
  controls.

**Restart revalidation does not apply in lease mode.** The lease is the authority; none of the above applies to a resume that has
a lease provider.

**Residual risk: legacy mode cannot guarantee a single leader.** Without a fencing lease nothing
outside the two nodes arbitrates. Every rule above narrows the windows in which two leaders can exist
and makes the node fail closed when it cannot tell, but none closes them: evidence is observed at one
moment and acted on at another, a partition can hide a promoted peer from every probe, and an operator
assertion is trusted when the peer does not answer. Failing closed trades availability for that: a
legacy leader whose standby is down at its restart and does not come back early waits for an operator.
Lease mode (ADR-0005) is the supported way to get exclusive leadership; legacy mode is best-effort and
is documented as such.

**Residuals, stated.** A standby whose polls are all lost in transit while the leader hears them is
ADR-0004's asymmetric-partition case; only a fence closes it. Restoring an older `ha_config.json` loses
`standby_synced`, and the next restart then resumes by rule 1. An operator assertion is trusted when the
peer does not answer: a standby that promoted and is unreachable from this node at that moment yields
two leaders, which is why the assertion is a confirmed, audited break-glass; the kept probe target lets
the node join that peer on a later attempt once it answers as leader.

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
`HASync` request and `standby_synced` and `former_standby_addr` in `ha_config.json` are additive. An
older standby is recognised by its poll; an older standby that receives `CULVERT_LEADER_REFUSED` counts it
as a failed round, as it did the unmarked refusal before. An older leader answers the revalidation probe
with its full bundle, which the probe's scaled deadline allows for; a newer leader answers it with
`{"leader_term": N, "revalidation_probe": true}`.

**Standby promise (rule 2, once implemented): upgrade the standby first.** A new legacy leader resumes
on rule 2 only on a promise, which an older standby never grants (it reads the request as a plain
"starting" answer); the leader then joins the standby once it promotes (automatic failover) or waits
for an operator. An older leader with a new standby behaves exactly as before (it sends no request and
ignores the new poll fields). The `promise`, `promise_refused` poll fields and the request marker are
additive.
