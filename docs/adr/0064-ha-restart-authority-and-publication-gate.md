# ADR-0064: HA restart authority (legacy) and the publication safety gate

- **Status:** Part C (legacy restart authority): **implemented**. Part D (the publication safety gate):
  **in progress**, one mechanism per PR, on the design below (revision 3, imported from draft PR #2146).
  The store-durability workstream it waited for is complete.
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
self-healing parts are removed, and the leader-side poll window that replaced them (rounds 5–6) is
replaced in turn by an explicit agreement with the standby (rule 2). The node stays revalidating —
answering polls "starting" with a promise request, holding distributed-configuration writes,
distributing nothing — until one of the rules below resolves it.

**What can prove exclusive authority without a lease.** A standby that has not promoted runs no Control
Plane listener, so the restarted leader cannot ask it anything; an unanswered dial is equally a healthy
standby, a dead peer or a partition and proves nothing. The evidence that exists
(`legacyDecide`, `ha_legacy_authority.go`):

1. **No standby has ever synced from this leadership** — the durable `standby_synced` record is absent
   and no standby address is recorded. No other node holds this cluster's state or CA, and CLU-004
   forbids automatic promotion of a node that never synced. → authority established.
2. **The recorded standby promises not to promote.** Specified in full in "Rule 2: the standby promise"
   below. The revalidating leader answers the standby's poll with a promise request; the standby
   persists a promise not to promote for D and sends the grant on its next poll; the leader resumes only
   while `now < S + D − M` on its own monotonic clock, S being when it issued the request. A poll alone is
   never evidence. → authority established.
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

**The poll is answered at once; the resume runs in the background.** A poll carrying a valid grant is
answered immediately and the resume is started asynchronously (`haResumeAsync`, serialized by
`resumeAttemptMu`); the standby's next poll is served. Grants that arrive while an attempt is already
queued coalesce onto it, so a hung resume does not pile up one goroutine per poll. Every answer during
revalidation is the `CULVERT_NODE_STARTING` status (an older standby reads it as before) carrying the
promise request.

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
revalidating, and while the persisted HA config cannot be read (the node cannot tell whether it still
leads; the probe that follows a read recovering a legacy leader config included), mutations of routes
classified **distributed** are refused with 503 `ha_write_hold` and the reason. A change accepted in
either window would be overwritten if the node then joined its promoted peer. The class is per route, not per panel domain, because a domain mixes both: a route is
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
- a decision with a deadline is applied only before it: a promise-based decision before `S + D − M`, an
  assertion within `haDecisionMaxAge` (60 s) of the probe that found the peer silent. A join (a step down), "no standby ever synced" and lease-mode
  decisions have none.

A refused commit has no effect and **the node stays revalidating**: nothing re-decides on its own (the
earlier "start over from fresh evidence" loop is removed). The retry loop keeps probing, so a peer that
promoted is joined; a fresh grant needs a fresh request; an assertion refused for a passed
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
`assertLegacyLeadership`, the poll path (`noteStandbyPollWhileRevalidating`, `acceptPromiseGrantLocked`,
`promiseRequestAnswerLocked`, `startPromiseResume`, `runPromiseResume`) and the assertion endpoint decide but commit nothing directly;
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
2. If the standby is coming back: start it. On its first polls it promises not to promote and this node
   resumes; if it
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

### Rule 2: the standby promise

**Status.** Owner decision of round 7, revised after the design review, implemented in
`ha_promise.go` (wire format, the leader's side) and `ha_promise_standby.go` (the standby's side). It
replaced the leader-side poll window of rounds 5–6, which is deleted.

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
`standby_addr`, and when that address's host is an IP literal the observed source IP must be that IP
**or** the source IP the recorded standby's syncs were observed from. The leader records the latter as
`standby_observed_ip` in `ha_config.json` whenever its standby syncs (with `standby_addr`, in the same
scope: a new address drops it, an assertion's new scope clears it), so a multi-homed or NATed standby
that advertises one IP and connects from another resumes its leader by itself. A grant from any other
poller (a second node deployed with the same token) does not count; for it the rules fall back to the
probe of the recorded standby. A grant that is ignored is recorded with the reason ("grant from a
poller that is not the recorded standby (advertised X, observed Y; recorded …)", an unknown nonce, a
bad MAC, after its bound), shown in `promise_status` and `authority_reason`. **Remaining operator
case:** a standby on record by IP whose source IP the leader never observed (recorded by an older
build) or that now connects from a new IP is ignored until it has synced from a leader of this build
again; meanwhile the restarted leader waits for the standby's own failover or for an operator, and its
HA status says why.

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
  `{"break_promise": true}`, which promotes as today. The break is audited when it **happens**
  (`cluster.ha-promise-break`, "PROMISE BROKEN"), before the promotion's own outcome is known — a
  promotion whose activation then fails leaves the promise broken all the same — and only when a valid
  promise was actually held; the promotion's own `cluster.ha-promote` entry repeats it. A planned promotion (`PromoteRequested`) cannot arrive: a revalidating leader sends no bundle.
- **When a promise ends** (it expires without a sync), the failure count is reset to 0, so
  `haStandbyMaxFail` **fresh** failed rounds are needed before the standby promotes. `startingSince`
  (the grace clock) is not reset — a stuck leader cannot extend itself past the freshness window that
  way. Without this reset a failure count that ran up under the promise would promote on the first
  failed round after the expiry, beside a leader that committed inside its bound.
- **Renewal:** a request with the same nonce, or a fresh one, while promised renews: it is persisted
  again and the expiry extended to `now_mono + D`, in the same episode. A renewal whose write fails
  leaves the earlier, still-valid grant in force: the next poll carries that grant **and**
  `promise_refused` with the reason, and the leader keeps the grant and shows both.
- **Episode and cap** — a stuck leader must not keep a standby from failing over for ever. The episode
  starts at the first **persisted** grant of an unbroken starting run (a request whose write failed
  promised nothing and starts nothing) and ends when a sync applies (the leader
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
  starts the resume (background, coalesced, as today) with the decision deadline `S + D − M`. The
  bound is exclusive everywhere: at the instant `S + D − M` a grant is no longer accepted, a held grant
  is no longer used, and a decision's evidence is stale.
- **The grant is read before any probe and skips it**: a node that grants has not promoted. An attempt
  that is already probing when a grant arrives has its probe **cancelled** (the probe's context is
  registered while it runs), re-reads the grant and proceeds on it (the cancel is registered **before** the grant is re-checked,
  so a grant accepted in between cannot miss it; a cancelled probe is *inconclusive* — the attempt
  decides on the grant or stays undecided, and never applies anything, an assertion included, on a
  probe that did not finish), so the retry loop never holds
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

## Part D — publication safety gate (design revision 3; implementation in progress)

> **Provenance of this section.** Imported verbatim from draft PR #2146 (design revision 3,
> 2026-11-29), where the owner's decisions and both design reviews are recorded. The implementation on
> that branch was never merged, so its "Removed" and "Kept" lists describe what this implementation
> must not and must build, not code on main; its "Implementation record" and "Review round" sections,
> cited below, are on that branch. The prerequisite "inventory of every slice" (R2-M6) was
> done by the store-durability workstream (see `roadmap/PACKAGE-ISOLATION.md`, "Configuration-store
> generations", and the CHANGELOG durability entries).
>
> **Implementation status.**
>
> - D1 — the ancestry record as an internal owner (`internal/ancestry`): segments, tombstones, horizon,
>   lookup, compaction, `FollowLeader`, storage form. Not wired; nothing reads it yet. The adoption
>   operations (extending an adopted lineage's cap, the ancestry-prefix check) are added with the
>   reconciliation step, where their semantics are wired and tested end to end.
> - D2 — the provenance tag and keyring as an internal owner (`internal/provenance`): digest, tag,
>   verification, key IDs, bounded order-independent union, storage form. Not wired.
> - D3a — the leader side in main: every control-plane activation (boot, promotion, admin enable) and
>   HA genesis (`EnableAsLeader`) opens a lineage that is durable before its first commit. A promotion
>   opens it before taking the lease and committing its epoch, because a demoted leader's Control Plane
>   keeps running and its promotion activates nothing; leaving the leader role (or undoing an
>   activation) ends it, so later commits are recorded on no lineage. Every leader commit's version is
>   in `ha_ancestry.json` before the commit is visible; a record found mid-resync trusts nothing below
>   the floor, as an unreadable one does. A boot activation refused for its lineage leaves the node
>   HA-gated (as when its HA intent is unknown), never an ungated standalone. The counter takes the
>   record's highest known version as a seed operand and refuses at the top of its range instead of
>   wrapping. On a node whose `ha_config.json` says HA is configured (or cannot be read), and always
>   for genesis, a lineage or commit that cannot be recorded is refused; a standalone node logs and
>   continues. The interrupted-apply start guard needs a durable apply bracket and comes with the
>   standby's resync. Nothing classifies by the record yet.
> - D3b — the standby side in main: a standby arms its record at start. Before the first store mutation
>   of a bundle from a lineage it does not already follow (always the first bundle after entering
>   standby), the record is written durably as resyncing; if that write fails the bundle is not
>   applied. Only after the apply reached its durability point (no mutating region open, every tracked
>   store durable, and the standby bundle file a restart replays durably holding this version) is the
>   leader's record, as stated in the bundle, written with its open segment capped at the version just
>   applied. A leader that states no record (an older build), a bundle whose version disagrees with its
>   config's, or an apply that is not yet durable, leaves the record resyncing. A crash between the two
>   writes leaves a mid-resync record, which the next load treats as trusting nothing (keeping the
>   versions it knew as the horizon): the interrupted-apply start guard. At boot, a followed record
>   (newest segment capped) that the bundle file's replay did not restore at or above its cap is made
>   resyncing, because the node then holds its own configuration; a record of the node's own
>   leadership is kept. A promotion's activation continues the lineage the promotion opened. The
>   leader reads its snapshot, lineage and record in one critical section for the bundle, so a bundle
>   never pairs one commit's config with another's record.
> - D3c-1 — the digest at commit: every commit's candidate is stamped with the version it will take and
>   its commit time before the size gate marshals it, and SHA-256 over those exact bytes is kept beside
>   the published snapshot. A replicated leader snapshot seeded into a standby carries none. A golden
>   test pins the bytes and digest of a fixed snapshot whose nested collections each hold a zero
>   element. Nothing stores the committed bytes or serves the digest yet (the wire tuple and the
>   preserved snapshot will).
> - D3c-2a — the keyring's storage: every control-plane activation holds a provenance keyring before
>   its first commit, `provenance-keyring.json` in the cluster CA directory, generated (one key) when
>   there is none and stored the way the CA key is (plaintext unless `CULVERT_CLUSTER_CA_ENCRYPT` is
>   set, then sealed under the CA key's KEK and migrated with the same quarantine and verify). A ring
>   that cannot be read, decrypted or validated is never regenerated. On an HA-configured node a ring
>   that cannot be loaded or persisted stops the activation, and a boot refused for it stays HA-gated
>   (as for an unwritten lineage); a standalone node logs and continues (an unpersisted ring in memory
>   only, which no later strict check accepts until that same ring is persisted). HA genesis and every
>   promotion check the ring strictly before the fencing lease, so a deterministic keyring failure
>   never fences a live leader or commits an epoch it cannot use. It is backed up with the CA and
>   restored with the trust root; an archive that carries no ring (taken before it existed) keeps the
>   live one rather than deleting it.
>   *Refinement:* it is ensured at activation, before the lineage and the first commit, rather than
>   inside the CA's own load, because the CA is loaded after the activation's first publish and its
>   failure only disables enrollment. Nothing tags or verifies with the ring yet.
> - D3c-2b — the keyring's sealed replication: the leader's `HASync` bundle carries its ring as
>   `provenance_keys_encrypted`, sealed like `ca_key_encrypted` with associated data binding the blob to
>   that field name and the HA token's scope (a domain-separated SHA-256 of the token), so it opens as
>   no other field and under no other token; the CA key's format is unchanged. The sealed blob is cached
>   and re-sealed only when the ring or the token changes. The standby merges it into its own ring as
>   the bounded union and persists the result in its cluster CA directory after the CA and before any
>   state is imported. A blob that does not open or decode (an unknown future format included), a
>   local ring that cannot be read (always re-read, never overwritten), or a union that cannot be
>   persisted does **not** refuse the bundle: its policy and revocations still apply, and the node
>   cannot lead while its own ring is unreadable (promotion checks it strictly). The failure is logged
>   when it starts and clears, and retried when the leader's blob changes or every 15 minutes; a merged
>   blob is not opened again. A leader that cannot seal the ring omits it rather than failing the sync.
>   A bundle without the field (an older leader) leaves the standby's ring as it is, and the standby
>   bundle file never carries it.
>   *Refinements:* the CA's refuse-the-bundle rule is not copied, because a standby frozen on stale
>   revocations over a key nothing verifies yet is the worse failure; no key is pinned yet (references arrive with the wire tuple and the preserved
>   snapshot), so the union drops only beyond 16 keys; replication runs leader to standby only, so a
>   restored *leader* re-unites with its peer's keys when it next follows, not at the next poll.
>   Explicit rotation (and rotation with the CA) is deferred to the release step with its admin
>   surface: until then the ring holds one key per node that ever activated without one.
> - D4a — the wire tuple, control-plane side: `ConfigSnapshot` gains `lineage`, `digest` and
>   `provenance_tag` (hex, omitempty). The lineage is stamped into the candidate before the size gate,
>   so it is part of the committed bytes the digest covers; the digest and tag are never in the
>   committed bytes and are set only on served copies (both `GetConfig` paths and the delta
>   remainder), read with the snapshot under one lock. The tag is computed once per commit with the
>   ring's signing key, outside the store lock, and stays valid because the commit re-checks the
>   lineage it was stamped with (a lineage opened or ended in between rebuilds the attempt). A commit
>   on no lineage or without a keyring is untagged; a seeded leader snapshot is served with neither.
>   The serve caches key on the tuple. The `unchanged` reply carries `committed_version` and
>   `committed_lineage`; delta replies carry `target_lineage` (every mode) and `target_digest` /
>   `target_tag` (a delta).
>   *Refinements:* the fast path still compares the counter, not the committed snapshot's version,
>   until the gate (classification) lands; data planes do not yet store or echo the tuple, ring
>   entries do not yet bind a base lineage, and nothing verifies a tag yet (D4b and on).
> - D4b — the wire tuple, data-plane side, and the delta base: a data plane keeps the tuple of the
>   snapshot it applied (full or delta) with the version it belongs to, states it as `known_lineage`,
>   `known_digest` and `known_tag` on `GetConfig`, `GetConfigDelta` and the heartbeat, and states
>   nothing beside a version it does not belong to (a heartbeat built while an apply is in progress)
>   or beside `known_version: 0`. An untagged snapshot or delta clears the whole tuple, lineage
>   included. The last-good snapshot is persisted as served, so it already carries the tuple, and it
>   seeds it at start. Ring entries record `base_lineage`, and a request that states a lineage is
>   offered a chain only from an entry with that base; one that states none binds on the version as
>   before. The control plane stores the heartbeat's tuple with the report; nothing classifies it yet.
>   *Refinement:* ring entries keep the counter as their base version, and record a base lineage only
>   when the counter equals the committed snapshot's version (otherwise none, so a stated lineage gets
>   a resync from that entry). This is strictly narrower than today: the binding never offers a delta
>   that version matching alone would refuse.
> - D5a — classification, display only: every report on `GetConfig` (the fast path included),
>   `GetConfigDelta` and the heartbeat is classified by the decision table against this node's record
>   and keyring (tags verified against an immutable copy of the ring, never under the keyring's lock)
>   and kept in an in-memory table of one entry per identity (4096, with an overflow count). An enrolled
>   node is accounted by the NodeID its current, non-revoked certificate authenticates; its entry is
>   pruned when that node is removed, re-enrolled or revoked. Under `--cluster-insecure` a caller with no
>   certificate is accounted to the NodeID it states, or to its address, never authenticated. Unenrolled
>   callers are not recorded. `GET /api/cluster/ha` carries `publication_gate` (counts per class, the
>   lineage-less aggregate, up to 50 non-trusted nodes, operator lines) and the HA panel shows the lines.
>   *Refinement (sequencing):* the unarmed rule (a valid tag that is not ancestry, or contradicts the
>   record, is answered `unchanged`) and the fast path on the committed snapshot's version are **not**
>   in this step. The rule was designed for a world in which every promotion arms; before arming, every
>   failover would answer it to a data plane that applied a commit the standby never replicated, and no
>   release exists yet to clear that node, so it would stay on its configuration with no remedy but a
>   wipe. They land with arming. Alerts with hysteresis follow as D5b.
> - D5b — alerts with hysteresis (engine in `internal/gatealert`, wiring in main): `publication_gate_not_ancestry` and `publication_gate_contradiction`
>   page once on entering, with counts; `publication_gate_recovered` only after ten clear minutes; no
>   re-page while a condition flaps. A condition counts only nodes that reported within five minutes, so
>   a node that stopped polling does not hold it open. Evaluation is started from the report path and
>   the status read, at most every 15 seconds, on its own guarded goroutine (no long-lived loop; with no
>   reports and no status reads an open condition recovers at the next of either). Alerts-panel
>   checkboxes for all three. A page is latched only when an enabled webhook subscribes to its event
>   (the delivered-only rule of `latchOncePerEpisodeOnDelivery`), so subscribing during an episode pages.
>   *Refinement:* the armed-gate conditions (held, unknown present, lineage-less present) are paged with
>   arming, on the same engine: before arming, unknown nodes are served as today and nothing is held,
>   so paging them would page every upgraded cluster for nothing.
> - D6a — the lease history key (`internal/halease`): every grant also puts `/culvert/ha/leader-history`
>   (holder and a caller note, bound to no lease) in the lease's own transaction and reads its previous
>   value; `AcquireNoting` returns the previous holder, note and epoch (its mod revision), and `Acquire`
>   is `AcquireNoting` with no note, so every grant records itself. A value this package did not write is
>   reported malformed, never as the caller's own. The fake models revision gaps
>   (`SetRevisionStepForTest`); one suite runs on the fake and on embedded etcd. Not wired: nothing
>   reads it yet. Writing it from now on means a later build that arms on it finds history.
>   *Refinement:* the key is named under the lease key's own prefix, so an etcd role granted the prefix
>   `/culvert/ha/leader` covers it (runbook updated). A role granted the exact lease key alone (enough
>   before) refuses the two-key transaction; the acquire then falls back to the lease key alone and
>   reports `Previous.Unrecorded`, so leadership never depends on the history key. What arming does with
>   an unrecorded history is arming's decision.
> - D6b — the gate's armed state (`internal/pubgate`, wiring in main): every promotion arms the gate,
>   durably (`ha_publish_gate.json` beside the ancestry record) after its lineage opens and before the
>   lease and the epoch commit; a gate that cannot be written refuses the promotion (a retryable standby,
>   its lineage ended), like an unwritten lineage. The arming records the promotion's lineage, the
>   promoted-from segment (the record's newest segment when capped: the followed leader at the version
>   applied) and its window. A promotion that does not complete disarms what it armed; HA genesis starts
>   unarmed unless its own grant's evidence says otherwise (CHAOS-146, below); leaving the leader role disarms in memory (under the HA lock, writing nothing). The gate is
>   in effect only on the HA leader, and a restart keeps the stored state. It disarms automatically,
>   audited, once every enrolled, non-revoked node ID has been classified trusted since the arming (at
>   once with none enrolled), checked on the alerts' evaluation tick. Arming and disarming are audited.
>   An unreadable stored state is reported and read as unarmed. `GET /api/cluster/ha` carries the state
>   and the disarm progress.
>   *Refinement (sequencing):* this step is **state only**: nothing served depends on the gate. The
>   armed serving rules (unknown and gap nodes answered `unchanged`, the hold), the unarmed rule, the fast
>   path on the committed version and the armed-gate alerts land **with the release**, not before it:
>   without a release, each of them keeps nodes with no remedy but a wipe (the D5a reasoning, which
>   applies equally to the armed rules). What an unreadable stored gate means for serving is decided
>   there too.
> - D6c — the lease-resume trigger: every grant notes the lineage it is for (the lineage this node holds;
>   every path to leadership opens it before taking the lease) in the D6a history key. A lease-mode boot
>   resume that holds its grant arms the gate for its boot lineage, durably before the leader role is
>   visible, when the history's previous value names another holder, or this node ID with a note that is
>   not a lineage this node opened (an open or closed segment or tombstone of its record; never a capped,
>   followed one), or is malformed, or the backend refused the key (`Unrecorded`). No previous value
>   does not arm; a resume with none of these keeps the armed state it had. A gate that cannot be
>   written refuses the resume (the node stays gated and the attempt is retried, like an unsaved
>   config).
>   *Pending decisions (Codex P2 on #2262):* a grant replaces the history it decides from in the same
>   transaction, so a decision lost after it (the gate write refused, a crash, a lease recovery that
>   decides nothing yet) would leave the next grant only this node's own entry. Before a resume's or a
>   recovery's acquire, the lineage the grant will name is therefore recorded durably as pending
>   (`ha_lease_pending.json` beside the gate; bounded, overflow holds every grant); a resume whose
>   history names a pending lineage of this node arms ("an earlier grant whose arming decision was not
>   recorded"), and the record clears only once a resume's decision is durable. A record that cannot be
>   written means no acquire (the evidence stays in etcd): the resume takes the unknown-fence stance
>   (read-only leader, recovery armed) and a recovery round is skipped. An unreadable record counts
>   every earlier grant as pending. A promotion arms before its acquire, so it records none.
>   *Genesis (CHAOS-146):* genesis was exempted for the same reason, and the exemption did not hold.
>   `EnableAsLeader`'s only precondition is that THIS PROCESS holds no HA role, which is a property of
>   the process and not of the cluster: a replacement node whose predecessor's data planes are still
>   enrolled satisfies it. Its grant then reads exactly the previous value a resume arms on, consumes it
>   in the same transaction, and — before this amendment — both started unarmed and left nothing a later
>   grant could arm from. Genesis therefore now records its grant as pending before the acquire, like a
>   resume and a recovery, and takes the same decision from the evidence
>   (`resumeArmReason`, reason prefixed `HA genesis: `), arming for the genesis activation's lineage
>   durably before the leader role is visible; a gate that cannot be written refuses the enable and
>   abandons the staged grant. "Genesis starts unarmed" is preserved where it was argued: a fresh
>   backend reports no previous value, so nothing arms, and a genesis whose history names this node's
>   own grant for a lineage its record holds arms nothing either. When nothing armed, the genesis reset
>   runs exactly as before. The acquire reads the lineage once and uses it for both the pending record and
>   the note, so an activation opened in between (an admin HA enable racing a delayed-bind resume) never
>   leaves a grant naming a lineage that is not pending (Codex, second round). HA genesis resets the
>   gate only once its enable has claimed the role: an enable that fails (its lease denied by a resume's
>   grant) must not disarm what that resume armed (Codex, third round; D6b reset it before the lease).
>   *Refinements (flagged for the owner):* (1) The "epoch this node last committed under" half of the
>   rule is decided by the note instead of a stored epoch: a grant to this node ID is its own only when
>   it names a lineage this node activated. That catches the cases the epoch did (a copy restored from
>   this node's backup, or the copy it was restored from, opens lineages the other never knew) without
>   persisting an epoch nobody writes today; a grant this node took for its own lineage and never
>   committed under led nothing, so it does not arm. (2) An unrecorded or malformed history arms:
>   nothing then says no one else led, and the gate disarms by itself. The cost is one arming per resume
>   on a deployment whose etcd role covers the exact lease key alone; the log names the fix (grant the
>   prefix). (3) Grants by earlier builds carry no note, so the first resume after the upgrade arms once.
>   *Sequencing:* the counter jump every arming makes lands with the serving rules, for promotions too
>   (nothing on main jumps yet): it changes the numbers data planes are served, and only the serving
>   rules depend on it. The background lease recovery of a running leader that finds another holder in
>   the history arms **in place** (D6d below).
>   *Residual:* a node whose own grants are unrecorded (its role lacks the prefix) leaves no history, so
>   another node that resumes after it sees only the grant before; that node arms itself on its own
>   promotion, and the runbook requires the prefix for every node.
> - D6d — in-place arming by lease recovery: a running leader whose fence lapsed re-acquires through the
>   same single read and pending record as a resume, and decides from the same rule. When the history
>   shows another holder, an unrecorded or malformed history, or a grant this node took for a lineage
>   it never activated, it opens a **new lineage** (the old one is closed at its last commit) and arms
>   the gate for it (reason prefixed `in place: `), both durable, before the recovered grant is
>   installed and write authority returns; the pending record is then cleared. An arming that cannot
>   be written abandons the grant unexposed (no epoch) and the round retries.
>   *Refinement:* a running leader's grant names the same lineage its previous grant named, so "this
>   lineage is pending" is read **before** the attempt records it (`wasPending`): only a pending record
>   left by an earlier undecided attempt arms, not the one this attempt just wrote. Without that, every
>   recovery after its own grant would arm.
>   *Deferred:* the trigger "a standby states a lineage this node does not know" waits for
>   preservation. A standby commits its boot publish on its own lineage, so on main that statement
>   cannot tell "it led and served" from "it booted as a standby"; arming on it would arm the leader on
>   every standby restart. The ADR's trigger relies on the preserved snapshot, which lands with hold and
>   reconciliation.
>   (Landed as D7b below: the statement is the preserved snapshot's, never a boot commit.)
> - D6e — a legacy resume on asserted authority: an operator's assertion on a revalidating node
>   (`POST /api/cluster/ha/promote`, which is also how a revalidating node is promoted manually) arms
>   the gate for the boot lineage (reason "legacy resume on an operator's assertion") **before** the
>   assertion's new scope is saved. Once that scope is saved a later attempt resumes it by rule 1 with
>   no assertion left, so arming at the resume itself would leave a crash between the save and the
>   arming unarmed. A gate that cannot be written records nothing, exactly as a refused save: the
>   assertion is spent, no new term, the standby record kept, and the request is refused, never
>   reported as recorded. An arming whose save is then refused (an HA transition claimed the node, or
>   the decision passed its deadline) stays armed: the safe direction, and it disarms by itself.
>   *Refinement:* the ADR's wording ("a standby has synced and authority was asserted") is applied to
>   every assertion, synced standby or not. An assertion is break-glass and rare, and a never-synced
>   standby can still have been promoted by hand, so the narrower condition would save one arming at
>   the price of a case to reason about. Proven resumes (rule 1, rule 2's promise) arm nothing.
> - D7a — preservation (`internal/preserved`, wiring in main): a node leaving the leader role captures
>   its last commit, when it is its own commit on the lineage it led (a non-zero digest, the committed
>   snapshot on that lineage), with the record as it stood; the capture only copies, under the HA lock.
>   The first resync then writes `ha_preserved_snapshot.json` **before** its resyncing mark: the
>   committed bytes re-marshalled and kept only if they hash to the digest the commit took (checked,
>   never recomputed), with the commit's own lineage, version and tag, so nothing is relabelled. A node
>   that committed nothing on a lineage it led in this process (a standby's boot commit included)
>   preserves nothing new and keeps the file it has. The write is best effort: a failure never holds
>   the resync and keeps the earlier file, which reconciliation shows as stale rather than trusting it
>   over a report. `GET /api/cluster/ha` shows the preserved tuple.
>   *Refinement:* the bytes are re-marshalled at the write instead of being kept per commit. Keeping
>   them would hold a second copy of every commit in memory for the rare demotion; the digest check
>   turns any difference into "not preserved", the safe direction, and the golden test pins the
>   encoding.
>   *Residual:* a leader that crashes, rather than demotes, preserves nothing of that activation (the
>   ADR's "a node with nothing committed in this process preserves nothing new").
> - D7b — the standby-stated-lineage trigger (R2-H4a): a standby states its preserved snapshot's
>   lineage, version and ancestry record on every `HASync` poll (`preserved`) until the leader
>   acknowledges that tuple (`preserved_ack` in the bundle). A leader holding a lineage checks every
>   lineage the statement names (the preserved one, each segment and tombstone of its record) against
>   its record's segments and tombstones, any end; if one is in neither, it arms **in place** (reason
>   `in place: a standby states a lineage this node does not know`): a new lineage and the arming,
>   both durable, before the bundle is built, so the bundle carries the new lineage. Only then is the
>   tuple acknowledged. The standby believes an acknowledgement only past the epoch fence, and stores
>   it apart from the snapshot (`ha_preserved_ack.json`, the tuple only), so a new preservation is
>   stated again. An arming that cannot be written is logged and not acknowledged; the next poll
>   decides again, and the sync is never failed (a standby counts a failed sync toward failover).
>   *Refinements:* (1) The ADR arms on every statement of an unknown lineage; the acknowledgement stops
>   a standby from re-stating a tuple already decided, which would otherwise arm the leader again on
>   every poll. A standby that cannot store the acknowledgement states it again; the leader answers a
>   statement it already armed for, while it still holds the lineage it opened for it, without arming
>   again (in memory: one arming per preservation per activation at most). (2) A statement that cannot
>   be read (not an object, a malformed lineage or record, a non-positive version) arms, as a malformed
>   lease history does: nothing then says the standby did not lead. Its tuple is acknowledged only when
>   it names one, so a statement without a valid tuple is decided again on each new activation. (3) A
>   lineage this node compacted into its horizon is forgotten and reads as unknown, so it arms: the
>   safe direction, once per preservation. (4) A demotion during the arming ends the lineage the
>   arming opened; nothing is acknowledged. (5) A lineage replaced in place (this arming, and D6d's)
>   takes its last commit with it as a pending preservation, as a demotion would: once the held lineage
>   changes, that commit is no longer on it, and a demotion before the next commit would otherwise
>   preserve nothing (review finding). A commit on the new lineage replaces the capture. (6) Until a
>   lineage replaced in place has its first commit, `HASync` exports the lineage its published snapshot
>   was committed on, that segment presented as open at exactly that version and the empty segment left
>   out: the empty segment cannot be followed at the old version, so a standby would stay resyncing until
>   an unrelated publish (review finding; D6d's arming had the same gap on main). The standby follows
>   exactly what it applies; the first commit exports the new lineage. Republishing at the arming was
>   rejected: it would push a version with unchanged content to every data plane to repair metadata.
>   *Deferred:* the counter jump above the stated `last` lands with the serving rules (as for every
>   arming), and the standby as the previous leader for reconciliation lands with `HAPeerSnapshot`.
>   *Residual:* a standby that preserved nothing (a crashed leader, the D7a residual) states nothing,
>   so the leader stays unarmed and nodes on its lineage present valid tags off the record:
>   `unchanged`, alerted, never rolled back (the ADR's own row).
> - Next, in order:
>   `HAPeerSnapshot`; hold and reconciliation; release with the serving rules and the counter jump;
>   upgrade-order guards.
>
> **Refinements made in implementation** (each strictly safer; flagged for the owner):
>
> - A followed record's horizon is raised to the highest version the standby's own earlier segments
>   knew. Those segments are not ancestry of what it now holds (the provenance argument still ignores
>   them), but dropping their versions would let the counter seed below a version this node already
>   issued, and would let an absent lineage at or below them read "absent" rather than unknown.
> - The digest is taken in `commitPublish`, from the bytes the size gate already marshals, rather than
>   by a second marshal in `commitLocked`: the version a commit takes is a function of the committed
>   base alone, so the candidate is stamped with it outside the lock and the commit proceeds only on
>   that base (and only while the stamped version is still the next one). Same bytes, once per commit,
>   without a full marshal under the store lock. The first-publish preflight measures the snapshot
>   stamped with the widest version, so it never passes what the commit then refuses.
> - A tombstone keeps the segment's `first` as well as its `last`. Without it a compacted segment would
>   make versions below `first` trusted, contradicting "compaction only turns trusted into unknown".
> - Compaction can turn a contradiction (a valid tag above a closed `last`) into "not ancestry" once that
>   lineage is folded into the horizon: the lineage is forgotten, so the record can no longer say the
>   tag contradicts it. Such a tag exists only after a restore, a memory revert or a key compromise
>   (the contradiction row's own causes); it can raise at most one hold per node per armed gate. Every
>   other verdict only moves toward unknown. Test plan 6's property is checked in that form.


> **Status of this section.** Owner decision of 2026-11-28: the gate is redesigned as an allowlist. This
> section replaces the previous part D. Revision 3 incorporates the owner's answers (bounded hold kept;
> lineage-less data planes are unknown, with an upgrade order), the coordinator's rulings, and two
> independent design reviews (review 1: H1–H4, M1–M8, L1–L5; review 2: B1, H1–H4, M1–M6, L1–L6 — cited
> below as "R1-…" and "R2-…"). The sections "Implementation record" and "Review round" 1–4 further down
> describe the implementation this design supersedes; their gate rules (gaps decided by version number,
> `foreign_ranges`, the reservation budget, implausible marking) are **withdrawn**. Part C is unchanged.

**The defect (unchanged).** A promoted node publishes what it holds at a version above everything the
old leader issued. A data plane that had applied versions the standby never replicated is handed older
content at a higher version: a silent rollback.

**Why the redesign.** Rounds 1–4 decided by version number and, from round 4, let a version a data plane
reported move, reserve and bound the control plane's own counter. A blocklist of "numbers that are not
ours" has to be complete to be safe; an allowlist of "what is provably ours" fails toward *keep your
configuration*.

### The owner's invariants (verbatim)

1. Data-plane reports are untrusted observations. They must never advance, reserve, exhaust, or
   otherwise influence the authoritative control-plane version counter.
2. Publication authority derives exclusively from trusted, durable control-plane state.
3. Version allocation is independent of fleet-reported versions.
4. Unknown or unverifiable nodes retain their existing configuration without disrupting healthy nodes.
5. One compromised data plane must not cause fleet-wide configuration freezes, repeated downloads,
   unbounded metadata growth, or alert storms.
6. A numeric version match alone is NOT proof of lineage. Validate that issued ranges and the
   replication watermark actually establish provenance across failover, divergent histories, restore
   and restart.

**Owner decisions on this design.** (1) The gap-evidence hold is kept, with its bounds. (2) Data planes
that state no lineage are unknown on an armed gate; the upgrade order is documented, the status shows an
aggregate line, and the operator release covers them. Accepted residual: a provenance tag is not bound
to a node, so a compromised node can replay a tag it genuinely received.

**ADR-0005 constraint (unchanged).** A promotion commits a snapshot stamped with the new epoch before the
epoch is advertised. The gate never blocks a commit into the store; it gates distribution and operator
mutations.

### Concepts

**Lineage.** A random 128-bit ID (16 bytes, `crypto/rand`) for one *activation* of a control plane as
leader: the first leadership of a fresh cluster, every promotion, every process start that resumes
leadership, and every arming of a running leader (below). It is generated and persisted durably
**before** the activation acquires or resumes leadership; the boot publish is that lineage's first
commit, and if the resume arms, it arms *that* lineage — never a second one (R2-L5). On an HA-configured
node a lineage ID that cannot be persisted means the node does not lead and does not publish.

A restart is a new lineage because a restore from backup is indistinguishable from a restart and brings
back an older counter floor: after a promotion the counter runs 2^20 ahead of the wall-clock seed for
about twelve days, so a kept ID could re-issue `(lineage, version)` with other content.

**Provenance tag (R1-M1, R2-H3, R2-L4).** Provenance is verified, not self-stated.

- *Digest.* Computed **once, in `commitLocked`**, as SHA-256 over the exact marshalled bytes of the
  committed snapshot with the `digest` and `provenance_tag` fields empty. Those exact bytes (the
  *committed bytes*) are what a preserved snapshot file and an `HASync` bundle store; a digest is only
  ever recomputed over stored bytes, **never over a re-encode**. A golden test pins the bytes and the
  digest of a fixed snapshot across builds.
- *Tag.* `kid(4) ‖ HMAC-SHA-256(K_kid, "culvert-config-provenance-v1" ‖ lineage(16 bytes) ‖
  version(8 bytes, big-endian) ‖ digest(32 bytes))`, compared with `hmac.Equal`.
- *What a data plane's digest means.* A data plane stores and echoes `(lineage, version, digest, tag)`;
  it holds no key and recomputes nothing. The digest attests **what the control plane committed and the
  node was served — not what the node holds**: the served form differs from the committed bytes (the CA
  fingerprint is overwritten per caller, secrets are redacted for unenrolled callers, a delta carries
  no blocklist). The design never treats a data plane's digest as a hash of its state.
- *Data-plane storage (R2-L5).* The tuple lives in the same atomic last-good file as the last applied
  version, written with it; applying a snapshot or delta that carries no tag **clears** it.
- *No relabelling (R2-H3).* A preserved snapshot is the committed bytes with their own lineage, version,
  digest and tag. Today `ledSnapshotToPreserve` re-labels the current store content with the floor
  version; that is removed. A node with nothing committed in this process preserves nothing new and
  keeps the file it has.

A valid tag proves that a control plane holding `K` committed that `(lineage, version, digest)`.
Consequences: a data plane can make the control plane act only on versions that **were really issued**;
an invalid or unverifiable tag is never evidence; and a valid tag is never refuted (R2-M1).

*Key and keyring (R2-M2, R2-L4).*

- `K` is 32 random bytes; its ID is the first 4 bytes of SHA-256(`K`). A new key whose ID collides with
  one in the ring is regenerated; a tag is verified against every ring key with its ID.
- It is generated with the cluster CA at the first activation of a build that has none, and stored the
  way the CA private key is. **Honest note:** the CA key is plaintext at rest unless
  `CULVERT_CLUSTER_CA_ENCRYPT` is set, and lives in memory only when no CA directory is configured; `K`
  inherits both. **Persisting `K` is mandatory on an HA-configured node: one that cannot persist it does
  not lead.**
- It is replicated in the `HASync` bundle sealed like `ca_key_encrypted`, with associated data that
  binds the blob to its field name and the HA token's scope; the sealed blob is cached and re-sealed
  only when the ring changes (no PBKDF2 per poll).
- Rings merge as a **bounded union** (16 keys). A key referenced by a pinned segment, the committed
  snapshot, the preserved snapshot or a recorded report is never dropped; beyond the bound the oldest
  unreferenced key goes, which turns its tags unverifiable — evidence becomes unknown, the safe way.
- Rotation is an explicit admin action (and accompanies a CA rotation). `K` is part of a backup with
  the CA; a restored ring is re-united with its peer's at the next sync.
- **Classification as trusted never needs a tag (coordinator's ruling).** Trusted is decided on
  `(lineage, version)` inside the record alone: a false claim can only overwrite the claimant, and a key
  event must not become a fleet freeze (invariant 4). A valid tag is required only for **evidence** and
  for the contradiction alert.

**Ancestry record** (`ha_ancestry.json`). Segments `(lineage, first, last, end)`: the versions whose
content is an **ancestor of the content this node now holds**, plus the record's state word, in one
atomic file. It absorbs `ha_applied_version.json`. `cp_config_version.json` keeps being written
best-effort beside it, so a downgraded build does not reseed its counter low (R2-M4).

- `end` is **open** (this activation), **closed** (`last` is exact: this node's own earlier activations,
  and closed segments received from a leader) or **capped** (`last` is a *lower bound*: a segment whose
  leader this node stopped following at its applied watermark) (R2-H2).
- *This activation's segment:* `last` is written durably **before the commit becomes visible**. On a
  node whose persisted `ha_config.json` says HA is configured, a failed write **refuses the commit**; a
  standalone node keeps today's log-and-continue (coordinator's ruling; the runtime role is not
  consulted). A crash after the write and before the commit leaves a `last` that was never distributed.
- *Resynchronising (R1-H3, R2-M4).* **Before the first store mutation of the first bundle apply** after
  entering standby, the record is rewritten durably with state `resyncing`: it trusts nothing. **If that
  write fails, the bundle is not applied.** Only after the apply reached its durability point (below)
  is the leader's record written, with the leader's open segment **capped at the bundle version just
  applied** — the cap is the watermark, one field, one write.
- *Replicated segments* arrive only in an `HASync` bundle over the authenticated control-plane channel,
  captured in the same critical section as the configuration and the gate.
- *Adoption extends* the adopted lineage's cap (ordering below).

*Durability point, and what it rests on (R2-M6).* The snapshot apply is not transactional: each store
slice (blocklist, policy, admission, IdP profiles, cluster runtime, extended state, SaaS feed, MCP)
saves itself, and `configsnapshot_apply_health.go` brackets the region so an interrupted apply is
detectable. The design's durability point is: the apply returned no error, the bracket is cleared, and
no slice reported a persist failure. **The first implementation step is an inventory** of every slice —
whether its save is synchronous, fsynced, and reports failure — and any slice that can lose a write
silently must be made to report it before this design relies on it. Until a slice is verified, a
reported or suspected loss leaves the record `resyncing` (resync) or the journal phase set (adoption).
The restart argument rests on the same assumption — the stores on disk descend from every committed
version — and has the same guard: a start that finds the apply bracket set, or a store that fails to
load, opens its new lineage with a record that trusts nothing but itself.

*Retention and tombstones (R1-M6, R2-H1).* One segment per lineage, the newest 64, except that pinned
segments stay: the promotion-source segment of the armed gate, every capped segment an inherited gate
refers to, and every segment a recorded report refers to. A compacted segment leaves a **tombstone**
`(lineage, last, end)` — 4096 of them, growing with activations, never with reports. A report on a
tombstoned lineage at or below its `last` is an **ancestor** (trusted), never evidence. When tombstones
overflow, the oldest is dropped into a **horizon** (the highest `last` so dropped): a lineage that is in
neither the record nor the tombstones, at or below the horizon, is **unknown, never evidence**.
Compaction therefore only turns trusted into unknown. *Cost:* a node that has been offline across 4160
activations becomes unknown and needs a release.

**The version counter** reads only trusted control-plane state: its durable floor, the wall-clock seed,
the `last` values of the ancestry record and of records received over the control-plane channel, and
the promotion jump (2^20, kept). All arithmetic goes through `versionPlus`; `commitLocked` refuses a
commit at the top of the range instead of wrapping. **No value reported by a data plane is ever an
operand.**

### When the gate is armed

Arming always opens a new lineage, jumps the counter 2^20 above every trusted `last` it knows, records
the promoted-from segment and, for diagnostics, the window `(cap, cap + 2^20]` (R1-L1), and is durable
before the leader role is (or stays) visible.

- **Every promotion** (unchanged).
- **A lease-mode resume after another holder (R1-H2, R2-B1).** The fencing epoch is etcd's create
  revision; a lapsed lease deletes the key and every re-create is a later revision, so "the epoch grew
  by more than one" is true on **every** restart and cannot be the trigger. Instead the acquire
  transaction also puts a **non-lease history key** `(holder node ID, lineage)` and reads its
  previous value (`prev_kv`) in the same transaction. The previous holder's epoch is not stored in the
  value — a transaction cannot know its own revision in advance — it **is the previous value's
  `mod_revision`**, which equals the create revision of the lease key written by that same earlier
  transaction. The resume arms iff a previous value exists and its holder is not this node, **or** that
  revision is not the epoch this node last committed under. No previous value (a fresh cluster, or the
  first acquire by a build that writes the key) does not arm. The history key carries no lease, so it
  survives the lapse; `internal/halease` exposes the previous holder and epoch on a successful acquire,
  and the fake must model revision gaps (today it does `epoch++`).
- **A legacy resume on asserted authority (R1-H2):** a standby has synced and authority was asserted
  (operator, intent gate) rather than proven by part C's evidence; or a revalidating node is promoted
  manually.
- **A standby that states a lineage we do not know (R2-H4a).** A legacy split brain can heal by the
  other leader being reconfigured as this node's standby: its term is reseeded from ours, part C counts
  its poll as proof, and nothing would arm. On `HASync` a standby therefore states the lineage and the
  ancestry record of its preserved snapshot (trusted control-plane data). If any lineage in it is in
  neither our record nor our tombstones, **the running leader arms in place** — new lineage, counter
  above the stated `last` plus the jump — with that standby as the previous leader for reconciliation.
- A resume with none of these keeps the armed state it had.

**Disarm (R1-M8, R2-L3).** On demotion (unchanged); and automatically, audited, when there is no hold,
no recorded report, and **every enrolled, non-revoked node ID has, since the arming, been classified
trusted or been released**. Accounting is by **NodeID**: the enrolled identity is the NodeID whose
current certificate serial authenticated the request; a re-enrolment under the same NodeID resets that
node's entry (it must report again); entries of unenrolled or revoked NodeIDs are pruned. Classification
is recorded for fast-path requests too (in memory, no disk write), so a node that only ever gets
`unchanged` still counts and still shows in the status.

### Decision

A report is `(lineage, version, digest, tag)` from a data plane. "In the record" means inside a segment
or at or below a tombstone's `last`.

| Report | Class | Answer to that node | Effect on others |
|---|---|---|---|
| `known_version: 0`, stated | holds nothing | served | none |
| `(L, v)` in the record (no tag needed) | **trusted** | served (`unchanged` when `v` is at or above the committed version) | none |
| an entry a release covered, same `(L, v)` | released | served | none |
| **valid tag, not in the record, and not excluded below**: above the `last` of a **capped** segment or tombstone; or a lineage in neither record nor tombstones and above the horizon | **not ancestry** | `unchanged` | **armed gate, authenticated enrolled node:** gap evidence — publication held, reconciliation starts. **Unarmed gate, or unauthenticated:** none (R2-H4b) |
| valid tag above the `last` of a **closed** segment or tombstone | **contradiction** | `unchanged` | none; aggregate alert "a tag contradicts the record (restore from backup, memory revert, or key compromise)" |
| everything else: no lineage, no or invalid tag outside the record, an absent lineage at or below the horizon | **unknown** | armed: `unchanged`. Unarmed: served by number, as today | none |

*The unarmed row that changed (R2-H4b).* Also on an unarmed gate, a valid tag that is not ancestry (or
contradicts the record) is answered `unchanged`. It costs only that node, it is the only signal a
surviving leader that never restarts gets of a split brain it did not see, and it closes
restore-from-backup for a labelled fleet: nodes holding versions committed after the backup are not
rolled back. Everything else on an unarmed gate is unchanged.

*Who may raise a hold (R1-M3).* Only an authenticated enrolled node, with a valid tag, that **this
leadership has never served a version at or above its first own version**, and at most **once per
NodeID for the life of the armed gate**: the bar is persisted in the gate and travels in the bundle.
The served set is kept in memory and persisted in batches; a crash can cost one extra hold from a node
that holds a genuine tag.

*A recorded report decides first*: a node recorded as gap evidence stays kept until a release covers
it, an adoption explains it, it is no longer enrolled, or it states `known_version: 0`.

*What is stored.* Gap evidence: one entry per NodeID, at most 256, persisted on first record, later
changes at most once a minute. On overflow (R1-L4) an aggregate count; nodes beyond it are still
classified per request and kept. Unknown, contradiction and unarmed not-ancestry nodes: nothing
persisted, nothing per version — an in-memory table of one entry per NodeID with an overflow counter.

*Alerts (R1-L2).* One page on entering each aggregate condition (held; unknown present; lineage-less
present; not-ancestry on an unarmed gate; contradiction), with counts; recovery only after ten clear
minutes; no re-page while it flaps.

**`--cluster-insecure` (R2-M5).** *Rule change:* today `gateCallerIdentity` returns `ip:<addr>` as an
authenticated identity in that mode; it no longer does for evidence. There, a report can be classified
**trusted** on `(lineage, version)` and is **never evidence**, so nothing a caller says holds
publication. Disarm accounting and the bulk release key on the NodeID a heartbeat states (which the
mode already trusts for everything else), or on the `ip:` label for a caller that states none, so the
gate can still disarm. `K` is effectively public in that mode — the HA token that seals it travels in
plaintext — which is harmless only because tags are never evidence there; the ADR says so.

**Fast path.** `unchanged` is answered, before any marshalling, when the request's version is **at or
above the committed snapshot's version** (never the counter). The class is still computed for the
status.

**Wire specifics (R1-M7, R2-L1).**

- The `unchanged` reply carries explicit `committed_version` and `committed_lineage` (diagnostics for
  the node's own status), beside the existing `version` field.
- **Label bootstrap is dropped.** A numeric match plus a blocklist fingerprint is too weak to hand out a
  lineage. A data plane acquires its tuple only by **applying** a tagged snapshot or delta.
- Delta replies carry the target lineage, digest and tag. Ring entries record the lineage and version
  of the previously committed snapshot as their base (today `c.base` is the counter); a delta is offered
  only when the request's `(lineage, version)` equals it, on every gate, for builds that state a
  lineage.
- On an armed gate `GetConfigDelta` answers unknown and gap nodes **`unchanged`**, never "resync".

### Hold, reconciliation, release

**Hold** (owner decision 1). Data planes on trusted versions keep being served; operator mutations,
SIGHUP reload and IdP profile mutations are refused with the reason; the status carries the diff.

**Reconciliation.** A candidate is a preserved snapshot (this node's own file, or the previous leader's
over `HAPeerSnapshot`): the committed bytes, their tuple, and the ancestry record as it stood at
demotion (R1-H1). It is adopted iff:

- SHA-256 of its stored bytes equals its digest and its tag verifies;
- it is not ancestry of ours, and **ancestry prefix:** from our promotion-source segment onward, our
  record at the arming point is a prefix of the candidate's — same lineage and `first`, and the
  candidate's `last` on that segment **at or above** ours (below ours: we hold commits it never saw —
  two descendants, a conflict);
- older term and epoch, normal snapshot validation, no configuration of our own committed since the
  arming.

*Explained (R2-M6):* a recorded report is explained iff its `(L, v)` lies **inside a segment of the
candidate's record**. Explained nodes become trusted. A node that is not explained **stays kept, alone**;
the adoption proceeds for everyone else (R1-M2); its valid report keeps the hold, because it is real
state beyond what was adopted.

*Crash ordering (R1-M5, R2-M6).* The journal (gate file) records phase `reconciling` with the
candidate's `(lineage, version, digest)`, and the candidate's stored bytes are written to their own
file first → apply to the stores to the durability point → write **one** ancestry record carrying the
extended cap and our new `last` → make the commit visible → clear the phase. A restart with the phase
set re-applies the journalled bytes, never a re-fetched or different candidate.

*Epoch (Codex P2).* The adopted content is committed as a new version of the current lineage **under the
current leader's epoch**; the preserved epoch is evidence for the checks only, and the data plane's
epoch ratchet is neither reset nor shown the old value.

**No refutation (R2-M1).** Evidence needs a valid tag, and a valid tag proves the commit happened; a
preserved record that ends below it is **stale** (a failed `preserveLedSnapshot` leaves an older file),
not a disproof. The status shows "the previous leader's preserved record is stale: it ends at X, a node
reports Y", and the operator decides. Revision 2's refutation path is withdrawn.

**Operator release** resolves the recorded reports and publishes with an ordinary commit. When the
evidence cap overflowed, it also covers the gap nodes **seen before the release** (the in-memory table
at that instant), not ones that report afterwards (R2-L2).

**Bulk release of unknown nodes (R1-H4, owner decision 2).** `POST /api/cluster/ha/publish-release`
with `{"unknown": "all"}` or a list of NodeIDs marks the named, currently unknown, enrolled nodes
released. Admin only; audited with the list and counts; refused while a hold could still be reconciled
unless forced. Before confirming, the API and the UI **show how many of those nodes are above the
watermark and would therefore be rolled back** (display only; it decides nothing). A node at or above
the committed version cannot be served by any control-plane action: re-enrol or wipe it.

### Upgrade order (R1-H4, R2-M3, owner decision 2)

1. **Data planes**, in any order.
2. **The leader, in place — with automatic failover off (or the maintenance flag set)**, so the restart
   cannot hand leadership to the old-build standby. Its boot publish is the first tagged commit; **every
   data plane must apply one snapshot from the upgraded leader before any failover.** That apply is how
   a node gets its tuple.
3. **The standby.** Its first sync brings the record and the keys.

Guards: the HA status shows a pre-flight line — **"N data planes unlabeled; a failover now freezes
them"** — until it reaches zero. A new-build standby **refuses a planned handoff** (`promote_requested`)
from a bundle that carries no ancestry, with that reason: ADR-0004's rolling update (standby first,
then hand over) is exactly the forbidden order. An unplanned failover is still allowed; a promotion
with an empty record pages and says why, and the bulk release is the way out.

**Cost, stated plainly.** On an armed gate a data plane that states no lineage keeps its configuration
and receives nothing until it is released or the gate disarms. A failover in the middle of an
out-of-order upgrade stops the whole fleet taking configuration (not rolled back; proxies keep serving)
until an operator runs the bulk release.

### `ha_config.json` writers (Codex P1, R1-L3)

Every writer goes through one mutex and one read-merge-write, guarded by a transition generation
(captured with the state, compared at the write; a stale write is dropped and retried from fresh
state). The sticky facts `standby_synced` and `publish_gate_armed` are scoped to the HA token and term
they were recorded under: merged from disk only when both match, cleared only by entering standby,
never inherited by a fresh `EnableLeader`. The resume path persists before leadership is exposed.

### Invariants → mechanism → test (re-checked after revision 3)

| # | Mechanism | Proving test (planned) |
|---|---|---|
| 1 | No path from the three report doors reaches a counter mutator; the only reported-adjacent input to the counter is a **standby's** record over the control-plane channel | `TestAllowlist_ReportsNeverMoveTheCounter`; call-graph wall test |
| 2 | Serve iff in the record or released; record written only by own commits, an applied bundle, an adoption; arming reads etcd history, `ha_config.json`, a standby's stated record | `TestAllowlist_ServeRequiresAnAncestrySegment`; `TestLeaseResume_ArmsOnlyAfterAnotherHolder` (**R2-B1**, embedded etcd, with a plain-restart negative case and a control that restores the epoch-gap rule); `TestStandbyStatingUnknownLineageArmsTheLeader` (**R2-H4a**) |
| 3 | Counter operands are trusted state only; `versionPlus`; `commitLocked` refuses at the top; record write failure refuses the commit on HA-configured nodes only | `TestVersionAllocation_IgnoresFleetReports`; `TestCommit_RefusesInsteadOfWrapping`; `TestCommit_RecordWriteFailure_HAConfiguredRefuses_StandaloneContinues` |
| 4 | Unknown ⇒ `unchanged` to that node only; trusted needs no tag, so key loss freezes nobody; a dissenting node never blocks an adoption | `TestAllowlist_UnknownNodeKeepsItsConfig…`; `TestKeyLoss_TrustedNodesStillServed`; `TestAdoption_OneDissentingNodeIsKeptAlone` |
| 5 | Holds only from a valid tag that is not ancestry; tombstones and the horizon keep old lineages from ever being evidence; one hold per NodeID per gate, persisted and replicated; fast path on the committed version; caps; hysteresis | `TestAllowlist_OneNodeCannotFreezeDownloadGrowOrPage`; `TestCompactedLineageIsNeverEvidence` (**R2-H1**); `TestHold_BarSurvivesRestartAndFailover` |
| 6 | `(lineage, version)` plus a MAC over a digest of the committed bytes; closed versus capped ends; delta base binds on lineage; adoption needs digest, tag and prefix; no relabelling; resync trusts nothing until durable | `TestCappedSegment_ValidTagAboveIsEvidence_ClosedIsContradiction` (**R2-H2**, second-failover shape); `TestDigest_GoldenAcrossBuilds` and `TestPreserve_StoresCommittedBytesNeverRelabels` (**R2-H3**); `TestUnarmed_ValidTagOffRecordIsNotServed` (**R2-H4b**, incl. restore from backup); `TestResync_CrashLeavesNothingTrusted` |

### Provenance argument

- **Failover.** B's record is A's with A's open segment **capped** at `W`, written after that apply was
  durable. `(L_A, v ≤ W)` is ancestry; a valid tag at `(L_A, v > W)` is evidence.
- **Divergent histories.** A, partitioned, commits `(L_A, W+1…W+5)`. Its nodes present valid tags above
  B's cap: kept, held. A returns, preserves its committed bytes with tuple and record, marks
  `resyncing`, applies B's bundle, takes B's record. B adopts iff the bytes hash to the digest, the tag
  verifies and B's record is a prefix of the preserved one. A's live record plays no part.
- **Previous leader restarted before dying.** Its tail is on `L_A2`, absent from B's record and
  tombstones and above the horizon: valid tags are evidence; its preserved snapshot extends B's prefix.
- **A returns after B led (lease).** The history key names B: A arms. Nodes on `L_B` are evidence; B's
  preserved snapshot is adopted iff A's `last` is B's watermark, otherwise the operator decides.
- **Legacy split brain healed by re-standby (R2-H4).** B, now A's standby, states its preserved
  lineage `L_B`; A arms in place. If B preserved nothing, A stays unarmed and every node on `L_B`
  presents a valid tag off the record: `unchanged`, alert, never rolled back.
- **Restore from backup.** New lineage; the record is the backup's, with this node's earlier segments
  closed. Nodes holding later commits present a valid tag above a closed `last` (contradiction) or on a
  later lineage (not ancestry): `unchanged` on any gate, with the alert. Lineage-less nodes on an
  unarmed gate are still served by number — the remaining part of the tracked follow-up.
- **Restart.** New lineage, earlier segments closed, subject to the store-durability guard above.
- **Crash during a resync.** The record says `resyncing`; nothing is trusted.
- **Second failover (R2-H2).** C's record holds `L_A` capped at `W` (inherited, pinned because B's gate
  refers to it) and `L_B` capped at C's watermark. A node at `(L_A, W+3)` with a valid tag is evidence
  for C exactly as it was for B; each inherited gate's window and the bar travel in the bundle.
- **Old lineages (R2-H1).** A node returning after its lineage was compacted is trusted at or below the
  tombstone, unknown below the horizon — never a hold nobody can clear.

**Residuals.** (R1-L5) A hypervisor revert of a control plane's disk *and* memory resumes the same
activation with an older counter and can re-issue `(lineage, version)`; the digest makes it detectable
afterwards (contradiction alert), not preventable; unsupported. (R2-L6) A surviving leader that never
restarts, facing an ex-leader that preserved nothing, never arms: it relies on the unarmed
not-ancestry rule, which protects labelled nodes one by one and alerts, but does not hold operator
changes. (Owner-accepted) tag replay by a compromised node: at most one hold per armed gate, and only
with a tag for a version that really was committed off our ancestry.

### Wire and persistence

| Change | Compatibility |
|---|---|
| `ConfigSnapshot.lineage`, `.digest`, `.provenance_tag` | additive; older data planes ignore them |
| `known_lineage`, `known_digest`, `known_tag` on `GetConfig` / `GetConfigDelta`; the same three on the heartbeat | additive; an older control plane ignores them |
| `unchanged` reply: `committed_version`, `committed_lineage` | additive |
| delta reply: target lineage, digest, tag; ring entries: base lineage and version | additive |
| data plane last-good file gains the tuple (cleared by an untagged apply) | absent until the node applies a tagged snapshot |
| `HAStateBundle`: `ancestry`, tombstones and horizon, `provenance_keys_encrypted`, committed bytes; the gate gains the bar and the windows | additive; a bundle without ancestry leaves an empty record and refuses a planned handoff |
| `HASync` request: the standby's preserved lineage and record | additive; an older standby states none |
| preserved snapshot: committed bytes, tuple, record at demotion | one without them is never adopted |
| etcd: a non-lease history key beside the lease key | absent on first acquire: no arming |
| `ha_ancestry.json` replaces `ha_applied_version.json`; `cp_config_version.json` still written best-effort | the old watermark is **not** trusted as a cap; the floor is |
| provenance keyring, stored like the CA key | generated on the first activation of a build that has none |
| `ha_publish_gate.json` loses `foreign`, `foreign_ranges`, `foreign_raised`, `implausible`, synthetic gaps | old fields ignored; an armed gate from this branch's earlier builds loads as held |
| `ha_config.json` sticky facts gain token/term scope | an unscoped fact is honoured once and rewritten with its scope |

### Removed

`ForeignRanges`, `ForeignRaised`, `maxForeignReservationSpan`, `Implausible`, `reserveVersionsLocked`,
`reserveForForeignLocked`, `raiseVersionReserving`, `mergeRanges`, `raiseFloorForReservationsLocked`,
`ensureReservedVersionFloor`, the "Foreign" evidence list and its paging, synthetic gaps, evidence
versions in the promotion floor, "publish above every reported version", gap decisions by bare version
number, the blocklist fingerprint as an adoption veto, the epoch-gap arming rule, refutation, label
bootstrap, `ip:` labels as authenticated evidence, relabelling in `ledSnapshotToPreserve`, and the
separate non-fatal watermark file.

### Kept

The gate armed and durable before the role is visible; fail-closed persistence; evidence only from an
authenticated enrolled node (TLS-first; a heartbeat counts only for the sender's own node); the write
hold including IdP mutations; the live-leader refusal marker; `standbySyncedMu`; the consistent `HASync`
capture; `versionPlus`; lineage-bound adoption; the recorded-report rule; part C in full.

### Test plan (owner's acceptance criteria)

Each test gets a negative control that disables the one mechanism it proves.

1. *Adversarial reports*: `MaxInt64`, `MaxUint64` and beyond as raw JSON, negatives, non-numbers; every
   lineage, digest and tag shape (empty, malformed, oversized, truncated, unknown key ID, a valid tag
   replayed with another version or digest) on all three doors — no counter movement, no gate write for
   non-evidence classes, the right class, no panic.
2. *Repeated malicious reports*: 10^5 from one node, rotating everything, including one genuine replayed
   tag, concurrent with healthy polling — counter and ancestry file unchanged; gate file bounded; at
   most one hold, then barred, across a restart and a failover; alerts bounded; healthy replies
   unaffected.
3. *No unnecessary full downloads*, byte-counted: healthy nodes get `unchanged`; unknown, gap and
   contradiction nodes never receive a snapshot or a "resync"; after an arming each trusted node
   downloads exactly once; a plain lease-mode restart does not arm and does not jump (R2-B1).
4. *Cross-lineage collisions*: the same numeric version on two lineages — class, delta base on armed and
   unarmed gates, adoption prefix.
5. *Unknown nodes later crossed by ordinary commits*: still `unchanged` on an armed gate; served after a
   wipe or a bulk release.
6. *Ancestry record*: a crash at every step of a commit, a resync, an adoption and an arming;
   unreadable or missing file; write failure (HA-configured refuses, standalone continues; a failed
   `resyncing` write refuses the bundle); 65 activations with pins; 4200 activations for tombstones and
   the horizon (property: the trusted set only shrinks, the evidence set never grows by compaction);
   migration from the old files; the store-durability inventory, with a fault-injected silent loss.
7. *Arming and disarming*: lease resume against **embedded etcd** — same holder and epoch (no arm),
   another holder (arm), same holder with a different committed epoch (arm), no history key (no arm);
   legacy asserted authority; a standby stating an unknown lineage; disarm only after every NodeID is
   trusted or released; re-enrolment resets one entry.
8. *Capped and closed ends*: valid tag above a capped segment is evidence, at the second failover too;
   above a closed one is a contradiction alert and no hold.
9. *Digest and preservation*: golden bytes and digest across builds; verification over stored bytes
   only; a re-encoded or relabelled preserved snapshot is refused; the preserve path stores committed
   bytes.
10. *Concurrency* under `-race`: polling, commits, adoption, release, promotion, demotion, resume and
    in-place arming; the `HASync` capture is consistent; no bundle before the sync record is durable;
    `ha_config.json` writers (Codex P1, R1-L3).
11. *Recovery from a hold*: adoption once the previous leader returns (legacy and lease, including
    A(E1)→B(E2)→A(E3) committed under E3); a dissenting node kept alone; a stale preserved record is
    shown, never refutes; operator release; overflow release covers only nodes seen before it.
12. *Keys*: generation, mandatory persistence, sealed replication with bound associated data, the
    cached blob, bounded union with pinned references, key-ID collision, a lost key (trusted nodes
    still served), backup and restore, `--cluster-insecure` (classification yes, evidence never).
13. *Unarmed gate*: a valid tag off the record is `unchanged` and alerts once; restore from backup with
    a labelled fleet rolls nobody back; lineage-less nodes behave as today.
14. *Compatibility and upgrade order*: the three steps end to end; the pre-flight line; a refused
    planned handoff; an unplanned out-of-order failover recovered by the bulk release with its
    rolled-back count.

### Tracked follow-ups (out of scope here)

- **Restore from backup on an unarmed leader, for data planes that state no lineage**, stays a silent
  rollback as today. For a labelled fleet it is closed by the unarmed not-ancestry rule (R2-H4b).
- A data-plane "serve my last-good snapshot" RPC (*adopt from node X*) remains rejected.
- Encrypting the CA key and `K` at rest by default is a separate decision.

## Compatibility

A legacy HA leader that restarts while its standby is down or partitioned no longer leads until the
standby promises not to promote (automatic, on its next poll), the standby promotes and the node joins it
(automatic), or an operator promotes it. The `role`, `term`, `promise` and `promise_refused` fields of the
`HASync` request, the promise request in the starting answer, `ha_promise.json` on the standby, and
`standby_synced` and `former_standby_addr` in `ha_config.json` are additive. **Upgrade the standby
first:** an older standby never grants a promise; an older standby that receives `CULVERT_LEADER_REFUSED` counts it
as a failed round, as it did the unmarked refusal before. An older leader answers the revalidation probe
with its full bundle, which the probe's scaled deadline allows for; a newer leader answers it with
`{"leader_term": N, "revalidation_probe": true}`.

**Standby promise (rule 2): upgrade the standby first.** A new legacy leader resumes
on rule 2 only on a promise, which an older standby never grants (it reads the request as a plain
"starting" answer); the leader then joins the standby once it promotes (automatic failover) or waits
for an operator. An older leader with a new standby behaves exactly as before (it sends no request and
ignores the new poll fields). The `promise`, `promise_refused` poll fields and the request marker are
additive.
