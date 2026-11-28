# ADR-0064: HA restart authority (legacy) and the publication safety gate

- **Status:** Implemented: part C; part D with automatic reconciliation from the previous leader's
  preserved configuration and operator release as the exception path. Replicate-before-distribute is a
  rejected alternative. See "Implementation record" at the end.
- **Builds on:** ADR-0004 (legacy HA), ADR-0005 (fencing lease; its commit semantics are NOT changed here),
  contract `CLU-004`. Composes with ADR-0063 (state authority, draft).
- **Owner decisions (verbatim, abridged):** (C) "In legacy mode, a restarting leader must revalidate its
  authority before resuming leadership-dependent operations. Peer reachability alone must not be treated
  as proof of exclusive leadership. … If exclusive authority cannot be established in legacy mode, fail
  closed for leadership-dependent operations while preserving independent services wherever safe."
  (D) "Automatic state reconciliation with a publication safety gate: consistent state proceeds
  automatically; recoverable, verifiably authoritative state is reconciled automatically; conflicting,
  ambiguous or unrecoverable state holds publishing and exposes an actionable diff. Never silently
  overwrite newer fleet state or publish an unauthorized rollback. Leadership acquisition and publishing
  authorization must be separate concepts."

## Two concepts

| Concept | Lease mode | Legacy mode |
|---|---|---|
| **LeadershipHeld** | the etcd lease (ADR-0005, unchanged) | restart revalidation (part C) |
| **PublishAuthorized** | the publication gate (part D) | the publication gate (part D) |

A node may hold leadership and not be publish-authorized. The lifecycle surface owned by the early
listener work reads both from here: `haLeadershipHeld()` and `haPublishAuthorized() (ok, reason)`.

## Part C — legacy restart revalidation

**Today.** `resumeLeadershipAttempt` reads `role=leader` from `ha_config.json` and resumes. If the standby
promoted while the node was down, both lead ("BOTH may now lead").

**What can prove exclusive authority without a lease.** A standby that has not promoted runs no Control
Plane listener, so the restarted leader cannot ask it anything; an unanswered dial is equally a healthy
standby, a dead peer or a partition and proves nothing. The evidence that exists:

1. **No standby has ever synced** (`standby_addr` empty in the persisted config). No other node holds this
   cluster's state or CA, and CLU-004 forbids automatic promotion of such a node. → authority established.
2. **The peer polls us.** A standby only ever calls `HASync` while it is a standby; a node that promoted
   stops. An authenticated `HASync` from the recorded peer, received after this restart, is the peer's own
   statement "I am standby, of term ≤ T". The request now also carries `role` and `term` (additive). The
   resume completes inside that RPC and the same RPC is answered, so the poll that proves it is not counted
   as a failure by the standby. → authority established.
3. **The peer leads.** The restarted node dials the recorded standby address with `HASync`. An answer
   carrying `leader_term` ≥ ours means the peer promoted. → the node joins it as standby automatically
   (`enterStandbyResync`), idempotently, with no operator act. A term below ours is ignored (not leader of
   a later term).
4. **Neither.** → authority NOT established. The node stays in the existing HA-gated state (`intentGate`):
   no HA role, leader-gated RPCs refused, CA issuance refused, `/healthz` 503, admin mutations refused with
   an explicit reason, HA status shows `authority: revalidating`. Proxying with the last configuration,
   the admin UI (read), diagnostics and logs keep working. The attempt is retried with the existing capped
   backoff and paged once per episode (`ha_resume_unfenced`). An operator whose standby is permanently gone
   asserts leadership with the existing promote endpoint (audited, with a warning).

Residual, stated: a standby whose three polls are all lost in transit while the leader hears them is the
ADR-0004 asymmetric-partition case; only a fence closes it. Lease mode is unchanged; tests are added for
expiry during a slow start, a returning stale leader, asymmetric connectivity and partition heal.

## Part D — publication safety gate

**The defect.** A promoted node seeds its version above everything the old leader issued and publishes
what it holds. A data plane that had applied versions the standby never replicated is handed older
content at a higher version: a silent rollback.

**ADR-0005 constraint.** A promotion must commit a snapshot stamped with the new epoch before the epoch is
advertised. The gate therefore never blocks a commit into the store. It gates **distribution** (what
`GetConfig`, `GetConfigDelta` and `HASync` hand out) and **operator mutations**.

**Evidence.** `W`, the replicated watermark (`replicatedLeaderConfigVersion`, today memory-only); `P0`, the
first version this node committed as leader; both persisted in `ha_publish_gate.json` at promotion with
the term/epoch. Per data plane: `known_version` on every `GetConfig`/`GetConfigDelta`, and
`config_version`, `epoch`, `synced_fp` (blocklist only) on every heartbeat. From the previous leader, when
reachable: its committed snapshot, version, term and epoch over a new token-authenticated RPC
(`HAPeerSnapshot`). **Not available:** a whole-snapshot fingerprint from data planes, the epoch a version
was committed under, and any way to fetch a snapshot from a data plane.

**Classification, per data plane request with known version `k`.**

| Case | Meaning | Action |
|---|---|---|
| `k ≤ W` or `P0 ≤ k ≤ current` | consistent with this node's lineage | serve normally — no hold, no operator |
| `W < k < P0`, or `k > current` | the data plane holds state this node does not | answer **unchanged** to that data plane (it keeps what it has; never rolled back), record the evidence, enter **HOLD** |
| heartbeat epoch above ours | a newer leader exists | this node is stale: stop serving (lease: self-fence path; legacy: part C) |
| `known_version` absent while HOLD | old data plane, unknown state | `Unavailable` (keeps last-good); served normally when not held |

**HOLD.** Data planes consistent with this node keep being served its committed snapshot (never frozen).
Operator mutations are refused with the reason. `HASync` to standbys is refused, so a demoted leader's
newer state is not overwritten. Status, diagnostics and one alert carry the diff: watermark, own range,
and per node the reported version, epoch and blocklist fingerprint.

**Automatic reconciliation (RECOVERABLE).** While held, fetch `HAPeerSnapshot` from the previous leader.
Adopt iff the reply is authenticated, its term/epoch is the one this node last replicated from (below our
own), and its version is ≥ every version reported in `(W, P0)`. Adoption applies it through the normal
`applyHABundle` path, republishes at a new version, re-verifies the blocklist fingerprint against nodes
that reported it, sets `W` to the adopted version and releases the hold. Every step is idempotent: the
gate file records the phase; a restart resumes at the fetch.

**UNRECOVERABLE.** Peer unreachable, older build (`Unimplemented`), version below a reported one, two
fingerprints reported for one version, or a version above `current`: the hold stays, reconciliation is
retried, and the operator has one explicit, audited action — *publish as authoritative* (accept this
node's state; data planes ahead of it are then served and roll back). *Adopt from node X* is not
implementable: data planes cannot serve their snapshot (new evidence needed; see Open).

**One gate.** `haPublishAuthorized()` is the single predicate; ADR-0063's "no undeclared emptying" check
is consulted by the same function when that work lands, not a second gate beside it.

**Wire compatibility.** New request fields and the new RPC are additive. An old data plane that omits
`known_version` is served as today unless a hold is active. An old standby/ex-leader lacks
`HAPeerSnapshot`: the state is unrecoverable-automatically and held. The gate arms only on an HA
promotion; a standalone or never-promoted control plane behaves exactly as before.

**Availability cost.** Healthy failover: none. Data planes ahead of the promoted node: unchanged until
reconciled. Operator edits: refused during a hold. Old leader gone for good: operator release.

## Open (needs new evidence, not guessed)

- A data-plane whole-snapshot fingerprint and the epoch each version was committed under would let the
  gate verify adoption end to end instead of by version plus blocklist fingerprint.
- A data-plane "serve my last-good snapshot" RPC would make *adopt from node X* possible.

## Implementation record (2026-11-28)

**Implemented.** Part C as designed (`ha_legacy_authority.go`, `ha_write_gate.go`, contract `CLU-008`).
Part D: the gate (`ha_publish_gate.go`, contract `CLU-009`) with these refinements over the note above:

- The unaccounted range is a list of **gaps**, one per promotion, `(watermark, first own version)`. The
  first own version is recorded by the store at the promotion's first commit, not read afterwards, so a
  data plane that fetched that commit is never misread as ahead.
- **HASync stays served during a hold** and the bundle carries the gate. A standby keeps it and starts from
  it when promoted, so a hold and every open gap survive a second failover. Refusing HASync would have made
  the standby stale after 10 minutes and removed failover capacity exactly when the cluster is degraded.
- **Operator release** (`POST /api/cluster/ha/publish-release`): shows the diff, is audited and idempotent,
  publishes above every reported version (a data plane ignores a version not above its own), and is refused
  with `ha_reconciliation_possible` while the previous leader is reachable unless `force` is set.

- The gate is in force only while the node is an HA leader; a gate file left by an earlier leadership does
  nothing on a node that is now standalone or a standby, and the in-memory state follows the file.
- **A leader without the lease distributes nothing** (`haDistributionRefused`): `GetConfig`,
  `GetConfigDelta` and `HASync` answer `Unavailable CULVERT_PUBLISH_NOT_AUTHORIZED`. That predicate, not
  `haPublishAuthorized`, is what a blanket listener refusal must key on.

**Limit of detection.** A gap exists only when the promotion's first version is more than one above the
watermark, which the wall-clock seed normally guarantees. A promoted node whose clock is behind the old
leader's version counter numbers its first version `watermark+1` and cannot tell an ahead data plane from
its own; that case is undetected, as today.

**Automatic reconciliation (implemented, `ha_publish_reconcile.go`).**

- *Preserve before overwrite.* A leader that is demoted — self-fence, a foreign lease holder observed, a
  restart that finds the peer leading — writes its committed snapshot with version, term and epoch to
  `ha_preserved_snapshot.json`, atomically, before it enters standby (`enterStandbyResync`). A resync never
  deletes it; only a later demotion from a later leadership replaces it.
- *Fetch.* `HAPeerSnapshot`, a new `ConfigService` RPC: HA-token authenticated exactly like `HASync`, not
  leader-gated (the node that answers is by construction not the leader), answered only by a Control
  Plane. Nothing is ever fetched from a data plane; its reported version is evidence only.
- *Adopt only when all hold:* the preserved version covers every version reported in a gap; the fleet
  reports no conflicting generations; the new leader's committed content is still what its promotion
  published (no own configuration commits since); the preserved term is below ours and, with a lease, its
  epoch too; and `applyConfigSnapshot` accepts it — the same validation as every other snapshot door,
  including the ruleset gate. It is then published as a new version above every reported and known version
  (CLU-002), the hold is released, and `cluster.ha-auto-reconcile` is audited with the diff.
- *Otherwise* the hold stays, `reconcile_note` on the status says why, the attempt is retried every 15 s,
  and the operator release remains the exception path.
- *Idempotence.* The gate file records phase `reconciling` and the version being adopted before anything
  is applied. A crash after the apply or after the publish leaves a held gate; the resumed attempt applies
  and publishes the same content and releases. The "no own commits" check is skipped only when resuming
  that journaled adoption — operator mutations are refused for the whole of a hold, so nothing else can
  have changed the content.

**Admin writes during a hold are refused, on purpose.** A configuration change accepted while two
lineages are unreconciled would be a commit of the new leader's own, which turns a recoverable state into a
conflicting one. They are refused with 503 `ha_write_hold` and the reason; reads, authentication,
diagnostics and the HA endpoints stay available.

**Version seed.** A promotion raises the version counter to at least
`max(watermark, store version, every inherited reported version) + 2^20` before its first commit
(`haPromotionVersionJump`). The first own version is therefore above the watermark, above every version
seen in a bundle (the watermark is ratcheted by every bundle, applied or refused) and above every reported
version known at promotion, whatever the clocks say. Without it a promoted node whose clock is behind the
previous leader's counter numbers its first version `watermark+1` — the number of the previous leader's
next, unreplicated version — and the two are indistinguishable (shown by the negative control of
`TestPublishGate_PromotionVersionJumpMakesTheGapClockIndependent`: first own version 1 against a watermark
of 4242). The earlier "Limit of detection" paragraph is superseded by this.

**Rejected alternative — replicate-before-distribute** (the leader distributes to data planes only versions
its standby has acknowledged). Rejected for two reasons:

1. *It moves an ADR-0005 invariant.* ADR-0005 advertises a new epoch only once a COMMITTED snapshot carries
   it, because data planes ratchet to the epoch and reject snapshots stamped below it. Distributing an
   older, standby-acknowledged snapshot while the committed one carries a new epoch hands data planes a
   snapshot stamped below the epoch they have just ratcheted to.
2. *It is complete only if the standby's freshness window is tied to the leader's wait bound.* The leader
   must stop waiting for a silent standby at some bound, or one dead standby stalls all distribution; after
   it, a standby that is still eligible to promote can take over without those versions. With the
   10-minute window an urgent block is delayed up to 10 minutes whenever the standby is down; a short bound
   means shrinking the S4 window to about a minute, a lease-path change that removes automatic failover for
   standbys that lost contact slightly earlier.

**GUI parity.** The legacy HA panel shows the authority state, the hold with its per-node diff and
`reconcile_note`, and the promotion warning. The release action is API-only. The React cluster view shows
none of it yet; the deferral is recorded in `docs/design/FRONTEND-FEATURE-PARITY.md` (FE-V30).

**Possible future evidence (not built; adopting state from a data plane is a security-boundary change):**
a whole-snapshot fingerprint and the commit epoch per version in the heartbeat; a data-plane RPC that
serves its last-good snapshot.

**Standby accounting of a live leader's refusals (interface with the early listener).** A legacy standby
classifies a failed `HASync` (`haLeaderAnswerOf`): `CULVERT_NODE_STARTING` — alive, does not count toward
the failover threshold and does not refresh the last-sync time, for at most `haPromoteFreshnessWindow/2`
of an unbroken run of such answers, after which they count as failures (a leader hung in start-up must
not block failover; the bound keeps a standby that was synced when the leader went down eligible; the late
leader then revalidates and joins the promoted peer); `CULVERT_PUBLISH_NOT_AUTHORIZED` — sent only by a node that holds the
leader role without the lease, so possibly a stale leader: does not count, within the same bounded grace
and clock as a starting answer (unbounded, a stale holder would block a legacy standby's failover for
ever; a legacy leader never sends it, so the bound costs a healthy pair nothing); `PermissionDenied` — alive. Lease mode counts every failed round, as
before: `Acquire` decides.

**Open interface point.** The listener must not refuse `GetConfig`, `GetConfigDelta` or `HASync` merely
because `haPublishAuthorized()` is false: during a hold the gate itself answers each data plane (consistent
ones are served, ahead ones are told unchanged) and `HASync` stays served so the standby stays eligible and
inherits the hold. A blanket `CULVERT_PUBLISH_NOT_AUTHORIZED` refusal there would freeze consistent data
planes, which the owner ruled out.

## Review round (2026-11-28): rules that changed

These supersede the corresponding statements above.

**Adoption is bound to the lineage that issued the evidence.** A snapshot being numerically newer and from
an older term proves nothing: on a double failover the previous leader's preserved snapshot has a far
higher version, an older term, and exactly the content the current leader already distributes — adopting
it rolled back the data planes that were ahead. A candidate is adopted only if (1) all held evidence lies
in ONE gap; (2) the candidate's version lies inside that gap, at or above every reported version, and a
node reporting that exact version states no different blocklist fingerprint (the fingerprint covers only the
blocklist, so a match is a veto check, never a substitute for the version binding: an older snapshot with the
same blocklist and older policy would otherwise roll the ahead nodes back); (3) its content differs from what this
node distributes; (4) term and epoch are older; (5) this node made no commits of its own; (6) validation
accepts it. Candidates are this node's OWN preserved snapshot (a node that led, was demoted and leads
again holds its earlier leadership's state there) and the peer's. An adoption closes only the evidence's
gap, up to the adopted version; every other gap, and the rest of that one, stays open.

**A restarted leader preserves from its stores.** A legacy leader that restarts publishes nothing before it
resumes. When it joins a promoted peer it preserves its loaded stores at the version its durable version
floor records, which is the last version it issued.

**The gate is armed before the leader role is visible.** `promote()` arms and persists the gate between the
activation and the exposure. A promotion whose gate cannot be made durable does not proceed (the activation
is undone and the node stays a standby). The version jump happens after the lease is acquired, and is
undone if the promotion commits nothing.

**The watermark is the last APPLIED leader version** (`ha_applied_version.json`, written beside
`markSyncOK`), not the highest version seen in a bundle, which is advanced before the apply.

**Evidence comes only from authenticated nodes.** A version claim counts only from an enrolled, non-revoked
node under its own ID (config requests by certificate, heartbeats by `verifyNode`). A certificate-less
bootstrap caller is served as before and its claim is ignored. With `--cluster-insecure` no caller is
authenticated at all and the peer address is the label.

**Persistence fails closed.** `ha_config.json` records `publish_gate_armed`. If the gate file is then
missing or unreadable, the gate is armed and held with `state_unreadable`, nothing is adopted
automatically, and the operator release is the way out. On a node that was never promoted a missing file
means no gate. A failed save keeps the state in force in memory, is retried on every use, and shows
`durable: false`.

**Only gap evidence holds.** A report above everything this node has issued is another lineage: that node
is answered unchanged, paged once and listed under `other_lineage_nodes`, and nothing else changes — one
data plane cannot freeze the cluster. Evidence from an unenrolled or revoked node is dropped, and a hold
with no evidence left is released. A node that states `known_version: 0` is served during a hold; only a
request that states no version at all (an older build) gets `Unavailable`. Data planes now always send the
field.

**Legacy restart authority.**
- "No standby ever synced" rests on `standby_synced` in `ha_config.json`, written BEFORE the first bundle is
  answered (no record, no bundle) and independent of `standby_addr`.
- The peer is probed first whenever an address is known, and a peer that answers as leader of ANY term is
  joined — including a never-synced standby an operator promoted by hand.
- A standby's poll counts as evidence for 30 seconds and is reset when a resume attempt ends.
- The poll that establishes authority is answered at once with the starting status; the resume runs in the
  background, so resume latency is never a failed round for the standby.
- **Limit:** restoring an older `ha_config.json` from a backup loses `standby_synced` and
  `publish_gate_armed`; after such a restore, promote or release deliberately.

**Also.** A SIGHUP configuration reload obeys the write hold. The promotion exception to "publishing needs
leadership" covers only the activation callback. The hold page is dispatched outside the gate lock.

**Left as documented.** A peer without `HAPeerSnapshot` (an older build) cannot be reconciled with
automatically: operator release. An older standby ignores `publish_gate` and does not inherit a hold.

## Review round 2 (2026-11-28): rules that changed

- **A blocklist fingerprint never binds a candidate to a lineage** (it covers only the blocklist). The
  binding is the version inside the evidence's gap; a fingerprint a node states for that exact version is a
  veto when it differs.
- **The watermark and the inherited gate are one durable record** (`ha_applied_version.json`: applied
  version, `lineage_recorded`, `inherited_gate`). After a standby restart a promotion starts from the
  previous leader's gaps and hold exactly as it would have without the restart. A durable version with no
  lineage record behind it is an unknown lineage: the gate opens from version 0.
- **Adoption is decided on the live gate.** The gate is re-read after the candidates are fetched, under the
  mutex the operator's release also takes, and evidence is resolved against the live list: a report the
  adopted snapshot does not explain (another gap, a higher version, a different fingerprint at the adopted
  version) stays recorded and keeps the hold.
- **Other-lineage evidence is sticky and releasable.** A recorded report above this node's versions decides
  for that node and version until resolved — also after this node's counter passes it — and
  `POST /api/cluster/ha/publish-release` accepts a gate whose only evidence is another lineage, audited. It
  remains not a hold: admin writes and other data planes are unaffected.
- **A leader that restarted in lease mode preserves its last commit under a grant.** The version floor
  (`cp_config_version.json`) also records `epoch` and `epoch_version`; the boot publish carries no epoch and
  is not what is preserved. The lineage check still refuses an epoch-less snapshot.
- **A live leader's refusal is an answer.** When the leader cannot persist the standby-sync record it
  refuses with `CULVERT_LEADER_REFUSED`; a standby counts that as an answered round, with no bound (the
  fault may outlast any grace and the leader is alive throughout). Only the first durable write of the
  record gates a bundle; a failed `standby_addr` save never does. An older standby build does not know the
  marker and counts such rounds as failures.
- **Caller identity.** TLS is inspected first. The address label applies only to a connection with no TLS
  at all; with TLS — including `--cluster-insecure` beside configured certificates — only an enrolled
  certificate identifies a node.
- **The write hold covers IdP profile mutations** (`POST /api/idp`, `PUT`/`DELETE /api/idp/{id}`,
  `POST /api/idp/legacy-ldap/import`): they publish `ConfigSnapshot.IdPProfiles`. Login, logout, password
  change, IdP discovery and connection tests are not refused. A sweep of the other ungated domains (auth,
  support, dashboard, setup, observability, governance) found no other handler that publishes or changes
  snapshot content.
- **Small.** A hold released because its evidence is gone is audited. An unreadable gate is released
  without a force flag (nothing can be adopted automatically). The in-memory `standby_synced` follows the
  persisted value across a promotion and a demotion.

## Review round 3 (2026-11-28): the rule the gate decides by

**A recorded, unresolved report decides first.** The gate keeps what each node reported. A node with a
recorded report keeps its configuration — before the gaps are consulted and before "above the current
version" — because those ranges move with every release, adoption and commit, and a node that was
recorded as holding state this node lacks does not stop holding it because a counter moved. A report is
resolved only by:

- an operator's release that covers it (that node, at that version, is then listed as released and
  served);
- an adoption that explains it;
- pruning (the node is no longer enrolled, or is revoked);
- the node itself stating that it holds nothing (`known_version: 0`).

A node that reports a different version is updated in place and stays recorded, in a gap or on another
lineage alike.

**A release covers exactly the recorded reports.** `POST /api/cluster/ha/publish-release` resolves the
reports recorded when it runs — captured under its lock, returned in the response and written to the audit
entry — and nothing else. The gaps, the watermark and the first own version do not change (only an
unreadable gate's synthetic gap is dropped). A node that reports a gap version afterwards holds
publication again. A release whose only evidence is another lineage therefore changes nothing about the
previous leader's lineage.

**Versions this node jumps over are another lineage.** A release or an adoption publishes above every
reported version; the range it skips was never issued here and is recorded, so a later report from it is
treated like one above the current version (kept, paged, listed, no hold).

**An adoption never moves a bound past a report it does not explain.** A report that arrives while a
snapshot is being adopted, at or below the adopted version and not explained by it, keeps the gap bound
where it was and keeps the hold. The reports the adoption does explain are covered explicitly.

**Also.** IdP profile paths are gated by HTTP method (POST, PUT, PATCH, DELETE), so IdP reads stay
available during a hold. Heartbeat evidence needs the node's own TLS identity. The reconciliation fetch
runs without the mutex the release takes. A promotion's version floor includes inherited other-lineage
versions.

## Review round 4 (2026-11-28): reserve before the counter moves

**This node never issues a version number another lineage has used, and a reservation is on disk before
the counter moves.** Round 3 recorded the range a release or adoption skipped *after* it had raised the
counter and committed, and bounded it by the version read after the publish. Three failures followed
from that order, and a fourth from not reserving at all when an other-lineage report is recorded:

- a crash between the commit and the gate save left the jump durable and the range lost;
- a commit that landed concurrently with the publish fell inside the range, so a version this node
  issued and served was classified as another lineage's;
- an other-lineage report is not a hold, so ordinary commits walked one by one through that lineage's
  numbers, and an unrecorded node of that lineage was then served.

One mechanism replaces it. `reserveVersionsLocked(target)` runs under the gate lock and calls
`ConfigStore.raiseVersionReserving`, which, under the store's own lock, hands the counter's previous
value to a callback that appends the range `(previous, target]` to the gate and saves it, and moves the
counter only if that save succeeded. The range is therefore bounded by the counter's own previous value
and by the value it is raised to — never by a version read after a publish — and a reservation that
cannot be saved moves nothing (a release then publishes nothing and reports the error).

- **On an other-lineage report at F** the counter is raised to F plus the promotion jump (2^20), and the
  skipped range is reserved. A recorded node that later reports beyond the reserved range reserves
  again. A reservation that could not be saved is retried on that node's next report.
- **A release and an adoption** reserve the same way before they publish.
- **After a restart** the counter is raised above every reserved range when the gate is loaded, and the
  gate is loaded before the first publish: a reservation is durable the moment it is made, the counter
  only with the next commit.
- **A promotion** that inherits reserved ranges numbers its first own version above them.

Reserved ranges that touch or overlap are merged, and the list is bounded (32; beyond that the two
nearest are joined, which reserves the versions between them as well — the conservative direction).
The disk write happens under the store's version lock; it occurs only when an other-lineage report is
first recorded or a release has to jump, never on an ordinary commit.

**An unreadable gate's synthetic gap is marked, and a release drops only that one.** The gap that stands
for "everything is unaccounted for" carries `synthetic: true`. Releasing an unreadable gate used to drop
every gap, including a later promotion's own, well-known one.

**An HA bundle carries a consistent pair.** `HASync` reads the committed configuration and the gate
together under the mutex a release and an adoption hold while they apply, publish and update the gate
(two reads; the bundle is built outside it). Read separately, an adoption between the two paired the
pre-adoption configuration with the post-adoption gate, and the standby recorded that pair as its
lineage.

**No bundle leaves before the standby-sync record is durable.** The check and the first save of
`standby_synced` are one critical section under a dedicated mutex, and the in-memory flag is set only
after the save. Previously the flag was set first, so a second `HASync` that overlapped the first save
was answered while the record was not yet on disk; a leader that crashed then would have restarted
believing no standby had ever synced.

**Also.** Released reports of nodes that are no longer enrolled, or are revoked, are pruned with the
other evidence. The HA status shows `released_reports` and `other_lineage_ranges`, since both decide
verdicts. The state a release returns shares no slice with the live gate on any path.

**A data plane's report moves the counter only within a budget.** A version is a number a data plane
states about itself. Reserving up to "reported + 2^20" with no bound would let one compromised enrolled
data plane report a version near the top of int64 and push this node's counter there (or wrap it); data
planes accept only versions above their own, so the fleet would stop taking configuration. Two rules
close that:

- *Arithmetic refuses instead of wrapping.* One helper (`versionPlus`) computes every jump and
  reservation target — the other-lineage record, a lineage that moved on, a release, an adoption, the
  promotion floor and the inherited floor — and a reservation whose exclusive upper bound would wrap is
  refused.
- *`maxForeignReservationSpan` = 16 promotion jumps (2^24).* It is a cumulative budget per armed gate
  (`foreign_raised`): the total distance data-plane reports have moved the counter. A report whose
  reservation would exceed what is left reserves nothing. Why this size: a real other lineage is a
  control plane whose counter was seeded from the wall clock in seconds and moved 2^20 per promotion,
  so it lies within clock skew plus a few jumps of this one; 2^24 covers about 194 days of skew or
  sixteen promotions. The whole budget is under one hundredth of today's wall-clock seed and 2^-39 of
  the version space. Because it is cumulative, neither one node's repeated, increasing reports nor
  many nodes can walk the counter past it; a new promotion arms a new gate and a new budget.

A report beyond the budget is recorded as usual — that node alone is kept on its configuration, never a
cluster hold — marked `implausible`, logged and paged with the node and the version. The counter does
not move and no range is reserved. A promotion that inherits such an entry ignores it for its version
floor.

**A release is never stuck on an implausible entry.** Its publish version and its reservation ignore
implausible entries; it still resolves them, and names them in the response (`implausible_nodes`) and
in the audit entry with the remedy. A data plane that claims such a version will not accept a snapshot
numbered below it: the remedy is re-enrolment or a wipe of that node, not a rollback of the fleet.

**Operational consequences.** A plausible other-lineage report moves this node's counter about 2^20
past the reported version, at most 2^24 in total per gate. Version numbers are opaque and monotonic,
so this has no effect on consistent data planes; the ranges are visible under `other_lineage_ranges`.
A genuine other lineage further away than the remaining budget is treated as implausible: its nodes
stay on their configuration and are paged, and ordinary commits could in time reach its numbers — at
one version per commit across more than 2^24 versions, and each of its nodes that reports is recorded
and kept.

### Upgrade note

A standby that is upgraded to this version and restarts has no lineage record until its first successful
sync after the restart. If the leader is lost in that window and the standby is promoted (manually: it is
not eligible for automatic promotion before a sync), its gate opens from version 0 and every data plane
that reports a version is held. That is deliberate — an unbacked watermark is not trusted — and it is the
same fail-closed outcome as a standby that never synced. Let an upgraded standby complete one sync
(`last_sync_ok` on `GET /api/cluster/ha`) before taking the leader down.
