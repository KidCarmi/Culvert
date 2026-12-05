# ADR-0005: Safe automatic HA failover via a fencing lease in etcd

- **Status:** Accepted, **PROGRAM COMPLETE — S0–S5 SHIPPED** (S1–S5: 2026-07-03, after the
  ADR-0002 decomposition program completed). Design adversarially reviewed and revised from a
  hand-rolled witness to an **etcd-backed fencing lease** (maintainer: "do it like the big
  stable vendors" + self-hosted → etcd). S5 wired the operator surface (flags/YAML/compose/GUI/
  runbook), so the mechanism is live wherever `--ha-etcd-endpoints` is set; nil provider = legacy
  ADR-0004 behavior, byte-identical. **F4 posture: documented bounded-LWW (option A)** — not
  state-in-etcd. **Closes RISK-001.**
- **Safety posture:** lease mode gives safe AUTOMATIC failover (Acquire-gated promotion, self-fence,
  epoch-fenced writes); legacy mode keeps the ADR-0004 safe-by-default posture (manual failover,
  explicit promote, planned handoff, term-visible `/healthz`).
- **Date:** 2026-07-01
- **Deciders:** Chief Engineering Advisor (proposed + revised); project maintainer (chose etcd + LWW-A).
- **Builds on:** ADR-0004 (HA Slice 1 — merged, PR #525). This is the deferred automatic-failover
  mechanism ADR-0004 left open. **Closes** the residual of **RISK-001** once implemented.

## Context — what Slice 1 left open

ADR-0004 made 2-CP HA safe-by-default (manual failover) + honest (`/healthz` term) + added an explicit
promote primitive, but did **not** provide safe *automatic* failover on unplanned leader loss: a
witness-less 2-node cluster provably cannot. The prior **DP-quorum** attempt was killed by adversarial
review (no single authority, no total order → F1 stale-quorum dual-majority, F2 two independent
denominators, F4 silent data loss, F6 ungated issuance, F7 term-tie).

## Decision — a fencing lease held in etcd

A single cluster-wide **lease** with a monotonic **epoch** (fencing token), arbitrated by **etcd** — a
Raft-backed, strongly-consistent store. This is the industry-standard self-hosted leader-election
backend (it is what Kubernetes itself runs on; k8s' own `coordination.k8s.io` Lease sits on etcd).
**We do NOT hand-roll consensus** — the whole point of "like the big stable vendors" is to stand on a
proven Raft implementation, not write one.

### Why etcd (and why not the hand-rolled witness that this ADR originally proposed)

The first draft proposed an embedded, hand-rolled "witness." Adversarial review (below) showed its
durability model is the load-bearing risk (Finding 5: disk-loss → epoch reset → split-brain, or
refuse-to-start → liveness trap). etcd **structurally retires that**: its lease + key **`mod_revision`**
give a durable, network-replicated, strictly-monotonic fencing token with correct restart semantics,
and etcd — not a CP wall-clock — is the lease-time authority. The embedded witness is dropped (kept
only as a documented, single-arbiter, air-gapped fallback behind the same interface, if ever needed).

### `LeaseProvider` interface (etcd is the default implementation)

```
Acquire(candidateID)      → (granted, epoch, holder, leaseValidFor)   // grants + bumps epoch iff free/expired
Renew(holderID, epoch)    → (ok, leaseValidFor)                       // keepalive; fails on stale epoch (⇒ lost)
Read()                    → (holder, epoch, leaseValidFor)            // for /healthz + puller-trust
```

etcd mapping: a lease-bound key `/culvert/ha/leader` whose value is the candidateID; the **fencing
token `epoch` is the key's `create_revision`** (strictly monotonic across the etcd cluster's life,
survives etcd restarts, cannot go backwards). `Renew` = etcd lease keepalive; a `Renew` whose
`create_revision` no longer matches ⇒ this node lost the lease. Backend-agnostic so k8s-Lease /
object-store can be added later.

etcd is a SPOF **for failover, not for serving** — a lost etcd freezes *new* failovers, not the
current leader's serving. Operators run etcd on its own failure domain (or a 3-node etcd for real HA);
this is the standard, understood trade and is strictly safer than today (no safe auto-failover at all).

### Leader / standby / failback (unchanged in shape from the witness design)

Leader holds + keepalives the lease; **write authority is gated on a locally-valid lease AND
re-validated at commit time** (see Finding 3/4). On keepalive failure it **self-fences** (stops
writing, then demotes to read-only standby). Standby, on leader loss, calls `Acquire` — granted only
once the old leader stopped keepaliving (died or self-fenced) — and promotes with the new epoch.
Reconnecting old leader → `Renew` fails → demote + resync **from the standby's recorded address (S0)**.

## Adversarial review findings (2026-07-01) — and how this revision answers them

The review of the original (hand-rolled-witness) draft found the shape correct (it does close F1/F2/F7
— single authority + monotonic token) but four claims over-stated and one path non-implementable.
Recorded so implementation cannot forget them:

| # | Finding | Sev | Resolution in this revision |
|---|---|---|---|
| 1 | **Failback has no sync target** — the leader never recorded the standby's address (ADR-0004 asymmetry), so a demoted leader has nowhere to resync from. | CRIT | **S0 (blocking prerequisite):** HASync request carries the standby's advertised address; the leader records it. Failback + puller-trust both need it. Nothing else starts until S0 lands. |
| 2 | **Issuance ungated / DPs have no reference epoch** — `Enroll`/`SignCSR`/`RenewCert`/`SyncRevocations` have no HA gate, and DPs pick a CP by reachability and never learn the epoch, so a zombie leader keeps signing with the shared CA. | CRIT | **S3:** propagate the current epoch to DPs (ConfigSnapshot + heartbeat reply) and gate all four issuance RPCs on a locally-valid lease; DPs reject issuance stamped below their last-seen epoch. The fencing token is only real once the *recipient* knows it. |
| 3 | **Wall-clock lease + GC/CPU pause** defeats the timing "theorem" (self-fence code is what's frozen). | HIGH | Gate writes on **etcd-confirmed** remaining lease (keepalive round-trip), and **re-validate the token at commit**, forbidding a commit unless a keepalive was confirmed within `TTL − maxWriteLatency`. etcd is the clock, not the CP. |
| 4 | **F4 narrowed, not closed** — admission-time check + async pull + destructive `ImportFullState` still silently eats the leader's last pre-fence writes. | HIGH | **Accepted as bounded-LWW (option A):** document a failover data-loss window of ≤ un-replicated interval; commit-time fencing minimizes it. Full closure (state-in-etcd) is recorded as a future phase, explicitly NOT done now. |
| 5 | **Hand-rolled witness durability** — disk-loss → epoch reset → split-brain, or refuse-to-start → liveness trap. | HIGH | **Dissolved by using etcd** (durable, Raft-replicated, monotonic `create_revision`). This finding is the main reason the backend changed. |
| 6 | **Two epochs** (`term` vs lease) + the old 15s HASync-miss auto-promote survives alongside the lease. | MED | **S2/S4:** collapse `term` into the etcd epoch (single monotonic value, witness-assigned; delete unilateral `term++` and `seedTermFromLeader`'s term role); **delete the 15s `onMaxFail` auto-promote trigger** — promotion is gated ONLY on `Acquire`. |
| 7 | **Zombie leader serves a stale bundle** to a puller (HASync is pull; the fence was described on the wrong side). | MED | **S3:** the *puller* reads the current epoch (etcd `Read`) and rejects any bundle stamped below it before `ImportFullState`. |
| 8 | **3-way partition / pull staleness + flap** — a standby can `Acquire` then promote on stale state; flapping links churn. | MED | **S4:** freshness gate — refuse to promote on a bundle older than a threshold; add hysteresis to self-fence. |

## Scope — implementation slices (each behind green CI)

- **S0 — peer-address (BLOCKING prerequisite).** HASync request carries the standby's advertised
  address; the leader records it in `HAState`/`ClusterStore`. Small, testable, and unblocks failback +
  puller-trust. *Nothing else starts until this lands.*
- **S1 — `LeaseProvider` + etcd impl.** Interface + etcd client (lease + `/culvert/ha/leader` key,
  `create_revision` = epoch). Integration-tested against an embedded/test etcd; Culvert-side logic
  unit-tested against a fake `LeaseProvider`. New dep: `go.etcd.io/etcd/client/v3` (justified by the
  maintainer's etcd decision; recorded in go.mod).
- **S2 — leader keepalive + self-fence + demote; collapse term→epoch.** Wire `Acquire` into promote;
  keepalive loop; the new demote path; write-authority gate = locally-valid lease **re-checked at
  commit**; `/healthz` surfaces `epoch` + `lease_valid`.
- **S3 — epoch fencing at every write sink + DP propagation.** Stamp epoch on HASync bundles (puller
  rejects stale via etcd `Read`); gate `Enroll`/`SignCSR`/`RenewCert`/`SyncRevocations` on a
  locally-valid lease; propagate epoch to DPs (ConfigSnapshot + heartbeat) and have DPs reject
  below-epoch issuance. The F6 closure — most invasive; every sink audited.
- **S4 — standby acquire-on-loss + failback + freshness gate.** Replace the (deleted) 15s trigger with
  `Acquire`-gated promotion; reconnecting-leader → demote + resync from the S0-recorded address; refuse
  to promote on stale state; self-fence hysteresis.
- **S5 — config/flags/compose/GUI/docs.** `--ha-etcd-endpoints` (+ TLS), the etcd service in
  `docker-compose.yml`, epoch/lease status in the HA panel (GUI parity), operator runbook incl. the
  **documented LWW window**, evidence tests re-pinned, ADR-0004/RISK-001 updated.

## Implementation log

### 2026-11-24 — Addendum (owner decision): the S4 synchronization gate also governs legacy auto-failover

**Owner decision:** "Legacy auto-failover — approved as a separate PR. Enforce equivalent synchronization
eligibility guarantees across legacy and lease-based failover paths."

**What was wrong.** S4's freshness gate (Finding 8) lived inside `leaseAutoPromote` only. The legacy path
(`--ha-auto-failover`, no lease) promoted after three failed sync rounds with no synchronization check: a
standby that had never completed a sync — or whose every bundle had been refused (POL-005, IdP sync,
over-cap, CA decrypt) — became leader on its own empty state, and its activation publish handed every
data plane a configuration with no policy rules and an empty blocklist at a fresh version. Reproduced
through the real loop (`ha_failover_sync_eligibility_test.go`, negative control against the previous code).

**Decision.** One predicate, `haSyncIneligibility(lastSync, now)` in `ha_failover.go`, called by both
automatic paths through `refuseAutoPromoteUnsynced` — the lease path's check was extracted, not copied,
so the guarantee is equal by construction. Eligible ⇔ `lastSyncOK` is set **and** not older than
`haPromoteFreshnessWindow` (10 min, the existing S4 constant; no second threshold). `lastSyncOK` is
written only after `applyHABundle` returned true for a bundle that passed the puller-side epoch check.

**Unchanged.** Every lease-path decision (same checks, same order, same log lines), ADR-0005 commit
semantics (`promote()`, `commitGrant`, `exposeGrantLocked` are untouched), the planned handoff (already
honoured only in a round that applied), and manual promotion's bypass of the gate.

**Changed for legacy mode.** An ineligible standby stays a read-only standby and keeps retrying the sync.
It logs the refusal each round on the lease path's line, fires `ha_manual_failover_required` once per
outage (the operator action is the same: decide whether to promote), and `GET /api/cluster/ha` /
`/api/cluster/status` carry `auto_promote_blocked` with the reason — evaluated live, so a standby that is
not failover-ready says so *before* the leader is lost (both modes). Data planes get no configuration from
it — a standby that was never promoted runs no Control Plane listener, so their polls fail to connect
(a demoted ex-leader's listener stays up and answers `Unavailable`) — and keep their last applied
configuration.

**Manual promotion** stays the break-glass and is never refused on these grounds. It was silent about
what it promoted on (the S4 comment claimed it "logs the staleness"; it did not). It now logs the
override, returns a `warning` field and records it in the `cluster.ha-promote` audit detail when the
standby is ineligible. No request field, status code or precondition changed.

**Availability trade-off, accepted.** A legacy pair whose standby has not synced within 10 minutes — or
at all, or since the standby's last restart — no longer fails over automatically. The evidence is
in-memory only: `ha_config.json` records no sync, so a healthy standby that restarts and loses its
leader before its first post-restart sync waits for an operator. Lease mode has always behaved this way.
Persisting the last-sync instant would shorten that window in **both** modes and is therefore a
lease-path change — left for a separate owner decision.

**Follow-up 1, same day — a round the leader answered is not an unreachable round (legacy mode).**
The standby loop counted every round that did not apply toward the three-failure threshold, including a
round in which the leader *answered* and the standby refused or failed to apply the bundle. A standby
that synced at T and then met a ruleset it refuses promoted three ticks later (its sync was seconds old),
against a live leader that nothing fences in legacy mode. `syncFromLeader` now reports whether the RPC
returned a reply; in legacy mode `countSyncFailure` does not count such a round, resets the streak (it
means *consecutive rounds without contact*) and reports the stall through `noteRefusedRound` — the same
decision, for the same reason, as the CHAOS-25 contained-panic round, and the same fire-once
`ha_sync_panic` alert, plus `sync_refused` on the HA status and a failing cluster diagnosis.
**Lease mode is unchanged and still counts every failed round**: a leader that answers after losing the
fence is the one a standby must replace, and `Acquire` arbitrates. Limit: only a returned reply counts
as an answer, plus (ADR-0064) a `PermissionDenied`, the leader's "starting" refusal and its marked
`CULVERT_LEADER_REFUSED` refusal; any other gRPC status is still counted as unreachable.

**Known limit — very large bundles.** Staleness is measured when the threshold is reached, not when the
outage began. The HASync deadline scales with the last bundle size up to 300 s, so against a leader
that accepts connections and never answers, three rounds can take up to 15 minutes and a standby that
was synced when the outage began can be past the 10-minute window at the threshold; it then waits for
a manual promotion. Not changed here (it needs the outage start tracked, and moves the lease path too).

**Follow-up 2, same day — sync evidence is per standby stint (a LEASE-PATH behaviour change, one case).**
`StartAsStandbyWithUndo` reset the failure streak but not `lastSyncOK`. A node that synced at T0, was
promoted, self-fenced and re-entered standby against the new leader B stayed "eligible" until T0+10 min
without having applied anything from B; if B died in that window (after the 30 s cooldown) it re-promoted
on its pre-fence state, without B's writes. Entering standby now clears `lastSyncOK`, so eligibility
always refers to the leader the node currently stands by for. This changes what S4 decides in exactly
that case: a demoted ex-leader no longer auto-promotes until it has applied one bundle from its new
leader. All three callers of `enterStandbyResync` (self-fence, foreign holder observed while unfenced,
unfenced resume with a foreign holder) are demotions whose own log lines say the node's state may be
stale; none expects immediate promotability, and the fresh-process entry (`startHAStandby`) already
started from zero. Availability cost: if the new leader dies before the demoted node's first sync from
it, failover is manual. Outside the 10-minute window that was already the behaviour.

Contract: `CLU-004` (`contracts/registry.yaml`).

### 2026-10-17 — Implementation note (owner decision): the role-less epoch floor (CHAOS-71, #1645)
This note amends S3's stamping in one case and leaves the S3 rule itself unchanged.
- **Problem (Codex P1 4302435329 on #1645):** an authority-gaining transition commits a
  snapshot stamped with its new epoch E before it advertises E (`ha_epoch_commit.go`). If the
  grant is lost between that commit and the exposure, nothing advertises E, but the committed
  snapshot still carries it. Data Planes that fetched it ratchet to E. Before this note, the
  stamp then fell to the installed grant, 0, and those Data Planes rejected every later publish
  as the zombie shape. After a failed enable the node holds no HA role and is still serving, so
  its Data Planes froze on stale config.
- **Decision (project owner, the narrow option):** while the node holds **no HA role** (HA off,
  for example after a failed enable), the published config stamp never drops below the highest
  epoch this node has committed in a snapshot (`committedEpoch`, `configEpochLocked` in
  `ha_fencing.go`). A `GetConfigDelta` reply carries the committed stamp, so it carries the
  floor too. While the node holds
  **an HA role** (standby, read-only leader, recovering leader), S3 is unchanged: a node that
  lost its lease stamps 0, so a fenced node's unfenced writes are still rejected. Data Planes
  that ratcheted to E from a failed promote or recovery wait, fail closed, for the real leader's
  higher epoch.
- **Mechanics:** the floor is recorded only from a check against the committed snapshot made
  under the store lock (`noteCommittedEpochLocked`), and an abandoned install reverts the stamp
  under that lock (`abandonGrantLocked`). The stamp mirror keeps its single writer,
  `syncFenceEpochLocked`, which a role change now re-runs. Reverting an uncommitted E still
  returns to the floor below it, because nothing carrying E committed. The floor never reaches
  `CurrentEpoch`, the heartbeat, issuance, `/healthz` or write authority.
- **Limits (outside this decision's scope):** the floor is kept in memory, so after a restart an
  HA-off node stamps 0 again, and Data Planes whose D4 ratchet persisted E reject it. Heartbeat
  replies and RenewCert responses still carry `CurrentEpoch` (0): a Data Plane at E logs the
  heartbeat rejection and refuses a certificate that node renews.
- **Pinned by:** `TestChaos71_FailedEnableAfterItsCommitKeepsTheRoleLessFloor`,
  `TestChaos71_HARoleLosingACommittedGrantStampsZero` and
  `TestChaos71_Wall_RoleLessEpochFloorAppliesOnlyWithoutAnHARole` (`ha_epoch_floor_chaos_test.go`).
- **Follow-up rules (Codex P1s 4302926142, 4302926140 and 4302926144 on #1645):**
  - An install failure is classified by its cause (`grantLost`). A grant that was lost or lapsed
    between the commit and the exposure means the fence state is unknown. A resume then becomes
    an unfenced leader and arms the CHAOS-55 recovery loop. Only a real snapshot-commit refusal
    (budget, validation, nothing published) takes the S2 read-only stance with no retry.
  - An epoch label on outbound data comes from the committed data it labels, never from live
    HA state. A delta reply carries its target snapshot's stamp, read together with the version
    under one lock. The Data Plane fences on every epoch the reply carries: it ratchets to the
    highest one, then requires the target data (the remainder and the last delta) to be at that
    ratchet. Heartbeat, Enroll and RenewCert replies carry live authority (`CurrentEpoch`) by
    design. A full `GetConfig` reply serves the committed snapshot together with its own stamp.
  - `onPromote` is transactional. If a promote fails after its Control Plane activation
    completed, the activation is undone (`deactivateControlPlane`: the supervisor stops, the
    role is restored, address ownership is released after any withdrawal) before the promote
    can be retried. The release runs when the old supervisor's loop exits, not from the
    caller's wait (Codex P1 4303232156 on #1645). An in-flight Data Plane RPC can hold the
    gRPC drain past any wait, and a wait that expired used to skip the release for good. A
    promote retry that arrives during the drain waits for the release, or is refused as
    retryable (`errCPDeactivating`), never "already running as control-plane". Every wait on
    a supervisor stop is derived from the drain budget (`cpListenerStopWait`).
    The undo stops the server only through the supervisor's single teardown
    owner (`Stop` → `teardownCPGRPCServer`, #1556), never with a stop of its own.
    Pinned by `cp_deactivate_drain_chaos_test.go`.
  - The commit that carries a new epoch (`RestampFenceEpoch`) is the committed snapshot with
    only its stamp replaced. Like #1556's address-only publish, it passes the count and
    wire-size gates but not the rewrite-identity Gate 0 (`validatePublishCandidate`), so an
    unrelated rewrite-persistence fault cannot refuse a fenced promote. A promote's first
    publish is a full one and stays gated (`preflightFirstPublish`). Pinned by
    `TestChaos71_FencedPromotionRestampsTheEpochWhileRewriteIdentityDegraded`.
  - Pinned by `ha_epoch_install_cause_chaos_test.go`.
  - Every exit after an acquisition either installs the staged grant
    (`exposeGrantLocked`) or abandons it (`abandonGrantLocked`). That covers
    a guarded resume whose revalidation fails, a resume claimed by shutdown or
    by an HA transition, a failed promote, and a recovery that shutdown
    overtakes. #1556's clear (`clearLeaseGrantLocked`, Codex P1 4306890528
    on #1556) folds into that abandonment. It is keyed to whether the
    caller's own acquisition took a grant, and never reads the staged epoch:
    only the grant owners may read it.
    Pinned by `ha_lease_grant_clear_chaos_test.go`.
  - No alert is dispatched, or queued for the startup flush, while `HAState.mu` is held
    (CodeRabbit 4315714615 on #1645). `fireAlert` runs the alert store's `Dispatch`
    synchronously, under its dedup mutex, so a page under the lock could delay lease
    renewal and every HA status reader. A producer records its episode and builds the
    page under the lock (`noteEpochRefusedLocked` returns a `haDeferredPage`), and the
    caller dispatches it after the unlock, once per episode as before. Pinned by
    `ha_alert_lock_chaos_test.go`.

### 2026-07-03 — S5 SHIPPED: operator wiring (flags/YAML/compose/GUI/runbook) — PROGRAM COMPLETE
- **Config surface:** `-ha-etcd-endpoints/-ha-etcd-cert/-ha-etcd-key/-ha-etcd-ca/-ha-lease-ttl`
  flags + `cluster.{etcd_endpoints,etcd_cert_file,etcd_key_file,etcd_ca_file,lease_ttl_seconds}`
  YAML (CLI wins per field; TTL default 10s), resolved through the existing cluster startup slice
  (resolver stays pure; test-pinned). Read once at startup — deliberate GUI-parity deferral, same
  pattern as the `CULVERT_RELEASE_*` envs: the panel shows STATUS, the endpoints are boot config.
- **`armHALease` (cluster_startup.go):** runs BEFORE any role branch so every path to leadership is
  lease-arbitrated. **Malformed lease config is FATAL** (bad TLS material, unparsable CA) — silently
  running legacy when the operator asked for fencing would be an invisible safety downgrade; an
  UNREACHABLE etcd is NOT fatal (client connects lazily) — leadership is simply denied (fail-closed).
  Both pinned by `TestArmHALease_*`.
- **Ghost-lease restart (`acquireLeaseForResume`, ha_failover.go):** design gap found during S5 —
  a leader restarting WITHIN the TTL finds the key held by its previous process's lease (holder ==
  own candidate ID, no keepaliver); treating that as a real denial would demote a healthy leader on
  every fast restart. The resume path waits out its OWN ghost (retry bounded at 45s) and re-acquires;
  a denial by any OTHER holder stays an immediate real denial. `ResumeAsLeader` now uses it.
  Test-pinned both ways (`TestAcquireLeaseForResume_*`).
- **GUI:** `/api/cluster/ha` GET now carries `lease_mode`/`lease_valid`/`epoch` (same
  `addLeaseHealth` as `/healthz`); the HA panel gains a "Fencing Lease" card (`held (epoch N)` /
  `not held — writes fenced` / `none`) + a status-only note pointing at the startup config.
- **Compose:** profile-gated `etcd` service (`--profile ha`, quay.io/coreos/etcd v3.6.13 matching
  the pinned client) explicitly labelled LAB/SINGLE-HOST ONLY — a witness sharing a CP's host cannot
  arbitrate that host's failure; production = third machine / 3-node cluster + TLS.
- **Runbook:** `docs/operator/ha-lease-failover.md` — legacy-vs-lease table, TTL trade
  (failover latency ≈ TTL; keepalive TTL/3 capped 2s; self-fence at confirmed-window end minus 1s
  margin), the **documented LWW window** (≤TTL of unreplicated admin writes lost on resync — F4
  option A), failure scenarios (leader death, partition, etcd-down-for-both = read-only until it
  returns, ghost restart, double outage), break-glass (manual promote bypasses freshness/hysteresis;
  removing endpoints on BOTH nodes reverts to legacy; `etcdctl del` + promote).
- **PR #551 review fixes (Codex, both P2, both real):** (1) the `-ha-lease-ttl` flag default of 10
  shadowed `cluster.lease_ttl_seconds` (a non-zero flag value always won `firstNonZero`) — flag
  default is now 0 = "unset", so YAML wins and the resolver's 10s fallback still applies; (2) a TTL
  at or below the 1s write margin granted a lease that never conferred write authority
  (`WriteAllowed` subtracts the margin) — `armHALease` now rejects TTL < 3s (`haLeaseMinTTLSec`,
  fatal at boot like the other malformed-config cases). Both test-pinned.
- **Evidence re-pinned:** `ha_split_brain_failover_evidence_test.go` header updated (mechanism
  landed) + new `TestCL4_LeaseMode_SplitBrainStructurallyPrevented` — two nodes, one Fake authority:
  second promotion DENIED, healthz distinguishes holder by `lease_valid`+`epoch`. Legacy CL-4 facts
  stay pinned for legacy deployments. RISK-001 CLOSED in the register; ADR-0004 cross-referenced;
  stale ha.go header rewritten (lease/legacy split).

### 2026-07-03 — S1 SHIPPED: `internal/halease` (LeaseProvider + etcd impl + conformance suite)
- **Package `internal/halease`:** `Provider` interface exactly per this ADR (`Acquire`/`Renew`/
  `Read` + `Close`), with the contract written into the interface doc: grants are strictly
  monotonic (the fencing property), **loss is an outcome (`ok=false`, nil error), transport
  failure is an error (truth UNKNOWN)** — callers fail toward self-fence on both. `Close` MUST NOT
  revoke a held lease (release-on-shutdown is S2 policy, not a primitive).
- **`Etcd`:** lease-bound key `/culvert/ha/leader`; **epoch = the key's `create_revision`**
  (from the grant txn's header revision) exactly as designed. `Acquire` is a single txn
  (`CreateRevision==0 → Put(lease)` else `Get`); a **denied Acquire revokes its scratch lease**
  (pinned by test — leaked leases would accumulate on every standby retry). `Renew` keepalives
  then **re-verifies the key still carries (holder, epoch)** — guarding the fencing property even
  if a stray keepalive outlives the key; `ErrLeaseNotFound` ⇒ loss, everything else ⇒ error.
- **`Fake`:** injectable clock, `ExpireForTest`; the S2 Culvert-side logic unit-tests against it.
- **One conformance suite, two backends:** `testConformance` pins grant/deny/read/renew/stale-
  epoch/expiry-reacquire/**fencing-monotonicity** and runs against the Fake always AND against a
  REAL etcd — `TestEtcd_Conformance_Embedded` boots `go.etcd.io/etcd/server/v3` **embed**
  in-process (TEST-ONLY dependency; state in `t.TempDir`), so etcd's actual Raft state machine
  exercises the mapping on every CI run with zero external infrastructure. An env-gated leg
  (`CULVERT_TEST_ETCD_ENDPOINTS`) can additionally target an external etcd.
- **Dependency reality check (recorded):** `go.etcd.io/etcd/{client,api,server}/v3` were ALREADY
  in the module graph as indirects of existing dependencies — pinning them direct at v3.6.13
  added ~80 go.sum lines total. The "point of no cheap return" was far cheaper than the parking
  note assumed. The shipped binary links only `client/v3` (and only once S2 wires it into ha.go);
  `server/v3` is imported exclusively by `_test.go` files.
- **Not in S1 (by design):** no runtime wiring, no flags, no compose/GUI — the primitive is
  dormant until S2. Nothing about ADR-0004's safe-by-default posture changes yet.

### 2026-07-03 — S4 SHIPPED: lease-arbitrated automatic failover (ha_failover.go)
Implemented exactly per the design decisions below. Surfaces: `onMaxFail` branches on
`leaseConfigured()` — lease mode runs `leaseAutoPromote` (hysteresis → freshness → the S2
Acquire-gated `promote()`), legacy keeps the ADR-0004 flag semantics verbatim (test-pinned);
`syncFromLeader` records `markSyncOK` (freshness input); `selfFence` stamps the hysteresis
timestamp and then `enterStandbyResync("self-fence")`; an unfenced `ResumeAsLeader` with a
recorded S0 failback target re-enters standby against it (no leader role asserted), falling
back to the S2 passive stance when target/material is missing (test-pinned both ways); the
cluster loader records `SetResyncMaterial` at CP boot on both the resume and join paths.
Constants: freshness window 10m, re-promotion cooldown 30s. Tests (ha_failover_test.go):
promote-when-free, denied-while-held (partitioned leader), flag-ignored-in-lease-mode,
freshness (refuse never-synced + stale; manual bypass), hysteresis (suppress + resume),
legacy-unchanged, self-fence → standby-resync end-to-end (keepalive loss → role standby,
peerAddr = recorded ex-standby, hysteresis stamped), unfenced-resume → standby-resync, and
no-target → S2 stance. Race ×3 + full suite + shuffled ×2 green.

### 2026-07-03 — S4 design decisions (recorded before implementation)
- **Lease mode auto-arms failover.** The `--ha-auto-failover` opt-in existed because witness-less
  auto-promotion is a split-brain (ADR-0004). With a fence, the unsafe case is structurally
  impossible — `Acquire` is denied while the leader lives — so in lease mode the standby's
  leader-unreachable path ALWAYS attempts fence-gated promotion (the flag governs only legacy
  mode; S5 documents this). This is the ADR's stated purpose: safe AUTOMATIC failover.
- **The 15s trigger is replaced, not deleted:** `onMaxFail` in lease mode calls
  `leaseAutoPromote` — hysteresis check, freshness check, then `promote()` (which S2 already
  Acquire-gates). A denied fence keeps the standby looping read-only. Legacy mode is untouched.
- **Freshness gates ONLY the automatic path** (Finding 8): auto-promotion refuses when the last
  successful HASync is older than `haPromoteFreshnessWindow` (10m) or never happened —
  preferring an availability gap over importing-nothing-and-serving-stale. `PromoteManually`
  BYPASSES freshness (operator judgment is the break-glass; the staleness is logged instead).
- **Self-fence hysteresis** (Finding 8 flap): `lastSelfFence` + `haRepromoteCooldown` (30s)
  suppress auto-repromotion after a demote; manual promotion unaffected.
- **Demote + resync from the S0-recorded address:** the cluster loader records
  `SetResyncMaterial(ctx, grpcAddr, certs…)` at CP boot; a leader that (a) self-fences or
  (b) resumes without the lease AND knows its ex-standby (`standbyAddr`, S0) re-enters
  `StartAsStandby` against it — with a NO-OP onPromote (its CP gRPC server never stopped;
  S3's role-gated issuance keeps writes fenced while standby). Missing material or no recorded
  standby falls back to the S2 stance (passive, no write authority, CRITICAL alert).

### 2026-07-03 — S3 SHIPPED: epoch fencing at every write sink + DP propagation (ha_fencing.go)
The write-sink audit is recorded in ha_fencing.go's header — the source of truth. Summary:
- **FENCED:** `Enroll` / `RenewCert` (CA issuance — Finding 2's zombie-signing capability) and
  `SyncRevocations` (cluster-state merge) gate on `haIssuanceAllowed()`: standalone allowed,
  HA requires leader role AND (in lease mode) live `WriteAllowed()` — the commit-time re-check of
  Finding 3, evaluated per RPC. Fenced calls return gRPC `FailedPrecondition`.
- **HASync bundle** carries `Epoch`; the **PULLER verifies it against its OWN backend read**
  before `ImportFullState` (Finding 7 — the fence sits on the pull side). A backend read failure
  rejects the round (fail-closed: skipping a sync is recoverable, importing a zombie's state is
  not). An epoch-0 bundle is rejected while the fence carries a real epoch (unfenced leader).
- **ConfigSnapshot** carries `Epoch`; the DP poller (`fetchAndApply`) runs the fence BEFORE its
  caller-side mutations (external-auth/IdP application, last-good persist, version advance —
  Codex P1 on PR #536: the in-function check alone let a zombie poison the last-good file and
  the version ratchet), and `applyConfigSnapshot` re-checks for its other callers. **Every
  heartbeat reply** (`PushMetrics` → `dpHeartbeatReply`) and **both issuance responses** (Enroll
  seeds, RenewCert is enforced — a DP refuses to install a cert signed by a stale-epoch CP)
  carry the epoch. DP-side `dpLastSeenEpoch` is a CAS ratchet: higher/equal ratchets forward,
  lower rejects, and an epoch-less (0) message is accepted ONLY while the ratchet is unseeded —
  once fencing has been proven, a 0 stamp is the zombie shape (a lease-configured CP that lost
  its lease stamps 0) and is rejected (Codex P1). The puller-side bundle fence likewise rejects
  when NO live holder exists — an expired key reads as an empty Status with no floor, so a
  less-than-only check would accept any positive zombie stamp (Codex P2); corollary: a
  lease-configured standby requires a lease-holding leader (S5 wires both together).
- **DELIBERATELY NOT FENCED (recorded rationale):** `PushMetrics`/`SyncRateLimits`/
  `PushAuditEvents` are DP→CP telemetry aggregation — accepting them on a zombie wastes memory
  but grants no authority; `GetConfig` reads are epoch-checked on the DP side via the snapshot
  stamp, which is stronger than gating the serve.
- Tests: issuance matrix (standalone/legacy-leader/standby/zombie/live-holder), the three RPCs
  return FailedPrecondition when fenced, puller-fence accept/reject/fail-closed, the DP ratchet,
  and an end-to-end stale-snapshot rejection through `applyConfigSnapshot`. Race + shuffled ×2 +
  full suite green.

### 2026-07-03 — S2 SHIPPED: the lease wired into HA leadership (ha_lease.go)
Implemented exactly per the design decisions below, plus two findings from execution:
- **Keepalive tick is clamped to [20ms, 2s]** — the naive `validFor/3` interval would make loss
  discovery (and self-fence) arbitrarily slow under a long operator TTL; the 2s cap bounds
  fence latency regardless of TTL.
- **`selfFence` persists the demotion INSIDE the state lock** so any observer of the role flip
  (IsLeader/Status) is guaranteed the config write completed — the race detector caught the
  original flip-then-persist ordering via a test-lifecycle race that was a genuine ordering
  smell.
- Surfaces: `promote()`/`PromoteManually` (fence-gated, all three trigger paths),
  `EnableAsLeader` (now returns an error; genesis must hold the fence), `ResumeAsLeader`
  (grant ⇒ epoch+keepalive; denial ⇒ role kept, `WriteAllowed()==false`, CRITICAL
  `ha_resume_unfenced` alert), `Stop()` (halts keepalive), `/healthz` (`write_authority` now =
  `WriteAllowed()`; `lease_mode`/`lease_valid`/`epoch` fields), `ha_self_fenced` alert.
  `termFromEpoch` guards the int64→uint64 collapse. Tests: ha_lease_test.go (deny/grant-collapse/
  legacy-unchanged/loss-fence/transport-window-fence/genesis/unfenced-resume/healthz) against
  `halease.Fake` + an erroring wrapper; race-clean ×5; full suite + shuffled ×2 green.

### 2026-07-03 — S2 design decisions (recorded before implementation)
- **Nil provider = legacy mode.** `HAState` gains a `halease.Provider` (set via
  `SetLeaseProvider`); nil (production reality until S5 wires flags) leaves every ADR-0004
  behavior byte-identical. All lease paths are exercised in tests via `halease.Fake`.
- **Promotion is Acquire-gated, transport-error = deny.** `promote()` (auto/manual/planned alike)
  calls `Acquire` first; denied OR transport error ⇒ no promotion (you cannot take leadership
  when the fence's state is unknown). A grant followed by an `onPromote` failure leaves an
  unkept lease that simply expires (bounded stall = TTL; logged) — the Provider deliberately has
  no Release primitive in S1.
- **Term collapses into the epoch on every lease-mode grant** (`term = uint64(epoch)`; etcd's
  create_revision is already strictly monotonic, superseding the `term++`). Legacy mode keeps
  `term++`/`seedTermFromLeader` untouched; their deletion is S4 (with the 15s trigger).
- **Keepalive loop** (interval TTL/3): Renew ok ⇒ record confirmed-at + validFor; **lost (ok=false)
  ⇒ immediate self-fence**; transport error ⇒ keep retrying but self-fence the moment the last
  etcd-CONFIRMED validity window (minus `haLeaseWriteMargin`) is exhausted — etcd is the clock,
  local time only measures elapsed-since-confirmation (Finding 3).
- **Self-fence = in-process demote to read-only standby:** role=standby (persisted), keepalive
  stopped, alert fired. NO resync/failback — that is S4. The demoted node stays a passive standby
  pending operator action (matching today's manual-failover posture).
- **`WriteAllowed()` primitive:** nil-lease ⇒ true; else lease held AND within the confirmed
  window minus margin. S2 wires it into /healthz's `write_authority` field ONLY; stamping every
  write sink is S3 by design.
- **Leader restart (`ResumeAsLeader`) tries Acquire once:** granted ⇒ normal (epoch, keepalive);
  denied/unknown ⇒ resumes the ROLE but with **no write authority** (fail-closed), CRITICAL log +
  alert, no auto-retry — S4 replaces this stance with proper demote + resync-from-standby.
  `EnableAsLeader` (HA genesis) must likewise acquire; its signature grows an error return.
- **Break-glass:** manual promotion RESPECTS the fence (a bypassable fence is decoration). With
  etcd unreachable and the old leader truly dead, the documented break-glass remains
  restart-as-leader (which enters the fail-closed no-write-authority stance above until etcd
  returns) — S5 documents this in the runbook.

## Consequences

- **Positive:** first *safe* automatic failover for 2-CP HA, standing on etcd (Raft) rather than a
  hand-rolled arbiter — the big-vendor way. F1/F2/F5/F7 structurally closed; F6 closed by DP-side epoch
  enforcement; F3 closed by etcd-clock + commit-time re-check. Backend-agnostic interface keeps
  k8s-Lease / object-store open.
- **Cost / honest limits:** a new **etcd** dependency + one more container to run (its own failure
  domain for real HA). **F4 is a documented bounded-LWW window, not closed** — failover may lose the
  leader's last un-replicated admin writes; full closure (state-in-etcd, the k8s model) is a future
  control-plane re-architecture, explicitly deferred. Failover latency ≈ lease TTL (~10s). S3 fencing
  touches every write sink — the audit is the work.
- **Does NOT demote manual promote** (ADR-0004 Slice 1e) — stays as break-glass + planned handoffs.
- **Effort is real:** this is a multi-slice program with genuine distributed-systems subtlety; the big
  vendors have teams-years here. We match the *pattern* (etcd fencing lease) and are honest about the
  *bound* (LWW-A), not pretending to match Spanner.

## Alternatives considered

- **Hand-rolled embedded witness** (this ADR's first draft) — rejected after review (Finding 5
  durability); kept only as a documented air-gapped fallback behind `LeaseProvider`.
- **State-in-etcd (full k8s model, F4-B)** — structurally closes F4 but is a control-plane
  re-architecture; recorded as a future phase, deferred by the maintainer.
- **DP-quorum** — rejected earlier (no single authority/total order). **Raft-in-Culvert** — shelved
  ("no 3CP"); note etcd *is* Raft, just out-of-process, which is the point.
