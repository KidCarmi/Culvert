# ADR-0064: HA restart authority (legacy) and the publication safety gate

- **Status:** Part C: implemented. Part D: **being redesigned as an allowlist (owner decision of
  2026-11-28) — the design is in "Part D" below and is not yet implemented**; the sections from
  "Implementation record" on describe the superseded implementation. Previously: part D with automatic reconciliation from the previous leader's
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

## Part D — publication safety gate (allowlist redesign — DESIGN revision 3, 2026-11-29, not yet implemented)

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

## Open (needs new evidence, not guessed)

- Superseded by the allowlist design above: the whole-snapshot digest is now part of the provenance tag,
  and *adopt from node X* is rejected, not open. See "Tracked follow-ups" in part D.

## Implementation record (2026-11-28)

> Part D below this line is the superseded, version-number-based implementation (see "Part D" above).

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
