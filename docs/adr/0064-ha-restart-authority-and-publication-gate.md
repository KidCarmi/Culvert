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

## Part D — publication safety gate (allowlist redesign — DESIGN revision 2, 2026-11-29, not yet implemented)

> **Status of this section.** Owner decision of 2026-11-28: the gate is redesigned as an allowlist. This
> section replaces the previous part D. Revision 2 incorporates the owner's answers (bounded hold kept;
> lineage-less data planes are unknown, with an upgrade order) and an independent design review (H1–H4,
> M1–M8, L1–L5; each is marked where it is resolved). The sections "Implementation record" and "Review
> round" 1–4 below describe the implementation this design supersedes; their gate rules (gaps decided by
> version number, `foreign_ranges`, the reservation budget, implausible marking) are **withdrawn**.
> Part C is unchanged.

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

**ADR-0005 constraint (unchanged).** A promotion commits a snapshot stamped with the new epoch before the
epoch is advertised. The gate never blocks a commit into the store; it gates distribution and operator
mutations. (A commit *is* refused when its own durable record cannot be written — M4 — which is a disk
fault, not a gate decision.)

### Concepts

**Lineage.** A random 128-bit ID (`crypto/rand`) for one *activation* of a control plane as leader: the
first leadership of a fresh cluster, every promotion, and every process start that resumes leadership.
It is persisted durably before the activation's first publish; **a node that cannot persist a new
lineage ID does not lead and does not publish** (M4). Every snapshot the activation commits carries it.
A lineage ID is an identifier, not a secret.

A restart is a new lineage because a restore from backup is indistinguishable from a restart and brings
back an older counter floor: after a promotion the counter runs 2^20 ahead of the wall-clock seed for
about twelve days, so a kept ID could re-issue `(lineage, version)` with other content.

**Provenance tag (M1).** Provenance is verified, not self-stated. Each commit carries

    digest = SHA-256(canonical snapshot content, provenance fields excluded)
    tag    = kid ‖ HMAC-SHA-256(K_kid, "culvert-config-provenance-v1" ‖ lineage ‖ version ‖ digest)

A data plane stores `(lineage, version, digest, tag)` beside its last applied version and states all
four on `GetConfig`, `GetConfigDelta` and the heartbeat. It never holds `K` and never recomputes
anything: it echoes. The control plane verifies the MAC over the stated triple, which needs no stored
content. A valid tag proves that a control plane holding `K` committed that `(lineage, version,
digest)`; it does not prove that *this* node holds it now (tags are not node-bound — every node served a
snapshot has its tag). Consequences, used throughout:

- a data plane can make the control plane act only on versions that **were really issued**;
- an invalid, malformed or unverifiable tag is rejected as evidence: that node alone keeps its
  configuration (class *unknown*);
- the digest closes the old "Open" item: an adoption is checked end to end against what nodes hold.

*Key.* `K` is 32 random bytes with a 4-byte key ID, generated with the cluster CA at the first
leadership of a cluster (or at the first activation of a build that has none), stored encrypted at rest
exactly as the CA private key is, and replicated in the `HASync` bundle the same way
(`provenance_keys_encrypted`, sealed like `ca_key_encrypted`). *Rotation:* a keyring of at most four
keys; commits sign with the newest; rotation is an explicit admin action (and accompanies a CA
rotation); dropping a key makes its tags unverifiable, which turns trusted evidence into unknown — the
safe direction. *Without a key:* a snapshot issued by an older build has no tag; a node holding one
states none and is classified by lineage alone (trusted if in the record, otherwise unknown) and can
never be gap evidence. *`--cluster-insecure`:* the bundle still seals `K`; tags are still verified; but
evidence needs an authenticated enrolled node (unchanged rule), which that mode does not provide, so no
report holds publication there — nodes are classified, never evidence.

**Ancestry record** (`ha_ancestry.json`). An ordered list of segments `(lineage, first, last)`: exactly
the versions whose content is an **ancestor of the content this node now holds**, plus the node's state
word and the applied watermark, **in one atomic file** (it absorbs `ha_applied_version.json` and the
version-floor file; today's separate, non-fatal watermark write is removed — H3).

- *This activation's segment* is `(L_now, first own version, last committed version)`. `last` is written
  durably **before the commit becomes visible; if the write fails the commit is refused** (M4; today
  `persistVersionLocked` logs and continues). A crash after the write and before the commit leaves a
  `last` that was never distributed and has no tag: harmless.
- *Earlier activations of this node* stay only while it has not resynchronised from another leader.
- *Resynchronising (H3).* Entering standby does nothing to the record. **Before the first store mutation
  of the first bundle apply**, the record is rewritten durably with state `resyncing`: it trusts
  nothing. Only after the apply is durable is the leader's record written, with the leader's open
  segment **capped at the bundle version just applied** — the cap *is* the watermark, one field, one
  write. A crash anywhere in between leaves `resyncing`; a node promoted in that state has an empty
  record (fail closed: every node that states a version is unknown or, with a valid tag, evidence).
- *Replicated segments* arrive only in an `HASync` bundle over the authenticated control-plane channel,
  captured in the same critical section as the configuration and the gate.
- *Adoption extends* the adopted lineage's cap (ordering below, M5).

Retention (M6): one segment per lineage, the newest 64, **except** that the promotion-source segment of
the armed gate and every segment a recorded report refers to are pinned. Compaction only turns trusted
into unknown. *Cost:* a node that last applied a version from a compacted segment (it has been offline
across 64 activations) becomes unknown and needs an operator release.

**The version counter** reads only trusted control-plane state: its durable floor, the wall-clock seed,
the applied watermark, the `last` values of the ancestry record, and the promotion jump (2^20, kept).
All arithmetic goes through `versionPlus`; `commitLocked` refuses a commit at the top of the range
instead of wrapping. **No value reported by a data plane is ever an operand.**

### When the gate is armed

- **Every promotion**, before the leader role is visible (unchanged), with the promoted-from segment and
  the gap window `(cap, cap + 2^20]` written into the gate at that moment from the trusted watermark
  alone (L1).
- **A resume where trusted state shows another node may have led (H2).** `resumeAsLeader` today restores
  `publish_gate_armed` from disk only, so a leader that crashed, was replaced and comes back would
  resume unarmed and, once its counter passed the fleet's, roll it back. A resume **arms as a promotion**
  (new lineage, the 2^20 jump, promoted-from = this node's own last lineage, cap = its recorded `last`)
  when any of these holds:
  - lease mode: the epoch just acquired is above the one this node last held plus one (someone else
    held the lease in between);
  - legacy mode: a standby has synced (`standby_synced`) and authority was *asserted* (operator, or the
    intent gate) rather than *proven* by part C's evidence;
  - a revalidating legacy node is promoted manually.
  A resume with none of these (same node, no interloper possible) continues the armed state it had.
- **Disarm (M8).** A gate disarms on demotion (unchanged) and, automatically and audited, when it is no
  longer needed: no hold, no recorded report, and **every enrolled, non-revoked data plane has, since the
  arming, either reported a valid tag on a trusted segment or been released**. From then on no enrolled
  node can be rolled back by numeric serving, and the control plane behaves as unarmed. Nodes that never
  report block the automatic path; the bulk release (below) or unenrolling them clears it.

### Decision on an armed gate

A report is `(lineage, version, digest, tag)` from an authenticated, enrolled data plane.

| Report | Class | Answer to that node | Effect on others |
|---|---|---|---|
| `known_version: 0`, stated | holds nothing | served | none |
| `(L, v)` inside a segment of the ancestry record (tag valid, or absent for a key-less segment) | **trusted** | served (`unchanged` when `v` is the committed version) | none |
| an entry an operator's release covered, same `(L, v)` | released | served | none |
| **valid tag**, and not ancestry: the promoted-from lineage with `v` in the gap window, **or a lineage that is not in the record at all** | **gap evidence** | `unchanged` (keeps its configuration) | publication **held**; reconciliation starts |
| anything else: no lineage (older build), no or invalid tag outside the record, a tagged version that trusted state says cannot exist (beyond the window on the promoted-from lineage; inside another segment's lineage but outside its range) | **unknown** | `unchanged` (keeps its configuration) | none |

Why a lineage absent from the record is evidence (M1): the previous leader restarted (new lineage
`L_A2`), issued versions, and died before its standby synced again. The standby never saw `L_A2`; only
the tag proves a real control plane issued it. The same rule covers a second failover, where the
unreplicated tail belongs to a lineage two promotions back.

*Who may raise a hold (M3).* Gap evidence is accepted only from a node that **this leadership has never
served a version at or above its first own version** (a node already on our lineage cannot honestly
regress into a gap), and at most **once per node for the life of the armed gate**: the bar (node IDs
whose report was refuted, released or adopted) is persisted in the gate and travels in the bundle, so a
restart or a failover does not reset it. The served set is kept in memory and persisted in batches (at
most once a minute); what a crash loses can cost one extra hold from a node that holds a genuine tag.

*A recorded report decides first*: a node recorded as gap evidence stays kept until a release covers
it, an adoption explains it, it is no longer enrolled, or it states `known_version: 0`.

*What is stored.* Gap evidence: one entry per enrolled node, at most 256, persisted on first record;
later changes for the same node are kept in memory and persisted at most once a minute. **When the cap
overflows (L4)** an aggregate counter is kept instead of entries; nodes beyond it are still classified
on every request (they still get `unchanged`), and a release covers "every node whose report is gap
evidence", not only the listed ones. Unknown nodes: nothing persisted, nothing per version — an in-memory
table of at most one entry per enrolled node ID with an overflow counter.

*Alerts (L2).* One page on entering each aggregate condition (held; unknown nodes present; nodes that
cannot state a lineage present; a tag that verifies but contradicts trusted state — possible key
compromise), each with counts; a recovery notice only after the condition has been clear for ten
minutes; no re-page while it flaps; never one per node or per report.

**Fast path.** `unchanged` is answered, before any other work, when the request's version is **at or
above the committed snapshot's version** — the committed version, never the counter. A data plane
accepts only a higher version, so serving such a node a snapshot would be a repeated download. Lineage
and tag decide the class, not the bytes on the wire.

**Wire specifics (M7).**

- The `unchanged` reply stops echoing the caller's own version as its only content. It carries explicit
  `committed_version`, `committed_lineage`, `committed_digest` and `committed_tag`.
- *Label bootstrap.* A data plane with no stored lineage adopts the label from an `unchanged` reply only
  if its own version **equals `committed_version` and its synced blocklist fingerprint equals the one in
  the reply** (the reply carries it); the label and tag are then stored. Only an **unarmed** leader
  offers a label; an armed one never labels a node it cannot classify.
- Delta replies carry the **target** lineage, digest and tag, which the data plane stores on apply.
- Delta ring entries record the **lineage and version of the previously committed snapshot** as their
  base (today `c.base` is the counter), and a delta is offered only when the request's `(lineage,
  version)` equals that base — on unarmed gates too, for builds that state a lineage.
- On an armed gate `GetConfigDelta` answers unknown and gap-evidence nodes **`unchanged`**, never
  "resync": a resync would send them to `GetConfig` on every poll.

**Unarmed gate:** behaviour is unchanged, with the fast path on the committed version and lineage-bound
delta bases.

### Hold, reconciliation, refutation, release

**Hold** (owner decision: kept, bounded). Data planes on trusted versions keep being served; operator
mutations, SIGHUP reload and IdP profile mutations are refused with the reason; the status carries the
diff. The bounds: only a valid tag on a version that is not ancestry can raise it; one hold per node per
armed gate; a node this leadership has served cannot; it never touches distribution to healthy nodes or
the counter.

**Reconciliation — adoption first.** A candidate is a preserved snapshot (this node's own file, or the
previous leader's over `HAPeerSnapshot`). It carries the lineage, digest and tag **of its last commit**
and **the ancestry record as it stood at demotion** (H1). It is adopted iff:

- its tag verifies, and its lineage is the promoted-from lineage with its version in the gap window, or
  a lineage absent from our record whose own record shows it descends from ours (next point);
- **ancestry prefix (M6):** from our promotion-source segment onward, our record at the promotion point
  is a prefix of the candidate's — same lineage and `first`, and the candidate's cap on that segment is
  **at or above** ours (below ours means we hold commits it never saw: two descendants, a conflict);
- older term and epoch, normal snapshot validation, and no configuration of our own committed since the
  promotion, as today.

*One dissenting report does not block adoption (M2).* Reports are checked individually against the
candidate. A node whose valid tag is at or below the candidate's version on its lineage is explained and
becomes trusted. A node whose report is *not* explained — a version above the candidate's, or a digest
that differs at the candidate's own version — **stays kept, alone**; the adoption proceeds for everyone
else. The blocklist-fingerprint check is no longer a veto on the adoption, only on that node. A
remaining *valid* report keeps the hold (it is genuine unreplicated state beyond what was adopted); an
unverifiable one never did hold.

*Crash ordering (M5).* Journal phase `reconciling` → apply the candidate to the stores durably → write
**one** ancestry record that carries both the extended cap of the adopted lineage and the new `last` of
our own segment → make the commit visible → clear the phase. A crash before the record leaves the phase
and repeats the apply (idempotent); a crash after it leaves a `last` that was never distributed.

*Epoch (Codex P2).* The adopted content is committed as an ordinary new version of the current lineage
**under the current leader's epoch**. The preserved epoch is evidence for the checks above; the data
plane's epoch ratchet is neither reset nor shown the old value.

**Refutation — only from the preserved record, only after adoption was tried (H1).** A previous leader
that has resynchronised has *replaced* its live record, so its live `last` says nothing about what it
issued while partitioned. A report is refuted only when the previous leader's **preserved** snapshot
(its record at demotion) is in hand, no adoption applies, and that record shows the reported lineage
ended below the reported version. With tags this can only mean a preserved file older than the node's
last commits, so refutation is conservative: without a preserved record nothing is refuted and the hold
waits for the operator. A refuted node becomes unknown and joins the bar.

**Operator release** resolves the recorded reports — and, when the evidence cap overflowed, every node
whose report is gap evidence (L4) — and publishes with an ordinary commit; every gap report is below our
first own version by construction, so nothing is "published above" a reported number.

**Bulk release of unknown nodes (H4, M8, owner decision 2).** `POST /api/cluster/ha/publish-release`
with `{"unknown": "all"}` (or a list of node IDs) marks the named, currently unknown, enrolled nodes
released: each is then served this node's configuration if its version is below the committed one.
Admin only, audited with the node list and counts, refused while a hold could still be reconciled
unless forced. A node at or above the committed version cannot be served by any control-plane action
and needs re-enrolment or a wipe.

### Upgrade order (H4, owner decision 2)

A new-build standby that syncs from an old-build leader receives no ancestry and no key; promoted — even
by a planned handoff — it starts with an empty record and every data plane is unknown. Therefore:

1. **Data planes first.** Each must complete one poll against the still-unarmed leader, which labels it.
2. **The leader, in place** (restart, not a failover). It generates the key if the cluster has none,
   starts tagging, and labels the fleet on its next `unchanged` replies.
3. **The standby last.** Its first sync brings the record and the key.

A promotion that finds an empty record while data planes state lineages (or state none) **warns loudly
and says why** — a page, the HA status line "promoted without an ancestry record: N data planes cannot
be verified", and the audit log — and the bulk release is the documented way out. The operator guide
and the CHANGELOG upgrade notes carry this order verbatim.

**Cost, stated plainly.** On an armed gate a data plane that states no lineage is unknown: it keeps its
configuration and receives nothing until it is released or the gate disarms. A failover in the middle
of an out-of-order upgrade stops the whole fleet taking configuration (it is not rolled back, proxies
keep serving) until an operator runs the bulk release.

### `ha_config.json` writers (Codex P1, L3)

Every writer goes through one mutex and one read-merge-write, guarded by a **transition generation**: a
writer captures the generation when it snapshots its state and the write is dropped (and retried from
fresh state) if a role transition happened in between, so a slow resume cannot overwrite what a later
transition wrote. The sticky facts `standby_synced` and `publish_gate_armed` are **scoped to the HA
token and term** they were recorded under: merged from disk only when both match, cleared only by the
path that owns clearing them (entering standby), and never inherited by a fresh `EnableLeader`. The
resume path persists its state before leadership is exposed.

### Invariants → mechanism → test (re-checked after revision 2)

| # | Mechanism | Proving test (planned) |
|---|---|---|
| 1 | No path from the three report doors reaches a counter mutator; reservation code deleted; release, bulk release and adoption use ordinary commits; a hold refuses mutations, it never moves a number | `TestAllowlist_ReportsNeverMoveTheCounter` (adversarial table; counter and ancestry file byte-identical) and a source wall test over the call graph of the report handlers |
| 2 | Serve iff inside the ancestry record or released by an admin; the record is written only by own commits, an applied bundle and an adoption; arming and disarming read only trusted state plus verified tags | `TestAllowlist_ServeRequiresAnAncestrySegment`; `TestAncestry_OnlyTrustedWriters`; `TestResume_ArmsWhenAnotherNodeMayHaveLed` (H2) |
| 3 | Counter operands: floor, wall clock, watermark, ancestry `last`, jump; `versionPlus`; `commitLocked` refuses at the top; a failed record write refuses the commit | `TestVersionAllocation_IgnoresFleetReports`; `TestCommit_RefusesInsteadOfWrapping`; `TestCommit_RefusedWhenTheRecordCannotBeWritten` (M4) |
| 4 | Unknown ⇒ `unchanged` to that node only, on both doors; no hold, no persistence; a dissenting node never blocks an adoption | `TestAllowlist_UnknownNodeKeepsItsConfigAndHealthyNodesAreServed`; `TestAdoption_OneDissentingNodeIsKeptAlone` (M2) |
| 5 | Holds only from a valid tag on a really issued, non-ancestral version; one per node per gate, persisted and replicated; served nodes cannot; fast path on the committed version; delta answers `unchanged`; caps with aggregate overflow; alert hysteresis | `TestAllowlist_OneNodeCannotFreezeDownloadGrowOrPage`; `TestHold_ForgedOrUnverifiableTagNeverHolds`; `TestHold_BarSurvivesRestartAndFailover` (M3) |
| 6 | Class decided on `(lineage, version)` plus a MAC under a control-plane key; delta base binds on lineage; adoption needs a verified tag and an ancestry prefix; restart and restore start a new lineage; a resync trusts nothing until the apply is durable | `TestAllowlist_SameNumberOtherLineageIsNotTrusted`; `TestDelta_BaseBindsOnLineage`; `TestResync_CrashLeavesNothingTrusted` (H3); the provenance scenarios |

### Provenance argument

- **Failover.** B applied bundles from A up to `W`; its record is A's with A's open segment capped at
  `W`, written only after that apply was durable. Every `(L_A, v ≤ W)` is an ancestor of B's content.
- **Divergent histories.** A, partitioned, issues `(L_A, W+1…W+5)`, each with a tag under `K`. Nodes
  holding them present valid tags in the gap window: kept, publication held. A returns, **preserves the
  snapshot with its record and tag before its first resync mutation**, marks `resyncing`, applies B's
  bundle, then takes B's record. B adopts iff B's record is a prefix of the preserved one (true for A's
  real history, false for a snapshot that only shares numbers) and A's tip is at or above every valid
  report; A's live record plays no part (H1). If B has committed configuration of its own, there are
  two descendants and the hold stays for the operator.
- **Previous leader restarted before dying.** Its tail is on `L_A2`, which B never replicated. Valid tags
  on `L_A2` are gap evidence; its preserved snapshot, when it returns, carries a record that extends
  B's prefix through `L_A` and `L_A2`, and is adopted.
- **A returns after B led and died (H2).** A's resume sees the epoch gap (or asserted authority with a
  synced standby) and arms as a promotion from its own last lineage. Nodes B served present valid tags
  on `L_B`, absent from A's record: kept, held. B's preserved snapshot is adopted iff A's last version
  is B's watermark (prefix); otherwise both sides committed and the operator decides.
- **Restore from backup.** New lineage; the record is the backup's. On an armed node, nodes holding
  versions issued after the backup present valid tags beyond the recorded `last` (in the window, or on a
  later lineage): evidence, not rolled back. On an unarmed node behaviour is as today — tracked
  follow-up, below.
- **Restart.** New lineage, earlier segments kept: the stores descend from everything committed before
  the stop. A lost or unreadable record trusts only the new segment.
- **Crash during a resync (H3).** The record says `resyncing`: nothing is trusted, whatever mixture the
  stores hold. A promotion from that state serves nobody who states a version until released.
- **Second failover.** C's record is B's capped at C's watermark plus C's own; recorded evidence, the
  bar and the pinned segments travel in the bundle. New evidence against an older lineage is accepted
  on its tag, not on a window.

**Residual (L5).** A hypervisor revert of a control-plane VM (disk *and* memory) resumes the same
activation with the same lineage ID and an older counter: it can re-issue `(lineage, version)` with
other content, and nothing inside the process can see that. The digest in the tag makes the collision
detectable after the fact (a node presenting a valid tag whose digest differs from ours at the
committed `(lineage, version)` raises the "tag contradicts trusted state" alert), not preventable.
Reverting a control plane's memory image is unsupported and documented as such.

### Wire and persistence

| Change | Compatibility |
|---|---|
| `ConfigSnapshot.lineage`, `.digest`, `.provenance_tag` | additive; older data planes ignore them |
| `known_lineage`, `known_digest`, `known_tag` on `GetConfig` / `GetConfigDelta`; `config_lineage`, `config_digest`, `config_tag` on the heartbeat | additive; an older control plane ignores them |
| `unchanged` reply: `committed_version`, `committed_lineage`, `committed_digest`, `committed_tag`, `synced_fp` | additive; the existing `version` field keeps its meaning for older data planes |
| delta reply: target lineage, digest, tag; ring entries: base lineage and version | in-memory ring; additive on the wire |
| data plane stores lineage, digest and tag beside its last applied version | absent after an upgrade until the node is labelled or applies a snapshot |
| `HAStateBundle.ancestry`, `.provenance_keys_encrypted`; gate gains the bar and the window | additive; a bundle without ancestry leaves the standby with an empty record |
| preserved snapshot gains lineage, digest, tag and the ancestry record at demotion | one without them is never adopted and never refutes |
| `ha_ancestry.json` replaces `ha_applied_version.json` and the version-floor file | read once for migration: the old watermark is **not** trusted as a cap (no lineage behind it); the floor is |
| provenance keyring, stored like the CA key | generated on first activation of a build that has none |
| `ha_publish_gate.json` loses `foreign`, `foreign_ranges`, `foreign_raised`, `implausible`, synthetic gaps | old fields ignored; an armed gate from this branch's earlier builds loads as held |
| `ha_config.json` sticky facts gain token/term scope | an unscoped fact from an earlier build is honoured once and rewritten with its scope |

### Removed

`ForeignRanges`, `ForeignRaised`, `maxForeignReservationSpan`, `Implausible`, `reserveVersionsLocked`,
`reserveForForeignLocked`, `raiseVersionReserving`, `mergeRanges`, `raiseFloorForReservationsLocked`,
`ensureReservedVersionFloor`, the other-lineage ("Foreign") evidence list and its paging, synthetic
gaps, evidence versions in the promotion floor, "publish above every reported version", gap decisions
by bare version number, the blocklist fingerprint as an adoption veto, refutation from a live record,
and the separate non-fatal watermark file.

### Kept

The gate armed and durable before the role is visible; fail-closed persistence; evidence only from an
authenticated enrolled node (TLS-first; a heartbeat counts only for the sender's own node); the write
hold including IdP mutations; the live-leader refusal marker; `standbySyncedMu`; the consistent
`HASync` capture (now configuration, gate, ancestry and keys); `versionPlus`; lineage-bound adoption;
the recorded-report rule; part C in full.

### Test plan (owner's acceptance criteria)

Each test gets a negative control that disables the one mechanism it proves.

1. *Adversarial reports*: `MaxInt64`, `MaxUint64` and beyond as raw JSON, negatives, non-numbers; every
   lineage, digest and tag shape (empty, malformed, oversized, truncated, wrong key ID, a valid tag
   replayed with another version or digest) on all three doors — no counter movement, no gate write for
   unknown classes, the right class, no panic.
2. *Repeated malicious reports*: 10^5 from one node, rotating versions, lineages and tags (including
   one genuine replayed tag), concurrent with healthy polling — counter and ancestry file unchanged;
   gate file size bounded; at most one hold, then barred, across a restart and a failover; alerts
   bounded by the hysteresis; healthy replies unaffected.
3. *No unnecessary full downloads*: byte-counted — a healthy node at the committed version gets
   `unchanged`; an unknown or gap node never receives a snapshot on `GetConfig` and never "resync" on
   `GetConfigDelta`; after a promotion each trusted node downloads exactly once.
4. *Cross-lineage collisions*: two lineages with the same numeric version — class, delta base (armed and
   unarmed), adoption prefix, label bootstrap refused when the fingerprint differs.
5. *Unknown nodes later crossed by ordinary commits*: still `unchanged`, still unknown; served after a
   wipe (`known_version: 0`) or a bulk release.
6. *Ancestry record*: a crash at every step of an ordinary commit, a resync (H3), an adoption (M5) and
   an arming; an unreadable or missing file; a failed write refuses the commit and the leadership (M4);
   65 activations with pinned segments (property test: compaction only shrinks the trusted set); a
   promotion inheriting the record; migration from the old files.
7. *Arming and disarming*: each H2 trigger arms on resume; a plain restart keeps its state; automatic
   disarm only after every enrolled node is verified or released; a silent node blocks it.
8. *Concurrency* under `-race` with shuffled interleavings: polling, commits, adoption, release,
   promotion, demotion and resume; the `HASync` capture is consistent; no bundle before the sync record
   is durable; resume cannot clear or inherit a sticky fact (Codex P1, L3).
9. *Recovery from a hold*: adoption once the previous leader returns (legacy and lease, including
   A(E1)→B(E2)→A(E3) committed under E3); a dissenting node kept alone (M2); refutation only from a
   preserved record and only after adoption was tried (H1, with the reviewer's W+3 scenario as the
   negative case); operator release; evidence-cap overflow (L4).
10. *Provenance scenarios* end to end: every bullet of the provenance argument.
11. *Keys*: generation, sealed replication, rotation with four keys, a dropped key, a cluster without a
    key, `--cluster-insecure`.
12. *Compatibility and upgrade order*: older data plane on an unarmed gate (unchanged) and on an armed
    gate (unknown, one aggregate line and alert); the three-step order end to end; an out-of-order
    promotion warns and is recovered by the bulk release.

### Tracked follow-ups (out of scope here)

- **Restore from backup on an unarmed leader** stays a silent rollback, as today. Extending the
  allowlist to a never-promoted control plane is a separate decision.
- A data-plane "serve my last-good snapshot" RPC (*adopt from node X*) remains rejected: adopting
  configuration from a data plane crosses the trust boundary the invariants draw.

### Points for the reviewer

1. **The gap window is now a consistency check, not the gate.** With provenance tags a hold needs a
   valid tag, which already proves the version was issued; the window `(cap, cap + 2^20]` (L1) can then
   only reject a tagged version that trusted state says cannot exist. I kept it, persisted at arming, as
   exactly that check (and as the alert for a possible key compromise), and did not make it a
   precondition for lineages absent from the record, which have no cap.
2. **Automatic disarm (M8) requires every enrolled node to report.** One permanently offline, still
   enrolled node keeps the gate armed until it is unenrolled or bulk-released. I think that is the right
   default; a time-based disarm would hand that node a numeric rollback when it returns.
3. **M4 changes behaviour outside HA:** an ordinary configuration save now fails when the version record
   cannot be written, where today it logs and continues.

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
