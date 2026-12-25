# Chaos engineering review — 2026-12-17

Reviewer: Culvert Chaos Engineer (automated round). Base revision `386d1b4`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-146**, in a committed placeholder row as commit one
(`d858214`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the
highest id anywhere on `origin/main` at `386d1b4`; eight chaos ids are held by
**open, unmerged** pull requests (`138`–`145`), so the highest claimed anywhere
is 145 and this round took 146.

Scope: **the publication gate's evidence invariant at HA genesis** — the one
path to a fencing-lease grant that consumes the history key's previous value
and leaves neither an arming decision nor a pending record. Chosen by sweeping
the ADR-0064 part D series merged 2026-12-05…09, the newest split-brain-
critical mechanism on the tree, against the SIMULATE list's *lost cluster
member*, *node reboot*, *split brain* and *control plane unavailable* rows.

---

## 1. Executive summary

**CHAOS-146 (MED today, HIGH once the gate serves) — "genesis starts unarmed"
was argued for a new deployment and applied to a predicate that cannot tell a
new deployment from a replacement node.**

ADR-0064 part D6c states the invariant that makes the publication gate
trustworthy in one sentence: a lease grant replaces, **in the same
transaction**, the history it decides from, so a decision lost after the grant
would leave the next grant only this node's own entry. Three paths take a
grant, and the ADR argues each honours it:

| path | how it honours the invariant |
|---|---|
| a boot resume (`resumeAcquireRound`, `ha_lease_recovery.go:187`) | records the grant as pending BEFORE the acquire (`ha_lease.go:140` → `notePending`) |
| a lease recovery (`ha_lease_recovery.go:336`) | the same |
| a promotion (`ha.go:1588`) | arms the gate durably BEFORE its acquire (`openPromotionLineage`, `ha.go:1715`) |

The fourth caller of the same acquire is **HA genesis**, and the ADR exempted
it in a half-sentence: *"A promotion arms before its acquire and genesis starts
unarmed, so neither records one."* At base, `EnableAsLeader` acquired with
`pending=false` (`ha.go:479`), armed nothing, and then called
`resetForGenesis` to **disarm** whatever was stored (`ha.go:532`,
`ha_publish_gate.go:343`).

**Why the exemption does not hold.** `EnableAsLeader`'s only precondition is
`h.Status().Role != ""` (`ha.go:463`). That is a property of **this process's
HA role**, not of the cluster. A node with enrolled, non-revoked data planes
(`enrolledNodeIDsOf`, `ha_publish_gate.go:250`) and a lease backend whose
history names another holder satisfies it exactly as a greenfield node does.
That is not a corner case; it is the node-replacement runbook — the former
leader is gone, its data planes are still enrolled and still carry state from
**its** lineage, and the operator enables HA on the replacement against the
same etcd. The gate exists for precisely that situation, and genesis's grant
read the evidence for it, discarded it, and started unarmed.

Measured on this tree, before the fix, through the real `EnableAsLeader` path
with a backend whose last grant was `cp-other`:

| probe | observed at base |
|---|---|
| gate in memory after the enable | `armed=false, reason=""` |
| gate on disk (`ha_publish_gate.json`) | **file absent** |
| pending record (`ha_lease_pending.json`) | **file absent** |
| the history value genesis read | `Previous{Found: true, Holder: "cp-other", …}` — consumed |
| the same evidence through a **resume** | `armed=true, reason="lease resume after another holder"` |

The last two rows are the finding in two lines: **the same node, the same
cluster, the same evidence — a resume arms and records, a genesis armed
nothing and recorded nothing, and the evidence is gone either way.**

**Three consequences follow from one discarded `Previous`.**

1. **The gate starts unarmed on the one node that needed it armed.** The
   armed state is what holds publication until every enrolled data plane has
   reported a trusted version since the arming
   (`maybeDisarm`, `ha_publish_gate.go:292`). A replacement leader whose data
   planes still carry the predecessor's lineage is the case the hold is for.
2. **Nothing records that it happened.** Promotion's exemption is sound
   because a promotion arms unconditionally; genesis's is the only path that
   both decides nothing and records nothing, so no later grant can recover the
   decision — the pending mechanism's whole purpose.
3. **The evidence is destroyed for every reader, not only this one.** The
   history key is cluster-wide and holds exactly one previous value.

**Severity is MED today and HIGH on the release that serves the gate.** Part
D6b is explicit that this slice is *state only*: "nothing served depends on the
gate", and the armed serving rules land with the release. So the live cost
today is a wrong state and a wrong operator surface
(`GET /api/cluster/ha`), not wrong bytes on the wire. That is the argument for
fixing it now rather than later: the window in which this is cheap is the
window in which nothing depends on it.

**The fix is the decision the other paths already take.** Genesis now records
its grant as pending before the acquire, and decides from the grant's own
evidence through the same `resumeArmReason`, arming for the genesis
activation's lineage durably before the leader role is visible. "Genesis starts
unarmed" is preserved **where it was argued**: a fresh backend reports no
previous value, so a true greenfield genesis arms nothing and the reset runs
exactly as before. The fix can only fire when the backend itself says another
node led.

---

## 2. Failure scenarios

| # | Scenario (SIMULATE row) | Behaviour at base | Expected | Now |
|---|---|---|---|---|
| 1 | Lost cluster member → node replacement: leader gone, its DPs still enrolled, HA enabled on the replacement | genesis consumes `Previous{Holder: other}`, gate unarmed, no record | the gate is armed for the genesis lineage, as a resume would | armed, audited, durable before the role |
| 2 | Clean greenfield genesis (fresh etcd) | unarmed | unarmed — nothing has been followed | unchanged (no `Previous`, nothing arms) |
| 3 | Genesis whose history names this node's own grant for a lineage its record holds | unarmed | unarmed — the node it says led is this one | unchanged |
| 4 | Disk full / read-only `/data` at the moment of the arming write | n/a (nothing was written) | the enable is refused, no role taken, the staged grant abandoned | refused; `role=""`, `epoch=0`, `WriteAllowed()=false`, grant abandoned |
| 5 | Disk full at the moment of the **pending** write | n/a | nothing is acquired, so the evidence stays in the backend | refused; the history still names the other holder |
| 6 | SIGKILL between the grant and the arming write | the decision is lost with no trace | the next grant arms on an undecided grant of this node | the retry arms with `HA genesis: lease resume after an earlier grant whose arming decision was not recorded` |
| 7 | Legacy mode (no lease backend) | unarmed, no record | byte-identical | unchanged |

---

## 3. Risk matrix

| Risk | Likelihood | Impact (today) | Impact (once the gate serves) | Detection | State |
|---|---|---|---|---|---|
| Replacement leader starts unarmed over a predecessor's data planes | **Medium** — a documented operational flow, not a race | Wrong gate state and operator surface | Deltas published against a base no data plane holds | None at base: the absence of an arming is silent | **Fixed** |
| The grant's evidence is destroyed for every later reader | Medium (same trigger) | Latent | Latent | None | **Fixed** (pending record) |
| A refused arming write takes leadership anyway | Low | Would defeat the fix | Same | The enable's own error | **Fixed** (refusal + grant abandonment) |
| A greenfield genesis arms spuriously and holds publication | **Low by construction** | — | — | Disarms by itself with no node enrolled | **Negative control** |

---

## 4. Recovery assessment

**Automatic.** Every refusal this change adds is retryable and leaves a clean
node: no role, no epoch, no write authority, the staged grant abandoned through
`clearLeaseGrant` (the shape CHAOS-71's wall requires), and the lease itself
runs out its TTL — ADR-0005 S1 gives the `Provider` no `Release`, so the
bounded stall is the documented one. The retry decides again from the pending
record, which is why scenario 6 arms instead of silently forgetting.

**Manual.** None required. An armed gate disarms by itself, audited, once every
enrolled data plane has reported a trusted version; with none enrolled it
disarms at once, which is what bounds the cost of arming on a near-greenfield
node.

**Not changed:** the gate is still in effect only on the HA leader, a demotion
still forgets it in memory, and a restart still reads the stored state.

---

## 5. Operational impact

The customer-visible change is **one new refusal and one new hold**, both on
nodes that would otherwise have been silently wrong:

- An HA enable can now fail with `HA enable refused: publication gate: armed
  state not persisted …` when the data directory cannot be written. Before, the
  same storage fault let the enable proceed. The remedy is the storage remedy;
  the node stays a clean, roleless, retryable candidate.
- An HA enable on a replacement node now leaves the gate armed, visible on
  `GET /api/cluster/ha` with its reason and disarm progress (no new field: the
  reason is free text and `addPublicationGateState` already carries it), and
  audited as `ha.publication_gate.arm`. An operator who expected "enable HA and
  it is immediately authoritative" meets a hold that clears itself as the data
  planes report in.

No new setting, flag, route or GUI binding, so there is no GUI/API parity
obligation and no management surface to claim.

---

## 6. Security impact

The gate is a fail-closed authority control: it decides whether a new leader
may publish to data planes that may have followed someone else. The defect
inverted it on the one path where the backend had just told this node that
someone else had led. The direction of the fix is strictly toward fail closed,
and it is gated on the backend's own evidence rather than on a heuristic, so it
cannot be triggered by a node's local state alone.

Two properties are deliberately preserved:

- **Leadership never depends on the history key.** A backend that refuses it
  reports `Previous.Unrecorded`, which this change reads as a reason to arm —
  never as a reason to refuse the grant.
- **A refused gate write never silently downgrades.** It refuses, as a
  promotion and a resume already do.

---

## 7. Data integrity impact

None observable today (part D6b is state only). The record this change adds —
one `ha_lease_pending.json` write before a genesis grant and its clearing after
— uses the existing bounded, strictly-decoded format (`haLeasePendingMax` 32,
overflow collapses to a set that always holds). No wire or persistence format
changes, so a downgrade reads both files exactly as before: an older build
ignores a pending record it did not write, and reads a gate armed by this one
through the same `pubgate.Decode`.

---

## 8. Monitoring, logging and alert quality

The arming is audited (`ha.publication_gate.arm`, object = the lineage) and
logged, and the reason is prefixed `HA genesis: ` so the operator surface says
which path armed it — the pattern `publishGateArmInPlace` already set for a
recovery. A refused enable logs the cause and returns it to the caller.

**Not added, deliberately:** no new counter or alert. The gate's existing
status, progress and alerts (part D5b) already carry an armed gate, and adding
a genesis-specific signal would duplicate them. The gap that remains is the
register's standing one — nothing here has recency, so an operator reading the
status cannot tell an arming made a minute ago from one made last week (WK-5,
CHAOS-59/123/124/126 R4, CHAOS-137 R3).

---

## 9. What this round verified already handles failure correctly

Three mechanisms in the same area were probed and found sound; each is a
negative result worth recording because each looked like the same defect.

1. **A promotion that fails after its acquire.** It consumes the history
   exactly as genesis did, and `endLineageUnlessLeader` → `undoArm`
   (`ha.go:1741`, `ha_publish_gate.go:180`) then **disarms** what it armed, so
   the evidence is gone and the gate is unarmed with no pending record. It is
   nonetheless safe, and the argument is reachability: the only node whose
   later decision could have needed that evidence is the node that consumed it
   (every other node reads `prev.Holder != self` and arms), and that node
   cannot reach leadership again except through another promotion — a standby's
   persisted role is written only on success (`ha.go:1666`), so no resume or
   recovery path admits it — and **every promotion arms unconditionally**. The
   exemption that failed for genesis holds here.
2. **The pending record's clearing is not too broad.** `resolvePending` clears
   the whole set, not one lineage, which looked wrong for a set holding an
   older undecided lineage plus this grant's. It is correct: a decision is
   reached only after reading `prev`, and `prev` names the immediately
   preceding grant, so an older undecided lineage of this node is either that
   grant (and arms) or has been superseded by a foreign grant (which arms for
   its own reason). Pinned by the existing
   `TestPublishGate_ARefusedResumesRetryStillArms`.
3. **The token bucket behind every bandwidth policy is immune to NTP steps.**
   `tokenBucket.consume` (`internal/bandwidth/bandwidth.go:81`) refills from
   `now.Sub(tb.lastRefill)` over wall-clock readings, which reads as a clock-
   rollback defect (a backward step would drive the bucket negative and wedge
   it closed for the duration of the jump). It is not: both operands come from
   `time.Now()` and keep their monotonic reading, and `Sub` uses the monotonic
   clock when both have it. Nothing on that path strips it (no `UTC()`,
   `Round()` or serialization round-trip). No change; recorded so the next
   round does not re-derive it.

---

## 10. Residual risk

1. **Genesis is still identified by this process's HA role.** The fix makes the
   grant's evidence decide, which closes the case the backend can see. It does
   not give `EnableAsLeader` any notion of "this cluster has followed someone" —
   a replacement node pointed at a **fresh** lease backend while its data planes
   still carry the predecessor's lineage reads no previous value and arms
   nothing. Nothing on this tree can see that, and the remedy is operational
   (the replacement joins rather than enables); recorded, not fixed.
2. **The window inside genesis is narrowed, not removed.** The arming is
   durable before the role is visible, but the grant still precedes it. A
   process killed in between leaves the evidence consumed and the decision
   unmade — which is exactly what the pending record now covers, so the
   recovery is a later arming rather than none. The structural fix (deciding
   before the grant) is not available: the evidence only exists in the grant's
   own response.
3. **`undoArm` remains an asymmetry.** §9.1 is an argument from reachability,
   now with the promotion path's unconditional arming behind it, not a
   mechanism. A future path to leadership that decides from the history and is
   reachable by a node after a failed promotion would reopen it. Worth a wall
   test; out of this round's scope.
4. **No recency on the gate's state** (§8), the register's standing gap.
5. **The gate is per-process.** Nothing aggregates arming across a cluster, so
   an operator cannot see that one node is holding and its peers are not.
6. **An armed genesis whose enable is then claimed leaves its arming behind.**
   If a role is taken between the arming and `h.role != ""`'s re-check
   (`ha.go:507`), the enable abandons its grant and returns `errHARoleHeld`
   while the gate stays armed for a lineage that did not lead. The direction is
   safe — armed means publication is held, and `effective()` reads the state as
   unarmed on anything but the HA leader, so it binds only once this node leads
   — and the next leadership writes the state anew. It is imprecise rather than
   wrong, and narrowing it would mean an undo with the same asymmetry §9.1
   describes. Recorded, not fixed.
7. **CHAOS-137's and CHAOS-136's residuals are untouched** and remain open.

---

## 11. Tests

Ten gates in `ha_publish_gate_genesis_chaos146_test.go`, all driving the real
`EnableAsLeader` path over `halease.Fake`:

| Gate | Property |
|---|---|
| `GenesisAfterAnotherHolderArms` | **the reproduction.** A genesis whose backend says `cp-other` held the lease arms for the genesis lineage, on disk and in memory, with the prefixed reason, audited |
| `GenesisAfterItsOwnIDNamingAnUnknownLineageArms` | the other reachable foreign shape — this node's ID naming a lineage its record never opened |
| `FreshBackendGenesisStillStartsUnarmed` | **negative control**: no previous value arms nothing, AND a stored armed state is still reset. Passes at base, so the fix cannot be mistaken for having armed everything |
| `GenesisAfterItsOwnGrantDoesNotArm` | **negative control**: a genesis after this node's own grant for a lineage it owns arms nothing. Passes at base |
| `LegacyModeGenesisIsUnchanged` | **regression control**: no provider ⇒ no grant, no arming, no pending file. Passes at base |
| `GenesisRecordsItsGrantPendingBeforeMakingIt` | the ordering as an executable claim: a wrapping `Provider` records whether the pending file existed at the instant of the grant. A record written after the grant protects nothing |
| `GenesisRefusedWhenTheGateCannotBeWritten` | the arming is durable before the role: a refused write refuses the enable, `role=""`, `epoch=0`, `WriteAllowed()=false`, nothing armed in memory, and the staged grant abandoned |
| `ARefusedGenesisRetryStillArms` | scenario 6: the refused genesis consumed the evidence, and its retry still arms — on the pending record — then clears it |
| `GenesisAcquiresNothingWhenThePendingRecordCannotBeWritten` | a pending record that cannot be written means no acquire: the history still names `cp-other` and HA is not enabled |

`TestChaos71_Wall_EveryLeaseGrantIsInstalledOrCleared` found the first draft's
new refusal exit, which returned after taking a grant without abandoning it —
the architectural gate doing its job on this change before any reviewer did.
The exit now calls `clearLeaseGrant(true)`, and the wall is joined by a
behavioural assertion on `grantEpoch` in the refusal gate.

**Mutation testing.** Four mutations, each applied to the fixed tree and
reverted. The three controls never fail; every other gate is caught by at
least one, and each mutation is caught by a distinct set:

| mutation | caught by |
|---|---|
| M1 — the base: `pending=false`, no evidence decision, unconditional reset | the 6 non-control gates |
| M2 — decide from the evidence but do not record the grant as pending | `GenesisRecordsItsGrantPendingBeforeMakingIt`, `ARefusedGenesisRetryStillArms`, `GenesisAcquiresNothingWhenThePendingRecordCannotBeWritten` |
| M3 — arm, then run the genesis reset anyway | `GenesisAfterAnotherHolderArms`, `GenesisAfterItsOwnIDNamingAnUnknownLineageArms`, `ARefusedGenesisRetryStillArms` |
| M4 — a refused gate write no longer refuses the enable | `GenesisRefusedWhenTheGateCannotBeWritten`, `ARefusedGenesisRetryStillArms` |

---

## 12. Product contracts

`go run ./cmd/contractcheck impact -base origin/main` names **CLU-004**,
because `ha.go` is one of its `code` paths. Its invariant is the automatic
failover eligibility predicate — whether a standby that applied a bundle within
the freshness window may self-promote, how a legacy sync round counts toward
the leader-unreachable threshold, and that manual promotion is never refused on
those grounds. This change touches none of it: it adds a decision to
`EnableAsLeader`, which is not a failover path, and leaves the predicate, the
window, the round accounting, the promise rules and every manual-promotion
response byte-identical. No customer-observable failover behaviour changes, so
no `amended` record is warranted; the authority named by the entry
(`ha_failover.go` over the standby sync loop) is not the authority this change
touches (`EnableAsLeader`, over the gate owned by `ha_publish_gate.go`).

ADR-0064 part D6b/D6c is amended in the same change: "genesis starts unarmed"
now reads "unless its own grant's evidence says otherwise", with the reasoning
and the preserved greenfield cases recorded beside it.

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test . -run TestChaos146 -count=1 -v` | 10/10 pass; each fails as designed under its mutation |
| Grant-ownership wall | `go test . -run TestChaos71_Wall -count=1` | pass (failed on the first draft; see §11) |
| **Whole root package** | `go test . -count=1` | **pass** (546 s) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** |
| Determinism | `go test . -run 'TestChaos146\|TestPublishGate\|TestChaos71_Wall\|TestAncestry' -count=1 -shuffle=on` (×3) | pass |
| Race | `go test . -count=1 -race -run 'TestChaos146\|TestPublishGate\|Lease\|TestChaos71'` | pass |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | CLU-004 touched by file; invariant unaffected (§12) |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=15m --new-from-rev origin/main` (v2.15.0, built with the `go.mod` toolchain `go1.27.5`) | 0 issues |
| Lint, full tree vs base | `golangci-lint run --timeout=25m .` on this tree and on `origin/main` | **identical**: 160 issues both sides, same per-linter totals; the one `ha.go` finding (`errcheck` on `h.promote`, line 1410) is present on the base and untouched |

The full-tree comparison is run as well as `--new-from-rev` because `cyclop`,
`funlen` and `gocognit` attribute to a function's declaration line, so
`--new-from-rev` cannot see a function this change made more complex — relevant
here, since it adds lines to `EnableAsLeader`.

Not run: the hosted CI aggregate, CodeQL, the Docker/e2e suites, and the
embedded-etcd conformance leg beyond its place in `./internal/...`. A passing
local check is not a passing merge gate.

---

## 14. Process observation, carried forward

CHAOS-137 §12 recorded that ten consecutive chaos rounds were open and merged
into nothing. That has partly resolved — CHAOS-137 itself merged (#2286 on
2026-12-10) — but eight ids (`138`–`145`) are again held by open pull requests,
so the documented "highest id on `origin/main`" procedure would have collided
on this round too. The open-PR sweep remains the load-bearing half of the
claim, as that round warned.
