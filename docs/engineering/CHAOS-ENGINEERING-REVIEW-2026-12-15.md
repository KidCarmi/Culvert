# Chaos engineering review — 2026-12-15

Reviewer: Culvert Chaos Engineer (automated round). Base revision `6a2b9bf`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-144**, in a committed placeholder row as commit one
(`6bb8f0f`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` was the
highest id anywhere on `origin/main` at `6a2b9bf`, but ids 138–143 are held by
**open, unmerged** pull requests (#2304/140, #2313/141, #2318/142, #2343/143 and
the 138/139 rounds), so the highest claimed anywhere is 143 and this round took
144. §12 treats the open-PR backlog as an operational finding in its own right.

Scope: **the data plane's control-plane health surface when the epoch fence is
the thing refusing config** — a DP stranded on a fenced-out (demoted) control
plane. Handed to this round explicitly by CHAOS-142 (#2318) residual 1, which
reproduced the shape, named "recency" as the missing ingredient, and deferred it
as "a health-surface and address-selection change, a different owner and blast
radius from a decode gate". This round takes the **health-surface half only**
and leaves address selection as a recorded residual (§10.1).

---

## 1. Executive summary

**CHAOS-144 (HIGH) — a data plane that is refusing every configuration its
control plane offers it reports healthy on every surface it has, and never
moves off that control plane.**

The refusal itself is correct. `dpObserveEpoch` (`ha_fencing.go:207`) rejects a
snapshot whose fencing epoch is below the ratchet — a CP that lost leadership
must not keep steering this node's policy — and that is the fail-closed posture
the register asks for. What was missing is any way to **see** it. Three
mechanisms compound:

1. **The poll is marked healthy before the payload is judged.** `pollConfig`
   calls `dpMarkCPPollHealthy()` (`controlplane_client.go:605`) the moment the
   GetConfig RPC returns bytes — before the reply is parsed, cap-validated,
   epoch-fenced or applied. A demoted CP that still answers every poll therefore
   holds `dpControlPlanePollFailing` false forever.
2. **The fence is the one rejection point that leaves no machine-readable
   mark.** `fetchAndApply` returns at the fence (`controlplane_client.go:675`)
   without `markConfigSnapshotApplyRejected()`. Every other rejection in the
   `received → parsed → validated → fenced → synchronized → applied` chain calls
   it: malformed JSON, over-cap validation, IdP sync failure, apply refusal.
   That omission is **deliberate and documented**
   (`configsnapshot_apply_health.go`) — a fencing refusal is a
   leadership/epoch-topology condition, not a verdict on whether the config
   CONTENT is valid — and it is justified on the grounds that the fence is
   *"already observable via the HA lease/fencing surface"*.
3. **That premise is false on a data plane.** The HA lease/fencing surface
   belongs to the CP/HA members; a DP is not in the lease group. `dpLastSeenEpoch`
   reached **no** DP surface at all — its only non-test readers were the
   SaaS-feed authority resolver (`saas_feed_runtime.go:184`) and the delta
   request body (`controlplane_client.go:913`).

So the compound state read as a perfectly healthy node. Measured on this tree,
before the fix, through the real path (`dpObserveEpoch` after a seeded ratchet,
with the transport marked healthy exactly as `pollConfig` marks it):

| probe | observed |
|---|---|
| `dp_last_known_good_config` after 5 consecutive fence refusals | **`ok` — "control plane polling healthy"** |
| `dp_config_snapshot_apply` after the same 5 | **`ok` — "last config snapshot/delta applied successfully"** |
| `dpControlPlanePollFailing` | **false** |
| top-level `/api/diagnostics` verdict | **ok** |
| `/ready` `cp_poll` row | **ok** |
| machine-readable record of the refusals | **none** |
| artifact of any kind | 5 × `logger.Printf`, un-rate-limited, one per poll |

**`checkConfigSnapshotApply`'s own doc comment names this exact state as the
failure mode it exists to catch** — *"Without this check that state reads as a
plain 'control plane polling healthy' ok, even though this node is silently
stuck on stale policy/auth config"* (`diagnostics.go:420-431`) — and the fence
is the one way into it that it cannot see.

**The condition is permanent, not transient.** Failover is charged only by a
**transport** error (`pollConfig`'s `c.failCount`), and a CP that answers
healthily never charges one. Nothing moves the node off the zombie and nothing
times the condition out. A DP stranded this way enforces its last applied
policy and auth indefinitely: a revoked credential is still honoured here, a
newly-blocked destination is still allowed here, and every probe an operator or
load balancer has says the node is fine.

**The fix gives the data plane the fencing surface that
`configsnapshot_apply_health.go`'s exclusion already assumes exists**, rather
than undoing that exclusion. The fence gets its own signal — with **recency**,
which is the ingredient the register has now named as missing in six consecutive
rounds (WK-5, CHAOS-59, CHAOS-123, CHAOS-124, CHAOS-126 R4, CHAOS-137 residual
3, CHAOS-142 residual 1).

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | CP demoted, still answering polls; DP refuses its snapshots | every DP row `ok`; no counter, no row, no gauge | `dp_config_fenced` warns naming the reason; gauge 1; counter rising |
| F2 | The same, sustained past the grace window | unchanged — still `ok`, indefinitely | row escalates to **fail** and says how long |
| F3 | CP lost its lease and stamps epoch 0 after a positive epoch was seen (the PR #536 zombie shape) | refused, unrecorded | refused **and** recorded as `no_epoch` |
| F4 | DP reaches the real leader (higher epoch) | nothing to clear — nothing was set | fence clears by itself; row green with no operator action |
| F5 | Steady-state poll re-stamping the same epoch | — | clears too; the signal is live state, not a latch |
| F6 | Fence up, then a backwards wall-clock step / NTP correction | — | row unaffected: the stamp is monotonic, and a future stamp clamps to age 0 rather than reading negative |
| F7 | Sustained fence, one refusal per 30 s poll | — | the stamp marks the **transition**, so the row can still age past the grace window instead of being pinned at `warn` forever |
| F8 | Healthy DP, epochs accepted | `ok` (correct) | `ok` — pinned as a negative control |
| F9 | CP / standalone appliance (not a DP) | row absent | row is `ok` and can never be anything else — pinned |
| F10 | Transport genuinely down (CP unreachable) | `dp_last_known_good_config` warns (correct) | unchanged — this round does not touch that row's claim |
| F11 | Snapshot content rejected (malformed, over-cap) | `dp_config_snapshot_apply` fails (correct) | unchanged — pinned, so the two rows cannot drift into claiming the same thing |

---

## 3. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 144-1 | A DP refusing every snapshot from a fenced-out CP reports `ok` on every surface it has | **HIGH** | MED — needs a leadership change that leaves a DP pinned to the demoted CP; split-brain and failed/partial failover are exactly the conditions HA exists for | the node's whole enforcement posture: stale policy, stale auth, stale blocklist, indefinitely | **none** — one unbounded log line per poll, and `retry`-style log spam is what operators filter out |
| 144-2 | The condition never self-heals and the node never fails over | **HIGH** | same trigger | the node stays stranded until a human notices | none |
| 144-3 | `/ready?strict=1` keeps a stranded node in the load-balancer rotation | MED | same trigger | traffic keeps being steered to the node least able to enforce current policy | none |
| 144-4 | The documented justification for excluding the fence from the apply marker is false for a DP | MED | — (latent) | a future reader re-derives the same wrong conclusion | — |

Severity rationale: 144-1 is HIGH rather than MED because the state is
**indistinguishable from health** on every surface simultaneously — the
diagnostics contract, the readiness probe and the metrics plane all agree the
node is fine — and because it is **permanent** rather than a one-interval cost.
It is not CRITICAL because nothing is mis-enforced *relative to the config the
node holds*: the node enforces a real, coherent, previously-valid policy
generation. What it loses is every change made since. No content bypasses
scanning and no credential check is skipped; what ages is which credentials and
which destinations the node knows about.

---

## 4. Recovery assessment

- **Automatic recovery of the fence itself: yes, and that is why the signal is
  a live state rather than a latch.** The moment the DP reaches the CP that
  actually holds the lease — which stamps a **higher** epoch — the ratchet
  accepts, the fence clears, and the row goes green with no operator action and
  no restart (F4/F5, pinned by
  `TestCHAOS144_TheFenceClearsWhenTheRealLeaderIsReached`).
- **Automatic recovery of the stranding: none, before or after.** This round
  does not change address selection. A DP pinned to a CP that answers polls is
  never failed over, because failover is charged by transport failure alone.
  What changes is that the operator can now *see* that they must act.
- **Manual recovery: point the node at the CP that holds the lease, or restart
  it so it re-reads the CP address list.** Both were available before; neither
  was discoverable, which is the whole defect. The row now says which action to
  take.
- **The cumulative counter deliberately survives recovery.** It is the
  magnitude of the incident and remains readable after the condition clears, so
  a flap that resolved between two scrapes is still attributable. Pinned by
  `TestCHAOS144_TheFenceClearsWhenTheRealLeaderIsReached` ("the count is history
  and must NOT be cleared") and by the metrics gate.

---

## 5. Operational impact

Before: an operator whose cluster had a leadership change and a DP that did not
follow it had **nothing**. The diagnostics page said ok, the readiness probe
said ok, Prometheus had no series for it, and the process log carried one
`DataPlane: REJECTED config snapshot from a stale control plane (epoch N < last
seen M)` line every 30 seconds — a line that, repeated indefinitely at poll
cadence, reads as background noise rather than an incident.

After: `dp_config_fenced` on the role-gated `/api/diagnostics` contract, `warn`
on the first refusal and `fail` once the fence has been up past the grace
window, naming the reason and the action. The GUI needs no change — the
Diagnostics panel renders rows generically from `code`/`status`/`message`/
`operator_action` and sorts problems above healthy rows
(`static/index.html:19172-19188`), so the row appears, sorted to the top, as
soon as it is non-ok. Two Prometheus series pair state with magnitude:
`culvert_dp_config_fenced` (gauge, alert on this) and
`culvert_dp_config_fence_refusals_total` (counter, size the incident with this).

Customer impact of the fix itself: **none on the happy path.** Nothing about
what is accepted or refused changes — this round adds no gate and removes none.
A healthy DP gains one more `ok` row. F8/F9/F10/F11 are the controls that keep
that honest.

**Deliberately NOT changed: the `/ready` verdict.** Adding a fence row to the
readiness probe would let `/ready?strict=1` eject a stranded node from the load
balancer, which is arguably the right posture — a node that cannot enforce
current policy is a node that should not take traffic — but it is a
customer-visible posture change with fleet-wide consequences during a leadership
event, and `/ready` is served **unauthenticated on the proxy port**, where the
disclosure contract (`readyz_dp_health.go:28-52`) forbids a row detail that
names the enforcement consequence. That is residual 2, not an omission.

---

## 6. Security impact

The defect is a **fail-closed control whose operation is invisible**, which is
the inverse of the shape CHAOS-137 recorded (a fail-closed control silently
loosened). Here the control works exactly as designed; what fails is the
product's ability to tell anyone that it is working, and therefore that the node
behind it is frozen.

Two properties make it worse than "a missing metric":

- **The invisibility is load-bearing for an attacker's dwell time.** The
  security value of a gateway's policy plane is that a change — a revoked
  credential, a newly-categorised C2 domain, a tightened rule — reaches
  enforcement. A stranded DP honours the pre-change world indefinitely, and the
  surfaces an operator would check to notice all report green.
- **It is reached by the conditions HA exists to survive.** A demotion, a
  partial failover, a split brain, a CP that is up but no longer the leader —
  these are not exotic faults, they are the designed-for events. The fence is
  the correct response to them; the silence is not.

No credential, content or persisted state is involved, and the fix adds no new
input to any trust decision. The new row is on the **role-gated**
`/api/diagnostics` surface, not the unauthenticated probe, and its reason field
is one of two **fixed** strings — the observed and expected epoch numbers stay
in the process log, where `dpObserveEpoch` already sanitizes and prints them,
rather than being put on an API surface.

---

## 7. Data integrity impact

None. The counter, stamp and reason are process-local and derived; nothing is
persisted, and no wire or on-disk format changes. `dp_last_seen_epoch.json` is
untouched. The diagnostics row and the two metric series are additive, and no
OpenAPI operation changes — `/api/diagnostics` does not enumerate check codes in
the spec.

---

## 8. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| `dp_config_fenced` (diagnostics row) | did not exist | new; `ok` / `warn` on the first refusal / `fail` past `dpConfigFenceGrace`, with the reason and the operator action |
| `culvert_dp_config_fenced` (gauge) | did not exist | new; 1 while refusing. **This is the series to alert on** |
| `culvert_dp_config_fence_refusals_total` (counter) | did not exist | new; magnitude, survives recovery |
| `dp_last_known_good_config` | `ok` while fenced | unchanged semantics — the transport genuinely is healthy, and pinned so (F10) |
| `dp_config_snapshot_apply` | `ok` while fenced | unchanged — the fence is still excluded from the content marker, deliberately, and pinned so (F11) |
| `dpObserveEpoch` log line | one per poll, unbounded | unchanged; it is now the detail behind a row rather than the only artifact |

**The counter/gauge pairing is the point, not decoration.** The register has
recorded a monotonic counter's blindness to recency as an open residual in six
rounds running. A counter alone cannot distinguish one refusal last Tuesday from
a node refusing every poll right now, and only the second is an incident. The
gauge is that distinction, and the row's warn→fail escalation is the same
distinction expressed for a human.

Deliberately **not** added: a latched alert event. The condition already has a
`fail` row and a gauge, and an alert would fire on every leadership change that
briefly leaves a DP behind — the flap the grace window exists to absorb.
Restated in §10 as a residual rather than left implicit.

---

## 9. What this round verified already handles failure correctly

- **The fence itself is correct and is not changed.** `dpObserveEpoch`'s ratchet
  is monotonic, CAS-guarded, persisted across restart (D4), and refuses both the
  below-ratchet and the epoch-0-after-a-positive-epoch shapes. This round adds
  recording to its existing branches and changes no verdict — pinned by the
  existing `ha_fencing` gates, which pass unchanged.
- **The placement of the fence before any mutation is correct.** `fetchAndApply`
  runs it before the external-auth/IdP application, the last-good persist and
  the version advance, precisely so a zombie cannot poison the last-good file or
  the version ratchet (PR #536); `applyConfigSnapshot` re-checks for its other
  callers. Nothing here relaxes that ordering.
- **Excluding the fence from `configSnapshotApplyFailing` is the right call and
  stays.** Folding a topology condition into the content marker would conflate
  two failure domains behind one signal and would make
  `dp_config_snapshot_apply`'s operator action — which lists content-rejection
  log lines to grep for — wrong for a fencing refusal. The fix supplies the
  surface that exclusion assumes instead of undoing it.
- **`dp_last_known_good_config` is not wrong.** It claims CP *reachability*, and
  a zombie CP really is reachable. Making it claim more would blur the
  distinction between "cannot reach a CP" and "reaching the wrong CP", which are
  different operator actions.
- **The monotonic-stamp precedent already existed and was followed rather than
  re-derived.** `readyz_dp_health.go` records that `dpCPPollFailingSince` used a
  wall clock, that a backwards step put the stamp in the future, and that
  `time.Since` then went negative and held the row at `ok` for however far the
  step went (CHAOS-83). This round's stamp is `monoNanos` for that reason, with
  an explicit clamp on top, and F6 pins both halves.

---

## 10. Residual risk

1. **Address selection is untouched — the DP still never moves off the
   zombie.** This round makes the stranding visible; it does not end it.
   Failover is charged only by a transport error, so a CP that answers polls is
   never failed over however long it has been fenced. Teaching the DP to fail
   over on a sustained fence is the behavioural half of CHAOS-142's residual 1
   and is a genuine posture change — it decides which control plane a node obeys
   during a leadership split, which is where a split-brain either heals or gets
   worse. It deserves its own round, with the fence duration this round
   introduces as its input.
2. **`/ready` cannot see the fence.** Deliberate (§5), but it means a stranded
   node stays in the load-balancer rotation, and an operator who relies on
   `?strict=1` rather than on the diagnostics contract still gets no signal.
   Closing it needs a row detail that satisfies the unauthenticated-probe
   disclosure contract.
3. **No alert event.** Deliberate (§8), but the signal depends on someone
   reading a panel or scraping the gauge.
4. **The grace window is a chosen number.** Five minutes mirrors
   `dpCPPollFailGrace`'s "ten polls, do not flap the fleet on a rolling
   restart" reasoning, but it is not derived from the actual CP-address
   propagation delay, which nothing measures.
5. **The fence state is per-process.** Nothing aggregates it across the fleet,
   so an operator cannot see from one place that three of twelve DPs followed
   the new leader and nine did not — which is the shape of the question a
   split-brain actually raises. The gauge makes that a Prometheus query rather
   than a product feature.
6. **`HASync` still decodes before it verifies.** CHAOS-142 residual 2, on
   `ha.go:1350`, is untouched and remains open with its reasoning intact.
7. **The fence reason is last-write-wins.** A node flapping between the
   `stale_epoch` and `no_epoch` shapes reports whichever was most recent. Both
   mean the same thing to the operator and the action is identical, so this is
   recorded rather than fixed.

---

## 11. Tests

Eight gates in `dp_config_fence_chaos144_test.go`:

| Gate | Property |
|---|---|
| `StrandedOnAFencedCPIsVisible` | **the reproduction.** Five real refusals through `dpObserveEpoch` with the transport marked healthy exactly as `pollConfig` marks it; asserts the new row warns **and** that both neighbours still read `ok`, so the round cannot be mistaken for having made two rows claim the same thing |
| `SustainedFenceEscalatesToFail` | the recency half: a fence held past the grace window is a stranded node, not a transient |
| `AClockStepCannotSuppressTheRow` | the CHAOS-83 lesson applied: the age never reads negative and a future stamp clamps to 0 |
| `MissingEpochAfterOneWasSeenIsFenced` | the other refusal branch — the PR #536 lost-lease zombie shape |
| `TheFenceClearsWhenTheRealLeaderIsReached` | **recovery**: reaching the real leader clears the fence with no operator action, and the cumulative count survives |
| `TheFenceStampIsATransitionNotTheLastRefusal` | why the stamp is a CAS and not a store: a re-stamping fence could never age past the grace window, so the row would be pinned at `warn` forever |
| `NonDPNodeIsUnaffected` | **negative control**: a CP or standalone appliance can never show anything but `ok` |
| `FenceMetricsPairStateWithMagnitude` | both series, through the real `clusterWritePrometheus`, across healthy → fenced → recovered |

Each gate asserts absolute values, so the harness pins `dpLastSeenEpoch`, the
fence state, DP mode, the active DP client, the poll flag, the apply marker and
the last-good state, and restores every one on cleanup — other tests in this
package drive `dpLastSeenEpoch` directly and `-shuffle` can place them anywhere.

**Mutation testing.** Four mutations, each applied to the fixed tree and
reverted:

| mutation | caught by |
|---|---|
| remove both `noteDPConfigFenceRefusal` calls (i.e. base behaviour) | 6 of 8 gates fail, including the reproduction |
| `CompareAndSwap(0, …)` → `Store(…)` on the stamp | `TheFenceStampIsATransitionNotTheLastRefusal`, alone |
| drop the negative-age clamp | `AClockStepCannotSuppressTheRow`, alone |
| clear the cumulative counter on recovery | `TheFenceClearsWhenTheRealLeaderIsReached` and `FenceMetricsPairStateWithMagnitude` |

The first mutation is the differential oracle: it restores base behaviour
exactly, and the reproduction fails on it with both neighbours still green —
which is the defect, stated as a test result. The two gates that survive it do
so honestly: `AClockStepCannotSuppressTheRow` and `NonDPNodeIsUnaffected` set
the stamp directly rather than through the wiring, because what they pin is the
age arithmetic and the role guard, not the recording.

**Checks run** (commands and results in §13).

---

## 12. Swept in passing — verified at source, not claimed, not fixed here

Three parallel investigations ran beside this round's. Each finding below was
re-verified at source by the reviewer rather than taken on a worker's summary,
and each is handed forward as a candidate for its own id. None is fixed here:
the register's one-id-per-round convention, and the fact that each sits in a
different owner from this round's, make bundling them the wrong call.

1. **An inspected WebSocket upgrade abandons both buffered readers (strongest
   handover).** `runH1InspectLoop` parses every inner request through `clientBR`
   and every upstream response through `upstreamBR`
   (`proxy_tunnel.go:1272`), but the `exUpgrade` branch relays the **raw**
   `*tls.Conn`s (`proxy_tunnel.go:1366-1369`), so anything already sitting in
   either 32 KiB `bufio.Reader` is never read by anybody. A 1xx response is
   bodyless, so `resp.Body.Close()` drains nothing. WebSocket frames are
   length-prefixed, so a peer that starts mid-stream reads payload as a frame
   header. **This is an omission, not a decision**: the same file solves the
   identical problem twice with comments naming the bug class — the plain-HTTP
   WebSocket path passes the buffered readers into `bidiRelayCounted`
   (`proxy_tunnel.go:303-308`, *"relaying the raw conn would strand them and the
   target would block"*) and the CONNECT bypass path explicitly flushes
   `clientBuf.Reader.Buffered()` (`proxy_tunnel.go:790-796`, *"without this they
   are lost and the upstream blocks forever"*). The `exUpgrade` branch has
   neither. A wedged tunnel is then held for the full 1 h `tunnelIdleTimeout`
   with two goroutines, two FDs, the client's per-IP limiter slot and the relay
   buffers. Not pinned: `proxy_tunnel_inspectbuf_test.go` pins reader **size**
   and says at :181 that it *"deliberately does NOT include br.Buffered()"*.
2. **A durable webhook-retry entry is destroyed with zero accounting.**
   `processRetryQueue` drops a claimed retry whose webhook is missing or
   disabled (`internal/alerts/store.go:1489-1496` → `dropRetry`, `:1577`), and
   `dropRetry` increments neither retry counter, writes no log line, records no
   delivery and produces no row — `noteRetryOutcome` is not on that path.
   Confirmed at source. The natural operator action during a receiver outage —
   **disabling** the webhook while it is repaired — therefore silently destroys
   the entire queued backlog of security alerts, which CHAOS-93 went to some
   trouble to carry across a crash. The only observable trace is
   `retry_queue_depth` falling to zero, which is byte-identical to a healthy
   drain. Nothing pins it (`grep dropRetry` over `*_test.go` is empty).
3. **The UT1 community category feed has no freshness plane.** Confirmed at
   source: no `category_feed_stale` event exists anywhere in the alert
   catalogue, and `feedsync.Syncer.Health()` — which returns exactly the
   `LastAttempt`/`ConsecutiveFailures`/`LastFailure` a freshness row would need
   — has **no production callers at all**, only tests. `checkCategoryFeedDB`
   reports whether the store **opened**, not whether the **dataset** landed, so
   a node whose UT1 origin is unreachable reports `category_feed_db = ok`
   indefinitely while Layer 2 is empty. Every sibling feed in this product was
   given a freshness row and a latched alert by a prior round (CHAOS-59 threat
   feed, CHAOS-123 blocklist feed, CHAOS-124 ClamAV signatures); this one was
   not. The enforcement consequence needs confirming against the current
   taxonomy before it is claimed, but the observability asymmetry is established.

---

## 13. An operational finding about this process, not about the product

The backlog CHAOS-137 recorded has grown rather than cleared. At `6a2b9bf` the
register on `origin/main` tops out at `CHAOS-137`, while ids **138–143** sit in
open, unmerged pull requests, and the open-PR list carries well over forty
branches in total. Three consequences a reader of this file should know:

1. **The documented claiming procedure is no longer sufficient on its own.**
   Anyone following "check the highest id on `origin/main`" would claim 138 and
   collide with six open branches. The open-PR sweep is now the load-bearing
   half of the procedure, and this round performed it before committing its
   claim.
2. **Fixes are not reaching customers.** Each of those rounds found a real
   defect and shipped a fix that is sitting in a branch. The product has the
   defects; the branches have the fixes. This round's finding is a case in
   point — CHAOS-142 reproduced the shape a week ago, and the behaviour it
   describes is still exactly what `origin/main` does today.
3. **This round should not conflict.** It touches `ha_fencing.go`,
   `diagnostics.go`, `cluster_metrics.go` and two new files. CHAOS-142 (#2318)
   touches `ha_fencing.go` too — for a different predicate — so a trivial rebase
   may be needed if that lands first. This branch is cut from `origin/main` and
   deliberately does not carry #2318's behaviour, per the root guide's rule
   against mixing an unmerged branch's behaviour into main.

---

## 14. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test . -run CHAOS144 -count=1 -v` | 8/8 pass; each fails as designed under its matching mutation |
| Differential oracle | base behaviour restored (both `noteDPConfigFenceRefusal` calls removed) | 6/8 fail, reproduction among them |
| Root package, fence-adjacent | `go test . -count=1 -run 'CHAOS144\|Epoch\|Fenc\|DPLastGood\|ConfigSnapshotApply\|Diagnostics'` | pass |
| **Whole root package** | `go test . -count=1` | **pass** (450 s) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** (no non-`ok` package; two threat-feed origins are unreachable from the sandbox and their tests skip/degrade as designed) |
| Shuffled | `go test . -count=1 -shuffle=on -run 'CHAOS144\|Epoch\|Fenc\|DPLastGood\|ConfigSnapshotApply'` (×3) | pass |
| Race | `go test . -count=1 -race -run 'CHAOS144\|Epoch\|Fenc\|DPLastGood\|ConfigSnapshotApply'` | pass |
| `go vet` | `go vet ./...` | clean |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | "No contract code paths are touched by this change." |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=10m --new-from-rev origin/main` (v2.15.0, installed with the `go.mod` toolchain `go1.27.5`, not the container's older v2.5.0 binary) | **0 issues** |
| Lint, full tree vs base | `golangci-lint run --timeout=20m .` on this tree and on an `origin/main` worktree | **identical**: 160 issues on both, with an identical per-linter breakdown (`bodyclose` 3, `cyclop` 20, `dupl` 2, `errcheck` 6, `funlen` 6, `gocognit` 21, `gocritic` 38, `gosec` 14, `nestif` 9, `noctx` 17, `staticcheck` 14, `unconvert` 2, `unparam` 8). No function this change touched appears in any finding |

The full-tree lint comparison is run as well as `--new-from-rev` because
`cyclop`, `funlen` and `gocognit` attribute to a function's **declaration**
line, so `--new-from-rev` structurally cannot see a function this change made
more complex — relevant here, since the change adds branches to `dpObserveEpoch`
and a long explanatory comment to it.

Not run: the hosted CI aggregate, CodeQL, and the Docker/e2e suites. A passing
local check is not a passing merge gate.
