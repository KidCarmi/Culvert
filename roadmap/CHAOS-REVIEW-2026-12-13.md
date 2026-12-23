# Chaos engineering review — 2026-12-13

Reviewer: Culvert Chaos Engineer (automated round). Base revision `f08d88e`
(`origin/main`), clean worktree at branch point. Recorded separately for the
reason the previous rounds were:
[CHAOS-ENGINEERING-REVIEW.md](CHAOS-ENGINEERING-REVIEW.md) stays the index.

Id claimed: **CHAOS-142**. `CHAOS-137` is the highest id anywhere on
`origin/main` at `f08d88e`, but five higher ids are held by OPEN, unmerged pull
requests — `CHAOS-138` (#2292), `139` (#2297), `140` (#2304), `141` (#2313) and
`136` (#2281) — so the next free id is 142. Checked against `origin/main` and
against all 104 open PRs per the register's 2026-09-25 amendment.

Scope: **the ORDER in which the data plane authenticates a control plane's
authority relative to the order in which it pays for that control plane's
payload.** Every previous round that touched this plane asked whether the
fencing fence is CORRECT. This one takes as given that it is correct — it is —
and asks what it COSTS to reach it.

---

## 1. Executive summary

**CHAOS-142 (MEDIUM) — the data plane fences a control plane's epoch stamp only
after it has fully materialized the snapshot that stamp authenticates.**

`dpObserveEpoch` reads `snap.Epoch` — a field *of the decoded snapshot* — so it
structurally cannot run until `json.Unmarshal` has already built the entire
`ConfigSnapshot`. The unmarshal is the expensive step. The fence is an
*integrity* control and it does its integrity job perfectly: a fenced-out zombie
CP cannot roll a DP's config back. It is not, and never was, a *cost* control,
and nothing else on that path is one either.

Three facts make that gap reachable rather than theoretical:

1. **A fenced-out CP still serves `GetConfig`.** `controlPlaneServer.GetConfig`
   (`controlplane_server.go:91`) gates on `ServableConfig()` and on nothing else
   — there is no leadership check anywhere in it. A demoted CP keeps answering
   with its last committed snapshot, stamped with its stale epoch. That is
   precisely why the DP-side fence exists, so this is the documented threat
   model, not a new one.
2. **A fenced rejection is not an RPC failure.** `pollConfig` returns success,
   so it has already called `c.resetBackoff()` and `dpMarkCPPollHealthy()`
   (`controlplane_client.go:604-605`) before `fetchAndApply` ever looks at the
   epoch. There is no backoff on this path and no failover away from the
   address, because from the transport's point of view the poll went fine.
3. **So the cost repeats at the full poll cadence, indefinitely,** for as long
   as the DP keeps selecting that address — while `/ready` reports the
   control-plane poll as healthy and the node receives no configuration at all.

### Measured

A `GetConfig` reply is bounded by `maxClusterGRPCMsgSize` = **128 MiB**
(`controlplane_snapshot.go:299`), whose own comment claims the bound makes the
frame "a memory-safe size (a hostile CP cannot force an unbounded DP
allocation)". Bounded is not the same as cheap. Measured on this branch, decoding
`blocked_hosts` entries of the cheapest wire shape (`"a",`, 4 bytes) and the
most expensive Go shape (one string header plus one allocation each):

| wire bytes | entries | allocated during decode |
|---|---|---|
| 4.0 MiB | 1,048,576 | **84 MiB** |

That is **~20x the wire bytes**, and it is linear. Retained live heap settles at
~3.8x once the decode's intermediate garbage is collected; the 20x is what the
allocator must actually find, which is the figure that matters for a transient
spike against a container limit. Extrapolated to the frame ceiling, one reply
from a CP with no authority costs a DP on the order of **2 GiB of allocation and
several seconds of CPU**, every poll.

### The fix is free

The DP *already* decodes a small probe struct on this exact path, before the
full unmarshal, to detect the CP's "unchanged" sentinel (the P0-3 fast path,
`controlplane_client.go`). That probe reads scalars out of the same document and
allocates nothing:

| pass over the same 64 MiB document | time | live-heap growth |
|---|---|---|
| probe (scalars only) | 341 ms | **0.00 MiB** |
| full `ConfigSnapshot` decode | 2.60 s | 244 MiB |

`encoding/json` still *scans* the document to find the keys — that cost is
unavoidable and is **already paid today** — but it never materializes the
snapshot's slices. So gating on `epoch` in that existing pass adds no scan, no
allocation and no new failure mode. After the fix, the same fenced 4 MiB reply
costs **0.01 MiB in 101 objects**, against 84 MiB before: a ~8,400x reduction,
with the negative control still allocating 108 MiB to prove real decodes are
untouched.

### What this is NOT

This is not a remote-code or integrity finding, and it does not weaken or
strengthen the fence's verdict. No snapshot that was accepted before is rejected
now, and no snapshot that was rejected before is accepted now. It is a cost and
an observability finding: a node with no authority over this DP could make the
DP work hard, repeatedly, while the DP called itself healthy. Severity is MEDIUM
rather than HIGH because the payload is frame-bounded, the allocation is
transient and collectable rather than retained, and reaching the ceiling
requires a CP that is both fenced out and adversarial (or whose own config store
is corrupt) — not an ordinary demotion, which carries an ordinary-sized
snapshot.

---

## 2. Failure scenario

| | |
|---|---|
| **Scenario** | Split brain / fenced-out control plane still serving config |
| **Setup** | CP-A leads at epoch 3 and publishes. CP-A loses its lease; CP-B takes leadership at epoch 4 and publishes. CP-A keeps running. |
| **Trigger** | A DP that has observed epoch 4 polls CP-A, still in its address list. |
| **Current behavior (before)** | CP-A answers with its epoch-3 snapshot. The DP materializes the reply, fully decodes it, runs `validateConfigSnapshot` including the whole object-reference graph — and only then `dpObserveEpoch` rejects it. `resetBackoff` and `dpMarkCPPollHealthy` already ran. Repeats every poll. |
| **Current behavior (after)** | The DP reads `epoch` from the probe pass it already performs, sees it below its ratchet, logs the identical rejection line and returns. Nothing is decoded. |
| **Expected behavior** | A payload from a control plane with no authority should cost approximately nothing. |
| **Failure mode** | Resource exhaustion (transient allocation spike), repeated without backoff; silent — the health surface stays green. |
| **Recovery path** | Automatic once the DP next selects a CP whose epoch is current. Nothing self-heals the *selection*: see residual risk 1. |
| **Customer impact** | Latency and memory pressure on the gateway; on a small node, OOM-kill risk. The node enforces its last-known-good config throughout, so traffic policy is not lost. |
| **Security impact** | None to integrity: the fence holds. The fence's *availability* cost is the finding. |
| **Data integrity impact** | None. `lastVersion`, the last-good file and the epoch ratchet are all untouched by a fenced snapshot, before and after. |
| **Monitoring visibility** | Poor, and unchanged by this round: the rejection logs, but `dpControlPlanePollFailing` is explicitly cleared on every successful RPC. Residual risk 1. |

---

## 3. Why the ordering could not simply be swapped

Three traps sit in this fix, and all three are the reason it is a probe rather
than a moved line.

**The ratchet must not move early.** `dpObserveEpoch` both *judges* and
*advances*. Writing the gate as an unconditional early `dpObserveEpoch` call
would have advanced the ratchet before `validateConfigSnapshot` ran, so an
over-cap snapshot carrying a new epoch would move a ratchet that today it cannot
— the same "do not let a rejected payload poison a counter" rule the H5 comment
already enforces one line below for `lastVersion`. The fix therefore gates on a
*pure* predicate, `dpEpochWouldReject`, and calls `dpObserveEpoch` only on the
definite-rejection path, where its branches provably do not mutate.
`TestChaos142_RejectedSnapshotStillCannotRatchetTheEpoch` is the regression
control for exactly this.

**The version check must NOT be hoisted with it.** It is tempting to also
short-circuit `snap.Version <= lastVersion` from the probe, since that is the
other scalar discard. It would be wrong: that check sits *after*
`dpObserveEpoch`, and a reply carrying a stale version but a NEW epoch must
still deliver the epoch advance. Hoisting the version check would skip the
ratchet. Only the fence is safe to ask early, and only because its rejection is
both pure and monotonic — a ratchet that only moves forward means an epoch below
it can never become acceptable later, so an early rejection is always one the
authoritative call would have reached too.

**The duplication must not drift.** `dpEpochWouldReject` restates
`dpObserveEpoch`'s rejection conditions rather than sharing them, so the
authoritative path keeps its CAS loop verbatim. If the two ever disagree the
benign direction is paying a decode; the hazardous direction is
short-circuiting a stamp the fence would have ACCEPTED, silently dropping good
config fleet-wide. `TestChaos142_PredicateAgreesWithTheAuthoritativeFence` is a
differential oracle over a (last, epoch) matrix including 0 and negative stamps.

---

## 4. One deliberate reclassification, stated plainly

A snapshot that is both fenced AND over-cap no longer reaches
`validateConfigSnapshot`, so it is now recorded as *fenced* rather than as a
config-CONTENT rejection, and `markConfigSnapshotApplyRejected` does not fire
for it.

That is the classification `configsnapshot_apply_health.go` already asks for. Its
own header excludes the fenced step deliberately:

> The "fenced" step (dpObserveEpoch rejecting a stale-leader epoch stamp) is
> DELIBERATELY excluded: a fencing rejection is a leadership/epoch-topology
> condition — already observable via the HA lease/fencing surface — not a
> judgment about whether the config CONTENT itself is valid, and folding it in
> here would conflate two different failure domains behind one signal.

Before this round that separation held for every fenced snapshot *except* one
that happened to also be over-cap, which was graded as bad content on the
strength of having been parsed first. A payload from a CP with no authority is
not content this node should be grading at all. The change makes the documented
contract hold uniformly. It is nonetheless operator-visible, and
`TestChaos142_FencedSnapshotIsNotMaterialized` asserts it rather than leaving it
to be discovered.

---

## 5. Already handled correctly (verified, not assumed)

Three things this round went looking for and found already sound. Recording them
so a later round does not re-spend the budget.

- **Retry/backoff ladders are overflow-hardened.** Every shift-based delay in
  the tree clamps its shift and re-checks for a non-positive result
  (`saas_feed_scheduler.go:200`, `internal/feedsched/feedsched.go:342`,
  `support_upload_queue.go:342`, `controlplane_client.go`), so a large failure
  streak cannot wrap to a negative duration and turn a backoff into a hot loop.
  `internal/alerts/store.go:1388` multiplies unguarded, but its caller refuses
  at `attempt >= retryMax` (3) first, so the input is bounded before it arrives.
- **Admin request bodies are globally bounded.** `ui_middleware.go:182` wraps
  every mutating admin request in `http.MaxBytesReader(w, r.Body, 1<<20)`, so the
  bare `io.ReadAll(r.Body)` in `apiIdPItem` (`ui_auth.go:837`) and its siblings
  are reading a capped stream, not an open one.
- **The snapshot slice-cap registry has not drifted.** Mechanically diffing every
  slice and map field of `ConfigSnapshot` against `configSnapshotSliceCaps`
  returns a complete match (22 fields, 22 caps), with the two composite
  inner-dimension bounds (`url_category_hosts`, category-override host keys) both
  present. The hand-maintained parallel list is, at this revision, correct.
- **`samlsp.FetchMetadata`'s unbounded `io.ReadAll`** (`third_party/saml`) is
  unreachable: Culvert fetches IdP metadata through its own
  `fetchSAMLMetadataOverNetwork` (`auth_saml.go:418`), which is bounded and
  SSRF-guarded. Vendored dead code, not a live path.

---

## 6. Residual risk

1. **The DP never moves off a zombie CP, and still calls itself healthy.** This
   round removed the *cost* of polling a fenced-out CP; it did not change the
   *selection*. `dpMarkCPPollHealthy()` fires on every successful RPC regardless
   of what the reply turned out to be, so a DP pinned to a demoted CP reports a
   healthy control-plane poll while its configuration silently ages. The missing
   ingredient is the same one CHAOS-137's handover named for the scan sidecar:
   recency. A fenced-rejection count is monotonic and cannot distinguish one
   rejection an hour ago from one every poll for the last hour. **Carried
   forward, unfixed** — it is a health-surface and address-selection change, a
   different owner and a different blast radius from a decode gate, and folding
   it in here would have made this round two rounds.
2. **`HASync` has the identical ordering and is NOT fixed.** `ha.go:1350`
   unmarshals the whole `HAStateBundle` before `h.verifyBundleEpoch` — same
   shape, same reasoning, same zombie-leader threat model, and the comment there
   makes the same integrity-only promise ("a zombie leader serving stale state
   must not reach ImportFullState"). It is left alone deliberately: unlike
   `GetConfig`, the HA path has **no existing probe pass**, so a fix there must
   *add* a full scan of the bundle to every standby poll on the legitimate path
   — and HA polls are far more frequent than config polls. Buying a rare
   adversarial case with a permanent per-poll CPU cost is the wrong trade on the
   evidence I have. The right fix needs a measurement of standby poll cadence
   against bundle size that this round did not take. Handed forward with that
   stated, rather than guessed at.
3. **The 128 MiB frame's "memory-safe" comment overstates what the bound
   delivers.** The bound is real and it is the backstop; "memory-safe" reads as
   though the frame size were the memory cost, and it is ~4x retained and ~20x
   allocated for adversarial shapes. The comment was not reworded in this PR —
   changing prose on a constant that other rounds cite is a separate,
   non-urgent edit — but the number is now measured and recorded here.
4. **Every per-slice cap is enforced after the decode it is meant to bound.**
   This is structural: `validateConfigSnapshot` judges a decoded value. The
   frame limit is the only pre-allocation bound in the system. Streaming
   validation would change that and is a much larger design question; it is
   recorded here as the general shape behind this specific finding, not proposed.

---

## 7. Verification

Commands run on this branch at the implementation commit, against base
`origin/main` = `f08d88e`:

- `go build ./...` — clean.
- `go vet ./` — clean.
- `gofmt` — clean on every changed file.
- `go test -run TestChaos142 -count=1 .` — 5 gates pass.
- `golangci-lint run --new-from-rev origin/main --timeout=20m` at the Fast PR
  Gate's own pinned **v2.15.0**, installed with the `go.mod` toolchain
  (`GOTOOLCHAIN=go1.27.4`) per the conventions, since the container's own
  binary is older than this module's language version — **0 issues**, full run,
  no timeout.
- Full-tree pass at the same version, because `cyclop` / `funlen` / `gocognit`
  attribute to a function's DECLARATION line and so are invisible to
  `--new-from-rev`: 160 issues, all pre-existing, and **none in any changed
  file**. `fetchAndApply` grew from 91 to 135 lines but is absent from the
  funlen findings — all six are "too many statements" (>50) and this change
  adds exactly one statement.
- Focused regression over the fencing, snapshot and data-plane suites
  (`-run 'TestChaos|Fenc|Epoch|ConfigSnapshot|FetchAndApply|DataPlane'`, ~800
  tests, 194 s) — `ok`, matching the identical selection run against a clean
  `origin/main` worktree as the baseline.
- `python3 docs/agent-context/check.py` — exit 0, 495 navigation links checked.

**Not** a hosted CI result for this SHA.

### Two harness bugs, both caught before they could certify anything

Recorded because this register has been bitten by exactly this class before —
a number that looks fine while meaning nothing.

1. **The first gate measured the wrong thing and passed in both directions.**
   It metered live heap after a forced GC. The decoded snapshot is garbage by
   the time `fetchAndApply` returns, so a post-GC reading shows a fenced reply
   and an accepted one as identical: with the fix reverted the gate still
   reported 0.03 MiB and still PASSED. The defect is a transient peak, not
   retained memory, so the gate now meters `MemStats.TotalAlloc`, which counts
   the spike whether or not it has since been reclaimed. Re-verified by
   reverting the gate in place: 84 MiB against an 8 MiB budget (fail), then
   0.01 MiB in 101 objects (pass).
2. **The negative control poisoned 29 tests downstream.** Its first payload
   emitted `"url_categories":[]`, and that field carries
   `semNilSkipEmptyWipe` semantics (`config_surfaces.go`) — an ABSENT key
   skips, an EMPTY list WIPES. So the accepted-path control silently cleared
   `catStore`, and `TestObjectHandlers_IfVersionFence` then failed with
   `stale ifVersion = 400, want 409`, because `"ai"` had stopped being a known
   category name and its handler answered 400 before ever reaching the version
   fence. It passed in isolation, which is what made it look like someone
   else's flake; the clean-`origin/main` baseline run is what proved it was
   mine. The payload now omits every slice it does not need, and
   `chaos142RestoreTrafficState` restores the two stores the remaining fields
   still touch — the `setupProxyTest` restoration duty the conventions name
   explicitly ("resets state at test START; it does not restore what a test
   changes afterward").
