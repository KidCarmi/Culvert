# Chaos engineering review — 2026-12-11

Reviewer: Culvert Chaos Engineer (automated round). Base revision `f08d88e`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-140**, in a committed placeholder row as commit one
(`b0dd3e4`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id on `origin/main` at `f08d88e`; the open-PR sweep that the 2026-12-08 round
made the load-bearing half of that check finds `CHAOS-138` (#2292) and
`CHAOS-139` (#2297) held by open, unmerged pull requests, so the highest claimed
anywhere is 139 and this round took 140.

Scope: **what the TAC upload gateway is allowed to make this node allocate**, and
what a fault in that attempt costs the retry ladder. Chosen by sweeping for
remote-controlled values that reach an allocation, then for worker loops whose
fault containment sits above the write that records the fault.

---

## 1. Executive summary

**CHAOS-140 (HIGH) — the support-upload client treats the TAC gateway as
untrusted in every respect except the one field that sizes memory.**

The client's own package comment states the threat model: *"a compromised or
misconfigured origin cannot be pointed at internal infrastructure"*
(`internal/supportupload/upload.go:13-15`). The code backs it up everywhere a
gateway value is consumed:

| gateway-supplied value | treatment at base |
|---|---|
| origin | must be `https`, must have a host (`NewClient`) |
| the dial | `ssrf.SafeDialContext`, post-resolution, closing the rebind window |
| every redirect hop | `ssrf.PrivateHost` + https-only + capped at 5 |
| every response body | read under `maxRespBytes` (64 KiB) |
| `upload_id` | `url.PathEscape` on every path it is spliced into |
| `received_offset` | must advance, or the transfer errors out |
| receipt `bundle_sha256` | re-compared against the bytes we sent, twice |
| **`chunk_size`** | **floored at `<= 0`, and nothing else** |

That last value is the one that allocates. `Init` returns it verbatim
(`internal/supportupload/upload.go:160-180` at base) and both transfer loops hand
it straight to `make`: `support_upload_wire.go:341` for the production,
resume-aware path, and `internal/supportupload/upload.go:239` for the engine's own
`Upload`. **The asymmetry is internal to this tree and one line wide.** The CDR
chunk size, which an *operator* configures, is validated to 16–3072 KiB at
`config.go:744-746`. The one a *remote peer* chooses was not validated at all.

Measured on this tree, before the fix, through the production path
(`transferSealed` with a 12-byte bundle), using the cumulative `TotalAlloc` delta
so the number does not depend on GC timing or on whether the pages were ever
faulted in:

| advertised `chunk_size` | bytes the transfer asked the allocator for |
|---|---|
| 8 | 160 |
| 1 MiB | 1,048,720 |
| 1 GiB | **1,073,741,968** |
| `1<<62` | **`runtime error: makeslice: len out of range`**, out of `transferSealed` |

**The second limb is what turns one bad response into a standing condition.**
That panic unwinds through `drainUploadEntry` and out of `finishUploadDrain`
*before* it reaches `saveUploadQueueEntry` (`support_upload_worker.go:79-81` at
base), so the attempt's outcome is never written. Measured over three
consecutive guarded ticks, all three identical:

```
round 1: panicked=true, still-due=1, state="queued" attempts=0 nextRetryAt=0 lastErr=""
round 2: panicked=true, still-due=1, state="queued" attempts=0 nextRetryAt=0 lastErr=""
round 3: panicked=true, still-due=1, state="queued" attempts=0 nextRetryAt=0 lastErr=""
```

`Attempts` never advances, so `maxUploadAttempts` (`support_upload_queue.go:46`)
can never trip and the entry can never reach `deferred`. The worker re-attempts
it every 30 s for the life of the process, with no backoff, and the only trace is
one crash record per tick. **The worker's own comment claims the opposite** —
*"A fault in one entry costs one tick"* (`support_upload_worker.go:52-54`). It
cost every tick.

**Severity rationale.** HIGH rather than MED because the trigger is a remote
party, the consequence reaches the whole process rather than the feature, and
nothing bounded it: a single `:init` response picks this appliance's allocation
size, and the Go runtime's answer to an allocation it cannot satisfy is a fatal
`out of memory` throw, which no crash guard in this tree can recover — it would
take the proxy, the control plane and the admin API down with the support
upload. Not CRITICAL because reaching it requires an operator to have enabled
upload and configured an origin, the trust boundary crossed is one the operator
chose, and the bytes themselves stay sealed and verified throughout.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | Gateway advertises 1 GiB, bundle is 12 bytes | 1,073,741,968 bytes allocated | ≤ the bundle size; correction counted |
| F2 | Gateway advertises `1<<62` | `makeslice: len out of range` out of the transfer | clamped to 64 MiB, right-sized to the bundle, transfer completes |
| F3 | Gateway advertises a value that allocates but does not fit the cgroup | fatal `runtime: out of memory` — the whole gateway, unrecoverable | cannot be reached from this input |
| F4 | Gateway advertises `1<<63-1` | same as F2 | bounded without overflowing the bound |
| F5 | Gateway advertises an ordinary 8 bytes | 6 chunks of 8/8/8/8/8/3 | identical, byte for byte |
| F6 | Gateway pins no size at all | 4 MiB buffer for any bundle | right-sized to the bundle; **not** counted as an anomaly |
| F7 | Resume path (no `:init` at all) | own 4 MiB constant | unchanged; `Init` is still not called |
| F8 | Any panic inside one attempt | outcome unwritten, entry still due, repeats every tick forever | charged as a transient failure: `attempts++`, backoff, `deferred` at the cap |
| F9 | Six consecutive faulting attempts | cap unreachable, infinite loop | `deferred`, `next_retry_at=0`, audited |
| F10 | Ordinary transient transport error | attempts++, backoff, resume point kept | unchanged — pinned by a control |
| F11 | Successful transfer | receipt recorded, blob released | unchanged — pinned by a control |
| F12 | A future gateway field sizes something else | no structural bound exists | still none; see residual 1 |

---

## 3. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 140-1 | A gateway-chosen `chunk_size` sizes a single allocation with no ceiling | **HIGH** | MED — needs upload enabled and a gateway that answers wrongly, whether compromised, misconfigured or merely buggy | the whole process: a fatal OOM throw is not a recoverable panic, so the proxy, control plane and admin API go with it | **none** — no bound, no counter, no log |
| 140-2 | The resulting panic erases the retry accounting that would have stopped it | **HIGH** | HIGH *given* 140-1, and independent of it — any panic in the attempt does this | one consented bundle re-attempted every 30 s for the life of the process, with no backoff and no path to `deferred` | one crash record per tick, attributed to the component but not to the entry; the queue surface shows `queued, attempts=0` indefinitely |
| 140-3 | The buffer was sized by the advertised chunk, not by the bundle | LOW | HIGH — every small bundle | 4 MiB per transfer of a 1 KiB bundle | none (and harmless) |
| 140-4 | The worker's documented fault boundary ("one tick") did not match its code | MED | — (latent) | a reader auditing containment is told the wrong thing | none |

---

## 4. Recovery assessment

- **Automatic recovery from 140-1, before the fix: none.** The value is re-read
  from the gateway on every attempt, so the condition persists exactly as long as
  the gateway keeps answering that way. If the allocation threw, there was no
  recovery at all — the process was gone.
- **Automatic recovery from 140-2, before the fix: none, and this is the sharper
  half.** The mechanism that exists to stop a failing upload — six attempts, then
  `deferred` — was driven by a counter the fault prevented from being written.
  The retry ladder was not merely slow to give up; it could not give up.
- **Manual recovery, before the fix:** disable upload (`uploadEnabled()` is
  consulted every tick, so this takes effect at the next one), or delete the
  queue entry, or restart — and a restart does **not** help, because the entry is
  persisted and due.
- **After the fix, both limbs are self-limiting by construction.** The allocation
  is bounded by a constant and by the bundle, neither of which a peer can choose;
  and a faulting attempt walks the same ladder as a reset connection, reaching
  `deferred` after six attempts with the cause on the entry.

---

## 5. Operational impact

Before: an operator who enabled secure upload gave a remote party a lever on
this node's memory, and had no signal that it had been pulled. If the attempt
panicked, the queue surface (`GET /api/support/uploads`) kept reporting the
entry as `queued, attempts=0, last_error: ""` — the shape of a bundle *waiting
its turn* — while the worker burned a crash record on it every 30 s.

After: the correction is on `/metrics` as
`culvert_support_upload_gateway_chunk_clamped_total`, with a log line naming the
advertised size and the bundle, and a faulting attempt lands on the entry as
`last_error: "upload attempt panicked: …"`, advances `attempts`, and reaches
`deferred` with the existing `support.bundle.upload_deferred` audit record. Both
counters are documented as invariant violations — the right number is zero.

Customer impact of the fix itself: none on the happy path. F5, F6, F10 and F11
are the controls that keep that honest: an ordinary transfer produces the same
chunk sequence byte for byte, and the error and success paths are untouched. An
operator whose gateway was advertising something absurd gets a *successful*
transfer where they previously got a crash, so the fix removes failures rather
than adding them.

---

## 6. Security impact

The defect is a **trust-boundary asymmetry**, which is the shape this register
has repeatedly found most durable: not a missing guard, but a guard applied to
every field except one, in a file whose comments show the author was thinking
about exactly this adversary. Three properties matter:

- **The threat model was already written down and already correct.** The
  package refuses a private origin, re-checks every redirect, bounds every body
  and re-verifies the receipt. `chunk_size` was not an oversight about whether
  the gateway is trusted; it was an oversight about which values are dangerous.
- **The reachable consequence is availability, not confidentiality.** Nothing
  about the bundle's sealing, hashing or receipt verification is weakened, and no
  credential is exposed. What a peer gains is the ability to stop this gateway.
- **The in-tree precedent cuts against the base behaviour.** `config.go:744`
  validates the same kind of number from a *more* trusted source. A reviewer
  comparing the two would have expected the remote one to be bounded more
  tightly, not less.

Limb 140-2 is a security property in its own right in the direction the register
cares about: a fault that cannot be charged is a fault that cannot be given up
on, and an unbacked-off loop against an external endpoint is an egress pattern
the node's own operator did not choose.

---

## 7. Data integrity impact

None. No persisted format changes; the two new counters are process-local and
additive, and the queue entry's existing fields carry the new outcome. The
sealed bundle's bytes, its hash and the gateway's receipt are untouched — in
particular, a faulting attempt no longer leaves the entry in a state that
misrepresents it as waiting.

---

## 8. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| `culvert_support_upload_gateway_chunk_clamped_total` | did not exist | counts `:init` chunk sizes corrected to the ceiling; right-sizing to a small bundle is deliberately **not** counted, so the number means "a gateway said something no gateway should say" |
| `culvert_support_upload_attempt_panics_total` | did not exist | counts attempts that faulted and were contained to the one entry |
| the clamp log line | none | names the advertised size and the bundle, once per occurrence |
| the entry's `last_error` | empty after a panic | names the panic |
| `culvert_crash_records_total{component="support_upload"}` | one per tick, forever | one per contained attempt, which now stops at six |
| the queue surface | `queued, attempts=0` forever | the real ladder: attempts, backoff, `deferred` |

Deliberately **not** added: an alert for either counter. A support upload is an
operator-initiated, non-urgent delivery; a faulting attempt already produces a
crash record, a `last_error` an operator reads where they went to look, and an
audit record at `deferred`. Adding a third alert would compete with threat alerts
in the bounded retry queue — the WK-12/RS-5 lesson the CHAOS-128 review restates.
Recorded here as a residual rather than left implicit.

---

## 9. What this round verified already handles failure correctly

- **Every other gateway-supplied value is bounded or verified**, and the table in
  §1 is the evidence. This is why the finding is one field and not a redesign:
  the `received_offset` advance check (`support_upload_wire.go:352-354`) already
  refuses a gateway that tries to stall the loop, and the receipt hash is
  re-compared in *both* `Complete` and the wire layer, deliberately, so a
  mis-issued receipt is rejected independently of the transport.
- **The worker's loop itself is correct.** It selects on `ctx.Done()`, it idles
  with no dials when upload is disabled, its backoff is bounded and deterministic
  (`uploadRetryBackoff`, with the shift guarded against overflow), and it is
  registered with the per-round crash guard. The defect was the *placement* of
  that guard relative to the persist, not its absence.
- **`uploadRetryBackoff` guards its own shift** at `attempts > 20` and clamps to
  `uploadRetryCap`. Nothing in this round's change touches it, and F9 pins that
  the ladder it drives is now reachable.
- **The SSRF posture is genuinely layered**, not nominal: the origin is
  preflighted before *every* request specifically because `HTTPS_PROXY` makes the
  dial guard see the proxy rather than the origin (`do()`'s comment). That is the
  kind of reasoning this round found missing for the chunk size, in the same file.
- **The engine is still a pure client.** `TestNoInboundTACSurface` passes
  unchanged; `BoundChunkSize` adds no dependency and no I/O.

---

## 10. Residual risk

1. **The bound is a constant, not a budget.** 64 MiB is a chosen number, not a
   fraction of the node's memory limit, and the same is true of the 4 MiB
   default and the resume constant. A node whose cgroup limit is smaller than a
   few multiples of the ceiling would still rather not allocate it. Reading the
   limit is the structural fix and belongs with the memory backstop
   (`CHAOS-138`, #2292), not here.
2. **No alert on either counter.** Deliberate (§8), but it means the signal
   depends on a scrape or on an operator opening the queue view.
3. **Both counters are monotonic.** Neither carries recency, so one correction
   long ago and a hundred in the last minute read identically — the same shape
   the register has flagged in WK-5, CHAOS-59, CHAOS-123, CHAOS-124, CHAOS-126 R4
   and CHAOS-137. Recorded, not fixed here.
4. **Containment recovers a panic and keeps running.** That is the right call for
   a self-contained attempt whose only shared state is the queue file, and it
   narrows a boundary the tick guard already drew rather than drawing a new one —
   but a panic is still evidence of a bug, and the node continues with whatever
   state the faulting attempt left in the transport it was using. The transport is
   constructed per attempt (`realUploadFunc`), which is what makes this safe; a
   future change that pooled it would invalidate the argument.
5. **`chunk_size` is bounded; the gateway's *other* numbers are bounded only
   because nothing allocates from them today.** `received_offset` is checked for
   advance but not for exceeding `size`, which is harmless now because the loop
   exits on `offset < size` — and would stop being harmless if any future code
   indexed with it.
6. **A zero-length sealed blob still allocates the bounded chunk.**
   `BoundChunkSize` treats `size <= 0` as "size unknown, do not right-size",
   which is what the engine's `Upload` needs, so a 0-byte sealed bundle
   (truncated file) against an absurd advertised chunk size allocates the 64 MiB
   ceiling for a loop that then does not run. The cost is a transient allocation
   on a path that is already two anomalies deep, and narrowing the helper's
   contract for one caller would cost more than it buys; recorded rather than
   fixed.
7. **CHAOS-128 (#2119) is the other half of limb 2 and is still open.** It
   reached the same unbounded ladder from a *persist write that fails*, and its
   hold-in-RAM repair cannot help a panicked attempt, which produces no outcome
   to hold. Conversely this round's containment does not fix a failing write.
   Both are needed; neither subsumes the other.

---

## 11. Tests

Nine gates in `support_upload_chunk_bound_chaos140_test.go` (package main) and
three in `internal/supportupload/chunk_bound_chaos140_test.go`:

| Gate | Property |
|---|---|
| `GatewayChunkSizeDoesNotSizeOurAllocation` | **the reproduction.** 1 GiB advertised for a 12-byte bundle; the `TotalAlloc` delta must stay under 1 MiB, and the correction must be counted |
| `AbsurdGatewayChunkSizeIsNotFatal` | `1<<62` advertised: the transfer completes instead of raising `makeslice` |
| `OrdinaryChunkSizeIsNeitherClampedNorChanged` | **negative control.** A multi-chunk transfer produces the same 8/8/8/8/8/3 sequence and counts nothing |
| `RightSizingASmallBundleIsNotAnAnomaly` | the two corrections are distinguished: right-sizing must not fire the gateway counter, or it means nothing |
| `ResumePathKeepsItsOwnChunkSize` | **regression control.** A resume never calls `Init`, so an absurd advertised size cannot reach it |
| `PanickingAttemptChargesTheRetryLadder` | **the second reproduction.** `attempts=1`, a future `next_retry_at`, the cause on the entry, nothing due, the crash record kept, and the panic never reaching the tick guard |
| `RepeatedPanicsReachTheAttemptCap` | the consequence: six faulting attempts end at `deferred`, which is what makes the loop terminate at all |
| `OrdinaryTransientErrorIsUnchanged` | **negative control** for the containment: the error path it wraps is byte-identical, resume point included |
| `SuccessfulTransferIsUnchanged` | **negative control**: the success path through the wrapper records the receipt and charges nothing |
| `BoundChunkSize` (engine, 9 cases) | the bound as a table, including both boundaries (`MaxChunkSize` is not a correction, `+1` is) and `1<<63-1` not overflowing it |
| `UploadDoesNotAllocateTheGatewaysNumber` (engine) | the engine's own allocation site, driven through a real `httptest` gateway |
| `AbsurdChunkSizeIsNotFatal` (engine) | the same input against `Upload` |

Both reproductions are deterministic. The allocation oracle is the cumulative
`TotalAlloc` delta rather than `HeapAlloc` or RSS, deliberately: a large
`make([]byte, n)` takes fresh zeroed pages from the OS that may never be faulted
in, so a residency measurement can read *small* while the allocator has been
asked for a gigabyte — which would make the gate pass on the unfixed tree. The
retry-ladder gate asserts on the **persisted** entry read back through
`listUploadQueue`, not on the in-memory return value, because the whole defect is
that the persisted copy never changed.

The gates assert absolute counter values, so each pins both anomaly counters to a
known base and restores the previous values on cleanup (`pinUploadAnomalyCounters`),
and the crash-record gates use the existing `resetCrashGuardStateForTest`:
`-shuffle` can place any other test that touches these globals anywhere.

**Mutation testing.** Eight mutations, each applied to the fixed tree and
reverted:

| mutation | caught by |
|---|---|
| revert the wire bound | `GatewayChunkSizeDoesNotSizeOurAllocation`, `AbsurdGatewayChunkSizeIsNotFatal`, `RightSizingASmallBundleIsNotAnAnomaly` |
| stop counting the clamp | `GatewayChunkSizeDoesNotSizeOurAllocation`, `AbsurdGatewayChunkSizeIsNotFatal` |
| drop the right-sizing | `GatewayChunkSizeDoesNotSizeOurAllocation`, `BoundChunkSize`, `UploadDoesNotAllocateTheGatewaysNumber` |
| count right-sizing as an anomaly | `RightSizingASmallBundleIsNotAnAnomaly`, `ResumePathKeepsItsOwnChunkSize`, `BoundChunkSize` |
| remove the panic containment | `PanickingAttemptChargesTheRetryLadder`, `RepeatedPanicsReachTheAttemptCap` |
| lose the crash record | `PanickingAttemptChargesTheRetryLadder` (only — the crash-record assertion is its own arm) |
| raise the ceiling to `1<<62` | `GatewayChunkSizeDoesNotSizeOurAllocation`, `AbsurdGatewayChunkSizeIsNotFatal`, `BoundChunkSize` |
| revert the engine bound | `UploadDoesNotAllocateTheGatewaysNumber`, `AbsurdChunkSizeIsNotFatal` (engine only — the wire bound still holds, which is the point of having two) |

---

## 12. Handover: what this round found and did not take

Three bounded sweeps ran alongside the main one. Everything below was read at
`f08d88e`; the first item I re-read and confirmed myself, line by line, and it is
recorded as this round's **highest-value handover**. The rest are leads with
file:line evidence that I did **not** independently confirm, and they are marked
as such — a worker's summary is not verification.

**Confirmed, and the one I would take next: an unreadable `blocklist.txt.mode`
sidecar silently converts an allowlist deployment into a permissive blocklist.**
`internal/blocklist/blocklist.go:259-269` is
`if data, err := os.ReadFile(path + ".mode"); err == nil { … }` **with no
`else`**, so any read error — EACCES after a volume remount, EIO, the path
replaced by a directory, a partial restore (`backup.go` ships this sidecar) —
leaves `b.mode` at its `"block"` default. `Store.IsBlocked` returns `!listed` in
allow mode and `listed` in block mode, so the flip turns *only listed hosts are
allowed* into *only listed hosts are blocked*: every unlisted destination becomes
allowed at the `preDispatchBlocked` gate. The unrecognized-*value* case logs; the
unreadable-file case logs nothing. The sidecar is the only boot-time source of
the mode. **The sibling engine is the control, and it argues the case explicitly**
— `internal/admission/engine.go:301-307` stores a corrupt IP-filter mode verbatim
and fails closed in `Allowed()` precisely because coercing it to `"block"`
*"would silently convert a corrupted allowlist deployment into a permissive
blocklist (admitting every non-listed IP)"*. One engine wrote that reasoning
down; its sibling does the thing it warns against. `coldstart_sidecars_test.go`
pins garbage, uppercase and empty-file inputs — not an unreadable one.

Unconfirmed leads, in the order I would check them:

- **A sustained CDR outage forwards documents unsanitized with no counter at
  all.** `cdr_proxy.go:437-440` returns before `recordCDRTerminal`, and the
  fail-open arm has no `atomic.AddInt64` where the fail-closed arm has
  `statCDRFailClosed`. If that holds, `checkCDRFailOpenPassthrough` cannot fire
  for an outage — only for isolated RPC errors — and fail-open is the default.
- **`restore.go:768-816`** — three `if err != nil { return ""/0/nil }` collapses
  said to disarm the DP-re-enrollment and TOTP-replay restore guards. Same
  mechanism as CHAOS-139 (#2297), different owner.
- **`support_recipients.go:64-72`** — an unreadable recipient registry reported as
  empty, which a subsequent register call then overwrites destructively.
- **`ha_standby_bundle.go:217-226`** — an unreadable config-version floor read as
  `0`, said to let a stale leader bundle replay as a config downgrade; the
  function *beside* it distinguishes the three cases correctly.
- **`idp_recovery.go:451`** — a detached periodic worker said to have no
  containment of any kind, parsing remote IdP metadata, re-armed by its own
  watchdog. If so, a crash loop with no crash record.
- **A structural one worth more than any single instance:** the CHAOS-119
  round-loop discovery gate is reported to glob package `main` only, so none of
  the ~100 `internal/*` packages or `cmd/*` is scanned, and to require the
  `select` to be lexically inside the loop, so the `haSleepInterruptible` idiom
  is invisible to it. A gate that is believed to be mechanical but covers one
  package is worse than a gate known to be partial.
- `security_scan.go:96-135` (scanner-wrapper panics logged but uncounted),
  `policy.go:2793-2800` (a cached empty GeoIP country code counted as a hit),
  `decryptprofile_resolve.go:121-134` (a dangling profile reference dropping a
  `strict` verify posture), `internal/decryptprofile/decryptprofile.go:1375-1379`
  (a corrupt `.meta` resetting the durable mutation fence to 0), and
  `ui_tls_custom.go:199-207` (any stat error reported as "no cert uploaded").

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates, main | `go test . -run CHAOS140 -count=1 -v` | **9/9 pass** |
| Targeted gates, engine | `go test ./internal/supportupload/ -run CHAOS140 -count=1 -v` | **3/3 pass** (9 subtests) |
| Mutations | see §11 | **8/8 caught**, each by the gate(s) named there and by nothing unrelated; the tree was restored and re-verified clean after the matrix |
| Owner package, shuffled | `go test ./internal/supportupload/ -count=1 -shuffle=on` | pass |
| Owner package, race | `go test ./internal/supportupload/ -count=1 -race` | pass |
| Vet | `go vet ./internal/supportupload/ .` | clean |
| **Whole root package** | `go test . -count=1` | **pass — `ok 522.842s`** |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass — 139 packages, exit 0** |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | "No contract code paths are touched by this change." |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=20m --new-from-rev origin/main` (v2.15.0, built with the `go.mod` toolchain `go1.27.4`) | **0 issues** |
| Lint, full tree vs base | `golangci-lint run --timeout=25m . ./internal/supportupload/...`, measured on this tree and on a worktree at `origin/main` (`f08d88e`) | **identical: 160 findings on each**, every per-linter count equal (`cyclop` 20/20, `funlen` 6/6, `gocognit` 21/21, `gocritic` 38/38, `gosec` 14/14, `noctx` 17/17, `nestif` 9/9, `staticcheck` 14/14, `errcheck` 6/6, `unparam` 8/8, `bodyclose` 3/3, `dupl` 2/2, `unconvert` 2/2), and **no finding on either tree names `transferSealed`, `drainUploadEntryGuarded`, `BoundChunkSize` or any file this round touched** |

The gate's own command reported three `gocritic` findings in the new gate file on
the first pass (`stringXbytes` twice, `unnamedResult` once); they are fixed and the
0-issue result above is the re-run. The whole-root-package result was measured with
the production code exactly as it stands, before that test-file-only fix; the
CHAOS-140 gates were re-run after it.

The full-tree lint comparison is run as well as `--new-from-rev` because
`cyclop`, `funlen` and `gocognit` attribute to a function's declaration line, so
`--new-from-rev` cannot see a function this change made more complex — relevant
here, since the change adds a block to `transferSealed` and a wrapper to the
worker.

Not run: the hosted CI aggregate, CodeQL, and the Docker/e2e suites. A passing
local check is not a passing merge gate.
