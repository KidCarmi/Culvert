# Chaos engineering review — 2026-12-21

Reviewer: Culvert Chaos Engineer (automated round). Base revision `6da9cd3`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-149**, in a committed placeholder row as commit one
(`c97a103`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id on `origin/main` at `6da9cd3`; the open-PR sweep the 2026-12-08 round made
load-bearing shows `CHAOS-143` (#2343), `144` (#2348), `145` (#2362), `146`
(#2374), `147` (#2390) and `148` (#2418) held by open, unmerged pull requests,
so the highest claimed anywhere is 148 and this round took 149.

Scope: **the request-history store's memory-mapped files after a healthy open** —
the uncatchable SIGBUS that `storeguard.ContainFault` exists to contain, on the
one badger store in the tree that never adopted it. CHAOS-74 built that
containment store-agnostically, applied it to `internal/catdb`, and recorded
this store's identical exposure in the register as a deferred follow-up. This
round takes the follow-up and corrects the reachability argument the deferral
rested on.

---

## 1. Executive summary

**CHAOS-149 (HIGH) — a read-only history query from the least-privileged role
killed the gateway, repeatably, on a volume that had already failed once.**

`internal/logstore` is the request-history store. It opens through
`storeguard.Open` (CHAOS-62), so a directory a previous process died *inside*
`badger.Open` is quarantined rather than reopened. Nothing covered the window
after that: badger v4 reads `.sst` tables through memory mappings, touching a
page a mapping can no longer supply raises SIGBUS, and the Go runtime delivers
that as `fatal error: fault` — not a panic. `recover()` cannot see it,
`crashguard.go`'s `runGuarded` cannot see it, no log line survives it, and the
process dies.

Measured on the production path (`internal/logstore/fault_chaos149_test.go`),
against a store seeded, closed, reopened **healthy**, then truncated underneath
the live mapping:

```
unexpected fault address 0x7f9ed1cd60ee
fatal error: fault
[signal SIGBUS: bus error code=0x2 addr=0x7f9ed1cd60ee]
github.com/google/flatbuffers/go.GetInt32(...)
github.com/dgraph-io/badger/v4/fb.(*TableIndex).Offsets(...)
github.com/dgraph-io/badger/v4/table.(*Iterator).seekFrom(...)
github.com/dgraph-io/badger/v4/table.(*MergeIterator).Seek(...)
github.com/KidCarmi/Culvert/internal/logstore.(*Store).Query
```

The fault is in the **table index** read that every `Seek` performs, so it does
not depend on a cold value or an evicted block.

Three things made this worse than the deferral assumed.

1. **Who can fire it.** The query path is `/api/logs?source=store` →
   `apiLogsServeStore` → `Store.Query`, and its route minimum is **`RoleViewer`**
   ([`ui_routes_meta.go:178`](../../ui_routes_meta.go), with `apiLogs`'s own
   `requireRole(w, r, RoleViewer)` at [`ui_config.go:340`](../../ui_config.go)).
   The least-privileged authenticated role, taking the first action anyone takes
   after a storage incident — *looking at the logs* — takes down an in-line
   gateway carrying production traffic. A read-only information request was an
   availability weapon, and the operator's own diagnosis is what fires it.
2. **Nothing recovers.** `storeguard.Open`'s marker is per-attempt and is
   cleared when the open returns. Here the open *succeeds* every time and the
   process dies later, so there is no marker, no quarantine and no self-heal.
   The history toggle is durable in `admin_settings.json` and re-applied on
   every boot, so the node comes straight back to the same damaged directory and
   waits for the next query.
3. **The guard that looks like cover is not cover.** The retention janitor
   reads the same store every sixty seconds
   ([`logstore.go:318`](../../logstore.go), `startLogStoreRetention(…,
   time.Minute)`) from inside `runGuarded("logstore_retention", …)`
   ([`crashguard.go:446`](../../crashguard.go)) — a panic guard that cannot see
   a fault — and `handleDiskCritical` → `CleanupBytes` runs *because* the volume
   is in trouble, the same condition that produces the fault.

**Shipped.** Every badger access in the package now goes through one contained
choke point (`access` / `contain` / `view` in
[`internal/logstore/faultguard.go`](../../internal/logstore/faultguard.go)), and
an AST wall fails the build if a method reaches `s.db` any other way — CHAOS-74
learned that lesson expensively on the sibling store, where a latched `catdb`
still reached badger through `Stats` and `BulkWrite`. The first contained fault
**latches** the store degraded, so further access is refused without touching
badger. The fault is also **recorded on disk** (`storeguard.RecordFault`), which
is what makes the recovery deterministic rather than hopeful: the next start
sees the marker, quarantines the damaged directory and begins a new store.
`Close` is contained but never refused, so shutdown still releases badger's
lock. Operator surfaces reuse what CHAOS-62 already built, with no new
vocabulary: the `request_history` diagnostics row names the impact and the
restart that recovers it, `culvert_logstore_available` stops reporting 1 for a
store that has stopped saving history, and
`culvert_logstore_memory_faults_total` is the counter an alerting rule can key
on.

**Measured correction, recorded rather than quietly dropped.** The claim row's
unattended-trigger half did not survive measurement. On a store whose whole key
space was warmed by the reconcile scan `OpenTTL` runs at open, the janitor's
pass **completed without touching the damaged mapping at all** — it even
reported records deleted — because `deletePass` rewinds from the oldest key and
this store's sub-1-MiB entries live inline in the table blocks and come back
with the keys. That warming is bounded (the open scan stops at the 500k scan
cap; the block cache is finite), so a store larger than the caches has an
unwarmed tail the janitor would reach — but that is an argument from code, not a
measurement, and it is stated that way here and in the register. The demonstrated
kill is the seek path, and the finding stands on that. The janitor path is
routed through the same containment anyway, which is why it now *returns*
instead of dying.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | `.sst` damaged under an open, healthy store; a Viewer opens the history panel | `fatal error: fault`, process dead, no log line | contained error; store latches degraded; one sanitized log line |
| F2 | Same, cursor/keyset page (`/api/logs?cursor=`) | same kill (same `Seek`) | same containment (same choke point) |
| F3 | Node restarts after the kill | opens the damaged directory again (open succeeds), waits for the next query | marker present → directory quarantined, new store created |
| F4 | Repeated queries after the first fault | each one another chance to fault, on any goroutine | refused with `ErrDegraded` without entering badger; fault count does not grow with query volume |
| F5 | Retention janitor pass on a damaged store | uncontained; a cache miss is a fault on an unattended 60 s timer | contained; measured here as completing from cached blocks, and returning either way |
| F6 | Disk-critical cleanup (`handleDiskCritical` → `CleanupBytes`) on a damaged store | uncontained, and reached *because* the volume is in trouble | contained; refused outright once latched |
| F7 | Writes (`Add` → `flushBatch`) while degraded | re-entered badger every 500 ms | refused; entries accounted on the existing `dropped` counter |
| F8 | Reconcile scan at open faults | process dead during startup (inside the attempt marker, so at least quarantined next boot) | open fails cleanly → caller degrades with history off; marker already recorded |
| F9 | `Close` on a degraded store (shutdown, or toggle off) | fault while flushing kills a process that is shutting down | contained; returns an error, badger's lock is released |
| F10 | `/metrics` scraped while degraded | `culvert_logstore_available 1` — contradicting its own HELP text | `0`, plus `culvert_logstore_memory_faults_total` |
| F11 | `/api/diagnostics` while degraded | `request_history: ok, store loaded` | `warn`, naming the impact and the restart that quarantines |
| F12 | Ordinary operation (healthy store, empty store, purge, no-op retention pass) | — | never latches; pinned by a negative control |
| F13 | A nil dereference inside a store operation | — | re-panicked by `ContainFault`, never laundered into a store fault (storeguard's own gate) |
| F14 | A future method reaching `s.db` directly | silently uncontained | build fails on the AST wall |

---

## 3. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 149-1 | A history query on a store whose mapped tables the volume damaged kills the process | **HIGH** | **MED–HIGH** — needs volume damage, but the triggering action is the first thing an operator does afterwards, and `RoleViewer` suffices | total gateway outage: no proxy, no admin UI, no health endpoint; repeats on every restart because the toggle is durable | **none** — `fatal error: fault` writes no application log line, and the surfaces reported the store as healthy |
| 149-2 | No quarantine and no self-heal: the open succeeds, so storeguard's marker is cleared before the kill | **HIGH** | same trigger | turns one volume incident into an indefinite "dies whenever anyone looks" state | none |
| 149-3 | The 60 s retention janitor reads the same mappings inside a panic guard that cannot see a fault | MED | HIGH trigger, but unproven cache miss (see §1) | unattended process death on a timer | none |
| 149-4 | Operator surfaces reported a store that had stopped working as `available 1` / `ok` | MED | certain, once 149-1 occurs | the operator cannot tell history is gone; alerting keyed on the gauge stays silent | none — by construction, the record is written on lifecycle transitions only |
| 149-5 | Writes to a degraded store kept re-entering badger every 500 ms | LOW | certain, once latched | each flush another chance to fault on the write-loop goroutine | none |

Severity rationale: 149-1 is HIGH rather than CRITICAL because it requires the
data volume to have failed first — this is a second-order failure, not a
reachable-from-the-internet one. It is not MED because the impact is the
*whole gateway*, not the feature; because the reachable role is the lowest one;
and because, before the fix, the state was absorbing rather than transient.

---

## 4. Recovery assessment

- **Automatic recovery, before: none, and worse than none.** The open succeeded,
  so nothing was quarantined and the durable toggle re-enabled the same
  directory on the next boot. The node returned to service and died again the
  next time anyone queried history. The only operator escape was to turn the
  history toggle off — through the admin UI, which the fault takes down whenever
  it is exercised, leaving `admin_settings.json` surgery or a volume
  replacement.
- **Automatic recovery, after: deterministic, in two steps.** Step one is the
  latch: history stops, the gateway keeps proxying, and the store is never
  touched again in this process. Step two is the restart: `storeguard.Open` sees
  the recorded fault marker, renames the damaged directory to `.corrupt.*`, and
  opens a new store. `TestFault_RecordsTheMarkerSoTheNextStartQuarantines`
  drives exactly that sequence and then proves the replacement store accepts and
  persists an entry — recovery to a *working* store, not merely an opened one.
- **Manual recovery:** reclaiming the quarantined copy. The diagnostics row
  already asks for that (CHAOS-62's `ResidualCopies` vocabulary), and the
  `.salt` sidecar is deliberately a sibling of the directory, so an encrypted
  quarantined copy stays decryptable for whoever has to read it.
- **What recovery does not restore:** the history inside the damaged store. It
  is evidence on the volume, not data the new store inherits. That is CHAOS-62's
  decision (quarantine, never delete) and is unchanged.

---

## 5. Operational impact

- **Before:** an outage with no diagnosis. No log line, no crash report, no
  quarantine, and surfaces that said the store was fine; the one clue was a
  SIGBUS in a container's stdout, attributed to badger.
- **After:** one sanitized log line at the latch transition — once, not once per
  janitor tick or query, because a log flood driven by poll rate is the outage
  shape this file exists to prevent — a `warn` diagnostics row with the impact
  and the action, a gauge that flips to 0, and a counter to alert on.
- **Graceful degradation holds the product's own line for this store:** history
  off is the posture of a node that never had the toggle switched on. Proxying,
  policy, scanning, the in-memory live feed, the JSONL request log and the audit
  log are all independent of this store and are unaffected.

---

## 6. Security impact

- **Availability was the security property at risk**, and it was reachable from
  the lowest authenticated role. Nothing here bypasses a policy decision: the
  history store is downstream of every enforcement path.
- **Audit integrity:** request history is not the audit log. Security events
  continue to reach the audit queue, syslog and the request log while history is
  degraded, so a degraded store loses a *queryable convenience over retained
  traffic*, not the record of what the gateway decided.
- **No new attack surface:** the containment adds no endpoint, no setting and no
  parsing. `ContainFault` re-panics any fault it cannot attribute to this
  store's own mapped files, so an unrelated nil dereference is still a crash and
  is never reported as volume damage.
- **Log safety:** the fault text is object-derived and can embed a filesystem
  path, so it goes through the recognized sanitizer and `%q` (CWE-117), per
  [conventions](../agent-context/conventions.md).

---

## 7. Data integrity impact

- Entries dropped while degraded are counted on the existing `dropped` counter
  rather than vanishing, so the loss is visible on a surface that already
  exists.
- `bytesUsed` accounting is unchanged on every success path. A refused flush no
  longer credits bytes it did not write, which was already the behaviour for a
  failed flush.
- One honest observation from the measurement: on a damaged store the retention
  pass *did* delete 5,686 records and decrement the counter, because badger
  accepted the deletes into its memtable while its tables were gone. That is
  recorded rather than acted on — the records it "deleted" were in a file that
  had already been truncated to zero.

---

## 8. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| Log | none (the process died) | one sanitized line at the latch, naming the impact and the restart behaviour |
| `/metrics` | `culvert_logstore_available 1` | `0` while degraded, plus `culvert_logstore_memory_faults_total` |
| `/api/diagnostics` | `request_history: ok` | `warn`, with the impact and the operator action |
| `/readyz` | not wired, deliberately | unchanged — a node serving traffic without history must not leave a load-balancer rotation over a query convenience (CHAOS-62's decision) |
| Alert | none | none at the latch; the **restart's** quarantine fires the existing `state_file_corrupt` event |

The alert gap is deliberate and matches the sibling store: CHAOS-74 shipped
diagnostics + metrics + log for the same condition on `internal/catdb` and no
alert, and inventing a second event name for the same operator action would be
drift. It does mean the page arrives one restart late. Recorded in §10.

---

## 9. What this round verified already handles failure correctly

- **`storeguard.ContainFault` itself needed no change.** It is address-matched
  against the store's own mapped files, Linux-gated, restores the caller's
  `SetPanicOnFault` setting, and re-panics anything it cannot attribute — all
  pinned by its own gates. Being store-agnostic is what made this round small:
  the fix is a choke point, not an engine.
- **`storeguard.Open`'s boot path works as documented.** The reason it did not
  help here is not a defect in it: it covers dying *inside* `badger.Open`, and
  this failure is a successful open followed by a later fault. Recording the
  fault is precisely the seam that lets the boot path do its job on the next
  start.
- **The CHAOS-62 degradation contract was already right.** "Degrade, never exit;
  quarantine, never delete; the salt sidecar stays beside the directory" needed
  no revision — only a second trigger routed into it.
- **The health record's severity policy was already right.** A history store
  that cannot serve is `warn`, never `fail`, and is deliberately absent from
  `/readyz`. The runtime overlay reuses that judgement rather than relitigating
  it.
- **`Add`'s minimal-mode skip and the bounded queue** behaved correctly under a
  degraded store once the latch was checked first; no change to the emergency
  disk-pressure path was needed.

---

## 10. Residual risk

1. **badger's own goroutines are still exposed.** `SetPanicOnFault` is
   per-goroutine, so compaction and value-log GC touch the same mappings with no
   guard. A damaged table that a compactor reaches first still kills the
   process, and *that* is the genuinely unattended trigger. It is the same
   residual CHAOS-74 recorded for the category store, unclosable without a store
   that does not mmap (badger v4 offers no such option) or process-level
   isolation of the store. This round narrows the reachable, operator-triggered
   path; it does not make a badger store on a failing volume safe.
2. **The unattended-trigger claim for the janitor is from code, not
   measurement** (§1). Proving it needs a store larger than the block cache and
   the scan cap, which this round did not build.
3. **No alert at the latch** (§8, deliberate). The signal depends on a scrape or
   a panel until the next restart fires `state_file_corrupt`.
4. **`culvert_logstore_memory_faults_total` is monotonic** and carries no
   recency — the shape the register has flagged repeatedly (WK-5, CHAOS-59, 123,
   124, 126 R4, 137). In practice the latch bounds it at 1 per process, which
   makes it less misleading here than elsewhere.
5. **The counter is per-process.** Nothing aggregates it across a cluster, so an
   operator cannot see that one node's history store is behaving differently
   from its peers.
6. **Containment is Linux-only.** Off Linux `ContainFault` re-panics by design.
   The `category_feed_db` row says so explicitly for the sibling store; the
   `request_history` row does not add the equivalent sentence, because the
   deployment target is Linux and the row's existing text does not promise
   containment. Recorded as an inconsistency, not a defect.
7. **The cheap polled health view** (`logStoreHealth`, the retention panel's
   frequently-polled map) still reports `enabled: true` with no degradation
   field. Diagnostics and `/metrics` carry the signal, matching the sibling
   store exactly; adding a field to a polled API response was judged outside
   this round's scope.
8. **`internal/geoip` remains the third mmap-backed reader** with no
   containment, as CHAOS-74 recorded. Untouched here.
9. **The sibling store's wall still has the blind spot this round's wall
   closed** — pre-existing, verified, and handed forward rather than fixed here.
   `internal/catdb/guard_wall_test.go` scans methods only (its `fn.Recv == nil`
   skip), so a package-level helper reaching `c.db` with no containment would
   pass it, exactly as it passed this store's wall before review. It is a
   *latent* gap there (no such helper exists today), which is why it is recorded
   rather than bundled: it is a second domain with its own gates, and that is the
   same reason CHAOS-74 gave for deferring this round's store. The fix is the
   `storeFuncs`/`storeParam` shape in
   [`internal/logstore/guard_wall_test.go`](../../internal/logstore/guard_wall_test.go),
   transplanted.

---

## 11. Tests

In `internal/logstore` (`//go:build linux`, `fault_chaos149_test.go`):

- `TestQuery_VolumeDamageAfterHealthyOpenIsContained` — the headline gate. It
  reproduces the measured SIGBUS sequence and cannot pass in a process that
  died.
- `TestDegradedStore_RefusesEveryPathWithoutReEnteringBadger` — twenty rounds of
  query, page, stats and cleanup after the latch; the fault count must not move.
- `TestRetentionPass_OnADamagedStoreDoesNotKillTheProcess` — the janitor pass
  returns, and reports nothing freed if it faulted. Records the measured
  from-cache outcome in the test itself rather than in prose only.
- `TestFault_RecordsTheMarkerSoTheNextStartQuarantines` — the recovery gate:
  marker on disk, next start quarantines, replacement store persists an entry.
- `TestHealthyStore_NeverLatches` — the negative control.

Platform-independent (`guard_wall_test.go`):

- `TestStore_EveryBadgerAccessIsGuarded` — the AST wall: every `s.db` reference
  must sit inside an `access`/`contain`/`view` closure, and every exported
  method must arm the guard, delegate to a recorded method that does, or sit on
  a reasoned `noBadgerAccess` list. It scans **package-level functions taking a
  `*Store` as well as methods**, which the version first written here did not:
  independent review proved that a new free helper reaching `s.db`, called from
  an already-guarded method, passed the wall — CHAOS-74's recorded regression
  shape (a latched store reaching `db.Tables` through `Stats`), re-reachable
  with the wall green. Two probes now fail it: an unguarded free helper, and a
  `guardedOnlyHelpers` free helper called from outside a guard closure.
- `TestStore_DegradedStoreNeverReachesBadger` — a latched store with **no badger
  handle at all**, so any method that still reached badger would nil-dereference
  (a plain panic `ContainFault` re-raises).

In package main (`//go:build linux`, `logstore_runtime_fault_chaos149_test.go`),
each driving a **real** contained fault rather than a flag:

- `TestMetrics_LogStoreRuntimeDegradationIsVisible`
- `TestCheckRequestHistory_RuntimeDegradationWarns`
- `TestLogStoreHealth_OverlayReadsThePublishedStore`

Ten gates in all.

Mutations, each caught by exactly one gate:

| # | Mutation | Caught by |
|---|---|---|
| 1 | `view` calls `s.db.View` directly (containment removed) | `TestQuery_VolumeDamage…` — **died with SIGBUS**, which is the pre-fix behaviour |
| 2 | `access` no longer refuses a latched store | `TestDegradedStore_Refuses…` and `TestStore_DegradedStoreNeverReachesBadger` |
| 3 | `latchFault` does not record the marker | `TestFault_RecordsTheMarker…` |
| 4 | the gauge ignores the latch (`lsh.Available` alone) | `TestMetrics_LogStoreRuntimeDegradationIsVisible` |
| 5 | a new method touching `s.db` outside the choke point | `TestStore_EveryBadgerAccessIsGuarded` |

---

## 12. Verification

Tested revision: this branch's head at the time of writing. Toolchain
`go1.27.5` (`go env GOVERSION`), `GOTOOLCHAIN=auto`, matching `go.mod`'s
`toolchain` line.

| Check | Command | Result |
|---|---|---|
| Vet | `go vet ./...` | clean |
| Tidy drift | `go mod tidy -diff` | clean |
| Build | `CGO_ENABLED=0 go build -ldflags="-s -w" -o … .` | ok |
| Cross build | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null .` | ok |
| Non-Linux path | `GOOS=darwin GOARCH=arm64 go vet ./internal/logstore/` | ok |
| Full module | `TEST_SEED=20260421 go test -count=1 -timeout=40m ./...` | pass (147 packages) |
| Root package, post-refactor | `TEST_SEED=20260421 go test -count=1 -timeout=30m .` | pass (435 s) |
| Changed package, race + shuffle | `TEST_SEED=20260421 go test -race -shuffle=on -count=2 -timeout=20m ./internal/logstore` | pass (182 s) |
| Siblings | `go test -count=1 ./internal/storeguard ./internal/catdb` | pass |
| Lint (gate command) | `golangci-lint run --timeout=15m --new-from-rev origin/main`, v2.15.0 installed with the `go.mod` toolchain | **0 issues** |
| Lint (full tree, base-compared) | same binary, root package, HEAD vs an `origin/main` worktree | same total and same per-linter totals on both sides (per-linter issue caps make the reported membership of `gosec`/`gocritic` vary between runs); the one attributable change is `handleMetrics` gocognit **51 → 49**, below base, after extracting `writeLogStoreMetrics` |
| Contracts | `go run ./cmd/contractcheck impact -base origin/main` | no contract code paths touched |
| Guidance | `python3 docs/agent-context/check.py` | pass |

Not run, and why: the sharded race lanes, the coverage-floor artifact and the
privileged mount-point regression are CI-owned and were not reproduced locally;
`coverage-floor.sh`'s per-file table contains no `internal/logstore` or
`metrics.go` entry, so no per-file floor applies to the changed files. Frontend,
`cmd/culvert-maint`, packaging and API-contract lanes are untouched by this
change. Two outbound connections to `openphish.com` and `urlhaus.abuse.ch` were
refused by this environment's network policy during the root suite; the suite
passed regardless, and both are pre-existing network-dependent tests unrelated
to this change.

A passing local selection is not aggregate CI approval. The required verdicts
remain `✅ Fast PR Gate — APPROVED` and `✅ Deep PR Gate — APPROVED` for this
PR's revision.

---

## 13. An operational finding about this process, not about the product

The 2026-12-08 round recorded that ten consecutive chaos rounds were open and
merged into nothing. Thirteen days later that round has merged — `CHAOS-137` is
on `origin/main` — and the backlog is still six rounds deep: `CHAOS-143`
(#2343), `144` (#2348), `145` (#2362), `146` (#2374), `147` (#2390) and `148`
(#2418) are all open. The documented claim procedure ("check the highest id on
`origin/main`") would have produced 138 and collided with six branches, so the
open-PR sweep remains the load-bearing half of the rule, exactly as that round
warned. The product holds the defects; the branches hold the fixes.

This round's change is confined to `internal/logstore`, `logstore_health.go` and
`metrics.go`, none of which the six open chaos branches touch, so a textual
conflict is unlikely. It is cut from `origin/main` and carries no unmerged
branch's behaviour, per the root guide's rule.
