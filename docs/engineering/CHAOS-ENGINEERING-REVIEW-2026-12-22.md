# Chaos engineering review — 2026-12-22

Reviewer: Culvert Chaos Engineer (automated round). Base revision `f5da4b4`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-150**, in a committed placeholder row as commit one
(`5d08801`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id on `origin/main` at `f5da4b4`; the open-PR sweep shows `CHAOS-143` (#2343),
`144` (#2348), `145` (#2362), `146` (#2374), `147` (#2390), `148` (#2418) and
`149` (#2428) held by open, unmerged pull requests, so the highest claimed
anywhere is 149 and this round took 150.

Scope: **the GeoIP reader's memory-mapped database after a healthy open** — the
third and last mmap-backed reader in the tree with no fault containment. It was
handed forward twice: CHAOS-74 built the containment, applied it to
`internal/catdb`, and named this reader's shape "the worst failure shape in the
register, because containment is not available at all"; CHAOS-149 §10.9 recorded
"`internal/geoip` remains the third mmap-backed reader with no containment, as
CHAOS-74 recorded. Untouched here." This round takes it, and corrects one of the
remedies the original GEO-1 note recommended.

---

## 1. Executive summary

**CHAOS-150 (HIGH) — one damaged GeoIP database file killed the whole gateway,
and any proxy client could reach the read that did it.**

`maxminddb` maps the entire `.mmdb` `PROT_READ|MAP_SHARED` (`reader_mmap.go` →
`mmap_unix.go`) and reads it no other way — v1.13.0 offers no file-I/O loading
mode, so the mapping is not optional. Every `Reader.Country` walks the binary
search tree straight out of the mapped region. Touching a page a mapping can no
longer supply raises SIGBUS, and the Go runtime delivers that as
`fatal error: fault` — **not** a panic. `recover()` cannot see it,
`crashguard.go` cannot see it, no log line survives it, and the process dies.
That process is the HTTP proxy, the HTTPS proxy, SOCKS5, the control plane and
the admin UI at once.

Measured through the production path (`internal/geoip/fault_chaos150_test.go`),
against a database written, loaded through `InitGeoDB`, verified serving, and
then truncated underneath the live mapping:

```
unexpected fault address 0x7ff99170c000
fatal error: fault
[signal SIGBUS: bus error code=0x2 addr=0x7ff99170c000 pc=0x569522]
maxminddb.nodeReader24.readLeft(...)       node.go:14
maxminddb.(*Reader).traverseTree(...)      reader.go:286
maxminddb.(*Reader).lookupPointer(...)     reader.go:264
geoip2.(*Reader).Country(...)              reader.go:353
geoip.(*geoCache).lookup(...)              geoip.go:158
geoip.LookupByIP(...)                      geoip.go:205
```

The fault is in the **search-tree walk**, the first thing every lookup does, so
it does not depend on a particular record, a cold data section or an eviction.

Four things make this worse than the two deferrals assumed.

1. **Who can reach it, and how often.** CHAOS-74 deferred GEO-1 because it "had
   no reachable caller" — that was the 2026-08 reading of a *reload* hazard, and
   it is not true of this one. `maybeTrackDestinationCountry` (`proxy.go:1532`)
   spawns one `trackDestinationCountry` goroutine **per allowed proxied
   request** on any node with a database loaded, with **no policy rule
   required**, and that goroutine calls `geo.LookupFull` → `LookupByIP` →
   `db.Country` for any host the 50,000-entry IP→country cache has not seen.
   Separately, the policy path's country check arms `warmGeoHost`
   (`geoip_resolve_health.go:101`) on a cache miss, which performs the same read
   on the bounded warm pool. A gateway sees new hostnames continuously, so the
   mapping read is on the normal operating path, not an edge.

2. **The hot path advertises containment it does not have.**
   `trackDestinationCountry` carries `defer recoverGoroutine("geo")` with the
   comment "detached goroutine: no request-plane recover reaches here". That
   recover is real and correct — for panics. It cannot see a fault. This is the
   CHAOS-109c shape: a guard whose promise is read as covering the one resource
   that was uncovered, which is exactly why the exposure survived several
   readings of this path.

3. **It does not self-heal, and the restart is not reliably clean.** A
   truncation shrinks the file, so the *next* start re-stats it, maps the new
   size and `geoip2.Open` returns an ordinary error — that path was already
   handled (`LoadError`, the two-minute deferred retry). But damage that leaves
   the size intact while a page cannot be supplied opens fine and faults on the
   first lookup, which makes a **crash loop driven by request traffic**, not a
   transient outage.

4. **No attacker is required, and the most likely cause is an operator.**
   Writing over a `.mmdb` that a running Culvert has mapped — `cp` over it, an
   editor that truncates, an rsync without `--inplace` discipline, a GeoLite2
   updater that does not rename — shrinks or rewrites the file under the
   mapping. The operator doc already told operators to replace by rename for
   the failed-load case; nothing said what happens if they do not.

**What ships.** The one mapping read runs under `storeguard.ContainFault` —
CHAOS-74's store-agnostic guard, matched against the database's own resolved
path, so a fault anywhere else still re-panics. A contained fault **latches**
the engine: the reader is never entered again for the life of the process, so
the cost is one fault per process instead of one per request, and no later
lookup can fault on a goroutine with no guard. `Enabled()` reports false from
that moment, which turns off the per-request tracker at its source, stops
resolution, and — because the existing `geoip_database_for_rules` diagnostics
row keys on exactly that — automatically names the country rules that have
stopped matching. The latch is published through `LoadError`, the engine's
existing "the configured database is not usable, and here is why" surface, so
`GET /api/geoip` and the Security panel's GeoIP row carry it with no new field
and no schema change. Two new series, `culvert_geoip_memory_faults_total` and
`culvert_geoip_degraded`, and one log line at the latch.

**CHAOS-150b (LOW, a correction) — one of GEO-1's own remedies does not work.**
The `InitGeoDB` note offered three ways to make a future reload safe, the third
being "or simply never close the old one (a leaked mapping is strictly cheaper
than a crash)". `maxminddb.Open` ends with
`runtime.SetFinalizer(reader, (*Reader).Close)`, so dropping the last reference
to a reader **is** a close: the finalizer munmaps the buffer once the reader
becomes unreachable. Leaking the pointer leaks nothing. What actually keeps
today's in-flight lookup safe is that `geoCache.lookup` holds the reader on its
own stack across `db.Country`, which keeps it reachable — a property of that
call shape, not of the advice, and not one a future reload path inherits. The
third remedy is removed from the note; the other two stand.

---

## 2. Failure scenarios

| # | Scenario | Pre-fix behavior | Expected | Post-fix |
|---|---|---|---|---|
| 1 | Volume damages the `.mmdb` under a live mapping; a tracker goroutine reads it | `fatal error: fault`, process dies, no log line | Contain, degrade, report | Contained; engine latched; `("", "")` returned; measured |
| 2 | Same, repeated under load | One fault per request, each a fresh chance to die | One fault per process | Latched: 20 further rounds across every entry point, fault count unchanged |
| 3 | Operator copies a new GeoLite2 over the mapped file | Truncation/rewrite under the mapping → fault → death | Contained + operator told | Contained; operator doc now says replace by rename, and why |
| 4 | Database damaged **before** start (truncated, unmounted) | Clean `geoip2.Open` error; GeoIP disabled; two-minute retry | Unchanged — it is a load failure, not a fault | Unchanged, and gated: a failed load must not latch, and must stay retryable |
| 5 | Nil-pointer bug on the lookup path | Panic reaches crashguard | Must stay a panic, not be reported as disk damage | Re-panicked; engine not latched; gated |
| 6 | Address the database has no record for (the common case) | Empty record, no error | Must not count as damage | Not counted; gated |
| 7 | `/metrics` scraped while the engine is degraded | — (no such state existed) | The degradation is visible | `culvert_geoip_degraded 1`; the whole `culvert_geo_*` block survives the degradation |
| 8 | Fault on a mapping that is **not** this database | Would die | Must re-panic — swallowing it would hide memory corruption | `storeguard`'s `/proc/self/maps` check fails closed (its own gates) |

---

## 3. Risk matrix

| Id | Severity | Likelihood | Blast radius | Detection before | Detection after |
|---|---|---|---|---|---|
| 150a | HIGH | Low per node, **certain** across a fleet over time (any volume fault, or one `cp`) | Whole process: HTTP/HTTPS/SOCKS5 + control plane + admin UI, every in-flight tunnel | None. No log line, no metric, no audit entry; a supervisor restart loop with no cause | Gauge + counter on `/metrics`, `lastError` on `GET /api/geoip` and the Security panel, a rule-aware Diagnostics row, one log line |
| 150b | LOW | — (documentation) | A future reload path built on the removed advice | None | The note now names only the two remedies that hold |

Severity rationale for 150a: it is a remote-traffic-reachable, uncatchable
process kill on an in-line gateway, with no evidence left behind. It is not
rated CRITICAL because it needs a damaged volume (or an operator writing in
place) rather than attacker input alone, and because the post-fix state is a
visible loss of an *optional enrichment* feature rather than of the proxy.

---

## 4. Recovery assessment

**Automatic recovery: none, by design, and the surfaces now say so.** The engine
has no reload path at all — GEO-1 records why: `geoCache.lookup` copies the
reader pointer under the read lock, releases it, and only then calls
`db.Country`, so closing a replaced reader munmaps a buffer an in-flight lookup
is reading. Closing is a process kill of the same shape this round contains.
The existing deferred-load retry (`geoip_load_retry.go`, 10 s doubling to two
minutes) re-attempts a load that failed **at startup** and refuses to touch a
loaded database, so it does not and must not apply here.

**Manual recovery: check the volume, replace the file by rename, restart.** The
`geoip_database_for_rules` Diagnostics row's degraded branch says exactly that,
and deliberately does not inherit the failed-load branch's text, which promises
"Culvert retries that path automatically (every two minutes at most)". Telling
an operator to wait for a retry that will never run, while country rules
silently do not enforce, is worse than saying nothing. That inheritance is
pinned by a negative assertion in the gates.

**Restart behaviour is now deterministic in both damage shapes.** A file that
shrank fails the open cleanly and lands on the existing retry. A file that still
opens and faults again re-latches, visibly, once — instead of killing the
process again.

---

## 5. Operational impact

Before: a crash with no cause. The container restarts, `/ready` comes back, and
the only trace is the absence of one. An operator correlating a restart loop
with request volume has nothing in Culvert's own surfaces to look at, because
every one of them is written by a process that is no longer running.

After: the node keeps serving. Country-scoped rules stop matching, which is
reported three ways — the gauge (`culvert_geoip_degraded == 1`, the paging
signal), the Diagnostics row naming the specific rules, and `GET /api/geoip`.

One interaction was nearly a regression and is worth recording, because the
first shape of this change had it. The whole `culvert_geo_*` block in
`metrics.go` was gated on `geoEnabledFn()`, and a contained fault makes
`Enabled()` false — so gating on "loaded" alone **deleted every geo series from
`/metrics` at the exact moment the plane went dark**. A Prometheus series that
disappears does not fire a `> 0` rule; it goes stale, and a dashboard shows the
last healthy values followed by nothing. The gate is now "loaded **or**
degraded". The general form: *the signal that a plane went dark must never be
gated on that plane being up.*

---

## 6. Security impact

The control that goes off is destination-country policy, plus `geo:country`
node tagging at enrollment (`enrollment.go:501`).

**The degradation is fail-closed in the matcher's own sense, and that cuts both
ways.** `matchDestNorm` (`policy.go:2793`) is cache-only and already treats an
unknown country as "no match", counting it in
`culvert_geo_policy_unresolved_total`. So after the latch:

- a country **BLOCK** rule stops blocking — traffic falls through to a
  lower-priority rule and ultimately to the configured default action;
- a country-scoped **ALLOW** rule stops allowing — a user-visible block.

Neither is a bypass of the gateway, and neither widens a control beyond its
configuration: the rule simply does not match. But a block rule that stops
blocking is a real loss of enforcement, which is why the signal is a gauge an
operator can page on and a Diagnostics row that names the rules, not just a
counter.

**The IP→country cache is deliberately taken out of reach with the reader.** Up
to 50,000 entries read before the damage are still in memory and could still be
served, because `LookupCachedByIP` touches no mapping. Serving them would leave
country rules matching for the hot set and silently not matching for everything
else — a security control with partial, shrinking, unreportable coverage. A
clean, loud off is the posture the sibling store takes for the same question
(`internal/catdb` drops to Layer-1-only rather than serving a half-store), and
it is the one an operator can reason about.

**What the containment must not become.** A blanket `recover()` on the lookup
path would convert a genuine code bug — a nil dereference, a wild pointer — into
"the volume is damaged", latch the engine for the process's life and hide the
crash from `crashguard`. `storeguard.ContainFault` distinguishes the two by the
runtime's `Addr()` method **plus** a `/proc/self/maps` check that the faulting
address lies in a file-backed mapping of this database, failing closed on any
doubt. The engine-level gate for that distinction is
`TestRead_OrdinaryPanicIsNotSwallowed`.

---

## 7. Data integrity impact

None. The `.mmdb` is read-only and operator-supplied; Culvert never writes it.
Unlike the two sibling stores there is **no quarantine and no fault marker**:
`storeguard.RecordFault` exists so the next `Open` can move a *rebuildable
derived cache* aside, and this file is neither derived nor rebuildable — moving
an operator's licensed database aside would destroy data Culvert cannot
reproduce. The absence is deliberate, not an omission.

Nothing else in the process holds state derived from the faulting read. The
IP→country cache holds values read before the damage; they are correct, merely
unreachable (§6).

---

## 8. Monitoring, logging and alert quality

**Metrics.** `culvert_geoip_degraded` (gauge, the paging signal) and
`culvert_geoip_memory_faults_total` (counter). The gauge leads deliberately: the
counter is latched at one per process, so `rate()` over it is silent minutes
after the event — the monotonic-counter shape the register has flagged
repeatedly (WK-5, CHAOS-59, 123, 124, 126 R4, 137, 149 R4). Here the latch bounds
the counter at 1, which makes it less misleading than elsewhere, and the gauge
carries the recency the counter cannot.

**Logging.** One `obs.Printf` line at the latch transition only. A line per fault
would be a flood driven by request volume, which is the outage shape this change
exists to prevent; the latch makes a second line impossible in any case. The
error text is object-derived and can embed a filesystem path, so it goes through
`obs.Sanitize` and `%q` (CWE-117).

**Diagnostics.** The existing `geoip_database_for_rules` row gains a third
cause. It stays silent on a node with no country rules — nothing is impaired
there, and a WARN on every such appliance would be noise — which is why the
metric is the unconditional surface and the row is the rule-aware one.

**No alert at the latch, and no audit entry.** Deliberate, matching CHAOS-149 §8:
the signal depends on a scrape or a panel until the operator looks. An audit
entry would be the wrong register — nothing was configured or changed.

---

## 9. What this round verified already handles failure correctly

- **The country matcher already fails closed on an unknown country.**
  `matchDestNorm` (`policy.go:2793`) is cache-only, treats a miss as "no match"
  and counts it. The degradation needed no new policy behaviour — it inherits
  one that was already right. The comment there ("Fail-closed: on a cache miss
  the country is unknown and the rule does NOT match") is accurate at the task
  revision.
- **The deferred load never replaces a published reader.** `TryDeferredLoad`
  re-checks `geoDB == nil` under `geoDBMu` at the moment of publication and
  closes only a reader it opened and did not publish (`deferred.go`). That is
  the GEO-1 hazard genuinely avoided, not merely asserted, and it is why this
  round could leave the load path's lifetime alone.
- **Metadata is off the mapping.** `readerBuildTime` reads `r.Metadata()`, which
  geoip2/maxminddb decode into a plain struct at open time. The guard wall grants
  it an exemption; `TestReaderBuildTime_TouchesNoMappingAfterDamage` proves it by
  reading the build time back after the file is truncated to nothing, so a
  future release that decoded metadata lazily would fail a test rather than
  quietly make the comment wrong.
- **`storeguard.ContainFault` is genuinely store-agnostic.** It takes a path
  root and matches `path == root || HasPrefix(path, root+"/")`, so a single file
  works as its own root — no change to CHAOS-74's engine was needed for a reader
  that is one file rather than a directory.
- **The bounded warm pool and the bounded tracker pool already exist**
  (`spawnGeoWarm`, `geoTrackSem`, CHAOS-60/64), so the degradation cannot turn
  into a goroutine storm while every read is being refused.

---

## 10. Residual risk

1. **Containment is per-goroutine and Linux-only.**
   `debug.SetPanicOnFault` is per-goroutine state, so only goroutines that pass
   through this choke point are protected. Nothing else in this process reads
   this mapping today — the reader never escapes the engine, and the guard wall
   fails the build if a second read appears — but that is an argument from code,
   not a mechanism. Off Linux `ContainFault` re-panics by design
   (`storeguard.FaultContainmentSupported`), which is no worse than before.
2. **The latch is in-memory and per-process.** Nothing aggregates
   `culvert_geoip_degraded` across a cluster, so an operator cannot see from one
   place that one node's GeoIP is behaving differently from its peers. Same
   residual CHAOS-149 R5 recorded for the history store.
3. **No fault marker, so a restart re-enters the damaged file.** Deliberate
   (§7): the alternative is moving an operator's licensed database aside. The
   consequence is that a restart on a still-damaged volume re-latches rather
   than refusing to open — visibly, once, which is the intended trade.
4. **The readiness row simply disappears.** `geoip` is an advisory `/ready` row
   ("present only when loaded; never fails"), and a degraded engine reports not
   loaded, so the row vanishes — indistinguishable from a node that never
   configured GeoIP. Adding a failing row was considered and deferred: the row
   is rule-blind, so on a node with a database and no country rules nothing is
   impaired, and a `fail` row would contradict the advisory class's own
   definition in `readiness_classes.go`. Classifying it `degraded` (so
   `/ready?strict=1` ejects the node) is the real question and belongs to a round
   that can weigh it against every other advisory row. The rule-aware signal is
   on Diagnostics; the unconditional one is on `/metrics`.
5. **The legacy Security panel renders the latch as "Failed to load".** The
   panel's status text is derived from `enabled` and `lastError`
   (`static/index.html:11546`), and the red error line beneath it carries the
   full cause, so no information is missing — but the two-word summary is
   imprecise for a database that loaded fine and then lost its volume.
   Distinguishing them in the GUI needs a new `/api/geoip` field, the OpenAPI
   schema change and the drift-gated type regeneration that goes with it; the
   same judgement CHAOS-149 R7 made about adding a field to a polled API
   response applies, and it is recorded rather than smuggled in.
6. **`LoadError`'s meaning is widened.** It documented "the most recent failed
   load"; it now also carries "the loaded database is no longer usable". Every
   consumer already treated it as the second (the schema's own description says
   "destCountry policy rules do not match while this is set"), and the
   alternative was a parallel field plus a GUI that reported a plain "Disabled"
   for a damaged volume. The Go docstring now states both causes and why they
   are told apart on the Diagnostics row; the OpenAPI `lastError` description
   still describes only the load cause, and is left to a round that touches the
   schema (its existing sentence — "destCountry policy rules do not match while
   this is set" — remains true of both).
7. **The crash-loop shape is argued from the code, not measured.** §1.3 claims a
   database whose size is intact but whose pages cannot be supplied opens
   cleanly and faults on first lookup. Producing that in a test needs a device
   that returns EIO (a loop device over a damaged image, or `dm-flakey`), which
   this round did not build; the truncation shape, which it did build, fails the
   open instead.
8. **The finalizer correction (150b) is from the dependency's source, not from a
   measurement.** `runtime.SetFinalizer(reader, (*Reader).Close)` in
   `reader_mmap.go` is a directly citable fact; proving the munmap by reading
   through a collected reader's buffer would need `unsafe` and a deliberate
   use-after-free, which is not worth building to correct a comment.
9. **The sibling walls still have the blind spot CHAOS-149 R9 recorded.**
   `internal/catdb/guard_wall_test.go` scans methods only. This package's wall
   scans every function declaration, because its state is package-level, so the
   shape to transplant now exists in two places; the transplant itself is still
   not done.

---

## 11. Tests

In `internal/geoip` (`//go:build linux`, `fault_chaos150_test.go`):

- `TestLookupByIP_VolumeDamageAfterHealthyOpenIsContained` — the headline gate.
  It reproduces the measured SIGBUS sequence and cannot pass in a process that
  died, then checks every surface the latch has to reach.
- `TestDegradedEngine_RefusesEveryPathWithoutReEnteringTheReader` — twenty
  rounds across `LookupByIP`, `LookupCachedByIP`, `Enabled`, `BuildTime` and
  `LoadError` after the latch; the fault count must not move.
- `TestRead_OrdinaryPanicIsNotSwallowed` — negative control: a nil dereference
  is re-panicked and does not latch the engine.
- `TestLookupByIP_UnmatchedAddressIsNotAFault` — negative control: the common
  outcome (an address with no record) is not damage, and a record the database
  does carry still resolves afterwards.
- `TestOpenContained_DamagedFileIsALoadFailureNotALatch` — the load half: a
  pre-damaged file stays an ordinary load error, leaves the engine unlatched,
  still arms the deferred retry, and the retry serves the replacement.
- `TestResetForTest_ClearsTheLatch` — test-isolation gate. The latch is
  process-global; a fault gate that left it set would silently disable the engine
  for every later test in the binary, which is a false pass, not a failure.
- `TestReaderBuildTime_TouchesNoMappingAfterDamage` — pins the guard wall's one
  exemption behaviourally.

In `internal/geoip` (all platforms, `guard_wall_test.go`):

- `TestNoUnguardedMappingRead` — the structural gate. It parses every non-test
  source and fails the build if any call that reads the mapping sits outside a
  containment closure, or sits in a function not on `mappingReadOwners` (an
  allowlist with reasons, not a count). It scans every function declaration, not
  just methods, which is the blind spot CHAOS-149 R9 recorded in the sibling
  walls.

In package `main` (`geoip_memory_fault_chaos150_test.go`):

- `TestCheckGeoDatabaseForRules_DegradedNamesTheVolumeAndRefusesTheRetryPromise`
  — the degraded Diagnostics branch, including the negative assertion that it
  does **not** inherit the failed-load branch's "every two minutes" promise.
- `TestCheckGeoDatabaseForRules_DegradedWithoutCountryRulesStaysSilent` — the
  row's own contract: no silenced rules, no row.
- `TestMetrics_GeoSeriesSurviveTheDegradation` — the regression this change
  nearly introduced: every `culvert_geo_*` series plus the two new ones must be
  present while the plane is degraded.
- `TestMetrics_GeoSeriesAbsentOnANodeWithoutGeoIP` — the other half: a node with
  no database emits none of them, because a flat 0 there is indistinguishable
  from enforcement that has stopped.

**Mutation discipline.** Five mutations, each caught by exactly the gate meant
for it:

| Mutation | Caught by |
|---|---|
| `noteMemFault` never latches; `read` never refuses | `TestDegradedEngine_RefusesEveryPathWithoutReEnteringTheReader` |
| `Enabled()` ignores the latch | `TestLookupByIP_VolumeDamageAfterHealthyOpenIsContained` |
| `/metrics` geo block gated on `Enabled()` only | `TestMetrics_GeoSeriesSurviveTheDegradation` (all three series) |
| Diagnostics degraded branch removed | `TestCheckGeoDatabaseForRules_DegradedNamesTheVolumeAndRefusesTheRetryPromise` |
| `db.Country` hoisted out of the containment closure | `TestNoUnguardedMappingRead` (both the unguarded-read error and the stale-owner error) |

---

## 12. Verification

Run at the branch head, on the `go.mod` toolchain (`go1.27.5`):

- `go build ./...` — clean.
- `go vet ./internal/geoip/... .` — clean.
- `go test ./internal/geoip/... -count=1` — pass. The fault gates were also run
  with `-v`, which is the only way to see that the process survived them.
- `go test ./internal/... -count=1` — pass, 139 packages.
- `go test . -count=1` — pass (`ok 500.459s`); the root package carries the
  metrics and diagnostics gates.
- `go run ./cmd/contractcheck impact -base origin/main` — "No contract code
  paths are touched by this change."
- `python3 docs/agent-context/check.py` — exit 0 (run for the register edit).
- **Lint, the gate's own command.** `golangci-lint` v2.15.0 — the version
  [pr-fast-gate.yml](../../.github/workflows/pr-fast-gate.yml) installs — built
  with the `go.mod` toolchain (`GOTOOLCHAIN=go1.27.5 go install …@v2.15.0`), not
  the container's. `run --timeout=20m --new-from-rev origin/main`: one finding
  on the first pass (`gocritic unnamedResult` on the guard wall's
  `packageFiles`), fixed, **second pass 0 issues**.
- **Lint, the full-tree comparison the conventions require**, because `cyclop`,
  `funlen` and `gocognit` attribute to a function's DECLARATION line and
  `--new-from-rev` therefore cannot see a function this change made more
  complex. `run --enable-only cyclop,funlen,gocognit,nestif ./internal/geoip/... .`
  at head and at `origin/main` in a separate worktree: **54 issues on both
  sides, the same functions in the same files**, and none of them in
  `internal/geoip`. No function crossed a threshold.

  One honest detail from that comparison: `handleMetrics`'s cognitive
  complexity went from **51 to 54** against a threshold of 30. It is a
  pre-existing finding on both sides — the function is ~1,240 lines of mostly
  straight-line `Fprintf`, which is why it is over on `gocognit` and under on
  `cyclop` — and this change added one gate condition and one gauge conversion
  to it. Extracting the geo block into its own writer would be the right
  cleanup; it would not take the function under the threshold, it would move
  lines in a file the open chaos branches also touch, and it is not this round's
  subject, so it is recorded here rather than bundled.

## 13. An operational finding about this process, not about the product

The backlog the last two rounds recorded has grown again: `CHAOS-143` through
`149` are seven open, unmerged chaos branches, up from six on 2026-12-21 and ten
on 2026-12-08 (of which `137` has since merged). The documented claim procedure
— "check the highest id on `origin/main`" — would have produced 138 and collided
with all seven, so the open-PR sweep remains the load-bearing half of the rule.

This round is also the third consumer of CHAOS-74's containment engine, and the
deferral chain is worth naming: CHAOS-74 (2026-08-17) built the guard, fixed one
of three mmap readers and recorded the other two; CHAOS-149 (2026-12-21) fixed
the second and re-recorded the third; this round fixes the third. Each deferral
was individually reasonable and the class stayed open for four months. The
register's "handed forward" entries are load-bearing, and they worked — but only
because a later round read them.

This change is confined to `internal/geoip`, `geoip.go`,
`geoip_database_health.go`, `metrics.go`, the GeoIP operator doc and the
register. None of the seven open chaos branches touch those files, so a textual
conflict is unlikely. It is cut from `origin/main` and carries no unmerged
branch's behaviour, per the root guide's rule.
