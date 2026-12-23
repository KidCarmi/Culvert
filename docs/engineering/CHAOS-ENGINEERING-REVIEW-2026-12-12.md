# Chaos engineering review — 2026-12-12

Reviewer: Culvert Chaos Engineer (automated round). Base revision `f08d88e`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-141**, in a committed placeholder row as commit one
(`61a9c7d`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id anywhere on `origin/main` at `f08d88e` — which now carries it — and `138`
(#2292), `139` (#2297) and `140` (#2304) are held by open, unmerged pull
requests, so the highest claimed anywhere is 140 and this round took 141.

Scope: **the clock a DESTRUCTIVE eviction is allowed to believe.** The round was
handed to us explicitly. CHAOS-139 §11.1 verified this at source, reported it
unfixed, and wrote: *"This is the right target for the next round"*, recording
it as the same **class** as CHAOS-139 — an unprovable or mis-measured input
resolved in the permissive direction — but a different **mechanism**, so a
separate id under the one-id-per-round convention.

---

## 1. Executive summary

**CHAOS-141 (CRITICAL) — a wall clock the appliance cannot verify was allowed
to delete the only record that a session had been logged out, and the package
already held the doctrine that forbids it.**

`internal/session` asked one question where it has two, and answered both with
`revocationExpired(time.Now(), exp)`:

| question | may it read the wall clock? |
|---|---|
| must this revocation be **honoured** right now? | **yes, and it must.** SEC-REVEXP-1 made it `Decode`'s acceptance test transposed, so an entry is honoured for exactly as long as some cookie could still be accepted. Both sides read `time.Now()`. That contract is untouched by this round. |
| may this revocation be **forgotten** for good? | **no.** `time.Now()` is not a measurement of elapsed time. It steps. |

A **forward step** of the host clock past a revocation's expiry made every live
entry look expired, and four sites then **deleted** it:

- `sweepLocked`, over both the token and the account map
  (`internal/session/revocation_bounds.go:307,313` at base);
- the lazy evictions in `tokenRevokedLocked` and `userRevokedLocked`
  (`internal/session/session.go:356,388` at base).

**It needed nobody to do anything.** `Count()` and `UserCount()` sweep before
they answer, and they are on **every Prometheus scrape**
(`metrics.go:1229-1230`), on the cluster API (`ui_cluster.go:486,492`) and on the
revocation health plane (`session_revocation_health.go:569`). The lazy evictions
are on the **proxy authentication hot path**, reached by every authenticated
request through `Decode` → `StatusFor` (`session.go:333`).

**And the loss did not stay in memory.** `exportPersisted` rewrites the on-disk
file from the swept view (`session.go:524-527`), and the data-plane sync round
(`controlplane_client.go:1099`) plus the Control Plane aggregator's
`UpdateLocal` (`controlplane_server.go:460`) **replace** this node's published
contribution with it. One scrape during the excursion, one later logout to
trigger the save, and the entry is gone from memory, from disk and from the
fleet's merged view.

**The consequence is the resurrection.** `Decode` re-evaluates expiry per
request on the same wall clock, so when the clock is **corrected** — chrony
settling, an operator fixing a wrong year, a VM resumed onto a good host — the
cookie is inside its lifetime again while the revocation that refused it no
longer exists. A session an operator logged out, or a **deleted account's**
session, authenticates again. The account case is the worse one: nothing
re-creates that entry, because the account is already gone.

**Measured through the real surfaces** (`Count`, `UserCount`, `StatusFor`,
`Decode`, `SaveRevocations`, `LoadRevocations`, `ExportRevocations`), with a
48-hour forward step:

| probe | before | after |
|---|---|---|
| A — one metrics scrape under the step | `Count=0 UserCount=0`, both entries **gone from the maps** | `Count=1 UserCount=1`, both **held** |
| A′ — are they *honoured* during the step? | `IsRevoked=false IsUserRevoked=false` | **unchanged** — `false/false`. `Decode` refuses the cookie on the same clock, so honouring it would be the SEC-REVEXP-1 disagreement in the other direction |
| B — one authenticated request under the step | `StatusFor=false/false`, entries **destroyed** | `StatusFor=false/false`, entries **held** |
| C — the cookie, before any step | `Decode err=session: revoked` | same |
| C′ — **the same cookie, clock corrected** | **`Decode err=<nil>`** — the logged-out admin cookie authenticated | `Decode err=session: revoked` |
| D — save, then restart with a good clock | `IsRevoked=false IsUserRevoked=false`, `ExportRevocations` carried **0** entries | `true/true`, **2** entries |

`C′` is the finding in one line: `err=<nil>` is a logged-out session with
`role=admin` being admitted.

**The product's own doctrine, twice, in the same two files.**
`revocation_bounds.go:55-66` explains why the local path has no entry cap:
*"Evicting a revocation entry resurrects a revoked session — a fail-OPEN failure
of a security control, so a cap here is not free the way a cap on a cache is."*
`probePersistPath` (`session.go:946,956`) refuses to rewrite an **unreadable**
revocations file because *"a write attempt is the one action that could destroy
it."* Both reason about inputs the package already distrusts — a peer's bytes, a
faulty mount, its own entry count. Neither asked whether the **clock** driving
the destruction could be wrong. It can, and it is the only input to an eviction.

---

## 2. Failure scenarios

| # | Scenario (all from the register's SIMULATE list) | Before | After |
|---|---|---|---|
| 1 | **Clock skew / NTP step forward.** chrony `makestep` on a container host that drifted, or a first sync after a boot with a dead RTC | every revocation the step passed is deleted on the next scrape, request or sync; the file and the fleet view follow | entries unhonoured during the step (correct) and intact after it |
| 2 | **Node reboot with a fast clock, then a correction.** Host ahead, or booted before chrony stepped | same as 1, plus §10 residual 1 for the boot-load half | the running-process half is closed; the boot half is recorded, not closed |
| 3 | **VM resume / live migration onto a host with a bad TSC** | same as 1 | closed |
| 4 | **Clock rollback / NTP step backward** | safe already: the wall clock keeps honouring, retention is the safe direction | **unchanged**, and now pinned by a gate — the monotonic reading alone would have called a live entry dead, and the conjunction stops it |
| 5 | **Host suspend/resume.** `CLOCK_MONOTONIC` excludes suspended time, so it lags the wall clock | n/a | entries retained **longer** than strictly needed — the safe direction, bounded by §10 residual 3 |
| 6 | **Prometheus scraping an appliance during a clock excursion** | an unauthenticated read-only endpoint destroys security state | the scrape is read-only again, in effect as well as in intent |
| 7 | **Operator deletes an account during a clock excursion** | `RevokeUser` writes `now.Add(TTL())` on the stepped clock, so the entry is created correctly; the next scrape deletes it | created and retained |

---

## 3. Risk matrix

| Dimension | Before | After |
|---|---|---|
| **Security** | **CRITICAL.** A logged-out session, or a deleted account's session, authenticates again after a clock excursion. Measured through the real `Decode`, with `role=admin` | the revocation outlives the excursion |
| **Data integrity** | **HIGH.** The destruction is durable: the revocations file is rewritten from the swept view and the CP aggregator replaces this node's contribution. There is no second copy to recover from on a standalone node | no durable loss |
| **Availability** | none before; none after. The fix can only ever RETAIN an entry, never refuse one, and the local MAC-verified revocation path is uncapped by design | unchanged |
| **Operational** | **HIGH.** Silent. No counter, no row, no alert — see §8 | the entry-count surfaces not dropping is the trace; §8 and §10 residual 2 state what is and is not reported |
| **Blast radius** | fleet-wide through the aggregator; permanent on a standalone node | contained |

---

## 4. Recovery assessment

**Before.** None, automatic or manual. The entry is deleted from memory, the
next save rewrites the file without it, and the node publishes the swept view to
the Control Plane, which replaces this node's contribution. A peer with a
correct clock still holding the entry would re-offer it on the next gossip
round, but `mergeUntrusted` declines it while *this* node's clock is still
stepped (`session.go:583` — correctly: an entry `Decode` will not honour
protects nothing), so repair cannot happen during the window, and after the
correction only a peer that never swept it can supply it. A standalone
deployment has no peer at all. The operator's only remedy is to notice and
revoke again — and for a **deleted account** there is nothing left to revoke,
because the account is gone.

**After.** Deterministic and automatic: the entry is never destroyed, so the
clock correction *is* the recovery. Nothing to run, nothing to notice.

---

## 5. The fix

`internal/session/revocation_forget.go` (new) adds the second clock and one
predicate:

```go
var revocationClockBase = time.Now()

var revocationMonotonicWall = func(now time.Time) time.Time {
	return revocationClockBase.Add(now.Sub(revocationClockBase))
}

func revocationForgettable(now, exp time.Time) bool {
	return revocationExpired(now, exp) && revocationExpired(revocationMonotonicWall(now), exp)
}
```

`now.Sub(revocationClockBase)` subtracts the **monotonic** readings both values
carry, so it is elapsed time and not a difference of wall clocks; adding it back
to the start wall reading gives *what the wall clock would read had it never
been stepped since this process started*. The four eviction sites now test
`revocationForgettable`; every honour and admission site keeps
`revocationExpired`, unchanged.

**Why a conjunction and not a replacement.** `forgettable ⇒ expired` is what
makes this safe to substitute at an eviction site: the fix can only RETAIN an
entry the old code dropped, never drop one it kept. It is asserted as its own
clause in the oracle gate, over every combination of the two readings.

**Why not a tolerance window.** A skew constant has to be guessed, and the
guess is wrong for the clock error that matters: a host with a dead RTC is not
an hour out, it is years. The monotonic reading needs no margin because it is
not an estimate of the error — it is a measurement the error cannot reach.

**Why the base is captured at package init** and not lazily on first use: a lazy
capture is taken *after* a boot-time step, which is exactly the reading it must
predate.

**Cost on the hot path.** One comparison on a value with no lock, no syscall and
no allocation, inside a branch that was already taken only for an expired entry.
`Decode` → `StatusFor` pays it only when it has already decided to refuse.

---

## 6. Security impact

The change strengthens the posture in one direction only. It cannot:

- **resurrect a session** — it never makes `IsRevoked`/`IsUserRevoked`/`Decode`
  answer differently. A′ and B above are that measurement, and the oracle gate
  pins `revocationExpired` cell by cell;
- **refuse a legitimate logout** — `RevokeVerified` is untouched, and the local
  MAC-verified path remains uncapped (`revocation_bounds.go`), so a real session
  is always revocable;
- **change a wire or on-disk format** — `RevocationEntry` is byte-identical, so
  upgrade, downgrade, backup/restore and mixed-version gossip are unaffected. A
  node on the old build simply keeps the old eviction behaviour.

**Product contract.** `go run ./cmd/contractcheck impact -base origin/main`
reports **AUTH-004** (*"Logging out revokes the presented session so it no
longer authenticates"*, authority: session revocation in `internal/session` and
its callers; forbidden transition: *"a logged-out session remaining valid"*).
The invariant is **not changed** — it is enforced in a case that previously
violated it — so no `amended`/`retired` record applies; adding one would claim
a contract change that did not happen. Its registered gate
`TestSECREVOKE1_GenuineLogoutStillRevokes` still stands and passes. No
management surface is added: no setting, env var, flag, config key, route or GUI
binding (`contractcheck surface` is unchanged against the base — see §13).

---

## 7. Operational impact

Nothing for an operator to configure, deploy or learn. The one visible change is
that during a clock excursion the revocation **counts** (`culvert`'s
revocation gauges, the cluster API's `local_revoked`/`local_user_revoked`, the
health report's totals) no longer collapse to zero; they hold entries the wall
clock calls expired. That is a truthful report of the list's contents and, as
§8 records, the only signal this round adds.

---

## 8. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| revocation entry counts (metrics, cluster API, health report) | **dropped to zero** during a forward step — the destruction's only trace, and it reads exactly like a quiet appliance with nothing revoked | hold steady through the excursion; a count that does not fall when the clock jumps is the trace |
| `RevokeReason` counters (`unsigned`/`malformed`/`expired`/`oversize`/`capacity`/`far_future`) | count **refusals to add**, never evictions. Silent on this entirely | unchanged — they answer a different question and must not be overloaded |
| `revocationDurabilityDoubt`'s `vanished` detector (`session_revocation_health.go:803`) | watches for a missing **file**, not for vanished **entries**. Silent | unchanged |
| clock skew / step / NTP health | **does not exist anywhere in this plane** — no metric, no row, no alert. CHAOS-139 §11.1 recorded the same absence | **still does not exist.** Deliberately out of scope: see §10 residual 2 |

Deliberately **not** added: a counter for "an eviction this guard deferred". It
would fire on every ordinary host suspend and on every legitimate sub-second
disagreement between the two readings, so it would be noise at the only time an
operator reads it, and the condition it names is now harmless by construction.
That choice is restated as a residual rather than left implicit.

---

## 9. What this round verified already handles failure correctly

- **The honour path.** SEC-REVEXP-1's single oracle is intact and is the reason
  this fix is a conjunction rather than a second dialect. `revocation_expiry.go`
  remains the one place that answers "is this in force?", and the exported
  `RevocationLiveAt` keeps the two call sites in `controlplane.go:677,693` from
  hand-rolling it — those are **read-only filters**, not evictions, and were
  correctly left alone.
- **The admission paths.** `RevokeVerified`'s `RevokeExpired` refusal
  (`revocation_bounds.go:236`), `admitUntrustedLocked`
  (`revocation_bounds.go:329`) and `mergeUntrusted`'s skip (`session.go:583`)
  all decline an entry the wall clock calls expired. That is correct and was
  **not** changed: an entry `Decode` will not honour protects nothing, and
  admitting them would spend the untrusted cap on the dead.
- **The uncapped local path.** The asymmetry in `revocation_bounds.go` — bounds
  for untrusted origins, none for the MAC-verified local logout — is why this
  fix cannot cost availability. Retaining more entries during an excursion
  presses on `MaxRevocationEntries` (65536) for *untrusted* entries only, and
  those refusals are already counted.
- **`saveMu` and the snapshot-inside-the-lock rule** (`session.go:869-900`):
  the save that lands last carries the snapshot taken last, so the fix needs no
  new ordering.
- **`probePersistPath`'s unreadable-file rule** (`session.go:946,956`): the
  package's existing refusal to let a transient fault destroy the file. This
  round is the same rule applied to the clock.
- **Clock rollback** was already safe, for the right reason (the wall clock
  keeps honouring), and is now pinned so the new monotonic reading cannot break
  it from the other side.

---

## 10. Residual risk

1. **A process that BOOTS with an already-fast clock is not covered.** There is
   no pre-step reading to compare against: `revocationMonotonicWall` and
   `time.Now()` agree at init, by construction. `LoadRevocations` →
   `mergeUntrusted` then declines the file's entries on the admission test
   (correct in itself, §9), and the next `SaveRevocations` rewrites the file
   without them. Closing it needs a reference this process does not have at
   boot — the file's own entries are the only candidate, and treating them as
   authority over the clock is a different design decision with its own failure
   modes. **This is the highest-value handover from this round** (§12).
2. **There is still no clock-skew, step or NTP detection anywhere in this
   plane** — no metric, no row, no alert, exactly as CHAOS-139 §11.1 recorded.
   This round makes one control survive a step; it does not make the step
   visible. An appliance whose clock is hours out is wrong about session
   lifetimes, audit timestamps, certificate validity and feed freshness, and
   says so nowhere.
3. **Retention during a long excursion is bounded by the cap, not by time.** A
   clock stepped forward a year, and left there, retains every entry inserted
   since the step until it is corrected or the process restarts. Bounded by
   `MaxRevocationEntries` for untrusted origins with counted refusals, and by
   real logins inside one TTL for the local path — the same bound
   `revocation_bounds.go` already argues for — but it is a bound on count, not
   on age.
4. **The production mapping's step-immunity is not provable by a unit test.**
   A mutation replacing the closure body with `return now` survives every gate
   in this file, because each gate that exercises the divergence *replaces* the
   closure, and stepping the host's clock is not something a test may do. What
   is pinned is the observable half: the base carries a monotonic reading (any
   `In`/`Local`/`UTC`/`Round`/`Truncate` on it strips that and silently
   degrades the whole guard to wall-clock arithmetic), and the mapping agrees
   with `time.Now()` on an unstepped clock. The rest rests on Go's documented
   monotonic semantics. Stated here rather than left to be discovered.
5. **The gauge is per-process.** Nothing compares one node's revocation count
   with its peers', so a single node having a clock excursion is not visible as
   a divergence from the fleet.
6. **CHAOS-139 §11.1's other handovers are untouched** and remain open: TOTP's
   persisted replay high-water mark turning a rollback into a hard MFA lockout
   with no explanatory surface; AU-65 `SessionsNotBefore` comparing two
   persisted wall-clock seconds across nodes; the CDR dual-pin grace window
   keeping a retired fingerprint pinned on a slow clock; and two log-rate gates
   latching on a backward step. This round deliberately took only the
   destructive-eviction mechanism it was handed.

---

## 11. Tests

Eight gates in `internal/session/revocation_clockstep_chaos141_test.go`.

**The fault injection.** No test can step the host's wall clock, and a step is
the whole failure mode, so the fault is injected at the one place the two clocks
meet: `revocationMonotonicWall`. Replacing it with `now - D` states exactly what
a forward step of `D` leaves behind — a wall clock `D` ahead of the time this
process has measured. Nothing else is mocked: the entries, the maps, the sweep,
the lazy evictions, `Decode`, the export and the persistence file are all the
production ones.

| Gate | Property |
|---|---|
| `AMetricsScrapeDoesNotDestroyRevocationsAfterAForwardStep` | **the reproduction**, through the real `Count()`/`UserCount()` a Prometheus scrape calls. Both halves: the entries survive, AND they are still not *honoured* |
| `AnAuthenticatedRequestDoesNotDestroyWhatItDeclinesToHonour` | the lazy evictions on the authentication hot path, through `StatusFor`, `IsRevoked`, `IsUserRevoked` |
| `AForwardStepDoesNotResurrectALoggedOutCookie` | **the consequence**, through the real `Decode`: revoked while live → swept under the step → clock corrected → still refused |
| `TheRevocationsFileSurvivesAForwardStep` | durability and the fleet: `SaveRevocations` → fresh list → `LoadRevocations`, plus the `ExportRevocations` the CP aggregator replaces a node's contribution with |
| `GenuineExpiryIsStillForgotten` | **negative control.** With the clocks in agreement an expired entry is still swept, by both the sweep and the lazy eviction — the fix must not turn an uncapped list into a leak |
| `AClockRollbackNeitherForgetsNorStopsHonouring` | **control** for the other direction: the monotonic reading alone would call a live entry dead; the conjunction stops it, and the wall clock keeps honouring |
| `HonourAndForgetAreDifferentQuestions` | **the oracle**, over all four combinations of the two readings, including the clause `forgettable ⇒ expired` |
| `TheUnsteppedClockAgreesWithItself` | the only gate on the **real, unmocked** closure: anchored correctly, and the base carries a monotonic reading |

The reproduction is deterministic rather than racy. It reaches the post-step
state by writing the maps under `r.mu` — this package's established in-package
idiom — because every admission path deliberately *refuses* an already-expired
entry and those refusals are correct, so no production path can create that
state except by the passage of time.

**Mutation testing.** Six mutations, each applied to the fixed tree and
reverted:

| mutation | caught by |
|---|---|
| `sweepLocked` back to `revocationExpired` | the scrape reproduction, the `Decode` resurrection, the file/fleet gate |
| both lazy evictions back to an unconditional `delete` | the authenticated-request gate |
| drop the conjunction (`forgettable` = `expired`) | five gates, including the oracle's forward-step cell |
| move the **honour** test onto `revocationForgettable` (the wrong direction) | the scrape and authenticated-request gates, via their "is it honoured?" halves |
| strip the base's monotonic reading (`time.Now().UTC()` / `.Round(0)`) | `TheUnsteppedClockAgreesWithItself` |
| replace the mapping body with `return now` | **nothing** — §10 residual 4 records why, and that it is runtime semantics rather than package logic |

---

## 12. Handover to the next round

**Residual 1 is the handover, and it is the other half of this defect.** A
process that boots with an already-fast clock has no reading that predates the
error, so this round's guard cannot see it; `LoadRevocations` declines the
file's live entries and the next save erases them. The shape to consider is the
one `probePersistPath` already uses for an unreadable file — do not let a save
destroy what the load declined to admit — which means the file would need to
keep entries that are not in memory. That is a change to the persistence
contract and belongs in its own reviewed round, not bolted onto this one.

**Residual 2 is the broader one:** this plane has no clock health signal at all.
CHAOS-139 recorded that absence; this round confirms it and still does not fix
it. A node whose clock is hours out is wrong about far more than revocations.

**Swept in passing, verified at source, recorded unfixed** (and *not* claimed,
per the one-id-per-round convention): `cdrRuntimeEnabled`
(`cdrstore.go:455-458`) answers `os.Stat(err) == nil && !info.IsDir()`, so every
stat error — `EACCES` after a container UID change, `EIO`/`ESTALE` on an NFS or
FUSE-backed volume, `ENOTDIR` from a bind-mount source that is a file —
collapses into *"the admin never enabled CDR."* That sentinel is the **only**
durable record of a GUI toggle: `apiCDRConfigToggle` writes no config version by
design (`cdr_ui.go:178`) and CDR is absent from `admin_settings.json`. The
consequence is worse than a lost setting, because `cdrUnavailableFailsClosed`
is `cfg.Enabled && !cfg.CDRFailOpen()` (`cdr_proxy.go:665-666`): with `Enabled`
false, an operator's `fail_mode: closed` cannot engage, so every document takes
`cdrPassSkipped("SKIPPED")` and is forwarded **unsanitized**, fail-open, on a
node configured to fail closed. There is no log line, no diagnostics row and no
alert for it. The control is three files away and already correct:
`LoadAdminSettings` separates absent from unreadable and routes the second to
`noteStateFileUnreadable` (`admin_settings.go:349-372`), which is the mechanism
this needs. This is the same *class* as CHAOS-139 and CHAOS-141 on a third
owner.

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test ./internal/session/ -run Chaos141 -count=1 -v` | 8/8 pass; each fails as designed under its matching mutation (§11) |
| Owner package | `go test ./internal/session/... -count=1 -shuffle=on` (×4) | pass |
| Owner package, race | `go test ./internal/session/... -count=1 -race` | pass |
| Root, revocation-adjacent | `go test . -count=1 -run 'Revocation\|Revoke\|Session\|Chaos68\|Chaos73\|Chaos79\|AU5\|AU6\|AU7\|SEC'` | pass |
| **Whole root package** | `go test . -count=1` | **pass** (477 s) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** |
| AUTH-004's registered gate | `go test . -count=1 -run TestSECREVOKE1_GenuineLogoutStillRevokes` | pass |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | AUTH-004 touched, invariant unchanged and enforced more completely — see §6 |
| Management surfaces | `go run ./cmd/contractcheck surface -base origin/main` | 3 problems, **identical on `origin/main`**: all three are `proxy.security.dpi_patterns` rows that cannot be validated without a frontend extract this local run does not supply. Pre-existing, untouched |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass (exit 0) |
| Lint, gate's own command | `golangci-lint run --timeout=10m --new-from-rev origin/main` (v2.15.0, installed with the `go.mod` toolchain `go1.27.4`) | **0 issues** |
| Lint, full tree on the owner | `golangci-lint run --timeout=20m ./internal/session/...` | **0 issues** — every changed function lives in this package, and a total of zero is a stronger statement than parity with the base, which cannot be lower |
| Module build | `go build ./...` | pass |

The full-package lint pass is run as well as `--new-from-rev` because `cyclop`,
`funlen` and `gocognit` attribute to a function's declaration line, so
`--new-from-rev` cannot see a function a change made more complex — relevant
here, since the change adds a branch inside two hot-path functions and a long
explanatory header.

**One correction to the record, stated rather than quietly re-run.** An earlier
pass of `go test ./internal/...` and `go test .` was launched in the background
and then raced by a `git stash` taken to measure lint against the base; the
`internal/session` failures in that run were the *base* tree being tested, not
this one. Both suites were re-run to completion on the restored tree, and the
results above are from those runs.

**Not run:** the hosted CI aggregate, CodeQL, the Docker/e2e suites, and the
frontend extract the management-surface checker wants. A passing local check is
not a passing merge gate.
