# Chaos engineering review — 2026-12-08

Reviewer: Culvert Chaos Engineer (automated round). Base revision `5948f75`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-137**, in a committed placeholder row as commit one
(`7392305`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-126` was the
highest id anywhere on `origin/main` at `5948f75`, but ten chaos ids are held
by **open, unmerged** pull requests — see §12, which treats that as an
operational finding in its own right — so the highest claimed anywhere is 136
and this round took 137.

Scope: **the YARA engine's in-flight gauge considered as a fail-closed capacity
cap**, and what an ordinary administrative rule edit does to it. The round was
handed to us explicitly: CHAOS-136 §8 swept this, reproduced it, recorded it
unfixed as a different *mechanism* — a reset racing a decrement, versus a
missing counter — and called it "the highest-value handover from this round".

---

## 1. Executive summary

**CHAOS-137 (HIGH for the loosened cap, MED for the gauge) — a rule reload
wrote a counter it does not own, and that counter is the only thing standing
between an operator's concurrency cap and unbounded abandoned regex work.**

`RuleSet.LoadDir` ended with a blind `yaraInflight.Store(0)`
(`internal/yara/yara.go:128` at base), commented *"Reset in-flight counter so
stale timeouts from previous rules don't suppress matching after a reload
(P8)"*. The gauge it resets is not a high-water mark. It is the live count of
booked charges: `charge()` does `Add(1)` before a match is handed to the worker
and `releaseCharge()` does `Add(-1)` when the result arrives, exactly once each,
CAS-guarded (`internal/yara/regexrunner.go:131-140`). An abandoned worker — one
still wedged inside a match that blew its budget — **inherits** its charge and
releases it on the way out, from a deferred `releaseCharge` in `run()`.

So the store races the releases it is pre-empting, and three things follow:

1. **The gauge goes negative and stays there.** A reload landing between a
   charge and its release leaves the counter short by the number of outstanding
   charges, and nothing re-zeroes it until the *next* reload.
2. **A negative gauge is headroom past the cap.** `yaraSaturationCheck` decides
   with `inflight < limit` (`internal/yara/yara.go:678` at base) and this gauge
   is that cap's only backstop. At `-3`, the engine admits three more
   concurrent abandoned matches than the operator configured — a **fail-closed
   security control silently loosened by an unrelated administrative action**.
   `yaraDegradedCheck`'s 80 %-of-cap warning is delayed by the same margin.
3. **At the instant of the reload it also discards live load.** The charges it
   set out to forgive as "stale" were not stale. A charge exists only while a
   match is still running, so what the reset actually erased was the population
   of abandoned workers still burning CPU on the *old* rules — precisely what
   the cap exists to bound.

**The exposure is not a corner case.** Every admin `WriteRule` and `DeleteRule`
ends in its own `LoadDir` (`ui_security.go:1042`, serialized with the rule CRUD
per 2E-A-2 §3), so editing a single rule was enough to corrupt the gauge if any
match happened to be in flight. On a busy gateway with a ReDoS-shaped pattern
loaded, "in flight" is the normal state.

Measured on this tree, before the fix, through the real production path
(`scanCtx.matchRegex` → `charge` → timer fires → `abandon`), with three
abandoned workers outstanding:

| probe | observed |
|---|---|
| 3 abandoned matches, gauge read before the reload | **3** (correct) |
| the same three, immediately after `LoadDir` | **0** — the three live workers are gone from the books |
| after those three matches finally returned | **−3**, settled, and persistent until the next reload |
| idle reload, nothing in flight | 0 → 0 (the case the reset was written for, and it needed no reset) |
| 3 matches run to completion, then a reload | 0 → 0 (charges already given back) |

**The asymmetry the design missed** is one sentence long, and the sibling engine
is the control. `internal/scanner` keeps the same counter for the same purpose
and zeroes it in exactly one place: `resetInflightForTest`
(`internal/scanner/inflight.go:250`). Its cap is a **channel semaphore**
(`g.ch`) with the counter beside it as a *gauge*, so corrupting the gauge there
could not widen the bound. YARA's counter is **gauge and bound at once**. That
is the whole reason the identical statement is an innocuous test helper on one
engine and a security defect on the other — and it is why this round added a
structural backstop rather than only deleting a line.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | Admin edits one rule while a match is in flight | gauge short by the outstanding charges, then negative, **silently** | gauge untouched by the reload; still exactly the live charge count |
| F2 | Admin reloads rules with N abandoned ReDoS workers | those N vanish from the cap's books; the cap is effectively N wider, **and** then N narrower-than-zero | the N stay counted until their matches return, which is what the cap is for |
| F3 | Reload with nothing in flight | 0 (correct, by luck) | 0 (correct, by construction) |
| F4 | Reload after matches completed normally | 0 (charges already released) | unchanged |
| F5 | Concurrent reload + a completing match (the race) | outcome depended on which landed first: 0, or negative | deterministic — the reload is not a participant |
| F6 | Gauge negative for any reason, capacity decision | `inflight < limit` passes with extra headroom | clamped to 0 at the decision and the correction is **counted** |
| F7 | Gauge negative, operator reads the panel | shows a negative "in flight" | still shows the raw value, with `yara_inflight_underflows` beside it to explain it |
| F8 | Honest gauge at the cap, `fail_closed` | refuses (correct) | unchanged — pinned by a regression control |
| F9 | Honest gauge at the cap, `fail_open_with_alert` | allows + alerts (correct) | unchanged — pinned |
| F10 | Honest gauge one below the cap | admits (correct) | unchanged — pinned, because over-tightening blocks clean traffic |
| F11 | Startup `LoadDir` (`scanning_startup.go:81`) | reset was a no-op (gauge already 0) | unchanged |
| F12 | A future writer sets the gauge without owning a charge | silently widens the cap | cap unaffected; the write is reported |

---

## 3. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 137-1 | A rule reload leaves the in-flight gauge negative, loosening the fail-closed saturation cap by that margin | **HIGH** | **HIGH** — every rule edit reloads; any in-flight match triggers it | the node's whole scan path: concurrency past the operator's cap, indefinitely | **none** — no counter, no log, no alert; visible only as a negative number on a panel nobody correlates |
| 137-2 | The same reload discards live abandoned workers from the cap's accounting | MED | HIGH (same trigger) | CPU: the uninterruptible matches the cap is sized against stop being counted | none |
| 137-3 | `yaraDegradedCheck`'s 80 % lead warning is delayed by the same margin | LOW | HIGH (same trigger) | the operator loses lead time before refusals start | none |
| 137-4 | The cap has no structural backstop (counter is gauge *and* bound) | MED | — (latent) | any future mis-write of the counter becomes a security defect | none |

Severity rationale: 137-1 is rated HIGH rather than MED because the control it
loosens is a **security** control chosen by the operator, the trigger is an
ordinary administrative action rather than a fault, and the loosening is
**permanent** until the next reload — not a one-interval cost. It is not
CRITICAL because the magnitude is bounded by the number of charges outstanding
at the reload (small in practice) and because no content bypasses *scanning*:
what it buys is concurrency, which costs CPU and delays saturation refusals.

---

## 4. Recovery assessment

- **Automatic recovery: none, before the fix.** The gauge is reset only by
  another `LoadDir`, so a negative value persisted for the life of the process
  unless the operator happened to reload again — which could as easily make it
  *more* negative.
- **Manual recovery: a rule reload, or a restart.** Both are blind: the operator
  had no signal telling them to do either.
- **After the fix, the counter is self-healing by construction.** Every charge
  is given back exactly once, and Go's `regexp` is RE2 and always terminates, so
  "eventually" is bounded: the gauge returns to zero on its own once the
  abandoned matches finish. That is why removing the reset is sound rather than
  merely safer, and it is what `TestCHAOS137_CompletedMatchesSurviveAReloadAtZero`
  pins.

---

## 5. Operational impact

Before: an operator who configured `yara_max_inflight` did not get it. They got
it plus however many charges their last rule edit happened to erase, with no
way to know. The scan-status surface reported `yara_inflight` faithfully, which
means it reported a negative number — the one state that makes an operator
distrust the whole panel instead of the one field that is wrong.

After: the gauge is honest, and `yara_inflight_underflows` is on the
scan-status surface and the Security panel, **critical at one**. That threshold
is deliberate and different from its neighbours: `yara_match_panics` warns at 1
and goes critical at 10 because panics are events, whereas an underflow
correction is an **invariant violation** — the right number is zero and any
other number means the cap's backstop has been written by something that owns
no charge.

Customer impact of the fix itself: none on the happy path. The removed reset
only ever subtracted from the books, so nothing that was admitted before is
refused now at the same real load; the cap simply means what it says. F10 is the
gate that keeps this honest.

---

## 6. Security impact

The defect is a **fail-closed control loosened by a side effect**, which is the
shape the register treats most seriously: not a missing check, but a check whose
input was quietly corrupted by code that had no business writing it. Two
properties make it worse than its magnitude suggests:

- The widening is **invisible**. Every other fail-closed refusal in this engine
  leaves a counter (`yara_saturation_skips`) or a rate-limited log line. A cap
  that fails to refuse leaves nothing at all.
- The trigger is **privileged but routine**. An admin editing a YARA rule is
  doing the most ordinary thing in this subsystem, and the register's own
  posture rule — "prefer fail closed" — was being undone by it.

No credential, no content and no persisted state is involved, and nothing
bypasses scanning: the cost is concurrency past a chosen bound, i.e. CPU
starvation risk on a gateway already in the degraded regime that produced the
abandoned workers.

---

## 7. Data integrity impact

None. The counter is process-local and derived; nothing is persisted, and no
wire or on-disk format changes. The new status field is additive.

---

## 8. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| `yara_inflight` (status + GUI) | could read negative, unexplained | unchanged semantics, now cannot go negative in practice; still reports the **raw** value |
| `yara_inflight_underflows` | did not exist | new; counts capacity decisions that had to correct a negative gauge; on the status map and the Security panel, critical at 1 |
| `yara_saturation_skips` | counted refusals, which the defect *suppressed* | unchanged, but now trustworthy — a refusal not happening is no longer silent, because the cause is counted |
| degraded alert / log | unaffected | unaffected |

Deliberately **not** added: an alert for an underflow. It would be an alert for
a condition that cannot occur unless Culvert has a bug, and the counter plus the
critical-coloured tile already carry it. That choice is restated in §10 as a
residual rather than left implicit.

---

## 9. What this round verified already handles failure correctly

- **The charge accounting itself is exact**, and that is why deleting the reset
  is safe rather than merely tidier. `releaseCharge`'s CAS makes the release
  happen exactly once whichever side gets there first; the parent releases on a
  normal result; `run()`'s deferred `releaseCharge` releases for an abandoned
  worker; `close()` on an idle worker finds nothing charged and is a no-op; a
  contained match panic still publishes a result and still exits through the
  same defer (`regexrunner.go`). There is no path that books a charge and never
  gives it back, which is the leak the reset was defending against.
- **The per-string budget, the fail-closed timeout posture and the
  scan-continues-after-a-timeout property** are unchanged by this round and were
  re-verified by the package's existing gates (`regexrunner_test.go`), which
  pass shuffled and under `-race`.
- **`internal/scanner`'s cap is structurally stronger** and needs no change: its
  bound is a semaphore, its counter is only a gauge, and the counter is reset
  only in a test helper.
- **Startup is not affected.** `scanning_startup.go:81` loads rules before any
  scanning, where the gauge is 0 and the reset was a no-op either way.

---

## 10. Residual risk

1. **The clamp is a backstop, not a bound.** `inflightForDecision` prevents a
   negative gauge from *widening* the cap, but a gauge that drifts *upward*
   (a charge booked and never released) would still narrow it toward a
   permanent fail-closed refusal. That direction is what the deleted reset was
   nominally defending against, and §9 is the argument that it cannot happen —
   an argument from code, now with gates behind it, not a mechanism. YARA's cap
   still has no semaphore the way `internal/scanner`'s does; giving it one is
   the structural fix and is a larger change than this round's scope.
2. **No alert on an underflow.** Deliberate (§8), but it means the signal
   depends on someone reading a panel or scraping the field.
3. **`yara_inflight_underflows` is monotonic.** It carries no recency, so one
   correction long ago and a hundred in the last minute read identically — the
   same shape the register has flagged repeatedly (WK-5, CHAOS-59, CHAOS-123,
   CHAOS-124, CHAOS-126 R4). Recorded, not fixed here.
4. **`Inflight()` still reports the raw value.** That is the right call — the
   operator surface must not launder a counter that has gone wrong — but it
   means a hypothetical future bug would still put a negative number on the
   panel. The underflow tile is what makes it legible rather than alarming.
5. **The gauge is still per-process.** Nothing aggregates it across a cluster,
   so an operator cannot see that one node's cap is behaving differently from
   its peers.
6. **CHAOS-136's other residuals are untouched** and remain open: the
   engine-wide rather than per-rule attribution of the timeout counter, the
   absence of a per-request record of a YARA fail-open (residual 3 there, and
   arguably still the most security-relevant gap in this domain), the latch
   behaviour of the degraded tiles, and the alert `Detail` not naming the
   posture. This round deliberately took only the handover.

---

## 11. Tests

Seven gates in `internal/yara/yara_inflight_reload_chaos137_test.go`:

| Gate | Property |
|---|---|
| `ReloadDuringAbandonedMatchKeepsTheGaugeHonest` | **the reproduction.** Three real abandoned workers, a real `LoadDir` between their charges and their releases; the gauge must read 3 after the reload and settle at exactly 0, never negative |
| `NegativeGaugeLoosensTheFailClosedCap` | the consequence as an executable claim: the gate is computed from the gauge alone, so below zero is extra headroom. A **control** — it passes on the unfixed tree too, and exists to document what the corruption bought |
| `OrdinaryReloadLeavesTheGaugeAtZero` | **negative control**: the common case is unchanged, so removing the reset cannot be mistaken for having loosened something |
| `CompletedMatchesSurviveAReloadAtZero` | the state the reset was written for is reached without it |
| `CapacityDecisionNeverReadsANegativeGauge` | the backstop clamps, and **counts** the correction |
| `InflightReportsTheRawGauge` | the operator surface is not laundered by the clamp |
| `SaturationStillRefusesAtTheCap` | **regression control**: an honest gauge at the cap still refuses under both postures, and one below the cap still admits |

The reproduction is deterministic rather than racy, which matters because
CHAOS-136 recorded its own attempt as timing-dependent (*"an earlier attempt
with a shorter match did not reproduce it"*). It uses the existing
`yaraMatchFn` seam to hold a match mid-flight, and keeps the `*regexRunner`
pointers so the releases are observed via `waitReleased` rather than by polling
a shared counter for a value that is legitimately transient. An earlier draft
waited for the counter to reach 0 and **passed on the unfixed tree** by
observing the transient 0 on the way to −3; that draft is the reason
`settleInflight` waits for the gauge to stop moving instead of waiting for a
value.

The gates assert absolute values, so each pins the gauge to a known base and
restores the previous value on cleanup: several long-standing tests in this
package drive `yaraInflight` with `Store()` to simulate saturation and
`-shuffle` can place them anywhere.

**Mutation testing.** Three mutations, each applied to the fixed tree and
reverted, each caught by exactly one gate and nothing else:

| mutation | caught by |
|---|---|
| re-add `yaraInflight.Store(0)` to `LoadDir` | `ReloadDuringAbandonedMatchKeepsTheGaugeHonest` (both assertions: `0, want 3` and `settled at -3, want 0`) |
| drop the clamp from `inflightForDecision` | `CapacityDecisionNeverReadsANegativeGauge` |
| make `Inflight()` return the clamped value | `InflightReportsTheRawGauge` |

**Checks run** (commands and results in §13).

---

## 12. An operational finding about this process, not about the product

Ten consecutive chaos rounds are open and merged into nothing: `CHAOS-127`
(#2075 and #2015), `128` (#2119), `129` (#2125), `130` (#2133), `131` (#2155),
`132` (#2175), `133` (#2226), `134` (#2261), `135` (#2271), `136` (#2281). This
round is the eleventh.

It is recorded here rather than acted on, because acting on it is not this
round's authority. But it has three consequences a reader of this file should
know:

1. **The register on `origin/main` is stale by ten rounds.** Anyone following
   the documented procedure — "check the highest id on `origin/main`" — would
   claim 127 and collide with four open branches. The 2026-09-25 amendment
   exists precisely to prevent working-tree-based claims, and it is no longer
   sufficient on its own; the open-PR sweep is now the load-bearing half.
2. **Fixes are not reaching customers.** Each of those rounds found a real
   defect and shipped a fix that is sitting in a branch. The product has the
   defects; the branches have the fixes.
3. **This round's own change will conflict.** CHAOS-136 (#2281) touches
   `internal/yara/yara.go`, `security_scan.go` and `static/index.html` — the
   same three files, for the sibling counter on the same engine. The conflict is
   textual rather than semantic (its counter is the timeout cause; this one is
   the in-flight gauge) and whichever merges second will need a trivial rebase.
   This branch is cut from `origin/main` and does not carry CHAOS-136's
   behaviour, per the root guide's rule against mixing an unmerged branch's
   behaviour into main.

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test ./internal/yara/ -run CHAOS137 -count=1 -v` | 7/7 pass; all 7 fail as designed under the matching mutation |
| Owner package | `go test ./internal/yara/ -count=1 -shuffle=on` (×4) | pass |
| Owner package, race | `go test ./internal/yara/ -count=1 -race` | pass |
| Root, YARA-adjacent | `go test . -count=1 -run 'YARA\|Yara\|Chaos25\|Sec2EA2\|Tier3\|SecurityScan\|Scan_'` | pass |
| **Whole root package** | `go test . -count=1` | **pass** (460 s) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** |
| GUI parity | `go test . -count=1 -run 'GUIParity\|Parity\|StaticIndex'` | pass |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | "No contract code paths are touched by this change." |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=10m --new-from-rev origin/main` (v2.15.0, built with the `go.mod` toolchain `go1.27.4`) | 0 issues |
| Lint, full tree vs base | `golangci-lint run --timeout=20m .` and `./internal/yara/...`, measured on this tree and on `origin/main` | **identical** totals; the single `internal/yara` finding (`gocognit` 31 on `parseYARARule`) is present on the base and untouched by this change |

The full-tree comparison is run as well as `--new-from-rev` because `cyclop`,
`funlen` and `gocognit` attribute to a function's declaration line, so
`--new-from-rev` cannot see a function this change made more complex — relevant
here, since the change adds a long explanatory comment inside `LoadDir`.

Not run: the hosted CI aggregate, CodeQL, and the Docker/e2e suites. A passing
local check is not a passing merge gate.
