# Chaos engineering review — 2026-12-07

Reviewer: Culvert Chaos Engineer (automated round). Base revision `5948f75`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

The round was claimed and investigated on 2026-12-07 — the date this file
carries and the date of the claim commit — and its independent review round
(§7) ran into 2026-12-08. The CHAOS-125 and CHAOS-126 records note the same kind
of split; the file is named for the claim, which is what the register indexes.

Id claimed: **CHAOS-136**, in a committed placeholder row as commit one
(`4dfea71`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-126` is the highest
id anywhere on `origin/main` at `5948f75`; ids 127 through 135 are each held by
an open, unmerged PR (#2015 and #2075 both took 127, then #2119, #2125, #2133,
#2155, #2175, #2226, #2261, #2271), so 136 is the lowest id free against both.

Scope: **the second scan engine's own degradation accounting** — what an
operator can see when the YARA regex engine returns a verdict it did not derive
from the rule. This round **narrows `CHAOS-25`**, which built the per-match
panic guard and recorded, correctly, that a contained panic "yields NO verdict
about the content — the same epistemic state a timeout leaves". It gave its own
state a counter and left the state it compared itself to without one.

---

## 1. Executive summary

The YARA engine has exactly three ways to answer with something other than the
rule's own verdict, and `scanCtx.matchRegex` enumerates all three in twenty
lines: **saturation** (`internal/yara/yara.go:676`), a **contained panic**
(`internal/yara/regexrunner.go:189`), and a **timeout**
(`internal/yara/yara.go:707`).

Two of the three were counted cumulatively and published on the scan-status
surface as `yara_saturation_skips` and `yara_match_panics`
(`security_scan.go:374-375`). The third had **no counter anywhere in the
repository** — and it is the only one of the three driven by **content** rather
than by capacity or by a bug, which makes it the only one a client can aim.

Everything the timeout path did was emit one log line. That produced three
defects at once, one per column of the table below.

**CHAOS-136a (MED→HIGH for the signal) — no cumulative record.** The only
timeout signal was `yara_inflight`, and that is a **gauge**: the slot is handed
back the moment the runaway match returns (`regexrunner.go` `releaseCharge`).
An operator who opens the scan-status surface after an episode therefore reads a
healthy zero, with nothing on the surface to say that any verdict in the last
hour came from the posture instead of a rule. The **DPI engine scanning the same
response bodies has counted its own timeouts all along** —
`abandonedWorkers.Add(1)` at `internal/scanner/scanner.go:497`, published as
`dpi_abandoned_workers` — so the two regex engines in one gateway disagreed
about whether this was worth counting, and the YARA side is the one whose
timeout can repeat per string.

**CHAOS-136b (MED, security-visible) — no alert, under the posture named for
one.** `fireYARADegraded` had exactly two callers and both were the saturation
path (`yara.go:685`, `yara.go:700`). The timeout path fired nothing in any
posture. So `yara_on_timeout = fail_open_with_alert` meant *allow unscanned
content through, silently*: the one word in the setting's name that promises
visibility was the one thing it did not do. Under the **default** `fail_closed`
the same silence covers the opposite harm — legitimate traffic blocked, with no
counter and no alert to attribute it to.

**CHAOS-136c (MED, availability) — an ungated line on a sink that blocks its
producer.** `obs.Warnf` bypasses main's log-level filter by design ("internal
warnings always emit", `internal/obs/obs.go:43-45`) and reaches `logger.Print`
(`main.go:896`) over `internal/logsink`, which is documented as a shock
absorber and not a load shedder: **"A full queue therefore BLOCKS the caller"**
(`internal/logsink/logsink.go:44`). Both sibling producers in `yara.go` hold a
30 s rate gate against exactly this, and the rationale is written out beside
them — *"matchRegex runs per string definition per scanned body, so an
unbounded line here is a request-path amplifier in its own right"*
(`yara.go:613-618`). The timeout line, in the same function, had no gate.

And it applies **harder** to the timeout than to the saturation line it was
written for, because **a timeout does not abort the scan**: the wedged worker is
dropped, the next regex string starts a fresh one, and evaluation continues.

### The measurement

Driven through the production scan path (`RuleSet.Match`) with every match
overrunning its budget — one body, alerting enabled, a subscriber present:

| posture | condition | timeout log lines | alerts | counter |
|---|---|---|---|---|
| `fail_closed` | `any of them` | 1 | **0** | *(none exists)* |
| `fail_open_with_alert` | `any of them` | **10** | **0** | *(none exists)* |
| `fail_closed` | `all of them` | **10** | **0** | *(none exists)* |
| `fail_open_with_alert` | `all of them` | 1 | **0** | *(none exists)* |

and linear in the regex-string count along the amplifying diagonal: 20 strings
gave 20 lines, 50 gave 50.

The diagonal is the part worth stating as a rule, because it was not predicted
before it was measured. **A timeout's verdict can only short-circuit a
condition that agrees with it**, so the line repeats once per regex string
whenever the posture's verdict is the one that cannot. For any rule set, one of
the two postures is therefore the amplifying one — and for the `any of them`
shape that dominates the shipped `yara/sample_rules.yar` (4 of its 8
conditions), the amplifying posture is **`fail_open_with_alert`**: the posture
an operator selects *for availability* is the one that puts a blocking log line
on the request path for every regex string in the rule set, while sending none
of the alerts its name promises.

### Shipped

`yaraTimeoutResult` now charges a cumulative `yaraTimeouts` counter, reports the
line under its **own** rate gate (the file's "two failures must not share a rate
gate" rule), and fires the `yara_degraded` alert with a new bounded reason class
`timeout` under a **second, separate** gate armed only when a dispatch is
actually made — see §7.0, which records the
independent review that found the first attempt sharing one gate between the
line and the dispatch, and why that lost alerts. The counter is published as `yara_timeouts` on the scan-status map
and as a **YARA rule timeouts** tile on the Security panel, beside the match-
panics tile whose own tooltip already told operators "not a timeout — raising
the timeout will not help" while offering them no timeout to look at.

Re-measured on the same production path after the change: log lines **1 in every
row including the 50-string case**, alerts **1 per episode** carrying the bounded
class, and the counter **lossless** — 1, 10, 10, 1, 20, 50, exactly the
magnitudes the gated log no longer repeats. Posture verdicts are byte-for-byte
unchanged: `fail_closed` still blocks, `fail_open_with_alert` still allows.

---

## 2. Failure scenarios

**S1 — a rule that is too slow for real bodies (the ordinary case).** An
operator adds a rule whose regex is quadratic on large inputs. Every scanned
response over some size overruns the per-string budget.

- *Before:* with the default `fail_closed`, those responses are **blocked**.
  Customers report a broken site. The status surface shows `yara_rules` fine,
  `yara_inflight` at or near 0, `yara_match_panics` 0, `yara_saturation_skips`
  0 — nothing wrong. The only trace is log lines, unbounded, which is also the
  thing adding latency to every proxied response.
- *After:* `yara_timeouts` climbs monotonically and is visible on the panel and
  the API; one gated line per 30 s names a pattern and the running total; a
  `yara_degraded`/`timeout` alert reaches any configured webhook.

**S2 — ReDoS as a deliberate bypass (the security case).** A client that can
put content through the proxy crafts bodies that make a loaded regex blow its
budget. Under `fail_open_with_alert` every such body is **delivered
uninspected**.

- *Before:* zero alerts, zero counters. The bypass is invisible except as log
  lines that the operator has no reason to be tailing, and whose own volume
  degrades the gateway.
- *After:* the counter rises on every uninspected body and the alert fires with
  the class that distinguishes it from a capacity problem.

**S3 — the log amplifier (the availability case).** Same as S2, with a rule set
of 50 regex strings on `any of them`.

- *Before:* 50 blocking-sink log lines **per scanned body**, synchronous on the
  request path, exactly while the engine is already spending its budget on
  runaway matches. Measured at 20 and 50 strings: linear.
- *After:* 1 line per 30 s regardless of rule-set size, with the magnitude
  preserved in the counter.

**S4 — an operator who turned the degraded alert off.** `yara_alert_degraded`
is an alert setting, not an accounting setting.

- *After:* the counter still charges and the gated line still emits; only the
  dispatch is suppressed. Pinned, because a fix that routed the only magnitude
  through an alert toggle would have traded one blind spot for a setting that
  creates it.

**S5 — a rule reload during an episode.** `LoadDir` resets the `yaraInflight`
gauge so stale timeouts cannot suppress matching after a reload.

- *After:* `yara_timeouts` is explicitly **not** reset, matching the stance
  `yara_match_panics` and `yara_saturation_skips` already take. A reload changes
  what will be matched next; it does not undo the fact that earlier verdicts
  came from the posture. Pinned.

---

## 3. Risk matrix

| id | failure | likelihood | customer impact | security impact | detection before | detection after |
|---|---|---|---|---|---|---|
| 136a | timeout magnitude unrecorded | **high** (any slow rule) | blocked traffic (default) attributable to nothing | a fail-open bypass leaves no count | none on any surface | `yara_timeouts`, API + GUI |
| 136b | `fail_open_with_alert` never alerted | **high** (whenever a timeout happens) | unscanned content delivered | **the named control did not exist** | none | `yara_degraded` / `timeout` |
| 136c | ungated line on a blocking sink | **med** (needs a rule set with several regex strings) | added latency on every proxied response during an episode | amplifies a client-triggerable condition | n/a | 1 line / 30 s |

Nothing here is a crash, a corruption or a data-loss class; all three are
**observability-of-a-security-control** defects, which is why they survived this
long. 136b is the one with a security label: a control the operator configured
by name was absent.

---

## 4. Recovery assessment

- **Automatic recovery:** full and immediate, and unchanged by this round. A
  timeout affects only the string that overran; the scan continues; the next
  body starts clean. No state is carried and nothing needs operator action to
  resume service.
- **Manual recovery:** the fix is what makes it *possible*. Before, an operator
  had no surface that identified a rule as the cause, so the available responses
  were guesswork (raise the global timeout, disable YARA). Now the counter plus
  the gated line's pattern name point at the rule, and the GUI tooltip states
  the two real remedies and that — unlike a match panic — raising the timeout
  can help.
- **Fail-open/fail-closed:** unchanged and still admin-selected. This round
  deliberately did **not** touch the posture semantics; it made both postures
  observable. The default stays `fail_closed`.
- **Deterministic recovery:** the counter is monotonic and process-lifetime, so
  "is it still happening?" is answerable by two reads, which it was not before.

---

## 5. Operational impact

Positive and small. One new integer on an existing viewer-gated endpoint, one
new GUI tile, and a log line that is strictly quieter than before while carrying
strictly more information. No new configuration, no new listener, no new
background worker, no persistence change, and no wire or schema change
(`SecurityScanStatus` is `additionalProperties: true` and does not enumerate the
sibling counters either; `make api-verify` passes unchanged).

The one behavior an operator could notice as a *reduction* is that repeated
timeout lines within 30 s are now collapsed. That is the intended trade and the
magnitude is preserved losslessly in the counter — the same bargain the
saturation line already made, for the same documented reason.

---

## 6. Security impact

`yara_on_timeout = fail_open_with_alert` is an operator's explicit decision to
prefer availability over strictness **on the condition that they are told**.
Before this round the telling did not happen, so the configured posture was not
the posture in force: it was fail-open, full stop. Restoring the alert restores
the control the setting names.

The alert is kept inside the discipline the saturation producer was fixed into.
Its `Detail` is a **bounded class** (`timeout`), never the pattern and never a
live count, because the Detail is the alert store's dedup key: an interpolated
value makes every fire a distinct key, defeats dedup by construction, and lands
one delivery per regex string in the 500-entry retry queue **where a scanner's
own degradation evicts real `threat_detected` alerts** (register rows WK-12 /
RS-5). The pattern stays in the rate-gated log, where it is diagnostics rather
than a routing key.

The log line keeps `obs.Sanitize` on the pattern (CWE-117); the pattern is
operator-supplied rule text rather than client input, and the sanitizer is
retained regardless.

**Exposure of the new counter, checked rather than assumed.** `yara_timeouts`
lands on `/api/security-scan/status`, which is `RoleViewer`-gated, and the
optional scan sidecar serves the SAME map unauthenticated on its own listener
(`scan_svc.go:442` calls `secScanStatusMap()` directly; the listener exists only
with `-scan-svc-listen` and is documented as host/network-trusted). That
exposure is pre-existing and already reasoned about in the comment block the new
row sits under: `yara_saturation_skips`, `yara_match_panics`,
`dpi_saturation_blocks` and `dpi_abandoned_workers` are all degradation
magnitudes already served there. `yara_timeouts` is the same class — an
integer count of overruns, naming no rule, no pattern and no content — so it
introduces no new disclosure class on that boundary. The coarse `/healthz` and
`/ready` rows are untouched and stay coarse by design.

---

## 7. Independent review of this change, and what it changed

Two independent reviewers were given disjoint questions over the candidate
commit. One finding was accepted as a **defect in this round's own fix** and is
corrected in the shipped change; one was accepted as a **real trade** and is
recorded rather than reverted; one of the round's stated rationales was
**factually wrong** and is corrected.

### 7.0 ACCEPTED AND FIXED — the dispatch must not share the log line's gate

The first attempt put the `fireYARADegraded` call *inside* the log line's rate
gate, and justified it on the grounds that "the dispatches the gate removes are
precisely the ones dedup would have collapsed", since the gate interval equals
the alert store's `dedupTTL`. **That reasoning is wrong, and the review showed
why: the gate and the dedup map arm on different events.**

- `yaraDegradedLogAllowed` arms on the log **attempt** — its CAS runs before the
  dispatch is even considered.
- The alert store records its `event:detail` key only on an **admitted
  dispatch**.
- `fireYARADegraded` returns early when `alert_degraded` is off **or no webhook
  is subscribed**.

In that last state — the default posture — a shared gate is armed by a line that
dispatched *nothing*. The reachable consequence is the operator workflow this
round's own new tile invites: they watch `yara_timeouts` climb, subscribe a
webhook at t+3 s, and under a shared gate hear nothing until t+30 s — a full
interval of content passing unscanned under `fail_open_with_alert`, or of
legitimate traffic blocked under `fail_closed`. The two sibling producers have
no such delay, because both call `fireYARADegraded` **outside** their gate
(`yara.go:713`, `yara.go:728`).

The review's own first proposal — drop the gate and let dedup collapse the
dispatches — was examined and rejected, for two reasons the review itself
established: the dedup key map is capped (`maxDedupEntries`) and **evicts**, so
dedup alone can re-admit a key mid-episode; and an ungated dispatch still pays a
goroutine and a dedup-mutex round trip per regex string per scanned body, which
is the per-string storm this producer exists to avoid.

Shipped instead: `fireYARADegradedRateLimited`, which runs the subscription
checks **first** and consults its own gate (`lastYARATimeoutAlert`) only once a
dispatch would really be made. The gate is therefore armed **exactly when an
alert is sent**, which both closes the divergence from dedup and keeps the
dispatch bounded at one per interval. Pinned by
`TestChaos136_AlertReachesAWebhookSubscribedMidEpisode`, **verified failing
against the shared-gate shape** this round originally had.

### 7.1 ACCEPTED AS A TRADE, NOT REVERTED — per-pattern attribution is thinner

Before this round the timeout line was ungated, so **every** timeout named its
own pattern. After it, one pattern name survives per 30 s window. The review's
scenario: two different rules time out 2 s apart, the counter reaches 2, and the
second pattern is recorded nowhere — not in the alert (whose `Detail` is a
bounded class by design), not in any metric (`metrics.go` exports only
`culvert_yara_blocked_total` for this engine), not in diagnostics
(`diagnostics.go` reports posture, not slow rules) and not in
`RuleSet.Warnings()`, which is compile-time only. The review sharpened this into
an internal inconsistency worth stating plainly: **this round ships a GUI
tooltip telling the operator to "fix that rule" and narrows the surface that
names it.**

It is kept, because the alternative is the defect: an ungated line here is
O(regex strings × bodies) on a sink documented to block its producer, which is
measured in §1 and is the availability half of the finding. The loss is bounded
— a sustained episode names a pattern every 30 s, and a real runaway regex is
normally one pattern — and the pathological case needs the episode to end inside
a single window.

The review's constructive alternative is recorded for the next round rather than
taken here: the pattern key space is **operator**-controlled (bounded by the
loaded rule set), not attacker-controlled, so a gate keyed per rule/string over
a small bounded map would keep both the bound and the attribution. That is a
different change with its own hot-path cost to measure, and §11.2 carries it.

### 7.2 CORRECTED — the saturation producer's retry-queue cost was overstated

This round's first draft said the saturation producer "lands a delivery in the
500-entry retry queue" per match. The review disproved it: that producer's
`Detail` is the bounded class `saturated`, so the alert store's dedup collapses
its deliveries to roughly one per window. The real per-match cost there is the
dispatch attempt — a goroutine, a payload build and the dedup-mutex round trip —
not queue pressure. The retry queue and its eviction of real `threat_detected`
alerts (register rows WK-12/RS-5) is what an **unbounded** `Detail` would reach,
which is exactly why this round's new class stays bounded. The comment at the
call site and the prose here are corrected; the design decision it supported is
unchanged, because the goroutine-per-string cost was always the binding reason.

### 7.4 ACCEPTED AND FIXED — six defects in this round's own TESTS

The second reviewer took the test changes and found more than the code review
did. All of it is fixed; none of it was cosmetic.

**7.4a — a flaky MERGE GATE this round introduced.**
`TestYARADegraded_DetailIsBoundedAcrossEveryInflightValue` counts DISTINCT
dedup keys and bounds them at the class count. That file documents why its
positive assertions may read the process-global alert sink: *"a straggler can
only ever ADD an event that satisfies the same bounded-class predicate."* That
reasoning holds for a MEMBERSHIP check and **fails for a COUNT that is sensitive
to an added event of a different class** — and this round introduced exactly such
a source, because `fireYARADegraded` dispatches with `go alerts.Fire` and
`alerts.Fire` loads the sink inside that goroutine, so a `timeout`-class
straggler from a CHAOS-136 test lands in that recorder and pushes the count to
3 against a bound of 2. **This matters because the deep gate and the QA gate both run `go test -count=2
-shuffle=on ./...`**, so it would have landed on a required check on a loaded
runner. Fixed by filtering to the two classes this test's own drivers can emit
before counting, while the membership assertion keeps the full allowlist.

**Evidence, stated with its limit.** The reviewer measured this at roughly 5 in
40 runs of `-count=2 -shuffle=on` at `GOMAXPROCS=1`, 0 in 60 at four CPUs, and
reported two seeds that failed deterministically for them. **Neither seed
reproduces the failure in this environment, with or without the fix** — a
shuffle seed fixes test ORDER, but the straggler itself is a goroutine race, so
reproduction depends on CPU count and load rather than on the seed. An attempt
to establish a pre-fix baseline here was abandoned, because it required leaving
the fix reverted in the working tree and the measurement was not worth that
risk. What IS verified here: 40 runs of the reviewer's exact condition
(`GOMAXPROCS=1`, `-count=2 -shuffle=on`) pass post-fix, **0 failures in 40**;
and the mechanism was confirmed by reading the code — `alerts.Fire` loads the
process-global sink inside the dispatched goroutine, and the distinct-key count
is arithmetically sensitive to a foreign class in a way the membership check is
not. So the fix rests on the verified mechanism plus a clean post-fix run, not
on a reproduced-then-fixed failure. The fix is sound regardless: filtering a
count to the classes the test's own drivers can produce is correct whether or
not the straggler ever arrives.

The same reviewer corrected an over-claim in this round's first write-up: the
distinct-key bound is **numerically unchanged at 2**, not tightened. What the
split prevents is the bound drifting to 3 with a class these drivers cannot
produce. The text here and at the call site are corrected.

**7.4b — this round's own reload test corrupted a global and could MASK a
security gate.** `TestChaos136_CounterSurvivesARuleReload` reloaded rules while
an abandoned worker still held an in-flight charge, so the §8 defect fired from
inside the test suite and left `yaraInflight` at **-1** for the rest of the
package binary. Three consequences, all measured: the harness's own drain guard
became inert (`Inflight() > baseline` is false at -1, so it can never fire);
`inflightBaseline()` in the sibling test file could never reach 0, costing a
wasted second per caller; and most seriously, a gauge at -1 with a cap of 1
**masks the PR #1067 fail-closed regression gate**, which depends on a leaked
slot pushing in-flight up to the cap — demonstrated passing with the bug
simulated present. Fixed by draining to zero before the reload and asserting the
gauge is still zero after it, so this test can no longer trigger the very defect
it sits next to.

**7.4c — a vacuous assertion.**
`TestChaos136_TimeoutAlertDetailIsABoundedClass` read the recorder with no wait
while the dispatch is asynchronous, and had no non-empty assertion, so its loop
could simply not run — it would have passed if the producer stopped firing
entirely. Fixed with a poll and a required non-empty result.

**7.4d — an assertion that passed trivially.**
`TestChaos136_PostureVerdictsAreUnchanged/fail_open_with_alert allows` asserted
that no rule fired, which is **also** the outcome when no timeout happens at
all, because the generated strings cannot match anything. Fixed with a
`Timeouts()` delta precondition, which its sibling already had.

**7.4e — an unrestored global and a non-attributable control.** The 50-string
rows pushed in-flight past 80% of the ambient cap of 50, which spent
`lastYARAApproachingLog` without restoring it and made the
subscriber-consultation count non-attributable: 11 probes measured, of which 10
came from the approaching-saturation producer rather than the timeout dispatch.
The same rows ran with **one slot** of headroom against that cap, so a single
leaked charge from an earlier test would fail the row. All three are fixed by
pinning the cap far above the charge population inside the harness and restoring
it, which keeps the other producers out of these tests entirely.

**7.4f — the harness documented the wrong mechanism, and left the real state
uncovered.** The comment claimed a zero-second budget "makes every regex match
overrun its budget". It does not: `time.NewTimer(0)` has already fired when
`matchRegex` reaches its `select`, so the timer wins before the worker is
scheduled and the worker returns without calling the match at all — measured **0
entries across 200 jobs**. Independently verified here, and the picture is a
little sharper than either side had it: under `-race` the worker sometimes
dequeues before `abandon()` lands and the match **does** run — measured **2-3
per 200 jobs** — which is precisely how the seam race in §10 surfaced. So the
sleep is not dead code, but it is a minority schedule. The comment now states
the real mechanism, and the production state the zero budget cannot reach — an
uninterruptible match genuinely running, holding its charge, which is the
resource-exhaustion half of this failure mode — is covered by a new test on a
real one-second budget, `TestChaos136_WedgedWorkerHoldsItsChargeOnARealBudget`.

### 7.3 Confirmed not defects

The review checked and **disproved** three candidates, recorded so a later round
does not re-litigate them:

- **The first event after a long quiet period is reported.**
  `yaraDegradedLogAllowed` admits on `prev == 0` and on `|now-prev| ≥ interval`;
  a lost CAS can only lose to a concurrent caller that *did* report, so the
  episode is never silent.
- **No new amplifier.** On CPU, memory, goroutines, log volume, dispatch volume
  and retry-queue pressure, the post-change path does strictly **less** per
  timeout than the pre-change path: one atomic add plus a gate consultation,
  against an unconditional blocking log line. The suppressed path does not even
  CAS. No per-pattern or per-client state is retained, so there is no memory
  growth, and the bounded `Detail` adds exactly one dedup key.
- **No new disclosure class on the unauthenticated sidecar surface** (§6).

---

## 7.5 Suggested improvements beyond this change

1. **The saturation producer still dispatches per match.** `yaraSaturationCheck`
   calls `fireYARADegraded` on every skipped match, which costs a goroutine, a
   payload build and a trip through the process-wide dedup mutex each time, and
   it sits on the same per-string-per-body path. Its `HasSubscriber` gate removes
   that cost only in the default posture where no webhook is configured; an
   operator who *does* configure one pays it. This round did not change it —
   pre-existing, reviewed, and out of this id's scope — but the timeout path
   deliberately did **not** copy the shape, and the divergence is documented at
   the call site. Unifying the saturation producer onto its own gate is the
   follow-up.
2. **`dpi_abandoned_workers` and `yara_timeouts` now measure the same thing
   under different names.** Both count "a regex match that did not finish".
   Neither name says so. A future round could align the vocabulary on the
   scan-status surface.
3. **Per-rule attribution.** The counter is engine-wide. An operator with 200
   rules still has to read the gated line to learn which pattern is slow. A
   per-rule timeout count would be the complete answer, at the cost of a map on
   the hot path — worth measuring before committing to.

---

## 8. Adjacent domain swept, recorded and NOT fixed

**`LoadDir`'s in-flight reset races the decrements it is resetting, and the
gauge can go — and stay — negative.** `LoadDir` ends with
`yaraInflight.Store(0)` (`internal/yara/yara.go:128`, commented "Reset in-flight
counter so stale timeouts from previous rules don't suppress matching after a
reload (P8)"). That store is unsynchronized with the abandoned workers still
holding charges, each of which will later `Add(-1)` from `releaseCharge`. If the
reload lands between a charge and its release, the counter ends up negative by
the number of outstanding charges.

Measured on this tree, through the real `LoadDir`, with five charges
outstanding: `5` → `0` at the reset → **`-5`**, and it **stays** `-5`
indefinitely, because nothing re-zeroes the gauge until the next reload.

Why it matters, and why it is not cosmetic:

- `yaraSaturationCheck` decides with `inflight < limit`
  (`internal/yara/yara.go:678`). A gauge sitting at `-5` means the engine will
  admit **five more** concurrent abandoned matches than the operator's cap
  allows before it begins refusing. That is a **fail-closed security control
  silently loosened** by an unrelated administrative action.
- `yaraDegradedCheck`'s 80 %-of-cap warning is delayed by the same margin.
- `yara_inflight` is published on the scan-status surface and the GUI, where a
  negative "in flight" count is visibly wrong and invites the operator to
  distrust the whole panel.

It is a **different mechanism** from CHAOS-136 — a reset racing a decrement,
versus a missing counter — so it is recorded here with its reproducer rather
than folded into this id's change, per the register's one-id-per-round
convention and the root guide's instruction not to widen a task's scope. The
timing is genuinely racy: an earlier attempt with a shorter match did not
reproduce it, because the releases happened to land *before* the reset and
cancelled to zero. Both outcomes are real; the negative one is reproducible and
persistent. **Handed to the next round.**

---

## 9. What already handles failure correctly

Recorded because the round checked these and found no defect; each is load-
bearing for the fix above.

- **Per-match panic containment** (`regexrunner.go:188`, `obs.SafeCall`): the
  guard is per **job**, not around the worker loop, so a contained panic leaves
  the worker serving the rest of the scan instead of failing every remaining
  string closed. It resolves through the same admin posture rather than
  defaulting to "clean", and answers immediately rather than waiting out a
  budget it knows will not be met. CHAOS-25. Unchanged.
- **The in-flight charge accounting** (`charge` / `releaseCharge`): the slot
  tracks the **match**, not the worker, and the release is synchronous on the
  parent except at a timeout, where the charge is handed to the wedged worker
  that is precisely the goroutine the cap exists to count. Both failure
  directions are documented with the PRs that found them and pinned by tests.
  Unchanged, and the reason a timeout's abandoned goroutine cannot accumulate
  silently.
- **The clock-rollback-proof rate gate** (`yaraDegradedLogAllowed`): compares
  **magnitude**, not sign, so a backward clock step cannot suppress the line for
  the length of the step. CHAOS-84. The new timeout gate reuses it rather than
  adding a third hand-rolled comparison.
- **The `HasSubscriber` seam** (`fireYARADegraded`): reports `true` when no
  probe is installed, so a missing wire-up can never silence a real alert — the
  right default for a seam that gates a security signal. The new producer
  inherits it.
- **The cumulative-counter stance at reload**: `LoadDir` resets only the gauge
  and leaves `yara_match_panics` / `yara_saturation_skips` alone. Correct, and
  the precedent `yara_timeouts` follows. (The reset itself has the separate
  defect recorded in §8.)
- **`DPI`'s timeout accounting** (`internal/scanner`): counts abandoned workers
  and arms its own gates. It is the control case that showed YARA's gap, and it
  is also why the amplification differs — DPI hoists one timer for the whole
  scan and **returns** from the scan on an overrun, so it emits at most one line
  per body whatever the pattern count, while YARA re-arms per string and
  continues.

---

## 10. Required tests (shipped with this round)

In `internal/yara/yara_timeout_accounting_chaos136_test.go`, all driven through
the production `RuleSet.Match` path:

| gate | pins |
|---|---|
| `TestChaos136_TimeoutsAreCountedLosslessly` | the counter equals the timeout count across both amplifying and short-circuiting diagonals (10, 50 strings) |
| `TestChaos136_TimeoutLogIsBoundedPerBody` | one line per body at 10, 20 and 50 regex strings |
| `TestChaos136_TimeoutLineCarriesTheMagnitude` | the gated line reports the running total, so suppression hides nothing |
| `TestChaos136_TimeoutFiresTheDegradedAlert` | both postures alert; `fail_open_with_alert` means what it says |
| `TestChaos136_TimeoutAlertDetailIsABoundedClass` | the Detail stays a dedup-safe class across repeated episodes |
| `TestChaos136_TimeoutsAreCountedWithAlertingOff` | **control:** accounting is not an alert feature |
| `TestChaos136_PostureVerdictsAreUnchanged` | **control:** `fail_closed` blocks, `fail_open_with_alert` allows — the cheapest way to pass the three gates above is to stop timing out |
| `TestChaos136_HealthyScanChargesNothing` | **control:** no counter, no line, no probe on clean traffic |
| `TestChaos136_TimeoutGateIsSeparateFromSaturation` | a saturation line in the window does not swallow the timeout line |
| `TestChaos136_CounterSurvivesARuleReload` | the cumulative contract across `LoadDir` |
| `TestChaos136_AlertReachesAWebhookSubscribedMidEpisode` | **the §7.0 regression:** a webhook subscribed mid-episode gets the next timeout's alert, because the dispatch gate is armed only by a dispatch |
| `TestChaos136_WedgedWorkerHoldsItsChargeOnARealBudget` | **the §7.4f gap:** on a real 1 s budget the match genuinely runs, `Match` waits the budget out, `fail_closed` blocks, the charge is still held while the match runs, and it is given back after — the resource-exhaustion half the zero-budget rows cannot reach |

Every non-control gate was **verified failing against the pre-fix body** (the
counter stayed 0, 10 strings gave 10 lines, 50 gave 50, and no posture produced
an alert), and the four controls **pass against the pre-fix body**, which is
what makes them controls rather than restatements of the fix. The §7.0 gate was
separately **verified failing against this round's own first attempt** — the
shared-gate shape — where the post-subscription scan produced no alert at all.

`internal/yara/yara_degraded_alert_test.go` gains `saturationDegradedReasons`:
its reachability control drives the two saturation producers only, so it
enumerates that subset while the membership assertion keeps using the full
allowlist. This also **tightens** its distinct-key bound, which stays at two
classes instead of loosening to three.

Six further defects in these tests, found by the second reviewer and all fixed,
are recorded in §7.4: a flaky merge gate this round introduced, a reload test
that corrupted `yaraInflight` to -1 and could mask the PR #1067 regression gate,
one vacuous assertion, one that passed trivially, an unrestored rate gate with a
non-attributable control, and a harness comment that described a mechanism the
code does not use.

One harness note worth keeping: `-race` on a shuffled run (seed
`1796685708265642639`) found a data race in the **test harness** — cleanup
restored the `yaraMatchFn` seam while abandoned workers were still reading it.
`yaraMatchFn` is safe in production, where it is written once at init and only
read, but a test that writes it while a wedged worker reads it is a real race.
The harness now drains on `Inflight()` before restoring the seam, the same
idiom `TestChaos25_MatchPanic_ReleasesTheInflightSlot` uses. This is exactly the
class of defect a timeout-path test is uniquely prone to, since leaving
goroutines alive past the parent is the behavior under test.

---

## 11. Residual risk

1. **The negative in-flight gauge in §8 is unfixed**, and it loosens a
   fail-closed cap. Highest-value handover from this round.
2. **The counter is engine-wide, not per rule, and the gate thins attribution
   further** (§7.1). An operator with a large rule set waits up to 30 s for a
   pattern name, and if two rules are slow the line names whichever tripped the
   gate while the counter shows only the total. A per-rule gate over a bounded,
   operator-sized map is the recorded fix and the highest-value follow-up after
   §8.
3. **No per-request record of a YARA fail-open.** Under
   `fail_open_with_alert`, `yaraTimeoutResult` returns `false`, which is
   indistinguishable in the request log from a genuine clean verdict. This round
   fixed the aggregate signal — an operator now knows the engine is timing out —
   and left attribution at zero: nothing says *which* bodies reached *which*
   clients with an undetermined verdict. Pre-existing, surfaced by the
   independent review, and arguably the most security-relevant gap left in this
   domain.
4. **The new tile is a latch, not a health indicator.** The counter is
   cumulative and the tile warns at 1, so one historical episode leaves the
   Security panel coloured until restart. That is deliberate and consistent with
   `yara_match_panics` beside it, but an operator reading the panel cannot tell
   "timing out now" from "timed out once last Tuesday" without watching the
   number move.
5. **The alert does not say which way the engine failed.** `Detail` is the
   bounded class `timeout` in both postures, so a webhook consumer cannot
   distinguish "content was blocked" from "content passed unscanned" without
   reading `yara_on_timeout` off the status surface. Keeping the Detail bounded
   is the right call for the dedup key; carrying the posture in a separate
   payload field would be the fix.
6. **The saturation producer's per-match dispatch remains** (§7.5.1), so an
   operator with a webhook configured still pays a goroutine and a dedup-mutex
   round trip per skipped match on the request path. Pre-existing, not
   introduced here, and now the only `yara_degraded` producer without a
   dispatch gate.
7. **The unauthenticated sidecar status surface is a tuning oracle** (§6). Not
   introduced by this round — `dpi_abandoned_workers` is the same measurement
   for the sibling engine and is already served there, alongside the posture and
   the budget — but worth restating: if `-scan-svc-listen` is ever reachable
   from client space, the whole `yara_*`/`dpi_*` family lets an attacker confirm
   catastrophic backtracking in the operator's private rule set by polling a
   counter. The listener's only defence is its documented "host/network-trusted"
   deployment assumption.
8. **No alert-rate contract is asserted end-to-end.** The gates prove the
   producer fires once per gate interval; they do not prove delivery behavior
   through the alert store's retry queue under a saturated webhook. That is the
   store's own contract and its own tests.
