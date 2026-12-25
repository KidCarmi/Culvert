# Chaos engineering review — 2026-12-04

Reviewer: Culvert Chaos Engineer (automated round). Base revision `c3020ec`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-133**, in a committed placeholder row as commit one
(`6c7fb12`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. No `CHAOS-1xx` id above
126 appears anywhere on `origin/main` at `c3020ec`; of the open pull requests
the only chaos ids claimed are `CHAOS-127` (#2015, #2075), `CHAOS-128` (#2119),
`CHAOS-129` (#2125), `CHAOS-130` (#2133), `CHAOS-131` (#2155) and `CHAOS-132`
(#2175). None claims 133.

Scope: **the parent-proxy circuit breaker's open→half-open transition, and who
performs it.** This round closes no earlier row outright; it re-rates and
records `PX-9` (open since the 2026-07-04 sweep) with a posture argument that
row did not have, and it narrows the diagnostics claim that `usable_count`
exists to make true.

---

## 1. Executive summary

A circuit breaker has one job beyond refusing traffic: to let traffic back
through, once, so an outcome can decide whether the dependency is well. In
`internal/upstream` that decision is a single statement —

```go
cb.state.CompareAndSwap(int32(circuitOpen), int32(circuitHalfOpen))
```

— and it sits inside `CircuitBreaker.Allow`, whose name says *predicate* and
whose open arm is a *state machine step*. `Proxy.eligible` called it, and
`eligible` was the predicate used by **both** the request path (`Pool.Next`)
and the two read-only status surfaces (`Pool.List`, `Pool.Effective`).

**CHAOS-133a (MED) — the status read performed the recovery transition.**
Six production readers are built on `List()`/`Effective()`:

| Reader | What it is | Purity it claims | Reads `Circuit`? |
|---|---|---|---|
| `diagnoseUpstream` (`diagnose.go:217`) | `/api/diagnose`'s upstream section | "redacted, in-memory snapshot; no outbound I/O" | yes |
| `upstreamCollector.Collect` (`support_collectors_posture_b.go:50`) | the support bundle | "redacted (host:port only), in-memory, no dial" | yes |
| the egress row (`diagnostics_upstream_egress.go:28`) | the direct-fallback contract row | "Report-only" | no |
| `checkUpstreamCredentials` (`diagnostics.go:1873`) | the credentials contract row | — | **no** |
| `upstreamView` (`ui_upstream.go:98`+`:99`) | "the read model shared by every upstream GET/POST answer" — the admin panel, which **polls** while a manual probe run is in flight | — | yes |
| `upstreamEntryDTO` (`ui_upstream.go:516`) | the DTO returned when an entry is **created or edited** | — | **no** |
| `upstreamExportNow` (`upstream_portability.go:76`) | configuration export | — | **no** |

Each of them, one reset timeout after a trip, flipped **every** tripped
breaker in the pool from open to half-open with no request behind it.

Measured on the production path: a parent tripped open, one reset timeout
later, a single `List()` call returned
`circuit="half-open" eligible=true retry_after_ms=0` and left
`cb.State()` at `half-open`.

**Three of those seven call sites never look at the breaker at all**, and
spent its retry window anyway, because `List()` computes `Eligible` eagerly
for every caller:

- `checkUpstreamCredentials` is the operator-contract row about
  **credentials**: it reads `list[i].CredentialState` and nothing else.
  Rendering a row that counts credentials needing replacement moved every
  tripped parent's circuit.
- `upstreamEntryDTO` builds the entry object returned when an admin
  **creates or edits** an upstream entry, and reads `CredentialState` by id.
  Saving a new parent moved every tripped parent's circuit.
- `upstreamExportNow` renders the managed document for **configuration
  export**, also by `CredentialState`. Exporting the configuration moved every
  tripped parent's circuit.

That is the shape in its clearest form: the side effect was not even on the
path of a caller that wanted the answer. It rode along with a struct field,
which is why seven call sites inherited it without one of them being written
carelessly — and why the fix belongs in the predicate, not in the callers.

**CHAOS-133b (MED) — and the state it left behind had no exit, so the field
converged.** Half-open is left only by a *charged request outcome*:
`Pool.HealthCheck` never touches the breaker (it writes `up.setProbe` and
nothing else), and `Attribution.Record` deliberately charges nothing for
`context.Canceled` — which is exactly what a stalled request becomes when the
client gives up. Measured: a half-open breaker survived an **unhealthy**
periodic probe, 50 client-cancelled requests and ten reset timeouts, still
`State()=="half-open"` and `Allow()==true` throughout. Combined with
CHAOS-133a, the consequence is not a one-off misreport but a **ratchet**: once
anything had looked at the pool after a timeout, every tripped parent wore the
`half-open` label permanently, and `circuit` — the field that exists to show
the trip — could not report `open` again until some request failed. The
operator troubleshooting a parent-proxy outage was the person destroying the
evidence.

**CHAOS-133c (LOW, recorded not fixed) — the retry window was invisible.**
The trip logs once per trip (`Attribution.Record`, "circuit OPEN for … retry
in 60s"). The attempt to recover logged nothing and was counted by nothing, so
there was no number anywhere that meant "a tripped parent was given a request
back". Had there been one, CHAOS-133a would have been visible as a counter that
tracked *scrape rate* rather than outage duration.

**CHAOS-133d (`PX-9`, re-rated LOW and REFUSED) — half-open admits every
caller, and that is correct HERE.** The state constant said "probing — allow
one request"; the arm said "allow the probe request". Measured: **200 of 200**
concurrent callers admitted. The obvious fix — a single-flight probe — is
refused rather than merely undocumented, because `Pool.Next` falls back to
**DIRECT** egress when no parent is eligible (the `PX-2` fail-open posture).
Refusing the rest of the window's traffic at the breaker would therefore send
*more* of this gateway's traffic around the enterprise parent-proxy chain than
admitting it does. For an ordinary breaker, single-flight is containment; for
this one, open **is** the fail-open direction, so the pass-through is the
contained choice. The comments are corrected to say what the code does and
why.

**The asymmetry the design missed is one sentence:** an ordinary breaker's
`Allow` is consulted only by something about to do the work, so folding the
transition into the predicate is free — and the moment the same predicate
became the status surfaces' eligibility answer, "may a request proceed?" and
"let one proceed now" were the same call, and a page view became a request.

### The house already had the pattern, in the other breaker, with the reason written down

Culvert has **two** circuit breakers. The CDR breaker
([cdr_breaker.go](../../cdr_breaker.go)) was built with every piece this round
is about, and it says so in its own doc comment:

> `Available` reports whether `Reserve` would currently admit a request,
> **WITHOUT** consuming a half-open probe reservation or advancing the state
> machine.
>
> **Every liveness, status, UI and diagnostic caller must use this, never
> `Reserve`/`Allow`**: a reservation taken by a caller that issues no sanitize
> RPC can never be reported on, and the probe it held is exactly the one the
> next real document needed — under the default fail-OPEN `FailMode`, that
> document is then forwarded unsanitized.
>
> — `cdr_breaker.go:538-546`

That mandate is honoured at every call site, each with an inline
`// non-consuming: no sanitize outcome is recorded here`
(`cdr_enroll_receipts.go:534`, `cdr_ui.go:1159`, `cdr_pool.go:161`, `:245`).
The CDR breaker also carries the other three answers: `HalfOpenProbes`
(default **1** — the single-flight `PX-9` asks for), `HalfOpenProbeTimeout`
with a 90 s floor (the escape from a probe whose outcome never arrives, which
is CHAOS-133b's parked state), `staleProbes` with the comment "**Any non-zero
value is a bug signal: some caller is taking a reservation it cannot
release**" (CHAOS-133c's missing counter), and a monotonic clock seam
(`monoNow`) so none of its intervals is a wall-clock subtraction.

So this round is not the discovery of a new hazard. It is the discovery that
**the parent-proxy breaker is the incomplete sibling of a breaker in the same
repository that solved all four of these problems and wrote down why** — and
that an audit of the whole tree for the shape (a predicate-named function
whose body performs a state transition) returns `upstream.Allow` as the only
remaining consuming predicate reached from a status surface. The CDR breaker's
sentence is the specification this round implements for its sibling; §7
explains why it implements the first clause and refuses the rest.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| 1 | Parent proxy down, breaker tripped, operator opens the Upstream panel one reset timeout later | `List()` CASes the breaker to half-open; panel reports `circuit: half-open` for a parent nothing retried | `Permits()` answers the same verdict with no write; panel reports `circuit: open` |
| 2 | Monitoring scrapes `/api/diagnose` every 15 s during a parent outage with a 60 s reset timeout | after the first timeout the breaker is always half-open; `circuit` can never read `open` again | the breaker's state is whatever requests made it |
| 3 | Support bundle collected during a parent outage | collecting evidence changes the state being evidenced | collection is inert |
| 3b | Operator exports the upstream configuration, saves a new parent entry, or the credentials contract row renders | three readers that never look at the circuit field move it, because `List()` computes `Eligible` eagerly | all inert |
| 4 | Multi-parent pool, one parent tripped and probe-unhealthy so no request is ever routed to it | a single poll parks its breaker at half-open forever; `circuit` says "retrying" while nothing retries | `circuit` says `open`; `eligible: false` names the probe gate as the reason |
| 5 | Tripped parent, reset timeout elapses, a real request arrives | whichever of {a poll, a request} came first performed the transition | the request performs it, is counted and logged once per window |
| 6 | Half-open breaker whose every request is abandoned by its client | admits everything indefinitely, uncounted, unnamed | unchanged by design; a flat `culvert_upstream_circuit_half_open_total` beside `circuit="half-open"` now distinguishes **parked** from **probing** |
| 7 | Backward wall-clock step while a breaker is open and monitoring is polling | the poll performed CHAOS-84's re-anchor, so the recovery bound started when the monitor looked | the re-anchor stays with the request path, which is what the bound exists to release |

---

## 3. Risk matrix

| Finding | Likelihood | Impact | Severity | Class |
|---|---|---|---|---|
| CHAOS-133a — status read performs the recovery transition | **High** (any panel refresh, scrape or support bundle) | Operator-visible state is generated by its reader | **MED** | Observer mutates the observed |
| CHAOS-133b — half-open has no exit, so the label ratchets | High, given (a) | `circuit` converges to one uninformative value for the life of the process | **MED** | Silent failure / monitoring visibility |
| CHAOS-133c — retry window uncounted and unlogged | Certain | No signal distinguishes probing from parked | **LOW** | Observability gap |
| CHAOS-133d (`PX-9`) — half-open is a pass-through | Certain | Comment/code divergence; no behaviour defect given this pool's fallback posture | **LOW** | Documented invariant not implemented |

No finding changes traffic routing, admission or any security decision. The
verdict the predicate returns is identical before and after, in every state —
pinned by a differential oracle over the full cross-product of credential
state × probe status × breaker state.

---

## 4. Recovery assessment

- **Automatic recovery, before:** present but unowned. The transition that
  releases a tripped parent could be performed by a scrape, and then the
  parent's breaker admitted everything until some request's outcome landed.
- **Automatic recovery, after:** the request path owns it. `Pool.Next` is the
  only caller that can spend a retry window, and it is the only caller that
  can produce the outcome the window exists to collect. Verified by a negative
  control: `Next()` still refuses inside the reset timeout, still selects the
  parent once it elapses, and a successful retry still closes the circuit.
- **Manual recovery:** an admin probe run (`POST /api/upstream/health`) still
  re-derives every probe state and still does not touch the breaker — that
  asymmetry is §11's third carried-forward item, not something this round
  changed. An entry **edit** is the one manual path that did change, and in
  the direction of doing less: it returns `upstreamEntryDTO`, which read
  `List()`, so saving a parent used to half-open every tripped breaker in the
  pool as a side effect of rendering one entry's credential state. It no
  longer does. The pool is still re-derived by the edit itself, exactly as
  before.
- **Deterministic?** Yes, and newly so: the state a reader sees is now a
  function of the requests that happened, not of who polled and when.

---

## 5. Operational impact

The field an operator reads during a parent-proxy incident now means
something. Before, `circuit` had three documented values and in practice
decayed to one: `closed` while healthy, `open` only inside the first reset
timeout, and `half-open` from the first look onwards. The incident timeline an
operator could reconstruct from `/api/upstream` was therefore
"closed → half-open" with the trip's duration erased.

`culvert_upstream_circuit_half_open_total` is the new number, and its *rate*
is the operator's signal:

- rising ≈ once per reset timeout per down parent — the breaker is cycling as
  designed;
- flat beside `circuit="half-open"` — the breaker is **parked**: nothing is
  charging outcomes to it, so it is admitting every request with no window
  boundary left to cross. That is the state CHAOS-133b measured and this round
  deliberately leaves in place (§7);
- rising while `circuit` reads `closed` — parents are flapping below the
  threshold.

One new log line per retry window per parent, at the existing
`Upstream: circuit OPEN for …` line's level and rate, closes the recovery
narrative that previously had a beginning and no middle.

---

## 6. Security impact

None introduced, and one claim narrowed.

`upstreamCounts`' own comment says `usable` counts the breaker so the page
does not "report OK in the exact all-circuits-open outage operators are
troubleshooting". That reasoning is sound and this round does **not** change
the value: `Permits()` returns exactly what `Allow()` returned in every state,
so `eligible`, `usable_count` and `OK` are byte-identical. What changes is that
the row no longer reaches its verdict through a write. The narrowing is this:
before this round, the predicate chosen to make that sentence true was the one
that could *not* be asked without altering the subject, so the page's
`circuit` field reported the page's own effect — a weaker version of exactly
the misreport the row was built to prevent.

The egress posture is untouched. `Pool.Next` routes identically, the
direct-fallback counter and the `upstream_pool_down` alert fire identically,
and the refusal in §7 is specifically about not increasing the share of
traffic that leaves this gateway without passing the parent-proxy chain.

No credential, authority or probe gate moved: the differential oracle fails if
any of the three drifts, which is how two mutations that dropped the
credential and probe gates from the view predicate were caught (§9).

---

## 7. Shipped

1. **`CircuitBreaker.Permits()`** — Allow's verdict with no state change, for
   every read-only surface. It carries **no rollback arm of its own**, and that
   is deliberate rather than an omission: `since > cb.timeout` already answers
   false for a negative interval because the timeout is never negative
   (`newCircuitBreaker` floors it at 60 s). A mutation that removed an explicit
   `since >= 0` guard survived every gate for exactly that reason, so the guard
   was **removed instead of pinned** — an arm that cannot fire is a reviewer's
   trap. The only thing Allow's rollback arm does that matters is the WRITE,
   and a status read must not perform it: a poll that re-stamped `openedAt`
   would own CHAOS-84's recovery bound and could restart it on every scrape.
2. **`Proxy.eligibleView()`** — `eligible` with no side effect, used by
   `Pool.List` and `Pool.Effective`. Same three gates in the same order, so
   `Eligible`, `Mode` and everything derived from them are unchanged.
3. **`CircuitBreaker.AllowRequest()`** — Allow plus the fact Allow could not
   report: `halfOpened` is true for the CAS **winner** only, so one retry
   window produces one count and one log line however many callers race.
   `Allow()` is retained as the one-value wrapper.
4. **`culvert_upstream_circuit_half_open_total`** and a
   `Upstream: circuit HALF-OPEN for <authority> …` line, charged by
   `Proxy.eligible` (which knows the parent to name).
5. **The two overstated comments corrected**, with the posture argument in
   place of the claim.
6. **An AST gate on the ownership boundary**, because prose is what this
   package already had. `Proxy.CB` is an exported field and
   `CircuitBreaker.Allow` an exported method, so the transitioning call stays
   reachable and the next read-only surface can take the state-machine step by
   asking what looks like a question — which is exactly how the defect
   arrived. `chaos133_predicate_ownership_test.go` parses the package and
   fails if the transitioning breaker call appears outside
   `CircuitBreaker.Allow` and `Proxy.eligible`, if `Proxy.eligible` is called
   outside `Pool.Next`, or if `Pool.List`/`Pool.Effective` stop reaching the
   breaker through `eligibleView` (a surface that merely stopped asking would
   otherwise pass). Verified against the pre-fix code, it names the file and
   line: `upstream.go:811:6: Pool.Effective calls Proxy.eligible, which
   CHANGES breaker state`. The sibling breaker guards the same boundary with a
   comment and four inline notes; this is the version a reviewer cannot miss.

### Refused, with reasons

- **A single-flight half-open probe (`PX-9`).** Two reasons, and the sibling
  breaker supplies the second.

  First, posture: `Pool.Next` falls back to DIRECT when no parent is eligible,
  so refusing the rest of a retry window's traffic at the breaker would
  increase the share of this gateway's egress that bypasses the enterprise
  parent-proxy chain. That is a routing decision about fail-open egress, not
  an observability fix, and it is the owner's. What would have to change first
  is the per-request fallback posture itself (`PX-2`): with a parent-required
  mode, single-flight becomes the obviously correct shape and this refusal
  expires.

  Second, cost, measured from the breaker that did it. The upstream breaker
  has no reservation concept: `Attribution.Record` is best-effort and a client
  abort charges **nothing**, so a budget of one probe with nothing to release
  it is a wedge — the breaker would admit one request and then refuse every
  subsequent one until an outcome that may never come. Escaping that is
  exactly why the CDR breaker needs `HalfOpenProbeTimeout` (with a 90 s floor
  derived from its own per-file deadline), `staleProbes`, a reservation handle
  threaded through its callers, and a monotonic clock seam so the escape is
  not a wall-clock subtraction. Single-flight here means building that whole
  shape for a pool whose contained direction is the pass-through. This round
  ships the one clause of the sibling's specification that is free of posture
  consequences, which is also the clause its comment says **every** status
  caller must have.
- **Re-opening a parked half-open breaker.** Same reason, mirrored: `open` is
  the state in which `Next()` falls back to direct, so a timer that returned a
  parked breaker to `open` would also push traffic off the parent chain. The
  parked state keeps it contained. What was missing was the ability to *see*
  it, which (4) provides.
- **Resetting `failures` on entry to half-open.** It is not reset today, so
  the first charged failure in a retry window re-opens the circuit instead of
  requiring another `threshold`. That is the fail-fast direction and is left
  alone.
- **A new API field** (`half_open_since_ms` or similar). It would be the
  precise signal, and it drags the OpenAPI spec, the generated frontend client
  and the committed-dist drift gates into a round whose API *shape* is
  unchanged. The counter carries the same information at the rate an operator
  actually alerts on. Recorded as carried forward rather than smuggled in.
- **An alert.** A parent proxy tripping and retrying is routine, and the
  `upstream_pool_down` alert already fires on the state that matters (no
  eligible parent, egress gone direct).
- **An operator setting.** Nothing here has a value to choose.

---

## 8. Required tests — shipped

Twelve gates beside the owner, across two files — ten behavioural in
`internal/upstream/chaos133_breaker_observer_test.go` and two structural in
`internal/upstream/chaos133_predicate_ownership_test.go`. Every step in the
behavioural file that needs "the reset timeout has elapsed" **back-dates
`openedAt`** rather than sleeping (the technique `clock_rollback_test.go`
already uses, and faithful because it drives the exact `int64` stamp the
production arm reads), so nothing in the file is timing-dependent and all
twelve run in 16 ms.

| Gate | Pins |
|---|---|
| `StatusReadDoesNotHalfOpenTheBreaker` | one `List()` leaves the breaker open and reports `circuit: open`; `Eligible` does **not** move; 20 polls do not drift it |
| `EffectiveDoesNotHalfOpenTheBreaker` | the mode derivation is inert; `Mode`/`Eligible` unchanged |
| `SupportAndDiagnosticsReadsAreIdempotent` | the purity the three "no dial / no I/O / report-only" comments claim, and that status reads charge the counter zero times |
| `RequestPathStillHalfOpensAndRecovers` | **negative control** — `Next()` still refuses inside the window, still selects the parent after it, and a successful retry still closes the circuit |
| `HalfOpenEntryIsCountedOncePerWindow` | one transition per window across 64 barrier-released racers × 64 trials |
| `EligibleChargesTheRetryWindow` | the request path charges the counter once, and calls inside the SAME window charge nothing |
| `PermitsMirrorsAllowInEveryState` | **differential oracle** on the breaker axis, subject and oracle on separate breakers so consulting the oracle cannot perturb the subject |
| `EligibleViewMirrorsEligibleAcrossEveryGate` | **differential oracle** on the FULL predicate: 5 credential states × 3 probe statuses × 4 breaker arms |
| `PermitsDoesNotReanchorTheTripStamp` | the clock-rollback arm: the view never writes `openedAt`, and `Allow` still does (CHAOS-84 control) |
| `ParkedHalfOpenStaysDiagnosable` | the state deliberately NOT changed, plus the flat counter that makes it legible, plus that one charged failure is still the way out |
| `OnlyTheRequestPathCallsTheTransitioningPredicate` | **AST gate** — the transitioning breaker call appears only in `CircuitBreaker.Allow` and `Proxy.eligible`; `Proxy.eligible` is called only by `Pool.Next` |
| `StatusSurfacesUseTheViewPredicate` | **AST gate**, positive half — `Pool.List` and `Pool.Effective` must still reach the breaker, through `eligibleView`, so a surface that stopped asking does not pass |

Plus two root-package gates for the cross-domain wiring main owns
(`chaos133_metrics_exposition_test.go`):

| Gate | Pins |
|---|---|
| `HalfOpenCounterReachesMetrics` | the exposition line and TYPE, and that the HELP text still carries the sentence telling an operator what a FLAT counter beside `circuit="half-open"` means |
| `UpstreamStatusReadLeavesTheBreakerAlone` | the real `upstreamPool` singleton: trip it through the production attribution path (`ProxyFunc` → `Record`), let the reset timeout pass, then `diagnoseUpstream` + `Effective` + `List` five times — `circuit` must still read `open`; `Next()` is the control that a request still gets its window |

All five of the package's defect gates — the three behavioural and both
structural — were verified to **FAIL** against the pre-fix code with the
production fix otherwise intact (the two call sites reverted to `eligible()`):

```
--- FAIL: TestChaos133_StatusReadDoesNotHalfOpenTheBreaker
    one List() read left the breaker at "half-open": the status surface spent
    the open→half-open transition that exists to authorize ONE retry REQUEST,
    and no request was made
--- FAIL: TestChaos133_EffectiveDoesNotHalfOpenTheBreaker
--- FAIL: TestChaos133_SupportAndDiagnosticsReadsAreIdempotent
    breaker moved "open" → "half-open" across pure status reads
--- FAIL: TestChaos133_OnlyTheRequestPathCallsTheTransitioningPredicate
    upstream.go:811:6: Pool.Effective calls Proxy.eligible, which CHANGES breaker state.
    upstream.go:904:14: Pool.List calls Proxy.eligible, which CHANGES breaker state.
--- FAIL: TestChaos133_StatusSurfacesUseTheViewPredicate
```

and the root wiring gate on the real singleton:

```
--- FAIL: TestChaos133_UpstreamStatusReadLeavesTheBreakerAlone
    the diagnosis, the mode derivation and the panel's own read moved the
    breaker to "half-open": the surfaces that state their own purity are not
    pure, and the one request the half-open state exists to authorize was
    never sent (CHAOS-133a)
```

---

## 9. Verification

| Check | Result |
|---|---|
| `go build ./...` | clean |
| `go vet ./internal/upstream/ .` | clean |
| `go test ./internal/upstream/` | ok |
| `go test ./internal/upstream/ -race -count=2 -shuffle=on` | ok |
| `go test ./internal/...` | **132 packages ok, 0 failures** |
| `go test . -run 'TestChaos133\|Upstream' -count=2 -shuffle=on` | ok |
| `go test ./internal/upstream/ -run TestChaos133` | 12/12 pass, 16 ms |
| `go run ./cmd/contractcheck impact -base origin/main` | no contract code paths touched |
| `python3 docs/agent-context/check.py` | exit 0 |
| `golangci-lint run --new-from-rev origin/main` (v2.15.0, installed with the `go.mod` toolchain, the version [pr-fast-gate.yml](../../.github/workflows/pr-fast-gate.yml) pins) | clean — after it found one real issue, below |
| `golangci-lint run` full tree, **compared against the same run on `origin/main`** | **175 findings on each side, and per-linter totals identical for all 14 linters** |

The incremental pass is worth one sentence because it earned it: on its first
run against the final tree it failed with
`SA1019: go/parser.ParseDir has been deprecated since Go 1.25 … ParseDir does
not consider build tags when associating files with packages`, in the AST gate
this round added. The deprecation names a real hazard for a gate of this kind
— a package that later splits into build-tagged files would have had some of
them silently dropped from the inventory, and a gate that inspects nothing
passes. The helper now enumerates the directory and calls `parser.ParseFile`
per file, and asserts it found at least one, so emptying the inventory fails
instead of passing. Recorded rather than quietly fixed because it is this
round's own lesson applied to itself: a check that cannot fail is not a check.

The full-tree comparison matters because `cyclop`, `funlen` and `gocognit`
attribute to a function's DECLARATION line, so `--new-from-rev` cannot see a
function this change made more complex. It did not: the only two findings
naming a changed file are `metrics.go`'s pre-existing
`gocognit 51 of handleMetrics` and `errcheck` on a bare `fmt.Fprintf`, both
present on the base at the same values one line higher (the import this change
adds shifted them). The handful of *other* rows that differ between the two
sorted lists are a sampling artifact of `max-same-issues: 3` — a different
file set truncates a different subset of the same pre-existing issues, which
is why the counts are pinned while the samples are not. **No finding anywhere
names `internal/upstream/upstream.go` or any `chaos133_*` file.**

### Mutation testing — 11 mutations, 10 caught, 1 probabilistic

| # | Mutation | Caught by |
|---|---|---|
| M1 | the view's open arm permits any non-negative interval | both oracles |
| M2 | the view refuses half-open | both oracles |
| M3 | the view refuses open unconditionally | three gates + both oracles |
| M4 | `halfOpened` is true for every racing caller, not the CAS winner | `HalfOpenEntryIsCountedOncePerWindow` — **4 of 5 runs** |
| M5 | the counter is charged on every admit instead of per window | `EligibleChargesTheRetryWindow` |
| M6 | the view re-anchors the trip stamp (CHAOS-84's write) | `PermitsDoesNotReanchorTheTripStamp` |
| M7 | the view uses the transitioning predicate (the original defect) | all three defect gates + the full oracle |
| M8 | the request path uses the pure predicate (nothing ever recovers) | three gates |
| M9 | the view drops the probe gate | `EligibleViewMirrorsEligibleAcrossEveryGate` |
| M10 | the view drops the credential gate | `EligibleViewMirrorsEligibleAcrossEveryGate` |
| M11 | the half-open arm reports a transition on every call | two gates |

**Two mutations earned their keep, and in opposite directions.**

- **M9 and M10 survived the first oracle**, which varied only the breaker —
  the axis the fix touched. A view predicate that *copies* two gates can drift
  on either of them, and the drift is not cosmetic: `Eligible` is what
  `/api/diagnose` turns into `usable_count` and `OK`, so a view that ignored
  the credential gate would report a parent whose sealed credential this node
  cannot unwrap as a usable egress path — the exact misreport that row's
  comment says it exists to prevent. The oracle was widened to the full
  cross-product.
- **M3 (as first written, removing an explicit `since >= 0` guard from
  `Permits`) survived everything**, and the right response was not another
  test: the guard was unreachable, because `since > cb.timeout` already
  excludes a negative interval for any non-negative timeout. The statement was
  removed and the reason recorded in the function's comment. A mutation that
  cannot be killed is sometimes telling you the code is dead, not that the
  suite is thin.
- **M4 remains a probabilistic pin and is labelled as such in the test.** Only
  a caller that observes `circuitOpen` and then **loses** the CompareAndSwap
  can expose a `halfOpened` that is not the CAS result, and nothing in this
  package can schedule that interleaving on demand; the barrier and 64 trials
  catch it 4 times in 5. The residual it leaves is bounded to a few extra
  counter increments and log lines inside a single retry window — never a
  behaviour change — which is why it is recorded rather than engineered around.

---

## 10. Residual risk

- **M4's window** (above): a true concurrent burst at the instant a retry
  window opens could over-count that window. Bounded to observability noise.
- **The parked half-open state remains reachable** and is now diagnosable
  rather than prevented (§7). An operator who does not look at the counter
  still cannot tell parked from probing from the `circuit` field alone, and
  the counter has **no recency of its own** — the WK-5 / CHAOS-59 /
  CHAOS-123 / CHAOS-124 / CHAOS-126 shape, one plane further in. A
  last-transition timestamp would close it; it needs the API field this round
  refused.
- **`PX-9` stays open**, re-rated LOW with the posture argument recorded. It
  becomes a defect the moment the pool gains a parent-required mode.
- **`Effective()` is still not pure** in its other half: it writes
  `modeLast`/`modeSince` through `noteMode`. That is its purpose (mode
  observation with a transition stamp) and is untouched, but it means
  "`Effective()` has no side effects" is still not a sentence anyone may write.
- **The breaker is per-process.** A cluster of data planes each discovers a
  down parent independently and each spends its own retry window, so a parent
  recovering sees up to one retry per node per reset timeout. Unchanged by
  this round and correct for a per-node breaker; worth stating because the new
  counter is per-node too.
- **`HalfOpenEntriesTotal` is package-global**, not per-entry or per-pool: it
  answers "how many retry windows opened" for the process, not "for which
  parent". The log line names the parent; the metric does not. A labelled
  metric is the natural next step and was not taken here because the
  exposition in `metrics.go` is unlabelled throughout for this pool
  (`culvert_upstream_direct_fallback_total` has the same shape).

---

## 11. Carried forward

1. **Give the half-open state a recency**, so a parked breaker is visible
   without differencing a counter. The cheap form is a last-transition
   timestamp on the status; the honest form needs the API field this round
   refused, and that refusal expires as soon as another round is already
   touching the upstream OpenAPI surface.
2. **The class audit was RUN, and the shape it searched for is stated.** Not
   "we looked everywhere" (CHAOS-84 §8c): the search was every non-test
   `func (recv) <Name>(` in the tree whose name reads as a question —
   `Allow*`, `Permits*`, `Eligible*`/`eligible*`, `Available*`, `Ready*`,
   `Should*`, `Is[A-Z]*`, `Can[A-Z]*`, `Has[A-Z]*`, `Enabled*` — and whose
   body contains `CompareAndSwap`, `.Store(`, `.Add(`, `.Swap(`, `.Lock()`,
   `= append(` or a `.Set[A-Z]` call. **18 hits.** Fourteen are benign by
   inspection: `.Lock()` taken to read a field consistently
   (`internal/session` `IsRevoked`/`IsUserRevoked`, `internal/lockout`
   `Allow`, `internal/idpmeta` `Enabled`, `internal/mcp/livetier`,
   `cmd/culvert-maint`) and `= append(` building a returned slice
   (`auth_idp.go`'s four `Enabled*Providers`, `internal/supportmetrics`
   `Eligible`). Two are `internal/admission` `Allow`/`AllowClusterAware`,
   whose `.Add(` is the admission decision's own counter — correct for a
   limiter's decision function, and **not reachable from a status surface**
   (the engine's snapshot readers do not call it). The remaining two are this
   round's, now explicit: `upstream.AllowRequest` performs the transition and
   says so in its name, and `upstream.eligible` charges the retry-window
   counter. **The CDR breaker's `Available` is the control** — it is the one
   predicate in the tree that was deliberately built not to consume, and every
   one of its status callers says so inline. What the audit does NOT cover:
   predicates whose write is in a helper one call deep, since the search reads
   only the function's own body.
3. **`Pool.HealthCheck` and the breaker never speak.** The periodic probe
   knows the parent is reachable and the breaker does not learn it; the
   breaker knows requests are failing and the probe does not learn it. Each
   gate is independently defensible (`eligible` requires both), but it means a
   parent can be probe-healthy and circuit-open indefinitely with nothing
   reconciling the two views, and the only reconciler is a request. Whether
   the probe should charge the breaker is a design question with a real
   argument on each side and belongs to the round that takes it.
