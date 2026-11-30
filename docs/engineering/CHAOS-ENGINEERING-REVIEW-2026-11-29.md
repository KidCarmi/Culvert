# Chaos engineering review — 2026-11-29

Reviewer: Culvert Chaos Engineer (automated round). Base revision `52a2e95`
(`origin/main`), clean worktree at branch point, branch
`claude/serene-cerf-sjp517`. The register
[roadmap/CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md)
stays the index.

Id claimed: **CHAOS-132**, in a committed placeholder row as commit one, before
any code, checked against `origin/main` rather than the working tree per the
register's 2026-09-25 amendment. `CHAOS-126` is the highest id anywhere on
`origin/main` at `52a2e95`, and `CHAOS-127` … `CHAOS-131` are each held by an
**open PR** (#2015, #2119, #2125, #2133, #2155) — exactly the case the
amendment exists for — so this sweep did not take the next id after main's
highest. No other open PR is a chaos sweep. This sweep took 132 and will not
move.

Scope: **the maintenance plane's reading of the traffic verdict.** The
SIMULATE list's *ClamAV unavailable*, *unexpected restart*, *node reboot*,
*unexpected startup order* and *recovery failure* rows, aimed at the newest
decision in the tree: `UPG-901` answered "which readiness does an upgrade
require?" on 2026-11-28, and `AGT-010` (runtime recovery) and `AGT-900`
(`resume_interrupted_gate` by default) landed in the days either side of it.
Three contracts, decided within a week, now share one answer between two
different questions.

---

## 1. Executive summary

`/ready` answers **one** question — *should this node take traffic?* The
maintenance agent reads that same answer as if it answered a **second** one —
*is this image at fault?* — and for two code paths the second answer is acted
on with **no operator in the loop**: the image is replaced.

For four of the five critical rows the two questions coincide.
`session_secret`, `config_snapshot_validator`, `shutdown` and `startup` are all
about this image or state only it writes, and putting back another image is
evidence-based recovery. For the fifth they do not. `clamav` is critical
because scanning must fail **closed** (`CHAOS-116`): a node that cannot reach
the daemon must not serve unscanned traffic, and that 503 is right and does not
move in this PR. But clamd is a **separate container** reached over TCP
(`-clamav-addr tcp:clamav:3310`, [docker-compose.yml](../../docker-compose.yml)
line 159), with its own `restart: unless-stopped`, its own OOM, its own
`/var/lib/clamav` volume and a signature load the compose file's own
healthcheck allows `start_period: 300s` for ("first run downloads ~250 MB of
signatures", line 52). Nothing the proxy image does causes any of that, and no
image change cures it.

`readiness_classes.go` states the distinction itself, two paragraphs above the
table that breaks it:

> The degraded rows report the ENVIRONMENT of the image (a CA that expired, a
> control plane that does not answer, a feed origin, a port another process
> holds, a quarantined state file), not whether the image works. A degraded row
> that made maintenance fail would make every upgrade of a data plane fail
> during a control-plane outage, **and would make runtime recovery roll back an
> image that is not at fault.**

`UPG-901`'s own amended record repeats it as the owner's reason for choosing
classes. The sentence is true of `clamav` too, and `clamav` is critical.

**Measured on the production handler** (`readiness_scope_chaos132_test.go`,
`handleReady` with a scanner whose dial is refused — an OOM-killed, restarting
or signature-broken daemon):

| | measured |
|---|---|
| `/ready` status | **503** |
| `clamav` row | `status=fail`, `class=critical` |
| agent probe (`health.Probe.Run`) | `ReadyOK=false`, `Failed()=true`, `Degraded=[]` |
| probe against a 200 carrying the same row | `ReadyOK=false` ("but critical row(s) failing: clamav") |

From there, two paths change the image by themselves.

**CHAOS-132a (HIGH) — three minutes of a clamd outage put back the image the
last upgrade replaced.** With `runtime_recovery = restore_last_gated`, the
observer's tick maps `!hr.ReadyOK` to a sample with reason `not_ready`
(`runtime_observer.go:204`), `noteRuntimeSample` counts
`RuntimeRecoveryStreak = 3` consecutive such samples of one container and
image, and the worker retags and `compose up`s the image that change replaced.
`minRuntimeHealthInterval` is **one minute**, so the floor is **three
minutes** of clamd being unreachable. The recovery cannot start a daemon in
another container, so the restored image is *also* `not_ready`; the attempt
counter stops it at `MaxRecoverAttempts = 2`, and the node is left running an
image **the operator never installed**, with the actual fault untouched. The
one piece of evidence the trigger needed — whether the answer implicates the
image — was not on the wire.

**CHAOS-132b (HIGH) — a host reboot cost an upgrade's target its image, durably.**
`resume_interrupted_gate` became the default under converge on 2026-11-29
(`AGT-900`). A failed resumed gate calls `resumeFailed`
(`reconcile_resume.go:178`), which writes `RollbackArmed = true` **to the
journal** and then finishes the rollback in the same start: tag the prior,
`compose up`. The arming is durable, so an agent that dies mid-way leaves the
node committed to the older image at the next start. A reboot is the worst
possible moment for a gate that cannot tell a broken image from a cold
dependency: **Docker's restart policy does not honour `depends_on`** — the
compose file's `clamav: condition: service_healthy` applies to `compose up`,
not to the daemon restarting containers at boot — so the proxy answers while
clamd loads signatures, and the gate has **30 seconds**.

**CHAOS-132c (MED, reported not fixed) — the probe budget is a hard-coded 30 s
against the project's own 300 s expectation, with no operator override.**
`newServer` in `cmd/culvert-maint/main.go:504` builds every `health.Probe` with
"Defaults applied by `Probe.withDefaults`". Measured: `Budget=30s`,
`PollInterval=2s`, `RequestTimeout=3s`, and against a port nothing listens on,
`ready_timeout` after **15 attempts in 28.0 s** — against a `start_period` of
`300s` that this repository wrote for the same daemon. This is 132b's enabler,
and on its own it is why a **restore or data rollback that actually succeeded**
is reported `health_failed`: those flows run `compose down` first (see
`settle.go`'s own note), `compose up` *does* honour `depends_on`, so the proxy
container is not even started for the first 30 s. No image moves there — the
restore stage is `ContinueOnError` and the data stays committed
(`handlers_d16b.go:936`) — so the cost is a misinformed operator, which is the
input to the next decision they make.

### What shipped

Each critical `/ready` row now carries a **fault scope**, `image` or
`environment`, from one table covering exactly the critical rows; `clamav` is
the only `environment` one. **No verdict moves.** `/ready` still answers 503
for every failing critical row, and every maintenance **gate an operator asked
for** still refuses to pass one, whatever its scope — `UPG-901`'s forbidden
transition "a maintenance gate passing on a 2xx whose body lists a failing
critical row" is *strengthened* in wording and unchanged in behaviour. The
narrowing applies only where nobody asked:

* the observer records such a sample `unhealthy` with the reason
  `not_ready_environment` — the state, the log line and `GET /v1/status` are
  unchanged — and it counts toward no recovery streak and breaks one;
* a resumed gate that fails that way arms nothing, calls no Docker and keeps
  its record, reporting `recovery_required` /
  `resumed_gate_environment_not_ready`. It does **not** adopt the target: the
  gate did not pass, and an operator still gates it once the dependency is
  back. Changing nothing is the conservative action here, and it is the only
  one that does not commit the node to an older image on evidence that names
  nothing in the image.

Fail-closed in every direction this build cannot attribute: a transport
failure, a body that is not the readiness JSON, a critical row with **no**
scope (a proxy image older than this), an **unknown** scope, and **any**
image-scoped failing critical row all behave exactly as before, each pinned by
a negative control.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| 1 | clamd container OOM-killed, restarting; `runtime_recovery` on, interval 1 m | 3 samples → `runtime.recover` retags and starts the previous image; still not ready; 2 attempts spent; node left on an uninstalled image | sample is `unhealthy/not_ready_environment`; streak stays 0; no Docker call; node stays on the installed image and out of rotation |
| 2 | `/var/lib/clamav` corrupt; clamd will not start at all | as 1, indefinitely until the cap | as 1; the clamav row, the alert and `culvert_clamav_*` carry the real fault |
| 3 | Host reboot after an upgrade was interrupted at its gate | proxy answers while clamd loads; gate times out at 28 s; `rollback_armed` written **durably**; prior tagged and started | nothing written, nothing armed, no Docker call; record kept; `recovery_required/resumed_gate_environment_not_ready` |
| 4 | The new image genuinely cannot reach clamd (changed default, broken client) | upgrade gate fails → inline rollback | **unchanged**: an operator-initiated gate still refuses; the runtime observer will not downgrade on it (see residual risk 1) |
| 5 | Proxy image is broken and does not listen | gate fails, recovery/rollback acts | **unchanged**: a transport failure names no row, so nothing is attributed to the environment |
| 6 | Proxy image older than this change | — | **unchanged**: critical rows arrive with no scope and read as the image's |
| 7 | Restore / data rollback with clamav recreated | succeeded restore reported `health_failed` at 30 s | **unchanged — CHAOS-132c is reported, not fixed** |
| 8 | A control-plane outage on a DP node | `cp_poll` is degraded: a warning, no gate failure | unchanged |

## 3. Risk matrix

| Id | Severity | Likelihood | Blast radius | Autonomous | Durable | Status |
|---|---|---|---|---|---|---|
| 132a | HIGH | Medium (needs `runtime_recovery` on, off by default) | One node per clamd outage; fleet-wide if the outage is (shared sidecar, bad signature push) | Yes | Yes (the retag persists) | **fixed** |
| 132b | HIGH | Medium-high (`resume_interrupted_gate` is on by default; a reboot is routine) | One node per reboot that interrupted an upgrade | Yes | Yes (`rollback_armed` on disk) | **fixed** |
| 132c | MED | High (any restore/data rollback that recreates clamav; any reboot) | Operator misinformed; 132b's enabler | No | No | **reported** |

## 4. Recovery assessment

* **Automatic recovery, before:** the one automatic mechanism aimed at this
  state *was* the defect. Both paths "recovered" by replacing a component that
  was not broken, and neither could reach the one that was.
* **Automatic recovery, after:** none is attempted, by design. A dependency
  outside the image is cured by the dependency coming back: clamd's own
  `restart: unless-stopped` and `freshclam` do that, and the proxy's status
  probe re-observes it on its TTL, so `/ready` returns to 200 and the node
  re-enters rotation with no agent action at all. The agent's job here is to
  not make it worse.
* **Manual recovery, after:** for 132b the operator gates the target once the
  dependency is back — the record is kept and `GET /v1/status` names it, which
  is the same hand-off every other unproven gate uses. Nothing new to learn.
* **Recovery that is still needed:** an image genuinely at fault still gets the
  full ladder — gate failure, inline rollback, runtime recovery — because every
  answer that implicates the image is untouched.

## 5. Operational impact

* `GET /v1/status` `runtime_health.latest.reason` gains one value,
  `not_ready_environment`. `state` stays `unhealthy`, so an operator watching
  state sees no change and loses no signal.
* The reconcile reports one new reason,
  `resumed_gate_environment_not_ready`, in the record and the
  `reconcile.startup` operation result.
* `health.Result.ReadyDetail` — which lands in the stage output, the operation
  log and the health summary — now names the rows and says so:
  `…; environment-scoped critical: clamav; no row implicates the image`.
* `/ready` gains one field on critical rows only. A consumer that reads the
  status code and the top-level `status` is unaffected;
  [docs/OPERATIONS.md](../OPERATIONS.md) documents the field, the table and the
  two consumers whose outcome it changes.

## 6. Security impact

* **The traffic posture does not move.** `clamav` stays critical, `/ready`
  stays 503 while the daemon is unreachable, and a node that cannot scan still
  never serves unscanned traffic. `CHAOS-116`'s fail-closed decision and
  `/ready?strict=1` are untouched. The negative control
  `TestChaos132_ScopeChangesNoVerdict` fails the build if any scope ever
  changes a verdict.
* **A silent downgrade is a security event, not only an operational one.** The
  behaviour removed by 132a/132b put a node on an *older proxy image* with no
  operator action and no approval — reintroducing whatever that image's
  successor fixed. The node also had **no** reason to be downgraded: the
  evidence named a daemon in a different container.
* **Disclosure:** the new field is a two-value enum from a static table on an
  unauthenticated endpoint. It adds nothing a reader could not derive from the
  row name and its status, the details are unchanged fixed strings, and the
  gate asserts no non-critical row publishes a scope and that no row's detail
  leaks an address or a dial error.
* **Trust boundary:** the agent reads the scope from the network, so a party
  that could answer on `health_base_url` could claim `environment`. That buys
  only the *withholding* of an image change — never a pass, never an adopt —
  and `health_base_url` is a host-published loopback endpoint by contract. A
  party that can answer there can already fake a 200.

## 7. What was refused, with reasons

* **Reclassifying `clamav` as degraded.** It would un-gate traffic and serve
  unscanned requests. `CHAOS-116` decided this; the 503 is correct.
* **Letting operator-initiated gates pass with a warning.** An upgrade, an
  image rollback and a restore health check are things somebody asked for, and
  "we could not verify this" is the right answer to give them. It would also
  cross `UPG-901`'s forbidden transition one day after the owner decided it.
* **A baseline probe before the change** (so the gate could ask "was this
  already failing?"). Strictly better evidence, and the sharper fix — but it
  adds a second probe, up to another 30 s, to every upgrade, and it is a new
  stage in a flow whose kill points are qualified row by row against real
  Docker. It belongs to its own change; recorded as residual risk 1.
* **A third probe state** for the reconcile. `probeReadiness`'s tri-state feeds
  `in.Probe` and the lifecycle model's differential test over 580,608 inputs. A
  fourth value would move a decision table that is not at fault, so the
  attribution is recorded on the case and read only by the resume path.
* **Making the probe budget configurable** (132c). It is the right fix and it
  is an operator-facing config key on the agent, with its own default,
  validation, status surface and documentation — a different change, and one
  whose default value is an owner decision. Reported with measurements instead.
* **A new alert.** A clamd outage already has `clamav_status` on the role-gated
  surface, the `/ready` row, `culvert_clamav_*` and the readiness state
  `unhealthy`. Another alert for the same fault is noise.

## 8. Required tests (all written, all run)

Proxy half — `readiness_scope_chaos132_test.go`:
`TestReadiness_EveryCriticalRowHasAScope` (the table covers exactly the
critical rows, and nothing else carries a scope),
`TestChaos132_ClamAVIsTheOnlyEnvironmentScopedCriticalRow`,
`TestChaos132_ScopeChangesNoVerdict` (the traffic negative control),
`TestChaos132_ReadyWhileTheClamdContainerIsDown` (the reproduction, on the real
unauthenticated handler, plus the disclosure control),
`TestChaos132_AnUnscopedCriticalRowIsTheImages` (the fail-closed direction of
the default arm, with the table entry restored in `t.Cleanup`).

Agent probe — `cmd/culvert-maint/internal/health/scope_chaos132_test.go`:
`TestProbe_EnvironmentScopedCriticalRow_GateStillFails`,
`TestProbe_EnvironmentOnlyIsFalseWhereverTheImageIsImplicated` (seven arms),
`TestProbe_EnvironmentOnlyIsFalseForAnUnreachableProxy`,
`TestProbe_OnlyTheLastAnswerIsAttributed`, `TestProbe_APassAttributesNothing`.

Runtime recovery — `cmd/culvert-maint/internal/server/runtime_env_chaos132_test.go`,
driving the real tick (`observeOnce` → `keep` → `noteRuntimeSample` → the
trigger), not a hand-made sample:
`TestChaos132_ClamdOutageNeverTriggersARuntimeRecovery`,
`TestChaos132_AnImageFaultStillTriggersARuntimeRecovery` (five arms),
`TestChaos132_AnEnvironmentSampleBreaksAnImageStreak`,
`TestChaos132_AHealthyNodeStillGates`.

Resumed gate — `cmd/culvert-maint/internal/server/resume_env_chaos132_test.go`:
`TestChaos132_ResumedGateArmsNoRollbackOverAnEnvironmentFault`,
`TestChaos132_ResumedGateStillRollsBackAnImageFault` (four arms),
`TestChaos132_ResumedGatePassesUnchanged`.

### Mutation testing

15 mutations, **13 caught**, 2 survivors, both **equivalent mutants**.

| | mutation | result |
|---|---|---|
| M1 | the observer has no environment arm | caught (reason `not_ready`) |
| M2 | `EnvironmentOnly` drops "named a critical row" | caught (unreachable proxy) |
| M3 | an environment row is not a critical row (the gate would pass) | caught |
| M4 | any non-empty scope counts as environment | caught |
| M5 | report the first answer, not the last | **survived — equivalent** |
| M5′ | *sticky* environment attribution accumulated across attempts | caught |
| M6 | the resumed gate arms the rollback anyway | caught |
| M7 | `clamav` is image-scoped after all | caught |
| M8 | the row is never stamped with its scope | caught |
| M9 | a degraded row is scoped too | caught |
| M10 | soften the sample's *state* as well as its reason | caught |
| M11 | treat an environment failure as a pass (adopt the target) | caught |
| M12 | `EnvironmentOnly` drops `!ReadyOK` | **survived — equivalent** |
| M15 | an unscoped critical row defaults to `environment` | caught |

Both survivors are mutations that **cannot change behaviour**: the assignment
M5 guards runs exactly once (the budget arm `break`s), and the fields M12's
term protects are only ever filled on the failing arm. They are reported rather
than papered over, and the honest conclusion is that two clauses are redundant
by construction — kept as defence in depth, now said so in the comment. The
mutation that *is* non-equivalent in that same area, M5′, is the dangerous one
(an earlier, more forgiving reading surviving into a later decision — the
CHAOS-126 shape), and it is caught by
`TestProbe_OnlyTheLastAnswerIsAttributed`.

## 9. Residual risk

1. **No baseline: the gate still cannot ask "was this already failing?"** The
   scope is a *static* attribution. If a new image genuinely breaks its path to
   clamd, the runtime observer now withholds a downgrade that would have been
   right. The traffic posture is unaffected (the node is 503 and out of
   rotation), an operator-initiated upgrade still refuses, and the alternative
   was a clamd restart downgrading a healthy image — but the sharper mechanism
   is a pre-change probe, and it is not here.
2. **The fix trades autonomous convergence for never converging on the wrong
   image, and that is the round's central judgement.** Before, a resumed gate
   that failed on clamd ended *converged* — on the previous image, wrongly, but
   the record was retired and the node was in a settled state. After, the gate
   checkpoint stays open (exactly as a crash inside the gate leaves it), so the
   next start reports rather than resuming, and the record waits for an
   operator. The node lands in the `target_live_ungated` posture slice 7 was
   added to improve on: the ungated target keeps serving, and it is out of
   rotation for as long as `/ready` answers 503. Nothing converges by itself
   once clamd returns. That is the right side of the trade — an autonomous
   action on evidence that names nothing in the image is worse than no action —
   but it is a trade, not a free win, and an operator-facing one.
3. **CHAOS-132c is not fixed.** A hard-coded 30 s budget against a `start_period`
   of 300 s remains, with no operator override. It still reports a succeeded
   restore or data rollback as `health_failed`, and it is still what makes the
   reboot window in 132b so wide.
4. **`clamav` is the only row that was asked this question.** `session_secret`
   is scoped `image`, which is the fail-closed answer, but the secret lives in
   the `/data` volume: a rollback does not fix a secret that could not be
   established either. Whether a persisted-state fault is the image's is a
   separate question this round did not open.
5. **No streak recency.** `NotReadyStreak` is in memory and has no timestamp, so
   an operator cannot tell a streak that stalled at 2 an hour ago from one
   building now. The `WK-5`/`CHAOS-59`/`CHAOS-123`/`CHAOS-124` shape, one plane
   further in.
6. **Nothing counts how often the narrowing fires.** An operator can read it off
   the reason in `GET /v1/status` and the log, but there is no counter, so
   "recoveries withheld this week" is not a number anyone has.
7. **Only the last probe answer is attributed.** Deliberate and gated, but it
   means a dependency that flaps *within* one 30 s budget is attributed by
   whichever state the last attempt caught.
8. **The scope is read from the network.** Bounded (it can only withhold, never
   pass) and the endpoint is loopback by contract, but it is one more field a
   compromised far end can choose.
9. **Real-Docker qualification not run.** `AGT-010` and `AGT-900` carry
   real-Docker qualification rows (`test/agt900-e2e`); this change is covered by
   unit gates and mutation testing only. Both narrowings need an owner decision
   regardless, and that qualification belongs with it.

## 10. Verification

Run on `go1.27.4` (root `go.mod` `toolchain`; `go env GOVERSION` = `go1.27.4`,
`GOTOOLCHAIN` = `auto`). Commands, results and gaps are reported in the pull
request, which is the record for the exact SHA. A focused pass is not aggregate
CI approval, and nothing here is permission to merge.
