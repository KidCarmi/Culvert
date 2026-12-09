# Chaos engineering review — 2026-12-05

Reviewer: Culvert Chaos Engineer (automated round). Base revision `d491e00`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-134**, in a committed placeholder row as commit one
(`f1855fe`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-126` is the highest
id anywhere on `origin/main` at `d491e00`; 127–133 are held by open pull
requests (#2015 and #2075 both took `127`, #2119 `128`, #2125 `129`, #2133
`130`, #2155 `131`, #2175 `132`, #2226 `133`). This round took 134 and did not
move.

Scope: **the admin audit trail's own loss accounting** — what happens to the
"who changed what" record of a node whose configured audit log could not be
opened, from `auditAdd` through the deferred open to process exit. The domain
is the one `ST-8`/`CHAOS-24` established the counter for, re-entered at the
exit the deferred open added after that counter was written.

---

## 1. Executive summary

`internal/audit` is one of the better-accounted sinks in the tree. It states
its contract in its own words — *"count EVERY failure, log only the FIRST"*
(`internal/audit/audit.go:72`) — it charges a short write as well as an error
(`persistEntry`), it repairs a line fragment rather than letting one loss
become two, it separates the failure observer from the success observer so
"silence is not recovery", and a later round gave it a deferred open so a
configured log that was unopenable at startup no longer costs the entries
recorded in between.

That deferred open is where the hole is. It keeps up to `MaxRing` (500) entries
in RAM for the configured path and documents, at `deferred.go:23`, that
*"Entries the backlog had to discard are charged to WriteErrors when the file
opens"*. **When the file opens was the only exit that charged.** `Close()` —
the `audit-log-close` shutdown hook at order 135 (`main_shutdown.go:566`) —
executed

```go
deferredPath, backlog, backlogDropped = "", nil, 0
```

(`internal/audit/audit.go:254`) with no `countWriteErrorsN`, no log line and no
observer call. A node that exited while its configured audit log was still
unopenable therefore destroyed every entry the backlog was holding **and** the
count of the ones it had already evicted, and `WriteErrors()` — documented as
the operator's count of entries missing from the durable trail and surfaced on
`/api/stats`, `/healthz` and `/metrics` (`internal/audit/audit.go:140`) — read
**0** through the whole loss. Nothing anywhere, at any time, recorded that the
gap existed.

Measured on the production path (`TestChaos134_ShutdownDiscardReportReachesALiveLog`,
pre-fix): the configured path unopenable, `armAuditDeferredOpen` armed, four
entries through `auditAdd`, the **real** late shutdown registry run —
**`WriteErrors()` 0, no log line, 4 admin-action records gone.**

What makes this the shape this register keeps finding is that the process
announces the opposite. `armAuditDeferredOpen` logs, at boot, *"entries
recorded until it opens are kept and written to it first (up to the newest
500)"* (`audit_persist_retry.go:133`). The operator who then does exactly what
the pre-deferred-open documentation told them to do — fix the mount, restart
the proxy — has that promise broken in silence, and the restart is the *most*
likely way out of the state, because it was the only documented one for most
of this product's life.

Three secondary arms cleared the same state uncounted: the re-arm on a
different path (`deferred.go:129`) and both "another writer is live" arms
(`:151`, `:177`). They are defensive today — main arms once, at its boot site,
and in production nothing but `TryDeferredOpen` installs a writer after that —
and they are now charged so the accounting does not depend on that staying
true.

---

## 2. Failure scenarios

| # | Injected fault | Pre-fix behaviour | Expected |
|---|---|---|---|
| S1 | Audit volume not mounted at boot; admin actions audited; `SIGTERM` | Backlog (≤500 entries) destroyed by the shutdown hook. `WriteErrors()` 0. No log line. No alert. Admin UI had been rendering the entries from the volatile ring the whole time. | The entries are gone — that is inherent — but the gap is counted and reported once, durably. |
| S2 | Same, but the window outlasted the 500-entry bound | `backlogDropped` (the already-evicted count) destroyed too, so even the *magnitude* of the overflow was lost. The only exit that would have charged it was the open that never happened. | Charge kept + evicted. |
| S3 | Same as S1 on a node that had **already** reported one durable-write failure earlier in its life | Identical silence. Any design that routed the report through the existing one-shot gate would also have been silent here. | The report is not gated by the one-shot: it is a one-off event, not a per-write failure. |
| S4 | `SIGKILL` / OOM / kernel panic in the same window | Entries lost, nothing logged. **Not fixed and not fixable here** — no hook runs. | Residual risk, recorded in §10. |
| S5 | Volume becomes writable, the retry loop opens the file, then `SIGTERM` | Correct before and after: the backlog was written at the open, so the Close that follows charges nothing. | Unchanged. Pinned as a control. |
| S6 | Healthy configured log, ordinary shutdown | Correct. | Byte-for-byte unchanged. Pinned as a control. |
| S7 | No audit log configured at all | Correct — the operator chose a volatile trail. | Charges nothing. Pinned as a control. |

---

## 3. Risk matrix

| Id | Finding | Likelihood | Impact | Risk | Status |
|---|---|---|---|---|---|
| AU-74 | The deferred-open backlog's shutdown exit destroys up to 500 admin-action records with `WriteErrors()` reading 0 and no log line anywhere — CWE-778, in the file that owns the counter | MED (needs an unopenable audit path at boot plus a restart, which was the documented recovery) | HIGH (the compliance record of a window loses its only evidence that it is incomplete) | **HIGH** | **CLOSED** |
| AU-75 | The re-arm and superseded arms clear the same state uncounted | LOW (defensive; one arming site in production) | MED | LOW | **CLOSED** (same chokepoint) |
| AU-76 | A **runtime** write failure (read-only remount, ENOSPC after a healthy open) is counted but the entries are not retained, although the startup path retains the same entries for the same operator fix | MED | MED | MED | **OPEN by attribution** — §8 |
| AU-77 | A `SIGKILL` in the deferred window loses the backlog with no hook to charge it | MED | MED | MED | **Residual** — §10 |

---

## 4. Recovery assessment

- **Automatic recovery, unchanged:** `startAuditOpenRetry` re-attempts the
  configured path on a 10 s → 2 min jittered backoff for the life of the
  process, and `TryDeferredOpen` writes the backlog in order *before*
  publishing the sink, so the ordinary recovery is still lossless and still
  needs no human.
- **What this round changes:** the *other* branch of that race. The process may
  exit before the path becomes writable, and that branch is terminal — there is
  no later recovery to observe and no state worth latching. The honest
  behaviour for a terminal loss is to make it exactly countable and to say so
  once, which is what shipped.
- **Deterministic:** the charge is `len(backlog) + backlogDropped`, taken under
  the same lock that clears them, so it cannot race a concurrent `Add`.
- **Ordering:** the report is emitted from the hook at order 135 while the log
  closer is order 140, so it lands in a live sink. The register already records
  the opposite mistake one hook away — the flush-phase post-mortem written into
  a sink the last flush hook had just closed — so this is pinned by a main-side
  gate rather than asserted.

---

## 5. Operational impact

Before: an operator who found their audit log empty for a window had no way to
tell whether nothing had happened or whether the record had been thrown away.
Every surface agreed the trail was complete: `WriteErrors` 0 on `/api/stats`,
`/healthz` and `/metrics`, no `storage_write_failed` alert, no log line, and an
admin UI happily rendering the entries from the volatile ring right up to the
restart that deleted them.

After: one `ERROR audit log:` line in the operator's log file naming the count
and the configured path, plus an exact counter for whatever still reads it
during the remainder of the shutdown. The counter is deliberately *not* the
deliverable here: by the time this hook runs the admin UI is down (order 70)
and nothing is scraping. The log line is the only artifact that outlives the
process, which is why it is not behind the one-shot gate.

No new configuration, no new endpoint, no new background work, no change to the
healthy path.

---

## 6. Security impact

The audit trail is the control that answers "who changed what, and when". The
package's own CHAOS-24 note already spells out the threat: *"An attacker who
can fill the volume could therefore switch off durable audit logging and then
act with the record surviving only in a 500-entry buffer they can evict by
generating further events"* — and `/api/auth/login` audits `auth.lockout`
**unauthenticated**, so that eviction is reachable without credentials.

This round closes the same class one step further along: with the deferred open
armed, the eviction count itself was discarded at exit, so an adversary who
drove the backlog over its bound and then waited for (or caused) a restart left
behind a trail whose **own loss counter said nothing was lost**. CWE-778
(insufficient logging), OWASP A09:2021. The fix does not restore the entries —
they were never durable — it makes the gap impossible to miss, which is the
property an investigation needs.

Not a privilege, authentication or data-path change. No new attacker-reachable
surface: the new code runs only on an exit that discards a non-empty backlog,
and the one unbounded quantity involved (`n`) is charged in a single call
rather than a loop, per the DoS note `countWriteErrorsN` already carries.

---

## 7. Shipped

1. **`discardBacklogLocked`** (`internal/audit/deferred.go`) — the single way
   the deferred-open state is cleared without being written. Returns the
   configured path and the number of entries destroyed: still-waiting plus
   already-evicted.
2. **`chargeDiscardedBacklog`** — charges the counter and emits one dedicated,
   **ungated** line. Not behind `writeErrLogged` (see §9 mutation 2). Does not
   call the write-failure observer (see "Refused" below).
3. **Every exit routes through the pair:** `Close()` (the reachable one), the
   re-arm on a different path, and both superseded arms in `TryDeferredOpen`.
   All charge with `mu` released.
4. **`countWriteErrorsN` composed, not changed:** split into
   `chargeWriteErrors` + `logFirstWriteFailure` + `notifyWriteFailure` so the
   new path can take the counter without the one-shot line. The existing
   caller's behaviour is byte-for-byte identical.

### Refused, with reasons

- **Calling the write-failure observer from the discard.** It latches "this
  node's durable writes are failing" and is cleared only by an *observed*
  successful write, so a terminal discard would pin a degraded state nothing
  can clear; it also hands an alert to a new goroutine, which is a side effect
  this shutdown sequence has not had at order 135. The unwritable sink is
  already reported for the whole window by the `audit_log_persistence`
  operator-contract row, which reads `PersistActive()`. What was missing was
  the magnitude. Pinned as a control gate so a later change cannot add the
  latch without reading this paragraph.
- **A final open attempt inside `Close`.** If the path is unopenable it is
  unopenable; a shutdown hook is the wrong place to discover otherwise, and it
  would add filesystem I/O to a budgeted phase for no expected gain.
- **Writing the backlog somewhere else at exit** (a side file, the ring dump).
  That is a durable-sink *location* decision — retention, permissions, backup,
  cluster sync — of exactly the shape the register already leaves to the owner
  for the cluster audit trail. Not taken unilaterally.
- **Retaining runtime write failures** (AU-76). Real, and deliberately left as
  an attributed open row rather than folded into this PR; see §8.

---

## 8. Left open by attribution

**AU-76 — the retention asymmetry between a startup failure and a runtime
failure.** A configured audit log that cannot be opened **at startup** now
keeps its entries and writes them when the path recovers. The *same* volume
going read-only or full **after** a successful open destroys every entry for
the duration: `persist` is non-nil, so `Add` never reaches `backlogLocked`
(`internal/audit/audit.go`), `persistEntry` charges the loss and the entry is
gone. Same mount, same operator fix, opposite outcome — and the runtime case is
the more common one.

It is not folded in here because a faithful fix changes the durable path's
ordering contract, not just its accounting: the file must keep `Add` order, so
a sink that has failed once has to queue and flush in order on recovery rather
than interleave, which means a degraded latch on the write path and a flush
that is not free. That is a design decision for the owner, with a measurable
cost on the admin plane, and it should not ride in on an accounting fix.
Evidence is above; no behaviour was changed for it in this round.

---

## 9. Verification

Commands and results are recorded in the PR body for the exact SHA. Summary:

- `go build ./...`, `go vet ./internal/audit/` — clean.
- `go test ./internal/audit/ -count=1 -race` — pass (whole package, not just
  the new gates).
- `go test . -run 'Audit|Chaos134|Shutdown|Storage' -count=1` — pass.
- `gofmt -l` — clean.

**Mutations verified RED** (the point of the gates, not their count):

1. **Pre-fix `Close`** (the one-statement clear restored): four owner-side
   gates fail, and the main-side gate fails on the measured `WriteErrors() = 0`
   after a real late-registry run. This is the defect, reproduced.
2. **The report routed through `countWriteErrorsN`** — the obvious-looking
   alternative: three gates fail, including
   `TheDiscardLineSurvivesAnEarlierWriteFailure`, which is the one that matters.
   Under that design a node which had already reported one write failure logs
   **nothing** about the discard, because the one-shot gate is already consumed
   — the defect with an extra step. The observer-restraint control fails too.

**Controls** (the cheap ways to pass gate 1 are to charge indiscriminately, so
these refuse that): a backlog the deferred open actually *wrote* is not charged
by the `Close` after it; a healthy configured log charges and logs nothing; an
unconfigured trail is not a loss; a zero-sized charge is a no-op; a same-path
re-arm discards nothing.

**Not run:** the full aggregate CI suite and the hosted gates for this SHA, and
the long-form `-shuffle`/`-count=N` cumulative run. A passing local check is
not a passing merge gate.

---

## 10. Residual risk

- **`SIGKILL`, OOM-kill, kernel panic or power loss in the deferred window**
  (AU-77). No hook runs, so nothing is charged and nothing is logged. Inherent
  to a RAM backlog; the only closure is a durable backlog, which is the owner
  decision §7 declines to take unilaterally. The ordinary SIGTERM path, the
  Docker stop path and the cluster drain path all run the hook.
- **The entries themselves are still lost.** This round makes the loss exactly
  countable and reported once; it does not make it recoverable. A deployment
  that cannot tolerate the gap should make the audit volume a startup
  precondition rather than rely on the retry.
- **AU-76** above: the runtime-failure branch retains nothing, so the counter
  there is still the whole of the operator's evidence.
- **`/metrics` cannot observe this charge.** By design — the scrape surface is
  down two hooks earlier. An operator who monitors only Prometheus and not the
  application log will not see it. Said plainly in §5 rather than papered over.
