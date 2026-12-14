# Chaos engineering review — 2026-12-14

Reviewer: Culvert Chaos Engineer (automated round). Base revision `6a2b9bf`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-143**, in a committed placeholder row as commit one
(`2d61885`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the
highest id on `origin/main` at `6a2b9bf`, but five higher ids are held by
**open, unmerged** pull requests — `CHAOS-138` (#2292), `139` (#2297), `140`
(#2304), `141` (#2313) and `142` (#2318) — so the highest claimed anywhere is
142 and this round took 143.

Scope: **the CDR runtime-enable sentinel considered as the sole durable record
of a security control**, and what a *read fault* on that one empty file does to
the operator's fail-closed instruction. The round was handed to us explicitly:
CHAOS-141 (#2313) swept this in passing, verified it at source, and recorded it
*"not claimed and not fixed here"*.

---

## 1. Executive summary

**CHAOS-143 (HIGH for the silence, MED for the disarmed control) — a read fault
on one empty file impersonated an operator who never enabled CDR, and nothing
anywhere said so.**

`cdrRuntimeEnabled` was `err == nil && !info.IsDir()`
(`cdrstore.go:455-458` at base). `os.Stat` fails for reasons that are *not* an
answer: `EACCES` after a volume remount or a `chown` that missed the data dir,
`EIO`/`ESTALE` on a failing or stale-handle mount, `ENOTDIR` when a bind mount
puts a regular file where the data directory belongs. Every one of them
collapsed into the **same value** as "the admin never enabled CDR", and the
error was discarded — never logged, never compared against the file's existence.

Three facts compose to make that reachable rather than theoretical:

1. **That file is the whole of the operator's decision.** On a deployment
   enabled through the GUI — `cdr.enabled` absent from YAML and CLI — the
   sentinel is the *only* durable record. `apiCDRConfigToggle` writes **no**
   config version by design (`cdr_ui.go:177`, the recorded exclusion pinned by
   `cdr_hygiene_no_versioning_test.go`), and CDR appears nowhere in
   `admin_settings.json`. There is no second copy to fall back to.
2. **The boot path takes the misread silently.** `loadCDR` consults the
   sentinel as the override that "takes priority" (`cdr_startup.go:27`); a false
   answer leaves `cdrCfg.Enabled` false and the loader returns at
   `cdr_startup.go:45` *before* the dial and before `ensureCDRHealthPoller` —
   no pool, no poller, and **no log line**, because the early return is the
   ordinary disabled path.
3. **The operator's fail-closed setting cannot engage.**
   `cdrUnavailableFailsClosed` is `cfg.Enabled && !cfg.CDRFailOpen()`
   (`cdr_proxy.go:665`), and its `cfg.Enabled` half is deliberately
   load-bearing and documented as such. With the sentinel misread,
   `cdrUnavailableOutcome` takes the `cdrPassSkipped("SKIPPED")` branch
   (`cdr_proxy.go:689`) and **every document is forwarded unsanitized**.

`fail_mode: closed` is the configuration for exactly the case where CDR cannot
run. A read fault on the enable marker *is* the case where CDR cannot run, and
it was the case that disarmed it.

**Nothing made it visible.** `checkCDR` returned `diagOK` with
`Message: "disabled"` (`diagnostics.go:2051-2057`) — byte-identical to the row
an operator who never wanted CDR sees. The authenticated diagnostics plane
*affirmatively reported OK* while document sanitization was off.

**The control is three files away and in the same fault.**
`LoadAdminSettings` separates `os.IsNotExist` from a read error on an existing
file and routes the second to `noteStateFileUnreadable`
(`admin_settings.go:350-367`): a loud log line, an authenticated diagnostics
row and a deferred `state_file_corrupt` alert — explicitly *without*
quarantining, because a rename could move a healthy file aside on a transient
blip. So a `/data` whose permissions broke on remount **pages on
`admin_settings.json` and says nothing at all** about the CDR control that just
disarmed itself, in the same boot, on the same volume.

### The fix

The sentinel read now has **three** answers instead of two
(`cdrRuntimeEnableState`), because an `os.Stat` failure is not a decision:

| state | when | behaviour |
|---|---|---|
| `cdrEnableAbsent` | stat succeeded and found nothing, **or** found a directory (the pre-existing `!IsDir()` case — determinable, so not a fault), **or** `os.IsNotExist` | CDR off, silent (unchanged) |
| `cdrEnablePresent` | stat found a file | CDR on (unchanged) |
| `cdrEnableUndetermined` | **any other** stat error | CDR off **and recorded**: loud log line + `noteStateFileUnreadable` → `state_file_cdr_enabled` diagnostics row + deferred `state_file_corrupt` alert |

`checkCDR` stops asserting `diagOK`/`"disabled"` when the enablement could not
be determined, and reports `enablement-undetermined` with an operator action
instead. A deployment that genuinely never asked for CDR is **byte-identical**
to before, on every surface.

---

## 2. Failure scenarios

| # | Fault injected | Current behaviour (base) | After |
|---|---|---|---|
| 1 | `ENOTDIR` — a regular file where the data dir belongs | CDR silently off; no log, no row, no alert | CDR off; log + diagnostics row + alert |
| 2 | `EACCES` — remount/chown missed the data dir | as 1 | as 1 |
| 3 | `EIO`/`ESTALE` — sick or stale-handle mount | as 1 | as 1 |
| 4 | Sentinel genuinely absent (fresh install, or admin toggled off) | CDR off, silent | **unchanged** — silent |
| 5 | Directory at the sentinel path | CDR off, silent | **unchanged** — silent |
| 6 | Sentinel present and readable | CDR on | **unchanged** |
| 7 | Any of 1–3 **plus** `fail_mode: closed` | documents forwarded unsanitized, `cdrPassSkipped` | **unchanged** (see §10 — recorded, not fixed) |
| 8 | Any of 1–3, admin checks the CDR diagnostics row | `ok`/`disabled` | `fail`/`enablement-undetermined` |

Fault injection note: the probes make the sentinel's **parent** a regular file,
so the stat fails with `ENOTDIR` for *every uid* — these tests must pass as
root, where a `chmod`-based `EACCES` is not refused. That is the injection the
sibling CDR suites already use (`cdr_2ec_tl2_red_test.go` R13,
`cdr_health_poller_runtime_test.go`). Nothing else is mocked: the sentinel
read, `loadCDR`, the state-corruption plane, the diagnostics rows and the
fail-mode decision are the production ones.

---

## 3. Risk matrix

| Dimension | Before | After |
|---|---|---|
| Likelihood | **Medium** — needs a filesystem fault on the data volume, but no adversary and no race; a remount, a bad `chown`, a misdirected bind mount or a sick disk is enough, and there is **no data-dir readability preflight** anywhere at boot to catch it first | unchanged (the fault is not prevented) |
| Detection | **None** — no log, no metric, no row, no alert; the one row that exists says OK | **Log + authenticated diagnostics row + `state_file_corrupt` alert** |
| Customer impact | Documents forwarded unsanitized; a CDR-licensed customer silently loses the control | unchanged in effect, but **attributable in minutes instead of never** |
| Security impact | **HIGH** — a disarmed content-sanitization control *and* a disarmed fail-closed instruction | unchanged posture, now visible |
| Data integrity | None — the file is only statted, never created, removed or renamed (pinned) | unchanged |
| Recovery | Manual and **undiscoverable**: fix perms, restart — but nothing tells the operator to | Manual and **named**, with the operator action on the row |

---

## 4. Recovery assessment

- **Automatic recovery: none, by design.** The sentinel is read once at boot;
  there is no re-read and this round did not add one (a periodic re-read is a
  new background worker and a new ownership question — see §10).
- **Manual recovery: fix the volume permissions or the mount, then restart.**
  That is now printed in the log line, in the `state_file_cdr_enabled` row's
  `OperatorAction`, and in the `cdr` row's own `OperatorAction`.
- **The file is not touched.** `noteStateFileUnreadable` deliberately does not
  quarantine, and the read path only stats — pinned by
  `TestChaos143_TheFaultedPathIsNotModified`, which asserts the blocking file's
  bytes are intact and that no entry was created beside it.

---

## 5. Operational impact

Before, the operational signature of this fault was *absence*: a CDR-enabled
appliance that boots, serves traffic, reports `cdr: ok (disabled)` and
sanitizes nothing. The admin-settings plane would page on the same volume in
the same boot, which actively misleads — it tells an operator the blast radius
is "GUI-saved admin settings", when CDR enablement was lost too.

After, the two planes agree: the same fault produces a
`state_file_cdr_enabled` row beside `state_file_admin_settings`, one
`state_file_corrupt` alert per kind, and a `cdr` row that no longer contradicts
them.

`/ready` is **unchanged**. `noteStateFileUnreadable` deliberately does not
touch `stateCorruptionByKind`, so the unauthenticated readiness probe and its
strict gating are untouched — this is a degradation to report, not a reason to
hold a node out of service, and that is the existing contract for this plane
(`state_corruption.go:173-178`), not a decision this round made.

---

## 6. Security impact

The control that was silently disarmed is **content disarm and
reconstruction** — the thing standing between a weaponized document and an
endpoint — and the setting that could not engage is the operator's explicit
instruction for precisely this circumstance.

What this round **did not** change: the posture itself. With the enablement
undetermined, `cfg.Enabled` is still false and `fail_mode: closed` still cannot
engage. That is a deliberate scoping decision with a stated reason, recorded in
§10 and pinned by a test, not an oversight.

What it **did** change: the fault is no longer silent, and the diagnostics
plane no longer makes a false affirmative statement about it. A silent
fail-open is two defects — the fail-open and the silence — and the silence is
the one that makes the first unbounded in time.

---

## 7. Data integrity impact

None. The sentinel is statted, never written, moved or removed on this path,
and the quarantine machinery is deliberately not engaged. Pinned by
`TestChaos143_TheFaultedPathIsNotModified`.

---

## 8. Monitoring, logging and alert quality

- **Logging**: one `logger.Printf` in `loadCDR` naming the path (`%q`, via
  `sanitizeLog`), the underlying error, and the consequence in operator terms —
  "documents are NOT being sanitized and `cdr.fail_mode` has no effect".
- **Diagnostics**: `state_file_cdr_enabled` (`diagFail`, from the shared
  `checkStateFileIntegrity` builder — no new diagnostics machinery) plus the
  corrected `cdr` row. Both path-free, matching this viewer-role surface's
  documented contract; the log line and the alert payload carry the path.
- **Alerting**: the existing `state_file_corrupt` event, deferred through
  `deferStartupAlert` so a boot-time fault still reaches a webhook configured
  later in the boot.
- **Metrics**: still none for this plane. Recorded in §10.

---

## 9. What this round verified already handles failure correctly

- **`setCDRRuntimeEnabled` surfaces its own write failures.** Both the remove
  and the write path return wrapped errors, `apiCDRConfigToggle` turns them
  into a 500, and the enroll auto-enable path reports the failure truthfully in
  its response — already pinned by `cdr_2ec_tl2_red_test.go` R13. The *write*
  side of this sentinel was never the defect; only the *read* side was.
- **The runtime toggle reads memory, not the sentinel.**
  `apiCDRConfigToggle` uses `cdrActiveConfig()`, so a read fault cannot make
  the GUI misreport CDR state *while the process runs*. The defect is strictly
  a boot-time one, which is why the fix lives in `loadCDR`.
- **`cdrUnavailableFailsClosed`'s `cfg.Enabled` half is correct.** It is not a
  bug that a disabled feature ignores `fail_mode`; blocking there would refuse
  every inspected document on deployments that never asked for CDR, and the
  code says so at `cdr_proxy.go:659-664`. The defect was upstream, in how
  `cfg.Enabled` came to be false.
- **`LoadAdminSettings` is the correct model** and needed no change — this
  round copied it rather than inventing a mechanism.
- **The `!IsDir()` case was already right.** A directory at the sentinel path
  is a *determinable* state, and the fix keeps it answering "absent" rather
  than sweeping it into the new fault class. Pinned by
  `TestChaos143_DirectoryAtSentinelPathIsAbsentNotUndetermined`.

---

## 10. Residual risk

1. **The undetermined state still resolves to "CDR off", so `fail_mode:
   closed` still cannot engage.** Deliberate. Resolving it to *enabled*
   instead would let a **dormant** `cdr.fail_mode: closed` — a setting this
   tree documents as meaningless for a disabled feature — turn a filesystem
   blip into a refusal of **every inspected document** on deployments that
   never asked for CDR. That trades a rare silent fail-open for a reachable
   fleet-wide outage, which is the wrong direction on this tree's stated
   posture ("fail closed when recovery is impossible" — recovery here *is*
   possible: fix perms, restart). Pinned as current behaviour by
   `TestChaos143_UndeterminedEnablementStillCannotFailClosed`, which **logs
   rather than fails** if a later round changes it, so the handover is
   measured rather than asserted.
2. **The evidence-based resolution was considered and not taken.** A node
   whose instance registry loads cleanly *and* holds enrolled Sluice instances
   has independent proof CDR was enabled, which would make resolving an
   undetermined sentinel to "enabled" safe and precise. It was rejected for
   this round because the common fault is **correlated** — a broken `/data`
   takes the registry down too, so the evidence is absent exactly when it is
   needed — and because it requires reordering `loadCDR`'s documented verbatim
   sequence (the sentinel is read at step 1, the stores at step 2). Worth a
   round of its own with a measurement of how often the faults actually
   correlate.
3. **No re-read.** The sentinel is read once at boot. A node whose volume
   recovers an hour later stays un-sanitizing until restarted, and the row
   stays up — correctly, since the row describes this boot.
4. **No metric.** This plane has a log line, a row and an alert, but no
   counter or gauge, so it cannot be graphed or alerted on from Prometheus.
   Same gap CHAOS-141 recorded for clock skew.
5. **The general shape is untouched.** Every other sentinel-style boolean on
   disk in this tree answers a stat with two values. This round fixed the one
   whose false answer disarms a security control; it did not audit the rest.

---

## 11. Tests

`cdr_enable_sentinel_readfault_chaos143_test.go` — 10 gates, four of them
negative controls.

| Gate | Asserts |
|---|---|
| `SentinelReadFault_IsNotReportedAsAbsent` | a stat fault is `cdrEnableUndetermined` and the error survives |
| `AbsentSentinelIsStillAbsent` | **control** — a fresh install is `cdrEnableAbsent`, no error |
| `PresentSentinelStillEnables` | **control** — a readable sentinel still enables CDR |
| `DirectoryAtSentinelPathIsAbsentNotUndetermined` | **control** — the pre-existing `!IsDir()` case stays "absent" |
| `LoadCDR_RecordsTheUndeterminedSentinel` | `ReadFailed` on the plane + a `diagFail` `state_file_cdr_enabled` row with an operator action |
| `TheFaultedPathIsNotModified` | the blocking file's bytes are intact and nothing was created beside it |
| `CleanBootRecordsNothing` | **control** — a fresh install records nothing and produces no row |
| `CheckCDR_DoesNotReportOKWhenEnablementIsUndetermined` | the `cdr` row is no longer `diagOK` and names an action |
| `CheckCDR_StillOKWhenGenuinelyDisabled` | **control** — a deployment that never asked for CDR still sees `ok`/`disabled` |
| `UndeterminedEnablementStillCannotFailClosed` | pins §10.1 and logs if a later round changes it |

**Differential oracle.** The gates were confirmed **red** against the base
behaviour by reverting only the two behavioural hunks (`loadCDR`'s switch and
`checkCDR`'s branch) while keeping the new enum compiled in:

```
--- FAIL: TestChaos143_LoadCDR_RecordsTheUndeterminedSentinel
--- FAIL: TestChaos143_CheckCDR_DoesNotReportOKWhenEnablementIsUndetermined
    checkCDR = "ok"/"disabled" — the plane reports OK while sanitization is
    off and fail-closed cannot engage
```

All four negative controls stayed green across both runs, which is what makes
the two failures attributable to the defect rather than to the harness.

---

## 12. Verification

| Check | Result |
|---|---|
| `go build ./...` | pass |
| `go test . -run Chaos143 -count=1 -v` | **10/10 pass** |
| `go test . -run 'CDR\|Cdr\|cdr' -count=1` | pass (5.4s) |
| `go test . -run 'Diagnostic\|StateCorruption\|StateFile\|Chaos11\|Chaos05' -count=1` | pass (28.9s) |
| `go test . -run 'Chaos143\|CDR\|Cdr' -count=1 -race` | pass (33.5s) |
| `go test . -run 'Chaos143\|CDR\|Cdr\|Diagnostic' -count=1 -shuffle=on` | pass (x3) |
| `go test . -count=1` (full root package) | **pass (528s)**, and re-run on `e0c4f54`, the last SHA that changes code: **pass (483s)** |
| `go test ./internal/... -count=1` | pass |
| `go vet ./...` | pass |
| `python3 docs/agent-context/check.py` | pass |
| `go run ./cmd/contractcheck impact -base origin/main` | no contract code paths touched |
| `golangci-lint run --new-from-rev origin/main` (gate's own command, v2.15.0 built with the `go.mod` toolchain) | **0 issues** |
| full-tree `golangci-lint run` vs. the same measurement on the base | **171 issues on both**, identical per-linter breakdown |

The full-tree pass is run because `cyclop`, `funlen` and `gocognit` attribute
to a function's **declaration** line, so `--new-from-rev` structurally cannot
see a function this change made more complex — `checkCDR`'s declaration is
unchanged.

Both trees report **171 issues** with a per-linter breakdown that matches
exactly (`bodyclose` 3, `cyclop` 24, `dupl` 2, `errcheck` 8, `funlen` 6,
`gocognit` 23, `gocritic` 40, `gosec` 15, `nestif` 9, `noctx` 17,
`staticcheck` 14, `unconvert` 2, `unparam` 8), so this change adds none —
including none in the complexity linters that `--new-from-rev` cannot see.
Independently, `checkCDR`, `loadCDR` and `cdrRuntimeEnableState` appear in
**no** full-tree finding; the one hit near the new code (`cdrstore.go:113`
`unnamedResult`) is the pre-existing `CDRInstanceRegistry.Version`.

One scoping note on that measurement: the baseline worktree resolved
`origin/main` before a fetch, so it sat at `f08d88e` rather than the branch
point `6a2b9bf` — the two differ by dependency bumps and test-only commits, and
the counts match exactly. The `--new-from-rev` gate run was likewise taken
against the pre-fetch ref, which makes its diff a **superset** of this
change, so its 0 issues is the stronger result, not a weaker one. The
`contractcheck` impact run was repeated against the fetched `origin/main` at
`6a2b9bf` and again reported no contract code paths touched.
