# Chaos engineering review — 2026-12-20

**Register id:** `CHAOS-148` (claimed in `roadmap/CHAOS-ENGINEERING-REVIEW.md` in commit one,
before any code, per the register's convention and its 2026-09-25 amendment).

**Domain:** the one durable fact that licenses an **unfenced leadership resumption**, and the
read fault that erases it.

**Method:** evidence-first source review of the HA config writer and every decision that reads
what it writes. Every claim below cites `file:line` at this revision and is backed by a test that
was written failing first and measured in both directions. Assessed against the project's stated
posture — default deny, fail closed when recovery is impossible, graceful degradation otherwise.

**Entry point.** Not a handover. The previous round's named residual (`CHAOS-147`: a
`ConfigSnapshot`-field-driven wall) is already covered comprehensively by open PR #2414, which
makes absent snapshot fields keep the data plane's last-known state and extends the CLU-010 walls
over the snapshot fields. Taking it again would have been duplicate work on an unmerged branch.
This round instead swept the class that has now produced two rounds in a row — **an I/O fault
conflated with a benign default** (`CHAOS-139`, an unreadable admin roster read as a fresh
install; `CHAOS-143`, a read fault on the CDR enable sentinel read as "never enabled") — across
the persistence paths that feed a *decision* rather than a record. The HA config writer is where
that sweep landed.

---

## 1. Executive summary

`standby_synced` is the leader-side durable record that a standby has been served a state bundle
(`ha.go:1962`, ADR-0064 part C). Its own field doc says it is **"Never cleared"**, and
`keepStickyHAFacts` (`ha.go:2080`) is the entire mechanism that enforces that: it repairs a stale
*same-scope* writer — the doc names them, "a resume re-persisting what it loaded, a lease
recovery" — that would otherwise take the fact away.

`writeHAConfigLocked` armed that repair behind a bare `if onDisk, err := loadHAConfig(); err ==
nil`. **Any** read failure other than a missing file therefore skipped it silently, and the stale
writer's `false` landed on disk: `EACCES`, `EIO`, a torn or trailing-garbage body, and —
the composition that makes this a chaos finding rather than a code nit — `EMFILE`/`ENFILE` under
the register's own connection-storm and mass-reconnect rows, where a **data-plane resource
exhaustion reaches in and erases a control-plane safety fact**.

The erased file is then **well-formed**. Nothing re-derives the record, and the next read succeeds
and reports `false`, so the loss is silent and permanent.

What that buys is the top row of the register. `legacyDecide`'s Evidence 1 —
`cfg.StandbyAddr == "" && !cfg.StandbySynced` (`ha_legacy_authority.go:288`) — returns
`legacyProceed`: **resume leadership with no promise from the standby**, beside a standby that did
sync and may have promoted. Split brain, from a transient read error.

Legacy mode is not the exotic path. The fencing lease is armed only `if cfg.HAEtcdEndpoints != ""`
(`cluster_startup.go:86`), so an HA pair deployed without etcd — the default — has `legacyDecide`
as its live authority and this record as one of only two pieces of durable evidence it owns.

**This was a violation of a registered, enforced contract, not a new rule.** CLU-008's invariant
already says, in these words: *"That a standby has synced is recorded durably before the first
bundle is answered, within the leadership (HA token and term) it was recorded under, **and no later
writer of the HA config clears it there**."* The gap was in enforcement coverage, and §2.2 explains
why no gate could see it.

**The control is 25 lines below the defect, in the same file.** `haPersistedAction` (`ha.go:2117`)
exists precisely so that a read of this file "never mistakes 'could not read' for 'HA disabled'",
and spells the distinction `errors.Is(loadErr, fs.ErrNotExist)`. The *writer* of the same file
settled for `err == nil`. One file, two readers of the same uncertainty, one disciplined and one
not.

---

## 2. Failure scenarios

### 2.1 The erasure (primary)

| | |
|---|---|
| **Trigger** | A same-scope writer (`persistResumeBeforeExposure`, a lease recovery) saves the HA config while `ha_config.json` cannot be read — permission, `EIO`, a torn body, or FD exhaustion under a connection storm. |
| **Current behaviour (before this change)** | `keepStickyHAFacts` is skipped; `standby_synced: true` is replaced by the writer's stale `false`; the resulting file is well-formed. No log, no counter, no health row. |
| **Expected behaviour** | The record is never cleared within its leadership scope (CLU-008, and the field's own doc). |
| **Failure mode** | Silent, permanent state corruption of the sole evidence gating an unfenced resume. |
| **Recovery path** | **None automatic.** Nothing re-derives the fact. It is re-established only if the same standby syncs again *before* the leader restarts. |
| **Customer impact** | Two control planes serving as leader after a restart: divergent configuration to data planes, duplicate CA issuance, conflicting audit. |
| **Security impact** | A fail-closed authority check loses its evidence and opens, from an unrelated transient fault. |
| **Monitoring visibility** | **Nil** before this change. |

**Measured, through the production path.** `TestChaos148_ReadFaultLetsAStaleWriterEraseStandbySynced`
records the fact, makes the on-disk copy undecodable while leaving the bytes intact, performs an
ordinary same-scope save, and reads back: the record is **gone**, and the file is readable again.
`TestChaos148_ErasedRecordLicensesAnUnfencedResume` then puts the differential oracle on the
verdict itself — with the record intact `legacyRestartAuthority` returns `legacyUndecided` (the
node stays gated); with it erased, the same node returns **`legacyProceed`**.

**On the torn-body model.** It is not a contrivance. `ha.go`'s own CL-7 comment records that the
previous writer was a plain `os.WriteFile` "which left a non-durable / potentially-truncated file
on crash", so an upgraded node can legitimately find one; an operator edit or a partial restore
produces the same. It is used in the tests because it is deterministic on any uid and platform —
the container runs tests as root, where a `chmod 0o000` test would be *skipped* and prove nothing.
It models the whole class: any read fault that leaves the bytes in place.

### 2.2 Why no existing gate could have caught it

CLU-008's `code:` list named `ha_legacy_authority.go`, `ha_write_gate.go`, `ha_write_classes.go`,
`ha_leadership_commit.go`, `ha_promise.go`, `ha_promise_standby.go` and `ha_authority.go` — **not
`ha.go`**, the file holding the only implementation of the clause. `go run ./cmd/contractcheck
impact -base origin/main` on this change reports `CLU-004` and *not* `CLU-008`: the contract whose
sentence this is could not see a change to the one function that enforces it. This is the same
shape as `CHAOS-147`'s handover (a row-driven wall blind to the one item outside the scheme), and
it is fixed the same way — by making the enforcement point part of what the contract covers.

### 2.3 A role transition that never reached the disk (secondary)

The three transitions that persist a new role all spelled the call `_ = saveHAConfig(...)`:
`EnableAsLeader` (`ha.go:518`), `promote()` (`ha.go:1666`) and `selfFenceWhen`
(`ha_lease.go:482`). A persist that failed outright — disk full, read-only volume — raised
**nothing**: no log line, no counter, no health field. Each direction is its own incident:

- **enable** → a leader no restart recognises as one;
- **promote** → the node restarts as the **standby it no longer is**, leaving the pair with no leader;
- **self-fence** → the node restarts as the **leader it just gave up**, beside whoever took the
  lease it lost. Split brain again, from the other direction.

Every sibling durability fault of this class already reports its own — request log, audit log,
session revocations, and the standby bundle at `ha_standby_bundle.go:151`. This was the one that
stayed quiet, and it is the one with a leadership decision attached.

---

## 3. Risk matrix

| # | Scenario | Likelihood | Impact | Detectability (before) | Posture before | Posture after |
|---|---|---|---|---|---|---|
| 1 | Read fault erases `standby_synced`, restart resumes unfenced | Low per event, **latched and permanent** once it happens | **Critical** — split brain | **None** (well-formed file) | Fail **open** | Fail closed + counted |
| 2 | CLU-008's enforcement point outside its own `code:` list | Certain (was the state) | High — a future edit to the same line is unreviewed | None | Blind | Covered |
| 3 | Role persist fails outright (disk full / read-only) | Medium on a full volume | High — restart decides from a stale role | **None** | Silent | Logged + counted + `/healthz` |
| 4 | A demotion refused because the config is unreadable | Low | High if it happened | n/a | n/a | **Explicitly excluded** — §4 |

---

## 4. The fix, and why it is scoped the way it is

`writeHAConfigLocked` now distinguishes the two read outcomes, exactly as `haPersistedAction` does:

- **A missing file is an answer.** HA was never configured here; there is no sticky fact to keep
  and the write proceeds. A fix that refused on every non-nil read error would make *enabling HA*
  impossible — `TestChaos148_AMissingFileIsStillAnAnswer` holds that boundary.
- **Any other read fault is not an answer**, and a write that could *clear* the record is refused
  with `errHAStickyUnverifiable`, wrapping the underlying fault so the operator learns which one to
  fix. This is the same direction `recordStandbySynced` ("on a failed save the bundle is not
  served") and `persistResumeBeforeExposure` ("a stale or failed save aborts the resume") already
  take.

**Only the erasing write is refused**, via `clearsStickyHAFacts`: the leader role carrying
`standby_synced` false. That scoping is the deliberate part, and it is what keeps the fix from
trading one split brain for another:

- a **demotion** writes `role: standby`, inherits nothing and can erase nothing — it still
  persists under the same fault (`TestChaos148_AReadFaultStillLetsADemotionPersist`). A
  self-fence that could not persist is scenario 2.3's worst direction; the fix must not create it.
- `recordStandbySynced`'s **own** write carries the record and so cannot clear it — it still
  persists (`TestChaos148_AReadFaultStillLetsTheRecordBeWritten`), because a leader must always be
  able to make the record durable before it answers a bundle.

**Why refuse rather than preserve.** Under a read fault the on-disk *scope* is unknown too, so
"keep the record" cannot be applied safely: a fresh `EnableAsLeader` (new token) and a `promote()`
(new term) legitimately start a scope with `standby_synced` false, and preserving unconditionally
would gate **every future leadership** on a node that once had a read hiccup.
`TestChaos148_Control_AnotherScopeStillInheritsNothing` holds that invariant on a readable config.
Refusing declines to guess in either direction and leaves the durable state untouched; the node
then stays HA-gated via `haPersistedAction`, which is the safe state and an existing one.

---

## 5. Recovery assessment

| | Before | After |
|---|---|---|
| **Automatic recovery** | None — nothing re-derives the record, and the file reads clean | The record is never lost, so none is needed; the refusal is retried by the caller on its next attempt |
| **Manual recovery** | Only by noticing the split brain after the fact | Fix the underlying read fault; nothing to repair in the config |
| **Deterministic?** | No — depended on whether the standby re-synced before the restart | Yes |
| **Fails toward** | Open (leadership resumed on absent evidence) | Closed (the write is refused; the node stays gated) |

The refusal is **not** a lockout: `atomicWriteFile` writes a fresh temp file and renames, so once
the read fault clears, the next write lands. While it does not clear, a torn config leaves the node
HA-gated by `haPersistedAction` — refusing leader-gated RPCs and CA issuance with the reason,
`/healthz` 503 — with the proxy, admin reads and diagnostics still working. That is the posture
CLU-008 already specifies for an unreadable HA config, reached here rather than bypassed.

---

## 6. Operational, security and data-integrity impact

**Operational.** No new setting, flag, route, config key or GUI binding — nothing for an operator
to configure, so no GUI/API parity work arises. Two new signals, both following the established
precedent and both reported only when non-zero so existing health-probe consumers see an unchanged
body: `haConfigWriteErrors` on `/healthz` and `culvert_ha_config_write_errors_total` on `/metrics`.
The node stays `ok` with either non-zero, for the same reason as every neighbouring field: it is
serving correctly *now*, and the damage is realised only at the next start — which is precisely
what the alert text says.

**Security.** This restores a fail-closed authority check that could be opened by an unrelated
transient fault. Nothing about *how* a resume is authorised changes: the promise exchange, the HA
token, the probe and the lease fence are untouched. The change only prevents the evidence those
decisions read from being destroyed.

**Data integrity.** Strictly positive: one durable record that could be silently and permanently
destroyed no longer can. No persisted format change, no migration, no new file, no wire change.
**Compatibility, both directions:** the on-disk JSON schema is byte-identical, so an older build
reads a config written by this one and vice versa. A node that never hits a read fault behaves
exactly as before — `TestChaos148_Control_AReadableConfigKeepsTheRecord` is that statement as a
test.

**Rollback** is a plain revert of the behaviour commit (`ha.go`, `ha_lease.go`, `events.go`); the tests and the registry record revert with it and nothing else depends on them.

---

## 7. What this round verified already handles failure correctly

Recorded so the fix is not mistaken for a broader indictment of this subsystem, which is in good
shape:

1. **The read side was already right.** `haPersistedAction` (`ha.go:2117`) refuses to treat an
   unreadable config as "HA disabled" and keeps the node gated until a read succeeds. The defect
   was that the *writer* did not share its discipline.
2. **`recordStandbySynced` (`ha.go:386`) is carefully fail-closed.** The check and the first save
   are one critical section, and **no bundle is served** until the record is durable — a leader
   that cannot record it answers a marked refusal that a standby counts as an answer rather than as
   an unreachable leader (CLU-004).
3. **`persistResumeBeforeExposure` persists BEFORE exposing the role**, guarded by the transition
   generation, and aborts the resume on a stale or failed save. Its comment names the exact race
   `keepStickyHAFacts` exists to repair — the design was right; only its arming condition was not.
4. **`atomicWriteFile`** gives unique tmp + chmod + `fsync(file)` + rename + best-effort
   `fsync(parent)` (CL-7), so a crash mid-write does not truncate the config.
5. **`ApplyQuarantine` (`internal/storeguard/storeguard.go:372`)** is the model this round went
   looking for and found done right: it separates `fs.ErrNotExist` from every other stat error and
   documents the fail-safe default ("leave the disk alone"). It was swept and is **not** a defect.
6. **`selfFenceWhen` persists inside the lock** so that anyone observing the demotion is guaranteed
   the write has completed — an ordering choice this change preserves exactly.

---

## 8. Monitoring, logging and alert quality

Before: a failed HA config persist produced **no** log line, **no** counter and **no** health
field, and the erasure produced nothing at all by construction (the file ends up well-formed).

After:

- `reportHAConfigPersistFailure` logs at each of the three transitions, naming the transition, the
  role the node is serving **in memory**, and the consequence in the operator's terms — that a
  restart will decide from the stale copy. Untrusted-value discipline applies
  (`sanitizeLog` + `%q` is not needed for the two fixed literals, which are `sanitizeLog`-wrapped
  anyway for uniformity).
- `haConfigWriteErrors` on `/healthz`, non-zero only, with a comment stating why it is reported
  **separately** from its neighbours: the others lose a *record*, this one loses the node's own
  *role*.
- `culvert_ha_config_write_errors_total` for alerting, with HELP text naming both causes and the
  consequence.
- `errHAConfigStale` is deliberately **not** counted — a write dropped because the role moved on is
  a correct refusal, not a durability fault, and counting it would make the field cry wolf on every
  ordinary HA transition. `TestChaos148_Control_AStaleRefusalIsNotADurabilityFault` pins that.

**Still missing, and recorded rather than quietly added:** there is no *alert rule* on the new
counter, and no diagnostics row. Both are listed in §10.

---

## 9. Tests

Eleven, in `ha_sticky_fact_read_fault_chaos148_test.go`; seven are registered on CLU-008.
Written failing first and **measured in both directions**: with the previous `err == nil` gate
restored and everything else identical, exactly these four fail —

- `TestChaos148_ReadFaultLetsAStaleWriterEraseStandbySynced` — the record is erased.
- `TestChaos148_ErasedRecordLicensesAnUnfencedResume` — and `legacyRestartAuthority` then returns
  `legacyProceed`, with the record-intact case as its in-test control.
- `TestChaos148_TheErasingWriteIsRefusedAndNamed` — the refusal exists and names the record.
- `TestChaos148_AFailedPersistIsVisible` — it is counted once and reaches the health body.

— and the seven controls pass **either way**, which is how they are known to be measuring the
surrounding invariants and not the fix:

- `..._Control_AReadableConfigKeepsTheRecord` — no fault, the merge already works.
- `..._Control_AnotherScopeStillInheritsNothing` — a new token/term still starts clean.
- `..._AMissingFileIsStillAnAnswer` — the first write of an unconfigured node still lands.
- `..._AReadFaultStillLetsADemotionPersist` — the fix is scoped, not a blanket refusal.
- `..._AReadFaultStillLetsTheRecordBeWritten` — a leader can always make the record durable.
- `..._Control_AHealthyNodeReportsNoPersistFailure` — the field is **absent**, not zero.
- `..._Control_AStaleRefusalIsNotADurabilityFault` — the counter measures what it claims.

Global-test cleanup per the repository's conventions: `haConfigWriteErrors` is a process-global
that latches, so `resetHAConfigWriteErrorsForTest` is registered with `t.Cleanup` by every test
that drives it.

---

## 10. Residual risk

1. **No alert rule and no diagnostics row** on `culvert_ha_config_write_errors_total`. The signal
   exists and is scrapeable; nothing pages on it. Deliberately out of scope — an alert is an
   operator-visible surface with its own parity obligations. **The highest-value follow-up.**
2. **Lease mode is unexamined by this round.** `standby_synced` gates the *legacy* verdict; what a
   lease-mode node does with a torn config while the lease is held was not swept.
3. **The refusal is not retried by the two transitions that cannot abort.** `EnableAsLeader` and
   `promote()` have already flipped the in-memory role by the time they persist, so they can only
   report. A node can still serve a role its disk does not record — now loudly instead of silently,
   which is an improvement and not a closure. Making those transitions persist *before* exposing
   the role, as the resume path already does, is the real fix and is a larger change.
4. **`StandbyObservedIP` and `FormerStandbyAddr` are not sticky** and were not swept for the same
   erasure. They feed the probe target, not the resume licence, so the consequence is weaker — but
   the class is identical.
5. **An operator who repairs a torn config by hand** can still write `standby_synced: false`
   themselves. Nothing validates a hand-edited HA config against the leadership it claims.
6. **FD exhaustion is argued, not reproduced.** `EMFILE` is reachable at this call by inspection
   (`os.ReadFile` under the register's connection-storm rows) and the fix covers it as one of the
   class; this round reproduced the class through the torn body rather than by exhausting the
   process's descriptors, which is not a deterministic test.
7. **`addRequestLogHealth` has five lines of `funlen` headroom left.** Adding
   `haConfigWriteErrors` brings it to 75 body lines against a limit of 80 (28 code lines against
   a 50-statement limit, ~10 branches against a `cyclop` limit of 15), so it is within every bound
   today. But this function is where a decade of chaos rounds have each added one conditional
   field, and the **next** one trips `funlen` — and because `funlen`, `cyclop` and `gocognit`
   attribute to a function's DECLARATION line, `--new-from-rev` structurally cannot warn about it;
   only the full-tree pass will, in whichever round is unlucky. The remedy is to split the health
   annotations by remedy class before that happens, not after. Recorded here rather than done,
   because it touches every field and belongs in its own change.
8. **The register's backlog is the standing operational risk, and it grew.** The 2026-12-08 entry
   recorded ten consecutive chaos rounds merged into nothing; at this round it is **fifteen**
   (ids 138–147 across #2292, #2297, #2298, #2304, #2313, #2318, #2343, #2348, #2362, #2374,
   #2390). Every one is a found-and-fixed failure mode sitting on an unmerged branch, and the
   fleet runs without all fifteen. This round is the sixteenth. Recorded here, as the convention
   directs, rather than acted on.

---

## 11. Verification

| Check | Result |
|---|---|
| `go build ./...` | clean |
| `go vet ./...` | clean |
| `gofmt -l` on every changed file | clean |
| `go test -run 'TestChaos148' .` | **11/11 pass** |
| Same suite with the previous gate restored | **4 fail, 7 controls pass** (the differential oracle) |
| Broad focused regression (`TestChaos148\|TestRegistry\|TestHA\|TestLegacy\|TestPromise\|TestWriteHold\|TestReview2\|TestStandby\|TestLease\|TestSelfFence\|TestMetrics\|TestHealth\|TestEvents\|TestApiHealthz\|TestCluster\|TestSurface\|TestContract\|TestApicontract\|TestDiagnostics\|TestConfigSurfaces`) | **ok, 0 failures** |
| `go run ./cmd/contractcheck validate` | 63 contracts sound |
| `go run ./cmd/contractcheck impact -base origin/main` | `CLU-004` (reviewed: its predicate is untouched; §2.2 explains why `CLU-008` did not appear and fixes it) |

| `golangci-lint run --new-from-rev origin/main`, **v2.15.0** (the version `pr-fast-gate.yml` installs), built with the `go.mod` toolchain | **0 issues** |
| Full-tree complexity of every changed function, measured directly because `--new-from-rev` cannot see it | `addRequestLogHealth` 75/80 lines, 28/50 statements, ~10/15 cyclop; `writeHAConfigLocked` 25 lines, ~4; the two new helpers 6 and 1 lines |
| `python3 docs/agent-context/check.py` | exit 0 (no guidance path changed, run anyway) |

**A correction for the gate owner, because the previous round reported the opposite.** `CHAOS-147`
recorded that the pinned `golangci-lint@v2.15.0` "panics on every package of this module"
(`package requires newer Go version go1.26 (application built with go1.25)`) and took its
measurements with v2.16.0 instead. On this revision that does not reproduce: v2.15.0 installed with
`GOTOOLCHAIN=go1.27.5` reports `built with go1.27.5` and runs the whole module to completion. The
difference is the toolchain the linter itself was BUILT with, not the module — so the earlier
report is best read as a build that picked up an older Go, and the pinned version is fine. The one
issue it did find in this change was a real `gosec` G703 taint in a new test helper, fixed by
removing the read-then-write chain rather than suppressed.

Not run locally: the full root test package and the race shards, which CI owns.
