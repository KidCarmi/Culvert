# Chaos engineering review — 2026-12-23

Reviewer: Culvert Chaos Engineer (automated round). Base revision `8b05324`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-151**, in a committed placeholder row as commit one
(`4bf16b9`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id on `origin/main` at `8b05324`; the open-PR sweep shows `CHAOS-138` (#2292),
`139` (#2297), `140` (#2304), `141` (#2313), `142` (#2318), `143` (#2343), `144`
(#2348), `145` (#2362), `146` (#2374), `147` (#2390), `148` (#2418), `149`
(#2428) and `150` (#2444) held by open, unmerged pull requests, so the highest
claimed anywhere is 150 and this round took 151.

Scope: **the durability of the one bit that decides whether CDR runs at all** —
the WRITE half of the runtime-enable sentinel. #2343 (CHAOS-143, open) is
hardening the READ half of the same file, and this round deliberately does not
duplicate or depend on it: the two changes occupy disjoint lines of
`cdrstore.go`, this work is based on `origin/main`, and none of that branch's
behavior is mixed in.

---

## 1. Executive summary

**CHAOS-151 (HIGH) — an operator enabled a content-sanitization control, the API
confirmed it, the audit log recorded it, and a power loss five seconds later
returned the node to "CDR off" with every other trace of the decision intact.**

`setCDRRuntimeEnabled` created `<dataDir>/cdr_enabled` with a bare
`os.WriteFile` and removed it with a bare `os.Remove`. Straced at `8b05324`
through `internal/fileutil`'s own comparison, the create is:

```
openat(AT_FDCWD, "/data/cdr_enabled", O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0600) = 5
write(5, "", 0)                                                                 = 0
```

— and nothing else. No `fsync` on the file, no `fsync` on `/data`, no rename,
against `AtomicWrite`'s `openat(tmp, O_RDWR|O_CREAT|O_EXCL)` → `write` →
`fchmod` → `fsync` → `renameat` → `openat("/data")` → `fsync`. The toggle
therefore answered **200 from the page cache**, while the contract its own
caller states is the opposite: *"a sentinel write failure leaves CDR disabled
(`setCDREnabledRuntime` is durable-or-nothing)"* (`cdr_ui.go:504-508`). That
sentence was documentation of an intent, not of the code.

Three facts compose it into a security defect rather than a tidiness one.

1. **That empty file is the whole of the operator's decision.** On a GUI-enabled
   deployment — `cdr.enabled` absent from YAML and CLI, which `cdrstore.go:442`
   documents as the supported way to turn CDR on "without restarting Culvert",
   and which first-enrollment auto-enable makes the *default* path — the
   sentinel is the only durable record. `apiCDRConfigToggle` writes no
   configuration version by design (`cdr_ui.go:178`, a recorded exclusion pinned
   by `cdr_hygiene_no_versioning_test.go`), and CDR state is absent from
   `captureConfigBackup`/`applyConfigBackup`. There is no second copy.
2. **`cfg.Enabled` is load-bearing on the data path, in the proxy's own words.**
   `cdrUnavailableFailsClosed` is `cfg.Enabled && !cfg.CDRFailOpen()`
   (`cdr_proxy.go:665`) under the comment at `cdr_proxy.go:661` explaining why: *"'No instance
   available' is also what a DISABLED CDR looks like from the pool."*
   `safeCDRSanitize` returns `cdrPassSkipped("SKIPPED")` the instant the flag is
   false (`cdr_proxy.go:207`). So losing the bit does not **degrade** the
   fail-closed posture an earlier round installed for an unreachable Sluice — it
   **deletes** it. `cdr.fail_mode: closed` becomes inert, and every document is
   forwarded unsanitized.
3. **Nothing reconciles it and nothing reports it.** `loadCDR` returns at the
   ordinary disabled path (`cdr_startup.go:47-49`) with no log line, because
   that early return *is* the normal "CDR is off" path.
   `culvert_cdr_fail_closed_total` cannot move: from the proxy's view CDR was
   never on. The audit trail still says the operator enabled it. The only
   surface that disagrees is the one nobody is looking at.

**The asymmetry is inside this one subsystem, which is what makes it a defect
rather than a design choice.** The instance registry (`cdrstore.go:179`) and the
enrollment receipts (`cdr_enroll_receipts.go:246`) already go through
`fileutil.AtomicWrite`; the credential staging files go through
`fileutil.WriteFileExclusive` under a comment on precisely why `os.WriteFile` is
unsafe (`cdr_health.go:371-382`). After the crash the registry still lists the
enrolled instance and the receipt still says it enrolled. The single file that
did not survive is the one that decides whether the control runs — which is
exactly the *"registry has entries but no client dialled"* hole auto-enable was
invented to close (`cdr_ui.go:498-502`), re-entered through the back door.

The window is the filesystem's writeback interval — ext4's default `commit=5` —
and every entry in this register's own simulate list reaches it: power loss,
kernel panic, node reboot, `SIGKILL` of the container host. It needs no
attacker, no unusual configuration and no second fault.

---

## 2. Failure scenarios

| # | Injected fault | Behavior at `8b05324` | Shipped behavior |
|---|---|---|---|
| 1 | Admin enables CDR via `PUT /api/cdr/config`; power loss within the writeback window | Sentinel lost. Next boot: CDR disabled, no log line, registry and receipt still claim the instance is enrolled. With `fail_mode: closed`, every document forwarded unsanitized. | Create is fsynced with its parent directory before the API answers; the enablement survives. |
| 2 | First GUI enrollment auto-enables CDR; node reboots before writeback | Same, and worse-attributed: the operator's mental model is "enrolling is a complete on-switch", so the node looks enrolled-and-on in every surface but the one that matters. | Same durability as (1); the auto-enable path shares the function. |
| 3 | Admin disables CDR; power loss within the writeback window | Unlink lost. CDR silently returns at the next boot. Fail-closed direction, but a toggle whose two halves have different durability is its own operational surprise. | The unlink fsyncs the parent directory; the disable survives. |
| 4 | Data directory read-only or full when the toggle is written | `os.WriteFile` fails, HTTP 500 to the one admin who clicked. The storage row of the operator contract, its metric and its alert do not move — the write was never at the chokepoint that counts them. | Routed through `fileutil.AtomicWrite`, so the failure degrades the storage row and fires the same alert as every other persisted store, and a later success clears it by evidence. |
| 5 | A symlink stands at `<dataDir>/cdr_enabled` | `O_CREAT` without `O_EXCL`/`O_NOFOLLOW` writes **through** it; a target on a tmpfs the next boot clears reads back as "never enabled". `perm` applies only on creation, so a pre-existing mode is kept. | The rename replaces whatever stands at the path with a 0600 regular file this call created. |
| 6 | Toggle called on an already-absent sentinel | Idempotent no-op. | Still a no-op for the sentinel, and still reports success — but it DOES open and fsync the data directory, so that a retry after an unconfirmed unlink can confirm it (row 9). A directory that is not there is tolerated. |
| 7 | The *confirming* parent-directory fsync fails (EIO) after a successful unlink | Not reachable; no fsync existed. | The unlink has already landed, so memory follows the disk: `cfg.Enabled` goes false, the pool transition and the audit entry both happen, the API answers 200, and the unconfirmed durability is logged. See §9a — the first shape of this fix got this backwards. |
| 8 | `AtomicWrite` returns `ErrReplacedNotSynced` on an enable (rename succeeded, directory fsync failed) | Not reachable. | Same rule, and the one `fileutil` names explicitly: the sentinel is at the path, so the flag follows it rather than rolling back. |
| 9 | The operator retries a disable whose fsync did not confirm | Not reachable. | The retry finds nothing to unlink and still fsyncs the directory, so it can confirm what the first call could not. A missing data directory is tolerated as the state already asked for. |

---

## 3. Risk matrix

| Scenario | Likelihood | Impact | Pre-fix rating |
|---|---|---|---|
| (1)/(2) enablement lost to a crash | Medium — one unclean stop in the first five seconds after an on-switch; every deployment enabled through the GUI is exposed, and that is the documented default path | High — a security control silently off, fail-closed inert, no signal | **HIGH** |
| (4) toggle failure invisible to storage health | Medium — a full or read-only `/data` is the exact condition CHAOS-45 built that row for | Medium — monitoring blind spot, not a bypass | **MEDIUM** |
| (3) disable lost to a crash | Medium | Low — control returns, which is fail-closed; an operational surprise | **LOW** |
| (5) symlink at the sentinel path | Low — requires write access to a 0750 root-owned data directory | Medium | **LOW** |

No clustering or amplification: the sentinel is per-node by design. A fleet
enabled node-by-node through the GUI has one independent exposure per node;
there is no shared state whose loss takes several with it.

---

## 4. Recovery assessment

- **Automatic recovery: none, before or after.** Nothing re-derives the
  enablement; a lost sentinel is lost. The fix removes the loss rather than
  adding a recovery path, which is the right shape for a one-bit operator
  decision — there is no second source to reconcile against.
- **Manual recovery: one click, if the operator ever learns of it.** Re-toggling
  CDR on restores the state, and the enrollment is intact, so no re-enrollment
  is needed (and must not be attempted: `cdr_ui.go` R13 already records that the
  credential is stored).
- **Detection: the honest answer is that there is none, and this round
  deliberately did not add one.** The disk state after the crash — instances
  enrolled, sentinel absent — is *identical* to the perfectly ordinary state of
  an administrator who turned CDR off and kept the enrollment. Without a second
  durable record of intent, no boot-time check can tell those apart, so a
  warning would fire on every boot of a legitimately-disabled node. §9 records
  why the alternative was rejected.
- **Residual exposure for nodes already affected:** a node that lost its
  sentinel before this change is indistinguishable from one deliberately
  disabled, and this change does not find it. The operator doc now names that
  crash window as the first thing to rule out when a node reports CDR disabled
  with instances still enrolled.

---

## 5. Operational impact

Before: a toggle that reported success and then did not hold, with the failure
appearing days later as "CDR is off on node 7 and nobody turned it off" — the
hardest class of ticket, because every surface except the data path agrees with
the operator. After: the 200 means the decision is on the disk, and a 500 means
it is not and the process did not move. One behavior change an operator can
observe: a toggle whose durable write fails now also degrades the operator
contract's storage row and fires the storage alert, so a full or read-only
`/data` is surfaced once, through the plane that already owns it, instead of
once per clicking admin.

The create now costs two `fsync`s (content and directory) instead of none. The
toggle is an administrative action, not a hot path; the measured cost is
irrelevant beside the fault it closes, and it is the same cost the instance
registry beside it has always paid.

---

## 6. Security impact

This is the round's substance. CDR is a content-disarm control: its whole value
is that documents reaching an endpoint have been rebuilt. `cdr.fail_mode:
closed` is the operator's instruction that a document which **cannot** be
scanned must not be delivered — and an earlier round went to some trouble to
make the "Sluice unreachable" path honour it, having found it falling open. All
of that rests on `cfg.Enabled`, and for the documented GUI enablement path that
bit's only durable record was an un-fsynced empty file. The failure mode is
therefore not "CDR degrades under crash" but "**a fail-closed deployment becomes
a no-op, silently, from an unrelated power event**" — a fail-open of a security
control produced by infrastructure failure rather than by any decision.

Second, smaller: `os.WriteFile` followed a symlink at a predictable path and
kept a pre-existing file's mode. `/data` is 0750 and root-owned, so this is
defense-in-depth rather than a reachable attack, and the rename-over-the-target
closes it as a side effect of the durability fix.

---

## 7. Data integrity impact

None to persisted records. No format, no schema, no wire contract changes; the
sentinel is still an empty file whose presence is the signal, still at the same
path, still 0600, and `cdrRuntimeEnabled`'s read is untouched (which is what
keeps this change disjoint from #2343). The only new transient artefact is
`AtomicWrite`'s `cdr_enabled.tmp.*` beside the target for the duration of the
write; nothing in the tree globs the data-directory root, and the gates assert
no temp survives.

---

## 8. Monitoring, logging and alert quality

Before: zero signals on the losing path, by construction — the lost enablement
produces the ordinary "CDR is off" boot, and the failing-write path produced an
HTTP 500 and nothing else. After: the failing-write path on the ENABLE
direction joins the CHAOS-45 durable-write plane (metric, operator-contract
storage row, rate-limited alert, and a success seam that can clear it by
evidence rather than by elapsed time), because that is the direction that goes
through the chokepoint the plane watches.

**The disable direction deliberately does not, and the asymmetry is the plane's
own rule rather than an oversight.** A failing `os.Remove` (EROFS or EIO on a
remounted volume), a failing `os.MkdirAll`, and a failing directory fsync all
reach the operator through the handler's 500 (or, for the fsync, the 200 and
the "did not confirm" log line) and through nothing else. Wiring them to the
failure observer would latch the storage row with **no success seam able to
clear it by evidence** — which is exactly why `fileutil.WriteFileExclusive`,
the other durable helper off the chokepoint, is "deliberately NOT wired to the
AtomicWrite observers". A one-sided notification is worse than none, so the
claim is narrowed to the enable path rather than the plane widened to carry it.
The *losing* path is now closed rather than instrumented, which is the better
outcome and the only honest one available: see §4 and §9 for why a detector
cannot be built on the disk state alone.

---

## 9. Considered and deliberately NOT done

**A boot-time reconciliation that re-enables CDR when the registry has enrolled
instances but the sentinel is absent.** Rejected twice over. It is a policy
change — turning a security control on from inference is not something a
durability fix may do — and it is unsound besides: that disk state is exactly
what an administrator who disabled CDR and kept the enrollment leaves behind, so
the inference is wrong for a legitimate configuration. The same argument kills
the weaker form (a warning instead of an action): it would fire on every boot of
every legitimately-disabled node with an enrollment, and an alert that is
normally wrong trains operators to ignore it.

**Giving the enablement a second durable home (a configuration version, or a
field in `admin_settings.json`).** That would make a detector sound, but it
reverses a recorded, tested exclusion — `cdr_hygiene_no_versioning_test.go` and
the file header's rollback contract — and widens the configuration rollback
surface to a per-node, per-credential subsystem that was deliberately kept out
of it. Worth a round of its own that can weigh the rollback semantics; it is not
this one.

**`fileutil.WriteFileExclusive` for the create.** It is durable, and it is the
right tool for the CDR *credential* staging files, which need a predictable
temp name another boot looks for. The sentinel needs no rendezvous name, holds
no secret, and — decisively — `WriteFileExclusive` is deliberately NOT wired to
the write observers, so choosing it would have fixed the durability and kept the
monitoring blind spot in §2 scenario (4). Mutation M5 below exists to pin that
distinction, because it is the plausible wrong fix.

---

## 9a. Review follow-up — three defects in the fix itself

An independent review of the first shape of this fix found three, all one
mistake wearing three hats, and the mistake is the one `internal/fileutil`
already documents against. **Both durable operations change the file before they
can confirm it** — a directory entry cannot be fsynced before it exists or after
it is gone — so a failure of the confirming fsync is not "nothing happened".

1. **The disable reported a landed unlink as a failure.** `os.Remove` succeeds,
   `SyncDir` fails; the first shape returned that error, so
   `setCDREnabledRuntime` kept `cfg.Enabled` TRUE and `apiCDRConfigToggle`
   answered 500 *before* `auditEventDiff`. Durable state said "CDR off", the
   process ran with CDR on, the operator was told the disable failed, and there
   was no audit record — and at the next restart a `fail_mode: closed`
   deployment forwarded unscannable documents with no block and no counter
   movement. That is the exact outcome this round set out to eliminate,
   reintroduced on the failure branch. The shipped comment even asserted the
   opposite ("the running process keeps the posture whose durability it could
   confirm"); the posture it kept was the one whose only durable record it had
   just deleted.
2. **The enable ignored `ErrReplacedNotSynced`**, whose own doc comment says
   "callers running compensating rollbacks must NOT restore prior in-memory
   state on this error — memory would then contradict the visible file, and a
   restart would load the 'rolled back' content anyway". The sentinel is at the
   path after the rename, so rolling the flag back left the process running
   unprotected against a disk that enables CDR at the next boot — and on the
   enroll path reported `autoEnable.succeeded=false`, skipping both
   `initCDRClient` and the health poller for an instance the next restart brings
   up live.
3. **The "already absent" arm returned success without syncing**, on the premise
   that an absent sentinel has nothing to make durable. False immediately after
   an unconfirmed unlink in the same boot: call 1 removes and fails its fsync,
   the operator retries exactly as the new operator note instructs, and call 2
   reports a durable success over an unlink still in the page cache.

All three are now one rule, stated once in the function's own comment and pinned
by one gate each: **a landed-but-unconfirmed change reports success, takes the
in-memory flag with it, and logs the unconfirmed durability; only a change that
did not land is an error.** The fourth finding was that the operator note and
the changelog both asserted "a 500 means the decision did not reach the disk",
which was false for the two landed cases — true again now that 500 is reserved
for them, with the 200-with-unconfirmed-durability case spelled out alongside it.

Worth recording for the register's own sake: the first shape passed all six of
its original gates, and one of those gates actively *asserted* defect 1 as the
intended contract. A suite written against the author's model of the fix
confirms that model. The review was not optional polish.

---

## 10. What this round verified already handles failure correctly

- **`internal/fileutil.AtomicWrite` is a genuine durable-write chokepoint**, not
  a tmp+rename approximation: content `fsync` before the rename, parent
  directory `fsync` after it, `DirSyncUnsupported` treated as "this filesystem
  has already given every guarantee it has", and `ErrReplacedNotSynced` so a
  compensating-rollback caller can tell a post-rename failure from a
  pre-rename one. Measured, not read: the strace above.
- **The decision split between the two fsync-failure policies is correct where
  it already stood.** `AtomicWrite` tolerates an unopenable parent because its
  bytes are already in place; `SyncDir` is strict because the saas-feed
  generation store treats an unsyncable root as "nothing was committed". The
  package documents that this is a per-caller decision rather than a copy, and
  the disable path takes the strict form for the stated reason — the fsync is
  the only durability that transition gets.
- **The rest of the CDR persistence surface was already durable**, which is how
  the asymmetry was found rather than guessed: registry, receipts and
  credentials each route through the right one of the two helpers.
- **The failure semantics around the toggle were already right** and needed no
  change: `setCDREnabledRuntime` flips the in-memory flag only after the durable
  write succeeds, and the enroll path's R13 contract already reports the actual
  post-operation state rather than the intended one.

---

## 11. Tests

Eleven gates in `cdr_enable_sentinel_durability_chaos151_test.go`, including
two negative controls, plus a structural wall. Every one was mutation-tested.

| Gate | Asserts |
|---|---|
| `EnableRoutesThroughDurableChokepoint` | The create is observed at the `fileutil` chokepoint; the sentinel is a 0600 regular file; no `cdr_enabled.tmp.*` survives |
| `EnableReplacesAPlantedSymlink` | A symlink at the path is replaced, not followed; the foreign target is never created |
| `EnableFailureReachesStorageHealth` | A failing create is reported to the durable-write failure observer, names its step, and leaves `cdrRuntimeEnabled()` false |
| `DisableFsyncsTheUnlink` | A real unlink fsyncs the parent directory exactly once, and the enable path does not touch that seam |
| `DisableRetryCanStillConfirmDurability` | The retry after an unconfirmed fsync fsyncs again rather than returning early on "already absent" |
| `DisableToleratesAMissingDirectory` | Negative control: no data directory cannot hold a sentinel, so the idempotent no-op stays a no-op rather than becoming an error |
| `DisableThatLandedFollowsTheDisk` | An unlink that landed reports success and takes `cfg.Enabled` with it, rather than keeping a posture whose only durable record it just deleted |
| `EnableThatLandedFollowsTheDisk` | `ErrReplacedNotSynced` is treated as landed: the flag follows the file that is already at the path |
| `EnableThatDidNotLandIsAnError` | Negative control: a failure *before* the rename stays an error and does not flip the flag |
| `LostCreateVoidsTheFailClosedPosture` | The stakes, through the production decision functions: with the sentinel gone, `cdrUnavailableFailsClosed` is false, `cdrUnavailableOutcome` returns a PASS, and `culvert_cdr_fail_closed_total` does not move |
| `WriteHalfKeepsTheDurableChokepoint` | Structural wall over `setCDRRuntimeEnabled`'s own call set: no `os.WriteFile`/`os.Create`/`os.OpenFile`, and `fileutil.AtomicWrite`, `cdrSentinelSyncDir` and `os.Remove` all still present |

Mutations, each applied to the shipped function and run against the suite:

| Mutation | Caught by |
|---|---|
| M1 — the pre-fix `os.WriteFile` create | chokepoint, symlink, storage-health, wall |
| M2 — the unlink loses its directory fsync | `DisableFsyncsTheUnlink`, `DisableRetryCanStillConfirmDurability` |
| M3 — the "already absent" arm returns without syncing | `DisableRetryCanStillConfirmDurability` only |
| M4 — a landed-but-unconfirmed unlink is reported as an error | `DisableThatLandedFollowsTheDisk` only |
| M5 — `WriteFileExclusive`: durable, but off the observed chokepoint | chokepoint, storage-health, wall — and **not** the symlink gate, since it clears the link itself, which is exactly the discrimination §9 needs |
| M6 — `ErrReplacedNotSynced` treated as a failure | `EnableThatLandedFollowsTheDisk` only |

M3, M4 and M6 are the three defects the independent review found in the first
shape of this fix (§9a), each now pinned by exactly one gate.

`LostCreateVoidsTheFailClosedPosture` passes under every mutation, as intended:
it documents the stakes, not the fix, and is recorded as such rather than
counted as coverage.

---

## 12. Verification

Tested revision: this branch's head, base `8b05324` (`origin/main`). Compiler
`go1.27.5` from `go.mod`'s `toolchain` line (`go env GOVERSION` =
`go1.27.5`); linter v2.15.0, the version
[`pr-fast-gate.yml`](../../.github/workflows/pr-fast-gate.yml) installs, built
with that toolchain — **not** the container's older `golangci-lint` on `PATH`
(v2.14.0), per the conventions.

| Check | Command | Result |
|---|---|---|
| Focused gates | `go test -run 'TestCDRSentinel_' -count=1 .` | pass |
| Mutation suite | six mutations, suite per mutation | all caught (table above) |
| CDR surface | `go test -run 'CDR\|Cdr\|cdr' -count=1 .` | pass (4.6 s) |
| CDR surface under race | `go test -race -count=1 -run 'TestCDRSentinel_\|CDR\|Cdr' .` | pass (25.8 s on the shipped shape) |
| Root determinism (the Deep gate's own command, root package) | `TEST_SEED=20260421 go test -count=2 -shuffle=on -timeout=25m .` | pass (917 s before the review follow-up, 883 s after) |
| Isolation of the shared globals these gates touch | `TEST_SEED=20260421 go test -count=2 -shuffle=on -run 'CDR\|Cdr\|cdr\|Storage\|Support' .` | pass (12.5 s) |
| Vet | `go vet ./...` | clean |
| Module tidiness | `go mod tidy -diff` | no drift |
| Build | `CGO_ENABLED=0 go build -ldflags="-s -w" -o culvert .` | pass |
| Cross build | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /dev/null .` | pass |
| Lint, diff-scoped (the gate's own command) | `golangci-lint run --timeout=10m --new-from-rev origin/main` | 0 issues |
| Lint, complexity on the whole tree | `golangci-lint run --no-config --default=none -E cyclop,funlen,gocognit,nestif ./...` | 130 pre-existing findings tree-wide, **none in `cdrstore.go`** — the declaration-line blind spot `--new-from-rev` cannot see is covered |
| Guidance checker | `python3 docs/agent-context/check.py` | pass |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | no contract code paths touched |

Not run, and why: `go test ./...` across every package and the sharded
race/coverage lanes (the change is confined to the root package's CDR adapter;
the root package itself was run twice under shuffle and the CDR surface under
`-race`); `benchgate` (no gate touched, no hot path changed); `make api-verify`
and the route/metadata parity suites (no route, schema or RBAC change — the
toggle's handler is untouched); the frontend tree (no frontend change);
`cmd/culvert-maint` (separate module, untouched). A passing local selection is
not aggregate CI approval: the required `✅ Fast PR Gate — APPROVED` and
`✅ Deep PR Gate — APPROVED` verdicts belong to the PR's own revision.

Two network egress rejections (`openphish.com:443`, `urlhaus.abuse.ch:443`)
appeared during the determinism run from threat-feed tests reaching their
origins; the run exited 0, and they are a property of this sandbox's network
policy rather than of the change.

---

## 13. Residual risk

- **Nodes already affected are not findable.** The post-crash disk state is
  indistinguishable from a deliberate disable (§4). This change prevents the
  next occurrence; it cannot report the last one, and the operator doc now says
  so in the place an operator investigating it would look.
- **The enablement still has exactly one durable home.** Making it two would
  permit a sound detector and a cluster-wide view, and it reverses a recorded
  exclusion; §9 states the case and leaves it to a round that can weigh the
  rollback semantics.
- **A directory fsync is a durability barrier, not a guarantee against every
  storage stack.** A lying disk cache, a virtualised volume that acknowledges
  `fsync` without committing, or a filesystem reporting `DirSyncUnsupported`
  still lose the write; `AtomicWrite` treats the last as "this filesystem has
  already given every guarantee it has", which is the correct and deliberate
  reading, and this round does not re-litigate it.
- **The crash itself is modelled, not produced.** The syscall difference is
  measured (strace, §1) and the consequence of a lost create is measured through
  the production decision functions (§11), but no test cuts power mid-write;
  demonstrating that needs a device this suite cannot have.
- **Only this subsystem was swept for the pattern.** The two other non-durable
  `os.WriteFile` calls outside tests and `cmd/` were inspected and are
  deliberately best-effort records that re-derive themselves
  (`bootstrap_resolve.go`'s decision record, `main.go`'s YARA starter-rule
  seeding); neither is the sole durable record of a security control. That is
  not a claim that no fourth one exists anywhere.
