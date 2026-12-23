# Chaos engineering review — 2026-12-10

Reviewer: Culvert Chaos Engineer (automated round). Base revision `f08d88e`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-139**, in a committed placeholder row as commit one
(`71d920e`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` is the highest
id anywhere on `origin/main` at `f08d88e` — which now carries it, as merged PR
#2286 — and `CHAOS-138` is held by open PR #2292, so the highest claimed
anywhere is 138 and this round took 139.

Scope: **the unauthenticated first-run bootstrap window, asked the one question
CHAOS-103 did not — what happens when the durable anchor cannot be READ at
all.** Four other failure domains were swept in parallel; §11 records what they
returned and what is handed forward.

---

## 1. Executive summary

**CHAOS-139 (CRITICAL) — one unreadable file turned a hardened gateway into an
open, unauthenticated admin control plane, and the product already held the
doctrine that forbids it.**

`bootstrapWindowOpen` grants unauthenticated `RoleAdmin` to every admin API
(`ui_middleware.go:273`) while `cfg.IsConfigured()` is false and the durable
roster records no completed setup. CHAOS-103 added that durable second anchor to
close the second-process route, and it works. But the anchor had **two answers
where it needs three**. `durableSetupComplete` was documented as returning

> False whenever that cannot be established — no configured path, an absent,
> **unreadable or corrupt** file  (`setup_bootstrap_window.go:72-74` at base)

so *proven not set up* and *could not find out* were collapsed into the same,
**permissive** answer. A roster this node could not read or parse therefore
**reopened the unauthenticated admin control plane on a gateway that had been
configured for a year.** `loadAuth` logs a roster load failure and boots on
(`auth_startup.go:49-51`), so nothing else stopped it.

**Three states reach it, each one named in the SIMULATE list:**

1. **Unreadable** — EACCES after an image upgrade changes the container UID,
   EIO, or the roster path resolving to a directory because a bind-mount source
   did not exist. Not hypothetical causes: they are the ones the product itself
   names for this same file at `main.go:674-688`.
2. **Corrupt** — truncated by a power loss on a volume that could not fsync,
   restored from a partial backup, hand-edited. CHAOS-05 quarantines it, which
   leaves the path **absent** and the real accounts in a `.corrupt.*` sibling
   in the same directory.
3. **Corrupt with a failed quarantine** — a read-only volume cannot rename, so
   the damaged file stays in place as the only copy of the admin accounts.

**Measured on a build of main, through the real gates** (`uiAuthMiddleware`,
`apiSetupComplete`, `apiSetupStatus`), not by restating a predicate:

| state | `bootstrapWindowOpen` | unauthenticated `GET /api/policy` | unauthenticated `POST /api/setup/complete` |
|---|---|---|---|
| roster path is a directory (EISDIR) | **true** | **`role=admin`** | 500 — the roster write fails, but the grant stands for every other admin API |
| roster truncated in place | **true** | **`role=admin`** | **200 `{"ok":true}`** — attacker admin created, over the only copy of the real accounts |
| quarantined, accounts in the `.corrupt.*` sibling | **true** | **`role=admin`** | **200 `{"ok":true}`** — attacker admin created beside the real roster |

The exposure is the **shipped, supported deployment**. `docker-compose.yml`
publishes the admin UI on `9090` to all interfaces, sets `-ui-users-file
/data/ui_users.json`, sets **no** `-user`/`-pass`, configures **no** IdP, and
leaves `-ui-allow-ip` commented out. Every term of `IsConfigured` that could
have saved the node — `c.user`, `c.provider`, open mode — is therefore false
when the roster is the only credential store, which is exactly what the GUI
wizard produces. And `/api/auth/status` answers `needsSetup` publicly, so the
state is **discoverable by polling**: an attacker watching that field sees it
flip the moment the gateway restarts with an unreadable roster.

**What makes this a defect rather than a trade-off is that the correct doctrine
is already in the tree, for this file, written by this product.**
`--reset-password` refuses to act on precisely this unproven absence:

> Proceed ONLY when Lstat itself affirmatively proves usersPath is gone
> (`os.IsNotExist`). Any other Lstat outcome — the path exists, or Lstat fails
> for its own reason — **is not proof of absence, so it must abort too**
> (`main.go:683-688`)

because overwriting an intact roster would destroy every admin account and TOTP
enrollment. `internal/writerlock` carries the same shape as a *type* —
Acquired / Held / **Undetermined** — and `datadir_writer_lock.go` states the
rule: only a **positively identified** signal may decide, everything else
degrades. So one path in this product refuses to overwrite a roster it cannot
rule out, while another handed unauthenticated `RoleAdmin` to whoever asked
first, on the strength of the same unprovable absence.

**Shipped.** The anchor now answers with a `setupAnchor`, and the window opens
on `anchorNoSetup` **alone**. An undetermined anchor is **sealed** for the life
of the process — close-only, like `durableSetupAnchorSeen` — and named to the
operator through a `diagFail` diagnostics row and two `/metrics` gauges, because
a sealed window means nobody can sign in and the remedy is a documented
break-glass rather than a setting. Fourteen gates, including a negative control
for every legitimate first-run shape and the CHAOS-103 regression control. Five
mutations, three of which isolate to exactly one anchor case.

---

## 2. The mechanism, exactly

`bootstrapWindowOpen` is `!cfg.IsConfigured() && <the durable anchor says no
setup>`. The first term is per-process in-memory state populated by
`LoadUIUsersFile`; CHAOS-103 established that it cannot be the only term. The
second term was:

```go
func durableSetupComplete() bool {
    if durableSetupAnchorSeen.Load() { return true }
    path, _ := cfg.rosterPersistTarget()
    if path == "" { return false }
    data, err := os.ReadFile(path)
    if err != nil { return false }          // ← EACCES, EIO, EISDIR … and ENOENT
    if !rosterBytesConfigure(data) { return false }  // ← corrupt JSON and {"users":[]}
    durableSetupAnchorSeen.Store(true)
    return true
}
```

Two `return false`s carry four different meanings. `ENOENT` means *there has
never been a roster here* — a genuine first run, and the only one of the four
that is evidence of anything. `EACCES`/`EIO`/`EISDIR` mean *I cannot see
whether there is one*. Corrupt JSON means *there is a file here and it is not a
roster*, which on a path where a first run has **no file at all** is evidence of
a roster that was written and then damaged. `{"users":[]}` means *there is a
well-formed roster and it records nobody*, which is first-run and
`SetAuthDurably`'s rollback and must stay retryable.

The fix separates them:

```go
switch {
case err == nil:
    switch rosterBytesVerdict(data) {
    case anchorSetupComplete:  latch; return anchorSetupComplete
    case anchorUndetermined:   return seal(unparseable)   // present and not a roster
    default:                   // parses, records nobody
        if ev, ok := rosterPriorSetupEvidence(path); ok { return seal(quarantined) }
        return anchorNoSetup
    }
case os.IsNotExist(err):       // the ONLY proof of a fresh install
    if ev, ok := rosterPriorSetupEvidence(path); ok { return seal(quarantined) }
    return anchorNoSetup
default:
    return seal(unreadable)
}
```

`rosterBytesConfigure` is kept, unchanged in meaning, as the
`anchorSetupComplete` arm of `rosterBytesVerdict`, so the CHAOS-103 differential
oracle against the real loader — asserted one-directionally, in the unsafe
direction only — still holds and still passes.

**`rosterPriorSetupEvidence` is deliberately path-scoped and nothing else, and
the first version of this fix got that wrong.** It originally also consulted
this process's recorded state-file corruption for `ui_users`
(`stateCorruptionByKind`). The round's own negative controls caught it: that
record is keyed by **kind, not by path**, so it answers "some roster in this
process was corrupt", which is a different question — and in the root package's
test binary an earlier test's real corrupt load had already set it, which
sealed the window on three legitimate first-run shapes. It is also **redundant**,
which is what made removing it free rather than a concession: the two ways a
quarantine can end are both already covered path-scopedly — the rename
succeeded, so the path is absent and the sibling is here; or the rename failed,
so the damaged file is still *at* the path and `rosterBytesVerdict` answers on
its bytes directly. A parent directory unreadable enough to make the glob lie is
one `os.ReadFile` cannot traverse either, so that case seals through the
unreadable branch first.

---

## 3. Failure scenarios

**S1 — the image upgrade (highest likelihood).** An appliance has run for a
year. A new image runs as a different non-root UID — the exact cause
`main.go:676-679` names. `docker compose up -d` restarts the proxy;
`/data/ui_users.json` is now EACCES. `loadAuth` logs one line and boots.
`/api/auth/status` on `:9090` answers `needsSetup:true`. Before the fix: every
admin API answers to an unauthenticated caller with `RoleAdmin` — install an
Allow + SSL-Bypass rule for any destination, export the configuration, read the
audit trail, add a permanent admin. After the fix: the window is sealed, the
`setup_window_sealed` row names the cause and the remedy, and
`culvert_setup_window_sealed` reads 1.

**S2 — the power loss (highest severity for data).** The volume cannot fsync —
the state `fileutil.ErrReplacedNotSynced` exists to report, and which §11.3
confirms is reachable and surfaced. A host loses power mid-roster-write; the
file comes back truncated. On boot CHAOS-05 quarantines it to
`ui_users.json.corrupt.<ns>` and continues with an empty roster. Before the fix:
the window opens **while the real accounts sit in the sibling file in the same
directory the gate just read**, and an unauthenticated `POST
/api/setup/complete` returns 200 and writes a fresh roster at the path. After
the fix: the sibling is the evidence, and the seal names it — pointing the
operator at the file that still holds their accounts.

**S3 — the read-only volume.** Same corruption, but the quarantine rename fails,
so the damaged file remains the only copy. Before the fix the window opened
**and** the 200 from `/api/setup/complete` overwrote that only copy — destroying
every admin account and TOTP enrollment, which is precisely the destruction
`--reset-password` refuses to risk on the same file. After the fix the bytes
themselves seal the window and the file is untouched.

**S4 — the bind mount that was never created.** `-ui-users-file` points into a
bind mount whose host source does not exist, so Docker creates a **directory**
there. `os.ReadFile` returns EISDIR, which is not `os.IsNotExist`. This is the
case where the grant is most clearly all cost and no benefit: the roster write
fails too, so even the attacker cannot complete setup — they simply hold
`RoleAdmin` over every other admin API until someone restarts the process.

---

## 4. Risk matrix

| # | Failure | Before | After | Sev |
|---|---|---|---|---|
| 1 | Roster unreadable (EACCES/EIO/EISDIR) | unauthenticated RoleAdmin on every admin API | window sealed, row + gauge | **CRIT** |
| 2 | Roster corrupt, quarantined | unauthenticated RoleAdmin; setup completes; roster replaced beside the sibling holding the real accounts | window sealed, sibling named | **CRIT** |
| 3 | Roster corrupt, quarantine rename failed | unauthenticated RoleAdmin; setup completes **over the only copy** | window sealed, file untouched | **CRIT** |
| 4 | State discoverable by an unauthenticated prober | `needsSetup` flips publicly, no signal to the operator | `needsSetup` stays false; the seal is on diagnostics and `/metrics` | **HIGH** |
| 5 | Genuine first run | window open | **unchanged** (negative control) | — |
| 6 | `SetAuthDurably` rollback / `{"users":[]}` | window open, wizard retryable | **unchanged** (negative control) | — |
| 7 | No `-ui-users-file` configured | gated on `IsConfigured` alone | **unchanged**, recorded as residual | LOW |

---

## 5. Recovery

**Automatic:** none, and deliberately none. The seal is close-only within a
process, so repairing the file mid-incident cannot reopen the unauthenticated
window before a restart — gated by `TestSetupWindowSeal_IsCloseOnly`, which is
the one gate no other mutation reaches.

**Manual, and already documented:** restore the roster (or its `.corrupt.*`
sibling) to the configured path and fix its ownership, then restart; or use the
`--reset-password` break-glass. The `admin_roster_durability` row already exists
to name that break-glass, and `noteResidualQuarantine`'s operator text already
says to remove a reconciled sibling — which is the same act that makes the path a
fresh install again. So the instruction an operator already has is the one this
gate needs them to follow, and the new row restates it rather than inventing a
procedure.

**The posture cost, stated plainly rather than buried.** A node whose roster is
unreadable is now **unadministrable from the network** where before it was
administrable *by anyone*. That is the right trade — the alternative is handing
the gateway to the first caller — but it is a real availability change, and one
shape of it is new: a **genuine first run on a data directory whose parent
cannot be read** (a wrong-ownership `/data` on a brand-new install) now seals
rather than offering the wizard. Such a node could not have persisted a roster
anyway, so what it loses is a wizard whose result would have evaporated at the
next restart, and `warnRosterNotDurable` and the roster-durability row both
already say so. The row names the remedy in one line.

---

## 6. Security, operational and data-integrity impact

- **Security:** closes an unauthenticated `RoleAdmin` grant on the default
  supported deployment, reachable from three ordinary storage faults. Nothing
  about a healthy node changes.
- **Operational:** a sealed window is a hard lockout, so it is `diagFail`, not
  `warn` — unlike its sibling `checkDataDirWriterPosture` postures, this one
  names a condition under which the admin plane is unusable until an operator
  acts. The row is viewer-visible and therefore path-free, gated by a test.
- **Data integrity:** S3's 200 previously overwrote the only surviving copy of
  the admin roster, password hashes, roles, TOTP secrets, consumed backup codes
  and the TOTP replay counter. That write no longer happens.

---

## 7. Monitoring, logging and alert quality

| Signal | Before | After |
|---|---|---|
| boot log | `UIUsers: failed to load %s: %v` — the fault, never its security consequence | unchanged, plus one latched line naming the held-closed window, what it means and how to recover |
| `setup_window_sealed` diagnostics row | did not exist | new; `fail`, with the cause class and the `--reset-password` remedy; path-free |
| `culvert_setup_window_sealed` | did not exist | new gauge, always emitted, so a flat 0 means "establishable" and never "feature off" |
| `culvert_setup_window_seal_reason{reason}` | did not exist | new; all three series always present, so a dashboard selector never flaps |
| `needsSetup` on `/api/auth/status` | flipped to `true` on a storage fault — the one surface an attacker polls | stays `false`; the operator reads the row instead |

**Deliberately not added:** an alert. The gauge is a steady state rather than an
event, every monitoring system can alert on a gauge at 1, and the condition is
already `fail` on the row an operator opens. Recorded here as a residual rather
than left implicit.

---

## 8. Tests

`setup_window_unreadable_anchor_chaos139_test.go` — 14 gates, plus one
replacement gate in `setup_anchor_roster_test.go` (§8b):

- **Security (4 × 3 states):** the window is not open; `durableSetupAnchor` is
  `anchorUndetermined` with the right reason; an unauthenticated request through
  the real `uiAuthMiddleware` is not granted `RoleAdmin`; `apiSetupComplete`
  refuses and creates no account; `apiSetupStatus` does not offer the wizard.
- **Negative controls (5):** absent roster with nothing beside it; a
  well-formed roster recording no account; the legacy bare-array form; no
  durable roster path configured; and the CHAOS-103 regression control — a
  durable roster with an admin still closes the window, and closes it by
  **proof** rather than by sealing.
- **Oracle preservation (1):** `rosterBytesConfigure` is exactly the
  `anchorSetupComplete` arm, so no existing caller changed behaviour.
- **Close-only (1):** repairing the file mid-process does not reopen the window.
- **Operator surface (1 + 3):** no row and a zero gauge on a healthy node; the
  row is `fail`, carries code `setup_window_sealed`, names `--reset-password`,
  and does **not** disclose the roster path; the gauge and the reason series are
  set.

The EISDIR seed is chosen over `chmod 000` on purpose: the test binary may run
as root, for whom a mode-000 file is readable, so a permissions seed would prove
nothing on some hosts — and EISDIR is a real cause the product names.

`withRosterOnDisk` now resets the seal in both directions, per the
global-test-cleanup rule in `conventions.md`.

**Mutations — five, each applied to the fixed tree and reverted:**

| mutation | caught by |
|---|---|
| M1 the original defect: an undetermined anchor reopens the window | all 4 security gate families × all 3 states, **and** the close-only gate |
| M2 an unreadable roster reads as a fresh install | the directory case only — **isolated** |
| M3 unparseable bytes read as "records no account" | the truncated case only, plus the oracle gate and the close-only gate |
| M4 the quarantine sibling stops being evidence | the quarantined case only — **isolated** |
| M5 the seal lifts instead of being close-only | `TestSetupWindowSeal_IsCloseOnly` only — **isolated** |

M2 and M4 isolating to exactly one case each is the property that matters: the
three anchor branches are independently pinned, so a future change to one cannot
be covered for by another.

---

## 8b. The pre-existing gate this round deliberately reverses

The full root-package suite found one failure, and it is the most important
single fact in this record: **`setup_anchor_roster_test.go` already pinned the
old behaviour.** `TestSetupAnchor_NegativeControls` listed

```go
{"corrupt roster", func(*testing.T) string { return `{"users":[` },
    "CHAOS-05 quarantines and keeps going; the wizard stays open"},
```

among the states that "MUST keep the window open".

That gate was **not** overridden quietly, and it was not deleted. It was read,
and the reason it states is a **description of the behaviour of the day rather
than a requirement**: SEC-SETUPANCHOR-1's scope was the *role-clamp* route, and
its negative controls were written to prove that fix did not over-close. The
corrupt-roster row is the one entry in that list that contradicts the doctrine
the same file and `store.go:1577-1586` both state in their own words:

> a roster with no usable admin is a LOCKOUT to be repaired with the
> `--reset-password` break-glass, **never a reason to grant authority to callers
> who hold none**

SEC-SETUPANCHOR-1 applied that to a roster whose admin had been *clamped*.
CHAOS-139 applies the identical argument to a roster that cannot be read or
parsed at all — a strictly weaker premise, since a clamped roster at least
proves a setup happened, while an unreadable one proves nothing and was being
treated as proof of a fresh install.

So the row was **moved, not removed**:
`TestSetupAnchor_CorruptRosterNowSealsTheWindow` now lives in the same file,
asserts the opposite authorization outcome, and carries the argument above next
to it, so the reversal is in the record where the next reader will find it. It
is also a **better** reproduction than this round's own gate: it runs the real
production sequence — the loader quarantines at boot, then requests arrive —
rather than seeding a sibling. Its first two assertions are deliberately kept
unchanged, because CHAOS-139 changed neither: `IsConfigured` still stays false
(the loader admitted no account, which is true, and is why the roster cannot
authenticate anybody), and `rosterBytesConfigure` still refuses to claim a setup
from corrupt bytes. **Only the authorization outcome moved.**

The other four cases in that list — no roster file, `{"users":[]}`, the legacy
empty array, every hash non-hex — are untouched and still pass, which is the
scoping evidence: of five pinned states, exactly the one that granted
unauthenticated admin on unprovable evidence changed.

---

## 9. What this round verified already handles failure correctly

- **CHAOS-103's durable anchor itself is sound** for the case it was built for.
  A readable roster that records a completed setup closes the window whatever
  the in-memory state says, and the differential oracle against the real loader
  still holds in the one-directional form it was written in.
- **The quarantine is the right behaviour** and is not changed. Moving a corrupt
  roster aside before any writer can overwrite it is what preserved the accounts
  in S2 at all; the defect was that the evidence it leaves was not read.
- **`--reset-password` is already correct** and needed no change. It is the
  model this fix was built from.
- **`IsConfigured`'s own terms are already fail-closed** in the direction that
  matters: the role clamp was deliberately removed from the setup-anchor test
  (`SEC-SETUPANCHOR-1`) so that a restored backup whose only admin carries an
  unenrollable role is a lockout for the break-glass rather than grounds to
  grant authority. CHAOS-139 is the same argument applied one layer out.
- **The storage plane does observe the faults that cause this.** §11.3 confirms
  `fileutil`'s observer fires on every failure branch including
  `ErrReplacedNotSynced`, so the volume fault behind S2 is counted, alerted and
  rendered per file — it simply was not connected to the authentication
  consequence.

---

## 10. Residual risk, carried forward

1. **No durable roster path configured** (`-ui-users-file` unset) still gates on
   `IsConfigured` alone. Sealing there would refuse the wizard on every
   bare-metal run that never configured a roster path; `warnRosterNotDurable`
   already warns about that deployment. Left unchanged on purpose.
2. **The seal has one bypass an operator can reach by accident:** deleting the
   `.corrupt.*` sibling while the roster path is still absent makes the path
   look like a fresh install again. That is also the documented reconciliation
   step, so the instruction is right; what is missing is a **positive** marker
   of a non-fresh install independent of the roster. Other durable surfaces on
   the same volume prove it — a non-empty config-version series, a non-empty
   audit log, the data-epoch marker, the inspection CA — and none is consulted.
   That is the next step on this finding and it is strictly more work than this
   round should take in one id.
3. **No alert on the gauge** (§7).
4. **The seal is per process, not durable.** A restart with the fault still
   present re-derives it correctly from the same evidence, so this costs
   nothing today; it would matter if the evidence were ever transient.

---

## 11. The other four domains swept this round

Four bounded investigations ran in parallel with the main sweep, per the root
guide's "parallelize independent investigations". **Provenance matters here:** the
items marked **verified** were read at source by this round; the rest are
recorded as handed-forward leads with their own file:line citations, NOT as
findings this round confirmed. A worker summary is not verification.

### 11.1 Clock rollback / forward jump in the auth plane — the highest-value handover

**Verified at source by this round.** `internal/session`'s revocation retention
is decided by `revocationLive(now, exp)` — `now.Unix() <= exp.Unix()`
(`internal/session/revocation_expiry.go:69`). Both sides are reduced to Unix
seconds, so the comparison carries **no monotonic reading** and is a pure
**wall-clock** test. `sweepLocked` **deletes** on its negation
(`internal/session/revocation_bounds.go:304-318`).

The consequence, as reported and consistent with what I read: a **forward**
clock jump makes every live revocation look expired, and the sweep is reachable
from read-only surfaces — including, per the report, `Count()`/`UserCount()` on
**every Prometheus scrape** and the DP revocation-sync round every few seconds —
after which `exportPersisted` → `SaveRevocations` **rewrites the on-disk file
without the entries**. Session *acceptance* uses the same wall clock but is
re-evaluated per request, so a clock correction restores the session while the
revocation is already gone from memory, disk and every peer. The sweep charges
none of the `RevokeReason` counters, so the `session_revocation` row stays
green. A boot with a fast clock (dead RTC, container host ahead, boot before
chrony steps) does the same thing through `LoadRevocations` → `mergeUntrusted`,
before any operator surface is serving.

**This is the right target for the next round**, and it is the same *class* as
CHAOS-139 — an unprovable or mis-measured input resolved in the permissive
direction — but a different mechanism (a destructive sweep on a wall clock,
versus an unread anchor), so it is a separate id under the one-id-per-round
convention.

Also handed forward from that sweep, unverified by this round: TOTP's persisted
replay high-water mark turns a rollback into a hard MFA lockout with no
explanatory surface (fails **closed**); AU-65 `SessionsNotBefore` compares two
persisted wall-clock seconds across nodes; the CDR dual-pin grace window is a
wall-clock `time.Unix` comparison, so a slow clock keeps a retired fingerprint
pinned; and two log-rate gates latch on a backward step. **No finding** on
`internal/lockout` (every timestamp is an in-process monotonic `time.Now`,
nothing serialized), on TOTP replay *exploitability* (the mark only rises), or on
the `hashcache`/`identcache`/`authstate`/`authcost` TTLs (all monotonic).
**And: there is no clock-skew, NTP or rollback detection anywhere in this plane**
— no metric, no row, no alert.

One non-clock item from the same sweep, worth not losing: `RevokeUser` records
`now.Add(TTL())` using the **current** session TTL, while a live cookie's `Exp`
was minted under whatever TTL was in force at login, and `/api/session-timeout`
mutates the TTL at runtime — so lowering it can expire an account revocation
long before the cookies it must kill.

### 11.2 Aggregate resource bounds and FD exhaustion

**Verified at source by this round:** `newBaseUpstreamTransport` sets
`MaxConnsPerHost: 0, // unlimited — let the OS handle it`
(`upstream_transport.go:111-116`), so the outbound side has no per-host cap and
the handling mechanism for a flash crowd to one slow origin *is* EMFILE.

Handed forward, unverified by this round: there is no process-wide bound on
concurrent connections, in-flight requests or goroutines on the proxy data
plane, and `connlimit` is per-IP, off by default, and paid **per request** so it
does not bound idle keep-alive sockets; aggregate scan-buffer memory is bounded
only per connection, which `proxy_tunnel_h2.go:47-63` already states in those
words; no code in the tree reads `RLIMIT_NOFILE`, and `/healthz` can answer 200
`ok` during cyclical EMFILE because the probe only has to win one accept; there
is no descriptor reservation for the admin plane, so an operator's login races
the flood; and the gateway ships no `LimitNOFILE` (only `culvert-maint` does).
**No finding** on accept-loop survival — `EMFILE`/`ENFILE` are `Temporary()`, so
`http.Server.Serve` backs off and continues on every non-SOCKS5 listener — on
upstream dial bounding, or on shutdown under load, each of which the report
traced to an existing bound. Notably, `internal/mcp/runtime/listener.go` already
contains the hard limit-listener shape the proxy lacks.

### 11.3 `ErrReplacedNotSynced` across the persistence plane

Handed forward, unverified by this round beyond the primitive's own contract.
The sweep's headline is **reassuring and relevant to S2 above**: `fileutil`'s
failure observer fires on *every* branch including both post-rename sentinel
branches, so no caller can hide a replaced-but-unsynced write — it is counted,
alerted, exported on `/metrics` and rendered per file as its own ledger class.
The reported divergences, each with a citation, are: `internal/mcp/tooltrust`
reverting in-memory state while the file **has** been replaced (the one thing
`fileutil`'s contract forbids), `internal/pac/profiles.go` and
`admin_settings.go` leaving the **file ahead of memory** so an unacknowledged
change activates at the next restart, `PolicyStore` landing rules while skipping
the `.meta` version sidecar so the optimistic-concurrency fence regresses across
a restart, the config-import handler answering `ok:true` for five stores whose
`Save()` error is discarded, and the UI-TLS cert write testing the sentinel on
the key but not the cert.

### 11.4 The SSE live-dashboard plane

Mostly a confirmation, which is the useful result: the sweep found that its own
two strongest leads are **already recorded as open** in this register
(2026-11-06 §10.1 — the lockstep bcrypt burst, the ungoverned `VerifyUIUser`,
`apiLimiter` exempting GET, and "no alert on the eviction or rejection
counters"). Its additional point, handed forward: `sseRevalidateEvery = 60`
counts **delivered payloads**, not time, and the per-connection counter is never
reset by elapsed time, so a broadcast outage does not expire a stream — a
revoked principal keeps an authenticated, cap-occupying connection for as long
as the broadcaster is starved. **No finding** on the hub's eviction accounting
(map membership is the invariant "present ⟺ not yet closed", so a send on a
closed channel and a double close are both impossible by construction), or on
the cap's wiring (`SetMaxClients` has only test callers, so the cap is 256
everywhere in production and the uncapped branch is unreachable).

---

## 12. Verification

Commands and results for this exact tree are recorded in the pull request.
Focused gates, the full root-package suite, `go vet ./...`, the guidance
checker, `contractcheck impact` (AUTH-001/AUTH-002, both touched only by a
string-literal→constant substitution in `store.go`, invariants unaffected) and
the Fast PR Gate's own pinned `golangci-lint` command. A passing local check is
not a passing hosted review or merge gate.
