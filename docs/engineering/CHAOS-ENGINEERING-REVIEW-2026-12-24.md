# Chaos engineering review — 2026-12-24

> **Landed 2026-12-25 with these additions to the text below.** The refusal
> lasted one boot: the corrupt file is moved aside, so the next start found no
> file, or one written from defaults. The lost choice is now saved
> (`threat_feed_choice_unknown`) until an admin chooses again. Manual sync
> answers `409` meanwhile, and choosing again must name both lists.

Reviewer: Culvert Chaos Engineer (automated round). Base revision `2697db1`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-152**, in a committed placeholder row as commit one
(`7b29eb9`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-151` is the highest
id on `origin/main` at `2697db1` (it merged as #2451 earlier today), and the
sweep of all 38 open pull requests finds none claiming a chaos id, so the
highest claimed anywhere is 151 and this round took 152.

Scope: **the startup gate that decides whether this node asks a third-party
supplier for its list**, added by #2481 (`e7d7793e`) one day earlier together
with the operator's per-list switch. The round deliberately does not touch the
adjacent scan-outcome vocabulary that #2498 and #2499 are working on (F-018):
that is the traffic-record plane, this is the source gate, and no behaviour of
either branch is mixed in.

---

## 1. Executive summary

**CHAOS-152 (HIGH) — an operator turned a threat list off because their
organisation does not hold that supplier's terms, and an ordinary read fault on
an unrelated file put the node back to asking every supplier for everything, on
the next boot, with the admin surface reporting the compiled default as the
operator's own choice and the list beside it as healthy.**

#2481 shipped the switch and saw the ordering problem immediately: the saved
choice is restored LATER in startup than the feed is started. So it built a
gate. `startThreatFeedIfEnabled` holds scheduled rounds before `Start`
(`scanning_startup.go:72`) under a comment that states the purpose in one
sentence —

> *"The operator's saved choice of lists is restored later in startup
> (LoadAdminSettings). Scheduled rounds wait for it, so a node restarting with a
> list turned off sends that supplier nothing from the defaults."*
> (`scanning_startup.go:68-71`)

— and `loadPersistentAdminState` releases it once the choice is installed
(`persistent_admin_state_startup.go:69`).

**The gate has two states and the decision has three.** `LoadAdminSettings`
reaches `applyAdminServices` → `applyAdminThreatFeedSources`
(`admin_settings.go:184`, `:400`) only on a file it decoded. Three other exits
return before it:

| Exit | Condition | `tf.sources` afterwards |
|---|---|---|
| `admin_settings.go:109` | the file does not exist | `DefaultSources()` — and that is CORRECT, nobody chose |
| `admin_settings.go:121` | the file EXISTS and `os.ReadFile` failed (EACCES, EIO, EISDIR) | `DefaultSources()` — a guess |
| `admin_settings.go:138` | the file EXISTS and did not decode; quarantined | `DefaultSources()` — a guess |

The release at `persistent_admin_state_startup.go:69` was unconditional, under a
comment naming only two of the three: *"The saved choice of threat lists is
installed (or there was none and the defaults stand)"*. A file that exists and
could not be read is neither. The round that followed read `plan()`
(`internal/threatfeed/sources.go:331-351`) from the compiled defaults — **both
lists on, no Auth-Key** — and fetched both.

Three facts make it a defect rather than a tolerable default.

1. **The compiled default is the one outcome the feature exists to prevent.**
   The switch's stated reason is an operator "whose use a supplier's terms do
   not permit" (#2481's own message). The gate exists for exactly one sentence
   of behaviour, and on this fault it produces the negation of that sentence. A
   request to a third party cannot be withdrawn once sent.
2. **A configured credential silently becomes no credential.** `plan()` builds
   the authenticated abuse.ch export only when `s.URLhausAuthKey != ""`
   (`internal/threatfeed/sources.go:336-340`). The default carries no key, so a
   node that had one asks for the legacy credential-less export instead — the
   supplier sees unauthenticated traffic from the single customer who went to
   the trouble of presenting a credential, which is the shape of the licence
   problem, not a degradation of it.
3. **The surface built in the same PR to answer "what is this node doing"
   answers wrongly.** `statusLocked` (`internal/threatfeed/sources.go:371-392`)
   derives `Enabled` from `tf.sources` and the state from the fetch record, so
   after the first round each list reports `Enabled: true` and `healthy`. The
   fault is loud where it belongs — `noteStateFileUnreadable` raises an alert
   and a diagnostics row, `quarantineCorruptStateFile` an alert and a `/readyz`
   fail row, and both say "every GUI-saved admin setting is using its default" —
   but nothing stops the request, and the one panel an operator would open to
   check this specific question shows a green list they did not ask for.

**This is the shape three merged rounds already settled in their own
subsystems** — CHAOS-139 (an unreadable admin roster is not a fresh install),
CHAOS-143 (a read fault on the enable sentinel is not "never enabled"),
CHAOS-148 (an unreadable HA config must not erase the synced-standby record) —
re-entered through a gate written one day ago to prevent precisely this. **A
read fault is being read as "nobody chose".**

**Second half, in the one mutator the same PR added.** `ApplySources`
(`internal/threatfeed/sources.go:182-205`) replaces `tf.urls`/`tf.domains` and
publishes them without `tf.markLocked()` — the only production writer of those
fields that does not (`applySync`, `threatfeed.go:521-523`, and
`installClusterFeed`, `:1839-1845`, both do). `globalThreatFeed` is a
`genTracked` ledger target (`config_store_generations.go:49`), so
`Tracker.Ahead()` never lists the feed DB while memory is ahead of it: a
configuration version committed in the window between the publish and the save
is recorded durable over a change the file does not hold — the exact G1 race
`config_store_generations.go` exists to close — and a save that FAILS leaves the
divergence with no surface at all beyond one `obs.Printf`. The save was also
gated on `removed > 0`, a count of DOMAIN entries only, so a removal that
touched the URL table alone was published to the request path and never written.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| S1 | `admin_settings.json` exists, `os.ReadFile` returns EACCES (volume remounted, ownership changed by a restore) or EIO (failing disk). Operator had turned URLhaus off. | The node requests URLhaus and OpenPhish from the compiled defaults on the first round and every 6 h after. | No list is requested. The last downloaded copy stays enforced. Every list reports `failing` / `choice_unreadable`. |
| S2 | Power loss during a settings save leaves torn JSON; `adminsettings.Decode` fails and the file is quarantined. | Same as S1. | Same as S1. |
| S3 | As S1, on a node with a saved URLhaus Auth-Key. | The node asks `urlhaus.abuse.ch` for the legacy credential-less export, unauthenticated. | No request. |
| S4 | `admin_settings.json` absent (first boot, fresh volume). | Both lists fetched — correct, nobody chose. | Unchanged. Pinned by a positive control. |
| S5 | Settings readable, URLhaus off. | OpenPhish only — correct. | Unchanged. Pinned by a positive control. |
| S6 | Operator turns a list off; the volume is read-only when the removal is persisted. | The removal is live on the request path, absent from the file, and the durability ledger reports the file current. | The ledger lists the feed DB ahead until a write lands. |
| S7 | Operator turns off a list that owns URL entries whose host the other list owns in the domain table. | The removal is published and never written; a restart restores it until the next round. | Persisted. |
| S8 | A node booted with an unreadable choice; the operator re-states it through the API. | n/a (the gate was already open on the wrong value). | The refusal lifts and rounds resume at once, no restart. |

---

## 3. Risk matrix

| Id | Likelihood | Impact | Severity | Note |
|---|---|---|---|---|
| S1/S2/S3 | Medium — every fault in the register's simulate list (permission denied, read-only volume, power loss, slow/failing filesystem) reaches it, and the file is written on every admin mutation | High — an un-withdrawable outbound request to a third party under terms the operator stated they do not hold; a configured credential silently dropped | **HIGH** | Fixed |
| S6 | Low–Medium — needs a write fault concurrent with the operator's change | Medium — a configuration version recorded durable over a change the file does not hold (G1) | **MEDIUM** | Fixed |
| S7 | Low — needs the turned-off list's hosts to be owned by the other list in the domain table | Low — self-heals at the next round or the next boot's restore | **LOW** | Fixed |

---

## 4. Recovery assessment

**Before.** Automatic recovery existed and was the problem: the node recovered
*into* the compiled default and stayed there for the life of the boot. Manual
recovery required noticing the admin-settings alert, repairing the file and
restarting — while the per-list panel said the lists were healthy, so the one
surface that would prompt that check argued against it.

**After.** The refusal is a stable, reported state with two recovery paths:
repair or restore `admin_settings.json` and restart (the existing alert and
`/readyz` row already name the file), or re-state the choice through
`POST /api/security-scan/feeds/sources`, which lifts the refusal and releases
the parked round immediately — `ApplySources` clears it and calls
`ReleaseSources`. No new retry loop is introduced: the gate is a channel the
round waits on, so a refused node parks one scheduler goroutine and makes no
requests at all, rather than backing off against a condition nothing in the
process can clear.

Deliberate asymmetry: **refusing costs freshness, never coverage.** The
published `readView` is untouched, so the copy loaded from the feed DB keeps
being matched on the request path.

---

## 5. Operational impact

- A node whose settings file breaks stops refreshing threat intelligence. That
  is a real cost and it is reported in three places: the existing
  admin-settings alert and diagnostics / `/readyz` row, each list's status with
  the reason `choice_unreadable`, and the staleness plane as the copy ages.
- The common case — a node where nobody turned anything off — also stops
  refreshing. This is the trade the round makes consciously: the node cannot
  distinguish "nobody turned anything off" from "the operator turned a list
  off" once the file is unreadable, and only one of the two mistakes is
  irreversible. §9 records the alternative that was rejected.
- No configuration, API schema, UI label or metric changed. The refusal reuses
  the existing `failing` state and the free-text `reason` field.

## 6. Security impact

- **Fail-closed on an outbound third-party request.** The guarantee the fix
  establishes is narrow and exact: a node that does not know the operator's
  choice contacts no supplier.
- **Credential posture.** A saved Auth-Key can no longer be silently replaced
  by "no credential" for the life of a boot.
- **No enforcement change.** Nothing about what is blocked, allowed, scanned or
  logged changes. The threat tables, the domain allowlist and control-plane
  imported entries are untouched by the refusal; `CheckURL` / `CheckDomain`
  read the same published view.
- **No new secret surface.** `RefuseSources`'s reason is a fixed string built in
  package main; no URL, no key, no path from the settings file enters it.

## 7. Data integrity impact

The second half is the integrity half. `ApplySources` now reports its mutation
to the generation ledger before attempting the write, so the feed DB is listed
ahead of its file for exactly the window in which it is, and a failed write
keeps it listed. A removal that changed only the URL table is now written.
Nothing about the file format, the wire format or the cluster snapshot changes.

## 8. Monitoring, logging and alert quality

- One new log line, at the moment of refusal, naming the cause and the posture:
  *"the saved choice of threat lists could not be read (…) — this node is
  requesting NO list rather than every list from the defaults; it keeps
  enforcing its last downloaded copy"*.
- Each list's status answers the operator's actual question instead of
  reporting the compiled default as healthy. `reason` carries the bounded class
  `choice_unreadable` inside a sentence, so alerting can match on the class and
  a human reads the sentence.
- No new alert: `state_file_corrupt` and the unreadable-state-file diagnostics
  row already fire for this fault and already name the file. A second alert for
  the same cause would be duplicate noise.
- [Operator runbook](../operator/threat-feed-freshness.md) gained the state, its
  meaning, both recovery paths and why the trade is made that way round.

## 9. Considered and deliberately NOT done

- **Release the gate with both lists treated as off.** Rejected: a round with
  every list "off" puts both sources in `replacedSources`, and `carryForward`
  then drops every entry either list owns (`threatfeed.go:506-525`) — the node
  would WIPE its threat tables to express "I do not know the choice". Coverage
  must not pay for an ownership question.
- **Fall back to the compiled defaults with an extra alert.** Rejected: the
  alert already exists, and it did not stop the request. An alert is not a
  control.
- **Persist the choice a second time in the feed DB**, so an unreadable
  `admin_settings.json` still yields the last known choice. Attractive — it
  would also remove the common-case freshness cost in §5 — but it creates a
  second authority for one setting, which is the thing `AGENTS.md` ownership
  rules exist to prevent, and it changes the feed DB's on-disk document. Left
  to the owner; recorded in §13 as `R1`.
- **A new `Outcome`-style state in the closed per-list vocabulary.** Rejected
  for this round: it would move the OpenAPI schema, the generated frontend
  types, both admin UIs and their label tests for a condition the existing
  `failing` + `reason` pair expresses exactly.
- **Touching `applySync`, `plan`, `carryForward` or the request path.** Not
  done. The fix adds one gate state and two lines inside `ApplySources`.

## 10. What this round verified already handles failure correctly

Recorded because the round went looking for these and found them sound; they
are referenced by code path, not asserted by reputation.

- **The hold itself is correctly placed.** `HoldSources` runs before `Start`,
  and the cold-start round goes through `waitSources` inside the scheduler's
  `Run` (`threatfeed.go:402-409`) rather than around it, so the "empty DB,
  sync immediately" path is gated too. A zero-value gate cannot deadlock a feed
  that never asked for the hold: `New` creates `sourcesReady` and closes it at
  once (`threatfeed.go:281-283`), so `ReleaseSources` without `HoldSources` is a
  no-op rather than a `close` of a nil channel.
- **A failed fetch keeps the last-known-good copy**, and so does an HTTP 200
  with zero usable entries (`fetchFeedInto`, `threatfeed.go:569-590`): both
  return `replaced = false`, so `carryForward` keeps that source's prior
  entries. A round in which every source fails changes nothing.
- **A list turned off while a round was already downloading it does not come
  back with that round's results**: `applySync` re-reads the choice under the
  lock that publishes (`threatfeed.go:512-517`, the #2481 review fix).
- **The Auth-Key is kept out of error text and logs.** The key is a path
  segment of the authenticated export URL and `net/http` quotes the URL in its
  errors, so every error from an authenticated request passes through
  `redactSecret`, which strips the verbatim, path-escaped and query-escaped
  forms (`sources.go:143-156`); `ValidAuthKey` confines the value to an
  alphabet that cannot change the request's host or path; `SourceStatus`
  carries no URL and no error text; and the surface registry marks
  `threat_feed_urlhaus_auth_key` `Sensitive` and `AdminDurable`-only, so export,
  import, version rollback and CP→DP are all off (`config_surfaces.go:560-570`).
- **The admin-settings failure branches are otherwise right.** A read error
  deliberately does NOT quarantine (a transient permission blip must not move a
  healthy file aside) while a decode error does, and the corrupt bytes are
  preserved against the next save — pinned by
  `admin_settings_corruption_test.go`. This round changes neither; it only adds
  a latch recording which branch ran.
- **`keyedmutex`, `sealbox` and the SOCKS5 accept loop** were swept as
  candidates and are sound: the keyed mutex is reference-counted so a key is
  deleted only when no waiter holds it; `sealbox` rejects low-order recipient
  keys before sealing and returns one opaque error for every open failure; the
  accept loop backs off interruptibly, distinguishes a shutdown `ErrClosed`
  from an unexpected one, and reports the listener down rather than spinning.

## 11. Tests

Red before the fix, green after, each failing for the stated reason:

| Test | Pins |
|---|---|
| `TestSourceGate_UnreadableChoiceContactsNoSupplier` (root) | S1: a present-but-unreadable settings file (EISDIR, the same branch as EACCES/EIO) ⇒ no supplier request. Red on `2697db1`: `requested "/urlhaus"`. |
| `TestSourceGate_CorruptChoiceContactsNoSupplier` (root) | S2: torn JSON, quarantined ⇒ no supplier request. Red on `2697db1`: `requested "/urlhaus"`. |
| `TestSourceGate_ReadableChoiceFetchesOnlyTheListLeftOn` (root) | S5 positive control: the gate still opens and fetches exactly the list left on. |
| `TestSourceGate_RefusedChoiceIsVisibleOnTheAdminSurface` (root) | The admin API reports `failing` with the cause, not the compiled default as healthy. |
| `TestApplySources_LedgerSeesTheRemovalUntilItLands` (owner) | S6: a write fault leaves the feed DB listed ahead; a landed write clears it. |
| `TestApplySources_PersistsAURLOnlyRemoval` (owner) | S7: a removal that changed only the URL table reaches the file. |
| `TestRefuseSources_ShutsTheGateAndSaysSo` (owner) | The refusal keeps the published copy enforced, shuts the gate, reports every list with a reason, and `ApplySources` lifts it (S8). |
| `TestAuthorityWall_EveryMutatorProvesPersistsAndPublishes` (owner, existing) | Extended: the two new exported methods are classified, so neither can silently become a content mutator. |

The owner-package tests drive the real `writeFile` seam and the real
`storegen.Tracker`; the root tests drive the real `LoadAdminSettings` and the
real scheduler, with the suppliers replaced by a local server (the package's
`RefuseSupplierRequestsForTest` gate means a non-loopback feed request fails the
suite by construction).

## 12. Verification

Toolchain from `go.mod`: `toolchain go1.27.5`, and `go version` agrees. Linter
from the gate that blocks the change, not from `PATH`:
`GOTOOLCHAIN=go1.27.5 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0`,
the version `.github/workflows/pr-fast-gate.yml:281` installs.

| Check | Command | Result |
|---|---|---|
| Red before the fix | `go test ./ -run TestSourceGate_ -count=1` at `2697db1` behaviour | 2 failures: `requested "/urlhaus"` on both fault branches; the positive control passed |
| Red before the fix (second half) | `go test ./internal/threatfeed/ -run TestApplySources_ -count=1` with `markLocked` and the write condition reverted | 2 failures: `ahead = []`, and the URL still on disk |
| Whole module | `go test ./... -count=1` | PASS, 146 packages, exit 0 (root package 455 s) |
| Owner package | `go test ./internal/threatfeed/ -count=1` | PASS |
| Root, touched areas re-run at the final tree | `go test ./ -run 'TestSourceGate_\|TestFeedSources_\|TestLoadAdminSettings_\|TestStartupSequence' -count=1` | PASS |
| The gate's own lint command | `golangci-lint run --timeout=10m --new-from-rev origin/main` | **0 issues** |
| Full-tree lint | `golangci-lint run --timeout=20m` | 168 pre-existing issues, none attributable to a function this change touched. `cyclop`, `funlen` and `gocognit` attribute to a DECLARATION line, which `--new-from-rev` cannot see, so this pass is the one that matters: no `ApplySources`, `statusLocked`, `LoadAdminSettings`, `RefuseSources` or `releaseThreatFeedSourceGate` finding |
| The one complexity finding in a touched FILE | `gocognit -top 3` on `admin_settings.go` at `origin/main` and at HEAD | `saveAdminSettingsWithOverrides` = **33 at both**; pre-existing, and not a function this change touches |
| Instruction/guidance integrity | `python3 docs/agent-context/check.py` | PASS (108 blocks, 497 navigation links, 117 route edges) |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | Names CLU-010, POL-007, POL-900 as contracts whose code is touched. **None is amended**: the change adds no snapshot field, capture, authority flag or publication (CLU-010), touches no default-action owner or derivation (POL-007, POL-900), and edits only three early-return branches of `LoadAdminSettings` plus a new package-level latch. Their tests stand and pass. No `amended`/`retired` record is required |

Not run, and why: the hosted Fast PR Gate and CodeQL (they run on the pull
request, and a passing local check is not a passing merge gate); the real
suppliers (the package refuses any non-loopback feed request under test by
construction — `RefuseSupplierRequestsForTest`, and the authenticated abuse.ch
export remains verified only against a local stand-in, as #2481 recorded);
`-race` on the whole module (the touched owner package has its own `race_on`
build-tagged suite and the full module run above includes it).

## 13. Residual risk

- **R1 — the common-case freshness cost (§5).** A node where nobody turned a
  list off also stops refreshing while its settings file is unreadable. The fix
  takes the safe side of a question the node cannot answer. The clean removal is
  to give the feed its own durable record of the choice; recorded in §9 as
  rejected for scope, and left to the owner.
- **R2 — the gate is per-process and carries no recency**, the register's
  standing gap (WK-5, CHAOS-59, 123, 124, 126 R4, 137 R3, 151). A refused node
  that is restarted with the file still unreadable refuses again, which is
  correct; nothing ages the refusal out on its own, by design.
- **R3 — domain-entry ownership across the two lists is last-writer-wins.** A
  host both lists name is owned in the domain table by whichever fetch ran
  second, so turning the other list off can remove a host the remaining list
  also names, until the next round re-adds it. Pre-existing, unchanged by this
  round, and the reason S7 exists; it over-blocks for less than one interval
  rather than under-blocking, so it is not a security defect. Recorded for the
  owner.
- **R4 — the refusal is reported, not alerted, on the feed's own plane.** It
  rides the existing admin-settings alert. A fleet that alerts only on
  `culvert_threat_feed_*` series sees it as staleness, two sync intervals late.
