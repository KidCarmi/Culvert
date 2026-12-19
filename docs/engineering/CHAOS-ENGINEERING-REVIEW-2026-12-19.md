# Chaos engineering review — 2026-12-19

Reviewer: Culvert Chaos Engineer (automated round). Base revision `1327992`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-147**, in a committed placeholder row as commit one
(`ae8d085`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-137` was the
highest id anywhere on `origin/main` at `1327992`; nine chaos ids are held by
**open, unmerged** pull requests — see §12, which treats that as an operational
finding in its own right — so the highest claimed anywhere is 146 and this
round took 147.

Scope: **the blocklist considered as a cluster-synced list**, and what a
control plane that restored nothing does to every data plane's copy of it.
The round was not handed forward; it came out of a sweep for the shape CLU-010
exists to prevent, asking which lists the snapshot carries are *not* behind the
authority gate.

---

## 1. Executive summary

**CHAOS-147 (HIGH) — the blocklist is the one cluster-synced list a control
plane publishes without proving it, so a replacement or unrestored control
plane clears the fleet's primary deny list on its first snapshot.**

CLU-010 gives every owner-authority list in `ConfigSnapshot` one rule. An
empty list is published as an explicit clear (`[]`, every data plane wipes its
copy) only when the owning store **proves** the state — parsed from an existing
file, changed by a mutation in this process, or installed from a peer snapshot
— and is otherwise published as **absent** (`null`), so data planes keep their
own copy. The contract states the reason in its own words: *"A list that is
empty because its file is missing, unreadable or corrupt … restored nothing and
is published as absent"*, and it names exactly two recorded exceptions
(rate-limit exemptions and identity-provider profiles).

`blocked_hosts` was behind none of it:

- the capture was a bare `bl.List()` with no authority read
  (`controlplane_snapshot.go:2604` at base), not a `wireList` call;
- the registry bound it `semAlwaysReplace` with **no** `WireWipeCapable` row
  (`config_surfaces.go:189` at base), which also kept it out of the wire-wipe
  parity test, the capture wall and the peer-install wall — each of those walls
  iterates `WireWipeCapable` rows, so the one list outside the scheme was the
  one list none of them could see;
- the field carries no `omitempty`, so an empty store serializes as `[]`;
- the apply is an unconditional `bl.ReplaceFeedEntries(snap.BlockedHosts)`
  followed by `bl.Save()` (`controlplane_snapshot.go:1899` at base), which wipes
  the synced feed entries for a **nil** list exactly as it does for an empty one
  — so "absent" would not have protected anybody either.

**Measured on this tree, before the fix, through the real served snapshot and
the real data-plane poll** (`cuwServedRaw` → `gcMarshalCache.serve`, and
`DataPlaneClient.fetchAndApply`), on a control plane whose blocklist store bound
a path and restored no file — the state `tryLoadBlocklistFile` leaves when it
logs *"Blocklist not found at %s — starting with empty list"*:

| probe | observed at base |
|---|---|
| served `blocked_hosts` | **`[]`** — an authoritative clear |
| served `policy_rules`, `ssl_bypass_patterns`, `file_block_extensions`, `node_groups` | `null` — correctly absent |
| the other seven owner lists in the same snapshot | `null` — correctly absent |
| a data plane enforcing `evil.example.com` as a feed entry, after one poll | **not blocked** |
| the same data plane's own manual block | still blocked (re-injected, PR #249) |
| the same probe with `blocked_hosts: null` on the wire | **also wiped** |

Eleven lists were withheld and one was published, in one snapshot, and the one
that was published is the largest and most security-central deny list in the
product.

**Why the blocklist was left out is not mysterious, and it is the reason this
round is bigger than a capture fix.** It is the only list that also rides a
**delta chain**. Gating the capture alone would have moved the wipe rather than
removed it: the commit diffs the previously published hosts against the new
ones (`commitLocked` → `buildBlocklistDelta`), so an absent list would have been
recorded as a delta that removes every host, and a data plane would have applied
it without ever seeing the absent field. Three further edges follow from that
and are closed with it (§6).

**Severity is HIGH and the exposure is operational, not theoretical.** The
unproven state is what a control plane is in whenever its blocklist file is not
there to restore: a replacement node brought up on a fresh volume while the
existing data planes keep serving, a restore that did not carry the blocklist,
a data directory moved or re-created, a first boot after the file was removed.
In every one of those the fleet is the thing that still holds the right answer,
and the fleet is what gets cleared. Recovery is automatic only if the control
plane has feeds configured and one of them completes; a manually curated
blocklist does not come back at all.

---

## 2. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| 1 | Replacement control plane on a fresh volume; data planes still enrolled and enforcing | first snapshot publishes `blocked_hosts: []`; every data plane wipes its synced entries and persists the empty set | published absent; every data plane keeps and keeps enforcing its copy |
| 2 | Control plane restored from a backup that did not carry the blocklist | same clear | absent |
| 3 | Operator deletes the last blocklist entry (the case the wipe exists for) | clear propagates | **unchanged** — clear still propagates, on both the full and delta paths |
| 4 | HA standby that never synced is promoted | publishes `[]` | publishes absent; once it has applied a leader snapshot, `ReplaceFeedEntries` asserts authority and a promotion republishes the leader's list |
| 5 | Replace-mode configuration import carrying no blocklist | `ClearAll` over an already-empty store recorded authority; the next publish cleared the fleet | asserts nothing (R1) |
| 6 | A save on an unproven empty store | wrote an empty main file, so the **second** start parsed it as a proven empty list and cleared the fleet | writes nothing (R2) |
| 7 | Delta path on an unproven control plane | *(reachable only after the capture fix)* would record a remove-everything delta | resync marker with no advertised fingerprint |
| 8 | Idle-drift check against a version that advertises no fingerprint | *(reachable only after the delta fix)* every data plane holding its own entries reads as drifted and pulls a full snapshot on every poll | no verdict; the drift check is skipped for that version |
| 9 | Data-plane restart after a snapshot that carried no list | *(reachable only after the capture fix)* last-known-good records `null` and the first poll cannot resume by delta | last-known-good reconstructed from `FeedList()`, as the delta path already did |
| 10 | Unreadable (not missing) blocklist file at boot | `logFatalf` — the control plane refuses to start | **unchanged**; this round does not touch it, and it is why a *corrupt* file never reaches the capture |

Scenarios 7–9 are not pre-existing defects. They are the edges the fix itself
opens, found by reasoning the change through the delta plane before shipping it,
and each is closed in the same change with its own gate.

---

## 3. Risk matrix

| Risk | Likelihood (before) | Blast radius | Severity | Status |
|---|---|---|---|---|
| Fleet-wide blocklist clear from an unproven control plane | Medium — any control-plane replacement or partial restore | Every data plane | **HIGH** | Fixed |
| Second-restart clear (R2: an unproven empty recorded as parsed) | Medium — one save on a fresh control plane | Every data plane | **HIGH** | Fixed |
| Replace-mode import without a blocklist proving an empty list (R1) | Low–Medium | Every data plane | **HIGH** | Fixed |
| Promoted standby withholding the leader's list | Low | Data planes that missed a clear | MED | Fixed (peer install asserts) |
| Delta path carrying the wipe the full path withholds | — (fix-introduced) | Every data plane | **HIGH** | Closed in the same change |
| Resync-on-every-poll from an unadvertised fingerprint | — (fix-introduced) | Control-plane load, WAN | MED | Closed in the same change |
| Clear no longer reaching the fleet (a regression of the feature) | — | Operators | **HIGH** | Pinned by a positive control gate |
| Manual blocks lost on apply (PR #249 regression) | — | Data planes | MED | Pinned by a control gate |

---

## 4. Recovery assessment

**Before.** Automatic recovery existed only by accident: if the control plane
had a feed configured, the next successful sync re-populated its store, proved
it, and the following publish restored the fleet — a window of up to one feed
interval (the default is hours). A blocklist curated by hand, or one whose feeds
had been removed, never came back: the entries existed nowhere else, because the
data planes had just overwritten their own copies and persisted the result
(`bl.Save()` runs inside the apply). Manual recovery meant re-importing the list
on the control plane from an external source. Nothing alerted; the only trace
was the data planes' own `applied config v%d (0 blocked hosts, …)` log line,
which looks identical to a legitimate clear.

**After.** The failure does not occur: the fleet's copies are the surviving
authority and nothing overwrites them. The control plane logs once per field,
through the existing `noteUnprovenList` path, that `blocked_hosts` *"is empty
and was neither loaded from an existing file nor changed since start-up; it is
published as absent, so data planes keep their own copy"*. Recovery of the
control plane's own list is unchanged and ordinary: restore the file, re-import,
or let a feed sync — and the first such change proves the list and publishes it.

---

## 5. Operational impact

- **Nothing an operator does changes.** No new setting, flag, route, config key
  or GUI binding; no API shape change. `blocked_hosts` keeps its wire name and
  its absence of `omitempty`.
- **One new log line**, once per process, from the existing unproven-list
  reporter — the same sentence eleven other lists already emit.
- **A control plane with an unproven blocklist now costs full polls instead of
  deltas** for as long as it stays unproven, because its commits record resync
  markers. That is a deliberate, bounded degradation (one full pull per poll per
  data plane) chosen over the alternative, which is a correct-looking delta that
  wipes. It ends at the first change to the control plane's own list.
- **Mixed-version fleets, both directions.** An older control plane's
  `bl.List()` is never nil, so it keeps sending `[]` or a list and an upgraded
  data plane behaves exactly as before. An older data plane receiving the new
  absent list wipes — which is precisely what it already did with the `[]` it
  used to receive, so it is no worse off; it simply does not gain the fix.

---

## 6. Security impact

The blocklist is a **deny control**, and every defect here fails it open. A
cleared blocklist does not degrade a protection, it removes one: the hosts an
operator or a threat feed marked as blocked are served. Three properties are
restored, and one is deliberately preserved:

1. **A failed load on one node cannot relax enforcement on another.** This is
   CLU-010's whole point and the blocklist was the gap in it.
2. **An unproven empty list is never recorded as a proven one** (R2), so the
   failure cannot become permanent on the second restart.
3. **A no-op does not assert authority** (R1), so an import that carries no
   blocklist cannot clear one.
4. **A deliberate clear still clears.** Withholding an operator's clear would be
   a different failure of the same control — a host the operator un-blocked
   staying blocked is a visible outage, and one they *meant* to leave blocked
   staying blocked is not a security property anybody asked for. The positive
   control gate exists so this cannot be traded away later by accident.

The change touches cluster write authority, so it was reviewed as such: the
direction is strictly toward *preserving* an existing deny list, the decision is
made from the owning store's own evidence rather than from any peer's assertion,
and nothing about how a snapshot is authenticated (mTLS, the epoch fence, the
provenance tag) is altered.

---

## 7. What already handled failure correctly, and why

Recording these matters as much as the finding: three adjacent paths were
examined and are right as they stand.

- **A blocklist file that exists and cannot be READ refuses the boot.**
  `tryLoadBlocklistFile` (`blocklist_startup.go:66`) calls `logFatalf` on any
  non-`IsNotExist` load error. That is why the "corrupt file" case never reaches
  the capture at all, and it is the correct posture: a control plane that cannot
  read its own deny list should not serve one. The gap was only the *missing*
  file, which is legitimately a fresh install and must not be fatal.
- **Data-plane-local manual blocks already survived every apply.**
  `ReplaceFeedEntries` re-injects `b.manual` into the enforcement maps under the
  same lock, and `ApplyDelta` skips a removal of a manual host (PR #249,
  `internal/blocklist/delta.go`). The wipe this round found took the *synced*
  entries only, which is why it is invisible on a node whose blocks are manual.
- **The delta path already reconstructed the last-known-good blocklist.**
  `snapForDisk.BlockedHosts = bl.FeedList()` (`controlplane_client.go`) exists
  because "the remainder omits BlockedHosts, so a cold restart would otherwise
  re-apply an empty blocklist" — the same defect class, found and fixed on the
  delta path alone. This round applies the identical reconstruction, with the
  identical reasoning, to the full path's newly possible absent list. That the
  delta path got it and the full path did not is the clearest evidence that the
  gap was an oversight rather than a decision.

---

## 8. What was deliberately NOT done

- **No alert.** An unproven blocklist on a control plane is not, on its own, a
  fault: it is the ordinary state of a fresh install. The existing once-per-
  process log line and the `config_store_durability` row (via
  `noteStoreLoadFailed`, which the blocklist already registers for its `.manual`
  sidecar) are the surfaces. Adding a row that fires on every greenfield install
  would train operators to ignore it.
- **No recency on the unproven-list report.** Same standing gap the register has
  recorded since WK-5; not opened here.
- **`List()` was kept as the published value**, not `FeedList()`. What is
  published is unchanged by this round — only *whether* it is published. A
  control plane's manual blocks reaching data planes as feed entries is
  long-standing behaviour with its own callers; changing it is a separate
  decision and would be a customer-visible one.
- **The `-blocklist` boot path's fatal-on-unreadable posture is untouched.**

---

## 9. Suggested improvements (beyond this change)

1. **Make the walls structural rather than row-driven.** Every CLU-010 wall
   iterates `WireWipeCapable` rows, so the one list outside the scheme was
   invisible to all of them. A wall that starts from the `ConfigSnapshot`
   *fields* — every slice field the data plane applies wholesale must either be
   captured through `wireList` or carry a recorded exception — would have caught
   this at the moment the row was written. This is the highest-value follow-up
   and is a test-only change.
2. **Recency for the unproven-list report** (WK-5 / CHAOS-59 / 123 / 124 / 126 /
   137 / 146), so an operator can tell "absent since boot, three days ago" from
   "absent since the restart ten minutes ago".
3. **A fleet view of per-node list authority.** Nothing aggregates it, so an
   operator cannot see that one node is withholding a list its peers publish.

---

## 10. Residual risk

1. **An older data plane in a mixed fleet does not gain the fix.** It wipes on
   the absent list exactly as it wiped on the `[]` it used to get. Recorded, not
   fixable from the control plane: the wire shape that means "keep" is the one
   an older build reads as "clear".
2. **The gate is per-process and per-node.** Authority is this node's own
   evidence; nothing aggregates it across a cluster, so an operator cannot see
   that one control plane is publishing a list as absent while its peers publish
   content.
3. **`List()` is still the published value**, so a control plane's manual blocks
   still reach data planes as feed entries and a data plane's apply still cannot
   tell them from feed content. Out of scope (§8) and unchanged by this round.
4. **An unproven control plane costs full polls.** Bounded and self-ending (§5),
   but on a large fleet over a thin WAN it is real load, and nothing reports it
   as a cause distinct from ordinary resyncs beyond `statConfigDeltaResync`.
5. **No alert on the condition** (§8), deliberately — the signal depends on
   someone reading a log line or the durability row.
6. **The authority signal is in-memory only.** A control plane that proved its
   list by a mutation, then restarted before the save landed, is unproven again
   — which is the safe direction (it withholds rather than clears) but means the
   proof is not durable the way the policy store's file is.
7. **Nothing here changes what happens when the control plane's blocklist is
   unreadable rather than missing.** That still refuses the boot (§7), which is
   right, but it means a flapping volume turns a deny-list read into a
   start-up failure rather than a degraded start.
8. **CHAOS-146's, 137's and 136's residuals are untouched** and remain open.

---

## 11. Tests

Thirteen gates in `blocklist_publish_authority_chaos147_test.go`, plus the
blocklist added as a first-class owner to three existing CLU-010 audits.

| Gate | Property |
|---|---|
| `UnrestoredControlPlaneDoesNotClearTheFleetsBlocklist` | **the reproduction**, end to end: real served snapshot, real `fetchAndApply`, a data plane that keeps enforcing |
| `AnAuthoritativeClearStillWipes` | **the positive control that matters most** — an operator's clear of the last entry still reaches the fleet |
| `AParsedFileIsAuthority` (×2) | **negative control**: an existing file, an EMPTY one included, is published; only a missing file withholds |
| `TheApplyHonoursAbsentAndEmptySeparately` (×2) | the two wire shapes at the apply, plus the manual-block control (PR #249) |
| `AnAbsentBlocklistCommitsAResyncMarkerNotARemoveEverything` | the delta half, with a control that an authoritative clear still deltas |
| `NoAdvertisedFingerprintIsNoDriftVerdict` | the resync-loop edge, with a control that idle-drift detection still works |
| `LastGoodReplayDoesNotReplayAnAbsence` | the restart edge: the node's own feed list is persisted |
| `PeerInstallAssertsAuthorityUnconditionally` (×2) | `ReplaceFeedEntries` and `ApplyDelta` assert even over identical contents |
| `R1AnImportThatRestoresNoBlocklistProvesNothing` | R1 at the step a replace-mode import takes, with a positive control and the R2 save check |
| `EveryClusterSyncedListIsGated` | **the wall**: a node that restored nothing withholds EVERY owner list, no survivor |

Added to existing audits: `cupOwners` (per-owner load-outcome audit — missing,
unreadable, parsed-empty), `cuwOwners` (empty-over-empty write audit, R1+R2) and
`cpaRows` (peer-install table, with the blocklist's own file reloaded to prove
the authority survives a restart). The load-outcome audit needed two
owner-appropriate inputs, both recorded in the test: the blocklist's
parsed-empty file is an **empty file**, not `[]`, because its format is a
newline-separated host list; and its "unreadable" case is a path the loader
cannot open, because that format has no parse failure at all.

**Mutation testing.** Seven mutations, each applied to the fixed tree and
reverted, each caught:

| mutation | caught by |
|---|---|
| M1 — the capture publishes the list ungated (the base) | the reproduction, the last-good gate, `EveryClusterSyncedListIsGated`, **and** both pre-existing walls (`TestClusterPeerAuthority_…`, `TestClusterUnprovenEmpty_Wall_CaptureReadsContentsAndAuthorityTogether`) |
| M2 — the apply no longer skips an absent list | the reproduction, the apply gate's absent case, the last-good gate |
| M3 — an absent blocklist is diffed instead of marked resync | the delta gate |
| M4 — an unadvertised fingerprint reads as known | the drift gate |
| M5 — the last-good records the absence | the last-good gate |
| M6 — `ClearAll` proves unconditionally | the R1 gate **and** `TestClusterUnprovenEmpty_EmptyOverEmptyKeepsAuthority/blocked_hosts` |
| M7 — the save records an unproven empty list | the R2 assertion **and** the same per-owner audit |

One more finding came out of the full-tree lint comparison rather than the
gates, and is recorded in §13: the R2 save guard made `SaveErr` one point too
complex for `cyclop`, which `--new-from-rev` structurally cannot see.

A first mutation harness reverted the three deletion-shaped mutations by
replacing the empty string, which silently failed and left M3 applied under M4
and M5; those two were re-run individually against a verified-clean tree. The
contaminated run is recorded here rather than quietly discarded, because its
first reading looked like two gates catching a mutation neither of them touches.

---

## 12. An operational finding about this process, not about the product

Nineteen consecutive chaos rounds are open and merged into nothing: `CHAOS-127`
(#2075, #2015) through `CHAOS-146` (#2374), with `CHAOS-137` the only one of the
recent set on `origin/main` (as the register placeholder, not the fix). This
round is the twentieth. The consequences a reader should know are unchanged from
CHAOS-137 §12 and CHAOS-146: the register's documented "highest id on
`origin/main`" procedure is stale by nine rounds and the open-PR sweep is now
the load-bearing half of the claim; and each of those rounds found a real defect
and shipped a fix that is sitting in a branch, so the product has the defects and
the branches have the fixes.

This round's change does **not** conflict with any of them: it is cut from
`origin/main` and touches `internal/blocklist`, the cluster capture/apply/delta
plane and the CLU-010 test tables, which the nine open chaos branches do not.

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test . -run TestChaos147 -count=1 -v` | 13/13 pass; each of 7 mutations caught (§11) |
| CLU-010 suites | `go test . -run 'ClusterUnproven\|ClusterPeerAuthority\|ClusterSeededDefaults\|ClusterClearPropagation\|ConfigSurfaces' -count=1` | pass |
| Owner package | `go test ./internal/blocklist/ -count=1 -race -shuffle=on` | pass |
| Shuffled | `go test . -count=1 -shuffle=on -run '…cluster+blocklist set…'` (x3) | pass |
| Race | `go test . -count=1 -race -run '…cluster set…'` | pass |
| **Whole root package** | `go test . -count=1` | **pass** (432 s at the final tree; 444 s before the cyclop extraction) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** (139 packages) |
| GUI parity | `go test . -count=1 -run 'GUIParity\|Parity\|StaticIndex'` | pass |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | `RECORDED CLU-010: invariant text changed`, with this round's reason; nine contracts' code touched, their tests still stand |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=20m --new-from-rev origin/main` | **0 issues** |
| Lint, full tree vs base | `golangci-lint run --timeout=25m . ./internal/blocklist/...`, measured on this tree and on `origin/main` | **183 issues on both sides, the identical set** |

**A note on the linter version, because it contradicts the convention and the
next round will hit it too.** `docs/agent-context/conventions.md` says to take
the linter from the gate that blocks you — `golangci-lint@v2.15.0`, built with
the `go.mod` toolchain. Built exactly that way here (`go1.27.5`, confirmed by
`go version -m`), **v2.15.0 panics on every package of this module**:
`panic: package requires newer Go version go1.26 (application built with
go1.25)`. Its vendored `go/types` cannot type-check a module whose dependencies
declare `go 1.26` (ten of them do, `cloud.google.com/go/*`, `crewjam/saml`,
`go-ldap/ldap/v3` and others) against a main module declaring `go 1.27.0`. This
is a property of the tree, not of this change: it reproduces on an unmodified
`origin/main` worktree. The measurements above were therefore taken with
**v2.16.0**, built with the same toolchain, and are labelled as such rather than
presented as the gate's own result. The Fast PR Gate's own run is still the
authority, and this is exactly the situation the convention warns has
"repeatedly been recorded as local lint is unavailable" — except that here it is
the PINNED version that cannot run, which is worth the gate owner's attention.

The full-tree comparison earned its keep. The R2 save guard pushed
`SaveErr`'s cyclomatic complexity from 15 to 16 — one finding
`--new-from-rev` could not see, because `cyclop` attributes to a function's
declaration line. It was fixed by extracting `unprovenEmptyLocked`, not
suppressed, and the totals then matched the base exactly.

Not run: the hosted CI aggregate, CodeQL, and the Docker/e2e suites. A passing
local check is not a passing merge gate.
