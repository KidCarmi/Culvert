# Chaos engineering review — 2026-12-06

Reviewer: Culvert Chaos Engineer (automated round). Base revision `5948f75`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-135**, in a committed placeholder row as commit one
(`70a6656`), before any code. The claim-time check and its deliberate
deviation from the register's 2026-09-25 amendment are recorded in that row:
`origin/main` carries `CHAOS-126` as its highest id, so the amendment's
`origin/main` grep would have handed this sweep `127` — and `127` is already
claimed TWICE on open PRs (#2015, #2075), with `128`–`134` on #2119, #2125,
#2133, #2155, #2175, #2226 and #2261. This sweep took the next id free of
every claim visible anywhere rather than the next id free on `origin/main`
alone.

Scope: **the order in which a bulk configuration apply publishes the two
halves of the access posture.** Not the values, which several rounds have
swept, and not their durability, which CHAOS-27 and CHAOS-46 swept. The
sequence.

---

## 1. Executive summary

Culvert's access posture is two separately published values:

- the **ordered rulebase**, an immutable revision swapped under
  `policyStore.mu` (`policy.go` `ReplaceAll`), and
- the **default action** for traffic no rule matches, a process-wide packed
  atomic word (`defaultPolicyActionState`, `proxy.go:33`).

The enforcement path reads them independently and under neither owner's lock —
`applyPolicyDecision` at `proxy.go:901` for HTTP/CONNECT, `defaultPolicyAllows`
at `socks5_policy.go:165` for SOCKS5. That is a deliberate and good decision:
it is why the hot path costs two atomic loads instead of a lock. Its
consequence is that **any interval between the two publications is a window in
which live traffic is judged by a mix of the outgoing and the incoming
configuration.** Nothing in the data path takes `configRollbackMu`
(`configversion.go:505`), which serializes rollbacks against each other only.

Two bulk paths move both halves at once, and **they had opposite orders.**
Neither author appears to have asked the sequencing question, and the result is
that each path was accidentally safe in exactly the direction the other was
unsafe in:

**CHAOS-135a (MED) — a config-version rollback TO a hardened configuration
spent an fsync still allowing what it had just revoked.**
`applyConfigBackup` published the restored rulebase
(`policyStore.ReplaceAll`), then performed that rulebase's own durable write
(`policyStore.Save()` → `policy.go` `saveTo`: marshal, temp file, fsync,
rename, parent-directory fsync), and only then published the restored default
action (`applyRollbackDefaultAction`). Rolling back from a permissive
configuration (`default_action: allow`) to a hardened one (`deny`) therefore
left a window — one whole synchronous disk write wide — in which every request
matching none of the restored rules was **allowed**, under the posture the
operator had just revoked.

**CHAOS-135b (MED, wider blast radius) — a control-plane snapshot that
RELAXES the default action spent the same window allowing what the push was
about to deny, on every data plane it reached.**
`applySnapshotTrafficExceptBlocklist` published the default action FIRST,
unconditionally (`controlplane_snapshot.go:1884` at base), then the rulebase
and its durable write. For a hardening push that is the correct order. For a
relaxing push (`deny` → `allow`) it is the mirror of 135a: the allow is live
while the incoming rules are not, so a host the pushed rulebase blocks is
allowed for the width of the window — and this path runs on every fleet policy
push to every node, not on an operator's occasional rollback.

**Both are silent.** A request admitted inside either window is recorded as an
ordinary `default-allow` (`proxy.go:903`); nothing in the line, and no counter
or metric anywhere, says a posture transition was in flight.

**What the repository already knew, and where it stopped.**
`policyContentKey` (`policy_learning_admin.go:235-247`) exists precisely
because "the DEFAULT ACTION setter flips an atomic WITHOUT advancing the
generation" — the codebase had already established that these two values can be
observed out of step, had already paid for an ABA-proof packed word to make the
observation reliable, and had drawn the conclusion for **memo correctness in
the learning engine**. It was never carried across to **enforcement**.

### Measured, on this tree, through the production paths

Window width — `ReplaceAll` + `Save()`, best of five after a warm-up, on this
container's filesystem (a fast overlay; the fsync is the whole term and on a
loaded or slow appliance volume it is unbounded):

| rules in the restored set | best | mean of five |
|---|---|---|
| 1 | 1.53 ms | 1.89 ms |
| 50 | 1.61 ms | 1.90 ms |
| 500 | 2.89 ms | 3.45 ms |
| 2000 | 7.26 ms | 10.17 ms |

Posture observed at the instant the restored rulebase reached disk, captured
through `fileutil`'s write-success observer (called synchronously on the
applying goroutine, so what it reads is what a concurrent request would have
been judged by):

| probe | before | after |
|---|---|---|
| rollback `allow` → `deny` (hardening) | default action **`allow`** — unmatched traffic admitted | `deny` |
| rollback `deny` → `allow` (relaxing) | `deny` | `deny` (unchanged; already safe) |
| CP snapshot `deny` → `allow` (relaxing) | default action **`allow`** — the pushed denies not yet live | `deny` |
| CP snapshot `allow` → `deny` (hardening) | `deny` | `deny` (unchanged; already safe) |

---

## 2. The rule, and why it is the right one

The two orderings available to a caller publishing two independent values are
`rules-first` and `default-first`. Write the posture for traffic no rule
matches as a pair:

| | window state | hardening (`allow`→`deny`) | relaxing (`deny`→`allow`) |
|---|---|---|---|
| rules-first | (rules_new, def_old) | **allowed** — the destination denies it | denied — safe |
| default-first | (rules_old, def_new) | denied — safe | **allowed** — the destination's new deny RULES are not live |

Neither fixed order is safe in both directions, which is exactly why two paths
written independently landed on opposite ones and each looked fine to its
author. The correct invariant is not an order but a property:

> **the window must never be more permissive than either endpoint.**

For the default action that property is achievable for free, because it is a
single atomic word whose publication can simply be sequenced:

> **DENY-WARD LEADS, ALLOW-WARD FOLLOWS.**

The window's default action is then `deny` whenever either endpoint's is — the
strictest posture the two endpoints agree is reachable, and the register's
stated preference for failing closed when a transition cannot be made atomic.

Implemented once, at a shared chokepoint
([policy_posture_publication.go](../../policy_posture_publication.go)), so the
two call sites cannot drift apart again:

- `defaultActionPublicationDenies(raw)` — exactly `"allow"` is allow-ward;
  `"deny"`, the legacy `"block"`, a capitalised `"Allow"`, a typo and the empty
  string are all deny-ward, because `parseDefaultAction` accepts only the two
  canonical words and everything else reaches enforcement through the
  fail-closed non-canonical path (POL-007,
  [default_action_noncanonical.go](../../default_action_noncanonical.go)).
- `publishPostureDefaultAction(raw, publish, swapRules)` — invokes each side
  exactly once, in the order the predicate chooses. Callers pass the swap **and
  its durable write** as `swapRules`: keeping the write inside the closure is
  the point, since it is the widest part of the window and an allow-ward
  publication must not land until the rules it belongs with are live and
  durable.

The empty string is the one input whose meaning differs between the two callers
and it is safe for both under the same answer: a rollback enforces `""` as
deny, so it must lead; a snapshot treats `""` as "keep the current action" and
publishes nothing at all, so where its no-op runs cannot change what any
request observes.

---

## 3. Failure scenarios

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | Operator rolls back to a zero-trust configuration under load | unmatched traffic ALLOWED for one fsync, silently | window is deny |
| F2 | As F1 on a slow or contended volume | the same window, now as wide as the volume's fsync latency | window is deny regardless of fsync latency |
| F3 | As F1 with a 2000-rule restored set | ~7–10 ms window, measured | window is deny |
| F4 | Operator rolls back to a permissive configuration | window denies — safe, uncosted | unchanged; now a documented, deliberate fail-closed cost |
| F5 | CP pushes a relaxed default action plus new deny rules | every node allows the newly-denied hosts for one fsync | the allow lands only after the rules are live and durable |
| F6 | CP pushes a hardened default action | window denies — safe by accident | safe by rule, pinned by a negative-control gate |
| F7 | Rollback of a pre-extension version (`default_action: ""`) | enforced deny, but published last — window allowed | `""` is deny-ward and leads |
| F8 | Rollback of a non-canonical value (`"block"`, `"Allow"`) | enforced deny, published last — window allowed | deny-ward, leads; POL-007 reporting, counter and gauge unchanged |
| F9 | Rollback that does not change the default action | no posture window (both halves already agree) | unchanged — the fix must not cost availability here, and a gate proves it does not |
| F10 | Rollback whose `Save()` queues behind a save already in flight on `saveMu` | window was two durable writes wide | the deny already leads, so width no longer matters in the dangerous direction |
| F11 | Rollback refused by the rule-type gate | nothing restored (gate runs before anything) | unchanged |
| F12 | SIGHUP reload of a hardened policy file | rules-first window; unmatched traffic allowed through an O(rules) category-authority walk | **unchanged — see §8.2** |

---

## 4. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 135a | Rollback to a hardened posture allows unmatched traffic for one fsync | **MED** | HIGH — every hardening rollback | one node, one fsync of traffic | **none** — logged as ordinary `default-allow` |
| 135b | Relaxing CP push allows what it is about to deny, for one fsync | **MED** | HIGH — every relaxing fleet push | **every data plane the push reaches** | **none** |
| 135c | Two apply paths with opposite, unexamined orders | **MED** | certain (state, not an event) | the invariant itself | none — each path looked locally correct |

Severity is MED and not higher because the exposure is bounded by one durable
write per event, not by an outage: nothing stays wrong afterwards. It is not
LOW because the direction is a security-posture inversion during the exact
operation an operator performs **in order to** harden, because the window is
proportional to a storage latency the product does not control, and because
135b multiplies it by the fleet.

---

## 5. Recovery assessment

Nothing to recover. Both windows are transient by construction — the end state
was always correct, and no state is corrupted — which is also why neither had
ever been noticed. There is no automatic recovery path to assess and no manual
one to document, and that is precisely the hazard profile that survives
indefinitely: a fault with no residue leaves nothing for an operator or a test
to find afterwards.

---

## 6. Operational, customer, security and data-integrity impact

**Customer.** Before: during a hardening transition, a bounded number of
requests the destination configuration forbids are served. After: during a
relaxing transition, a bounded number of requests the destination allows are
denied — a blip, and the deliberate fail-closed choice. At a representative
500 req/s and the measured 1.5–10 ms window that is single-digit requests per
transition on healthy hardware, and proportional to fsync latency on unhealthy
hardware.

**Security.** The fix removes a posture inversion from both bulk apply paths.
Stated plainly in the other direction: this round does **not** make the posture
transition atomic — see §8.1 — it makes the half that governs *all* unmatched
traffic fail closed.

**Operational.** One behaviour change an operator can observe: a relaxing
rollback or push now denies for the width of one durable write instead of
allowing early. This is not a new refusal mode — the requests in question were
already being denied an instant earlier — but it is the direction the choice
was made in, and it is recorded here rather than left to be discovered.

**Data integrity.** Unaffected. No persistence behaviour changed: the same
stores are written, in the same order, with the same durability reporting. The
rollback's admin-settings save (`installRewriteRulesDurable`) still runs after
the posture is published in both branches, so the live default action it
captures is unchanged.

**Monitoring and logging.** Unchanged, and still the weakest part — see §8.3.

---

## 7. What is already right, and the code path that provides it

Per the round's brief, the resilience that was already here and did not need
changing:

- **The packed default-action word** (`proxy.go:33-57`). Value and change
  revision live in ONE atomic, every set strictly increases it, so value and
  change-signal can never be observed out of step and an allow→deny→allow round
  trip cannot alias (the ABA defence recorded as Codex rounds 18/19). This is
  why the fix needed no new synchronisation: sequencing two reliable
  publications was enough.
- **Fail-closed parsing** (`default_action_noncanonical.go`, POL-007). `""`,
  `"block"`, `"Allow"` and any typo enforce deny, are counted per source and
  exposed as `culvert_default_action_noncanonical`. The ordering fix inherits
  that for free: every value that enforces deny is deny-ward.
- **Whole-version refusal before anything is restored**
  (`policyRulesetError` at the top of `applyConfigBackup`,
  `policy_ruletype_gate.go`). A stored version holding a rule type this build
  cannot enforce is refused before a single store is touched, so there is no
  "deny published, rules refused" state to reason about.
- **Immutable rulebase publication** (`policy.go` `ReplaceAll`). One lock, one
  revision, published whole — no partially-installed rulebase is ever visible,
  which is what makes "the window" exactly two states rather than many.
- **End-to-end save ordering** (`policy.go` `saveTo`'s `saveMu`). An older
  snapshot cannot rename after a newer save and regress durable policy.
- **`policyStore.Save()`'s durability**: temp file, fsync, rename,
  parent-directory fsync, with `saveMeta` skipped on failure so the sidecar
  cannot claim a version the rules file does not carry.
- **The apply-fixture wall**
  (`TestSnapshotApplyFixture_Wall_EveryApplyCallerBindsFreshOwners`). It failed
  this round's own two new snapshot tests until they called
  `bindFreshAdmissionOwners`, because `applySnapshotAdmission` mutates the IP
  filter and the rate limiter in place (RISK-030). A boundary test that catches
  the reviewer is a boundary test that works, and it is recorded here as
  evidence rather than quietly satisfied.

---

## 8. Residual risk

### 8.1 The RULEBASE half is still not atomic (open, by design of this round)

No ordering of two independent publications can deliver the *intersection* of
two rulebases. Concretely: in an allow-ward transition, a host the **incoming**
rulebase denies and the outgoing one says nothing about is allowed for the
width of the window, because the incoming deny rule is not live yet and the
default is on its way to allow. The fix closes the half that governs all
unmatched traffic; it does not close this.

Closing it needs ONE published view carrying both halves, read by the
enforcement path as a single pointer load. That is a change to the hot path's
ownership (`proxy.go:901` and `socks5_policy.go:165` read the word directly,
and `policyContentKey` keys a memo on the two revisions separately), not a
change to these two call sites, and it is deliberately not attempted here.

### 8.2 The SIGHUP reload path has the same shape and CANNOT be reordered

`applyHotReload` (`main.go:1992-2003`) loads the new rules
(`hotReloadPolicyFile` → `policyStore.Load`, which publishes) and then sets the
default action, so it is `rules-first` and carries 135a's direction. Its window
contains no fsync but does contain `refreshConfigLedgerTargets()` and
`reportUnresolvedCategoryRefs()` — the latter copies the whole rulebase and
resolves every category reference against every authority under a mutex,
emitting a log line per newly unresolved reference
(`policy_category_health.go:163-182`).

It is not fixed here because the fix does not apply: the default action's
publication is **conditional on the outcome of the rule load** — POL-005
requires that a refused policy file keep BOTH the running rules and the running
default action (`policy_ruletype_gate.go:358-360`) — so a deny-ward lead would
have to be published before the information that decides whether to publish it
exists. Reordering would mean loading into a candidate without publishing,
which changes `policyStore.Load`'s contract and POL-005's gate. Carried
forward, with that reason, as the next increment in this domain.

### 8.3 Nothing can report that a request was decided inside a transition

The windows are invisible before and after. There is no counter, log field or
metric that distinguishes a `default-allow` decided during a posture transition
from any other, so an operator cannot answer "did anything get through while I
was rolling back?" — before this fix, or after it for §8.1's rulebase half. The
smallest honest instrument is a transition-scoped counter incremented by the
chokepoint and read by the decision path; it is not added here because a
counter on the hot path is a measurement this round has not costed, and a
monotonic total would answer "ever" rather than "just now" — the same recency
gap CHAOS-114/115 recorded for the scan sidecar.

### 8.4 The remaining rollback surfaces have their own, unswept windows

The posture is published before the IP filter, the rate limiter and the scan
and filter stores (`applyFilterStoresFromBackup`, `rl.Configure`,
`rl.ReplaceExemptions`), each of which is its own publication with its own
window, and `applySnapshotAdmission` replaces the IP filter in place
unconditionally. This round swept the access posture only. Whether admission
should lead or follow the posture is a separate question with a separate answer
and was not investigated.

### 8.5 The width is measured on one filesystem

The numbers in §1 are this container's overlay filesystem. They establish that
the window is milliseconds rather than microseconds, which is the load-bearing
claim; they are not an appliance measurement, and the fsync term on a loaded
volume is the part that cannot be bounded from here.

---

## 9. Verification

**Gates added: eight**, all in `main`
([chaos135_rollback_posture_order_test.go](../../chaos135_rollback_posture_order_test.go)),
every one driving the PRODUCTION apply functions rather than a replica:

| gate | what it pins |
|---|---|
| `TestCHAOS135_RollbackToDeny_NeverAllowsThroughTheDurableWrite` | 135a — the security claim |
| `TestCHAOS135_RollbackToAllow_DeniesThroughTheDurableWrite` | the allow-ward window stays fail-closed |
| `TestCHAOS135_SnapshotRelaxing_DeniesThroughTheDurableWrite` | 135b — the fleet-scale claim |
| `TestCHAOS135_SnapshotHardening_NeverAllowsThroughTheDurableWrite` | negative control: the direction the CP path already had right |
| `TestCHAOS135_RollbackNotTouchingThePosture_NeverDenies` | **customer control** — an unrelated rollback must not deny through its own window |
| `TestCHAOS135_PreExtensionSnapshotDefaultActionLeads` | `""` is deny-ward |
| `TestCHAOS135_DefaultActionPublicationDenies` | the decision table, including `"block"`, `"Allow"`, `" allow"` |
| `TestCHAOS135_PublishPostureDefaultActionOrder` | each side runs exactly once, in the chosen order |

The observation point is `fileutil`'s write-success observer, restored to the
production `noteStorageWriteSuccess` on cleanup — not to nil, which would leave
the recovery-by-evidence row blind for every later test in the package. Rules
and the default action are restored TOGETHER (`conventions.md`).

**Mutations: four, each applied to the fixed tree and reverted.** Every one is
caught, and asymmetrically — which is the evidence that the gates test the
*rule* and not merely the code as written:

| mutation | caught by |
|---|---|
| rollback restored to its original `rules-first` order (the pre-fix production code) | `RollbackToDeny`, `PreExtensionSnapshot` |
| CP snapshot restored to its original `default-first` order (the pre-fix production code) | `SnapshotRelaxing` |
| predicate forced to "always lead" | `RollbackToAllow`, `SnapshotRelaxing`, + both unit gates |
| predicate forced to "always follow" | `RollbackToDeny`, `SnapshotHardening`, `PreExtensionSnapshot`, + both unit gates |

**Checks run** (toolchain `go1.27.4`, from `go.mod`'s `toolchain` line):

- `go build ./...` — clean.
- `go vet ./...` — clean.
- `go test -count=1 .` (the whole root package, 1818 files) — **ok, 446.8 s**.
- `go test -count=1 -run 'ConfigVersion|Rollback|DefaultAction|Snapshot|Policy|CHAOS135|RISK030' .` — ok.
- `golangci-lint v2.15.0` (the version
  [pr-fast-gate.yml](../../.github/workflows/pr-fast-gate.yml) installs, built
  with the `go.mod` toolchain), the gate's own command
  `run --new-from-rev origin/main` — **0 issues**.
- The same linter, FULL tree, compared against the identical measurement taken
  on `origin/main` in a separate worktree, because `cyclop`/`funlen`/`gocognit`
  attribute to a function's DECLARATION line and `--new-from-rev` cannot see a
  function a change made more complex: **25 `cyclop`, 7 `funlen`, 24
  `gocognit` on both trees**, and the four findings inside the two touched
  files are the same four pre-existing functions on both
  (`validateConfigSnapshot`, `applySnapshotClusterRuntime`,
  `rollbackConfigVersion`, `CurrentConfigSnapshot`) — none of them touched by
  this change. No new complexity finding.
- `go run ./cmd/contractcheck impact -base origin/main` — **CFG-001, CLU-002,
  CLU-003, POL-007, POL-902**. None of their invariants changes: CFG-001 is a
  capture/apply round-trip of VALUES (same surfaces, same values, only the
  publication order moves); CLU-002 is control-plane version monotonicity and
  CLU-003 is publish-at-commit, neither touched; POL-007's non-canonical
  enforcement, reporting, counter and gauge all still run through the same two
  functions and are additionally pinned by this round's decision table; POL-902
  is category-reference drift, untouched. No `amended`/`retired` record is
  needed.

**Checks NOT run, and why.** No hosted CI, CodeQL, race-shard or coverage run
for this SHA — those are the PR's gates and a local pass is not one of them.
`go test ./internal/...` was not run: no file under `internal/` is touched, and
the `main`-package suite that exercises every seam this change uses is green.
No appliance or multi-node deployment was available, so 135b is demonstrated
through `applySnapshotTrafficExceptBlocklist` — the single function both the
full-snapshot and the delta apply paths reach (`controlplane_snapshot.go:1820`,
`controlplane_delta.go:353`) — rather than over a real control-plane push.

**Complete site inventory**, so the fix's coverage is checkable rather than
asserted. Every production publisher of the default action:

| site | both halves? | status |
|---|---|---|
| `configversion.go` `applyConfigBackup` | yes | **fixed** |
| `controlplane_snapshot.go` `applySnapshotTrafficExceptBlocklist` (full + delta + HA bundle + DP last-good) | yes | **fixed** |
| `main.go:2001` `applyHotReload` (SIGHUP) | yes | §8.2 — cannot be reordered |
| `ui_policy.go:3071` `apiDefaultAction` | no — the action alone | not applicable |
| `admin_settings.go:430`, `rewrite_default_action_startup.go:39` | startup, before any listener serves | not applicable |

---

## 10. Suggested improvements, in the order they are worth doing

1. **One published view carrying both halves** (§8.1). The only thing that
   makes the transition atomic. Costs a hot-path ownership change and a memo-key
   rework; worth scoping as its own ADR, not as a chaos round.
2. **A transition-scoped decision counter** (§8.3), with recency rather than a
   monotonic total, so "did anything get through" is answerable.
3. **Sweep the remaining rollback surfaces for the same question** (§8.4),
   starting with admission, where fail-open and fail-closed are already
   domain-specific and documented.
4. **Candidate-load for the reload path** (§8.2), which would let SIGHUP obey
   the same rule without weakening POL-005.
