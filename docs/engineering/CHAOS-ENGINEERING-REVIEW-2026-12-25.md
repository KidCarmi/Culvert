# Chaos engineering review — 2026-12-25

Reviewer: Culvert Chaos Engineer (automated round). Base revision `2697db1`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-153**, in a committed placeholder row as commit one
(`2bdb75b`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-151` is the highest
id anywhere on `origin/main` at `2697db1`; the open-PR sweep shows `CHAOS-152`
held by open, unmerged #2502, so the highest claimed anywhere is 152 and this
round took 153. #2502 is not duplicated: it hardens the READ half of a different
store (the threat-feed saved list choice), this work is based on `origin/main`,
and none of that branch's behavior is mixed in.

Scope: **the one configured list in this product whose entries turn inspection
OFF, and the three doors that let it fail to NARROW while reporting success.**
The round was not handed forward. It came out of asking the inverse of the
question the last two rounds asked: CHAOS-147 and CHAOS-152 both swept
*enforcing* lists for the shape where an unproven read becomes a permissive
clear. Four other failure domains were swept in parallel; §9 records what they
returned and what is handed forward.

---

## 1. Executive summary

**CHAOS-153 (HIGH) — an operator submitted a batch of SSL-bypass patterns, one
had a typo, the API answered 400 "rejected", and the gateway started relaying
the other hosts' TLS undecrypted with no audit entry, no config version, no
persisted record and no cluster publication behind it.**

`ssl_bypass_patterns` is the one host-scale list Culvert carries whose entries
make the product inspect LESS. A match relays the CONNECT without decryption,
so DLP, ClamAV, YARA, CDR and DPI never see the bytes (`proxy.go:1450`,
`sslBypass.Matches`). Every other host-scale list the snapshot carries is an
*enforcing* list, where a lost entry means MORE inspection — which is why the
register has swept those, repeatedly, for the permissive-read shape
(`CHAOS-147` blocklist, `CHAOS-152` threat-feed list choice). **The dangerous
direction for this list is the inverse, and it had no coverage at all: a bypass
set that fails to narrow.**

**The owner is not at fault, and that is what makes this a defect rather than a
design trade-off.** `internal/sslbypass`'s `set` is strictly all-or-nothing:
`compileAll` compiles every pattern before `installLocked` touches the live list
(`sslbypass.go:119-131`, `:199-214`), and `Load` is fatal at startup on a bad
pattern (`inspection_rules.go:43` → `main.go:1201`). The contract is correct and
enforced. **All three callers broke it, each in the permissive direction, each
reporting something other than what happened.**

### Door 1 — the admin API. Reachable in one request, with no fault injected.

`apiSSLBypass` installed a batch one pattern at a time and returned 400 the
moment pattern *k* failed to compile:

```go
for _, p := range body.Patterns {
        if err := sslBypass.Add(p); err != nil {
                http.Error(w, err.Error(), http.StatusBadRequest)
                return                       // ← patterns 1..k-1 are already LIVE
        }
        logger.Printf("UI: ssl bypass added %q", p)
}
```

`Add` appends under the matcher's own lock and asserts authority
(`sslbypass.go:305-323`), so by the time the handler refuses the request the
earlier patterns are enforcing. The `return` precedes **`SaveErr`,
`auditEvent`, `saveConfigVersion` and `publishClusterSettingChange`**
(`ui_policy.go:3296-3306`). Measured on a build of main through the real
handler:

| | state after `POST {"patterns":["chaos153-leaked.example.com","~^(unclosed"]}` |
|---|---|
| HTTP response | **400** — the operator is told the batch was rejected |
| `sslBypass.List()` | **`[chaos153-leaked.example.com]`** |
| `sslBypass.Matches("chaos153-leaked.example.com")` | **true** — CONNECTs relayed undecrypted |
| audit trail | **nothing** — `auditEvent` never ran |
| config version | **none** — `saveConfigVersion` never ran |
| `ssl_bypass.json` | **unchanged** — `SaveErr` never ran |
| cluster | **not published** — this node alone bypasses |
| process log | `UI: ssl bypass added "chaos153-leaked.example.com"` |

The log line is the only trace, and it is written **before** the refusal, so the
process log asserts the opposite of the HTTP response. Nothing reconciles the
two. A restart silently reverts the exemption, because it was never persisted —
which is precisely what makes the state unreproducible for whoever
investigates.

### Door 2 — the cluster snapshot apply.

`ssl_bypass_patterns` was the only host-scale weakening slice with **no
pre-apply validation**. `validateSnapshotStructure` counted it toward the
aggregate frame cap (`controlplane_snapshot.go:602-604`) and nothing else, so
compilability was first tested at apply:

```go
if snap.SSLBypassPatterns != nil {
        if err := sslBypass.SetFromPeer(snap.SSLBypassPatterns); err != nil {
                logger.Printf("DataPlane: SSL bypass patterns: %v", err)   // ← and continue
        } else {
                sslBypass.Save()
        }
}
```

`set` is all-or-nothing, so the data plane keeps its **entire previous, wider**
bypass list — while every other slice of that same snapshot (policy rules,
blocklist, taxonomy, decryption profiles) applies around it. A leader narrowing
its bypass list therefore leaves the fleet enforcing new policy against stale
exemptions, reported by one log line, with no alert, no diagnostics row and no
readiness effect.

**The doctrine that forbids exactly this is written twice in that same
function, for the two neighbouring lists.** `category_overrides` is re-validated
on the data plane so that a bad override set "rejects the WHOLE snapshot — never
a partial apply" (`:569-576`). `url_categories` was *moved* into that function
for this reason, in these words:

> the DP apply used to reject only the URL-category SLICE
> (`ReplaceAllChecked`), so a snapshot carrying one over-cap category applied
> MIXED — new rulebase against the old taxonomy, **the exact torn state a
> whole-snapshot contract exists to prevent.** Judged here so callers reject the
> ENTIRE snapshot before any slice applies  (`:607-615`)

The one slice that disables decryption was the one left out.

### Door 3 — config-version rollback.

```go
if la.mayChange("ssl_bypass") {
        _ = sslBypass.Set(b.SSLBypass)
        sslBypass.Save()
}
```

(`configversion.go:890-893`). The error is discarded and `Save()` runs
**unconditionally**: a restore whose patterns will not compile leaves the
pre-rollback list live *and writes it back to disk as the rolled-back state*,
with no log line, while the rollback reports success. Measured — on-disk after a
refused restore:

```
["chaos153-wide.example.com"]      ← the list the operator rolled AWAY from,
                                     now persisted as the rolled-back state
```

The DPI block three lines below handles precisely this case correctly, and
documents why:

> Patterns are applied (and validated) FIRST … Only on success do we mutate
> bypass hosts and persist — otherwise a bad-pattern snapshot would leave
> patterns at the old runtime value while bypass hosts were already replaced,
> **a silent mixed state matching neither the snapshot nor the prior state.**
> (`configversion.go:903-914`, roadmap/SCANNER-ROLLBACK-EXTENSION-SPEC.md §8)

### Reachability, stated plainly rather than inflated

The three doors do not share a severity. **Door 1 needs nothing but a typo in a
multi-pattern batch** — no fault, no corruption, no race, no version skew — and
it is the one rated HIGH. Doors 2 and 3 need a pattern that compiled once and
does not now, which this product reaches two ways: a corrupted or hand-edited
config-version or `ssl_bypass.json` payload (both *configuration corruption* and
*configuration rollback* are rows in this register's own simulate list, and a
truncated `~^(.*\.)?example\.com$` is exactly the shape a torn write leaves), or
a mixed-version fleet mid-rolling-upgrade where the control plane's `regexp`
accepts what the data plane's does not. A control plane cannot originate one
from its own file, because `Load` is fatal — that is the owner's doing, and it
is why doors 2 and 3 are rated MEDIUM, not HIGH.

The defect common to all three, and the reason they are one round rather than
three, is single: **no caller checks what the owner's error means, and no test
covered any of it.**

---

## 2. Failure scenarios

| # | Scenario | Trigger | Current behaviour | Expected |
|---|---|---|---|---|
| F1 | Operator pastes a batch of bypass patterns; one regex has an unbalanced paren | Typo. No fault. | 400 returned; earlier patterns LIVE, unaudited, unversioned, unpersisted, unpublished | Nothing from a refused batch takes effect |
| F2 | Same, bad pattern LAST | Typo | Every earlier pattern live; 400 | As F1 |
| F3 | Same, batch re-submitted after the typo is fixed | Operator retry | Succeeds — and silently *also* keeps the ghosts from F1, which are now persisted and published as if deliberate | A clean batch installs exactly itself |
| F4 | Leader narrows its bypass list; one pattern unusable on a data plane | Rolling upgrade across a `regexp` change; corrupted payload | DP keeps its older WIDER list; every other slice of the snapshot applies; one log line | Whole snapshot refused, DP keeps a coherent prior state |
| F5 | Operator rolls back to a config version whose bypass list will not compile | Torn write / hand-edit / cross-build import | Pre-rollback list stays live AND is written to disk as the rolled-back state; rollback reports success | Report it; persist nothing |
| F6 | As F5, then the node restarts | Power loss, reboot, redeploy | The stale list is loaded as the rolled-back state — the rollback is now indistinguishable from never having happened | The disk still holds the pre-rollback list, and the failure was reported |

F3 is worth separating out: it is how F1 becomes permanent. The ghost patterns
from the refused batch are still in memory when the corrected batch is accepted,
and the accepted batch's `SaveErr` / `saveConfigVersion` /
`publishClusterSettingChange` then persist and propagate **the union** — so a
refusal the operator saw, and dismissed, is laundered into the durable,
fleet-wide configuration by their own successful retry.

## 3. Risk matrix

| Id | Severity | Likelihood | Blast radius | Detectability before this round |
|---|---|---|---|---|
| Door 1 (F1–F3) | **HIGH** | **High** — one typo | This node; via F3, the whole fleet | **None.** No audit entry, no version, no metric, no diagnostics row. One misleading log line. |
| Door 2 (F4) | MEDIUM | Low–Medium | Every data plane | One log line on each DP |
| Door 3 (F5–F6) | MEDIUM | Low | This node, durably | **None.** No log line at all. |

Severity is driven by *what a bypass entry is*, not by how many there are: one
entry is one set of hosts whose traffic crosses the gateway with every content
control switched off.

## 4. Recovery assessment

- **Automatic recovery: none at any door.** Door 1 self-reverts on restart,
  which is not recovery — it is a second silent state change, in the opposite
  direction, at a time nobody chose. Doors 2 and 3 do not self-correct: the data
  plane keeps the wider list until a *different* snapshot carries a compilable
  one, and the rollback's bad persist survives every subsequent restart.
- **Manual recovery** at door 1 requires the operator to suspect something the
  product told them did not happen; `GET /api/ssl-bypass` would show it, but
  nothing prompts the operator to look. At door 3 the on-disk file must be
  compared with the config version by hand.
- **After this change**, each door's failure is a refusal or a report, and the
  recovery is the ordinary one: fix the pattern and resubmit.

## 5. Operational impact

Before: an operator could not distinguish "my change was rejected" from "my
change was partly applied and then disowned". The log and the HTTP response said
different things, and the audit trail — the record an incident reconstruction
actually uses — said nothing. After: the response, the log and the audit trail
agree, because nothing is installed unless all of it is.

The cluster behaviour (door 2) is the one with fleet-scale operational weight: a
snapshot refused whole is a clear, named, per-slice error the control plane can
act on, where a partial apply was a divergence that only showed up as "why is
this host still not being decrypted on node 7".

## 6. Security impact

This is the round's reason for existing. The product's content controls — DLP,
ClamAV, YARA, CDR, DPI — all sit behind decryption. An entry in this list is a
standing instruction to switch every one of them off for a set of hosts. Before
this change the product would:

- install such an instruction from a request it reported as rejected, with no
  audit record (door 1);
- keep a wider instruction than its control plane published, indefinitely, while
  obeying that same control plane on every other slice (door 2);
- persist a *superseded* instruction as the restored state of a rollback the
  operator was told succeeded (door 3).

No posture is relaxed by the fix and nothing becomes more permissive: in every
case the change moves the product toward **more** inspection, or toward a
refusal. There is no customer-visible blocking change, because a batch that is
now refused whole was already being answered with 400.

## 7. The change

Owner (`internal/sslbypass`), where the domain logic belongs:

- **`ValidatePatterns(patterns []string) error`** — pure, installs nothing. The
  pre-apply validator a door uses to judge a candidate list, the counterpart of
  `catoverride.Normalize` and `urlcat.ValidateEntries`. `nil` and `[]` are
  valid: "the operator cleared it" and "the leader proved nothing" are the
  caller's decisions, not compile errors.
- **`AddAll(patterns []string) (int, error)`** — the all-or-nothing *append*
  that `set` already was for a *replace*. Compiles the whole batch outside the
  lock and before any mutation; returns the number newly appended.

Callers:

- `ui_policy.go` — one `AddAll` for the batch; on error nothing is installed and
  the handler returns 400 as before. The per-pattern log lines move after the
  success, and are sanitized (`sanitizeLog` + `%q`), which they were not.
- `controlplane_snapshot.go` — `ValidatePatterns` in the snapshot's structural
  gate, so callers reject the ENTIRE snapshot before any slice applies. The
  `SetFromPeer` check stays as defense in depth, exactly as `ReplaceAllChecked`
  does for `url_categories`. **An absent list is deliberately not validated**:
  absent means the leader proved nothing (CLU-010) and must keep reaching apply
  as absent.
- `configversion.go` — the discarded error is reported and the stale list is no
  longer persisted as the rolled-back state.

Two helpers were extracted for the repository's cyclop threshold
(`validateSnapshotOwnerContent`, `trimmedBypassCandidates`) with no behaviour
change; see §8.

## 8. Verification

Twelve gates: six in `sslbypass_narrowing_chaos153_test.go` (three reproducers,
three negative controls) and six in `internal/sslbypass/addall_chaos153_test.go`.

**All three reproducers fail on the tree before this change** — the batch
reproducer prints the leaked pattern, the snapshot reproducer shows
`validateSnapshotStructure` accepting an uncompilable list, and the rollback
reproducer shows the stale list on disk.

**Six mutations**, each applied to the fixed tree and reverted:

| # | Mutation | Caught by |
|---|---|---|
| 1 | `AddAll` loses its pre-lock `compileAll` guard | the batch reproducer + two owner gates |
| 2 | `ValidatePatterns` always returns nil | the snapshot reproducer + the owner validator gate |
| 3 | `AddAll` refuses every non-empty batch (over-correction) | **the negative control** `…ValidBypassBatchStillApplies` |
| 4 | the snapshot gate is removed | the snapshot reproducer |
| 5 | the snapshot gate also rejects an ABSENT list (over-correction) | **the negative control** `…ValidBypassPatternsIsAccepted` |
| 6 | the rollback `Save()` is unconditional again | the rollback reproducer |

The two over-corrections are the ones worth naming: a fix that refused every
batch, or that treated an absent list as invalid and so broke CLU-010's
absent-versus-empty distinction, would both have passed the primary gates. They
are caught only because each door has a negative control.

**CLU-010 authority semantics are preserved and pinned**, not assumed: an
`AddAll` that appended nothing asserts nothing (R1, "only a change proves"), and
a refused batch leaves the list unproven. Both have gates.

**Lint.** The first form of this fix introduced two cyclop failures that the
gate's own command could not see — `cyclop` attributes to a function's
DECLARATION line, so `--new-from-rev origin/main` reported `0 issues` while
`validateSnapshotStructure` had gone to 17 (max 15) and `apiSSLBypass` to 16.
This is the exact trap `docs/agent-context/conventions.md` records, and it was
found only by the full-tree pass the conventions require. Measured with the
pinned `golangci-lint v2.15.0` built on the `go.mod` toolchain (`go1.27.5`):

| tree | full-tree issues | the two functions |
|---|---|---|
| `origin/main` (base) | 171 | not flagged |
| first form of this fix | 173 | **both flagged** |
| this change | **171** | not flagged |

Gate command (`run --new-from-rev origin/main`): `0 issues`.

**Tests run.** `./internal/...` (all green); the main package's snapshot,
cluster, policy, config-version, config-rollback, durability, API-contract and
management-surface suites; and the MGT-001 `proxy.security.ssl_bypass`
traffic-probe harness, which drives a real CONNECT through the production proxy
handler and is the registered gate most exposed to a change in this handler. The
full main-package suite was run for this exact SHA; see §10 for what that is and
is not.

**Contracts.** `contractcheck impact -base origin/main` names CFG-001, CLU-002,
CLU-003, CLU-010, MGT-001, POL-007 and POL-902. No invariant is relaxed, no
registered test was edited, and no `amended`/`retired` record is required: every
change is in the direction each contract already states. CLU-010 in particular
is strengthened in its own direction — one more owner-authority list is
validated before any slice applies — and its absent/empty distinction is
explicitly preserved and gated.

## 9. Swept in parallel, and handed forward

Four other domains were swept in parallel with bounded questions. Critical
evidence below was re-read at source by the reviewer, not taken from a worker
summary; items rated **unverified** were not.

### 9.1 Already resilient — recorded so a later round does not re-litigate them

- **A cached MITM leaf is never served past its own `notAfter`.** `cachedLeaf`
  re-checks presence, cache TTL *and* `entry.cert.Leaf.NotAfter` on every hit
  with no lock (`internal/ca/ca.go:984-997`), `signLeaf` always populates `Leaf`
  (`:1188-1212`), and the leaf is clamped to its issuer
  (`validity.go:145-156`). A backwards clock step fails in the safe direction.
- **CA rotation cannot leave an old-CA leaf reachable.** Every install goes
  through `installCALocked` → `resetLeafCacheLocked` (`provenance.go:99`), which
  clears the cache and bumps `caGen` as one transition; flights are keyed
  `{gen, host}` so a post-replacement caller cannot join a pre-replacement
  flight (`signflight.go:117-120`), a retired generation's sign is dropped
  rather than repopulating the cache (`ca.go:1010-1012`), and TLS session
  tickets are flushed because a 1.3 PSK resumption never re-runs
  `GetCertificate` (`proxy_tunnel.go:903-913`). An AST wall fails the build if
  any cache reset skips the generation bump
  (`signflight_cagen_test.go:194`).
- **Leaf signing fails CLOSED on every branch**, including the one that matters
  most: an expired or key-mismatched CA is refused before the `200 Connection
  Established`, explicitly not falling through to bypass and explicitly not
  honouring a decryption profile's fail-open setting
  (`proxy_tunnel.go:637-640`, `ca_expiry_failclosed_test.go:100`).
- **The security-weakening lists all fail toward MORE inspection.** An
  unreadable or corrupt `ssl_bypass.json` is fatal at startup
  (`inspection_rules.go:43` → `main.go:1201`); `scanexcl` and `catoverride`
  publish their view only after the whole set is built and validated
  (`scanexcl.go:155-167`, `catoverride.go:185-189`, `validate.go:34-53`);
  `catoverride` fails closed on a newer schema (`ErrSchemaTooNew`);
  `autoexclude` is memory-only, so a restart re-inspects. `scan_exclusions` is
  deliberately off the rollback surface, because "a rollback could re-trust a
  binary or host the operator chose to scan" (`config_surfaces.go:780-781`).
- **The shutdown sequence is bounded in all three phases**, and the `main.go`
  comment claiming the early registry has "no shutdown timeout" is stale prose:
  `runShutdownSequence` gives early, drain and flush each a real deadline with a
  reserve the drain cannot consume (`main_shutdown.go:104-141`), and a long-lived
  CONNECT tunnel outlasting the budget is force-closed on both branches
  (`:341-408`). Background workers are cancelled at order 40, before every queue
  flush — an inversion that is real and deliberate, and five of its six
  consequences are explicitly handled (reserve, saver-join, charged discard,
  `Background`-parented telemetry, intentional alert suppression).
- **No lock-ordering inversion exists** between two keyed locks or between a
  keyed lock and a config lock; `keyedmutex` and `connlimit` both delete their
  entry at the last release, so neither is a hostile-key growth surface
  (`internal/keyedmutex/keyedmutex.go:26-42`,
  `internal/connlimit/connlimit.go:391-399`). All 34 non-test ticker loops have
  a termination arm.

### 9.2 Handed forward, with evidence

Ranked. Each was verified at source and **is not fixed here**; none is claimed.

1. **The leaf-signing follower wait is unbounded, and the invariant that
   justifies it names an outer bound that cannot fire.**
   `signflight.go:60-62` records "NO FOLLOWER TIMER … the connection's own
   handshake deadline is the outer bound", and followers block on `<-f.done`
   with no timer (`:162`). That bound does not exist for this wait: the setup
   deadline is a conn *I/O* deadline (`proxy_tunnel.go:399-404`) and
   `HandshakeContext(r.Context())` (`:1156`) cannot interrupt a goroutine parked
   inside the `GetCertificate` callback, because no I/O happens there. A leader
   stalled inside `signLeaf` — a `getrandom` stall on a cold appliance boot with
   an uninitialised entropy pool is the realistic one (`ca.go:1116`, `:1160`) —
   therefore pins every follower for that host indefinitely, each holding a
   hijacked client conn, an FD and a connlimit slot. Only a leader *panic* is
   covered (`:173-186`); a leader that merely blocks is not. **This is the right
   target for the next round**: it is a written invariant that is false, which is
   the shape this register exists to find, and the fix is a bounded wait that
   fails closed.
2. **The MITM leaf cache is bounded by entry COUNT, not bytes, and the SNI that
   keys it is unvalidated.** `certCacheMaxSize = 10_000` with FIFO-by-insert
   eviction (`ca.go:84-87`, `:1029-1048`), but `GetCertFor` applies no length or
   shape check to `hello.ServerName` (`:936-955`) and the string becomes both the
   cache key and the leaf's `dNSName` SAN (`:1179-1183`). The repository's
   host-length gates (`maxDestHostLen=253`, `maxRawDestAuthorityBytes=1024`) are
   applied to the CONNECT authority `r.Host` and never to the SNI
   (`proxy_host_bounds.go:115`, `:149`). Per-entry bytes and per-miss CPU (one
   P-256 sign each, not collapsed across distinct SNIs) are therefore
   attacker-chosen, and 10 000 junk SNIs evict the entire legitimate working
   set. Untested.
3. **`POST /api/ssl-bypass`'s sibling doors have the same partial-apply shape
   this round fixed for the batch.** `cdr_ui.go:441` takes its operation-id
   keyed lock **without `defer`** and releases it manually at two points, so a
   panic in between wedges that key permanently with no ctx to cancel it
   (contrast the name lock at `:423-424`, which is deferred).
4. **A deliberately-cleared bypass file is re-seeded from YAML and
   *un-proves* the clear.** A file that parses as `[]` is a *proven* clear
   (`sslbypass.go:247`), but `inspection_rules.go:46-50` then calls `Seed`,
   which re-installs `cfg.SSLBypassPatterns` and sets `emptyAuth=false`
   (`sslbypass.go:151-159`). On a control-plane restart the operator's
   fleet-wide clear stops being published (`wireList` sends absent, so data
   planes keep their old lists) *and* this node re-enables bypass for the YAML
   patterns. The repopulation is pinned as intended
   (`inspection_rules_test.go:179-200`); the authority downgrade is the one
   place "proven empty" is converted back to "unknown" and is pinned nowhere.
   **Adjacent to this round and deliberately not mixed in**: it is an authority
   question for the CLU-010 owner, not a narrowing failure.
5. **`ListForPublish` fences adoptions but not `Add`/`Remove`.** The accessor
   takes `saveMu` so a capture cannot publish an adoption whose save then fails
   (`sslbypass.go:360-382`), but `Add`/`Remove` set `emptyAuth` under `mu` only
   and the door calls `SaveErr` separately. A cluster capture landing in that
   window publishes a new bypass pattern to the fleet as authority; if the save
   then fails the handler returns 500, the local file lacks the pattern, and
   nothing retracts it from the data planes — a weakening entry that outlives
   the local node's restart. Narrow window; it is the exact hazard `AdoptSeed`
   was given `saveMu` to prevent.
6. **Blocklist sidecar saves hold a hot-path read lock across `AtomicWrite`.**
   `saveExceptionsErr` (`internal/blocklist/blocklist.go:744-756`) and
   `saveManualErr` (`:1151-1168`) hold `b.mu.RLock()` across the write. `b.mu`
   is the sharded `hotRW`: a cold `RLock` is shard 0 only, a writer takes all 64
   ascending from shard 0, and the per-request `IsBlocked` picks a random shard
   — so on a wedged filesystem a concurrent mutator parks on shard 0 and stalls
   roughly 1-in-64 of every proxied destination lookup for the duration of the
   write. The large `SaveErr` deliberately releases the lock first
   (`:526-535`); the two small sidecars do not. Untested. **Unverified by the
   reviewer at source.**
7. **`support_upload_worker`'s in-RAM commit holds are never flushed at
   shutdown.** The worker dies at order 40 and `retryHeldUploadCommits` is
   called only from its own tick (`support_upload_worker.go:49-63`, `:250-273`),
   so a SIGTERM between a hold and the next 30 s tick loses the in-RAM record of
   an upload that already happened. Mitigated: the sealed blob is retained and
   no delivery is recorded, so it is a lost receipt rather than lost data, and
   the log line does reach a live log. **Unverified by the reviewer at source.**
8. **An unreadable admin-UI certificate pair is reported with the wrong
   remedy.** `customUITLSFilesPresent` returns false on *any* `os.Stat` error
   (`ui_tls_custom.go:197-205`), so a pair whose parent directory lost its
   execute bit disappears from the product's account of itself: no
   `ui_tls_cert_corrupt` row, and `ui_custom_cert_uploaded: false`. The much
   commoner EACCES-on-the-file case *is* covered — `Stat` succeeds,
   `tls.LoadX509KeyPair` fails, and the row fires — but its message says the pair
   "does not load as a matching pair" and tells the operator to re-upload, which
   is the wrong remedy for an ownership fault. Recorded as a message-quality gap,
   not a failure mode.

### 9.3 Checked and found NOT to be a defect

- **The CP-side blocklist delta ring's commit-ordered hand-off cannot strand a
  slot.** `pending` is unbounded and the drain only advances over a leading run
  of completed slots, so one abandoned reservation would freeze the ring and
  force every data plane into permanent full pulls. It cannot happen:
  `recordCommitDelta` completes the slot from a `defer`, as a resync marker,
  even if the diff panics (`controlplane_snapshot.go:1427-1440`), and
  `commitLocked` is pinned as callable only from `commitPublish`
  (`TestChaos71_Wall_OnlyCommitPublishCommits`) with nothing but an unlock
  between the reserve and the `afterCommit`. Recorded as a residual: `pending`
  has no bound and `stats()` does not report it, so a *future* change that
  stranded a slot would be silent.
- **The SSE hub's connection cap is not defeated by its own slow-client
  eviction.** The hub frees the slot on eviction while the handler goroutine may
  still be in a write, but `apiEvents` arms `SetWriteDeadline(sseWriteTimeout)`
  on every frame (`events.go:227`), so the overshoot is bounded at roughly the
  ratio of that timeout to the eviction interval, not unbounded. The hub's own
  doc comment claiming the stream has "no write deadline"
  (`internal/sse/sse.go:25-27`) is stale prose.

## 10. Residual risk

1. **Only this list was swept for the narrowing shape.** The other
   security-weakening stores were inspected (§9.1) and all fail toward more
   inspection, but that is a claim about their *load* paths. Their doors were not
   each audited for the partial-apply shape door 1 had, and the agent sweep
   already found one sibling with it (`cdr_ui.go:441`, §9.2.3).
2. **Door 2's reachability rests on a compile failure, and a control plane
   cannot originate one from its own file.** The two routes named in §1 —
   corrupted payload and mixed-version `regexp` — are real but neither was
   reproduced end-to-end against two real binaries. The *structural* gap (the one
   weakening slice with no pre-apply validation) is what is fixed; the
   probability attached to it is argued, not measured.
3. **There is still no operator-visible surface for this list's health.** There
   is no diagnostics row and no metric for SSL bypass at all — not for a refused
   batch, not for a snapshot slice refused on a data plane, not for a rollback
   that could not restore it. Each of the three doors now reports *somewhere*
   (HTTP, process log, process log), but an operator checking "is this node
   healthy" still sees nothing. A row is the natural next step and is deliberately
   out of this round's scope.
4. **F3 is fixed by construction, not by a gate.** A refused batch now installs
   nothing, so there are no ghosts for a corrected retry to launder. No test
   drives the two-request sequence; the single-request reproducer is what pins
   the property.
5. **`AddAll`'s unreachable per-pattern error branch** is kept deliberately so a
   future change to `compileAll` or `compilePattern` cannot install a
   half-applied batch without failing that branch first. It is unreachable today
   and therefore uncovered.
6. **A full-suite result is not a merge gate.** The full main-package suite was
   run at this SHA, and the gate's lint command and the full-tree lint
   measurement are recorded in §8. Hosted CI (CodeQL, the cross-repo jobs, the
   race detector over the whole tree) has not run. Nothing in this round grants
   permission to merge or deploy.
