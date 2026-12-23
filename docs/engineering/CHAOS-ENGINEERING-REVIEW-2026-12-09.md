# Chaos engineering review — 2026-12-09

Reviewer: Culvert Chaos Engineer (automated round). Base revision `fade220`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-138**, in a committed placeholder row as commit one
(`341c070`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-126` was the
highest id anywhere on `origin/main` at `fade220`; `CHAOS-127`–`CHAOS-137` are
held by open PRs (#2075/#2015, #2119, #2125, #2133, #2155, #2175, #2226, #2261,
#2271, #2281, #2286), and none of the 100 open PRs holds `CHAOS-138`.

Scope: **the memory backstop's own detection** — whether the P0-2 protection
that is supposed to turn a large config-apply into GC pressure instead of an
OOM kill actually engages on the hosts Culvert ships to, and whether the
diagnostics row built to confirm it can be believed.

---

## 1. Executive summary

`memory_backstop.go` was written to close a real exposure: applying a 2 M-host
`ConfigSnapshot` on a Data Plane node is a build-then-swap that peaks a few
hundred MiB, and `debug.SetMemoryLimit` at 80% of the container cap turns the
transient-garbage half of that spike into GC work instead of an OOM kill. The
file is careful and honest about what a soft limit can and cannot reclaim. Its
scope comment explicitly warns the reader not to over-claim.

It read the wrong file.

**CHAOS-138a (MED, HIGH on affected hosts) — the probe read the cgroup MOUNT
ROOT, not the limit governing this process, so on every layout where the cgroup
mount is not virtualized the backstop never engaged.**
`detectContainerMemoryLimit` (`memory_backstop.go:152-168` at base) read
`/sys/fs/cgroup/memory.max` and `/sys/fs/cgroup/memory/memory.limit_in_bytes`
— both fixed paths at the top of the hierarchy. Docker on a cgroup-v1 host does
not virtualize the cgroup mount, and neither does Kubernetes: the container
sees the full host hierarchy, the mount root reports the kernel's "unlimited"
sentinel, and the real cap sits on the nested path named by
`/proc/self/cgroup` (`/docker/<id>`, `/kubepods/.../<container>`). The probe
therefore returned `(0,false)`, `initMemoryBackstop` took the
`memBackstopNotDetected` arm, and **`debug.SetMemoryLimit` was never called**.

**The inversion is one sentence.** The effective limit is the **tightest**
limit on the path from this process's cgroup up to the root, because a limit on
any ancestor binds every descendant. The code read the **loosest** point of
that path — the root — which on a non-namespaced host is the host itself, and
is by construction almost never capped.

**CHAOS-138b (MED) — the row built to confirm backstop posture reported that
state as `diagOK`.** `checkMemoryBackstop` rendered
`memBackstopNotDetected` as OK with "expected outside a memory-capped
container — set GOMEMLIMIT to opt in". Two different situations shared that one
arm: *there is no cap* (a bare host — honestly fine) and *I could not find the
cap* (a capped node with no protection). An operator confirming posture from
the Diagnostics panel was told the second was the first. The row also reported
a soft-limit number with no indication of where it came from, so it could not
be checked against the node.

**Why it looked correct.** Under a cgroup **namespace** — Docker's default on a
cgroup-v2 host, which is what `docker-compose.yml` gets on a modern
kernel — `/sys/fs/cgroup/memory.max` *is* this process's own limit. The probe
is right in exactly the layout it was most likely developed and tested on, and
wrong in the others.

**The detection was the one part of this file with no test, and it was the
part that was wrong.** The original suite says so in as many words:
`TestInitMemoryBackstop_OperatorPinned` "exercises the one code path of
`initMemoryBackstop` that does not depend on reading real cgroup files"
(`memory_backstop_test.go:111-113` at base). Everything around the detection —
`parseCgroupMemLimit`, `isFiniteMemLimit`, all five diagnostics arms — was
covered. The two hardcoded paths were not reachable from a test at all,
because nothing could redirect them.

### Measured

Measured on a live cgroup-v1 container, reading the same files the shipped code
reads:

| probe | observed |
|---|---|
| `/sys/fs/cgroup/memory.max` (v2 root, what the code tried first) | **does not exist** |
| `/sys/fs/cgroup/memory/memory.limit_in_bytes` (v1 root, what the code then read) | `9223372036854771712` → the unlimited sentinel → `(0,false)` |
| `/proc/self/cgroup`, memory line | `4:memory:/process_api/01a25d11-…/claude-code-bash` |
| `…/memory/process_api/01a25d11-…/claude-code-bash/memory.limit_in_bytes` (the process's OWN cgroup) | **`14338412544`** = 13.35 GiB — a real cap |
| intermediate ancestors (`/process_api`, `/process_api/01a25d11-…`) | `9223372036854771712` (unlimited) |
| `initMemoryBackstop` outcome on that node, before this round | `not_detected`; `debug.SetMemoryLimit` **not called**; diagnostics row **`ok`** |

And after this round, driving the real `initMemoryBackstop` against this host's
actual cgroup files (not a fixture):

```
probe: limit=14338412544 read=true candidates=5
  source="/sys/fs/cgroup/memory/process_api/01a25d11-…/claude-code-bash/memory.limit_in_bytes"
  candidates: /sys/fs/cgroup/memory.max                     (absent)
              /sys/fs/cgroup/memory/memory.limit_in_bytes   (unlimited sentinel)
              …/process_api/01a25d11-…/claude-code-bash/…   (14338412544)  ← chosen
              …/process_api/01a25d11-…/…                    (unlimited)
              …/process_api/…                               (unlimited)
initMemoryBackstop: mode=active softMiB=10939 containerMiB=13674
diagnostics row:    status=ok  "soft memory limit set to 10939 MiB (80% of the
                    13674 MiB limit read from /sys/fs/cgroup/memory/…/memory.limit_in_bytes)"
```

The backstop engages where it previously did not, at 80% of the cap that
actually binds this process, and the row names the file so the number is
checkable.

A node capped at 13.35 GiB concluded it was uncapped, installed no backstop,
and reported that as a healthy posture.

---

## 2. Failure scenarios

"Silent" means no counter, no log line that names the real state, and a
diagnostics row an operator would read as healthy.

| # | Scenario | Before | After |
|---|---|---|---|
| F1 | Docker on a cgroup-v1 host, `--memory` set | mount root reads the unlimited sentinel → no backstop, row **`ok`**, silent | nested cgroup read → backstop active at 80%, row names the file |
| F2 | Kubernetes pod with `resources.limits.memory`, cgroup v1 | as F1 | limit found on `/kubepods/.../<container>` |
| F3 | Kubernetes pod, cgroup v2 without a cgroup namespace | root reads `max` → no backstop, silent | limit found on the pod's own `memory.max` |
| F4 | Nested containerization / CI runner (the measured case) | no backstop, row `ok` | backstop active from the process's own cgroup |
| F5 | Docker on a cgroup-v2 host **with** a namespace (the shipped compose default) | worked — root *is* this process's cgroup | unchanged; pinned by a no-regression control |
| F6 | A parent cgroup capped tighter than the child | would have read neither | **tightest ancestor wins** — the binding limit |
| F7 | Bare host, no cap anywhere | row `ok` | row `ok`, and now it is a *true* OK: the whole ancestor path was walked |
| F8 | No cgroup hierarchy readable at all | collapsed into the same `ok` as F7 | distinct `undetermined` mode → **`warn`** with an operator action |
| F9 | Cap below 128 MiB | WARN, no limit installed (deliberate — a smaller soft limit GC-thrashes) | unchanged, and the row now names the cgroup the cap came from |
| F10 | Operator pinned `GOMEMLIMIT` | left as-is | unchanged |
| F11 | A cgroup path that would escape the mount | n/a (paths were fixed) | containment-checked; yields no candidate |
| F12 | Hybrid host exposing both v1 and v2 memory controllers | read v2 root, returned early, never consulted v1 | both paths probed, minimum taken |

---

## 3. Risk matrix

| Id | Finding | Sev | Likelihood | Blast radius | Detectability (before) |
|---|---|---|---|---|---|
| 138a-1 | Backstop never engages on a non-namespaced cgroup host | **MED** (HIGH on those hosts) | HIGH — every cgroup-v1 Docker host and every cgroup-v1 Kubernetes node | the node: a config-apply spike that would have degraded to GC instead OOM-kills the process | none — the one row said `ok` |
| 138a-2 | Loosest-ancestor semantics: a binding parent limit is ignored | LOW | LOW — requires a nested cap | as above | none |
| 138b-1 | "No cap" and "could not find the cap" share one OK row | **MED** | HIGH — it is the arm 138a-1 lands in | operator confirms a protection that is absent | none, by construction |
| 138b-2 | The reported soft limit named no source | LOW | always | an operator cannot verify the number | n/a |

Severity is MED rather than HIGH because the backstop was never the primary
bound: the file's own scope comment is explicit that a soft limit cannot
reclaim reachable memory, and
[cluster-config-capacity](../operator/cluster-config-capacity.md) requires a DP
node to be sized above the reachable peak regardless. What was lost is the
headroom around that peak, plus the honesty of the posture row. A node sized
per the guidance survives; a node sized to the guidance's floor, applying a
2 M-host snapshot, is the one that pays.

---

## 4. Recovery assessment

**Automatic recovery: none, and that is the point.** The decision is made once
at startup (`main.go:263`) and cached. A node that took the wrong arm keeps no
backstop for its entire process lifetime. There is no retry, no re-probe and no
degraded mode to climb out of — nothing was detected as failed, so nothing had
anything to recover from.

**Manual recovery, before this round:** set `GOMEMLIMIT` explicitly. This
works, and it is what the `not_detected` message advises — but the operator had
no reason to act, because the row said `ok`. The advice was present and the
trigger to follow it was not.

**Manual recovery, after:** F1–F4 now self-resolve at the next restart with no
operator action. F8 raises a WARN that names the remedy.

**Restart behaviour:** the probe is pure and re-runs on every boot, so a fixed
build takes effect on restart with no state to migrate. No persistence, no wire
format and no configuration surface is touched.

---

## 5. Operational impact

The failure is a **silent absence of a protection**, which is the hardest shape
to operate against: nothing degrades, nothing alerts, and the surface built to
answer "is the backstop on?" answers "yes, and there is nothing to be on for".

An operator investigating an OOM-killed Data Plane node would have found: a
container exit 137, no Culvert log line about memory, and a Diagnostics panel
reporting `memory_backstop: ok`. The one piece of evidence that would have
pointed at the cause — that `debug.SetMemoryLimit` was never called — was
visible only as the *absence* of a boot log line among the ones that did print.

After this round the boot line names the cgroup file the limit was read from,
so "which cap is this node actually using?" is answerable with one `cat`, and
the two not-capped situations are distinguishable on the panel.

---

## 6. Security impact

**No direct security impact, stated plainly rather than inflated.** No
authentication, authorization, policy, TLS or audit path is touched. The
backstop is an availability protection; its absence costs a process, not a
decision. Nothing fails open in the policy sense.

The one security-adjacent consequence is availability of a *security* control:
an OOM-killed Data Plane node stops proxying, and a fleet applying one large
snapshot can lose several nodes to the same spike at the same time. A gateway
that is down is not a gateway that fails open — Culvert's clients lose their
egress path rather than gaining an unfiltered one — so this is an outage, not a
bypass.

The new code does reach `os.ReadFile` with a path built from a kernel-reported
cgroup name, which can carry an operator-chosen container or systemd unit name.
That join is containment-checked (`cgroupFilePath`) rather than trusted, with a
test for the escape attempts, and the probe reads only `memory.max` /
`memory.limit_in_bytes` leaves inside the cgroup mount.

---

## 7. What shipped

- **The probe resolves this process's own cgroup and walks it up.**
  `probeCgroupMemoryLimit` builds a candidate set from `/proc/self/cgroup` —
  the v2 `0::<path>` line and any v1 line whose comma-separated controller list
  contains `memory`, including a co-mounted list like `cpu,memory,cpuacct` —
  for that path and every ancestor to `/`, and reads each.
- **Minimum, not first match.** The tightest finite limit wins, because an
  ancestor's limit binds its descendants. This is the semantic the old code
  inverted, and it is monotone: adding a candidate can only tighten the
  answer, never loosen it.
- **The mount-root files stay in the candidate set.** Under a cgroup namespace
  the root *is* this process's cgroup, which is why reading it alone looked
  correct. Keeping it means the layout that already worked still works, pinned
  by a no-regression control (F5).
- **`memBackstopUndetermined`, separate from `memBackstopNotDetected`.**
  "The hierarchy was readable and carries no finite limit" stays an honest
  `diagOK`. "No candidate file could be read at all" becomes `diagWarn` with an
  operator action naming `GOMEMLIMIT` and the 80% figure. `memLimitProbe.Read`
  is what distinguishes them, and it exists for exactly that.
- **Every row that reports a limit names the file it came from**, in the boot
  log and in the diagnostics message, sanitized with `sanitizeLog` because a
  cgroup name is an externally-chosen string reaching a log line.
- **Two seams, `cgroupRoot` and `procSelfCgroup`**, so the detection is
  testable at all. Eleven tests now drive it, and three of them carry a
  differential oracle (`rootOnlyProbe`) that reproduces the pre-fix root-only
  read, so a change that quietly reverts to it fails on the oracle rather than
  on a hand-written constant.

---

## 8. Refused, with reasons

- **No background re-probe loop.** The cap is read once at startup and never
  again, so an in-place resize (`docker update --memory`, a Kubernetes in-place
  pod resize) leaves a soft limit computed from a cap that no longer exists —
  too low (permanent GC pressure under the new allowance) or vacuous (the OOM
  the file exists to prevent), with the row reporting the startup number as
  current fact. This is real and it is recorded as residual R1 rather than
  fixed, because the fix is a new background worker — a new goroutine, a new
  failure mode, a new thing to supervise — to detect an operator action the
  operator already knows they took. The owner call is whether that trade is
  worth making; this round does not make it unilaterally.
- **No re-probe inside `checkMemoryBackstop` either.** It would be cheap (two
  small reads on an admin request, and a contract row doing filesystem I/O is
  established practice here). It is refused for the same reason: it changes
  that function's documented "never re-probes" contract to buy the same drift
  detection R1 describes, and it belongs with that decision, not ahead of it.
- **No metric.** The posture is a startup constant; a gauge would be a
  constant too, and the diagnostics row already carries it with the
  explanation. Adding a `/metrics` series would also pull in the GUI/API
  parity obligations for no new information.
- **No alert.** `undetermined` is a configuration posture, not an episode.
  Paging on it would page every non-containerized dev run.
- **No new operator setting.** `GOMEMLIMIT` is already the explicit escape
  hatch, the runtime honors it before Culvert runs, and the code's refusal to
  override it is preserved untouched.
- **The 128 MiB floor and the 80% fraction are unchanged.** Both are
  deliberate and neither was implicated. The floor's refusal to install a
  thrash-inducing limit on a tiny container stays a WARN.
- **`memoryBackstopFraction` integer arithmetic left as-is.**
  `limit/100*80` truncates by at most 19 bytes at 1 GiB. Not worth a change.

---

## 9. Required tests (all shipped in
[memory_backstop_cgroup_chaos138_test.go](../../memory_backstop_cgroup_chaos138_test.go))

| Test | Property |
|---|---|
| `TestCHAOS138_V1NestedLimitWasInvisible` | the regression, built from the measured live layout: v1 root unlimited, real cap nested. Oracle asserts the pre-fix probe found nothing |
| `TestCHAOS138_V2NestedLimitWasInvisible` | the same failure on cgroup v2 without a namespace (the Kubernetes shape) |
| `TestCHAOS138_TightestAncestorWins` | a tighter *parent* limit beats the child's — the inverted semantic |
| `TestCHAOS138_NamespacedRootStillWorks` | no-regression control: the layout that already worked still resolves, and the oracle confirms it worked before |
| `TestCHAOS138_UndeterminedIsNotNoLimit` | nothing readable → `undetermined` + `warn` + operator action; readable-but-uncapped → `not_detected` + `ok` |
| `TestCHAOS138_ActiveRowNamesItsSource` | the row an operator reads carries the cgroup file, so the number is verifiable |
| `TestCHAOS138_CgroupPathCannotEscapeTheMount` | `/../../etc` and friends yield no candidate; a legitimate nested path still resolves |
| `TestCHAOS138_ParseProcSelfCgroup` | v2-only, v1-only, co-mounted controller lists, hybrid hosts, no memory controller, malformed lines |
| `TestCHAOS138_AncestorPathsRejectRelative` | a non-absolute cgroup path reads no files; ancestors are tightest-first |
| `TestCHAOS138_InitSetsTheBackstopFromTheNestedLimit` | end-to-end through the real `initMemoryBackstop`: the backstop ENGAGES where it did not, at 80%, naming its source. Restores the process's own soft limit |
| `TestCHAOS138_CapTooSmallStillRefusesAndNamesTheSource` | the deliberate refusal survives, and now names the cgroup |

All five pre-existing tests in `memory_backstop_test.go` pass unchanged.

---

## 10. Residual risk

- **R1 — the cap is still read exactly once.** An in-place container resize
  leaves a stale soft limit, in either direction, with the diagnostics row
  reporting the startup number as fact. Refused above with the reason; this is
  the open row this round hands forward, and it is the natural entry point for
  the next one on this file.
- **R2 — a soft limit is not a bound.** Unchanged from the original design and
  stated as plainly here as the file states it: `SetMemoryLimit` reclaims
  garbage, not reachable memory, so the ~410–470 MiB instant during a 2 M-host
  swap is not shrunk by any of this. Sizing guidance remains load-bearing. A
  true bound needs the streaming/chunked apply the file already names as a
  follow-up.
- **R3 — `memory.high` is not consulted.** Only `memory.max` (v2) and
  `memory.limit_in_bytes` (v1), i.e. the hard caps. A v2 deployment that sets
  only `memory.high` gets no backstop and reports `not_detected`. Deliberate:
  `memory.high` is itself a throttle, and treating it as the OOM boundary would
  install a soft limit below a limit that already degrades gracefully.
- **R4 — cgroup v1 swap accounting is ignored.**
  `memory.memsw.limit_in_bytes` is not read. A container whose memory+swap cap
  differs from its memory cap is bounded by the memory cap for OOM purposes,
  which is the one read.
- **R5 — the probe trusts `/proc/self/cgroup`.** A host that reports a path the
  process cannot actually read yields `undetermined` (now a WARN) rather than a
  wrong number, which is the safe direction, but it is a WARN an operator must
  still act on.

---

## 11. Leads surfaced this round and NOT pursued — UNVERIFIED

Four parallel investigations ran across domains adjacent to this one. Their
output is **not** verification: per `AGENTS.md`, a worker summary is not
evidence, and the items below were not independently traced to a supported
failure scenario by this round. They are recorded as **candidate domains for
future rounds**, not as findings, and a round that picks one must establish the
contract from the source itself.

Two structural facts in the list *were* checked directly against the tree by
this reviewer and are stated as such, because they are cheap and load-bearing:

- `nodeMetrics` (`controlplane.go:203-205`), written at
  `controlplane_server.go:374` keyed by the wire's `report.NodeID`, has
  **zero** `delete(nodeMetrics` call sites anywhere in the tree (verified by
  grep). Whether that is reachable growth depends on the enrolled-node key
  space, which this round did **not** assess.
- The only `delete(a.perNode, …)` in the tree (`controlplane.go:368`) belongs
  to `rateLimitAggregator.generation`, **not** to `revocationAggregator`
  (verified by reading the enclosing function). Note that
  `revocationAggregator.respCursor`'s own comment asserts "its key space is
  `perNode`'s (verified node ids), so it is bounded by the same thing" — a
  premise worth testing rather than assuming.

Other unverified leads, listed only so the next round need not re-walk the
same ground: unguarded startup prologues beside guarded ticker rounds
(`mcp_tooltrust.go:181`, `decryption_trend.go:117`, `metrics.go:415`); a
`metricsToken` global read without synchronization on a `/metrics` path
reachable from the proxy listener; several health planes whose
log/alert rate gate is not reset by the recovery observer
(`auth_backend_health.go`, `ca_health.go`, `cluster_ca_health.go`); a
cluster-CA usability record with no production reader; and clock-rollback
handling in `auth_cost_health.go` that lacks the monotonic floor
`socks5_health.go:638-658` applies. Each needs independent confirmation before
it is a finding.

---

## 12. Checks run

| Check | Result |
|---|---|
| `go build ./...` | pass |
| `go vet .` | pass |
| `go test -run 'TestCHAOS138\|…MemoryBackstop…' .` | pass (12 new, 5 pre-existing) |
| `go test -run 'Diagnostic\|Contract' .` | pass |
| `gofmt -l` on both changed files | clean |
| `golangci-lint run --new-from-rev origin/main` (gate-pinned v2.15.0) | see the PR description for the result at the pushed SHA |
| `contractcheck impact -base origin/main` | no contract code paths touched |

A passing local check is not a passing hosted gate. The full root-package
suite and the race/coverage shards were not run in this environment; the PR's
own gates are authoritative.
