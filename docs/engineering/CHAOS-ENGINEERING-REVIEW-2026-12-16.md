# Chaos engineering review — 2026-12-16

**Round:** `CHAOS-145`
**Domain:** the inspected HTTP/1.1 tunnel's WebSocket upgrade — specifically what
happens to the bytes already sitting in the inspection loop's two `bufio.Reader`s
at the instant the protocol switches out from under it.
**Posture tested:** graceful degradation where recovery is possible, fail closed
where it is not, and — the one this round turns on — **no silent failure**.
**Method:** evidence-first. Every claim below cites `file:line` at `d2fc865`.
The defect was reproduced through the real `runH1InspectLoop` over two real TLS
pairs before any fix was written, and every number in §2 is a measured test
result, not an estimate.

**Handover provenance.** This target was handed to this round explicitly by
`CHAOS-144` (#2348) §12.1 as its "strongest handover", with the note that it was
"verified at source by the reviewer rather than taken on a worker's summary".
This round re-verified it at source before claiming the id, then reproduced it.
Per the register's one-id-per-round convention the id was claimed in a committed
placeholder row as commit one, before any code.

---

## 1. Executive summary

`runH1InspectLoop` parses every inner request through `clientBR` and every origin
response through `upstreamBR` — two 32 KiB `bufio.Reader`s built by
`newInspectLoopReaders` (`proxy_tunnel.go:1272`). When the origin answers `101
Switching Protocols` the loop falls back to a raw relay, and that relay was given
the **raw `*tls.Conn`s** (`proxy_tunnel.go:1368-1369` at base). Everything the
header parse had already pulled into either buffer was therefore read by nobody.

This is not a rare interleaving. `bufio.Reader` fills greedily, a `tls.Conn`
returns a whole record at a time, and a server with something to say immediately
emits its 101 and its first frames together — so `http.ReadResponse` routinely
slurps the handshake **and** the first frames into `upstreamBR`. A 101 is
bodyless, so the `resp.Body.Close()` on the next line drains nothing.

The consequence is worse than loss. WebSocket frames are length-prefixed, so a
relay that resumes *after* the buffered region does not start on a frame
boundary: the peer reads payload bytes as a frame header. Measured through the
production path, a client that should have received three frames received
**0 of 21 bytes**; with one frame pipelined and one sent live, it received
**18 of 46 bytes** — the *live* frame, delivered where it was still looking for
the first. On the client leg the mirror case stranded **29 of 29 bytes**, leaving
the origin blocked for a message it had already been sent.

**This was an omission, not a decision.** The same file solves the identical
problem twice, with comments naming the bug class: the plain-HTTP WebSocket path
hands its buffered reader to `bidiRelayCounted` (`proxy_tunnel.go:306`,
*"relaying the raw conn would strand them and the target would block"*) and the
CONNECT bypass path flushes `clientBuf.Reader.Buffered()` explicitly
(`proxy_tunnel.go:790`, *"without this they are lost and the upstream blocks
forever"*). Decisively, `idleCopyCounted` already takes `src io.Reader`
**separately** from `srcConn net.Conn` (`proxy_tunnel.go:475`) for exactly this
purpose — the reader carries the buffered bytes, the conn stays the idle-deadline
anchor. The seam the fix needs was already there, and `exUpgrade` was the one
caller in the file that did not use it.

**Shipped:** the upgrade branch relays through `clientBR`/`upstreamBR`
(`proxy_tunnel.go:1384-1385`), with the conns kept as the deadline anchors so the
`CHAOS-03`/`CHAOS-83` idle bound is untouched. Five gates, four of which fail on
base behaviour; the fifth is a negative control that passes on base, so the suite
cannot be mistaken for "the upgrade path is broken in general".

**Severity.** Silent corruption of customer traffic on the product's own
inspection path, with no log line, no metric and no alert — the failure is
invisible to the operator and presents to the customer as "WebSockets are flaky
behind the gateway". It is not a security-posture regression (§6), and it is
fully fixed here rather than merely made visible.

---

## 2. Failure scenarios

Each row is a measured result from `proxy_tunnel_upgrade_buffer_chaos145_test.go`
against base behaviour, through the real loop over real TLS pairs.

| # | Scenario | Current behaviour (base) | Expected | Measured |
|---|---|---|---|---|
| 1 | Origin emits `101` + 3 frames in one write | frames stranded in `upstreamBR`, relay reads past them | all frames delivered | **0 of 21 bytes** reached the client; read timed out |
| 2 | Origin pipelines 2 frames with the `101`, then sends 1 live | buffered region skipped; stream resumes at the live frame | contiguous stream | **18 of 46 bytes** — exactly the live frame, delivered where frame 1 was expected |
| 3 | Client pipelines 2 frames behind its upgrade request | frames stranded in `clientBR` | origin receives them | **0 of 29 bytes** reached the origin; origin blocks for a message already sent |
| 4 | As #1, then 64 KiB of further frames | only the buffered head is lost; everything after is shifted | byte-exact stream | **64576 of 64592 bytes** — the 16-byte pipelined head missing |
| 5 | `101` alone, nothing pipelined (negative control) | correct | correct | **passes on base** — the defect is specific to a non-empty buffer |

Scenario 2 is the one that matters most: it distinguishes *loss* from
*desynchronisation*. The client did not get a short stream; it got a stream
beginning at the wrong offset, which for a length-prefixed protocol means the
next read interprets payload as a header.

---

## 3. Risk matrix

| Dimension | Rating | Basis |
|---|---|---|
| Likelihood | **High** | needs only an origin that speaks first after the handshake, which is the ordinary WebSocket server shape; no race to win, no adversary |
| Customer impact | **High** | silent corruption or a hung session on every affected inspected WebSocket |
| Detectability by operator | **Very low** | no log, no metric, no alert; indistinguishable from an application bug |
| Security impact | **None (not a regression)** | §6 — the stranded bytes are post-`101` payload, already past every enforcement point |
| Data integrity | **High** | §7 — the corruption is in customer payload in flight |
| Recovery | **None automatic** | §4 — a wedged session is held for the full 1 h idle bound |
| Blast radius | per-session | no shared state is corrupted; each tunnel fails on its own |

---

## 4. Recovery assessment

**Automatic recovery: none, and the bound is the worst case.** A session wedged
by scenario 3 has both peers waiting on each other — the origin for the frames it
was already sent, the client for a reply. Neither sends, so
`idleCopyCounted`'s staleness check never fires early: the tunnel is held for the
full `tunnelIdleTimeout` (1 h) with two goroutines, two FDs, the client's per-IP
limiter slot and both 32 KiB readers. That bound is real and was put there
deliberately (`CHAOS-03`, monotonic since `CHAOS-83`) — it is the reason this is
a resource *cost* rather than a permanent leak — but an hour is a long time to
hold a dead session, and a mass-reconnect storm of clients retrying a corrupted
WebSocket multiplies it by the retry count.

**Manual recovery:** none available to the operator, because there is nothing to
see. Restarting the gateway clears wedged sessions; it does not prevent the next
one.

**After the fix:** there is nothing to recover from. The bytes are delivered on
the first attempt, which is why this round fixes the defect rather than
instrumenting it — a "fence visible, behaviour unchanged" shape would have been
the wrong call for a data-corruption bug with a one-line seam already in place.

---

## 5. Operational impact

The operator sees nothing. There is no counter for stranded bytes, no log line on
the upgrade path, and the per-connection accounting entry that the plain-HTTP
WebSocket path emits (`recordTunnelCloseGated`, `proxy_tunnel.go:311`) is **not**
emitted for an inspected tunnel that upgrades — `idleCopyCounted`'s return value
is discarded by the upgrade branch's relay. So the bytes this path moves are
absent from per-connection accounting whether or not they were corrupted; that
gap is pre-existing, is **not** closed by this round, and is recorded as residual
3.

What the operator *does* get is a support ticket that says "WebSocket apps are
unreliable when inspection is on", which points at the inspection feature as a
whole rather than at a six-line branch. The natural operator response — disable
inspection for that category — is a security-posture downgrade adopted to work
around a correctness bug. That is the real operational cost of a silent failure,
and it is why "no silent failures" is in the implementation rules.

The shutdown story is already correct and this round leaves it alone: the
enclosing inspected tunnel is registered with the drain at
`proxy_tunnel.go:1162` (`tunnelClassConnectInspect`), so SIGTERM gives an
upgraded session the same grace as any other tunnel and the drain's deadline
backstop can end it deterministically (`CHAOS-57`).

---

## 6. Security impact

**Stated plainly, because the fix makes the gateway relay bytes it previously
dropped, and that deserves the analysis rather than an assurance.**

The fix does **not** widen what passes uninspected. The stranded bytes are
WebSocket payload that arrives *after* the `101`, at a point where this path
raw-relays by design — `exUpgrade` exists precisely because the protocol has
switched and HTTP-framed inspection no longer applies. Every enforcement point
has already run by then: the SSRF guard and connect-time re-check (SWG-001), the
inner-host pin (SWG-002), the upstream certificate verification and TLS floor
(TLS-001), the CA-validity fail-closed dispatch (TLS-002/TLS-900), header
scrubbing (`scrubForwardedHeaders`), and `inspectFileBlocked` on the response
itself. Those bytes would have been relayed in the very next read had they
arrived a millisecond later and landed on the socket instead of in the buffer.
**Which side of a `bufio.Reader` boundary a byte lands on is not a security
boundary**, and treating it as one gave no protection — it gave corruption.

All five contract code paths the change touches (`SWG-001`, `SWG-002`, `TLS-001`,
`TLS-002`, `TLS-900`, per `contractcheck impact`) match on `proxy_tunnel.go` at
**file** granularity; none of their invariants is in this branch, and each one's
named test passes unchanged (§13). **No contract is amended or retired by this
round**, and none needs to be.

One genuine security question this round surfaced and did **not** fix is recorded
as residual 1: `exUpgrade` fires on the origin's status code alone.

---

## 7. Data integrity impact

In-flight customer payload, corrupted silently, in the one component whose job is
to be a trustworthy intermediary. Nothing persisted is affected — no store, no
configuration, no audit record — so there is no corrupted state to repair and no
migration. The integrity damage is bounded to the sessions that experienced it,
and it is total for those sessions: a desynchronised WebSocket stream is not
partially usable.

Worth separating from the usual shape: this is not a durability bug where a write
was lost and can be replayed. The bytes were *received correctly* by the gateway,
held in its own memory, and then dropped on the floor by the component that was
supposed to forward them. There is no upstream to re-request them from.

---

## 8. Monitoring, logging and alert quality

| Signal | Base | After this round |
|---|---|---|
| Log line when bytes are stranded | none | none needed — they are no longer stranded |
| Metric for stranded bytes | none | n/a (the condition is eliminated, not counted) |
| Per-connection byte accounting for an upgraded inspected tunnel | **absent** (`idleCopyCounted`'s count discarded) | **still absent** — residual 3 |
| Alert | none | none |
| Idle-timeout log on a wedged session | present (`"tunnel idle timeout: no bytes in either direction"`) | unchanged |

**This round deliberately adds no instrumentation**, and the reasoning is worth
stating because several recent rounds did the opposite. `CHAOS-144` made a
condition visible because it could not safely change the behaviour; here the
behaviour is wrong and fixable in the branch that causes it, so a counter of
"times we corrupted a stream" would be instrumentation of a bug instead of a fix.
The one observability gap that survives — per-connection accounting on the
upgrade path — is pre-existing, is not what this round reproduced, and belongs to
whoever takes residual 3.

The sole remaining signal for the wedge class is the idle-timeout log line, which
is honest but hour-late and says nothing about *why* the tunnel went quiet.

---

## 9. What this round verified already handles failure correctly

Credited with the code path, per the round's brief — these were examined for this
failure mode and found sound, so they are **not** findings:

1. **The idle bound itself.** `idleCopyCounted` (`proxy_tunnel.go:475`) bounds a
   half-open or wedged relay on the **monotonic** clock, so a wall-clock step
   cannot stop the reaper — the `CHAOS-83` lesson, with the arm interval at half
   the window so an active direction can never be reaped. This is what keeps the
   defect a one-hour cost instead of a permanent goroutine/FD leak.
2. **The buffer decision survives the change for free.** `relayCopyReadsBuffer`
   (`proxy_tunnel.go:69`) checks out a pooled 128 KB buffer only for a pair that
   will actually read it. A `*bufio.Reader` implements `io.WriterTo`, so passing
   one checks out **no** pooled buffer and `io.Copy` delegates to
   `bufio.Reader.WriteTo`, which flushes the buffered bytes first and then copies
   through bufio's own 32 KiB buffer. The fix therefore adds **zero** per-tunnel
   heap, and it reaches the same delegation the plain-HTTP WebSocket path has
   relied on since `CHAOS-57`. Gate 4 pins this at 64 KiB of traffic rather than
   asserting it.
3. **Re-arming across a read deadline is safe with a buffered reader.**
   `bufio.Reader` latches a read error and clears it on the next read, so the
   per-iteration `SetReadDeadline` timeout surfaces once and the loop re-arms —
   which is why the proven plain-HTTP path works, and why the deadline anchor
   must stay the **conn** while the reader carries the bytes.
4. **Shutdown and drain.** The enclosing inspected tunnel is drain-registered
   (`proxy_tunnel.go:1162`), so an upgraded session is not severed without grace
   at SIGTERM and the drain backstop can end it deterministically.
5. **Crash containment.** The relay closure recovers, records the crash and
   closes **both** conns so the peer goroutine unblocks immediately instead of
   leaking to the idle timeout. The fix preserves this and corrects it to close
   `srcConn` rather than the reader's conn-by-another-name.
6. **The enforcement sequence before the upgrade.** §6 — every guard listed there
   runs before `exUpgrade` is reachable, and each one's contract test passes
   unchanged.

---

## 10. Residual risk

1. **`exUpgrade` fires on the ORIGIN's status code alone — strongest handover.**
   `runInspectExchange` returns `exUpgrade` for any `resp.StatusCode == 101`
   (`proxy_tunnel.go:1503`) with **no** check that the inner request asked to
   upgrade. `isWebSocketUpgrade` exists in this very file
   (`proxy_tunnel.go:78`) and is called from four places in `proxy.go` — none of
   them this path. So an origin can answer an ordinary `GET` with a `101` and
   unilaterally convert the rest of an inspected tunnel into an uninspected raw
   relay: no scan buffer, no CDR, no DPI, no ClamAV, no YARA, for every
   subsequent byte. That is a *security-posture* question, not a correctness one,
   which is why it is not bundled here — it needs its own round, its own
   reproduction, and a decision on whether to refuse the 101 or relay it. This
   round's fix neither widens nor narrows it: the raw relay happened either way,
   and only *which* bytes it carries changed.
2. **Interim (1xx) responses on this same loop are a different open defect.**
   #2344 reproduces a `100 Continue`/`103 Early Hints` being delivered as the
   final response on the inspected H1 loop. It is unmerged, it touches this same
   function, and this branch deliberately does **not** carry its behaviour (root
   guide: do not mix an unmerged branch's behaviour into main). Whichever lands
   second needs a trivial rebase; the two changes are in different branches of
   the same `switch` and do not contend semantically.
3. **No per-connection accounting for an upgraded inspected tunnel.** §5 and §8.
   `idleCopyCounted`'s byte count is discarded by the upgrade branch, and
   `recordTunnelCloseGated` is never reached, so an inspected WebSocket session's
   bytes and lifetime are absent from the accounting that the plain-HTTP
   WebSocket and SOCKS5 paths both produce. Pre-existing, not reproduced here,
   deliberately left for its own round rather than widened into this diff.
4. **The upgrade relay still does not `CloseWrite`.** `relayCounted` signals EOF
   to the peer with a half-close; the upgrade branch's inline relay does not, and
   closes both conns instead. Benign for WebSocket (which has its own close
   frame) and unchanged by this round, but it is a second way this branch is a
   near-duplicate of `relayCounted` that drifted from it. Collapsing the two is
   the durable fix and is larger than this round.
5. **HTTP/2 is out of scope by protocol, not by verification.** HTTP/2 does not
   advertise Extended CONNECT here, so `exUpgrade` is H1-only and the H2 path
   cannot reach it. If that ever changes, this class of bug returns with it.
6. **Nothing pins the buffer-handoff contract structurally.** The gates assert
   behaviour through the real loop, which is the right oracle, but a future
   author could reintroduce the raw-conn relay in a *new* upgrade-shaped branch
   and no test would object until it was exercised. The comment at
   `proxy_tunnel.go:1357` is the guard, and a comment is weaker than a test.

---

## 11. Tests

Five gates in `proxy_tunnel_upgrade_buffer_chaos145_test.go`, all driving the
real `runH1InspectLoop` across two real TLS pairs (`inspectTLSPair` +
`installBenchCA`), because the defect lives in the H1 transport driver and not in
the protocol-neutral `runInspectExchange` seam.

| Gate | Property |
|---|---|
| `FramesPipelinedWithThe101SurviveTheUpgrade` | **the reproduction** — 101 and three frames in ONE write, so they share a TLS record and the greedy fill swallows the frames behind the header parse |
| `TheRelayResumesOnAFrameBoundary` | **the corruption half** — buffered and live frames are distinguishable, so a skipped buffer shows up as a stream starting at the wrong offset, not merely a short one |
| `FramesPipelinedWithTheUpgradeRequestSurvive` | the **client-leg mirror**: the wedge shape, where the origin blocks for a message already sent |
| `RelayCarriesMoreThanOneBufferAfterTheHandoff` | guards **the fix's own risk** — handing over a `bufio.Reader` changes the pooled-buffer decision, so 64 KiB must still cross byte-exact; the handoff must not be "drain the buffer, then stall" |
| `AnUpgradeWithNothingPipelinedIsUnchanged` | **negative control** — both directions, nothing stranded anywhere; it **passes on base**, which is what stops the suite from merely proving the upgrade path is broken in general |

Each gate asserts byte-exact streams against what the peer actually wrote, and
`readExactly` fails on the precise byte count so a stranded buffer surfaces as a
short read with its magnitude rather than as a vague timeout.

**Mutation testing.** Four mutations, each applied to the fixed tree and
reverted. The per-leg attribution is the point: no gate is redundant and each leg
is pinned by its own.

| Mutation | Caught by |
|---|---|
| both legs relayed raw (i.e. **base behaviour restored** — the differential oracle) | 4 of 5, reproduction among them; the negative control correctly still passes |
| client leg left raw, upstream leg fixed | `FramesPipelinedWithTheUpgradeRequestSurvive`, **alone** |
| upstream leg left raw, client leg fixed | the three origin-leg gates, and only those |
| readers swapped between legs | **all 5**, including the negative control — a swap breaks the bridge invariant outright |

The first mutation restores base behaviour exactly, so the reproduction is stated
as a test result rather than as an argument. The run time is itself evidence: on
base the suite takes **80 s** because four gates sit waiting on a deadline for
bytes that never come; fixed, it takes **0.09 s**.

---

## 12. Swept in passing — verified at source, not claimed, not fixed here

Carried forward from `CHAOS-144` §12 and **still open** at `d2fc865`, re-checked
here so they are not lost: the webhook-retry entry destroyed with zero accounting
(`internal/alerts/store.go:1489-1496` → `dropRetry`), and the UT1 community
category feed with no freshness plane (`feedsync.Syncer.Health()` still has no
production callers). Neither is touched by this round. Residual 1 above is this
round's own strongest handover and should be read as the primary candidate for
the next id.

---

## 13. Verification

| Check | Command | Result |
|---|---|---|
| Targeted gates | `go test . -run CHAOS145 -count=1 -v` | **5/5 pass** (0.09 s) |
| Differential oracle | base behaviour restored (both legs relayed raw) | **4/5 fail**, reproduction among them; negative control passes |
| Mutations | three further mutations, §11 | each caught, with per-leg attribution |
| **Whole root package** | `go test . -count=1` | **pass** (447 s) |
| **Every internal owner** | `go test ./internal/... -count=1` | **pass** — no non-`ok` package |
| Race | `go test . -count=1 -race -run 'CHAOS145\|Tunnel\|Upgrade\|WebSocket\|InspectBuf\|RelayBuf\|IdleCopy'` | pass |
| Shuffled (×3) | `go test . -count=1 -shuffle=on -run 'CHAOS145\|InspectBuf\|RelayBuf\|Tunnel'` | pass |
| Touched contracts' named tests | the five tests named by `SWG-001`, `SWG-002`, `TLS-001`, `TLS-002`, `TLS-900` | **5/5 pass** |
| Product contracts | `go run ./cmd/contractcheck impact -base origin/main` | five code paths touched at **file** granularity; no invariant in this branch; **no amendment required** (§6) |
| `go vet` | `go vet ./...` | clean |
| Guidance integrity | `python3 docs/agent-context/check.py` | pass |
| Lint, gate's own command | `golangci-lint run --timeout=10m --new-from-rev origin/main` (v2.15.0, installed with the `go.mod` toolchain `go1.27.5`, not the container's older binary) | **0 issues** |
| Lint, full tree vs base | `golangci-lint run --timeout=20m .` on this tree and on an `origin/main` worktree | **identical**: 160 issues on both, with an identical per-linter breakdown (`gocritic` 38, `gocognit` 21, `cyclop` 20, `noctx` 17, `staticcheck` 14, `gosec` 14, `nestif` 9, `unparam` 8, `funlen` 6, `errcheck` 6, `bodyclose` 3, `unconvert` 2, `dupl` 2). **No finding lands in either file this change touches** |

The full-tree comparison is run **as well as** `--new-from-rev` because `cyclop`,
`funlen` and `gocognit` attribute to a function's **declaration** line, so
`--new-from-rev` structurally cannot see a function this change made more
complex. That is directly relevant here: the change adds a parameter to a closure
inside `runH1InspectLoop` and a 16-line explanatory comment to it.

One finding was raised by the gate's own command on the first pass and **fixed at
source rather than suppressed**: `G115` (integer overflow, `int` → `byte`) on the
test helper's 16-bit frame-length form. It now masks explicitly and panics above
the length form it emits, so no `nolint` was added.

Not run: the hosted CI aggregate, CodeQL, and the Docker/e2e suites. Two
threat-feed origins (`openphish.com`, `urlhaus.abuse.ch`) are unreachable from
this sandbox by network policy and their tests skip or degrade as designed —
the same condition `CHAOS-144` recorded. **A passing local check is not a passing
merge gate.**

---

## 14. An operational finding about this process, not about the product

`CHAOS-144` §13 recorded that ids 138–143 sat in open, unmerged pull requests and
that "fixes are not reaching customers". One week on, the count has grown rather
than cleared: `origin/main` at `d2fc865` tops out at `CHAOS-137`, while **138
(#2292), 139 (#2297), 140 (#2304), 141 (#2313), 142 (#2318), 143 (#2343) and 144
(#2348)** are all still open. That is **eight consecutive rounds** — this one
included — whose fixes exist only in branches, against a product that still has
every one of the defects.

Two consequences a reader should take from it. First, the open-PR sweep is now
unambiguously the load-bearing half of the claiming procedure: anyone following
only "check the highest id on `origin/main`" would claim 138 and collide with
seven branches. This round performed that sweep before committing its claim, and
the claim row records it. Second, the per-round observation is no longer the
useful unit — **the merge backlog is now a larger source of customer-facing risk
than any single round's finding**, and recording it an eighth time in an eighth
document is itself evidence that reporting it is not working. It needs an owner
decision about merge throughput, which is outside a chaos round's authority to
make and is stated here rather than quietly repeated.

This round should not conflict: it touches `proxy_tunnel.go` (six lines in one
`switch` branch, plus a comment) and adds one test file. The only other open PR
in that function is #2344 (residual 2), in a different branch of the same
`switch`.
