# Chaos engineering review — 2026-11-28

Reviewer: Culvert Chaos Engineer (automated round). Base revision `0597679`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-131**, in a committed placeholder row as commit one
(`7af0d1c`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-126` was the
highest id anywhere on `origin/main` at `0597679`; of the open PRs #2075 holds
127, #2119 holds 128, #2125 holds 129 and #2133 holds 130, and none of the
remainder is a chaos sweep.

Scope: **the cluster node identity's commit order** — what a data-plane node's
credential becomes when the control plane's durable write fails at the moment
of issuance. Three paths, one shape.

---

## 1. Executive summary

The cluster store already knows the rule this round enforces, and says so
twice.

`ValidateAndConsumeToken` persists under the lock and **returns** the error —
*"persist while lock is held to prevent race between consumption and crash
(B15)"* (`enrollment.go:423-429`). And `cdr_lineage.go:6-24` writes the
invariant down for the sibling credential domain in one sentence:

> a renewal is a recoverable TRANSACTION: the intent (operation id) is durable
> BEFORE the RPC, the issued fingerprint is durable BEFORE any PEM is written,
> and activation is the last durable step — so **no crash or persistence
> failure can leave "new PEMs on disk + an old durable fingerprint"**.

`RenewCert` produced exactly that state.

**CHAOS-131a (HIGH) — `RenewCert` treated the durable write as advisory and
handed out the certificate anyway.** It signed the CSR, advanced the live
`EnrolledNode` to the new serial, and logged `saveLocked()`'s failure without
returning (`controlplane_server.go:826-833`, pre-fix). The peer does not treat
the response as advisory: `renewDPCert` (`dp_enrollment.go:612-621`)
`atomicWriteFile`s the new certificate over `certFile` and rewrites `keyFile`
from the fresh CSR keypair, so **the node's only copy of the credential the
store still pins is destroyed** by honouring the reply. Measured on the
production path — the two log lines are consecutive:

```
RenewCert: failed to persist updated node: atomic write ".../cluster.json": … not a directory
RenewCert: renewed cert for node "dp-131a" (serial=efd9e3860d2ecb093c188a473d7fbd53, expires=2027-11-28)
```

Nothing then looks wrong, because the in-memory serial matches what the node
holds. **The divergence is latent until the next control-plane restart**, when
the store reloads the last serial it durably recorded and `verifyNodeCert`
(`controlplane_server.go:78-88`) refuses the node:

```
after a control-plane restart the node's own credential is refused
(PermissionDenied: cert serial mismatch: node "dp-131b" expects
216c0de42647c07c7a3f7bbcbb72636a, peer presented 2943d3b7f76bbaae17b03afd29248efb)
```

From there it is not a degradation but a **brick**, and every exit is closed by
the same mismatch:

- it cannot renew — `RenewCert` calls `verifyNode` first;
- it cannot heartbeat or pull config — same check;
- it holds no copy of the pinned credential — `atomicWriteFile` replaced it;
- it is **not re-enrollable**: `admitEnrollment`'s blanket duplicate-node
  denial yields only to `nodeCertExpired`, which reads the **stored** expiry —
  the old one, which is by construction still in the future, because renewal
  fires *before* expiry.

So the recovery window opens only when the superseded certificate would have
expired on its own. And throughout it, **the node keeps proxying on its
last-good config**: it is a security gateway that has silently stopped
receiving policy, blocklist, threat-feed and revocation updates while
continuing to serve traffic. That is the real customer impact; losing the node
would have been the safer outcome.

**No attacker is required.** Disk full, a read-only remount, a quota, an EIO or
a full filesystem on the control plane is the whole trigger.

**CHAOS-131b (MED) — `RegisterNode` returned void, so `Enroll` could not fail
closed on a failed registration even in principle.** It logged and carried on
(`enrollment.go:495-502`, pre-fix), and `Enroll` then returned a signed
certificate for a node with no durable record. This is **latent rather than
live**, and the reason is the contract above: on a store that cannot persist,
`Enroll` already fails at `ValidateAndConsumeToken`, *before* `SignCSR` —
measured, and now pinned as a gate so a later change to the token path cannot
quietly promote this to live. The reachable window is narrow (the store becomes
unwritable *between* the token write and the node write). It is fixed at the
seam because a void return is not a bound, and because `RenewCert` is the proof
of what happens when the one path with no upstream durable write relies on one.

**CHAOS-131c (LOW-MED) — the re-enrollment audit entry asserted a CRL write
that had failed.** `recordExpiredNodeReenrollment` appended
`"; old serial added to CRL"` unconditionally, including on the branch where
`RevokeSerial` returned an error (`controlplane_server.go:746-752`, pre-fix).
Measured:

```
the audit entry asserts the CRL write landed when it failed: "expired cert
(serial=old-serial-…, expired 2026-11-25) superseded by token re-enrollment
(new serial=new-serial-…); old serial added to CRL"
```

This is the **CHAOS-128 shape** one domain over — a record claiming durable
state that does not exist — and it sits on the evidence trail for a
token-driven identity swap. `RevokeSerial` appends in memory and *then*
persists (`enrollment.go`), so a failed write leaves the running process
treating the serial as revoked while the file does not: the revocation is
forgotten at the next restart, which is the same restart-latent shape as 131a.

**What the three have in common, and it is the round's one sentence:** memory
advances, disk does not, and the only thing that notices is a log line.

---

## 2. Failure scenarios

| # | Scenario | Pre-fix behavior | Expected | Post-fix |
|---|---|---|---|---|
| 1 | `RenewCert` persist fails (disk full / RO remount / EIO) | logs, returns the new cert; node destroys its old key material | refuse; the node keeps a credential that still verifies | `codes.Unavailable`, record rolled back, orphaned serial logged |
| 2 | …then the CP restarts | node refused on `cert serial mismatch`, unrecoverable until the old expiry passes, keeps proxying stale policy | node authenticates normally | gate 2: the held credential verifies after a reload |
| 3 | `RenewCert` persist succeeds | new serial durable | unchanged | gate 3 (control): rotation happens and survives a reload |
| 4 | `Enroll` on an unwritable store | fails at token consumption, before signing | fail closed | unchanged; now pinned as a gate |
| 5 | `RegisterNode` persist fails | void return, caller blind | report it | returns an error; `Enroll` refuses with `Unavailable` |
| 6 | `RevokeSerial` fails during expired-node re-enrollment | audit asserts the CRL entry landed | say what happened | detail and alert both carry "CRL write FAILED … NOT durable" |

## 3. Risk matrix

| Id | Severity | Likelihood | Blast radius | Detectability (pre-fix) |
|---|---|---|---|---|
| 131a | **HIGH** | Low-Med (needs a storage fault during a renewal window) | one DP node per occurrence, permanent, silent policy staleness | storage alert fires; the node-identity consequence does not |
| 131b | MED | Low (narrow window; token write guards the common case) | one node; an unrecorded, unrevocable certificate | one log line |
| 131c | LOW-MED | Low | a false durability claim on an identity-swap audit record | none — the record said the opposite |

## 4. Recovery assessment

**Pre-fix, 131a had no automatic recovery and effectively no manual one.** The
CP cannot be told the right serial: there is no admin endpoint that writes
`CertSerial`, and the value needed is in a log line, not in state. The
practical remedies were to revoke the node and re-enroll it (operator action,
on a node that may be remote), or to wait for the stored expiry. Nothing
reconciles on its own, because startup *loads* the file — the in-memory truth
is what is lost.

**Post-fix recovery is deterministic and needs no operator at all for 131a:**
the renewal is refused, the node keeps a valid pinned credential, and the
renewal poller tries again on its next pass. If storage is still broken it is
refused again; when storage recovers the next attempt succeeds. The failure
costs convergence latency on one certificate rather than a node.

For 131b the cost of failing closed is **one consumed enrollment token** — the
token write is the one that already persisted. The refusal says so explicitly
so the operator knows to issue a new one rather than retrying a dead token.

## 5. Operational impact

The durable-write failure itself was *always* visible: `fileutil`'s
write-failure observer fires on this path, and the red run shows it —
`Storage: DURABLE WRITE FAILED for "cluster.json" (1 since boot) — persisted
state is being lost` — which drives the `storage_write_failed` alert and
`storageDegraded()`. **That is worth stating plainly: this round did not
discover an invisible storage fault.** What was invisible was the
*consequence* — that a specific node's identity had diverged, that the
divergence would detonate at the next restart, and that the certificate the CP
had just signed existed nowhere in its records. An operator who cleared a
transient disk-full alert had no way to know a node was now on a fuse.

Post-fix the refusal is also an RPC error the DP logs (`RenewCert RPC: …`),
which is where the existing `cdr_client_cert` diagnostic already tells
operators to look for a `RenewCert failed` line.

## 6. Security impact

Three distinct ones, and the second is the one worth escalating:

1. **A valid cluster certificate with no record.** 131a signed a certificate
   whose serial reached no durable store, so it is not revocable by any serial
   an operator can look up — the CRL works on serials, and this one survived
   only in a log line. Post-fix the orphaned serial is logged explicitly at
   issuance with an instruction to revoke it.
2. **A security gateway enforcing stale policy, indefinitely, while reporting
   nothing.** This is worse than the node failing: a bricked node that keeps
   proxying stops receiving blocklist, category, threat-feed, policy and
   session-revocation updates, and its last-good config is exactly what makes
   that survivable-looking. Fail-closed here means refusing the *renewal*, not
   refusing traffic.
3. **A revocation that is not durable, recorded as if it were** (131c). The
   superseded serial is excluded by serial pinning anyway — the CRL entry is
   defense-in-depth, as `recordExpiredNodeReenrollment`'s own comment says — so
   this is an evidence-integrity defect rather than an access one. It is still
   on the audit trail for a token-driven identity swap, which is the record an
   investigation would rely on.

## 7. Shipped

- `RenewCert`: the persist failure is terminal. The record is **rolled back**
  to the identity the node still holds, so the published map never disagrees
  with the file; the RPC returns `codes.Unavailable`; the orphaned serial is
  logged with its remediation. `RecordNodeRenewed` is no longer reached on a
  refused renewal, so CA-rotation progress does not count a renewal that did
  not happen.
- `RegisterNode`: returns `error`, persists under the **write** lock via
  `saveLocked`, and rolls back on failure (restoring a superseded registration,
  or deleting the entry when it was a first enrollment). Without that rollback
  a refused enrollment would still leave the store pinning a serial the caller
  never received — the same divergence, one direction over.
- `Enroll`: refuses with `codes.Unavailable` when the registration is not
  durable, and says the token was consumed.
- `recordExpiredNodeReenrollment`: the CRL outcome is reported rather than
  assumed, in both the audit `Detail` and the existing `cluster_node_reenrolled`
  alert payload.

**No new alert type and no new API surface.** The storage failure already has
an alert, and `cluster_node_reenrolled` is an existing type whose `Detail` is
enriched — so this change carries no GUI/API parity obligation. Inventing an
enrollment-specific alert inside a commit-order fix is the scope creep the
register's own rules forbid; it is recorded in §10 instead.

## 8. Required tests — shipped

Six gates in `chaos131_node_identity_commit_test.go` (root, because the wiring
under test is main's), driving the real `Enroll`/`RenewCert` RPCs, the real
cluster CA, and the real `verifyNodeCert`.

| test | pins |
|---|---|
| `…RenewCertRefusesWhenTheNewIdentityCannotBePersisted` | the RPC errors; the node keeps its serial; memory agrees with disk |
| `…RenewCertPersistFailureLeavesTheNodeVerifiableAfterARestart` | the consequence: whatever the CP handed the node still authenticates after a reload |
| `…RenewCertStillPersistsAndRotatesOnTheHappyPath` | **control** — a healthy renewal rotates and survives a reload |
| `…RegisterNodeReportsAPersistFailure` | the seam: a failed registration is reportable |
| `…EnrollAlreadyFailsClosedAtTokenConsumption` | **control** — why 131b is latent; guards the token path against a future regression |
| `…ReenrollmentAuditDoesNotClaimAnUnwrittenCRLEntry` | the audit detail and the alert both carry the failed-revocation fact |

**Fault injection.** The store is given a real writable path and enrolled
through the production RPC, so the bytes on disk are a genuine last-good write;
the path is then routed through a **regular file**, so every later
`atomicWriteFile` fails with `ENOTDIR`. That was chosen over `chmod`, which
this container's uid ignores, and the injection asserts its own effect before
any gate depends on it. A "restart" is a fresh `ClusterStore` loading the
last-good file — which is what a restart is.

**Red differential.** Against the unfixed tree, with the 131b gate held back
(it cannot compile against a void `RegisterNode` — that failure is itself the
defect), the three reproductions fail and the two controls pass:

```
--- FAIL: TestChaos131_RenewCertRefusesWhenTheNewIdentityCannotBePersisted
    RenewCert reported SUCCESS while the store could not persist the new serial:
    the node now holds "6e575258084e1d214867decec9b680a9" and the durable record
    still says "a44766902edc3d96e353e583c6099beb"
--- FAIL: TestChaos131_RenewCertPersistFailureLeavesTheNodeVerifiableAfterARestart
    PermissionDenied: cert serial mismatch
--- FAIL: TestChaos131_ReenrollmentAuditDoesNotClaimAnUnwrittenCRLEntry
    the audit entry asserts the CRL write landed when it failed
```

The audit gate uses a run-unique object id rather than a length delta, per
`conventions.md` on the bounded ring.

## 9. Verification

Revision verified: this branch. Toolchain `go1.27.4` (`go.mod` `toolchain`).

| Check | Command | Result |
|---|---|---|
| The six new gates | `go test -count=1 -v -run 'TestChaos131' .` | **6/6 PASS** |
| Red differential | the same gates on the unfixed tree | 3 reproductions FAIL, 2 controls PASS; the 131b gate does not compile against a void `RegisterNode` |
| Race + determinism | `go test -race -shuffle=on -count=2 -run 'TestChaos131\|TestEnroll\|TestRegisterNode\|Reenroll' .` | PASS |
| Affected domains | `go test -count=1 -run 'Enroll\|Cluster\|RenewCert\|Reenroll\|Revok\|Node\|CA\|Chaos' .` | PASS (211s) |
| **Whole root package** | `go test -count=1 .` | **PASS (467s)** |
| Build | `go build ./...` | OK |
| Release build | `CGO_ENABLED=0 go build -ldflags="-s -w"` | OK |
| Cross-build | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build` | OK |
| Vet | `go vet ./...` | clean |
| Tidy drift | `go mod tidy -diff` | clean |
| Lint, diff-scoped (the gate's own command) | `golangci-lint run --timeout=10m --new-from-rev origin/main`, v2.15.0 built with `go1.27.4` | **0 issues** |
| Lint, full tree vs base | same binary, `origin/main` in a worktree | base **175**, head **175**, per-linter counts **identical** |
| Contract impact | `go run ./cmd/contractcheck impact -base origin/main` | no contract `code` paths touched |
| Guidance checker | `python3 docs/agent-context/check.py` | PASS (exit 0) |

**The full-tree pass earned its place.** Both edited functions were changed
INSIDE their bodies, so their declaration lines are untouched and
`--new-from-rev` is structurally unable to see a `cyclop`, `funlen` or
`gocognit` regression in either — the exact case `conventions.md` describes.
The pair confirms there is none: `cyclop` 25, `funlen` 8, `gocognit` 24,
`nestif` 8 on both sides, and every other linter identical.

**Not run / not claimed:** the sharded race path over the whole module,
coverage floors, the `benchgate` lane (this change adds no wall-clock gate),
the frontend tree and the `cmd/culvert-maint` module — none owns a contract
this change touches. No hosted Fast/Deep PR Gate verdict for this SHA. A passing
local selection is not aggregate CI approval. These paths have not been
exercised against a real disk-full control plane — the injection is faithful to
the *state* (the file keeps the bytes that last landed) but it is an injection.

## 10. Residual risk

- **The orphaned certificate is still orphaned.** A refused renewal has already
  spent a CA signature on a serial nothing records. Post-fix it is logged with
  its remediation, which is strictly better than before and is not the same as
  closed. Closing it properly is the CDR shape: persist the *intent* before
  signing, so a crash leaves a resolvable record. That is a lineage change, not
  a commit-order change, and is the recommended follow-up for this plane.
- **A refused enrollment burns its token.** Correct, but a cost: the token
  write is the one that already persisted, and `Enroll` cannot un-consume it.
  The refusal says so.
- **No enrollment-specific alert.** An operator sees `storage_write_failed`,
  not "node dp-7's renewal was refused". Deliberately not added here (§7); the
  natural shape is a `cluster_node_renewal_refused` type with the usual
  registry/UI/doc parity, which `threatfeed_health.go` already models.
- **`RevokeSerial` still leaves its in-memory entry on a persist failure.**
  131c makes that *honest* rather than removing it, and honest is the right
  direction: in-memory-revoked is fail-closed for the life of the process. The
  entry is still forgotten at the next restart.
- **`GetNode` returns the stored pointer**, so a caller can mutate shared
  registry state outside the lock. Pre-existing, untouched, and worth an
  owner's attention.
- **The whole class is restart-latent, and only three paths were audited.** The
  scan that found these matched "persist error logged, no return" across root
  non-test Go and produced 27 candidates; the rest were triaged as documented-
  advisory or out of this domain. The ones in the cluster/CA plane that were
  read but **not** changed here — `CARotation` start/renewal/clear persists
  (`enrollment.go:701/721/748`) and the outgoing-CA backup
  (`enrollment.go:1324`, which documents its own consequence) — are the natural
  next slice of the same round and are deliberately not bundled.

## 11. Leads handed forward (investigated this round, NOT verified by it)

Two parallel surveys ran during this round on adjacent failure classes. Their
findings are **recorded as leads, not as results**: they were produced by
delegated workers, this round did not reproduce them, and per `AGENTS.md` a
worker summary is not verification. Each needs its own round, with its own
measurement, before any of it is treated as fact.

**Clock skew / rollback.** The strongest-looking leads are (a) the Sluice/CDR
dual-pin rotation window, where a **peer-supplied**, persisted wall deadline
(`RotatedFingerprintUntilUnix`) governs which server certificate is trusted, so
a backward step is claimed to extend a bounded trust window; and (b) a
persisted TOTP replay watermark (`GetTOTPLastCounter`) compared against a
freshly computed wall counter, where a backward step is claimed to make *every*
TOTP login unverifiable — i.e. loss of admin break-glass during precisely a
clock incident. Also flagged: the cluster-CA dual-CA overlap and enrollment
token TTLs restored from JSON (both lose the monotonic reading), DP `LastSeen`
liveness, and six "two-step" log gates that did not get CHAOS-84's absolute-
interval treatment. The survey also reported a long list of planes it found
**already guarded** (ClamAV/threat-feed/blocklist freshness clamps, OCSP, HA
leases and fencing, `internal/lockout`, `internal/feedsched`), which is useful
in itself.

**Retry / backoff.** Leads concentrate in the MCP, alerts and HA planes, which
earlier rounds appear not to have reached: a bounded MCP upstream retry ladder
with **zero** delay between legs (the defect CHAOS-93 RT-3 already fixed one
plane over, in almost identical words), a credential-broker retry whose
validated `MaxRetryDelay` bound has no callers, a nested telemetry export
retry with no retryable classification under a cadence that never degrades, an
unjittered alert-webhook ladder against a fleet-shared endpoint, and the HA
standby sync loop at a flat unjittered 5 s with no ladder. The survey reported
the root package and the feed/listener planes as genuinely clean.

Neither class was touched by this round. Bundling either into a commit-order
fix would have been exactly the scope creep the register's rules forbid.
