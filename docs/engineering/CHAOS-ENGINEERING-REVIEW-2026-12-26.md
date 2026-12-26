# Chaos engineering review — 2026-12-26

Reviewer: Culvert Chaos Engineer (automated round). Base revision `044c618e`
(`origin/main`), clean worktree at branch point.
[CHAOS-ENGINEERING-REVIEW.md](../../roadmap/CHAOS-ENGINEERING-REVIEW.md) stays
the index; this is the dated record for the round it registers.

Id claimed: **CHAOS-154**, in a committed placeholder row as commit one
(`7dc2e3ca`), before any code, and checked against `origin/main` rather than the
working tree per the register's 2026-09-25 amendment. `CHAOS-153` is the highest
id anywhere on `origin/main` at `044c618e`, and the open-PR sweep (#2521, #2518,
#2510, #2398, #2384, #2329, #2305, #2267, #2253, #2241, #2201, #2193, #2191,
#2190, #2189, #2188, #2186, #2146, #2143, #2093, #2074, #2073, #2072, #2017,
#2010, #1705, #1549, #1548, #1536, #1528) contains no chaos sweep and claims no
chaos id, so this round took 154.

Scope: **the CDR instance credential** — not the bit that decides whether CDR
runs at all (CHAOS-151 settled the runtime-enable sentinel's write half) but the
mTLS identity an enrolled instance authenticates to Sluice with, and what the
pool does when a crash takes it. Based on `origin/main`; no unmerged branch's
behavior is mixed in.

---

## 1. Executive summary

**CHAOS-154 (HIGH) — a power loss seconds after a successful CDR enrollment
left the enrollment recorded everywhere and the credential nowhere, and the next
boot dialled Sluice with no client identity at all and called it healthy.**

The round found one defect with two halves. Each is independently real; together
they turn a lost file into a silent one.

### Write half — the durability order inverts the program order

`persistCDREnrollmentUnrecorded` (`cdr_ui.go:632-686`) writes `ca.pem`,
`client.pem` and `client.key` through `writeCertFile` (`cdr_ui.go:704-712`),
which was a bare `os.WriteFile` — no fsync, no rename, no parent-directory
fsync — under an `os.MkdirAll` that was not fsynced either. It then calls
`cdrInstances.Add`, whose `saveLocked` goes through `fileutil.AtomicWrite`
(`cdrstore.go:180`), the durable-write chokepoint: temp file → content fsync →
rename → parent-directory fsync.

The program order is credential-then-registry. The **durability** order inverts
it, because `AtomicWrite`'s fsync flushes the registry and nothing else.
Measured on this tree through the production call, with
`fileutil.SetWriteSuccessObserver` recording every path that reaches the
chokepoint:

```
writes that went through fileutil.AtomicWrite (durable):
  [/…/cdr_instances.json]
  credential ca.pem:     durable=false  size=522
  credential client.pem: durable=false  size=522
  credential client.key: durable=false  size=522
  registry cdr_instances.json: durable=true
```

So a crash inside the filesystem's writeback window leaves a **durable registry
entry pointing at a credential that never reached the disk**, while every other
record of the decision survives: the audit trail, the enrollment receipt
(`cdr_enroll_receipts.go:246`, already `AtomicWrite`) and the CHAOS-151 sentinel
are all durable. `writtenPaths.cleanup` (`cdr_ui.go:694-700`) rolls back
**errors**; it cannot roll back a crash.

### Read half — why that was silent instead of fail-closed

`loadCDRCertBundle` (`cdrstore.go:799`) reads the three files with
`os.ReadFile`, which returns **no error for a zero-length file** — the canonical
post-crash shape of an unsynced create. The bundle loads clean. Then
`buildCDRTLSConfig` (`cdr.go:227` at base) attaches a client certificate only
`if len(cfg.ClientCertPEM) > 0 && len(cfg.ClientKeyPEM) > 0`, a deliberate
exception for the Enroll bootstrap's chicken-and-egg, documented in its own
comment: *"Optional for the Enroll bootstrap path … callers that don't have
certs yet pass nil and rely on the fingerprint pin alone."*

An emptied credential is therefore **indistinguishable from "not enrolled
yet"**. Measured at base, with the real registry shape (endpoint and pinned
server fingerprint present, three zero-length files on disk):

```
zero-length credential, real registry shape -> err=<nil>
missing credential,     real registry shape -> err=cert load: cdr certs: read ca: … no such file or directory
```

`dialEnrolledInstance` **accepted it**. The instance joined the pool as a
healthy member with no mTLS identity, and `grpc.NewClient`'s lazy dial deferred
any consequence to the first document. The whole-file-lost shape did fail
closed; the zero-length shape — the one the unsynced write actually produces —
did not.

### And nothing reconciled it or reported it

Three surfaces read that credential, and each treats "unreadable" as "no
information" rather than "the credential is gone":

1. `reconcileCredentialLineage` (`cdr_lineage.go:350-372`) inspects only
   `cdrCredStaged` generations. An enrollment's generation is `cdrCredActive`
   Seq 1 (`cdr_ui.go:676-679`), so boot-time repair never looks at it.
2. `maybeRenewExpiringClients` (`cdr_health.go:261-263`) `continue`s on a failed
   `loadCertExpiry` — *"no data → no action; next poll retries"* — with no log
   line. The one mechanism that re-reads the file on a schedule is silent.
3. `cdrClientCertExpiryRows` (`diagnostics_cdr_client_cert.go:47-49`) `continue`s
   on the same read under *"unreadable: the instances panel shows '-' for it
   too"*. The operator-facing contract check cannot report it either.

Each is individually defensible. Composed, they produce a credential that is
gone, anonymous on the wire, and reported nowhere.

### Why this is a defect rather than a design choice

**The asymmetry is inside this one subsystem.** The registry, the enrollment
receipts and the CHAOS-151 sentinel are all durable, and `cdr_health.go:371-382`
stages credentials through `fileutil.WriteFileExclusive` under a comment on
precisely why `os.WriteFile` is unsafe. The one file written without the
chokepoint is the credential those durable records point *at*.

**The sibling domain writes the invariant down.** `cdr_lineage.go:6-24` states
it for renewal: *"the issued fingerprint is durable BEFORE any PEM is written …
so no crash or persistence failure can leave new PEMs on disk + an old durable
fingerprint."* Enrollment produced the complementary bad state — a durable
fingerprint with no PEMs — and the register already recorded CHAOS-131 as the
same shape in the cluster-enrollment domain.

---

## 2. Failure scenarios

| # | Scenario | Behavior at base `044c618e` | Expected |
|---|---|---|---|
| 1 | Power loss / kernel panic / SIGKILL seconds after enrollment, data blocks not yet written back | Registry entry durable; `ca.pem`/`client.pem`/`client.key` zero-length or absent | Credential durable before the registry names it, or no registry entry |
| 2 | As 1, directory entry for the per-instance dir also lost | Entire credential subtree absent | `cdrCertsRoot` fsynced so the subtree survives |
| 3 | Boot after 1, zero-length shape | `dialEnrolledInstance` returns **nil**; anonymous client in the pool | Fail closed, named refusal |
| 4 | Boot after 1, files-absent shape | Fails closed at `loadCDRCertBundle` (correct already) | unchanged |
| 5 | Asymmetric loss: cert survives, key does not | Anonymous client (both must be non-empty to attach an identity) | Fail closed |
| 6 | Operator-configured `cdr.certs_dir` emptied by the same class of crash | Anonymous client | Fail closed |
| 7 | Enroll bootstrap, no credential yet | Keyless dial on the fingerprint pin (correct, by design) | unchanged — breaking it makes enrollment impossible |

## 3. Risk matrix

| Id | Finding | Severity | Status |
|---|---|---|---|
| CDR-154a | Enrollment credential written without the durable-write chokepoint, while the registry naming it is durable | **High** | **CLOSED** this round |
| CDR-154b | Per-instance certs directory's own entry never fsynced | **Medium** | **CLOSED** this round |
| CDR-154c | A zero-length credential dials anonymously and joins the pool as healthy | **High** | **CLOSED** this round |
| CDR-154d | No surface reports an unreadable client credential (lineage/renewal/diagnostics all `continue`) | **Medium** | **OPEN** — carried forward, see §8 |

## 4. Recovery assessment

**Automatic recovery: none at base.** `reconcileCredentialLineage` does not
inspect active generations, so no boot repairs it. Renewal cannot help: a
renewal is an authenticated `RenewCert` call that needs the very credential that
is gone, and `maybeRenewExpiringClients` skips the instance before trying,
because it cannot read an expiry from an empty file.

**Manual recovery is possible but not obvious, and it leaves residue at
Sluice.** `cdrInstances.Add` requires a unique name, so an operator cannot
simply re-enroll over the entry; they must delete the instance and enroll again.
The credential Sluice issued remains trusted until revoked, and revocation keys
on the client-cert fingerprint — which the registry still holds
(`inst.ClientCertFingerprint`), so the handle for revocation does survive. That
is the enrollment path's 2E-C design working as intended, and it is the reason
this is recoverable at all.

**After this round:** scenario 1 and 2 no longer occur (the credential is
durable before the registry names it, and the directory entry is fsynced), and
if a credential is lost by any other means the dial fails closed with a named
refusal instead of connecting anonymously.

## 5. Operational impact

A CDR instance that cannot be dialled is a real, customer-visible cost, which is
why the negative control in §7 matters as much as the gates: under
`cdr.fail_mode: closed` an unavailable CDR blocks downloads
(`cdrUnavailableFailsClosed` = `cfg.Enabled && !cfg.CDRFailOpen()`,
`cdr_proxy.go:665`). The posture change this round introduces is narrow and
deliberate: an instance whose credential is **absent or empty** moves from
"silently anonymous in the pool" to "refused at dial, with a log line naming
it". An operator in that state was already not getting sanitization; they now
find out.

## 6. Security impact

The instance authenticated to Sluice with **no client certificate** while
Culvert's own surfaces reported it as enrolled and healthy. Whether the
connection then succeeds is Sluice's client-auth policy to decide, and Culvert
cannot assume it — which is the point: a security gateway must not offer an
anonymous connection where a pinned mTLS identity is the contract, and must not
report that state as healthy. The fingerprint pin still authenticated the
*server*, so this is a loss of client authentication, not of transport secrecy.

## 7. Suggested improvements — implemented this round

1. `writeCertFile` writes through `fileutil.AtomicWrite` (`cdr_ui.go`).
2. `persistCDREnrollmentUnrecorded` fsyncs `cdrCertsRoot` after `MkdirAll`, and
   **returns** the failure rather than swallowing it — `AtomicWrite` fsyncs each
   file's own parent, which cannot make the per-instance directory's own entry
   durable.
3. `CDRClientConfig.RequireClientCert` makes the bootstrap exception **explicit
   instead of implicit**, and `cdrClientCertificates` (extracted from
   `buildCDRTLSConfig`) refuses a required-but-absent identity after the keypair
   parse, so empty cert, empty key and unparseable pair are all one gate.
4. `dialEnrolledInstance` sets it for every enrolled instance; the
   `cdr.certs_dir` branch of `dialSingleFromConfig` sets it too. The keyless
   branch and the Enroll bootstrap (`cdr.go:673`) keep the exception.

## 8. Residual risk — open, carried forward

1. **CDR-154d, the reporting gap, is NOT closed.** All three surfaces still
   `continue` on an unreadable client credential. The dial now fails closed and
   logs (`cdr_pool.go:379`, `CDR: pool: skipping %q`), so the state is no longer
   invisible — but `checkCDRClientCertExpiry` still reports nothing, and the
   instances panel still shows `-`. The right fix is a distinct row for
   *unreadable* (as opposed to expiring), which is a diagnostics/GUI-parity
   change rather than a durability one, and deliberately not bundled here.
2. **No metric moves.** A refused dial is a log line and a `firstErr`; there is
   no counter for "enrolled instance refused for a missing credential", so it
   cannot be alerted on or trended.
3. **The dial does not verify that the credential on disk is the one the
   registry enrolled.** The gate requires an identity, not the *right* identity;
   `inst.ClientCertFingerprint` is available and unchecked. A strict equality
   check was deliberately not added this round because `cdr_lineage.go`'s
   renewal sequence (issued fingerprint → tmp PEMs → cert rename → key rename →
   activation) has a legitimate window in which disk and registry disagree, and
   a naive check would refuse mid-rotation. Closing it properly means accepting
   any fingerprint in `inst.Credentials`, which belongs with CDR-154d.
4. **Other bare `os.WriteFile` persistence sites remain unaudited** by this
   round: `bootstrap_resolve.go:268`, `ui_support.go:1065` and `main.go:1672`.
   None is a credential the control plane points at durably, which is why they
   were not pulled in, but they are the same class.
5. **This round changes nothing about what Sluice does with an anonymous
   client.** The fix prevents Culvert from offering one; it does not and cannot
   assert Sluice refuses one.

## 9. Required tests — added this round

`cdr_enroll_credential_durability_chaos154_test.go` (7 gates, 5 subtests).
Differential oracle measured both ways against behavior-only reverts:

| Gate | Unfixed | Fixed |
|---|---|---|
| `EnrollmentCredentialIsDurable` | FAIL | PASS |
| `CertsDirEntryIsFsynced` | FAIL | PASS |
| `WriteCertFileUsesTheChokepoint` | FAIL | PASS |
| `LostCredentialDoesNotDialAnonymously` | FAIL | PASS |
| `EmptyKeyAloneFailsClosed` | FAIL | PASS |
| `RequireClientCertRefusesAtTheTLSLayer` | FAIL | PASS |
| `MissingCredentialStillFailsClosed` | PASS | PASS (regression control) |
| `HealthyEnrolledInstanceStillDials` | PASS | PASS (negative control) |
| `…/not required and absent (Enroll bootstrap)` | PASS | PASS (negative control) |

The two controls that pass in both directions are the ones that matter most: the
Enroll bootstrap must keep dialling keyless or enrollment itself becomes
impossible, and a healthy enrolled instance must keep dialling or the fix is an
outage. `EnrollmentCredentialIsDurable` also carries a control on its own
measurement — it fails if the registry write is not observed either, so the
gates cannot pass vacuously by the files ceasing to be written.

## 10. Verification

Run on this branch after the complexity extraction (the tree published in this PR), toolchain
`go1.27.5` from `go.mod`:

- `go build ./...` — clean.
- `go test .` (full root package) — `ok … 429.686s`.
- `go test ./internal/... ./cmd/...` — exit 0.
- `go test . -run 'CDR|Cdr|Chaos154' -race` — see §11.
- `go run ./cmd/contractcheck impact -base origin/main` — *"No contract code
  paths are touched by this change."*
- `golangci-lint run --new-from-rev origin/main` (v2.15.0, the version
  `pr-fast-gate.yml` installs, built with the `go.mod` toolchain) — **0 issues**.
- Full-tree complexity pass, as conventions require because `cyclop`/`funlen`/
  `gocognit` attribute to a function's declaration line and `--new-from-rev`
  cannot see a function made more complex: the first attempt **caught a real
  regression this round introduced** — `buildCDRTLSConfig` went 15 → 16 against
  a threshold of 15, invisible to the gate command. Extracting
  `cdrClientCertificates` resolved it; the enable-only re-run reports 171
  pre-existing issues and **none** in `buildCDRTLSConfig`,
  `cdrClientCertificates`, `persistCDREnrollmentUnrecorded`,
  `dialEnrolledInstance`, `dialSingleFromConfig` or `writeCertFile`.

These are local results for this SHA. A passing local check is not a passing
hosted review or merge gate.
