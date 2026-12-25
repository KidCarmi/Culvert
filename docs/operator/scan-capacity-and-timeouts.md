# Runbook — Content-scan capacity, timeouts, and what they mean

**Audience:** operators running Culvert with local content scanning (ClamAV
and/or YARA) enabled.
**Applies from:** CHAOS-52 (2026-08-21). Background:
`docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-08-21.md`.

---

## 1. The one thing to know

Culvert scans a response body under a single budget — `ScanBodyTimeout`,
**10 seconds**. If the scan does not finish inside it, the response is
**refused** (fail-closed, HTTP 403 "scan timeout"), because a gateway that
cannot inspect content must not forward it.

Local ClamAV scanning runs at most **4 concurrent scans** per node
(`clamMaxConcurrent`). Waiting for one of those four slots is charged to the
same 10-second budget. So the sequence under overload is:

```
scans queue → the budget runs out while queued → the response is REFUSED
```

not

```
scans queue → an internal 5-second timer fires → the response is FORWARDED UNSCANNED
```

The second is what earlier builds did. If you are upgrading across CHAOS-52,
expect **refusals where you previously had silent pass-throughs** on a saturated
node. That is the intended posture; the signals below tell you when it is
happening and what to do about it.

---

## 2. Signals

All are on `/metrics`, on `GET /api/security-scan/status`, and in the
**Security → Content Scanning** panel.

| Metric | Status-API field | Panel tile | Meaning |
|---|---|---|---|
| `culvert_scan_inflight` | `scan_inflight` | *Scans in flight* | Body scans running right now, **including** scans whose request already gave up. The leading indicator. |
| `culvert_clam_saturated_total` | `stat_clam_saturated` | *ClamAV at capacity* | A scan could not get a ClamAV slot within the budget. The daemon is **healthy**; the node is out of scanning capacity. |
| `culvert_scan_timeout_total` | `stat_scan_timeout` | *Scan timeouts* | Responses refused because the scan exceeded the budget. |
| `culvert_scan_late_discarded_total` | `stat_scan_late_discard` | *Late verdicts discarded* | A scan finished **after** the budget and said "clean"; the refusal stood and the verdict was thrown away. |
| `culvert_clam_scan_errors_total` | `stat_clam_scan_error` | *ClamAV scan errors* | A genuine daemon fault (unreachable, protocol error). Fires the `scan_clam_error` alert. Dual-emitted as `culvert_clamav_scan_errors_total` — same value, the canonical name that matches the `culvert_clamav_*` family (`culvert_clamav_blocked_total`); build new dashboards/alert rules against the `culvert_clamav_*` prefix, `culvert_clam_scan_errors_total` is kept only for existing consumers. |
| `culvert_scan_decompress_bombs_total` | `stat_decompress_bombs` | *Decompression refused* | A compressed response expanded past the decompression ratio bound (§4, "a compressed download is always refused") and was refused. A property of the content, not of node capacity. |

On a **sidecar host** three more series describe the sidecar's own admission
plane — `culvert_scan_svc_slots`, `culvert_scan_svc_inflight` and
`culvert_scan_svc_saturated_total`. They are emitted only where
`scan_svc.listen` is configured; see §6.2.

**Capacity and faults are deliberately separate.** `culvert_clam_saturated_total`
does **not** raise `scan_clam_error`, because the response is different: add
capacity, don't go looking at a daemon that is working.

---

## 3. Suggested alerting

```promql
# Scanning capacity is short. Refusals are happening under load.
rate(culvert_clam_saturated_total[5m]) > 0

# Content is being decided by the deadline rather than by the engines.
# A correctness signal, not just a liveness one.
rate(culvert_scan_late_discarded_total[5m]) > 0

# Leading indicator: sustained queueing before refusals begin.
avg_over_time(culvert_scan_inflight[5m]) >= 4

# A genuine daemon fault (unchanged; also raises the scan_clam_error alert).
rate(culvert_clam_scan_errors_total[5m]) > 0
```

---

## 4. Triage

### Symptom: users report intermittent 403 "Blocked by TIMEOUT scan: scan timeout"

1. Check **`culvert_clam_saturated_total`**.
   * **Rising** → the node is out of scanning capacity. See §5.
   * **Flat** → the scans themselves are slow, not queued. Check ClamAV host CPU
     / memory / disk, and whether a signature database update is in progress
     (`clamav_version` on the status API shows the loaded database). Check
     `culvert_scan_late_discarded_total`: if it tracks the timeouts, the content
     was in fact clean and the engine is simply too slow right now.
2. Check **`culvert_clam_scan_errors_total`**. Rising means a real daemon fault —
   a down daemon still fails **open** (content is forwarded unscanned, counted
   and alerted). Fix the daemon. While the daemon is unreachable,
   **Infrastructure → Diagnostics** shows a `clamav_scan` warning and the
   `/ready` `clamav` row fails; both are described in the
   [Operations Guide](../OPERATIONS.md#apidiagnostics--operator-contract).
3. A refusal is remembered for **30 seconds** (`scanTimeoutCooldown`) so a burst
   of requests for one hot object does not each start a doomed scan. After that
   the object is rescanned by whatever engine is healthy. **You do not need to
   clear the scan cache to recover** — that was only necessary on builds before
   CHAOS-52, where the refusal inherited the 1-hour content TTL.

### Symptom: `culvert_scan_inflight` is pinned high and never falls

Scans are being abandoned faster than they unwind. Since CHAOS-52 an abandoned
scan is cancelled at the budget and releases its ClamAV slot promptly, so a
persistently high gauge means **arrival rate**, not stuck work: more bodies are
being scanned per 10 seconds than the node can process. See §5.

### Symptom: a single object is always refused

Its scan genuinely exceeds 10 seconds — typically a very large archive on a
loaded node. Options, in order of preference: reduce load (§5); exclude the
content by SHA-256 via the admin hash allowlist if it is known-good; or reduce
`security.max_scan_bytes` so oversized bodies are skipped explicitly (they are
then counted in `stat_scan_skipped` and alerted as `scan_skipped` — a *visible*
pass-through, which is the point).

### Symptom: a compressed download is always refused ("decompression ratio exceeded")

Compressed responses are expanded before scanning so signatures match the real
content. A response whose declared `Content-Encoding` expands past **64 times**
the bytes the origin actually sent (above a 1 MiB small-response floor) is
refused as a decompression bomb (CHAOS-106) — refused rather than scanned
partially, because the unscanned tail is exactly where a padded archive hides
its payload. Legitimate web content compresses at 3–20:1, but a very
repetitive export (a large CSV or log file of near-identical rows) can exceed
64:1 and is then refused on every retry.

If that content is legitimate, an **administrator** can raise the bound under
**Security → Security Scanning → Decompression Bound**, or with
`PUT /api/security-scan/decompression` `{"ratio_limit": N}`
(`GET` returns the current value, default and range):

- Accepted range **16–256**; default **64**. 256 is deliberately below the
  ratios measured for real decompression bombs (~400:1 and up), so the bound
  cannot be configured off; content more repetitive than 256:1 is
  indistinguishable from a bomb by ratio and stays refused. The SHA-256 hash
  allowlist does **not** help here: the refusal happens before scanning, so
  the hash checks are never reached. If the origin is trusted, a host-level
  scan exclusion (checked before decompression on both the HTTP and inspected
  HTTPS paths) lets it through — at the cost of skipping all scanning for that
  host, which is a much broader grant than one object.
- Any value **above 64** is a relaxed posture: the change is audited
  (`security.scan_decompress_ratio`, with RELAXED in the detail), logged, and
  reported as a `scan_decompress_ratio` **warning** on `/api/diagnostics` for as
  long as it is set. Raising the ratio lets a maximal expansion be reached
  with proportionally fewer wire bytes; the 64 MiB per-response expansion
  ceiling is unchanged.
- Lowering it (down to 16) is a memory-tightening choice; values below ~32
  can refuse very repetitive JSON.
- The setting is **per node**: it is persisted in that node's
  `admin_settings.json` and is not exported/imported, not captured by
  configuration-version rollback (a rollback could silently re-raise a ratio
  you tightened), and not pushed from a Control Plane to Data Plane nodes —
  set it on every node that inspects the traffic. Setting 64 returns the node
  to the shipped default.

---

## 5. Adding scanning capacity

In rough order of effectiveness:

1. **Give ClamAV more resources.** The 4-slot limit protects the daemon; if the
   daemon is fast, four slots go a long way. CPU and RAM on the clamd host are
   usually the binding constraint.
2. **Reduce what must be scanned.** Host-level scan exclusions and the SHA-256
   allowlist both cut work before it reaches the queue; the scan verdict cache already
   removes repeat scans of identical content (`cache_hits` / `cache_misses` on
   the status API).
3. **Lower `security.max_scan_bytes`** so very large bodies are skipped
   explicitly rather than occupying a slot for seconds. This trades inspection
   coverage for capacity — the skipped bodies are counted and alerted, so the
   trade stays visible.
4. **Move scanning off-box** with the remote scan sidecar
   (`-scan-svc-url` / `security_scan.scan_svc_url`), which takes the local ClamAV/YARA legs out of the
   request path entirely.

   **Read §6.1 before doing this.** The sidecar shares the scan budget and the
   fail-closed posture for slowness and capacity (CHAOS-53), but a sidecar that
   is genuinely unreachable or erroring still **fails open** — a recorded owner
   decision (register row WK-2b), same shape as a down ClamAV daemon. Note also
   that the sidecar is an HTTP front end to a ClamAV with the same 4-slot cap,
   so moving scanning off-box relocates the queue rather than removing it; it
   buys capacity when the sidecar host has more CPU than the proxy host, or
   when several proxies share one larger scanner.

`clamMaxConcurrent` is **not** configurable. It is deliberate: with saturation
now failing closed, a setting that raises it is a setting that trades safety for
throughput, and that belongs to a design decision rather than a runtime knob.
If your deployment needs it, raise it as a request rather than patching it —
see the follow-up recorded in `roadmap/CHAOS-ENGINEERING-REVIEW.md` §20.4.

---

## 6. Postures, stated plainly

| Condition | Posture | Why |
|---|---|---|
| Scan exceeds the budget (slow engine, or queued too long) | **Fail closed** — refuse | Transient, self-clearing in seconds, retryable by the client, and inducible on demand by anyone who wants the gap. |
| ClamAV daemon down / unreachable | **Fail open** — forward, counted + alerted | An operator-visible infrastructure state with its own alert and status surface; refusing all traffic on it is a fleet-wide outage. Recorded as an owner decision (register row WK-1b). |
| Body larger than the scan window | **Fail open** — forward, counted + alerted (`scan_skipped`) | An explicit, configured limit rather than a failure. |
| Compressed body expands past the decompression ratio bound (default 64:1, admin-tunable 16–256) | **Fail closed** — refuse, counted (`stat_decompress_bombs`) | The disproportionate expansion is itself the hostile shape; scanning a truncated prefix would forward the uninspected tail. |
| Content matched by ClamAV or YARA | Block | — |

The asymmetry between the first two rows is intentional and is the subject of
register row WK-1b. If your risk posture requires the daemon-down case to fail
closed as well, that is a product change, not a configuration one — raise it.

### 6.0 What one request-log row says about the scan (`inspection`)

The counters and alerts above describe the node. A request-log row can carry
the answer for one response body in an optional `inspection` field (ring,
JSONL file, history store, syslog/SIEM export, `GET /api/logs`, both consoles):

| Value | The body was | Meaning |
|---|---|---|
| `scanned_clean` | forwarded | Every engine configured for it answered; none matched. On a node that delegates to the scan service this means the service answered with an affirmative clean verdict. |
| `scanned_partial` | forwarded | The scan window was clean; the rest of the body was forwarded unscanned. |
| `blocked` | refused | A finding: antivirus/YARA, content pattern, blocked archive, polyglot, or a decompression-ratio refusal. |
| `failed_closed` | refused | The scan did not finish (scan budget, or the scan service at capacity). |
| `failed_open` | forwarded **unscanned** | An engine was unavailable: scan service unreachable/erroring, ClamAV error, engine panic. |
| `skipped_size` | forwarded **unscanned** | Larger than a scan window (declared length, or the scan service's 413). |
| `skipped_type` | forwarded **unscanned** | Only the text-pattern engine is on and the content is not text. |
| `skipped_disabled` | forwarded **unscanned** | No body-scanning engine is enabled. |
| `skipped_excluded` | forwarded **unscanned** | Host or content hash is on the scan exclusions list (or the host is on the DPI bypass list). |
| `not_applicable` | forwarded | No body bytes. |

**Which rows carry it.** Only rows written *after* the body-scan stage:

- every scan-stage block row (`SCAN_BLOCKED`, `DPI_BLOCKED`, and the
  magic-byte `FILE_BLOCKED` / `POLYGLOT_BLOCKED`), on plain HTTP and inside
  inspected tunnels — `blocked` or `failed_closed`;
- the per-request `OK` row of an inspected tunnel, which exists only when the
  matched rule has **log full URL** on — any value above;
- the `SCAN_INCOMPLETE` follow-up row described next — `failed_open`,
  `skipped_size` or `scanned_partial`.

**Which rows do not.** The `OK` row of a plain-HTTP request and the `CONNECT`
row of a tunnel are written at the policy decision, before the upstream is
contacted, so they carry no `inspection` key. Absent means *not recorded on
this row* — never *clean*. Those rows are not moved or delayed. CDR rows
(`CDR_SANITIZED`, `CDR_ERROR`, `CDR_BLOCKED`) are not covered either.

#### The follow-up row (`SCAN_INCOMPLETE`)

When a response is **forwarded without a completed inspection**, and no row
written after the scan already says so, the node writes one additional row
after the allow row of the same request:

| `inspection` on the follow-up row | What happened |
|---|---|
| `failed_open` | A scan engine that should have inspected the body could not (scan service unreachable or erroring, ClamAV error, engine panic); the body was forwarded. |
| `skipped_size` | The body was forwarded with no scan because it is larger than a scan window: the declared `Content-Length` exceeds this node's window (plain HTTP — until now only an application log line recorded this), or the scan service answered 413 for its own. |
| `scanned_partial` | The scan window was inspected and clean; the body ran past it and the remainder was forwarded unscanned. |

**No follow-up row is written for anything else**, and that is deliberate:

- `scanned_clean` and `not_applicable` are the ordinary case.
- `skipped_disabled`, `skipped_type` and `skipped_excluded` are
  **configuration**, not events: body scanning is off, no enabled engine reads
  that content type, or the host / content hash is on the scan exclusions list. Those
  are settings — visible in the scanning diagnostics and settings pages — and a
  row per request would double the traffic log for as long as the setting
  stands.
- A refused response (`blocked`, `failed_closed`) has its block row.

So for a request with an allow row and **no** follow-up row, the response was
either scanned clean (or had no body), **or** was not scanned because of how
the node is configured. The traffic log alone does not separate those two;
the node's scanning configuration does.

How to read the row:

- **Status `SCAN_INCOMPLETE`, level `WARN`.** It is not a block and not a
  second request: the request was counted once, as allowed, at the policy
  decision. The follow-up row moves no request, allow, block or top-host
  counter, fires no alert of its own and is not a policy-learning input. The
  node-level signals in §2 (`culvert_scan_skipped_total`, the scan-failure
  counters, the `scan_skipped` / scan-service alerts) fire exactly as before.
  `WARN` keeps it among the rows the history store retains under disk
  pressure.
- **It repeats the allow row** so the two can be read together: the same
  client, identity and authentication source, and the rule that allowed the
  request (name, rule ID and `Allow`). On plain HTTP it also repeats the
  method and host, and the URL when the rule has **log full URL** on. Inside an
  inspected tunnel it is written like that tunnel's block rows — method
  `CONNECT`, the bare host (no port) and `sslAction: inspect` — one row per
  inner response concerned. Filter with `GET /api/logs?status=SCAN_INCOMPLETE`
  or the status filter in either console.
- **No duplicate.** Inside an inspected tunnel whose rule has **log full URL**
  on (HTTP/1.1 and HTTP/2), the per-request `OK` row is written after delivery
  and already carries the outcome, so no follow-up row is added.
- **When it is written.** After the response has been relayed (that is the
  only moment a body is known to have run past the scan window). It is also
  written when the relay of such a response started and then broke — a client
  or origin that drops the connection part-way does not erase the record.
- **Not subject to a rule's "log traffic" switch.** That switch silences the
  routine allow row; like a block row, the exception is written regardless.
- It goes through the same single write point as every traffic row, so it
  reaches the ring, the JSONL file, the history store and syslog/SIEM, and the
  destination-privacy posture pseudonymizes it exactly as it does the allow
  row.

**Volume.** In normal operation this adds rows only for oversized or
over-window downloads. During a scan-engine outage *every* response that would
have been scanned is an exception, so each such request writes two rows
instead of one (and one instead of none under a rule with "log traffic" off)
for as long as the outage lasts. Nothing samples or drops these rows; they
share the request log's existing bounded queues and drop counters. Size
request-log retention for that case if scan-engine outages are expected to be
long.

### 6.1 The remote scan sidecar

The sidecar is a second implementation of the same control, and it now carries
the same postures. Until CHAOS-53 it did not: a sidecar that merely answered
**slowly** forwarded the response unscanned, because the client's private 30 s
deadline surfaced as a transport error and every transport error was treated as
a fault. That is fixed — the two back ends now share one budget and one verdict
for "the scan did not finish in time."

| Condition | Posture | Signal |
|---|---|---|
| Sidecar exceeds the scan budget | **Fail closed** — refuse | `culvert_scan_timeout_total` (shared with the local path), `scan_timeout` alert |
| Sidecar reports capacity (HTTP 429) | **Fail closed** — refuse | `culvert_remote_scan_saturated_total` + the timeout counter above |
| Sidecar unreachable / 5xx / unintelligible reply | **Fail open** — forward, counted + alerted | `culvert_remote_scan_fail_total`, `scan_svc_down` alert (register row WK-2b) |
| Sidecar returns 200 without a verdict | **Fail open**, counted as a fault | `culvert_remote_scan_fail_total`, alert detail `no verdict in response` |
| Body larger than the **sidecar's own** window (HTTP 413) | **Fail open** — forward, counted + alerted, same posture as the local path's over-limit body | `culvert_scan_skipped_total` (shared with the local path), `scan_skipped` alert, `Source: size_limit` (CHAOS-101) |
| Content matched by the sidecar | Block | — |

**Align the two scan windows.** Each process derives its window from its OWN
`security.max_scan_mb`, and nothing reconciles them. Until CHAOS-101 a sidecar
window NARROWER than the caller's was invisible and unsafe: the sidecar scanned
the prefix it could read and answered `clean: true` for the whole object, so
scanning was silently off past its window — and the caller's own over-limit
signal correctly stayed quiet, because the body fit the CALLER's window. The
sidecar now refuses that read, but the fix makes the mismatch *visible*, not
harmless: a mismatched fleet forwards those bodies unscanned (fail open, per the
table above) and emits `scan_skipped`. Check both sides and set them equal:

```sh
# the sidecar's own window, and how many bodies it has refused
curl -s http://scan-svc:8484/health | jq '{scan_window_bytes, oversize_refused}'
```

`oversize_refused` rising, or `scan_skipped` with `Source: size_limit` on a proxy
whose own `max_scan_mb` is larger, means the sidecar is the narrower of the two.

The proxy's **Diagnostics** page reports the same thing without a query: a
`scan_sidecar_window_narrower` warning appears on a sidecar-mode node within 24h
of a 413 from the sidecar. It gives the refusal count, how long ago the latest
was, and the size this node sends, which is the minimum the sidecar's window
must cover. It clears 24h after the last refusal.

The same page says whether the sidecar is answering at all. On a sidecar-mode
node the `remote_scan_service` row is `ok` while the sidecar answers its health
check and `warn` while it does not, with the consequence from the table above
(forwarded without scanning for an unreachable or erroring sidecar, blocked for
one that runs out of time) and the counts since the node started. `/health` and
`/ready` on the proxy do not show this: they report ClamAV as not configured on
a sidecar-mode node. See [OPERATIONS](../OPERATIONS.md) for the row's states.

**Suggested paging rules on a sidecar deployment.** Every `culvert_scan_*`
series except `culvert_scan_timeout_total` and `culvert_scan_skipped_total` is
structurally zero here, so page on:

- `rate(culvert_remote_scan_fail_total[5m]) > 0` — content is being forwarded
  unscanned. This is the one that matters.
- `culvert_remote_scan_inflight` sustained near your sidecar's concurrency — the
  leading indicator of budget refusals.
- `rate(culvert_scan_timeout_total[5m])` rising — users will be seeing
  `403 scan timeout`; §4's triage applies unchanged.
- `rate(culvert_scan_skipped_total[5m]) > 0` on a sidecar deployment — bodies are
  being forwarded unscanned because the sidecar's window is narrower than the
  caller's. Unlike the local path, where this series means "the operator's own
  configured limit was exceeded", here it means the two windows disagree, which
  is a misconfiguration to fix rather than a cost to accept.

### 6.2 The sidecar's admission plane (CHAOS-115)

**Read this if you run a shared sidecar.** A sidecar is often pointed at by
several proxies, so its concurrency is the **sum** over every node that calls
it. Until CHAOS-115 nothing bounded that sum: `POST /scan` buffered up to
`security.max_scan_mb + 1` bytes per request before doing anything else, and the
number of requests inside that buffer at once was set by whatever the network
delivered. Measured with a 1 MiB window, callers that stall mid-body: 192
concurrent callers held 192 buffers and 244 MiB of sidecar heap — linear, at
about 1.27x the window per request. Extrapolated to the shipped 5 MiB default
that is ~1.2 GiB; to a 20 MiB fleet, ~4.9 GiB. The sidecar then OOMs, and
**every node pointed at it fails open** (table in §6.1), which is a security
control collapsing fleet-wide at the moment traffic is heaviest.

The sidecar now admits a bounded number of concurrent scans and refuses the
overflow with **HTTP 429**, which the caller has classified as capacity — and
therefore **fail-closed** — since CHAOS-53.

| Surface | Field / series | Meaning |
|---|---|---|
| `GET /health` on the sidecar | `scan_slots` | How many bodies this sidecar will buffer at once. |
| `GET /health` on the sidecar | `scan_inflight` | How many it is buffering right now. |
| `GET /health` on the sidecar | `at_capacity_refused` | Cumulative 429s. |
| `/metrics` on the sidecar host | `culvert_scan_svc_slots` | Same as `scan_slots`. |
| `/metrics` on the sidecar host | `culvert_scan_svc_inflight` | Same as `scan_inflight`; pinned at `slots` is the leading indicator. |
| `/metrics` on the sidecar host | `culvert_scan_svc_saturated_total` | Same as `at_capacity_refused`. |
| `/metrics` on each **caller** | `culvert_remote_scan_saturated_total` | The caller's side of the same event (already existed). |

**Size the container against `scan_slots x scan_window_bytes.`** That product is
the buffered-body ceiling this sidecar will hold, and both numbers are on the
same `/health` reply so you never have to derive it:

```sh
curl -s http://scan-svc:8484/health | jq '{scan_slots, scan_inflight, scan_window_bytes, at_capacity_refused}'
```

The slot count is derived, not configured: it is a 256 MiB buffered-body budget
divided by this process's own window, clamped to between 2 and 32. The ceiling
of 32 is not about memory — ClamAV admits 4 concurrent scans, so slots far above
that would only let the HTTP layer buffer work the engines cannot start. At the
shipped 5 MiB window the count is 32; at 16 MiB it is 15; at 64 MiB it is 3.
**Widening `security.max_scan_mb` therefore narrows concurrency rather than
multiplying memory** — which is the direction that must not surprise you. It is
read once per sidecar start, so a window changed at runtime takes effect on the
next restart.

**Refusals fail closed, so they are user-visible.** Sustained
`culvert_scan_svc_saturated_total` means downloads are being **blocked** with
`403 scan timeout`, not forwarded unscanned. That is the intended posture under
genuine overload and §4's triage applies, but the remedy is capacity, not a
scanner investigation:

```promql
# The sidecar is refusing scans. Users are seeing blocked downloads.
rate(culvert_scan_svc_saturated_total[5m]) > 0

# Leading indicator: every slot busy before refusals begin.
culvert_scan_svc_inflight >= culvert_scan_svc_slots
```

The sidecar's log names the condition and the remedy once a minute while it
lasts (`refused /scan from … all N scan slot(s) busy …`), and each **caller**
logs `sidecar reported itself at capacity … add sidecar capacity rather than
investigating a fault`. Before CHAOS-115 the caller printed `remote scan did not
complete within 10s` for this, which pointed at a slow scanner when the scanner
was healthy and saturated.

To add capacity: run more sidecars behind a load balancer, give the sidecar more
CPU and a ClamAV daemon that keeps up, or narrow `security.max_scan_mb` on the
sidecar (which widens its slot count) if your objects are smaller than the
window.

**Scan exclusions.** Both lists (hosts and SHA-256 hashes) apply in sidecar mode
and are consulted before the round trip. If you ran a sidecar deployment on a
build predating CHAOS-53, your lists were never loaded from disk and every save
was silently discarded — re-enter them once after upgrading and confirm they
survive a restart.
