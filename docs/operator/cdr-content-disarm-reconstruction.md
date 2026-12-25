# Content Disarm & Reconstruction (CDR)

Culvert's CDR stage sends eligible, buffered response bodies from
SSL-inspected traffic to **Sluice**, a separate CDR microservice (gRPC +
mTLS), which strips active content (macros, embedded OLE objects, PDF
JavaScript/launch actions, etc.) and returns a sanitized file. "Eligible"
is load-bearing — see **Scan-engine gate** below for exactly when a body
does and does not reach Sluice. CDR runs **after** file-type/extension
checks and **before** ClamAV/YARA scanning in the inspect pipeline. Manage it
via `/api/cdr/*`, or from the GUI: the default admin UI's **CDR** panel
(`data-view="cdr"`, nav item gated at the **operator** role) or, when the
experimental new frontend is armed (`CULVERT_EXPERIMENTAL_UI`), **Security →
CDR Integration** at `/app/security/cdr` (nav item gated at **viewer**,
matching the API's own read RBAC). The underlying `GET` endpoints always
accept **viewer** regardless of which nav gate a given UI applies (see **API
reference** below).

Sluice is a standalone project (`github.com/KidCarmi/Sluice`) that Culvert
talks to as a client — it is not bundled into the Culvert binary or image.
It is typically deployed as a Docker sidecar. **Sluice does not need to be
reachable to enable CDR** — the gRPC dial is lazy (see **Failure behavior**
below) — but it must be reachable before you can rely on CDR actually
sanitizing anything. See `roadmap/SLUICE-CDR-HANDOFF.md` for the Sluice-side
protocol and deployment shape; this page covers only the Culvert-side
integration an operator manages.

**Disabled by default.** With no configuration, no gRPC dial happens and the
inspect pipeline is byte-identical to a build with CDR compiled out.

## Enabling it

Two ways to turn CDR on, and either one is enough — you do not need both:

1. **Config file / CLI flags**, then restart. Config-file values are
   overridden by CLI flags when both are set — **except `-cdr-enabled`,
   which can only force CDR ON, never off.** `resolveCDRStartupConfig`
   only assigns `cfg.Enabled = true` when the boolean flag is `true`; it
   never assigns `false`, so `-cdr-enabled=false` (or simply omitting the
   flag) cannot override `cdr.enabled: true` in `config.yaml` — the config
   file value wins. To disable CDR via the static config, remove/set
   `cdr.enabled: false` in `config.yaml` itself; don't rely on the CLI flag
   to turn it off.

   | CLI flag | `config.yaml` key | Meaning | Default |
   |---|---|---|---|
   | `-cdr-enabled` | `cdr.enabled` | Turn the CDR stage on | `false` |
   | `-cdr-endpoint` | `cdr.endpoint` | Sluice gRPC address, `host:port` (e.g. `sluice:8443`) | — |
   | `-cdr-default-profile` | `cdr.default_profile` | Sanitization profile sent when no CDR policy rule matches; must name a profile Sluice's `Health` RPC advertises | `default` |
   | `-cdr-default-mode` | `cdr.default_mode` | Mode sent when no rule matches: `ENFORCE`, `REPORT_ONLY`, or `BYPASS_WITH_REPORT` | `ENFORCE` |
   | `-cdr-timeout-sec` | `cdr.timeout_sec` | Per-file deadline; must be ≥ 30 (Sluice's own `workers.timeout` **defaults** to 30s but is operator-configurable on the Sluice side, down to 1s and with no documented upper bound — Culvert's 35s default only fires last against that default; if your Sluice deployment raises `workers.timeout` above 35s, raise `cdr.timeout_sec` to match or Culvert will cancel a legitimate long-running job before Sluice does) | 35 |
   | `-cdr-max-file-size-mb` | `cdr.max_file_size_mb` | Skip CDR (no RPC) for a buffered body larger than this — **capped at 50 MiB regardless of what you configure here, see the callout below the table** | 50 |
   | `-cdr-server-fingerprint` | `cdr.server_fingerprint` | TOFU-pinned SHA-256 of Sluice's server certificate (hex; `sha256:` prefix optional) | — |
   | `-cdr-certs-dir` | `cdr.certs_dir` | Directory holding the Sluice mTLS client bundle (`ca.pem`, `client.pem`, `client.key`) | — |
   | `-cdr-fail-mode` | `cdr.fail_mode` | Behavior when Sluice is unreachable: `open` or `closed` (see **Failure behavior** below); an invalid value is a fatal boot error **only while `cdr.enabled: true` at the time config.yaml is parsed** — see the callout below the table | `open` |
   | *(YAML only, no CLI flag)* | `cdr.chunk_size_kb` | Streaming payload size per gRPC message for the Sanitize call (`CDRClientConfig.ChunkSize`); validated to 16–3072 KiB at config load (`config.go`) | 64 |

   `-cdr-endpoint` by itself dials nothing. The config/CLI-only bootstrap
   path (no instance ever enrolled through the API) requires **all three**
   of `-cdr-enabled` (or the runtime sentinel), `-cdr-endpoint`, and
   `-cdr-server-fingerprint` — `loadCDR` skips client init entirely while
   `Enabled` is false, and `bootstrapPoolFromConfig` itself refuses to dial
   when either `Endpoint` or `ServerFingerprint` is empty. Configuring only
   the endpoint silently leaves CDR with no client. Those three values are
   still **bootstrap-only**: without `-cdr-certs-dir` pointing at a
   provisioned client bundle (`ca.pem`, `client.pem`, `client.key`),
   `buildCDRTLSConfig` presents no client certificate, so the pool holds an
   apparently active client whose `Sanitize` calls fail Sluice's mTLS check —
   and under the default `fail_mode: open` every eligible file is then
   delivered unchanged. Operational sanitization on this path requires the
   client bundle as well. This bootstrap path also
   has no certificate lifecycle automation — see **Certificate lifecycle**
   below before relying on it long-term.

   > **`cdr.max_file_size_mb` above 50 does not raise the effective
   > ceiling — 50 MiB is an immutable client-side cap.** `cdrMaxFileSize`
   > (`cdr.go`) is a hardcoded `const`, unrelated to any config field, and
   > `CDRClient.Sanitize` enforces it independently of `cfg.max_file_size_mb`
   > — once before sending (on `header.ContentLength`) and again mid-stream
   > in case the caller lied about the length. So configuring
   > `cdr.max_file_size_mb: 200` (or raising `security_scan.max_scan_mb` to
   > let more of a large body reach CDR) does **not** get a 100 MiB file
   > sanitized: `Sanitize` returns a `file_too_large` error, which
   > `cdrHandleCallError`/`IsFileTooLarge` treat as **not** a fail-mode event
   > — the file is delivered unsanitized via the same oversize-skip path as
   > an ordinary `cdr.max_file_size_mb` skip, regardless of `fail_mode`.
   > Setting `cdr.max_file_size_mb` above 50 only matters if you're also
   > running a fork/build with a different `cdrMaxFileSize` constant; on the
   > stock binary, 50 MiB is the real ceiling no matter what you configure.

   > **`cdr.fail_mode` validation is skipped while `cdr.enabled: false`, and
   > an invalid value staged that way survives into a later runtime
   > enable.** `FileConfig.validateCDR` returns immediately when
   > `!fc.CDR.Enabled` — the whole CDR block, `fail_mode` included, is
   > unchecked at config-load time for a config.yaml shipped with `cdr.enabled:
   > false`. The startup-time CLI check (`initCDR` in `main.go`) only
   > validates the RAW `-cdr-fail-mode` flag value, not the value that ends
   > up in effect after CLI/YAML are merged — so if you stage a typo'd
   > `cdr.fail_mode` in config.yaml alongside `cdr.enabled: false` (e.g.
   > preparing a config ahead of turning CDR on later) and pass no CLI
   > override, config load succeeds silently. Turning CDR on afterwards via
   > the runtime sentinel or `-cdr-enabled` carries that unvalidated string
   > straight into `CDRFailOpen()`, which treats anything other than
   > `"closed"` (case-insensitive, surrounding spaces ignored) as fail-**open** — so a typo intended to
   > enforce `closed` silently runs `open` instead, with no startup error
   > pointing at the mistake. `GET /api/cdr/config`'s `failMode`/`failOpen`
   > fields are the only way to catch this after the fact; check them
   > immediately after enabling CDR if `cdr.fail_mode` was ever set while
   > `cdr.enabled` was `false`.

2. **GUI enrollment**, no restart or config-file edit required: open
   **CDR → Enroll new Sluice instance**, paste the one-time enrollment token
   Sluice printed on first boot plus its server-certificate fingerprint.
   `POST /api/cdr/instances/enroll` exchanges the token for mTLS client
   credentials via Sluice's `Enroll` RPC, persists them, and **enables CDR
   automatically** — enrolling your first instance is a complete on-switch by
   itself. `PUT /api/cdr/config` (`{"enabled": true|false}`) is the plain
   runtime toggle for an already-enrolled deployment; `true` writes the
   enable sentinel at `<dataDir>/cdr_enabled` and `false` removes it, and
   either way the connection pool starts/stops immediately.

   > **Both halves of that toggle are durable (CHAOS-151).** The sentinel is
   > the only persisted record of a GUI/API enablement — `PUT /api/cdr/config`
   > deliberately writes no configuration version and CDR is not part of the
   > configuration rollback surface — so the create and the removal are both
   > fsynced, together with the data directory's own entry for them, before
   > the API answers. A **500** from the toggle means the decision did NOT
   > reach the disk and the running process kept its previous posture: retry
   > it. When the failure was on the *enable* direction, check the operator
   > contract's storage row too: that write goes through the same chokepoint
   > as every other persisted store, so it is counted and alerted there. A
   > failed *disable* is reported to you and nowhere else. A **200** means the change is on the disk; if the
   > directory fsync that *confirms* it could not complete, the change has
   > still taken effect for every reader and for the next boot, and the log
   > carries `the runtime-enable sentinel is … but its directory fsync did not
   > confirm` — the state is correct, only its survival of an immediate crash
   > is not guaranteed, so repeat the toggle once the volume is healthy.
   > Up to and including v0.1 the create was a plain
   > `os.WriteFile`: a power loss, kernel panic or node reboot within the
   > filesystem's writeback window (ext4's default is five seconds) could lose
   > an enablement the API had already confirmed, leaving the instance
   > registry and the enrollment receipt intact while CDR itself came back
   > **off** — and with `cdr.fail_mode: closed` that silently forwards every
   > document unsanitized rather than refusing it, because `fail_mode` says
   > nothing about a feature that is off. If you are investigating a node that
   > reports CDR disabled with instances still enrolled, that crash window is
   > the first thing to rule out.

   > **This is the common case, and it runs on a zero-valued config —
   > though most of that config has a safe fallback, so the real exposure
   > is narrower than "zero" sounds.** CDR ships disabled, so `loadCDR`
   > never calls `initCDRClient` at boot and `cdrActiveCfg` is never
   > populated with your resolved `cdr.*` config/CLI settings — it stays at
   > its Go zero value. The FIRST runtime enable, whether via this
   > auto-enable-on-enroll path or a bare `PUT {"enabled": true}`, only ever
   > calls `setCDREnabledRuntime(true)` (which flips the `Enabled` field on
   > whatever `cdrActiveCfg` currently holds) before `initCDRClient` builds
   > the pool from it. `GET /api/cdr/config` will show `defaultProfile`,
   > `defaultMode`, `timeoutSec`, `maxFileSizeMB`, and `chunkSizeKB` as
   > empty/zero on a first enable like this, but the code that actually
   > CONSUMES those fields falls back to the SAME engine defaults an
   > unconfigured install would use — `cdrProfileOrDefault` uses
   > `"default"`, `normalizeMode("")` uses `ENFORCE`, `cdrCallContext`/
   > `NewCDRClient` use 35s, `maxFileSizeBytes()` uses 50 MiB, and a zero
   > `ChunkSize` uses 64 KiB — so none of these read as empty, unlimited, or
   > disabled; the raw API values just look worse than the actual enforced
   > behavior. **That is not the same claim as "no setting is lost",
   > though**: if you specifically configured any of these away from the
   > engine default — say `default_mode: REPORT_ONLY` for a staged rollout,
   > a smaller `max_file_size_mb` for resource limits, or a longer
   > `timeout_sec` for a slow Sluice — that choice is silently discarded on
   > a first enable and replaced with the default, not preserved. **`fail_mode`
   > is simply the one field where the default it's replaced with is LESS
   > safe than what you likely configured**; every other field's default is
   > merely different from yours, not unsafe. If you rely on `fail_mode:
   > closed` OR on any other non-default `cdr.*` setting, restart once after
   > your first GUI enrollment so `loadCDR` re-resolves the full static
   > config with CDR already enabled.
   >
   > **Booting with `-cdr-enabled` or with the `cdr_enabled` sentinel
   > already present avoids this**, even when no instance is enrolled yet
   > and no CLI/YAML endpoint/fingerprint is configured — but
   > **`cdr.enabled: true` in `config.yaml` does NOT**, and crashes the
   > proxy instead. `FileConfig.validateCDR` rejects an empty `cdr.endpoint`
   > whenever the YAML `enabled` flag is true, and `loadFileConfigAndFlags`
   > (`main.go`) treats that validation failure as `log.Fatalf` — the
   > process never starts. The CLI flag and the sentinel both reach
   > `loadCDR` with YAML enablement still `false`, so neither is checked by
   > that validator. If you want this workaround, use `-cdr-enabled` (or
   > enable once via the GUI/API, which also arms the sentinel for every
   > later boot), not a bare `cdr.enabled: true` with no endpoint in
   > `config.yaml`. `loadCDR` calls `initCDRClient(cdrCfg)` at boot with the
   > full resolved config; when the pool build fails completely (empty
   > registry and `bootstrapPoolFromConfig` refuses an empty `Endpoint` or
   > `ServerFingerprint`, or every enrolled instance failed to dial),
   > `initCDRClient` still publishes that config to `cdrActiveCfg` before
   > returning the error. A later GUI enrollment then sees CDR already
   > enabled, skips the auto-enable flip, and rebuilds the pool from your
   > real `cdr.*` settings, so no restart is needed on this path. Two
   > consequences: until the first instance is enrolled, the Diagnostics
   > `cdr` row reads `enabled-broken`, and under `fail_mode: closed` every
   > eligible inspected document is **refused** with block reason
   > `cdr_unavailable` (see **Failure behavior** below). The boot log line
   > `CDR: initial client dial failed, CDR effectively disabled` is
   > misleading in that state: CDR is enabled with no instance to call,
   > and `fail_mode` decides what happens to each document.

> **Scan-engine gate.** Enrollment turns CDR on, but CDR only runs on a
> response body that the SSL-inspection path has decided to buffer.
> `scanInspectBody` returns before `runCDRStage` whenever
> `bodyNeedsBuffering` is false, and that predicate (`security_scan.go`)
> considers only the remote scan service, text DPI, and ClamAV/YARA body
> scanning — **not CDR**. On a node where none of those body scanners is
> enabled, eligible SSL-inspected files are forwarded without ever calling
> Sluice, with no counter or log line.
>
> **Text DPI alone is not enough for the documents CDR exists to sanitize.**
> `bodyNeedsBuffering`'s DPI branch additionally requires
> `isTextContentType(contentType)` (`scanner.go`), which covers only
> `text/*`, JSON, XML, XHTML, JavaScript, and form-urlencoded — it excludes
> every PDF and Office MIME type. So a node with ONLY `dpi` enabled still
> never buffers a `.pdf`/`.docx`/`.xlsx` download, and CDR never sees it,
> even under `fail_mode: closed`. Enable ClamAV/YARA body scanning or the
> remote scan service (either buffers binary content, not just text)
> alongside CDR if you need document formats covered — DPI-only
> satisfies this gate for text bodies only.
>
> The same function has a second, unconditional gate ahead of it: a host
> entered in **Security Scan → Exclusions** (`globalScanExclusions`) skips
> `scanInspectBody` entirely, so it bypasses CDR too — even with a body
> scanner enabled and a matching CDR policy rule. A scan exclusion is not
> scoped to AV/DPI only; treat it as an exclusion from CDR as well.

   **The sentinel can only force CDR *on*, never *off*, across a restart.**
   At boot, `loadCDR` starts from the static `cdr.enabled` value (config
   file / `-cdr-enabled`) and then forces it to `true` if the sentinel file
   is present — it never forces it to `false`. If `cdr.enabled: true` (or
   `-cdr-enabled`) is still set in your static config, a `PUT
   {"enabled": false}` disables CDR only until the next restart, at which
   point the static value wins again and CDR silently comes back on. To
   disable CDR durably, remove `-cdr-enabled` / `cdr.enabled: true` from the
   static config as well as toggling it off at runtime.

The enrolled-instance registry (names, endpoints, paths — **not** credential
material) is tracked at `<dataDir>/cdr_instances.json`. **`Version` and
`LastHealth` are in-memory GUI telemetry, not reliably persisted state.**
The 15-second health poller updates them via
`CDRInstanceRegistry.SetHealthMeta`, whose own doc comment says so
explicitly: "Deliberately NOT persisted — purely for the admin GUI." A
health poll alone never writes `cdr_instances.json` or bumps the registry
version. `saveLocked` marshals the entire in-memory instance list, so a
*later, unrelated* mutation that does persist (a rotation stage, a
renewal, a delete) can incidentally carry whatever `Version`/`LastHealth`
values happen to be in memory at that moment — but don't rely on this
file for a reliable last-known-health record across a restart; treat
`GET /api/cdr/instances` (which reads the live pool) as the source of
truth instead. Circuit-breaker state (`cbState`,
`cbConsecFails`, `cbTotalOpens`, `cbTotalTrips`) is **not** part of this
file: `CDREnrolledInstance` carries no breaker fields, and `GET
/api/cdr/instances` merges that state in live from the in-memory
`cdrPool` at request time. A restart therefore always starts every
instance with a fresh, closed breaker regardless of what state it was in
before the restart — don't treat `cdr_instances.json` as a breaker-state
incident-recovery record. CDR policy rules are tracked at
`<dataDir>/cdr_policies.json`; enrollment recovery state (identifiable
unknown-outcome receipts) is tracked separately at
`<dataDir>/cdr_enroll_receipts.json`. All three are loaded unconditionally
(even while CDR is disabled) so a GUI enrollment done before enabling still
persists. The actual client credential bundle — CA cert, client cert, and
client key — lives under `<dataDir>/integrations/sluice/<name>/` and is
loaded lazily when the pool dials, not by `loadCDR`'s unconditional stores;
it is also deliberately excluded from `--backup` (see the Cluster note
below and `key-at-rest.md`). **`--backup` only ever retains
`cdr_policies.json`** — `defaultBackupArtifacts` deliberately omits
`cdr_instances.json` (a restored registry entry would be inert without its
credential bundle and can't simply be re-enrolled under the same name,
since enrollment refuses a name already present), `cdr_enroll_receipts.json`,
the `<dataDir>/cdr_enabled` runtime sentinel, and the credential directory
itself. A restore onto a fresh volume/host keeps your CDR policy rules but
loses the enrollment registry, credential/revocation lineage, recovery
receipts, and the runtime enable state — plan to re-enroll every instance
and re-toggle CDR on after a restore.

**Cluster note:** CDR is deliberately **not** part of the CP→DP
`ConfigSnapshot`, the config-version rollback surface, or config
export/import. Enrollment, policy rules, and the enable toggle are per-node
state — each node that terminates inspected TLS and needs CDR must be
enrolled with Sluice separately. (Client-key material at rest is
**opt-in, off by default**: `cdrClientKeyEncryptionEnabled()` returns
false unless `CULVERT_CDR_CLIENT_KEY_ENCRYPT` is set truthy, and
enrollment initially writes `client.key` as a plaintext PEM at mode
`0600` — encryption only applies to new writes/migration once that env
var is set. See `key-at-rest.md`, `cdr-client` key class, for how to
enable it.)

## Failure behavior

**`fail_mode` applies both when a live Sluice call fails and when there is
no instance to call at all, but the two cases look different from the
outside.** Two distinct gates exist:

1. **No client to call.** `NewCDRClient` dials with `grpc.NewClient`, which is
   **non-blocking** (lazy connect) — a client is added to the pool whether or
   not Sluice is actually reachable, and the post-init `warmupCDRClient` probe
   only logs on failure, it never removes the client. So an unreachable
   Sluice at boot does **not** leave the pool empty
   (`cdrAnyInstanceAvailable()` still reports an instance): the first
   eligible requests DO reach a live RPC attempt (gate 2 below) and fail
   there, and only after enough consecutive failures open that instance's
   breaker does this gate start applying. This gate is reached when CDR is
   enabled and no pool member can take a document right now: no instance
   was ever enrolled/configured, every enrolled instance's certificate
   bundle failed to load (so `buildCDRPoolFromRegistry` never added it —
   see **Multi-instance pool** below), or every instance's circuit breaker
   is open (or half-open with its recovery probe already in flight).
   `cdrUnavailableOutcome` (`cdr_proxy.go`) then applies `fail_mode`:

   | `open` (default) | `closed` |
   |---|---|
   | The file passes through **unsanitized and silently**: no `culvert_cdr_fail_open_total` increment, no per-request log line, no request-log event | Delivery refused (block page) with block reason `cdr_unavailable`; `CDR_BLOCKED` request-log event + log line; `culvert_cdr_fail_closed_total` |

   The block reason `cdr_unavailable` is distinct from the gRPC-status
   reasons gate 2 records, so a refusal because there was no Sluice to ask
   can be told apart from Sluice answering with an error. (It shares its
   name with the `cdr_unavailable` **alert** event, which is a separate
   signal: that alert fires for live transport/RPC failures in gate 2.)
   Under `open` this gate is silent at the request level, so the only way
   to notice it is the pool/health surfaces themselves: the Diagnostics
   `cdr` row (`enabled-broken` for an empty pool, `enabled-dark` when
   members are enrolled but none is available), `GET /api/cdr/health`, and
   the per-instance `culvert_cdr_pool_*` series, including
   `culvert_cdr_pool_breaker_state` (see **Multi-instance pool** below). The
   aggregate `culvert_cdr_instance_healthy` is **not** enough on its own: it
   is not reset when the pool becomes empty, so it can read `1` with no
   client at all.

   **A CDR that is not enabled is never fail-closed, whatever `fail_mode`
   says.** The gate requires CDR to be enabled in the *active* config.
   A runtime disable (`PUT /api/cdr/config` `{"enabled": false}`) and the
   pool shutdown that `DELETE /api/cdr/instances` can trigger (see **API
   reference** below) both go through `shutdownCDRClient()`, which empties
   the pool **and** zeroes the active config, so afterwards every file
   passes through unsanitized even on a deployment configured
   `fail_mode: closed`, and Diagnostics reads `disabled`.
2. **A live RPC call fails**, once a client was actually reached:

   | Outcome | `open` (default) | `closed` |
   |---|---|---|
   | Sluice unreachable mid-call / times out / returns `ERROR` | Original file passes through unchanged; `CDR_ERROR` request-log event + log line; `culvert_cdr_fail_open_total` | Delivery refused (block page); `culvert_cdr_fail_closed_total` |
   | Sluice returns `BLOCKED` (file is unsalvageable) | Delivery refused (block page) — **always**, regardless of `fail_mode` | same |
   | A panic recovered inside `safeCDRSanitize` (the RPC call + result classification) | Delivery refused (block page) — **always fail-closed**, regardless of `fail_mode` (`culvert_cdr_panics_total`) | same |
   | File exceeds `cdr.max_file_size_mb` | Skipped client-side before any bytes reach Sluice (`culvert_cdr_oversize_skipped_total`) — original file continues down the pipeline unsanitized | same |

   **The effective oversize gate can be TIGHTER than `cdr.max_file_size_mb`
   alone, and which profile sets that tighter cap is not the one your
   request actually matches.** `cdrGateOversize` (called from
   `safeCDRSanitize`, before the policy rule's profile/mode is even used to
   build the RPC header) computes the effective cap as
   `min(cfg.maxFileSizeBytes(), pooled.ProfileCap())`. `ProfileCap()` is
   populated by `setHealth` from **`Health.Profiles[0]`** — whichever
   profile Sluice happens to list FIRST in its `Health` response — not from
   the profile this request's CDR policy rule resolves to. So if Sluice
   advertises a smaller `max_file_size_bytes` on its first-listed profile
   than on the profile a rule actually selects, every request is gated by
   that SMALLER cap regardless of profile, and a file below the documented
   `cdr.max_file_size_mb` ceiling is silently delivered unsanitized —
   including under `fail_mode=closed` (this is the client-side oversize
   skip in the table above, which `fail_mode` never governs). Neither
   `GET /api/cdr/config` (it returns only the configured `maxFileSizeMB`,
   where 0 means the 50 MiB default) nor the `culvert_cdr_pool_*` metrics
   (health and breaker state only) expose the effective cap. The value
   Culvert applies comes from Sluice's own `Health` response, which
   `GET /api/cdr/health` returns as `profiles[].maxFileSizeBytes`: the
   **first** entry's value is the one that tightens the gate. That endpoint
   shows one cached `Health` response, not one per instance, so in a
   multi-instance pool check each Sluice's profile order and caps on the
   Sluice side as well. Compare it with `maxFileSizeMB` if file sizes near
   the documented limit behave unexpectedly. See
   `cdr_proxy_test.go`'s `TestSafeCDRSanitize_ProfileCapTightensGate` /
   `_ProfileCapLooserThanConfigDoesNotRelax` for the exact behavior.

   `fail_mode` only governs *transport/availability* failures reached this
   way. A `BLOCKED` verdict or a panic recovered inside `safeCDRSanitize` is
   never passed through, no matter how `fail_mode` is set — those are
   content decisions, not availability ones.

   **The fail-closed panic guarantee is scoped to `safeCDRSanitize` only,
   not to "the CDR call path" as a whole.** `safeCDRSanitize` is the one
   function wrapped by the deferred `recover()` that produces `cdrBlock`.
   Its caller, `runCDRStage`, calls `cdrAnyInstanceAvailable()` *before*
   entering that wrapper, and after it returns still runs terminal metrics
   (`recordCDRTerminal`, `recordThreatDetections`), request logging
   (`recordRequest`, the `CDR_BLOCKED`/`CDR_SANITIZED`/`CDR_ERROR` log
   lines), and response handling (`scanBlockConn` on the block branch). A
   panic in any of that surrounding code is **not** covered by this
   guarantee and escapes without producing a `cdrBlock` outcome or the
   block page described here.

**`cdr.max_file_size_mb` is not a whole-file guarantee, because CDR never
sees the whole file for a large download in the first place.** On the
SSL-inspect path (the only path CDR runs on), the response body is first
buffered up to the shared DPI/content-scan window
(`security_scan.max_scan_mb`, a few MiB by default — see
`scan-capacity-and-timeouts.md`) *before* CDR (or ClamAV/YARA/DPI) ever sees
it; whatever comes after that window is relayed to the client as-is, with no
scanning of any kind. So for an ordinary large download, `cdr.max_file_size_mb`
being larger than the scan window buys nothing — CDR is comparing against a
prefix that was already capped upstream, and the untouched remainder ships
unsanitized regardless of what `cdr.max_file_size_mb` says. Raising
`cdr.max_file_size_mb` does not make CDR see more of a large file; raising
`security_scan.max_scan_mb` does, at the cost of buffering more of every
inspected response in memory.

Per-request outcomes are also gated by the CDR policy rule's own **Mode**
(`ENFORCE` strips and delivers the sanitized file; `REPORT_ONLY` detects and
logs but delivers the original bytes; `BYPASS_WITH_REPORT` is a VIP carve-out
— report threats, still deliver the original) — **except when Sluice's
verdict is `BLOCKED`.** `cdrClassifyResult` maps `pb.Status_BLOCKED` to
`cdrBlockResult` (delivery refused, block page) unconditionally — it never
inspects `mode` on that branch. So an unsalvageable file still produces a
block page under `REPORT_ONLY` or `BYPASS_WITH_REPORT`, the same as under
`ENFORCE`; those modes only change behavior for a `CLEAN`/`SANITIZED`/
`UNSUPPORTED` verdict, never for `BLOCKED`. Don't advertise `REPORT_ONLY`/
`BYPASS_WITH_REPORT` to operators as "always delivers the original file" —
a staged rollout or VIP carve-out on either mode can still block a
download. An invalid mode is normally
**rejected, not defaulted**: with `cdr.enabled: true`, an invalid
`cdr.default_mode` fails config validation and stops startup, and
creating a CDR policy rule with an invalid mode is refused by the API. Only
an unchecked value that nonetheless reaches the mode normalizer falls back to
`ENFORCE` (the safer choice over `REPORT_ONLY`, which would let active
content through).

**Only non-sanitized verdicts are cached** — `CLEAN`, `UNSUPPORTED`, and
`BLOCKED` results are cached by SHA-256 of the file body for up to one hour
or 10,000 entries (`culvert_cdr_cache_hits_total` / `_cache_misses_total` /
`_cache_size`), invalidated whenever the CDR policy rule set changes. A
`SANITIZED` result is **not** cached — the reconstructed bytes aren't
retained, so an identical file that previously needed sanitizing is sent to
Sluice again on every request. Size Sluice capacity for repeat traffic in
active `ENFORCE` sanitization accordingly; the cache only saves RPCs for
files that turn out clean, unsupported, or blocked.

**The cache key is the file hash alone — it does not include the matched
policy profile or mode.** `safeCDRSanitize` evaluates the request's policy
profile and mode first and stores both on the cache entry for display, but
`cdrCacheLookup` looks entries up by SHA-256 hash + policy epoch only. So a
verdict cached under one rule's profile+mode is reused verbatim for a later
request that matches a *different* rule for the same bytes — whether that
rule selects a different, less strict profile, or the **same** profile
under a different mode (e.g. one rule runs it `ENFORCE`, another
`REPORT_ONLY`/`BYPASS_WITH_REPORT` for a different source/destination
match). In the latter case an `ENFORCE`-cached `BLOCKED` verdict can still
block a later request that matched a bypass/report-only rule, or a
report-only-cached verdict can silently skip enforcement it should have
applied. This affects any deployment with more than one CDR policy rule
that can see the same file bytes under different profiles or modes — not
just multi-profile setups.

## Multi-instance pool and circuit breaker

More than one Sluice instance can be enrolled. Each enrolled instance gets
its own circuit breaker (closed → open after 5 consecutive failures → half-open
after a 30s reset timeout → closed again after one successful probe). Live
requests round-robin across instances whose breaker is closed; an instance
with an open breaker is skipped. If every enrolled instance's breaker is
open, the pool has no client to pick and the request takes the "no client to
call" gate under **Failure behavior** above: passed through unsanitized and
silently under `fail_mode: open`, refused with `cdr_unavailable` under
`fail_mode: closed`. The Diagnostics `cdr` row reports this state as
`enabled-dark`.

Only the sanitize RPC path takes a half-open probe. `runCDRStage`'s
"is any instance usable?" gate (`cdrAnyInstanceAvailable`) and every
status, UI and diagnostic caller (`cdrActiveClient()`, `Pool.Pick()`) ask
the breaker `Available()`, which never consumes the probe budget;
`safeCDRSanitize` alone reserves through `cdrPickPooledReserved()` and must
record a success, a failure or a release for that reservation. So an
instance whose breaker has reached half-open gets its probe from the next
real document, closes on success and reopens (with a fresh 30s timer) on
failure, whether it is the only pool member or one of several. As a
backstop, a reserved probe that never reports an outcome is abandoned after
`HalfOpenProbeTimeout` — the larger of twice the reset timeout and the
per-file deadline (`cdr.timeout_sec`) plus 30s, never below 90s — and the
budget re-arms for one new probe. The breaker tracks this as a `staleProbes`
counter (`cdrCircuitBreaker.Stats()`), but **`GET /api/cdr/instances` does
not expose it** — `apiCDRInstances` (`cdr_ui.go`) copies only `cbState`,
`cbConsecFails`, `cbTotalOpens`, `cbTotalTrips`, and `poolHealthy` from the
breaker stats into the response. There is currently no way to read
`staleProbes` from outside the process; a non-zero value would be a bug
signal (the backstop fired), but today you cannot see it without attaching
a debugger or adding your own instrumentation.

> **A runtime disable-then-enable silently resets `fail_mode`, the default
> profile/mode, the timeout, and the size/chunk limits.** `PUT
> /api/cdr/config` with `{"enabled":false}` calls `shutdownCDRClient()`,
> which replaces `cdrActiveCfg` with a fully zeroed `CDRConfig{}`; the
> toggle's enable path only ever flips `cdrActiveCfg.Enabled` back to
> `true` on that same (now-zeroed) struct before calling `initCDRClient`,
> and `PUT /api/cdr/config` accepts no field but `enabled` — there is no
> runtime way to restore the other values. So if you're running
> `cdr.fail_mode: closed` (or a non-default profile/timeout/size cap), a
> disable-then-enable leaves CDR running **fail-open** with default
> settings until the next restart, with nothing in the API response
> calling that out. **If your deployment has fail_mode set to `closed` or
> any non-default CDR setting, restart the process instead of using the
> runtime toggle** whenever you need to rebuild the pool — a restart
> re-resolves the full static config from disk and reapplies it correctly.

Two observability tiers exist. `culvert_cdr_instance_healthy` and
`culvert_cdr_queue_depth` (from the 15-second background health poll) are
**pool-wide aggregates**: `instance_healthy` is 1 when *at least one*
enrolled instance's most recent probe succeeded **in a round that had
members to probe**. It is **not** reset when the pool becomes empty: a
runtime disable (`shutdownCDRClient`) or deleting the last instance leaves
the poll's zero-member branch (`probeCDRHealth` → `clearCDRHealth`) clearing
only the cached `Health` snapshot, so the gauge (and the `liveHealthy`
field derived from it) can stay `1` indefinitely while no client exists and
every file bypasses CDR, even under `fail_mode=closed` (both paths run
`shutdownCDRClient()`, which also zeroes the active config — see **Failure
behavior** above). Do not alert on
`instance_healthy` alone. Treat an empty pool as its own outage signal:
the `culvert_cdr_pool_*{instance}` series disappear entirely when the pool
is empty (alert on their absence, for example
`absent(culvert_cdr_pool_instance_healthy)` on a node where CDR should be
on), and `GET /api/cdr/health` answers `503 no active CDR client` once
there is neither a cached snapshot nor a client. `queue_depth` is the
*minimum* Sluice-reported queue depth across the currently-healthy
instances at the LAST round that had one — `applyAggregateHealth` only
overwrites the gauge when that round found a healthy member, and the
all-members-failed path never resets it, so once every instance goes
unhealthy `queue_depth` freezes at its last observed value instead of
going to zero or empty. Never read it alone as current spare capacity;
pair it with `instance_healthy` (or the per-instance series below) to
tell "genuinely low queue" from "stale reading from before the outage".
Neither carries an instance label, so neither alone tells you
*which* member is down. Per-instance detail **is** exported separately,
labeled by `instance`: `culvert_cdr_pool_instance_healthy{instance}`,
`culvert_cdr_pool_breaker_state{instance}` (0=closed, 1=open, 2=half_open),
and `culvert_cdr_pool_breaker_trips_total{instance}`. Build per-member
alerting off the `_pool_*` series, not the two aggregates — but treat them
as **live-pool-only**: `buildCDRPoolFromRegistry` silently skips an
enrolled instance whose certificate load or dial fails at (re)init time
(logged, never added to the pool), so that instance never gets a
`_pool_*{instance}` series at all — no `breaker_state`, no `healthy`, no
error — while the two aggregates can stay green because another member
dialed successfully. A missing `instance` label is not evidence of health;
cross-check the `_pool_*` series against your enrolled-instance inventory
(`GET /api/cdr/instances`) or the `CDR: pool: skipping "<name>"` startup/
reconfigure log line to catch a member that never made it into the pool.

**A skipped member is re-dialled automatically; fix the cause, don't
restart.** On a node where CDR was enabled at boot, the 15-second health
poll re-tries every enabled enrolled instance that is missing from the live
pool. It uses the same bundle load and dial a pool build uses, and backs off
from 10 seconds to at most 2 minutes (plus jitter) between attempts, for as
long as the instance stays missing. So once you restore the mount or the
ownership of its credential bundle
(`<dataDir>/integrations/sluice/<name>/`), the instance joins the pool
within about 2.5 minutes at most. The log then shows `CDR: re-dialled "<name>" into the pool
automatically`, and the audit log records a `cdr.pool.auto_redial` entry
attributed to `system`.

The re-dial only adds the missing members:

- Members already serving keep their connections and circuit-breaker state.
- `fail_mode`, the default profile and mode, the timeout and the size limits
  are left exactly as configured. This is unlike the runtime disable/enable
  toggle described above.
- No configuration version is written.

It does nothing while CDR is disabled in the active configuration, after
the shutdown hook, or for an instance that is disabled, deleted or revoked
in the meantime. While a member is still missing, the log repeats
`CDR: N enrolled instance(s) still missing from the pool` on the first
failed attempt and every tenth. This applies equally to a node whose CDR
was enabled at runtime (the toggle or a first enrollment), because a runtime
enable now starts the same health poll; see below.
`GET /api/cdr/instances` is also the right surface for ad hoc inspection,
since it carries per-instance health and breaker state.
`GET /api/cdr/health` does **not** — it returns only the
cached/live Sluice `Health` response plus pool-wide `consecutiveFailures`/
`liveHealthy`, with no per-instance breakdown, so it cannot tell you which
member is unhealthy.

**A single-instance deployment cannot revoke its own credential through the
API.** `POST /api/cdr/instances/revoke` issues the revoke RPC *from* another
enrolled, reachable Sluice (Sluice refuses self-revocation), so revocation
needs a second instance enrolled. **`DELETE /api/cdr/instances` is not a
substitute** — it only removes Culvert's local registry entry and cert
files; the credential is untouched at Sluice and stays trusted there until
its natural expiry (deleting the local cert files can also destroy the
easiest record of the fingerprint you'd need to revoke it later). If you
need to revoke a credential from a single-instance deployment — especially
after a suspected compromise, where this matters most — either enroll a
second instance first and revoke through it, or revoke the credential
directly on the Sluice side (outside Culvert's control; consult Sluice's own
operator documentation).

## Certificate lifecycle

**Automatic renewal applies only to registry-backed (enrolled) instances —
not to the config/CLI-only bootstrap path.** If at least one instance has
ever been enrolled (via the GUI or `POST /api/cdr/instances/enroll`), the
pool is built from that registry and both automatic behaviors below apply.
If you instead only ever set `cdr.endpoint` (+ optionally `cdr.certs_dir`)
via config/CLI and never enrolled anything, Culvert dials a single anonymous
client (internally named `default`) that has no registry entry — and both
`maybeRenewExpiringClients` and the server-rotation reconciler skip any
instance they can't find in the registry. On that path, neither the client
certificate nor the server-fingerprint pin renews itself; you are
responsible for replacing the files under `cdr.certs_dir` and updating
`cdr.server_fingerprint` manually before they expire or rotate. Enrolling at
least one instance through the API is the only way to get the automatic
behavior described below.

**The automatic renewal below depends on the 15-second health poller, which
starts whenever CDR is enabled, whether at boot or at runtime.** At boot,
`loadCDR` starts it when CDR is enabled (`-cdr-enabled` / `cdr.enabled:
true`, or the `cdr_enabled` sentinel). A runtime enable, through the toggle
(`PUT /api/cdr/config {"enabled": true}`) or a first enrollment that
auto-enables CDR, starts the same poller after it (re)builds the pool, even
when that build failed. The log shows `CDR: health poller started after a
runtime enable`. A process runs at most one poller: toggling CDR again, or
disabling and re-enabling it, never adds a second one. After a runtime
disable the poller keeps running, as it always has on a boot-enabled node,
and does nothing while the pool is empty. No restart is needed to arm
certificate-expiry checks, `RenewCert` calls or server-fingerprint rotation
checks.

Both directions of the mTLS relationship renew themselves automatically for
enrolled instances — manual action is a fallback, not the normal path:

- **Client certificate (Culvert → Sluice):** issued at enrollment, valid for
  one year. The 15-second health poller checks every enrolled instance's
  client-certificate expiry and, once it's within 30 days of `NotAfter`,
  fires a `RenewCert` call in the background (single-flighted per instance,
  so repeated polls don't double-renew). Renewal is a durable, crash-safe
  transaction — an interrupted renewal is reconciled from disk at the next
  boot or health poll rather than left in an ambiguous state, and the
  previous credential keeps working until its own expiry, so a Sluice outage
  during the 30-day window doesn't cause a gap. Re-enrolling manually is only
  needed if automatic renewal has been failing or the instance was never
  successfully enrolled. With CDR enabled, Diagnostics raises a
  `cdr_client_cert` WARN row once any enabled instance's client certificate
  has fewer than 14 days left or has expired (counts only; CDR → Instances
  → **Cert expires** shows which one); the log line is `RenewCert failed`.
- **Server certificate (Sluice's own cert, TOFU-pinned by
  `cdr.server_fingerprint`):** **on the Culvert side**, if Sluice's `Health`
  response advertises a rotation in progress (`rotated_fingerprint` +
  a grace-window deadline), Culvert stages the advertised value as a second
  accepted fingerprint (dual-pin) so a mid-rotation connection isn't dropped,
  and promotes it to primary once the grace window passes and Health reports
  it as the new primary — verified end-to-end against this repo's own
  `cdr_health.go`/`cdr_pool.go` and their tests. **Whether Sluice's rotation
  tooling actually populates those fields on a live `Health` RPC is outside
  what this Culvert-side runbook can confirm** — `roadmap/SLUICE-CDR-HANDOFF.md`,
  the only Sluice-side reference in this repo, documents an older `Health`
  message shape with no fingerprint fields at all, so it's not authoritative
  either way for the currently-pinned Sluice version. Don't treat "automatic"
  here as a guarantee: verify a real rotation against your deployed Sluice
  version before relying on it (check the log for `CDR: server-cert rotation`
  lines, or `GET /api/cdr/health` for staleness, to tell whether the dual-pin
  ever actually armed).

  **Updating `cdr.server_fingerprint` / `-cdr-server-fingerprint` is *not*
  a usable fallback for an already-enrolled (registry-backed) instance.**
  `buildCDRPoolFromRegistry` dials every enrolled instance through
  `dialEnrolledInstance`, which always pins to `inst.ServerFingerprint` —
  the value stored in `cdr_instances.json` for that instance — and never
  reads `CDRConfig.ServerFingerprint` at all. The config/CLI value is
  consulted only by `bootstrapPoolFromConfig`, which is reached exclusively
  when the registry is *empty* (the anonymous config/CLI-only bootstrap
  path). So if a rotation isn't picked up automatically for an enrolled
  instance, changing the config value does nothing — the pool keeps
  dialing with the stale registry pin. There is also no admin API to
  update an enrolled instance's pin in place (`/api/cdr/instances` only
  supports `GET`/`DELETE`, and enrollment refuses re-adding a name that's
  still present). The actual recovery is: `DELETE` the stale instance
  (`?name=…`), then re-enroll it via `POST /api/cdr/instances/enroll`,
  which persists the current server fingerprint as the new registry pin.
  **Restart afterward if you rely on `fail_mode: closed` or any other
  non-default `cdr.*` setting.** When the stale instance was still
  pickable at the moment of `DELETE` (i.e. `cdrActiveClient()` was
  non-nil — any other pool member still up counts), the handler calls
  `shutdownCDRClient()`, which zeroes `cdrActiveCfg`. The re-enrollment
  that follows only flips the zeroed `Enabled` field back on
  (`setCDREnabledRuntime`, the same auto-enable-on-first-enroll path) —
  it does not restore `fail_mode`/profile/timeout/limits from your static
  config. This is the same zero-config exposure documented above under
  **Enabling it**, reached a second way; the same restart-after-enrollment
  fix applies.

## Policy rules

CDR policy rules (`/api/cdr/policies`) choose **which sanitization profile**
and **which mode** apply to a given request — they do not decide whether to
allow or inspect the connection at all (that's the ordinary access-policy
engine). Fields intentionally mirror `PolicyRule` so the same matching mental
model applies:

- **Source**: source IP/CIDR, authenticated identity, IdP group, IdP name.
- **Destination**: FQDN, URL category, category group, destination country.
- **Schedule**: the same weekly time-window object used elsewhere.
- **Action**: `profileName` (must match a name Sluice's `Health` RPC
  advertises) + `mode` (`ENFORCE` / `REPORT_ONLY` / `BYPASS_WITH_REPORT`).

Rules are evaluated first-match by `priority`. When no rule matches, the
request falls through to `cdr.default_profile` / `cdr.default_mode`. Use
**CDR → Add CDR policy rule** in the GUI, or `POST /api/cdr/policies`.

## Testing a file

**CDR → (test upload)** / `POST /api/cdr/test` (admin-only) submits a file to
a pool member in `REPORT_ONLY` mode without delivering anything to a
client — use it to confirm connectivity and see what a given file would
trigger before writing a policy rule around it.

**A test upload is a real Sanitize RPC and goes through the instance's
circuit breaker exactly like proxied traffic.** It reserves through
`cdrPickPooledReserved()` and records its outcome: a transport error
(other than Sluice's file-too-large rejection), an
engine `ERROR` or an unknown status counts as a failure toward the
5-consecutive-failure trip, and a success closes a half-open breaker. So
repeated failing test uploads against a degraded Sluice can open that
instance's breaker for live traffic too, and a test upload can itself be
the half-open recovery probe. When the pool has members but none can take a
request right now (every breaker open, or the half-open probe already in
flight) the endpoint answers `503 CDR is recovering; retry shortly` rather
than bypassing the breaker; an empty pool answers `503 no active CDR
client`.

**The effective upload limit here is 1 MiB, not `cdr.max_file_size_mb`.**
`securityMiddleware` (`ui_middleware.go`) wraps the body of every mutating
request — including this `POST` — with `http.MaxBytesReader(w, r.Body,
1<<20)` before the handler runs. `readCDRTestUpload`'s own 64 MiB
`http.MaxBytesReader` wrapper re-wraps the ALREADY-1-MiB-capped body, so it
cannot raise the effective limit — reading past 1 MiB still fails inside
the inner reader regardless of the larger outer cap. A test file over
1 MiB fails with a body-too-large error rather than being submitted to
Sluice, even though ordinary CDR-inspected traffic and `cdr.max_file_size_mb`
allow up to 50 MiB (see **Failure behavior** above).

## Observability

Request-log events (traffic/request history, written via `recordRequest` —
**not** the admin audit trail; no CDR runtime outcome calls `auditEvent`, so
they carry request-log retention, not audit-trail semantics):
`CDR_SANITIZED`, `CDR_BLOCKED`, `CDR_ERROR` — each
carries the matched profile, but the second detail field differs by event:
`CDR_SANITIZED` carries the threat summary, while `CDR_BLOCKED` and
`CDR_ERROR` carry the block reason / transport error instead. None of the
three request-log entries carries the mode — mode appears only in the
plain-text `logger.Printf` line alongside them, not in the structured
event. Filter the events from **CDR → Recent CDR events** in the GUI.

Prometheus metrics (`culvert_cdr_*`, all counters unless noted):
`files_processed_total`, `threats_detected_total`, `errors_total`,
`fail_open_total`, `fail_closed_total` (documents refused under
`fail_mode: closed`, whether Sluice answered with an error or no instance was
available to scan at all), `panics_total`,
`oversize_skipped_total`, `cache_hits_total`, `cache_misses_total`,
`cache_size` (gauge), `bytes_in_total`, `bytes_out_total`,
`instance_healthy` (gauge, pool-wide aggregate — see **Multi-instance pool**
above), `queue_depth` (gauge, pool-wide aggregate). Per-instance (labeled
`{instance}`): `pool_instance_healthy` (gauge), `pool_breaker_state` (gauge,
0=closed/1=open/2=half_open), `pool_breaker_trips_total`. Labels are
otherwise deliberately low-cardinality — no filename, destination host, or
user identity — by contract with Sluice.

The Diagnostics page's `cdr` row (`/api/diagnostics`, **Infrastructure →
Diagnostics**) summarises the same state per node: `disabled`,
`enabled-broken` (CDR enabled, no Sluice instance in the pool),
`enabled-dark` (instances enrolled, none available to scan, so documents are
handled per `fail_mode`), `enabled-degraded` (connected, but the active config
has an empty fail mode or default profile — `cdr.fail_mode` or
`cdr.default_profile` left unset, or the zero-valued config a runtime enable
runs on, see **Enabling it**), `enabled-recovering` (every breaker tripped;
only recovery probes reach Sluice), `enabled-reduced` (N of M instances out of
rotation, the rest scanning) and `enabled-healthy`. `enabled-broken` and
`enabled-dark` are FAIL; `enabled-degraded`, `enabled-recovering` and
`enabled-reduced` are WARN. The row reads breaker state without reserving a
probe and names no instance; per-instance state is on **CDR → Instances**.

**`bytes_in_total` is currently inert — it reads zero on every node.** Its
backing counter, `statCDRBytesIn`, is declared and exposed by
`cdrWriteByteMetrics` but nothing in the codebase increments it. The actual
bytes streamed to Sluice per Sanitize call are tracked by a separate
counter, `statCDRBytesSent` (incremented per chunk in `sendSanitizeBody`),
which has no Prometheus exposure at all today. Don't build a
throughput/capacity dashboard on `bytes_in_total` expecting it to move —
it won't, on any version of Culvert as of this writing.

**`bytes_out_total` (`statCDRBytesOut`) is narrower than "bytes received
from Sluice" — it only counts a request-path `SANITIZED` swap.** It's
incremented in exactly one place: `runCDRStage`'s `cdrSwap` branch, i.e.
only when a proxied request's Sanitize call returns `SANITIZED` and the
reconstructed body is swapped into the response. The bytes actually
streamed back from Sluice on *every* call (including `CLEAN`/`UNSUPPORTED`/
`BLOCKED` outcomes) are tracked by the separate, unexported
`statCDRBytesReceived` (incremented per chunk in the shared receive loop
in `cdr.go`), which has no Prometheus exposure either. `POST /api/cdr/test`
calls the pooled client's `Sanitize` directly and never goes through
`runCDRStage`, so
an admin test run can receive an entire sanitized/original response
without moving `bytes_out_total` at all. Treat `bytes_out_total` as "bytes
delivered to a client via a request-path sanitization swap," not as total
Sluice response throughput.

## API reference

All endpoints are under `/api/cdr/`, admin-UI-session-authenticated, RBAC
per the table below (reads = viewer, mutations = admin; `/api/cdr/config`
GET is viewer, PUT is admin):

| Endpoint | Method | Role | Purpose |
|---|---|---|---|
| `/api/cdr/config` | GET | viewer | Effective runtime config + derived fields (`clientActive`, `failOpen`) |
| `/api/cdr/config` | PUT | admin | Toggle `enabled`; persists and applies immediately |
| `/api/cdr/instances` | GET | viewer | List enrolled Sluice instances |
| `/api/cdr/instances` | DELETE | admin | Remove a registry entry (`?name=…`) and shred its local cert material — does **not** notify Sluice. **In a multi-instance pool this shuts down the ENTIRE pool, not just the deleted member**: the handler's check is "is any client currently pickable" (`cdrActiveClient() != nil`), not "was the deleted instance the last one", so deleting one healthy instance out of several calls `shutdownCDRClient()` and empties the pool — CDR bypasses all traffic until the pool is rebuilt. The remaining instances stay in the registry and need no re-enrollment: a process restart rebuilds the pool from them cleanly. **A disable-then-enable via `PUT /api/cdr/config` also rebuilds the pool, but resets `cdrActiveCfg` to zero first** (see the runtime-toggle callout under **Enabling it** above) — prefer a restart if you're running any non-default `cdr.*` setting, especially `fail_mode: closed`. **The opposite edge case: if every pool member's breaker is open at delete time**, `cdrActiveClient()` returns nil (nothing is pickable), so the pool-shutdown branch is SKIPPED entirely — the deleted instance's already-loaded in-memory TLS client stays in the live pool even though its registry entry and cert files are gone, and it can be selected again once its breaker later closes/half-opens, using a credential Sluice was never told is revoked. Follow a DELETE with a disable/enable cycle or restart if any breaker was open at the time, to be sure the removed member is actually gone from the running pool |
| `/api/cdr/instances/enroll` | POST | admin | Exchange a one-time token + fingerprint for mTLS credentials |
| `/api/cdr/instances/enroll/recover` | POST | admin | Resolve an enrollment whose outcome was left unknown (e.g. a client-side timeout mid-exchange) |
| `/api/cdr/instances/enroll/receipts` | GET | viewer | Bounded recovery receipts for past enrollment operations |
| `/api/cdr/instances/enroll/receipts` | DELETE | admin | Remove terminal recovery receipts — the repair path for a degraded receipt store |
| `/api/cdr/instances/revoke` | POST | admin | Actively invalidate a credential at Sluice (by instance name or an orphaned fingerprint) — the Sluice-side counterpart to the local-only `DELETE` above |
| `/api/cdr/policies` | GET/POST/DELETE | viewer / admin / admin | CDR policy rule CRUD |
| `/api/cdr/health` | GET | viewer | Cached (or live, on demand) Sluice `Health` response |
| `/api/cdr/test` | POST | admin | Submit a file in `REPORT_ONLY` mode against the active instance |

In the console, **CDR → Instances** shows an "Enrollments that need attention"
panel while an enrollment is unsettled. **Check with Sluice** calls
`enroll/recover` and states the outcome; **Revoke on Sluice** revokes a
credential that Sluice issued but this node does not hold. Removing damaged
records from a degraded receipt store is still API-only.

## Common pitfalls

- **A runtime `PUT {"enabled": false}` doesn't stick if static config still
  enables CDR** — see the restart caveat under **Enabling it** above.
- **An unreachable Sluice is NOT the same condition as "no client to call",
  and under `fail_mode: open` only the latter is silent.** `grpc.NewClient`
  dials lazily, so an unreachable-at-boot (or unreachable-right-now) Sluice
  still has a pooled client: the first several `Sanitize` calls actually
  attempt the RPC and fail through `cdrErrorOutcome` (counted in
  `culvert_cdr_errors_total`; delivered with a `CDR_ERROR` event under
  `open`, refused as `CDR_BLOCKED` under `closed`). Once the pool is genuinely **empty**
  (never enrolled, cert load failed) or **every breaker has opened**, the
  "no client to call" gate applies instead: `closed` still refuses
  (`cdr_unavailable`), but `open` passes files through with no counter or
  request-level log — see **Failure behavior**. Watch the Diagnostics `cdr`
  row, `/api/cdr/health` and the per-instance breaker metrics, not
  `fail_mode`, to know whether CDR is actually scanning traffic right now.
- **A large download is only sanitized up to the shared scan window, not up
  to `cdr.max_file_size_mb`** — see the callout under **Failure behavior**.
  The untouched remainder past `security_scan.max_scan_mb` ships to the
  client with no CDR (or AV/YARA/DPI) inspection at all.
- **`default_profile` must exist on Sluice.** There is no client-side
  validation that the configured or rule-selected profile name is one Sluice
  actually advertises; a typo surfaces as a Sluice-side `ERROR` at request
  time, not at config time.
- **CDR state does not travel with cluster config sync, rollback, or
  export/import.** A restored config-version snapshot or a DP node's synced
  `ConfigSnapshot` will not carry CDR's enable state, enrolled instances, or
  policy rules — those must be reproduced per node.
