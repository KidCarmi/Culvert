# Operations Guide

This guide is for operators running Culvert in production. It documents the
two distinct readiness surfaces, the operator-contract diagnostics page,
and the routine procedures (startup, backup, upgrade, recovery) that an
operator needs to know.

It is intentionally small and focused on day-2 reality, not feature
catalogues. For configuration knobs see the README; for architecture see
`roadmap/PHASES.md`.

## Installation

Culvert ships with a single canonical installer that handles Docker
Engine + Compose v2 setup across the major Linux distro families
(Ubuntu, Debian, RHEL/CentOS/Rocky/Alma, Fedora, Amazon Linux, Arch),
provisions the install directory **without cloning the source repo** (it
extracts the compose files and maintenance-agent packaging from the pinned
proxy image's built-in `/app/deploy` bundle — see the
[README](../README.md#quick-start) for the full sequence, including the
git-clone fallback for images that predate the bundle), and starts the
stack with `docker compose up -d --wait`:

```bash
curl -fsSL https://raw.githubusercontent.com/KidCarmi/Culvert/main/scripts/install.sh | bash
```

After the installer finishes, follow the three post-install steps in the
[README](../README.md#first-run-checklist): setup wizard, `/ready` check,
and **Infrastructure → Diagnostics**. The rest of this guide assumes
those steps are complete.

---

## 1. Two readiness surfaces

Culvert exposes two endpoints for "is this node healthy". They have
**different audiences and contracts** — do not confuse them.

### `/health` and `/ready` — load balancer probes

* Served on the **proxy port** (default `:8080`), unauthenticated.
* `/health` is a **liveness** probe: the process is up, the request loop is
  scheduling, the CA cert (if loaded) has not expired in place.
* `/ready` is a **readiness** probe: load-balancer signal that this node
  is fit to take traffic. Returns `200` with `{"status":"ready",
  "checks":{...}}` when ready, `503` with `"status":"not_ready"` when not.
* These endpoints have a **stable JSON contract**. CI smoke tests
  (`.github/workflows/ci.yml`) and Kubernetes probes depend on them.

  → Treat `/ready` as an **external interface**. Do not change response
  shape, status codes, or check names without a major-version migration
  plan.

  **Compatibility decision (owner-approved, 2026-11-23): `/ready` during
  shutdown.** From the moment the process accepts SIGINT/SIGTERM, `/ready`
  answers `503` with an added gating row `"shutdown": {"status":"fail",
  "detail":"shutting down"}`. This is a deliberate change to that interface,
  scoped as follows:
  - **Unchanged:** every response of a node that is not shutting down — same
    shape, same status codes, same check names; the `shutdown` row is absent.
    `/health` (liveness) is unchanged, including during shutdown, until the
    listener closes. Connection draining and the shutdown envelope are
    unchanged ([graceful-shutdown](operator/graceful-shutdown.md)).
  - **Changed:** between the signal and the moment the listener closes
    (normally well under a second on an idle node; up to about 5 s with a
    request pending on the admin UI; bounded by the shutdown envelope),
    `/ready` used to answer `200` and now answers `503`.
  - **Who sees it:** a readiness probe or load balancer polling a node that
    is being stopped takes it out of rotation at the signal instead of at the
    first refused connection; the maintenance agent's health gate no longer
    passes against a proxy that has already been told to exit. Consumers that
    treat any non-200 `/ready` as "not ready" need no change. A consumer that
    enumerates check names must tolerate the additional `shutdown` key, which
    appears only in this state.
  - **Decided since (UPG-901):** maintenance requires the default verdict,
    with each row's class read from the body; see "How each consumer uses
    readiness" below.

#### `/ready` checks map

Each row in the `checks` object has the shape `{"status":"ok"|"fail",
"detail":"...","class":"critical"|"degraded"|"advisory"}`, and a **critical**
row additionally carries `"scope":"image"|"environment"` (see "Fault scope"
below). A row is included
only when the relevant subsystem is configured (e.g. `clamav` is absent when
ClamAV is not configured). The `class` field (contract UPG-901) says what a
`fail` means; it is set on every row and comes from one table in the code
(`readiness_classes.go`), which a test keeps complete:

* **critical**: the node is not fit to serve. A `fail` forces the default
  response to `503`, and every maintenance gate fails (below).
* **degraded**: the node serves its traffic, but a subsystem or a dependency
  is impaired. The default response stays `200`; a maintenance step completes
  and records the row as a warning; `?strict=1` answers `503`.
* **advisory**: informational, nothing is impaired. Never gates, never warns.

The critical rows are exactly the rows that gated the default verdict before
classes existed: the `class` field is additive and no status code changed. A
consumer that reads only the top-level `status` and the HTTP code is
unaffected.

| Check                       | Class     | Behaviour                                                                 |
|-----------------------------|-----------|---------------------------------------------------------------------------|
| `session_secret`            | critical, scope `image` | `ok` when the admin session HMAC key is initialised; `fail` triggers `503` because signed admin cookies cannot be issued without it. |
| `config_snapshot_validator` | critical, scope `image` | `ok` when `validateConfigSnapshot` accepts the empty baseline (its identity contract); `fail` triggers `503` because the cluster control-plane apply path is unsafe. |
| `shutdown`                  | critical, scope `image` | Absent on a serving node. Present as `fail` (detail `shutting down`) from the moment the process accepts SIGINT/SIGTERM: the proxy port keeps answering until the listener closes later in the shutdown sequence, and `/ready` must not answer 200 for a process that is on its way out. |
| `startup`                   | critical, scope `image` | Absent for an unmanaged process. `fail` (`starting: <phase>`) until the lifecycle reaches its ready phase (ADR-0065); before that the process is live (`/health` answers) and `/ready` answers `503`, whatever listener is already bound. |
| `clamav`                    | critical, scope `environment` | When ClamAV is configured, `fail` if the daemon is unreachable, including before the first observation (fail-closed, CHAOS-116). The detail is a fixed string pointing at Security Scanning status in the admin UI — the AV daemon's address/port is not disclosed on this unauthenticated row. The only `environment`-scoped critical row: clamd is a separate container, so the agent will not change the proxy image over it (CHAOS-132). |
| `ca`                        | degraded  | Absent if no CA is configured (the proxy still works as a plain forward proxy). Otherwise `ok`, or `fail` for either of two distinct causes: the configured bundle failed to load/persist, or a loaded CA is outside its own validity window (expired/not-yet-valid) and can no longer sign a leaf any client accepts. Both `fail` details are fixed, cause-free strings by design (`/ready` is unauthenticated on the proxy port) — see the server log or the `ca_load_failed` alert for the real cause. **Not** `/api/diagnostics`: its `root_ca` check inspects `certMgr.Ready()`/`Usable()`, the rotation persist state and whether the bundle on disk stores the key unencrypted (a `warn`), not the startup load result, so a load failure that still leaves an in-memory CA ready (e.g. generation succeeded but the persist write failed) can report `ok` there while `/ready` correctly shows `ca: fail`. |
| `cluster_ca`                | degraded  | Present when a cluster CA is loaded; `fail` when it is not usable. A rotation that is failing stays `ok`. |
| `state_file_<kind>`         | degraded  | One row per detected state-file corruption (e.g. `state_file_admin_settings`, `state_file_ui_users`, `state_file_cluster`); present when that store's file failed to parse at load and the node fell back to an empty store. The corrupt file is normally quarantined aside (renamed to `<path>.corrupt.<ts>`); if the rename itself also fails, the row still appears but the corrupt file is left in place, exposed to being overwritten by the next save. Absent when nothing is corrupt. |
| `cp_poll` *(DP nodes only)* | degraded  | `ok` unless this data-plane node's poll to its control plane has been failing past a grace window, in which case `fail` — the node keeps serving its last-known-good config. Absent on CP/standalone nodes. |
| `node_cert` *(DP nodes only)* | degraded | `ok` unless this data-plane node's mTLS certificate renewal is failing, in which case `fail` with a fixed detail. Absent on CP/standalone nodes. |
| `socks5`                    | degraded  | Present when SOCKS5 is configured; `fail` while its listener is unbound, down, failing or degraded (CHAOS-54/-66). |
| `admin_ui`                  | degraded  | Present when the admin UI listener is configured and not stopped; `fail` while it is unavailable or rebinding (CHAOS-57). |
| `cp_grpc` *(CP nodes only)* | degraded  | `fail` while the control plane's gRPC listener for other nodes is unavailable or rebinding (CHAOS-71). |
| `scan_svc`                  | degraded  | Present when a scan sidecar is configured; `fail` while its listener is flapping, unavailable or rebinding (CHAOS-113). |
| `mcp_gateway`               | degraded  | Present when MCP is configured; `fail` when it is invalid, degraded or stopped (draining and starting are `ok` with a detail; RISK-027). |
| `saas_feed`                 | degraded  | `ok` while serving a fresh feed, the embedded baseline, or while syncing/recovering; `fail` when serving a stale/degraded last-known-good, or when a managed node has lost authority / hit a corruption state — the embedded baseline still serves either way. |
| `policy_loaded`             | advisory  | `ok` when at least one policy rule has been recorded; `fail` when the ruleset is empty (default-deny is still in effect — fresh installs are expected to start here). |
| `geoip`                     | advisory  | Present and `ok` when GeoIP is enabled.                                    |
| `yara`                      | advisory  | Present and `ok` when YARA is enabled.                                     |
| `frontend_v2`               | advisory  | Present while the experimental preview UI is enabled; `fail` when its bundle is invalid. |

Why critical is not wider: every degraded row reports the node's environment
(a CA that expired, a control plane that does not answer, a feed origin, a
port another process holds, a quarantined state file), not whether the image
works. Making one of them fail maintenance would make every data-plane upgrade
fail during a control-plane outage, and runtime recovery roll back an image
that is not at fault.

##### Fault scope (CHAOS-132)

The same reasoning applies to one **critical** row, so each critical row also
says where its fault lives. `session_secret`, `config_snapshot_validator`,
`shutdown` and `startup` are `image` — the image, or state only it writes.
`clamav` is `environment`: the daemon is a separate container reached over TCP
(`-clamav-addr tcp:clamav:3310`), with its own restart policy, its own OOM and
a ~250 MB signature load, none of which the proxy image can cause or cure.

The scope changes **nothing** about a verdict:

* `/ready` still answers `503` whenever a critical row fails, so a node that
  cannot reach ClamAV is still held out of rotation and never serves unscanned
  traffic;
* every maintenance **gate** an operator asked for — upgrade, image rollback,
  restore and data-rollback health check — still refuses to pass a failing
  critical row, whatever its scope. A refusal with a clear reason is the right
  answer to "we could not verify this".

It is read only where **no operator is in the loop**: the runtime recovery's
trigger and the startup reconcile's resumed gate, both of which replace the
running image by themselves. Those two now need an answer that implicates the
image. Anything the agent cannot attribute entirely to the environment — a
transport failure, a body that is not the readiness JSON, a critical row with
no `scope` (a proxy image older than this), an unknown scope, or any
`image`-scoped failing critical row — behaves exactly as it did before scopes
existed.

#### How each consumer uses readiness

| Consumer | Probes | Passes when | Degraded rows | Advisory rows |
|---|---|---|---|---|
| Load balancer / Kubernetes readinessProbe | `/ready` (or `/ready?strict=1` by choice) | `200` | serve (`200`); strict: `503` | serve |
| Docker `HEALTHCHECK` and compose `healthcheck:` | `/health` | process alive | n/a: liveness only, never readiness | n/a |
| Maintenance agent: upgrade health gate, image rollback gate, restore and data-rollback health check | `/ready`, polled up to 30 s | `2xx` and no critical row `fail` in the body | the operation completes; the warning (`WARNING degraded: <rows>`) is in the stage output, the operation log and the result's health summary | listed, no warning |
| Maintenance agent: startup reconcile (converge) and resumed gates | `/ready` | as above | the record completes; the warning (`readiness degraded: <rows>`) is in that record's `warnings`, in the `reconcile.startup` operation's result and in `GET /v1/status` `reconcile.records`, and in the agent log | listed, no warning |
| Maintenance agent: runtime health observer and runtime recovery (AGT-010) | `/ready` | as above; a sample that does not pass is `not_ready`, or `not_ready_environment` when every failing critical row is `environment`-scoped | the sample is ready: a degraded row never counts toward recovery | ignored |

A `2xx` whose body nevertheless lists a failing critical row does not pass any
maintenance gate. A proxy image older than the classes sends rows without a
`class`; the agent then treats a failing row in a `200` as a warning.

**Where fault scope changes the outcome.** Only the two paths that change an
image with nobody asking:

* **Runtime recovery** (`runtime_recovery = restore_last_gated`, off by
  default) acts after 3 consecutive `not_ready` samples. A sample recorded
  `not_ready_environment` is still `unhealthy` — the state, the log line and
  `GET /v1/status` are unchanged — but it counts toward no streak and breaks
  one. A ClamAV outage therefore no longer puts back the previous proxy image,
  which could not have started the daemon anyway.
* **A resumed gate** (`resume_interrupted_gate`, on by default under
  converge) arms a rollback durably when it fails. On that same answer it now
  arms nothing, calls no Docker and keeps the record, reporting
  `recovery_required` / `resumed_gate_environment_not_ready`. The target is
  **not** adopted: the gate did not pass, and an operator still has to gate it
  once the dependency is back. This matters most after a host reboot, because
  Docker's restart policy does not honour the compose file's
  `depends_on: clamav: condition: service_healthy` — only `compose up` does —
  so the proxy answers while clamd is still loading the signatures the compose
  healthcheck allows `start_period: 300s` for, against a probe budget of 30 s.

#### Opt-in strict verdict: `/ready?strict=1`

By default, **degraded** and **advisory** rows never flip the top-level
`status` to `not_ready` / `503` — only **critical** rows do. This is a deliberate
availability choice: a fleet-wide condition like an expired root CA
(every node provisioned from the same bundle) or a control-plane outage
would otherwise eject every affected node from the load balancer at once,
taking down plain HTTP and bypassed HTTPS traffic that still works fine.

Pass `?strict=1` (or `?strict=true`) to `/ready` to opt into a stricter
verdict: **any** failing row, of any class, flips the response to `503`. Use this on a probe URL only if you specifically want the load
balancer to eject nodes with a degraded-but-still-serving subsystem (e.g.
expired inspection CA, DP running on stale config) rather than just the
hard-down conditions the default verdict gates on.

### Readiness vs Diagnostics — when to look at which

There is occasional confusion between the two surfaces. Quick rule of
thumb:

* **Use `/ready`** for "should the load balancer / k8s service send
  traffic to this pod?". It is anonymous, narrow, stable, and gates on
  hard-fail conditions only. Polled by infrastructure on a tight loop.
* **Use `/api/diagnostics`** for "is my deployment correctly configured
  and hardened?". It is admin-gated, broad, includes warnings (e.g.
  `cluster-insecure`, unauth mode, validation hints), and is intended
  for human operators or audit dashboards. A `warn` here does NOT make
  `/ready` go red.

A subsystem may legitimately appear in both with different meanings —
for example, `policy_loaded` is **informational** in `/ready`
(default-deny is a valid posture) but appears as a `warn` row in
`/api/diagnostics` because operators usually want to be reminded.

### `/api/diagnostics` — operator contract

* Served on the **admin UI port** (default `:9090`), `viewer` role
  required (or higher), under the same auth middleware as the rest of
  `/api/`.
* Returns the **aggregated operator contract**: every subsystem the
  operator is responsible for, each as a `code / status / message /
  operator_action` row, with a top-level rolled-up verdict
  (`ok` / `warn` / `fail`).
* **Read-only and safe to poll.** Reading it never writes to disk and never
  changes configuration or runtime state. It is not free of I/O, and each
  access below is bounded:
  * *Config versions.* Every read lists the config-versions directory and
    parses the latest `v{N}.json` (rows `config_versions_present`,
    `config_versions_readable`, `config_rollback_validation`). The full-history
    scan behind `config_versions_integrity` is cached and is not repeated on
    every read.
  * *Key-at-rest backups.* `plaintext_key_backup` checks whether the plaintext
    backup files exist (`stat` only); it never opens them.
  * *Admin roster.* When `-ui-users-file` is configured, the roster row uses a
    shared, cached, read-only probe of that file with a bounded wait.
  * *ClamAV.* When antivirus scanning is configured, the `clamav_scan` check
    reads the same cached daemon status as `/health` and `/ready`. The status
    is fresh for 30 seconds. A read that finds it older starts at most one
    shared ping of the daemon, however many callers are waiting, and waits up
    to 750 ms for the result before answering from the previous observation.
    Polling Diagnostics therefore produces at most one ClamAV ping per
    30 seconds.
  * *Remote scan service.* Only when body scanning is delegated
    (`-scan-svc-url`), the `remote_scan_service` check reads a cached health
    observation of the scan service. The observation is fresh for 30 seconds.
    A read that finds it older starts at most one shared `GET /health` to the
    service, however many callers are waiting, and waits up to 750 ms for the
    result before answering from the previous observation.
* Visible in the GUI under **Infrastructure → Diagnostics**.
* **`clamav_scan`.** `warn` row, present only while ClamAV is configured and
  the last status observation is *unreachable*. In that state content is
  forwarded **without an antivirus verdict** (fail-open); YARA rules and threat
  feeds still apply. The same condition is a gating `fail` on the `/ready`
  `clamav` row, so `/ready` returns `503` at the same time. The row is
  absent when ClamAV is not configured, when the daemon answers, before the
  first status observation has landed, and when body scanning is delegated to
  the remote scan service (`-scan-svc-url`). In that mode there is no local
  daemon to report, and the `remote_scan_service` row below reports the scan
  service instead. The message is fixed text and never names the daemon
  address or the probe error; the Security Scanning panel shows both. The row
  clears within about 30 seconds of the daemon answering, with no restart. See
  [scan capacity and timeouts](operator/scan-capacity-and-timeouts.md) for the
  fail-open posture and triage.
* **`remote_scan_service`.** Present only while body scanning is delegated to
  a remote scan service (`-scan-svc-url`). A node in that mode has no scan
  engine of its own, so this row is the one that says whether anything is
  scanning. `/health` and `/ready` do not cover it: they report ClamAV as not
  configured on such a node and stay green when the scan service is down.
  * `ok`: the service answered its last health check.
  * `warn`, "not answering": the service refused the connection, returned an
    error or could not be reached. The row carries a short reason (for example
    `connect_failed` or `http_503`) and never the service address. In this
    state content is forwarded **without any malware or content scan**
    (fail-open). When the reason is `timeout`, the row says instead that
    content needing a scan is blocked when its scan runs out of time
    (fail-closed). Both behaviours are the existing ones; the row reports
    them and changes neither.
  * `warn`, "has not answered a health check yet": no check has finished since
    the node started or the service address changed. Reload after a few
    seconds.

  The message also counts, since the node started, bodies forwarded without
  scanning and scans blocked for running out of time or capacity. A recovered
  service does not erase those counts. The row clears within about 30 seconds
  of the service answering, with no restart.
* **`scan_engines`.** Always present on a node that scans in its own process
  (absent when scanning is delegated; see `remote_scan_service`). It answers
  "can any body scan engine give a verdict right now" and lists each engine's
  state: `clamav`, `yara` and `dpi` (content patterns), each one of `ready`,
  `off` (not configured), `disabled` (switched off by an administrator),
  `no_rules`, `unreachable` or `starting`.
  * `ok`: at least one engine is ready and none is in a broken state.
  * `warn`, "YARA has a rules directory but no rules are loaded": the rules
    directory is missing, empty, or every rule file failed to load, so YARA
    checks nothing. `/ready` shows no `yara` row in this state and
    `yara_engine_posture` still reads `ok`, because that row describes the
    timeout and saturation policy, not the rule count. Add `*.yar` or `*.yara`
    files, or create rules under Content & Scanning, then reload the rules.
  * `warn`, "No body scan engine is active": no ClamAV, no loaded YARA rules
    and no content patterns. Downloads and uploads are not checked for malware
    or content patterns; threat feeds and policy rules still apply. Running
    this way is supported, which is why this is `warn` and not `fail`, but the
    row stays so the node does not look protected. A node deliberately run
    without engines therefore reports a `warn` verdict on Diagnostics.
  * `warn`, "ClamAV antivirus is not answering": the same condition as
    `clamav_scan`, repeated here so one row shows the whole engine set.

  A node with ClamAV and no YARA rules directory is `ok`: YARA was never
  configured, so it is `off`, not `no_rules`. The same summary is the
  `engines_ready` object of `GET /api/security-scan/status` (`state`,
  `summary`, `engines`), and the dashboard's **Engines** tile shows it: green
  only when `state` is `ok`.
* **`pac_profile_degraded`.** `warn` row, present only while at least one
  PAC profile (including `default`) was last served with compile warnings
  (dropped rule, unresolvable pool reference, secure-mode conflict). It names
  the profile IDs and stable issue codes, never the warning text. It reads the
  in-memory state behind the PAC File page's degraded badge and clears when the
  profile next serves cleanly (not on elapsed time, not on edit).
* **`state_file_outside_backup`.** `warn` row, present only while one of
  these settings points at a file other than its archived name in the data
  directory: `proxy.ssl_bypass_file` (`ssl_bypass.json`), `proxy.dpi_file`
  (`dpi_patterns.json`), `proxy.policy_file` / `-policy` (`policy.json`),
  `proxy.fileprofiles_file` / `-fileprofiles-file` (`fileprofiles.json`),
  `proxy.blocklist` / `-blocklist` (`blocklist.txt`),
  `proxy.url_categories_file` (`categories.json`), `cluster.state_db` /
  `-cluster-db` (`cluster.json`), `proxy.idp_profiles_file` /
  `-idp-profiles-file` (`idp_profiles.json`), `-ui-users-file`
  (`ui_users.json`) or `proxy.ca_path` / `-ca-path` (`ca.bundle`). These are
  the backup artifacts whose path is configurable; every other artifact has
  a fixed name in the data directory. `--backup` archives only those fixed
  names and a restore writes nowhere else, so such a store comes back empty
  or at its defaults after a restore although every edit was accepted. The
  row names the setting and the file's base name, never the directory. The
  `-ui-users-file` entry is admin-roster posture and is shown to
  administrators only: below admin the row omits it, and the row is absent
  when that is its only entry. To clear it, stop the process, move the file to its archived name in the data
  directory together with its sidecars (the policy's `<file>.meta`; the
  blocklist's `<file>.mode`, `<file>.manual`, `<file>.exceptions` and
  `<file>.sources`; for cluster state, `cluster-ca.crt`, `cluster-ca.key`,
  `cluster-ca.kek`, `provenance-keyring.json` and, on an HA node,
  `ha_config.json` and `ha_promise.json` from the same directory), point the setting there and
  start it again. Report-only: it refuses no configuration. An upgraded
  node whose cluster state is still in the working directory (kept in place
  at startup, never moved) is named here until those files are moved.
* **`pac_legacy_config_newer`.** `warn` row, present only when startup found a
  legacy `pac_config.json` newer than the active PAC store (the signature of
  edits made by a downgraded build, which the current build ignores). It
  replaces a log-only warning; the message names no paths (the startup log
  has them). It is a boot-time fact and clears at the next restart after the
  files are reconciled.
* **`pac_exceptions_load_failed`.** `warn` row, present only when startup could
  not load the PAC DIRECT-exception governance store (`pac_exceptions.json`
  unreadable, or corrupt and quarantined to `pac_exceptions.json.corrupt`). The
  store then starts empty, so DIRECT-capable profiles read `ungoverned`. It
  replaces a log-only warning and names no paths or record contents; the served
  PAC is unaffected. It is a boot-time fact and clears at the next start that
  loads the store cleanly.
* **`data_epoch_unreadable` / `data_epoch_newer`.** `warn` rows, present only
  when startup could not read the data epoch marker (`.data-epoch`), or read
  one written by a newer build than this one reads. An unreadable marker makes
  the maintenance agent's runtime recovery treat the data as of unknown
  compatibility, so it will not restore an earlier image onto it; newer data
  means the node runs a downgraded image. They replace log-only warnings, name
  no paths (the startup log has the read error) and clear at the next start.
* **What `storage_path` does and does not check.** The `storage_path`
  row reports the result of a **one-shot writability probe** that runs
  once at startup against the configured data directory. The probe
  creates a small temp file, writes a few bytes, then deletes it; the
  outcome is cached for the lifetime of the process. For this row the
  handler reads only the cache — the row does no disk I/O at request
  time, and the probe is **not** retried. This means:
  * `ok` — the directory was writable at startup.
  * `fail` — the directory was not writable at startup; persistence is
    broken until you fix permissions / mount and restart.
  * `warn` — no data directory is configured, or the startup probe did
    not run (e.g. embedded test harness path).

  Because the probe is one-shot, this row will **not** notice a mount
  that goes away after startup. Continuous filesystem monitoring (`df`,
  inotify, your platform's volume health signals) still belongs in
  host-level checks.

  → `/ready` answers "should the load balancer send me traffic?".
  `/api/diagnostics` answers "is my deployment correctly configured and
  hardened?". An operator-visible warning is not a readiness failure.
* **`config_store_durability`.** `warn` row, present only while at least
  one configuration store file's latest save did not land. `storage_path`
  reports the data volume as a whole and returns to `warn` (recovered) as
  soon as any later write succeeds — usually the config version the same
  change records — so it cannot tell you that, say, the blocklist file never
  received the change you made. This row can: it names (base names only)
  each store file whose last write failed, and keeps naming it until a later
  save of that SAME file succeeds. Files whose content was written but whose
  directory sync failed are listed separately: a normal restart loads them,
  a crash right now might not. Tracked files are the stores the cluster
  snapshot carries plus `admin_settings.json` and `cluster.json`, registered
  at startup; audit, log, support and config-version files are not tracked
  here (they stay on `storage_path`). What to do: fix the volume, then save
  the affected settings again; the row clears file by file. A store that
  refuses a change it cannot save (policy rules, PAC, IdP profiles) is also
  listed after such a refusal, although nothing was applied — save it once
  more to clear it. After a configuration rollback it also lists
  `admin_settings.json`: the rollback restores the default action, IP
  filter and rate-limit settings to the running configuration without
  saving them (CHAOS-46), so a restart would bring back their pre-rollback
  values. Nothing failed; save any admin setting to clear it. It also lists
  each store file that exists but could not be loaded at startup
  (unreadable, unparsable, or with records dropped as invalid, and not
  moved aside): the node runs with defaults or partial content for that
  store while the file keeps its older content. The startup log names the
  cause. Fix the file and restart to keep that content; saving the setting
  instead replaces the file with what the node enforces now, and the older
  content is lost. It also lists the blocklist files, the threat feed
  database and the policy, category group, decryption profile, URL category,
  category override, SSL bypass, DPI, session secret and `cluster.json` files
  while a change made in memory has not been written yet (no since-time:
  nothing has failed). Node heartbeats, status and GeoIP labels in
  `cluster.json`, and session keys that are memory-only by design
  (environment override, a data plane's received key), never list a file. That is normally a save
  still in progress and clears when it lands; a file that stays listed had
  its save fail or never run, so save that setting again. A rejected or
  unsaved admin change that the store rolled back is not listed: memory is
  the file again. Two cases stay listed until the next save of that
  setting: decryption profiles loaded at startup with IDs to assign and an
  entry skipped (the store withholds the save so the skipped entry is not
  erased), and policy rules a failed save rolled back. The row never
  changes `/ready`. A failed or unsynced file adds nothing to the
  diagnostics verdict, because `storage_path` is already warning; a
  rollback's `admin_settings.json` entry can be what holds the verdict at
  `warn`.
* **`config_restart_trust`.** `warn` row, Control Plane only, present when
  the commit record this process started with does not show the last
  configuration it committed as durable. Every config commit now records,
  in the same write as the config-version floor (`cp_config_version.json`),
  whether every tracked configuration store file's latest save had landed
  (`stores_durable`) and the last version for which that held
  (`durable_through`). At startup the record is read back. The reason names
  the cause: not every store file held the running configuration when that
  version was committed (with the last durable version), the record
  predates this tracking (written by an older build), or the record is
  corrupt or unreadable. A commit is not durable when a store save had
  failed, when an admin settings save had not finished (a publish waits up
  to 2 seconds for the saves requested before it), while a store file that
  could not be loaded at startup has not yet been saved, or after a rollback,
  whose default action, IP filter and rate-limit settings are not saved
  until the next admin settings save (`config_store_durability` lists
  `admin_settings.json` until then). What to do: check
  that the configuration this node enforces is what you expect, and save
  again anything missing or stale. The next commit made while every store
  save succeeds is recorded as durable, and the row clears at the next
  restart after it. No row appears on a first activation (no record yet) or
  when the record is durable. The row never changes `/ready`, and nothing
  is refused because of it. Like any `warn` row it holds the diagnostics
  verdict at `warn` while present, which is until that restart, even if
  every save since startup succeeded: it describes the configuration this
  process started with.
* **Configuration durability on `/healthz` and `GET /api/cluster/ha`.** For
  a load balancer or fleet monitor that does not read diagnostics, both
  carry the two facts the rows above rest on. `config_stores_durable`
  (boolean, present once the store files are registered at startup) says
  whether a configuration commit made now would be recorded durable: false
  for as long as `config_store_durability` lists a file, an admin settings
  save is outstanding, or a blocklist or threat feed change has not been
  written yet. `config_restart_trust` (`verified`, `unverified` or
  `no_record`, Control Plane only) is the verdict of the
  `config_restart_trust` row. `/healthz` is unauthenticated, so it carries
  these states only; the viewer-gated `GET /api/cluster/ha` adds
  `config_restart_trust_reason` and `config_restart_durable_through` (the
  last version the startup record shows as durable). Neither field changes
  the HTTP status or `status`: a node whose configuration is not durable
  keeps serving and stays in the load balancer. Alert on
  `config_stores_durable: false` lasting more than a few seconds, or on
  `config_restart_trust: unverified`, and read the diagnostics rows for the
  files and the remedy.
* **Data-plane durability on `GET /api/cluster/convergence`.** Each data
  plane reports in its heartbeat, and the Control Plane shows per node:
  `last_good_version`, the snapshot version in the node's last-known-good
  file, which is what a restart re-applies; and `stores_durable`, whether
  the node's store files are registered and their last writes all landed.
  `durability_reported` is false for a build that predates these fields;
  read the other two as unknown, not as zero or false. A node whose
  `last_good_version` stays below its `config_version` enforces a version
  it would not restart on: check that node's `dp_last_known_good_config`
  and `config_store_durability` diagnostics rows. Neither field changes
  `converged`, which still means "applied the Control Plane's version". The
  Cluster panel's Config Sync Convergence table shows the same reading in
  its Restart column (hover for the diagnostics row to check).
* **HA standby bundle (`ha_standby_config_snapshot.json`).** A standby
  writes the leader bundle it applied to this file in `dataDir` (0600; it
  carries the IdP secrets, like the data plane's last-known-good file). The
  session signing key is left out: `.session_secret` is its only file, so a
  replay never rolls back a rotation, and a node with
  `CULVERT_SESSION_SECRET` set still keeps the key off disk. It rewrites the file only when the leader's
  version, epoch or term changes. At standby boot it replays the file
  before it starts syncing, so a restarted standby enforces the cluster's
  configuration instead of its own boot settings. A replay never counts as
  a sync: automatic promotion still needs a fresh one, and a manual
  promotion before the first sync is warned as promoted on "bundle vN …
  replayed from disk". The file is not replayed when it is at or below the
  node's own committed version (an ex-leader rejoining as standby), when it
  is corrupt, or when its format stamp is one this build does not read.
  `GET /api/cluster/ha` reports `standby_bundle_replay` (and
  `standby_bundle_replay_reason`), `standby_bundle_version` and
  `standby_bundle_durable`. A failed write does not fail the sync; while
  `standby_bundle_durable` is false a restart replays the older
  `standby_bundle_version`. The file is not in configuration backups.
* **Promotion handover (`admin_settings.json`).** A standby being promoted
  (automatically, manually or by a planned handoff) saves its
  `admin_settings.json` once, after it wins the lease and before the Control
  Plane activates and publishes. The configuration it adopted from the old
  leader (default action, IP filter, rate limit, rewrite rules, base URL,
  OTLP and the other admin settings) thereby becomes its own, so a restart as
  leader keeps enforcing and publishing it. The settings the leader's
  snapshot carries whole (IP filter, rate limit, OTLP endpoint, base URL and
  forwarded-header trust) are saved with their `*_saved` marker (ADR-0066
  RC3), so an off, 0 or empty value adopted from the leader also survives
  that restart instead of the node's own `config.yaml` value coming back.
  The UI SANs, the connection-limit enablement, the admin-UI allow-list, the
  metrics token and the trusted-proxy CIDRs are node-local, are not in the
  leader's snapshot and keep their own markers. Syncing or replaying a bundle
  never writes the file. An admin save on the standby itself (any node-local
  admin change) does write it, but it does not add the adopted settings'
  markers: the standby only records them as pending, and only this promotion
  save stamps them, so a standby that is never promoted keeps following its
  own `config.yaml` for those settings after a restart. A promotion waits
  for a bundle apply already in progress, so it never saves half a bundle,
  and once it begins the standby applies no further bundle. A failed save never
  refuses the promotion. It is logged, `admin_settings.json` stays on the
  configuration durability ledger, and `config_stores_durable` is false (leader
  commits are recorded not durable) until a later admin-settings save lands.

---

## 2. Interpreting `warn` vs `fail`

| Status | Meaning                                                                                       | Operator response                                |
|--------|-----------------------------------------------------------------------------------------------|--------------------------------------------------|
| `ok`   | Subsystem is configured and healthy.                                                          | None.                                            |
| `warn` | Subsystem is in a working but **risky or default-deny** state — by design, never blocked.     | Read `operator_action`; harden or accept risk.    |
| `fail` | Subsystem is broken or misconfigured in a way the operator must fix.                          | Act on `operator_action`; investigate logs.      |

Risky modes such as **explicitly-insecure cluster TLS** and **unauthenticated
proxy mode** always surface as `warn` — Culvert never silently removes
operator freedom, but it always makes the trade-off visible.

---

## 3. Startup checklist

Run these once when bringing up a new node, in order:

1. **Persistent storage.** Mount the data directory (default `/data`)
   on durable storage. The proxy expects to be able to write here for
   policy meta, audit log, request log, blocklist, cluster state, and
   config snapshots.
2. **CA passphrase.** If you are using SSL inspection, set
   `CULVERT_CA_PASSPHRASE` and pass `-ca-path /data/ca.bundle`. The
   first start will generate the root CA; back up `ca.bundle` immediately.
3. **Session HMAC.** For multi-node deployments set
   `CULVERT_SESSION_SECRET` (64 hex characters, ≥32 bytes) on every node
   so admin sessions are valid cluster-wide.
4. **Cluster TLS.** When enabling Control Plane mode, supply
   `-cp-grpc-cert/-cp-grpc-key/-cp-grpc-ca` (Data Plane nodes use
   `-dp-cert/-dp-key/-dp-ca`). Do **not** keep `--cluster-insecure` past
   development.
5. **Day-2 updates.** The legacy Docker self-update sidecar has been
   removed; there is no updater allowlist to configure. Upgrades flow
   through Release Management (the signed release catalog) and the
   host maintenance agent — see §8 below. `--updater-url-allowlist` /
   `update.url_allowlist` are inert, parse-only holdovers that do
   nothing; do not rely on them.
6. **External auth callback URL.** Before enabling production OIDC or
   SAML profiles, set `proxy.base_url` to the externally reachable UI URL
   (for example `https://proxy.example.com` or
   `https://proxy.example.com/culvert`). For SAML, this exact value is the
   SP Entity ID / Audience, and the ACS URL is
   `proxy.base_url + /auth/saml/callback`. **`base_url` is REQUIRED for
   SAML** — its SP metadata is built at startup with no HTTP request to
   derive a URL from, so leaving it unset falls back to
   `https://localhost:9090` regardless of `trust_forwarded_headers`. For
   OIDC, `base_url` takes priority over `trust_forwarded_headers` when
   set; `trust_forwarded_headers` affects the OIDC redirect URL only when
   `base_url` is unset, and never affects SAML at all.

   `trust_forwarded_headers` is a global, unscoped trust of
   `X-Forwarded-Host`/`X-Forwarded-Proto` from *any* direct peer (there is
   no CIDR allowlist for it, unlike `trusted_proxy_cidrs`, and it plays no
   role in admin-UI client-IP resolution — see RISK-019 in
   `docs/engineering/TECHNICAL-RISK-REGISTER.md`). It also governs the
   CP/DP bootstrap-script base URL — always, regardless of `base_url` —
   and the embedded gRPC enrollment address, *unless* `-cp-grpc-addr` /
   `cluster.grpc_addr` is itself set to an explicit, non-wildcard host, in
   which case that configured address is used verbatim and neither the
   request's `Host` header nor `X-Forwarded-Host` is consulted at all.

   Leaving `trust_forwarded_headers` disabled does **not** by itself make
   an unset `base_url` safe: every derivation above starts from the
   request's own `Host` header regardless of this setting, and any client
   that can reach Culvert directly can set that header to whatever it
   wants. Set `base_url` explicitly (mandatory for SAML, strongly
   recommended for OIDC) rather than relying on this flag for safety, and
   enable `trust_forwarded_headers` only when Culvert is not directly
   reachable by untrusted clients — e.g. always fronted by a proxy that
   overwrites these headers.
7. **First admin user.** Visit the UI, complete the setup wizard, and
   create the first admin account.
8. **Open the Diagnostics page** (Infrastructure → Diagnostics). Resolve
   any `fail` entries before exposing the proxy to clients. Decide
   consciously about each `warn`.
9. **SAML behind a load balancer.** If SAML IdPs are enabled in a clustered
   or load-balanced deployment, configure affinity for the browser SSO path,
   especially `/auth/saml/callback`. Culvert keeps SAML AuthnRequest state
   in memory for one-time replay protection, so the IdP response must return
   to the node that initiated the login.
10. **Data Plane CP outage behavior.** After the first successful CP poll,
    each DP writes `/data/dp_last_config_snapshot.json`. If the CP is later
    unreachable, the DP can restart and serve that last-known-good local
    policy/auth snapshot. Diagnostics reports this as
    `dp_last_known_good_config`: `warn` means the DP is serving cached config
    while CP polling is failing; `fail` means CP polling is failing and no
    local snapshot is available.

---

## 4. Backup and restore for `/data`

Culvert keeps **all** persistent state under the data directory. The
supported backup and restore path is the built-in `--backup` /
`--restore` CLI driven through the profile-gated `cli` service in
`docker-compose.yml`. See
**[`docs/operator/docker-compose-backup-restore.md`](operator/docker-compose-backup-restore.md)**
for the full operator surface: encrypted backup, restore dry-run,
restore commit (offline), leftover cleanup, passphrase handling, and
the runtime-vs-offline matrix.

### Manual `tar -C /data -czf …` is unsupported

Filesystem-level `tar` of `/data` is **not** a supported backup
mechanism and the resulting archives **cannot be restored** by Culvert.
Manual `tar` bypasses the Culvert backup format's guarantees:

- No `manifest.json` (sha256, size, mode, tier per artifact).
- No `schema_version` envelope; the restore validator only accepts
  archives produced by `--backup`.
- No checksum verification before swapping `/data`.
- No CA-bundle cross-validation (cluster CA fingerprint vs.
  `cluster.json` enrolled-DP set).
- No Tier-3 exclusion — manual `tar` includes logs, hashcache, hit
  counters, and other operational state that should not survive a
  restore.
- No atomic rename swap; no `/data.bak.<ts>-<pid>` rollback dir.
- No restore dry-run, no DP re-enrollment guard, no TOTP counter
  rollback guard.
- No `--encrypt` integration — operator has to bring their own
  encryption.

Use the `cli` service for everything backup-related. The operator doc
linked above is the only supported reference.

### What's inside `/data`

* `ca.bundle` — encrypted root CA (passphrase required to use)
* `policy.json[.meta]` — policy ruleset and version
* `blocklist.txt`, `category_groups.json`, `cdr_policies.json` — content
  controls. `categories.json` (Layer-1 URL categories) lives at
  `<dataDir>/categories.json` unless `proxy.url_categories_file` names
  another file; `--backup` archives only that data-dir path. Earlier
  releases defaulted to a path relative to the working directory (`/app`
  in the shipped image), which a container recreate discarded. At startup
  a missing `<dataDir>/categories.json` is copied once from a legacy
  `categories.json` in the working directory (the legacy file is left in
  place). An upgrade from such a release runs in a NEW container, where the
  old `/app` copy no longer exists, so copy the live store across **before**
  upgrading
  (`docker compose exec proxy cp /app/categories.json /data/categories.json`);
  otherwise `/data/categories.json` is seeded with the built-in defaults.
  The same holds for every other store: `--backup` archives fixed names in
  the data directory only, so `ssl_bypass_file` must be
  `/data/ssl_bypass.json` and `dpi_file` `/data/dpi_patterns.json` (or left
  unset on a deployment without `-config`, which uses exactly those names).
  `config.example.yaml` ships these values, and the
  `state_file_outside_backup` diagnostics row names each configurable store
  kept elsewhere (§1 lists them). **Before adopting the new example on a
  deployment that used the old one**, stop the process and move
  `/data/ssl-bypass.json` to `/data/ssl_bypass.json` and
  `/data/content-scan.json` to `/data/dpi_patterns.json`, or the node starts
  with an empty SSL-bypass list (bypassed hosts are intercepted) and no DPI
  patterns.
* `cluster.json`, `cluster-ca.crt/key` — cluster identity
* `provenance-keyring.json` — the keys this control plane will tag its
  configuration commits with (ADR-0064 part D), beside `cluster-ca.key` and
  stored like it (encrypted under the same KEK when
  `CULVERT_CLUSTER_CA_ENCRYPT` is set). Generated at the first control-plane
  activation that finds none; archived by `--backup` and restored with the
  trust root. An unreadable or undecryptable file is never replaced: on an
  HA-configured node the node does not become a control plane until it is
  fixed or restored (deleting it generates a new ring, which makes tags
  issued under the old one unverifiable). When moving a legacy cluster CA
  directory, move this file with the `cluster-ca.*` files. Restoring an
  archive taken before the keyring existed keeps the live one. An HA standby
  adds the leader's keys to its own keyring at every sync (sealed in transit
  with the HA token). If its own keyring is unreadable it is never
  overwritten: the standby keeps syncing policy and revocations, logs
  `the leader's provenance keyring was not merged`, and cannot be promoted
  until the KEK is fixed or the file restored.
* `config_versions/v{N}.json` — automatic config snapshots (50 kept)
* `ha_ancestry.json` — which configuration versions this node's
  configuration descends from (ADR-0064 part D): on a Control Plane, those
  each activation of this node issued; on an HA standby, the leader's record
  as of the last bundle it applied durably (resyncing, trusting nothing,
  while an apply is in flight or the leader runs an older build). Not archived by
  `--backup`, like the version floor `cp_config_version.json`: a restored
  copy would claim history this node no longer holds. A corrupt or unreadable
  file is replaced at the next activation by one that trusts nothing
  below the version floor. On an HA-configured node a write failure refuses
  the commit (and the activation), so fix the storage, not the file.
* `ui_users.json` — admin accounts (bcrypt hashes)
* `audit.jsonl`, `requests.jsonl` — audit and request logs
* `.culvert-writer.lock` — the single-writer lock (zero bytes; see below).
  Not archived by `--backup` and nothing to restore: the lock lives in the
  `flock` the running process holds, not in the file

The config-version snapshots under `config_versions/` are an in-place
rollback mechanism — separate from your full backup, but useful for
quick "undo" of an admin change.

### One process per `/data` — "another Culvert process is already using this data directory"

`/data` has exactly one writer. Culvert takes an advisory `flock` on
`<dataDir>/.culvert-writer.lock` during startup and **refuses to boot** when a
live process already holds it:

```
FATAL: another Culvert process is already using this data directory
(/data/.culvert-writer.lock). Run one Culvert process per data directory: ...
```

This is working as intended, and the fix is to have one process:

1. **Find the other process.** `docker ps` / `kubectl get pods` for a container
   you forgot, `ps aux | grep culvert` for a manual run started during
   troubleshooting. A rolling update that briefly runs the old and new pods
   against one ReadWriteOnce volume will produce this until the old pod exits —
   the new one then starts on its own.
2. **Or give this process its own volume** with the startup-only
   `CULVERT_DATA_DIR` environment variable.

**Why it refuses rather than sharing.** Two processes on one `/data` are two
last-writer-wins racers over the admin roster, the policy, admin settings, the
hit counters, the cluster store and the `config_versions/` series — and they
write on the way *in* (hit counters are persisted during startup) and on the way
*out* (the cluster-store and policy-learning flushes run at shutdown), so
*stopping* an accidental second instance is itself a write of its stale state
over the live one. Every one of those files is replaced whole, so the result is
never a damaged file you could detect — it is an intact file containing the
other process's configuration. A second process also used to hold the
unauthenticated first-run setup window open, which is why this is a refusal and
not a warning (CHAOS-103).

**There is never a stale lock to clean up.** The kernel releases an `flock` when
its holder dies, so a `SIGKILL`, an OOM kill, a kernel panic and a power loss all
release it. If you see this message, a process really is running right now.
**Do not delete `.culvert-writer.lock`** — deleting it does not release
anything, and the next start simply re-creates it.

**When the lock cannot be established** — a read-only or permission-denied
volume, or a filesystem without `flock` support — Culvert still starts and logs

```
DataDir: single-writer lock not established on "…" (…); a second Culvert
process on this data directory would NOT be detected.
```

That is deliberate: a degraded volume must not become an unbootable gateway (see
`storage_path` below). In that state, enforcing one process per data directory is
on you.

**`CULVERT_ALLOW_MULTIPLE_WRITERS=1`** starts anyway when a live holder is
reported, for storage that reports lock state wrongly. It logs a warning every
boot and is an escape hatch, not a supported configuration — if you need it,
open an issue with your storage backend, because every risk above applies while
it is set.

### Recovering from a `storage_path = fail` on Diagnostics

The `storage_path` row goes red when the startup writability probe
could not create + delete a tiny temp file under the configured data
directory. Common causes and fixes:

1. **Volume not mounted.** In Docker / Kubernetes, confirm the volume
   is bound to `/data` (or the absolute path set in the startup-only
   `CULVERT_DATA_DIR` environment variable; there is no `--data-dir`
   flag). `docker inspect` or
   `kubectl describe pod` will show the mount source. Re-create the
   container with the volume attached.
2. **Wrong owner or mode.** The proxy process must own (or be able to
   write to) the data directory. Fix with
   `chown -R <proxy-uid>:<proxy-gid> /data && chmod 0750 /data`. In
   containers, the proxy runs as a non-root UID by default; the host
   directory must permit that UID to write.
3. **Read-only mount.** Some platforms mount volumes read-only by
   default (e.g. some serverless filesystems). Re-mount read-write or
   use a different volume type.
4. **Disk full / quota exceeded.** Check `df -h` on the host. The
   probe writes only a couple of bytes, but a full filesystem still
   refuses the create.
5. **SELinux / AppArmor denial.** Inspect `auditd` or `dmesg` for
   denials referencing the proxy binary; relabel the directory or
   adjust the policy as required.

After fixing, **restart the proxy**. The probe is one-shot at startup,
so the diagnostics row will not flip back to `ok` until the next
process start.

### Config versions vs `/data` backup vs export/import

Culvert has **three** distinct mechanisms that touch persistent
configuration. They solve different problems and the diagnostics page
covers each at the right granularity.

| Mechanism                | What it captures                                  | Where it lives                                | Use it when…                              |
|--------------------------|---------------------------------------------------|-----------------------------------------------|-------------------------------------------|
| **Config versions**      | Automatic numbered snapshots of mutable config (policy, blocklist, file-block, IP filter, rate limit, PAC, etc.) | `/data/config_versions/v{N}.json` (last 50)   | Undoing a single admin change in the GUI  |
| **Config export / import** | A point-in-time JSON bundle the operator triggers manually (`/api/config/export`, `/api/config/import`) | Wherever the operator saves it                | Migrating config between environments     |
| **Full `/data` backup**  | Everything — config versions, CA bundle, audit log, request log, cluster state, ui_users, etc. | Whatever your snapshot/tar tool produces       | Disaster recovery, migrations, machine moves |

A `/data` backup includes the `config_versions` directory, so a full
restore brings the version history back along with everything else.
Config export / import does **not** include the version history — only
the current effective config — so importing into a fresh node leaves
`config_versions` empty until the next admin change seeds a new v1.

The Diagnostics page surfaces three separate health signals for this
subsystem:

* **`config_versions_present`** — `ok` once at least one numbered
  version exists; `warn` on a fresh install or after a config-only
  restore that did not include the version directory. The remedy is
  benign: any admin-side config change seeds `v1.json` automatically.
* **`config_versions_readable`** — `ok` when the **latest** version
  file (selected strictly by numeric `v{N}`, not by file modified
  time) reads cleanly and conforms to the `{meta, config}` envelope
  Culvert writes. `fail` when the file is corrupt JSON or has a
  malformed envelope.
* **`config_rollback_validation`** — `ok` when the latest version
  passes `validateConfigBackup` pre-flight; `warn` when the validator
  flags issues (e.g. an invalid mode string in the snapshot) — the
  diagnostics row reports only the warning **count**, not the raw
  values, to avoid leaking config contents through the viewer-role
  endpoint; `fail` only when the file failed to parse.

### Recovering from corrupt or missing config versions

1. **Latest version is corrupt (`config_versions_readable = fail`).**
   The most recent admin action probably wrote a partial file (disk
   full at the time, or the proxy was killed mid-write). Earlier
   versions remain intact:
   * From the admin UI, **Settings → Config Versions** lists every
     version that parses, descending. Roll back to the highest one
     that succeeds.
   * If you prefer to delete the corrupt file by hand, remove the
     single bad `v{N}.json` from the host filesystem; the next admin
     change will write a fresh `v{N+1}.json`.
2. **Latest version has a malformed envelope.** Same remedy as
   corrupt — the file does not match Culvert's `{meta, config}`
   shape. Likely cause: the file was edited by hand or copied from
   an older release.
3. **Whole directory is missing or empty
   (`config_versions_present = warn`).** Either Culvert has not yet
   completed a config mutation since startup (benign — make any
   change and a `v1` will be created), or the directory was
   excluded from a `/data` restore. If you have a `/data` backup,
   restore the `config_versions` subtree alongside the rest of
   `/data`.
4. **Validation warnings (`config_rollback_validation = warn`).**
   The cached file parses, but rolling back to it would silently
   drop invalid rules or modes. Use the existing dry-run path to
   inspect specifics:

   ```
   POST /api/config/versions
   { "version": <N>, "dry_run": true }
   ```

   The response includes the verbatim `warnings` array and a `changes`
   diff so you can choose between rolling back to an earlier version
   or accepting the warnings.

The diagnostics handler is **read-only** with respect to
`/data/config_versions` — it never writes, deletes, or rewrites
version files. Cleaning up bad entries is always an explicit operator
action.

---

## 5. Upgrade checklist

For routine releases:

1. **Read release notes.** Look for breaking config or schema changes.
2. **Back up `/data`** (see §4).
3. **Take a config snapshot.** From the admin UI, Settings → Config
   Versions → "Save Snapshot" creates a labelled version you can roll
   back to without leaving Culvert.
4. **Update the binary or container.** Use the rolling-update orchestrator
   (Cluster → Updates → Cluster Rolling Update) for HA; for standalone,
   replace and restart.
5. **Watch `/ready`.** Each upgraded node should return `200` within
   the configured `start_period`. Do not advance the rollout if any
   node stays `503`.
6. **Open Diagnostics.** Confirm the verdict is at least `warn`-with-
   known-warnings; investigate any new `fail`.
7. **Roll back path:** revert the binary; if state is incompatible,
   restore `/data` from §4. The previous release is still installed in
   the rollback slot for one cycle.

---

## 6. CDR (Sluice) recovery

The `cdr` check on the Diagnostics page surfaces six states beyond
`disabled`:

* **`enabled-healthy`** — pool is connected, fail-mode and default
  profile are set.
* **`enabled-degraded`** — pool is connected but fail-mode or default
  profile is missing. Set them under CDR → Configuration; otherwise
  CDR cannot make safe decisions on unmatched files.
* **`enabled-broken`** — CDR is enabled but no Sluice instance is
  connected. Either enroll an instance under CDR → Instances or disable
  CDR until you can.
* **`enabled-dark`** — instances are enrolled but every one's circuit
  breaker is open, so none can scan a document. Documents are handled
  per `fail_mode` (refused with `cdr_unavailable` when closed, delivered
  unsanitized when open) until an instance recovers.
* **`enabled-reduced`** (WARN) — N of M instances have a tripped
  circuit breaker (open or half-open); the rest are still scanning, with
  reduced capacity and no redundancy margin. Open CDR → Instances to find
  the tripped instance and restore its reachability.
* **`enabled-recovering`** (WARN) — every instance's breaker has
  tripped and only recovery probes reach Sluice; documents beyond the
  probe budget are handled per `fail_mode`, as for `enabled-dark`.

If Sluice is enrolled but reporting unhealthy:

1. Verify the Sluice container is running and reachable from the proxy
   network.
2. Confirm the server fingerprint pinned in CDR config matches the
   Sluice instance certificate.
3. Check the proxy logs for `CDR:` lines — connection errors are logged
   verbatim (with sanitisation) to help diagnose TLS / DNS issues.
4. As a temporary measure, set CDR fail-mode to `fail-open` to keep
   traffic flowing while you fix the engine; remember to revert once
   resolved.

Under `fail-closed`, an unavailable engine is a refusal, not a bypass: while
no instance is available — every circuit breaker open, or none enrolled — each
document that reaches the unavailable-instance check is blocked with reason
`cdr_unavailable`, counted in `culvert_cdr_fail_closed_total`, and logged as
`CDR_BLOCKED`. That is the posture `fail-closed` asks for, and it is why step 4
exists.

Two documents do NOT reach that check, and `fail-closed` does not refuse them.
A file over the configured or profile size cap is skipped as
`SKIPPED_OVERSIZE` before the engine is consulted, and a file Sluice itself
rejects as `file_too_large` is passed with a log — both are deliberately not
fail-mode events (a file the engine cannot process at all is a different
condition from an engine that is not there). Size-capped content is governed by
the cap, not by fail-mode. A **disabled** CDR never blocks either, whatever
fail-mode is left in the config.

---

## 7. Cluster `cluster-insecure` warning

When a Control Plane is started with `--cluster-insecure`, the
Diagnostics page surfaces a permanent `warn` on `cluster_posture`. This
is intentional: the gRPC channel between Control Plane and Data Plane is
**not** encrypted in this mode, so policy updates and node tokens are
visible to anyone on the cluster network.

To harden:

1. Provision a cluster CA (Cluster → Cluster CA → Import, or let
   Culvert auto-generate).
2. Issue or supply server cert + key for the CP and each DP.
3. Restart with `-cp-grpc-cert / -cp-grpc-key / -cp-grpc-ca` on the
   Control Plane and `-dp-cert / -dp-key / -dp-ca` on each Data Plane,
   **without** `--cluster-insecure`.
4. Diagnostics should switch the `cluster_posture` row to `ok` with the
   message "cluster running with mTLS".

---

## 8. Day-2 updates

The legacy Docker self-update sidecar has been removed. Day-2 upgrades
now flow through **Release Management** (the signed release catalog) and
the **maintenance agent** on the host: the Control Plane dispatches an
upgrade to the agent's `/v1/upgrades/apply`, which pulls a repo-bound
pinned digest, retags it to `culvert/proxy:pinned`, and restarts via the
compose file. See `docs/operator/release-management-agent.md` and
`docs/operator/enterprise-release-catalog-plan.md`.

> The old `update.url_allowlist` / `-updater-url*` knobs are retained only
> as inert, parse-only settings so a legacy config file or launch command
> still starts; they no longer do anything.

---

## 9. Quick reference

| Task                         | Where                                                         |
|------------------------------|---------------------------------------------------------------|
| Liveness / readiness probes  | `:8080/health`, `:8080/ready`                                  |
| Operator contract (GUI)      | Admin UI → Infrastructure → Diagnostics                       |
| Operator contract (API)      | `GET :9090/api/diagnostics` (viewer role)                      |
| Backup                       | `cli` service (`--backup`, see §4 / `docker-compose-backup-restore.md`) |
| Config rollback              | Admin UI → Settings → Config Versions                         |
| Config-version health        | Diagnostics rows `config_versions_present` / `_readable` / `config_rollback_validation` |
| Cluster rolling update       | Admin UI → Updates → Cluster Rolling Update                   |
| Audit log                    | Admin UI → Audit Log, or `audit.jsonl` in `/data`             |
