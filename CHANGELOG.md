# Changelog

All notable changes to Culvert are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the API contract
version is `info.version` in `api/openapi/openapi.yaml` and follows
`docs/api/API-VERSIONING-POLICY.md`.

## [Unreleased]

### Security

- **A mistyped country in a rule is refused instead of silently never
  matching.** A destination country such as `UK` (the code is `GB`), `USA` or
  `Germany` was accepted and matched nothing, so a Block rule written that way
  blocked nothing. The policy, sign-in and CDR rule APIs and the config import
  now refuse it and name the code to use where there is one.
- **CDR rules get the same checks as policy rules.** A CDR rule with a source
  address, destination or category that can never match was accepted and never
  fired. It is now refused with the reason.
- **The OTLP collector's address no longer exposes its credential.** A collector
  URL can carry a token in its user, path or query. Saving it wrote the whole
  URL to the audit log, which viewers can read, and the process log printed it
  at every start and on every failed push. Both now show only the scheme and
  host. Entries written before this change keep the full URL: if yours carries
  a credential, replace the credential.
- **IP blocklists and source rules now apply to link-local IPv6 clients.** A
  client on the same network segment can connect from its link-local address,
  which the system reports with the interface name (`fe80::1%eth0`). That form
  matched no entry at all, not even `::/0`, so a blocklisted client was let in
  and a Drop, CDR or sign-in rule for its address was skipped. The interface
  name is now ignored for `fe80::/10` addresses. **This also applies to entries
  that allow**: an IP allowlist, an Allow rule or a sign-in exemption that
  covers link-local addresses, `::/0` included, now admits these clients. Check
  such entries before upgrading. A rule written with an interface name still
  matches only that interface. Rate-limit exemptions are unchanged.

### Added

- **The maintenance agent says by itself when a stuck upgrade needs an
  operator.** An interrupted or failed upgrade, rollback or restore was
  reported to the admin console only, which runs in the container the upgrade
  may have broken, and no alert fired with `reconcile_on_startup = "off"`. The
  agent now logs a warning every 5 minutes while an operator is needed, keeps
  `recovery_status.json` in its state directory, and answers
  `culvert-maint --recovery-status` on the host with the exit codes monitoring
  plugins use (0 clear, 1 pending, 2 recovery required, 3 unknown). The
  `maint_agent_recovery_required` alert and the Support panel use the same
  summary, in every mode. Reporting only: what the agent does to recover is
  unchanged.
- **An unreadable command line of the maintenance agent now exits 64.** It
  exited 2, which `--recovery-status` uses for "recovery required".
- **Diagnostics warns when the inspection CA's private key is stored
  unencrypted.** The `root_ca` row was `ok` for a CA bundle written without
  `CULVERT_CA_PASSPHRASE`; only a startup log line said so. It is now `warn`
  until the bundle is rewritten encrypted. Setting the passphrase alone does
  not rewrite it: upload the same certificate and key again if your own PKI
  issued the CA, otherwise force a Root CA rotation and redistribute the new
  certificate.
- **The MCP Gateway's credential check recognises more secrets.** Tool calls
  and results that carry `CULVERT_KEK=`, a `*_PASSPHRASE=` or `*_TOKEN=`
  assignment, or a `passphrase` or `kek` field are now blocked by the default
  profile, as `PASSWORD=` already was. Names such as `..._PASSPHRASE_FILE=`,
  `next_page_token` and `max_tokens` still pass.
- **Diagnostics names saved policy rules the rule editor would refuse today.**
  New rows warn while an active rule has a source IP that matches no client
  (`policy_inert_source`), a country code that does not exist
  (`policy_inert_country`), an SSL action other than Inspect or Bypass, so its
  HTTPS traffic is not decrypted (`policy_ssl_action_unrecognized`), or a
  schedule that cannot be read as written (`policy_schedule_invalid`). The rules
  keep loading and deciding as before.
- **Diagnostics names saved policy rules whose destination can never match.** A
  `policy_inert_destination` row warns while an active rule's destination is not
  a host pattern (for example `https://example.com` or `example.com:443`): such a
  rule has no effect, whatever its action.
- **Diagnostics warns before a SAML identity provider's signing certificate
  expires.** An assertion signed by a certificate past its expiry is rejected,
  so on that date every browser SSO sign-in through the provider, admin-console
  SSO included, starts failing. The date is in the IdP metadata from the day the
  provider is configured, but nothing reported it. Diagnostics now adds a
  `saml_idp_signing_cert` row per affected live provider: `warn` when its
  latest-expiring signing certificate is within 30 days, `fail` once all have
  expired, with the provider's name, the date and what to do. An older
  certificate published beside a newer one (an IdP mid-rotation) is not
  reported. Assertion validation is unchanged.
- **An enrollment of a CDR instance that did not finish can be settled from the
  console.** When the answer from Sluice is lost, or the issued credential
  cannot be saved, the node keeps a record of the operation, and Sluice may
  trust a credential the node does not hold. Settling that needed
  `POST /api/cdr/instances/enroll/recover` and a revoke by fingerprint, which
  the console did not offer; the failed enrollment only showed a passing
  message naming the API path. CDR → Instances now shows an "Enrollments that
  need attention" panel while such a record exists. An admin can ask Sluice
  what happened and reads the answer in plain words, and can revoke a
  credential that was issued but not stored. The panel is hidden when nothing
  is unsettled. It calls the existing endpoints; no API, enrollment or
  revocation behaviour changes.
- **Diagnostics and the dashboard say when nothing is scanning.** Three
  additions, none of which changes scanning, blocking, failure behaviour or
  `/health` and `/ready`. A node that sends content to a remote scan service
  (`-scan-svc-url`) gets a `remote_scan_service` row: `ok` while the service
  answers, `warn` while it does not, stating that content is then forwarded
  without any scan (or blocked, when scans run out of time) and how many
  bodies that has happened to since start. Before, such a node read healthy
  with its only scanner down. A node that scans locally gets a `scan_engines`
  row that warns when YARA has a rules directory but zero rules loaded, and
  when no scan engine is active at all; a node run without engines on purpose
  now shows a `warn` verdict on Diagnostics. `GET /api/security-scan/status`
  gains `engines_ready` (`state`, `summary`, per-engine `engines`); every
  existing key is unchanged. The legacy dashboard's Engines tile reads it and
  is green only when an engine can scan, instead of whenever the block
  counters loaded.
- **More problems are visible in the console instead of only in the log.**
  Diagnostics lists IP filter entries in `security.ip_list` that startup could
  not parse, and counts enrolled CDR instances left out of the scan pool instead
  of reporting CDR as healthy. The HA panel and `GET /api/cluster/ha`
  (`auto_promote_listener_blocked`) say when a standby will not take over
  automatically because its own Control Plane listener is down. **Support → TAC
  trust keys** and the upload error say when `CULVERT_TAC_ACTIVE_KEY_ID` names no
  trusted key. No enforcement changes.
- **Diagnostics names the cause when saved request history cannot be opened
  because of its encryption.** When "Save logs to disk" is on but the history
  store will not open, the `request_history` row now says why if the cause is
  one Culvert recognises. A missing or damaged `.salt` sidecar gets a "restore
  the sidecar from a backup" action, which recovers all history. A history
  passphrase (`CULVERT_LOG_PASSPHRASE`) that does not open the store gets a
  "restore the original passphrase, or purge" action. Previously the row told
  every admin to check the volume and read the server logs. Store behaviour is
  unchanged.
- **The console says which settings a managed data plane does not own.** On an
  enrolled data plane, each view that shows control-plane settings now states
  which ones can only be changed on the control plane and what is still this
  node's own. Before, the forms looked editable and the 409 came only on save.
  `GET /api/stats` gains the additive boolean `managedDataPlane`. No refusal
  changes.

### Fixed

- **A blocked file on an inspected HTTPS connection no longer has to finish
  downloading before the block page appears.** On HTTP/1.1, Culvert read the
  rest of the response from the origin before it answered, so a blocked large
  file kept the user waiting for the whole transfer and a blocked endless stream
  was never answered. The same happened, without anyone waiting, when a user
  cancelled a download: the proxy went on fetching it. The origin connection is
  now released at once in both cases. Responses that are delivered in full, and
  connection reuse after them, are unchanged.
- **A policy or authentication rule whose destination can never match is
  refused.** The destination (`destFQDN`) is compared with the host name only,
  but a URL, a host with a port, a network range, a list or a misplaced wildcard
  was accepted: a Block rule written that way was listed as active and blocked
  nothing. The policy and authentication rule API, the console and ruleset
  import now answer `400` and say what to write (a merge import skips the rule
  and reports it). Rules already saved keep loading unchanged; the log and
  Diagnostics name them.
- **More honestly labelled downloads are no longer refused as disguised files,
  and a label parameter no longer gets a disguised one through.** The polyglot
  block refused files under Amazon S3's default type (`binary/octet-stream`),
  Docker and OCI image layers, Windows programs labelled
  `application/x-msdos-program` or
  `application/vnd.microsoft.portable-executable`, `application/x-zstd`, `.tar.xz`
  and `.tar.bz2` labelled `application/x-tar`, and Firefox add-ons. Each label now
  excuses its own kind of file only. The block also searched the whole
  `Content-Type`, so a program sent as `image/png; a=application/octet-stream`
  passed; it now reads the type alone. A response with no `Content-Type`, or with
  `application/force-download`, is still refused when it carries one of the
  recognised file types.
- **The image's default command now persists session revocations.** The
  `Dockerfile` `CMD` passed no `-revocations-file`, so a container started with
  the image's own command (`docker run`, Kubernetes, or any orchestrator that
  does not override it) kept logouts and account-deletion revocations in memory
  only. With a session signing key that survives a restart
  (`CULVERT_SESSION_SECRET`, `session_secret`, or a key rotated in the admin
  UI, which is saved under `/data`), a restart brought a logged-out admin
  cookie back for the rest of its lifetime. The CMD now passes
  `-revocations-file /data/revocations.json`, the path both Compose files use.
  Compose deployments were not affected. A deployment that overrides the
  command must still pass the flag itself.
- **A node that cannot read which threat lists you chose now requests none of
  them, instead of all of them (`CHAOS-152`).** The choice of third-party threat
  lists, and the abuse.ch Auth-Key, live in this node's `admin_settings.json`.
  If that file exists at startup and cannot be read (permission denied, a
  read-only or failing volume) or does not decode (a torn write), the node does
  not know what you chose — and it used to fall back to the compiled defaults,
  which are "download both lists, with no credential". A supplier whose terms
  your organisation does not hold was therefore contacted anyway on the next
  boot, and a node with a saved Auth-Key asked for the credential-less export
  instead, while the **Threat list sources** panel reported both lists as
  enabled and up to date. The node now requests no list at all, keeps enforcing
  the copy it already downloaded, and reports every list as *Update failing*
  with the reason `choice_unreadable`; repairing the settings file and
  restarting, or choosing the lists again in the admin Security panel, restores
  normal updates — the latter without a restart. Until then the node remembers
  across restarts that the choice is unknown, and a manual refresh answers
  `409`. A node with no settings file is unaffected: there the
  defaults are your position. Nothing about what is blocked, allowed, scanned or
  logged changes. Turning a list off also now persists correctly when the
  removal touched only the URL table, and reports the pending write to the
  configuration durability ledger.
- **A refused batch of SSL-bypass patterns no longer leaves some of them
  enforcing (`CHAOS-153`).** An entry in the SSL-bypass list is an instruction
  to relay a host's TLS without decrypting it, so DLP, ClamAV, YARA, CDR and
  DPI never see the bytes. `POST /api/ssl-bypass` installed a batch one pattern
  at a time and answered `400` as soon as one failed to compile — leaving every
  pattern before it **live**, with no audit entry, no configuration version, no
  saved file and nothing published to the cluster, while the operator was told
  the request was rejected. The only trace was a per-pattern "ssl bypass added"
  log line written before the refusal, and a restart silently removed the
  exemptions again. A batch is now judged whole: if any pattern is bad, none of
  them is installed and the `400` is the truth. A batch whose patterns are all
  valid behaves exactly as before. Two related paths are corrected with it. A
  configuration snapshot carrying an unusable bypass pattern is now refused
  **whole** on a data plane instead of landing every other slice while that node
  silently kept its older, wider bypass list — the same treatment
  `category_overrides` and `url_categories` already get; an absent list still
  means "the control plane published nothing" and still leaves a data plane's own
  copy alone. And a configuration rollback that cannot restore the saved bypass
  list now says so in the log and writes nothing, instead of reporting success
  while writing the list being rolled away from back to disk as the restored
  state.


- **Disguised files are refused on nodes without a scanner too (`CHAOS-129`).**
  Two blocks decide from a response's first bytes alone: a file whose content
  contradicts its `Content-Type` (`POLYGLOT_BLOCKED`), and a file whose content
  is of a type the operator blocks (`FILE_BLOCKED (magic)`). Both ran only when
  a body scanner was active, so on a node with no ClamAV, no YARA rules and no
  scan service a program served as an image was forwarded, and deleting the last
  YARA rule on a YARA-only node switched both off with no log line. A response
  declaring a length past the scan window skipped both as well. **Such nodes now
  refuse these files where they did not before**; the scan-exclusion host list
  exempts a host. The check reads at most six bytes and stops as soon as they
  match no file type, so a live stream's first record is not withheld. Still not
  judged without a scanner: ISO images, bodies with a `Content-Encoding`, event,
  gRPC and `multipart/x-mixed-replace` streams, and a requested range that
  starts mid-file.
- **EPUB, Android package, OpenDocument, Apple pass and `.tar.gz` downloads are
  no longer refused as disguised files.** The polyglot block compares a
  response's first bytes with its `Content-Type`, and it knew these formats only
  as generic ZIP or gzip, so a correctly labelled one was refused with
  `POLYGLOT_BLOCKED` on every node that scans bodies. A program or archive
  labelled as an image or text is still refused, a macro-enabled Office file is
  still refused, and an operator who blocks `.zip` still blocks every ZIP-based
  format.
- **Diagnostics now warns when an internal fault was recently contained
  (Product Experience).** A recovered panic is counted
  (`culvert_crash_records_total{component}`), logged, written to the audit
  ring as `panic_recovered` and — only if a webhook already subscribes to
  "Contained panic" — alerted. The diagnostics report said nothing, so a node
  whose feed sync, HA round or request handler had just crashed read healthy
  to an administrator with no metrics scrape and no webhook, and a fault in
  the alert-delivery plane itself (which cannot page) had no on-appliance
  signal at all. A new report-only `contained_panic_recent` WARN row gives
  the count since startup, how long ago the latest one happened (on the
  monotonic clock), and the component and crash id of the latest recorded
  one; it points at the `panic_recovered` audit filter, the support bundle
  and the webhook event, and clears 24h after the last one. It names only
  what the audit log already shows a viewer — never the panic value or the
  stack. No row when nothing was contained. Containment, throttling, the
  alert latch and every request outcome are unchanged.

- **Diagnostics reports a data epoch marker startup could not read, or data a
  newer build wrote (Product Experience).** Both were one startup log line.
  Infrastructure → Diagnostics now shows `data_epoch_unreadable` (the maintenance agent's
  runtime recovery treats such data as of unknown compatibility and will not
  restore an earlier image onto it) or `data_epoch_newer` (this build is
  running on data it was not built to read), as `warn` rows that name no path
  and clear at the next start. Report-only: the marker and the boot are
  unchanged.

- **Diagnostics reports saved settings that startup refused.** When the saved
  decryption auto-exclusion tunables or support-bundle retention caps are
  outside the allowed range, startup still refuses them and runs the defaults,
  but the Diagnostics report now carries an `admin_settings_refused` warning
  naming the setting and the panel to fix it on, instead of a log line only.
  Saving the setting clears the warning.

- **The Cluster panel's Config Sync Convergence table shows each data
  plane's restart durability.** A new Restart column reads the
  `durability_reported`, `last_good_version` and `stores_durable` fields
  `GET /api/cluster/convergence` already returns: Durable, Would revert to
  vN, Not durable, or Unknown for a build that does not report them. Display
  only; the API, `converged` and every enforcement path are unchanged.

- **Diagnostics now warns when CDR has recently skipped oversize documents
  (Product Experience).** A document larger than the per-file cap
  (`cdr.max_file_size_mb`, at most 50 MB, or the Sluice profile's lower
  limit) skips CDR and continues unsanitized under either `fail_mode`; DPI
  and antivirus still run after it. That is not a fail-mode event, so the
  `cdr` and `cdr_fail_open_recent` rows stayed quiet and no request-log row
  was written: the only signals were `culvert_cdr_oversize_skipped_total` on
  `/metrics` and a log line. A new report-only `cdr_oversize_skipped_recent`
  WARN row gives the count since startup, the effective cap and how long ago
  the latest skip happened (monotonic clock), and clears 24h after the last
  one. No row while CDR is off or before any skip; no cap or outcome changes.

- **Diagnostics reports a refused config-file reload (`config_file_reload`).**
  A SIGHUP reload whose `config.yaml` could not be opened, parsed or validated
  keeps the running configuration, and used to say so only in the log, so an
  operator saw unchanged values in the GUI with no hint the file was rejected.
  The row now warns with the time and class of the refusal (never the loader's
  error text, which can quote file content), also warns when SIGHUP reaches a
  process started without `-config`, and names the settings an accepted file
  sets that the reload did not apply (saved in the GUI, governed by the control
  plane, held while HA leadership is unconfirmed, or an unloadable policy or
  blocklist file). It returns to OK when a reload applies everything.

- **A blocked IP address stays blocked however the client writes it.** Entries
  were matched as text, so `::ffff:192.0.2.7` reached a blocked `192.0.2.7`.
  Blocklist exceptions and allow-list mode follow the same rule. Enter addresses
  in their standard spelling: an entry stored as `::ffff:192.0.2.7` still matches
  only that spelling, and adding one now returns a warning naming the form to use.

- **A misspelled `sslAction` or schedule is refused instead of saved.** A rule
  with `"sslAction": "inspect"` was accepted and never inspected; a schedule
  with `"Thursday"` never matched, and `"9:00"` to `"17:00"` was active
  overnight. Creating, editing or importing such a rule now returns 400 (a merge
  import skips it with a warning). CDR rule schedules get the same check. Rules
  already stored load and match exactly as before.

- **A self-service password change can no longer undo an administrator's.** If
  the account was deleted or its password reset while the request was waiting,
  the change brought the account back or replaced the reset. It is now refused.

- **A CA bundle whose private key is not its certificate's is reported as
  unusable.** It showed as healthy while every inspected connection failed.
  Restore now refuses such a bundle.

- **Inspected connections to an IP address now complete.** A client that sends
  no server name, as for every `https://<ip>/` request, was given a certificate
  for the name `unknown`. It now gets one for the address or host it asked for.

- **Viewers no longer see credentials in blocklist feed URLs.** Below operator,
  the feed list, entry attribution and sync errors show only the feed's scheme
  and host. New audit entries record the same; existing entries are unchanged.

- **MCP four-eyes approval compares the administrator, not their address.** The
  same administrator could count as a second approver from another client
  address. No publication could be committed this way in this release.

- **CSV exports no longer hand a spreadsheet a formula.** In the traffic-log
  (`GET /api/export?format=csv`) and audit-log (`GET /api/audit?format=csv`)
  downloads, a cell that starts with `=`, `+`, `-`, `@`, TAB or CR now gets a
  leading apostrophe, so Excel, LibreOffice and Google Sheets show it as text.
  An unauthenticated proxy client could put such a value in the traffic log by
  naming it as the destination host of a refused request. Other cells and the
  JSON exports are unchanged.

- **A control plane that starts without its blocklist file no longer clears the
  blocklist on every data plane.** A replacement node, or a restore that missed
  the file, published an empty list as an instruction to clear. It now publishes
  the list and its mode as absent, and data planes keep both. An administrator
  who empties the list still clears the fleet. An empty allow-list is still
  published, because it is a configured policy. Data planes on an earlier
  release still clear on an absent list, so upgrade them too.

- **Saved YARA engine settings are held to the same limits as the settings
  page.** A restored or hand-edited `admin_settings.json` could install an
  unbounded in-flight cap or an unknown posture. Such a value is now refused,
  the default is kept, and Diagnostics names the setting. A settings request that
  left out `enabled` or `alert_degraded` turned that setting off; an omitted
  setting now keeps its value.

- **A YARA condition that combines `any of them` / `all of them` with other
  operands is now evaluated in full.** The rule compiler treated any condition
  containing either phrase as the bare quantifier and discarded the rest:
  `any of them and not $benign` fired on content the operator had excluded,
  and `all of them or $critical` never fired on `$critical` alone. A
  quantifier is now one operand of the boolean expression; the bare forms
  (with or without parentheses) keep their fast path. A condition with an
  operand the engine does not support (`filesize`, `uint16(0)`, `#a`, module
  calls) is unchanged in behaviour and is now logged at load, because it is not
  evaluated as written.

- **YARA `fail_closed` now blocks a rule whose negated regex could not be
  matched.** When a regex string timed out, was skipped at the in-flight cap, or
  panicked, the on_timeout / on_saturation posture was applied to that one
  STRING ("hit" under fail_closed) before the rule's condition was evaluated.
  Under `not` that inverts: for `$a and not $re`, a timed-out `$re` made the rule
  not fire, so `fail_closed` admitted the body, and `fail_open_with_alert`
  blocked one it should have admitted. Each posture now assumes its own side's
  worst case for the RULE: it fires iff, for every value of its fail-open
  strings, some value of its fail-closed strings makes the condition true. For
  conditions without `not` (including `any of them` / `all of them`) that is the
  same result as before, under any mix of postures. A rule with more than 8
  undetermined strings falls back to a sound three-valued evaluation that fires
  an undecided rule under `fail_closed`. A contained match panic that
  `fail_open_with_alert` admits now sends the `yara_degraded` alert that posture
  promises (reason `match_panic`, at most one per 30 seconds).

- **Cluster state, the cluster CA and the HA configuration now default to the
  data directory.** With no `-cluster-db` and no `cluster.state_db` (the
  Control Plane command in `docs/deployment-guide.md`, and a control plane
  enabled from the GUI on the shipped `docker-compose.yml`), `cluster.json`
  resolved relative to the working directory. Its directory also holds
  `cluster-ca.crt`/`cluster-ca.key`, `ha_config.json` and the provenance
  keyring, so in the container all of them lived in `/app`: outside the
  `/data` volume and outside every `--backup`. Recreating the container (the
  upgrade path) discarded the enrolled-node registry and generated a new
  cluster CA, so every enrolled Data Plane lost mTLS trust. The default is now
  `<dataDir>/cluster.json`. An explicit path is unchanged. An install that
  already holds cluster state in the working directory, and none in the data
  directory, keeps loading it in place (nothing is copied or moved; a log line
  names both locations).

- **An unreadable HA config no longer erases the synced-standby record
  (CHAOS-148).** Saving the leader's HA config while `ha_config.json` could not
  be read (permission or I/O error, truncated file) silently cleared
  `standby_synced`, so a later restart could resume leadership beside a standby
  that had taken over. That save is now refused. Enabling HA, a promotion and a
  demotion still reach the disk under the same fault. Failed HA config writes
  are logged and counted: `haConfigWriteErrors` on `/healthz` and
  `culvert_ha_config_write_errors_total`.
- **A node certificate the control plane could not record is no longer issued
  (`CHAOS-131`).** `RenewCert` signed the CSR, advanced the enrolled node to
  the new serial in memory, and treated the durable write as advisory: it
  logged the failure and returned the certificate anyway. The data plane does
  not treat the reply as advisory — it writes the new certificate over its own
  and rewrites its private key from the fresh keypair — so honouring the reply
  destroyed the only copy of the credential the control plane still pinned.
  Nothing looked wrong while the process lived, because the in-memory serial
  matched. At the next control-plane restart the store reloaded the last serial
  it had durably recorded and refused the node on a cert-serial mismatch, and
  from there every exit was closed by the same check: it could not renew
  (renewal verifies first), could not heartbeat, held no copy of the pinned
  certificate, and could not re-enroll while its *stored* expiry was still in
  the future — which it always is, because renewal runs before expiry. The
  recovery window opened only when the superseded certificate would have
  expired on its own, and throughout it the node kept proxying on its last-good
  configuration: a gateway that had silently stopped receiving policy,
  blocklist, threat-feed and revocation updates while still serving traffic.
  Disk full, a read-only remount, a quota or an EIO on the control plane is the
  whole trigger. A failed write is now terminal: the record is rolled back to
  the certificate the node still holds, the renewal is refused with
  `Unavailable` so the poller retries when storage recovers, and the signed-but-
  unrecorded serial is logged with its remediation. Two siblings in the same
  shape are fixed with it — `RegisterNode` returned no error at all, so
  enrollment could not fail closed on a registration it failed to persist (the
  token write already guarded the common case, which is now pinned by a test),
  and the expired-node re-enrollment audit entry asserted "old serial added to
  CRL" even on the branch where that write had failed.
- **The restrictive edge of a policy-posture change now leads it
  (CHAOS-135).** A configuration rollback and a control-plane snapshot each
  move two separately published values — the ordered rulebase and the default
  action for traffic no rule matches — and the request path reads them
  independently, so the interval between the two publications was a window in
  which traffic was judged by a mix of the outgoing and incoming
  configurations. That interval contains the rulebase's own durable write
  (fsync), measured at 1.5 ms for one rule and 7-10 ms for two thousand on a
  fast filesystem and unbounded on a loaded one.
  - The two paths had opposite orders, each safe only in the direction the
    other was unsafe in. A rollback published the rulebase first, so rolling
    back TO a hardened configuration kept allowing everything the restored
    rules did not name for the width of that write — the posture the operator
    had just revoked. A snapshot published the default action first, so a push
    that relaxed it allowed exactly what the incoming rules were about to
    deny, on every data plane the push reached.
  - Both paths now publish through one chokepoint that chooses the order by
    direction: a deny-ward default action is published BEFORE the rulebase
    swap and its write, an allow-ward one AFTER, so the window's posture is
    deny whenever either side's is. Every value that enforces deny — including
    an empty, legacy `block` or miscapitalised value — is treated as
    deny-ward.
  - **Operator-visible:** a rollback or push that RELAXES the default action
    now denies unmatched traffic for the width of one durable write, where it
    previously allowed it an instant early. A rollback that does not change
    the default action is unaffected and costs no availability.
  - The SIGHUP configuration reload keeps the earlier ordering: a refused
    policy file must keep both the running rules and the running default
    action (POL-005), so the default action's publication depends on the
    outcome of the rule load and cannot precede it.
- **The memory backstop read the wrong cgroup, so on a whole class of hosts it
  never engaged and said so as OK (CHAOS-138).** The GOMEMLIMIT soft limit that
  turns a large configuration apply into GC pressure instead of an OOM kill
  derived its cap from the cgroup MOUNT ROOT. Docker on a cgroup-v1 host and
  Kubernetes do not virtualize that mount: the container sees the host
  hierarchy, the root reports the kernel's "unlimited" sentinel, and the real
  cap sits on the nested path named by `/proc/self/cgroup`. The limit was
  therefore reported as absent, `debug.SetMemoryLimit` was never called, and
  the Diagnostics `memory_backstop` row reported that posture as `ok`.
  Measured on a live cgroup-v1 container: a real 13.35 GiB cap on the
  process's own cgroup, an unlimited sentinel at the root the code read, no
  backstop installed, row `ok`. The probe now resolves this process's own
  cgroup and walks it up to the root, taking the TIGHTEST finite limit — which
  is the effective one, because an ancestor's limit binds its descendants,
  where the root is the loosest point of that path. The mount-root files stay
  in the candidate set, so the cgroup-namespaced layout that already worked is
  unchanged. A readable hierarchy with no cap stays an honest `ok`; a
  hierarchy that could not be read at all is now a distinct `warn` naming
  `GOMEMLIMIT` as the remedy, instead of sharing the `ok` arm with it. Every
  row and boot line that reports a limit now names the cgroup file it was read
  from, so the number can be checked with one `cat`.
- **`--reset-password` no longer crashes when the admin roster is absent.** The
  one-shot runs before the application logger exists, and the roster loader
  logs when the file is missing and when a quarantined `.corrupt.*` sibling sits
  beside it, so the break-glass panicked on a nil logger in exactly the states
  it exists to repair: a fresh volume, and a roster that a prior corrupt load
  moved aside. It now falls back to a stderr logger, as `bootstrap-resolve`
  already does. An intact roster, and the refusal to overwrite a roster that is
  present but unreadable, behave as before.

- **An unreadable admin roster no longer reopens the unauthenticated first-run
  setup window (CHAOS-139).** The first-run window grants unauthenticated
  administrator access to every admin API, and it closes when the durable admin
  roster records a completed setup. That check had two answers where it needs
  three: it reported "no setup has completed" both when it had **established**
  that and when it simply **could not find out** — and the second is the
  permissive answer. So a roster the node could not read or parse reopened the
  unauthenticated admin control plane on a gateway that had been configured for
  a year, while startup logged the load failure and carried on. Three ordinary
  storage faults reached it: the roster file unreadable (wrong ownership after
  an image upgrade changes the container user, an I/O error, or the roster path
  resolving to a directory because a bind-mount source did not exist), the file
  truncated by a power loss on a volume that could not sync, and the file
  quarantined by a prior corrupt load — which leaves the real accounts in a
  `.corrupt.*` sibling beside an absent path. Measured in all three states, an
  unauthenticated request was granted the administrator role, and in two of them
  an unauthenticated `POST /api/setup/complete` succeeded and created an
  account — in one case over the only surviving copy of the roster, password
  hashes, roles and TOTP enrollments. The window now opens only on a
  **positively established** fresh install: an affirmatively absent roster with
  no quarantine beside it, or a well-formed roster that records no account (a
  genuine first run, and a rolled-back setup, both of which stay retryable).
  Anything the node cannot establish holds the window **closed** for the life of
  the process. Because a held-closed window means nobody can sign in, it is
  reported as a failing `setup_window_sealed` diagnostics row naming the cause
  and the `--reset-password` break-glass, and as the
  `culvert_setup_window_sealed` and `culvert_setup_window_seal_reason` metrics,
  both established at startup rather than on the first admin request.
  **Operator-visible change:** a node whose admin roster cannot be read is now
  unadministrable from the network until the roster is restored (or
  `--reset-password` is used) and the node restarts, where it was previously
  administrable by anyone who connected.

- **A read fault on the CDR enable marker is no longer read as "never enabled"
  (CHAOS-143).** The marker that records a GUI CDR enable was checked with a
  test that treated *every* failure to read it as the operator's decision to
  leave CDR off — a permission error after a volume remount, an I/O or stale
  handle error on a sick mount, or a bind mount that puts a file where the data
  directory belongs. That marker is the only durable record of the choice (the
  toggle writes no configuration version by design, and CDR is not in
  `admin_settings.json`), so the node booted with CDR **off** and no log line,
  because that is the ordinary path for a node whose admin never wanted CDR.
  Worse, `cdr.fail_mode: closed` is conditioned on CDR being enabled, so the
  one setting that exists for "CDR cannot run" could not engage, and every
  document was forwarded **unsanitized** — while the diagnostics `cdr` row
  reported **OK, "disabled"**. The marker check now distinguishes *absent* from
  *unreadable*: an unreadable marker is reported exactly as an unreadable
  `admin_settings.json` already was — a loud startup log line, an authenticated
  `state_file_cdr_enabled` diagnostics row and a `state_file_corrupt` alert —
  and the marker itself is never moved or modified. The `cdr` row no longer
  reports OK when the node could not tell whether CDR was enabled. A deployment
  that genuinely never asked for CDR is unchanged on every surface.

- **A data plane stranded on a demoted control plane no longer reports healthy
  (CHAOS-144).** A data plane correctly refuses configuration from a control
  plane whose fencing epoch says it lost leadership — but that refusal left no
  machine-readable trace anywhere on the node. The CP-poll health flag is
  cleared on the transport success that *delivers* the refused payload, so a
  demoted control plane that still answers every poll held it green; and the
  fence is deliberately excluded from the snapshot-apply marker, on the recorded
  grounds that it is "already observable via the HA lease/fencing surface" — a
  control-plane surface a data plane is not on. The result was a node reporting
  `control plane polling healthy` and `last config snapshot/delta applied
  successfully`, with a green readiness probe and a green top-level diagnostics
  verdict, while it sat **permanently** on stale policy and auth: the node does
  not fail over either, because failover is charged only by a transport error
  and a control plane that answers polls never charges one. The only artifact
  was one log line per poll. The data plane now has its own view of the fence,
  reported as `dp_config_fenced` on `/api/diagnostics` — a warning on the first
  refusal, escalating to a failure once the fence has been up past the grace
  window, naming why and what to do — plus `culvert_dp_config_fenced` (alert on
  this) and `culvert_dp_config_fence_refusals_total` (size the incident with
  this). Nothing about what is accepted or refused changes, and the signal
  clears by itself the moment the node reaches the control plane that actually
  holds the lease. The fence's exclusion from the apply marker stands: this
  supplies the surface that exclusion always assumed existed.

- **A fenced-out control plane can no longer make a data plane decode the
  snapshot it is about to refuse (CHAOS-142).** The data plane's epoch fence
  reads a field *of the decoded snapshot*, so it could not run until the whole
  `ConfigSnapshot` had already been built — and building it is the expensive
  part. The fence's integrity job was always correct; nothing on that path was
  guarding the *cost*. A demoted control plane keeps answering config polls
  (that RPC checks only whether it has a servable config, never whether it
  leads), and a stale-epoch refusal is not an RPC failure, so the node had
  already recorded the poll as healthy and did not back off or move to another
  address. It therefore repaid the decode **on every poll, indefinitely**, while
  reporting a healthy control-plane poll and receiving no configuration at all.
  Measured, a 4 MiB reply of a million blocked hosts cost **84 MiB of
  allocation** — about 20x the bytes on the wire — against a 128 MiB frame
  ceiling. The node now reads the epoch from the cheap scalar pass it already
  performs before the full decode, and refuses a fenced stamp there: the same
  reply costs 0.01 MiB. Accepted snapshots are unaffected — no snapshot that
  applied before is refused now, and the epoch ratchet is still advanced only
  after validation, so a refused snapshot still cannot move it. One
  operator-visible reclassification: a snapshot that is both fenced *and*
  over-cap is now recorded as fenced rather than as a bad-content rejection,
  which is the separation the apply-health surface already documents — a
  fencing refusal is a leadership condition, not a verdict on the
  configuration's contents.

- **A support-evidence upload whose outcome could not be written to disk no
  longer destroys the evidence or claims a delivery it cannot prove.** The
  upload drain persisted the result of an attempt, logged a persist failure and
  carried on to delete the sealed blob — the only copy of the bytes the
  bundle's hash was computed over — and to write the `support.bundle.upload`
  audit record. On a full, read-only or failing support volume that lost both
  the evidence and the gateway's signed receipt (the appliance's only proof of
  delivery) while the audit trail said the upload had succeeded; the next
  attempt then opened the deleted blob, was misread as a transient network
  failure, exhausted the retry budget, and left the queue entry `deferred` — so
  the operator view and the audit trail asserted opposite outcomes for the same
  bundle. The same lost write discarded the attempt counter and backoff, so the
  bounded six-attempt ladder became a re-send every 30 s that could never reach
  `deferred`. The persist is now authoritative: an outcome that did not reach
  disk deletes nothing, audits nothing, and is held in memory — which also
  stops the bundle being re-uploaded to the vendor on every tick while the
  volume stays unwritable. It commits by itself as soon as a write succeeds,
  with no operator action and no re-consent, and commits even while upload is
  disabled (recording a transfer that already happened dials nothing). Two new
  scrapeable series report the condition:
  `culvert_support_upload_commit_held` (gauge) and
  `culvert_support_upload_commit_held_total` (counter). If the process restarts
  while an outcome is held the bundle is re-sent to obtain a receipt the
  appliance can prove — see `docs/operator/secure-upload.md`.
- **Re-running `scripts/install.sh` on Amazon Linux no longer uninstalls the
  Docker Engine the first run installed.** On that family the install step is
  `yum install -y docker` — the distro package is the engine Culvert runs on —
  but the "Cleaning up old Docker installations" step ran `yum remove -y
  docker` whenever that package was present, so every re-run removed the
  working engine from under the running stack and relied on the install step
  to put it back. That step also needs a fresh `api.github.com` lookup for the
  Compose plugin, and a failed lookup (the unauthenticated limit is per source
  IP) aborts the run under `set -e` after the engine was already removed. The
  step no longer removes anything on Amazon Linux. New
  `install_script_amzn_rerun_keeps_docker_test.go` drives the script's own
  cleanup and install arms through a first run and a re-run; it fails before
  the change and passes after. Verified against package-manager shims, not a
  live Amazon Linux host. Same class as the RHEL/Fedora `containerd.io` fix
  below.
- **The TAC upload gateway no longer sizes this node's allocation, and a faulting
  upload attempt no longer repeats forever (CHAOS-140).** The secure-upload client
  treats the gateway as untrusted everywhere — https-only origin, SSRF guard on the
  dial and on every redirect hop, a 64 KiB cap on every response body, the session
  id path-escaped, the received offset advance-checked, the receipt hash
  re-compared against the bytes sent. One field escaped that treatment and it was
  the one that allocates: the `chunk_size` in the gateway's session-init response
  reached a single buffer allocation with a floor at zero and no ceiling. A
  12-byte bundle against an advertised 1 GiB allocated 1 GiB; an absurd value
  raised a `makeslice` panic, and a value the host could not satisfy would have
  been a fatal out-of-memory throw that no crash guard can recover — the whole
  gateway, not just the upload. The operator-configured CDR chunk size was
  already validated to 16–3072 KiB; this one now is too. The bound holds at the
  allocation in both transfer paths: a value past a 64 MiB ceiling is clamped and
  the correction is **counted**, and the buffer is never larger than the bundle.
  Clamping rather than refusing keeps a misconfigured gateway from costing an
  operator a delivery, because the size governs only this node's own reads.
  Separately, a panic inside one upload attempt used to unwind before the queue
  entry was saved, so the attempt was never charged: the entry stayed `queued`
  with `attempts=0`, stayed due, and faulted again every 30 s for the life of the
  process, never reaching the retry cap. A faulting attempt is now contained to
  its own entry and charged like any transient failure — attempts, backoff, then
  `deferred` with the cause recorded — and the crash record is still written. New
  on `/metrics`: `culvert_support_upload_gateway_chunk_clamped_total` and
  `culvert_support_upload_attempt_panics_total`, both of which should read zero.
- **A YARA regex timeout is now counted, alerted and rate-limited like the
  other two ways the scanner can decide without the rule (CHAOS-136).** The
  engine has three ways to return a verdict it did not derive from the rule —
  the in-flight cap, a contained match panic, and a per-string timeout — and
  the first two were already counted on the scan-status surface as
  `yara_saturation_skips` and `yara_match_panics`. The timeout, the only one
  driven by the content being scanned rather than by capacity or by a bug, had
  no cumulative counter at all: the sole signal was the `yara_inflight` gauge,
  which is given back as soon as the runaway match returns, so an operator who
  looked after the episode saw zero.
  - A new `yara_timeouts` counter is published on `/api/security-scan/status`
    and as a **YARA rule timeouts** tile on the Security panel. It is
    cumulative for the life of the process and, like the other two counters, is
    not reset by a rule reload.
  - A timeout now fires the `yara_degraded` alert with the bounded reason class
    `timeout`. Previously that alert had only the two saturation classes, so
    `yara_on_timeout = fail_open_with_alert` let unscanned content through
    without sending the alert its name promises, and the default `fail_closed`
    blocked traffic just as silently.
  - The timeout log line is now rate-limited to one per 30 s, on its own gate,
    and carries the running total. A timeout does not abort the scan, so the
    line previously repeated once per regex string per scanned body whenever
    the posture's verdict could not short-circuit the rule's condition — 50
    regex strings produced 50 synchronous lines per body on a log sink that
    blocks its producer, adding latency to every proxied response precisely
    while the engine was already degraded. The alert dispatch is rate-limited
    too, on a *separate* gate that is armed only when an alert is actually
    sent, so an operator who reacts to the counter by configuring a
    `yara_degraded` webhook mid-episode receives the next timeout's alert
    immediately rather than waiting out a window armed while nobody was
    subscribed.
  - Scan verdicts are unchanged: `fail_closed` still blocks and
    `fail_open_with_alert` still allows.
- **Audit entries lost at shutdown are now counted and reported (CHAOS-134).**
  When a configured audit log cannot be opened at startup (a volume not yet
  mounted, a wrong owner), the trail keeps the entries recorded in the meantime
  and writes them as soon as the path becomes writable. If the proxy exited
  before that happened, the shutdown hook discarded that backlog in silence:
  up to 500 admin-action records were destroyed while the audit write-error
  count on `/api/stats`, `/healthz` and `/metrics` stayed at 0 and nothing was
  written to the log. The shutdown now charges every discarded entry to that
  count — including the ones already evicted from the full backlog — and writes
  one line naming how many were lost and which path they were waiting for,
  while the log file is still open. A healthy shutdown is unchanged, and so is
  the ordinary recovery, where the entries are written to the file rather than
  lost. Note the entries are not recoverable; the gap is now visible, which it
  previously was not. A node killed outright (`SIGKILL`, OOM) in that window
  still runs no shutdown hook and so still reports nothing.
- **Reading the parent-proxy pool's status no longer spends a tripped circuit
  breaker's retry window (CHAOS-133).**
  - `CircuitBreaker.Allow` performs the open→half-open transition that is the
    breaker's only route back to service, and `Proxy.eligible` — which calls
    it — was the predicate used by both the request path and the read-only
    status surfaces `Pool.List` and `Pool.Effective`. Seven production call
    sites read through those two, so one `/api/diagnose` poll, one support
    bundle, one Upstream-panel refresh, one configuration export or one entry
    save flipped every tripped parent in the pool from `open` to `half-open`
    with no request behind it. Three of those call sites never read the
    `circuit` field at all.
  - Because half-open is left only by a charged request outcome — the periodic
    health probe never touches the breaker, and a client abort is deliberately
    not charged — the label then stuck: `circuit` could not report `open`
    again until some request failed, so the field that exists to show the trip
    converged to one value for the life of the process.
  - `CircuitBreaker.Permits` now answers the same verdict with no state change
    and the status surfaces use it, so `eligible`, `usable_count` and `OK` are
    unchanged in every state while `circuit` reports what requests actually
    did. The request path still performs the transition, and still owns the
    backward-clock-step re-anchor (CHAOS-84), which a status poll must not
    perform.
  - New: `culvert_upstream_circuit_half_open_total` counts retry windows
    opened on tripped parents, and a `circuit HALF-OPEN for <parent>` log line
    is emitted once per window. The recovery attempt had been counted and
    logged by nothing; the trip has been logged since CHAOS-11. A flat counter
    beside `circuit="half-open"` means the breaker is parked rather than
    probing.
  - No change to routing, admission or any security decision: the half-open
    state still admits every caller, which for this pool is the contained
    direction because `Pool.Next` falls back to direct egress when no parent
    is eligible.
- **Enabling HA on a replacement node no longer discards the evidence that
  another node led (CHAOS-146).** The fencing lease records every grant in a
  history key, and a grant replaces that key in the same transaction that reads
  it — so the evidence a new leader decides from is consumed by the very act of
  taking the lease. A boot resume and a lease recovery therefore record the
  grant durably before taking it, and a promotion arms the publication gate
  before taking it. HA enable did neither, because "genesis starts unarmed" was
  reasoned about a brand-new deployment — and enable's only precondition is
  that this process holds no HA role, which a **replacement** node whose
  predecessor's data planes are still enrolled satisfies just as well. Enabling
  HA on such a node read the record saying the former leader had held the
  lease, discarded it, and started with the publication gate unarmed and
  nothing written down that a later attempt could recover. HA enable now
  records its grant before taking it and takes the same decision from it that a
  resume does, arming the gate — audited, and on disk before the node claims
  the leader role — when the backend itself says another node led. A gate that
  cannot be written refuses the enable and leaves a clean, retryable node. A
  genuinely new deployment is unchanged: a fresh backend holds no previous
  grant, so nothing arms.
- **A CDR instance's credential now survives a power loss, and a lost one is
  refused instead of connecting anonymously (CHAOS-154).** Enrolling a Sluice
  instance writes three files — the CA bundle, the client certificate and its
  key — and they are the instance's whole mTLS identity. They were written with
  a plain `os.WriteFile`: no `fsync` on the files, no rename, and no `fsync` on
  the directory holding them. The registry entry that names them was then saved
  through the durable chokepoint, so the enrollment itself was flushed to disk
  and the credential was not. A power loss, kernel panic or node reboot inside
  the filesystem's writeback window could therefore leave the instance listed as
  enrolled — with the audit entry and the enrollment receipt, both already
  durable, agreeing — while the credential was zero-length or absent. **And
  that was silent.** Reading a zero-length file is not an error, and a client
  certificate is deliberately optional during enrollment itself (the credential
  does not exist yet), so an emptied credential looked exactly like one that had
  not been issued: the instance was dialled **successfully**, joined the pool as
  a healthy member with no client identity at all, and the failure was deferred
  to the first document. Nothing repaired it and nothing reported it — automatic
  renewal and the certificate-expiry contract check both read that same file and
  treat an unreadable one as "no information", and the startup repair that
  finishes an interrupted credential swap only inspects credentials mid-swap,
  which an enrollment's is not. All three files now go through the same durable
  chokepoint as every other persisted store, and the directory that holds them
  is fsynced too, so the credential is on disk before the registry names it; an
  enrollment that cannot be made durable fails instead of registering an
  instance whose credential may not survive. Separately, a dial that is supposed
  to carry an enrolled identity now **fails closed** when that identity is
  missing, empty or unreadable, naming the credential in the log, rather than
  connecting without one; this covers a credential lost by any means, not only
  by a crash. Enrollment itself is unchanged — it legitimately has no credential
  yet and still connects on the pinned server fingerprint alone. **Operators
  should know:** an instance in this state was already not sanitizing anything,
  but it reported itself as healthy; it will now be refused at connect, which
  under `cdr.fail_mode: closed` means its downloads are blocked until the
  instance is deleted and enrolled again. The credential issued to the lost
  enrollment stays trusted by Sluice until revoked, and the fingerprint needed
  to revoke it is in the registry.
- **Turning CDR on now survives a power loss (CHAOS-151).** The admin toggle
  and the first-enrollment auto-enable record the decision in one empty file,
  `<dataDir>/cdr_enabled` — on a deployment enabled through the GUI that file is
  the *only* durable record, because `PUT /api/cdr/config` writes no
  configuration version by design and CDR is not in the configuration rollback
  surface. It was created with a plain `os.WriteFile`: one
  `openat(O_WRONLY|O_CREAT|O_TRUNC)` and a close, with no `fsync` on the file
  and none on the data directory, so the API answered 200 while the change
  existed only in the page cache. A power loss, kernel panic or node reboot
  inside the filesystem's writeback window (ext4's default is five seconds)
  could therefore lose an enablement that had already been confirmed and
  audited, and bring CDR back **disabled** — while the instance registry and
  the enrollment receipt, both already durable, still said the Sluice instance
  was enrolled. Because `cdr.fail_mode` deliberately says nothing about a
  feature that is off, that did not *degrade* a fail-closed deployment's
  posture for a document CDR cannot scan: it removed it, and every document was
  forwarded unsanitized with no log line and no counter. Both transitions are
  now durable — the create goes through the same chokepoint as every other
  persisted store (content and parent-directory `fsync`, and a rename over the
  path rather than a write through a symlink standing at it), and a removal
  fsyncs the directory so a disable cannot be undone by a crash either. A
  toggle that cannot be made durable now answers **500** and leaves the running
  process on its previous posture, and on the enable direction — the one that
  goes through the chokepoint — the failure is also counted, surfaced in the
  operator contract's storage row and alerted like any other failed durable
  write, instead of reaching only the one admin who clicked. A failure on the
  disable direction still reaches that admin alone: notifying the storage row
  from a path with no matching success seam would latch it with nothing able to
  clear it. An already-absent
  sentinel stays the idempotent no-op it has always been, and still confirms
  the durability of an earlier removal, so the retry after a failed toggle can
  complete what that toggle could not. Both durable operations change the file
  before they can confirm it — a directory entry cannot be fsynced before it
  exists or after it is gone — so a failure of the *confirming* fsync is
  reported as what it is: the change has taken effect for every reader and for
  the next boot, the API answers 200, the pool transition and the audit entry
  both happen, and the unconfirmed durability is logged. A **500** is reserved
  for a change that did not take effect at all, and leaves the running process
  on its previous posture.
- **A history query no longer kills the gateway when the data volume has
  damaged the request-history store (CHAOS-149).** badger reads its tables
  through memory mappings, so a `.sst` damaged underneath an open, healthy store
  turned the next history query into `fatal error: fault` (SIGBUS in the table
  index read every seek performs). That is not a panic, so no recover() and no
  crash guard could see it: the process died with no log line. The query path is
  `/api/logs?source=store`, whose route minimum is Viewer, so the
  least-privileged role — looking at the logs after a storage incident, which is
  the first thing anyone does — took down an in-line proxy carrying production
  traffic, and nothing recovered: the open itself succeeded, so the store was
  never quarantined, and the durable history toggle brought the node back to the
  same state on every restart. Every access to the store now runs under memory-
  fault containment. The first contained fault turns history off for the life of
  the process — proxying, policy, scanning, the live feed, the request log and
  the audit log are unaffected — and is recorded on disk, so the next start
  quarantines the damaged store as a `.corrupt.*` copy and begins a new one.
  Shutdown still closes a damaged store cleanly. The `request_history`
  diagnostics row now names the impact and the restart that recovers it,
  `culvert_logstore_available` reports 0 for a store that has stopped saving
  history instead of 1, and `culvert_logstore_memory_faults_total` is the new
  counter to alert on. Containment is Linux-only, and badger's own compaction
  goroutines remain outside it.

- **A damaged GeoIP database no longer kills the gateway (CHAOS-150).** Culvert
  reads the MaxMind `.mmdb` through a memory mapping — `maxminddb` offers no
  file-I/O mode — and a mapping whose backing file can no longer supply a page
  raises `SIGBUS`, which Go delivers as `fatal error: fault` rather than a
  panic. Nothing could recover from it: not `recover()`, not `crashguard`, not
  the country tracker's own `defer recoverGoroutine("geo")`. So a volume that
  damaged the database after a healthy open killed the HTTP, HTTPS and SOCKS5
  proxy, the control plane and the admin UI at once, with no log line — and the
  read is reachable from any client that names a host the country cache has not
  seen, because one tracker goroutine runs per allowed request on every node
  with a database loaded. The fault is now contained (`storeguard.ContainFault`,
  built for the category store under CHAOS-74 and applied to the request-history
  store under CHAOS-149; this is the third and last mmap-backed reader in the
  tree). A contained fault latches the engine: the reader is never entered
  again, so the cost is bounded at one fault per process rather than by request
  volume. `GET /api/geoip` reports `enabled: false` with the cause in
  `lastError`, the Security panel's GeoIP row shows it, the
  `geoip_database_for_rules` Diagnostics row names the country rules that have
  stopped matching and — unlike the failed-load cause — does not promise an
  automatic retry, because there is none. New series
  `culvert_geoip_memory_faults_total` and `culvert_geoip_degraded`; the paging
  rule is `culvert_geoip_degraded == 1`, since the counter is latched at one and
  a `rate()` over it goes silent. The whole `culvert_geo_*` block is now gated
  on "loaded **or** degraded" rather than "loaded", so the series do not vanish
  at the moment the plane goes dark. Destination-country rules already fail
  closed (no match) when the country is unknown, so the degradation is a loud,
  deterministic loss of country enforcement until the file is replaced and the
  node restarted, in place of a crash loop driven by traffic. Containment is
  Linux-only, the deployment target. Operator guidance:
  `docs/operator/geoip-resolution-health.md`.

- **A forward clock step no longer destroys session revocations (CHAOS-141).**
  The revocation list answered two different questions with one wall-clock
  test: *must this revocation be honoured?* and *may this revocation be
  forgotten?* The first must read the wall clock, because that is the clock the
  cookie verifier reads. The second must not, because a wall clock steps —
  chrony correcting a drifted container host, a VM resumed onto a bad clock, a
  dead RTC, an operator fixing a wrong year. A step past a revocation's expiry
  therefore made every live entry look expired and the eviction **deleted** it:
  from memory, then from the revocations file the next save rewrites, then from
  the fleet, because the data-plane sync round and the Control Plane aggregator
  replace a node's published list with the swept one. Nothing had to be done
  for it to fire — the entry-count surfaces sweep, and they are on every
  Prometheus scrape, the cluster API and the revocation health report, while
  the lazy eviction sits on the proxy authentication path. When the clock was
  then corrected, the cookie verifier accepted the cookie again while the
  revocation that refused it was gone: **a logged-out session, or a deleted
  account's session, authenticated again.** A delete now requires the entry to
  be expired on the wall clock AND on a reading no clock step can move (the
  process's monotonic clock), so a step makes entries unhonoured — correct, the
  verifier refuses them too — but never forgettable, and a correction finds
  them intact. Genuine expiry is unchanged: real elapsed time advances both
  readings. A clock *rollback* was and remains safe.

- **A SIGHUP reload no longer replaces header rewrite rules saved through the
  admin UI.** Once `admin_settings.json` owns the rewrite rules
  (`rewrite_rules_saved`, or a non-empty `rewrite_rules` written by an older
  build), start-up restores that list over the `rewrite:` section of
  `config.yaml`. The reload installed the `config.yaml` rules anyway: it
  dropped the admin's rules (an HSTS header, a stripped header) on the control
  plane, published the YAML set to every data plane, and the next unrelated
  admin save then recorded the YAML set as the saved list, so the admin's
  rules were lost for good. The reload now applies the same ownership rule as
  start-up (any admin save made while rewrite rules are live records them, so
  after one the `rewrite:` section only seeds a fresh install), read from
  `admin_settings.json` while holding the settings lock, so a rewrite save in
  progress is seen. It keeps the admin-owned rules and logs `Reload: rewrite N
  rules in config.yaml NOT applied: the rewrite rules were saved through the
  admin UI`. Its audit entry, configuration version and publish then name no
  rewrite change. If `admin_settings.json` exists but cannot be read or
  decoded, the reload keeps the running rules and logs why. A node whose
  settings do not own the rewrite rules, or with no `admin_settings.json`,
  reloads them from `config.yaml` as before.
- **Rate-limit exemptions added while rate limiting is off now survive a
  restart.** `admin_settings.json` always saved them, but they were restored
  only when the saved rate limit was above 0. An exemption added with the
  limiter off (a NAT gateway or a monitoring probe) was dropped at the next
  start, the next save wrote the empty list over it, and a control plane
  published that empty list, removing the exemption from every data plane.
  They are now restored whatever the saved limit, so turning the limiter on
  later keeps those sources unthrottled.
- **The IP filter can now be turned off from the admin panel.** Security → IP
  filter → "Off" sends `ipFilterMode: ""` to `POST /api/security`, which read
  it as "not sent": it answered 200, wrote an audit entry and a configuration
  version, and the allow or block list stayed enforced. `""` now turns the
  filter off, as the published schema and the GET response already say, and it
  stays off after a restart even when `config.yaml` or a flag sets a mode. The
  entries are kept. **API clients:** a body that sends `ipFilterMode: ""`
  meaning "leave it alone" now turns the filter off; omit the field (or send
  `null`) instead. With no mode selected, Apply on the page now asks for one
  rather than sending "Off".
- **The CDR → Audit tab lists CDR events again.** The tab in the admin panel
  asked for a route that does not exist (`GET /api/requests`) and showed the
  failure as "No events match the filter yet", so it was empty on every
  deployment even while files were being sanitized or blocked. It now reads the
  sanitized, blocked and error events from the request log (`GET /api/logs`,
  up to 200 per status), and a load that fails says so in the table.
- **Backups no longer miss the SSL-bypass and DPI lists of a node configured
  from `config.example.yaml` (ADR-0066).** The example named the files
  `/data/ssl-bypass.json` and `/data/content-scan.json`, but `--backup`
  archives only `ssl_bypass.json` and `dpi_patterns.json`, so both lists were
  silently absent from every backup and came back empty after a restore. The
  example now uses the archived names. A new diagnostics warning,
  `state_file_outside_backup`, names every setting whose file no backup
  contains, including cluster state an upgraded node still keeps in its
  working directory. It only reports: no configuration is refused.
  **Upgrade note:** a configuration copied from the old example keeps working,
  but its lists stay outside the backup. To fix that, stop the process, move
  `/data/ssl-bypass.json` to `/data/ssl_bypass.json` and
  `/data/content-scan.json` to `/data/dpi_patterns.json`, change both settings
  and start it. Changing the settings without moving the files starts the node
  with an empty SSL-bypass list and no DPI patterns.
- **A one-click bootstrapped Data Plane node now gets time to shut down.** The
  compose file the Control Plane generates for it set no `stop_grace_period`,
  so Docker killed the container after 10 seconds, while an open tunnel alone
  can take 15 seconds to drain. The node's durable flushes were then skipped.
  The file now sets 60 seconds, like the shipped compose files. Nodes that are
  already deployed keep their old file: add `stop_grace_period: 60s` to the
  `dp` service in `/opt/culvert-dp/docker-compose.yml` and run
  `docker compose up -d`.
- **The console names data-plane nodes that a cluster-CA rotation locked out.**
  If a control plane restarts during a rotation and cannot reinstate the
  previous CA, the nodes that had not renewed are refused at mTLS. Only a
  startup log line said so, while the Cluster view kept showing the rotation as
  "In Progress". The CA Rotation Progress panel now reads "Nodes locked out",
  names the nodes and gives the recovery steps; `GET /api/cluster/rotation` adds
  `stranded_nodes`; and the `cluster_ca` Diagnostics row fails with the count.
  The runbook now says to revoke a stranded node before re-enrolling it, because
  a new token is denied until then. What the control plane trusts is unchanged.

- **The admin-panel IP allowlist can no longer lock out the admin who sets
  it, and a save that failed is no longer reported as saved (F11).**
  `POST /api/ui-allow-ips` accepted a list that left out the caller's own
  address, so one click locked every admin on that address out of the panel,
  and the only way back in was hand-editing `admin_settings.json`. It now
  refuses such a list with **409**, naming the caller's IP and changing
  nothing. The caller's IP is the one the panel's IP guard checks (behind a
  configured trusted proxy, the `X-Forwarded-For` client, not the proxy), so
  the check and the guard cannot disagree. A caller whose address cannot be
  determined is refused too. An empty list (allow every IP) is always
  accepted, and there is no override flag: include your own address. The
  door also saved in the background and answered 200 whatever the save did,
  so a restriction could vanish at the next restart after the panel said it
  was saved. It now waits for the write: a failed write answers 500 and is
  audited as `settings.ui_allow_ips.unpersisted`, like the other
  admin-settings doors, and the list stays enforced until restart. YAML
  `ui_allow_ips`, the `-ui-allow-ip` flag and a `trusted_proxy_cidrs` change
  are not checked against a caller. A cleared list
  survives a restart, like every other saved setting (see below); a
  refused list changes nothing, now or at the next start.
- **`POST /api/security` now applies the documented `ipList` full replace,
  and a refused request changes nothing.** The published field
  (`SecurityUpdate.ipList`, "full replace") was decoded and never read, so a
  client shrinking an allowlist got `200 {"ok":true}`, an audit entry and a
  configuration version while the revoked addresses stayed admitted. `ipList`
  now replaces the whole entry set in one atomic update (readers never see an
  intermediate, empty list): omitted or `null` leaves the list unchanged, `[]`
  clears it (in `allow` mode an empty allowlist denies all traffic, as a
  restore of an empty list already did), the mode is kept unless `ipFilterMode`
  is in the same body, and combining it with `ipAdd` or `ipRemove` is refused
  with 400. The audit detail records the replacement and the new entry count.
  Separately, the handler validated fields as it applied them: `ipFilterMode`
  went live before `ipAdd` was checked, and `rateLimitRPM`, `ipAdd` or
  `ipRemove` before `rateLimitExemptAdd`, so a 400 left those changes enforced
  but unaudited, unpersisted (reverting on restart) and unversioned. The whole
  body, including every `ipList` entry, is now validated first with the
  admission engine's own parse rule; any invalid value refuses the request
  with 400 naming it and applies no field.
- **An admin's off, zero or empty value now survives a restart (ADR-0066 RC3).**
  `admin_settings.json` restored the rate limit, IP filter, connection limit,
  forwarded-header trust, base URL, UI SANs, admin-UI IP allow-list, OTLP
  endpoint and `/metrics` token only when the saved value was non-zero or
  non-empty. A rate limit set to 0, an IP-filter entry removed, a filter turned
  off by rollback, a connection limit disabled, forwarded-header trust turned
  off, an allow-list restriction removed, OTLP export disabled or a metrics
  token cleared came back from `config.yaml` or a flag at the next start. Each
  of these settings now has a `*_saved` marker in `admin_settings.json`
  (`rate_limit_saved`, `ip_filter_saved`, `conn_limit_saved`,
  `network_settings_saved` for the base URL and forwarded-header trust,
  `ui_sans_saved`, `ui_allow_ips_saved`, `otlp_saved`, `metrics_token_saved`). The marker is written only when that setting itself
  is saved: by its own admin page or API call (an explicit off, 0 or empty
  value included, even when it equals the current value), or by a
  configuration rollback, configuration import or HA promotion that installs
  it. Saving an unrelated setting never writes it. Once written it stays, and
  the saved value, off included, is restored on every start in place of
  `config.yaml` and flags; the saved IP-filter list then replaces the YAML list
  instead of being added to it. A setting without its marker keeps the earlier
  restore, so on a default install a later tightening in `config.yaml` (for
  example `rate_limit_rpm: 100` or `ip_filter_mode: allow`) still takes effect
  after a GUI change to something else. The `config_source_precedence`
  diagnostics row names each marked setting. The syslog target is unchanged:
  its save records only a connected collector, so an empty value cannot
  distinguish a disable from a collector that was down. A negative rate limit
  or an enabled connection limit without a cap in a hand-edited file is
  ignored, keeping the start-up value.
  - **Upgrade.** A file written by an earlier build has none of the new markers
    and restores exactly as before; this build adds a marker only when its
    setting is next saved. Unchanged from earlier builds: a non-zero or
    non-empty value that any save wrote without a marker still wins over
    `config.yaml` on restart, as it always did.
  - **Reload.** A SIGHUP reload no longer applies `security.rate_limit_rpm`
    or `security.ip_filter_mode` from `config.yaml` once that setting has
    been saved through the admin UI (its marker is set, or its save is in
    progress); the next start would restore the saved value, so the reload
    now agrees with it. The reload logs `Reload: rate limit … NOT applied:
    the rate limit was saved through the admin UI; edit it there or clear
    the saved value` (and the same for the IP filter mode). A node without
    an `admin_settings.json` path, or a setting without its marker, reloads
    from `config.yaml` as before.
  - **HA.** A standby records the settings it adopts from the leader (IP
    filter, rate limit, OTLP endpoint, base URL and forwarded-header trust)
    as pending and writes their markers only when it is promoted. An admin
    save on a standby that is never promoted writes none of them, so after a
    restart it follows its own `config.yaml`. The UI SANs have their own
    marker because the leader's snapshot does not carry them: only the
    Network & TLS page writes `ui_sans_saved`, never a promotion.
  - **Managed data plane.** A setting the control plane owns (IP filter, rate
    limit, base URL and forwarded-header trust, OTLP endpoint) is never
    marked there, neither by a rollback, which leaves it as published, nor by
    a page that resubmits it unchanged. The node's own settings, switching the
    connection limit off included, are marked as above.
- **A SIGHUP reload no longer overrides command-line flags.** At start-up
  `-blocklist`, `-policy`, `-rate-limit-rpm` (and `-rate-limit`) and
  `-ip-filter-mode` win over `config.yaml`; the reload applied the
  `config.yaml` values anyway. With `-rate-limit-rpm 200` and the example
  file's `rate_limit_rpm: 0`, a reload turned rate limiting off. With a
  different `policy_file`, it replaced the running rules and saved later admin
  edits to that file, so the next start did not load them. The reload now
  re-reads the files the flags name, leaves the other two settings as they are
  running, and logs each `config.yaml` value it did not apply. Settings with no
  flag reload from `config.yaml` as before.
- **SaaS feed configuration now has one authority and one meaning on every
  writer.** A config-version rollback on a managed data plane no longer
  replaces and persists the control plane's feed configuration or category
  overrides (the settings PUT and import already refused them there).
  Rollback and import now wake the feed scheduler like the PUT does, so
  re-enabling the feed or shortening its interval takes effect immediately
  instead of at the old timer (up to 24h). A refresh interval too large to
  represent is rejected on import, in the cluster snapshot and at resolution
  instead of wrapping to the one-hour minimum.
- **A SaaS feed configuration this version cannot honour stays off and stays
  intact.** A settings file written by a newer feed-store schema no longer
  runs the feed (the scheduler, the admin view and the cluster snapshot all
  refuse it), and the next unrelated save no longer erases its URL; an
  explicit settings PUT, import or rollback rewrites it in this version's
  schema. A control plane whose feed configuration does not resolve now
  publishes the feed as disabled instead of enabling it on its data planes.
  A node whose feed URL is a pre-F3 legacy mirror now exports a backup its
  own import accepts, with the feed recorded as disabled (as it runs).
  Configuration versions record such a feed as disabled too, so rolling back
  to one no longer turns the feed on. An HA standby whose own file carried a
  newer schema now runs the full feed configuration it adopts from its leader,
  instead of publishing the feed as disabled to every data plane once promoted.

- **An absent cluster-snapshot field no longer resets a data plane's setting
  (CLU-010).** The snapshot carried the public base URL, forwarded-header trust
  and the OTLP endpoint as `omitempty` scalars, so a field missing from a
  snapshot reset the data plane's value (base URL cleared, trust turned off,
  OTLP stopped), and the two threat-feed maps were imported as one pair, so a
  map missing beside its partner wiped the data plane's copy. A current control
  plane never actually omitted these values, so fleet behaviour is unchanged;
  what changes is that a snapshot can now say "no update" for them, and the
  data plane honours it. A control plane now stamps a `presence_explicit` capability marker and always sends those
  three settings with their explicit value, empty and false included. Under the
  marker a data plane keeps its last-known value of an absent field, applies a
  present one exactly (an empty base URL clears, `false` disables
  forwarded-header trust, an empty endpoint stops both OTLP exporters), and
  applies each threat map on its own: `null` keeps that map, `{}` clears it. A
  threat feed that holds nothing is sent as absent, never as a clear of the
  fleet's threat data. Mixed versions: a snapshot without the marker (an older
  control plane, whose omission meant disabled) is applied exactly as before,
  so its disables still reach new data planes; an older data plane ignores the
  marker and reads the always-present values as it did.

- **Data planes now enforce the blocklist in the control plane's mode
  (management-surface finding F13).** The configuration snapshot carried the
  blocklist's hosts but not its mode, so a control plane in **allow** mode
  (only the listed hosts are reachable) published its allow-list and every
  data plane, in its default block mode, **blocked exactly those hosts and
  allowed every other destination**. The snapshot now carries the mode as the
  optional `blocklist_mode` field. A data plane installs the mode together
  with the list, in one step, so no request is judged by one under the other,
  and records it in its `.mode` sidecar so a restart keeps it. A snapshot from
  an older control plane (no field) or with an unrecognized value leaves the
  data plane's own mode in place; an incremental update that changes the mode
  is applied through a full snapshot instead. `POST /api/blocklist/mode` on a
  control plane now publishes the change to the fleet, as a SIGHUP reload that
  changes the mode does; on a managed data plane it is refused with **409**
  (the control plane owns the setting), and `GET` now checks the viewer role in
  the handler.
  **Upgrade:** an older data plane ignores the field and stays inverted until
  it is upgraded. An upgraded data plane whose last-known-good configuration
  was written without the mode fetches the full configuration on its first
  poll instead of treating that version as current, so it takes the control
  plane's mode without waiting for another change. **Behaviour change:** a
  mode set locally on a data plane (its `.mode` file or the door) is replaced
  by the next snapshot from a current control plane, and the door is refused
  on an HA standby as other distributed settings are.

- **A local feed can no longer remove the control plane's blocklist or threat
  intelligence on a managed data plane (CFG-001 owner decision 2).** A local
  blocklist feed that also listed a host the control plane blocks took that
  host's attribution, so removing the feed with "purge entries" unblocked it.
  Entries the control plane supplies now stay the control plane's: purging a
  local feed removes only that feed's own entries, the "remove unattributed
  entries" cleanup removes nothing on a managed data plane, and a control-plane
  update keeps the node's own feed entries in block mode (in allow mode they
  are still not enforced, as they would be grants). A local threat-feed
  refresh no longer takes over a control-plane entry, so a later refresh
  cannot drop it. **Behaviour change:** on a managed data plane the
  unattributed cleanup reports 0 removed, and a host the control plane stops
  supplying while a local feed still lists it is unblocked until that feed's
  next sync. Standalone and HA blocklists are unchanged. The threat-feed rule
  applies on every role; it matters only on a node that has left a cluster,
  which already kept its control-plane entries and now keeps them also when
  a local feed lists them.

- **On a managed data plane the control plane's blocklist cannot be widened
  locally (CFG-001 owner decision: blocklist mode, exceptions and DPI bypass
  hosts are control-plane owned; local configuration must not neutralize
  central policy).** Carrying the mode made a control plane's **allow** mode
  reach its data planes, where a listed host is an allowed host, so every
  local entry turned into a grant the control plane never made: an admin's
  manual block was put back into the list after each update, a manual mark
  kept a host allowed after the control plane revoked it, a local feed merged
  new allowed hosts, and a local exception let through a host the allow-list
  does not name. Now:
  - the control plane's blocklist **exceptions** travel with the list and the
    mode (new snapshot field `blocklist_always_allowed`, `[]` when there are
    none) and are installed with them in one step. Like every other
    distributed list, the control plane sends them once it has restored or
    changed its blocklist (an unreadable exceptions file is never sent as a
    clear); a snapshot without the field (an older control plane, or one that
    restored nothing) keeps the data plane's last-known exceptions — absence
    is not an update, and never an empty set;
  - under the control plane's allow mode a data plane enforces no local entry:
    `POST /api/blocklist` answers **409**, a local feed merges nothing, and a
    manual block keeps its attribution but is enforced again only when the
    control plane returns to block mode. In block mode a local entry is only a
    restriction and is accepted as before;
  - `POST /api/blocklist/exceptions` answers **409** on a managed data plane,
    and so does `DELETE` once the control plane has sent its exceptions (until
    then the data plane's own exceptions stay removable: a removal only
    restricts); on a control plane both publish the change to the fleet;
  - an exceptions file is now loaded even when there is no blocklist file
    (a node that only ever excepted hosts lost them on its next exception
    change);
  - the store refuses local mode and exception writes on a managed data plane,
    so a configuration import or rollback there no longer changes them.
  Standalone gateways, control planes and HA pairs keep every local door.
  **Behaviour change:** a control plane's exceptions now apply on its data
  planes, and a data plane's own exceptions are replaced by the first snapshot
  from a current control plane. **Upgrade:** an older data plane ignores the
  field; an upgraded data plane whose last-known-good configuration lacks it
  fetches the full configuration on its first poll.

- **Configuration ownership is enforced the same way on every local mutation
  path of a managed data plane (CFG-001).** The config-surface registry now
  declares, for every setting the control plane distributes, whether the
  control plane or the node owns it, and one ownership check drives every
  path. Configuration import refuses (409) a file that would change a
  control-plane setting, before anything is applied, persisted, audited or
  versioned, preview included, and names the sections and the way out;
  a file whose control-plane sections match what was published imports its
  node-owned sections, so an export from a converged node stays portable.
  Configuration rollback restores every node-owned setting and leaves the
  control plane's exactly as published (it used to replace and persist the
  policy, default action, SSL bypass, IP filter, rate limit, URL categories,
  DPI patterns, PAC exclusions and more), and its preview, response and
  rollback-scope answer now report the settings it holds. A SIGHUP reload
  on a data plane no longer re-applies the distributed part of the config
  file over the published values. The policy, auth-policy, default-action,
  URL-category, category-group, SSL-bypass, node-group, bandwidth and
  seeded-list adoption doors now answer 409; `/api/pac-config` and
  `/api/otlp` refuse only a change to the exclusions or the endpoint; a
  blocklist DELETE refuses removing an entry the control plane supplied
  while the node's own manual blocks stay removable. Standalone nodes,
  control planes and HA pairs are unchanged. **Open ownership decisions**
  (recorded, not changed): blocklist exceptions, blocklist mode and DPI
  bypass hosts are node-owned yet can neutralise a control-plane block;
  local blocklist feeds and the threat-feed sync write alongside the
  control plane's data; the `/api/mcp/*` writers follow the MCP owner's
  own signed CP/DP snapshot contract; a list the control plane has not yet
  published (it publishes an unproven empty list as absent) stays
  non-editable on the data plane until it does.

- **A managed data plane now refuses local edits of more settings the
  control plane distributes.** The DPI, threat-domain-allowlist,
  SaaS-feed and PAC doors already answered 409 on an enrolled data plane, but
  `POST /api/security` (IP filter mode and list, rate limit, exemptions), the
  file-block extension and profile doors, `/api/rewrite`,
  `/api/decryption-profiles` and the IdP profile create, update, delete and
  legacy-LDAP import doors accepted the edit. A data plane applies a snapshot only when its
  version is newer, so the edit persisted on that node and silently diverged
  from the fleet until the control plane next published, then vanished
  without trace. They now refuse with the same 409 before anything changes,
  is persisted or is audited. `POST /api/settings/network` refuses only a
  request that changes the external base URL or forwarded-header trust: UI
  certificate SANs and trusted proxy CIDRs are this node's own and stay
  editable. `POST /api/connlimit` refuses only a different per-IP cap: the
  limiter's on/off switch is node-local (CHAOS-112). The `/api/fileblock` and
  `/api/rewrite` reads now check the viewer role in the handler too.
  The remaining doors, import, rollback and the SIGHUP reload are covered by
  the configuration-ownership entry above.

- **On a managed data plane a local DPI bypass host can no longer exempt
  traffic from the control plane's DPI (CFG-001 owner decision: blocklist mode,
  exceptions and DPI bypass hosts are control-plane owned; local configuration
  must not neutralize central policy).** The control plane distributed its DPI
  content-scan patterns but not the bypass hosts that skip them, so a data
  plane's own bypass list let responses from those hosts through unscanned, and
  a host the control plane bypasses was still scanned on its data planes. Now:
  - the bypass hosts travel with the patterns (new snapshot field
    `dpi_bypass_hosts`, `[]` when there are none) and are installed with them
    in one step (an invalid pattern installs neither) and persisted. Like every
    other distributed list, the control plane sends them once its DPI file
    restored them or an operator changed the bypass hosts (a pattern edit
    proves nothing about them, and a missing or unreadable file is never sent
    as a clear); a snapshot without
    the field (an older control plane, or one whose list is unproven) keeps the
    data plane's last-known list — absence is not an update, and never an
    empty list;
  - `PUT /api/dpi/bypass` (and its alias `/api/content-scan/bypass`) answers
    **409** on a managed data plane for any added host, and for any change once
    the control plane has sent its list (until then the data plane's own hosts
    stay removable: a removal only narrows the bypass); on a control plane it
    publishes the change to the fleet;
  - the scanner refuses the same local writes, so a configuration import or
    rollback on a managed data plane no longer adds a bypass host or changes
    the control plane's list (an import reports a warning);
  - a delta update that changes the list falls back to the full configuration;
  - the DPI tab shows the bypass list read-only on a managed data plane (the
    `GET /api/dpi/bypass` response gains `editable`, like the patterns GET).
  Standalone gateways, control planes and HA pairs keep their local door.
  **Behaviour change:** a control plane's bypass hosts now apply on its data
  planes, and a data plane's own list is replaced by the first snapshot from a
  current control plane that carries one. On disk, `content_scan.json` now
  records whether its bypass list is known (`bypass_hosts`, `[]` included);
  older binaries read it unchanged. **Upgrade:** an older data plane ignores
  the field; an upgraded data plane whose last-known-good configuration lacks
  it fetches the full configuration on its first poll.
- **Adding a blocklist exception now says when it will not unblock anything.**
  `POST /api/blocklist/exceptions` stored a pasted URL, a `host:port` or an
  entry with spaces, which can never equal a destination hostname, dropped an
  over-length entry with only a log line, and noted an exception covering a
  whole top-level domain (`com`, `*.com`) only in the process log. The
  Exceptions panel reported each one as "Exception added". The response now
  carries additive `skipped`/`skipped_count` and `warnings`/`warning_count`
  fields, with the same shape as `POST /api/blocklist`, and the panel shows a
  warning or error toast with the reason. What is accepted, stored and matched
  is unchanged.

- **A graceful stop no longer loses the rule hit counts.** The hit-counter
  saver made its final save in its own goroutine when shutdown began, and
  nothing waited for it, so a fast stop could exit first and leave the previous
  save on disk: up to one 5-minute save interval of hits lost. On a data plane
  restarting from its last-good snapshot, the file left behind could be the
  start-up save written before the replay, which held none of the persisted
  history. A new `hit-counter-flush` shutdown hook, the first flush hook,
  waits for the saver's final save and then saves once more, after the tunnel
  drain, so hits recorded while traffic drained are kept too. It never writes
  while the saver may still be writing. If its share of the flush budget runs
  out first, it gives up and the abandonment is logged.
- **An inspected WebSocket upgrade no longer strands the bytes already buffered
  behind the handshake (CHAOS-145).** The HTTP/1.1 inspection loop parses each
  inner request and each origin response through its own 32 KiB buffered reader.
  When the origin answered `101 Switching Protocols` the loop fell back to
  relaying the **raw** connections, so anything the header parse had already
  pulled into either buffer was read by nobody — and a 101 is bodyless, so
  closing the response body drained nothing. An origin that emits its 101 and
  its first frames together, which is the ordinary shape for a server with
  something to say immediately, had those frames swallowed by the response
  parse and then dropped. Because WebSocket frames are length-prefixed the peer
  did not merely lose them: the relay resumed at an offset that is not a frame
  boundary, so payload was read as a frame header. Measured through the real
  path, a client due three frames received **none of them**; with one frame
  pipelined and one sent live it received the **live** frame where it was still
  waiting for the first; and on the client leg the mirror case left the origin
  blocked for a message it had already been sent, holding the session for the
  full one-hour idle bound with two goroutines, two descriptors and the client's
  per-IP limiter slot. There was no log line, no metric and no alert — it
  presented as "WebSockets are flaky behind the gateway". Both legs are now
  relayed through their buffered readers, with the connections kept as the
  idle-deadline anchors so the existing idle bound is unchanged; this adds no
  per-tunnel memory, because a buffered reader is copied through its own buffer
  rather than a pooled one. The same file already solved this twice, on the
  plain-HTTP WebSocket path and on the CONNECT bypass path, each with a comment
  naming the bug class. Nothing that passes uninspected changed: these bytes
  arrive after the 101, at a point this path relays raw by design, and every
  enforcement check has already run.
- **Enabling HA no longer writes part of the join token into the audit log
  (SEC-HATOKEN-AUDIT-1).** The `cluster.ha-enable` entry carried the token's
  first 8 hex characters. The audit log is readable at the viewer role and is
  exported, and the token is the sole HASync credential. The entry now names the
  token as `token_sha256=<16 hex>`, a prefix of the `token_sha256` in the HA
  promise record, so an enable can still be correlated with the token in use.
  Entries written before the upgrade keep their prefix; 32 of the token's 256
  bits are not enough to recover it, so no rotation is required.
- **The image's default command now persists the admin roster.** The
  `Dockerfile` `CMD` passed no `-ui-users-file`. A container started with the
  image's own command (`docker run`, Kubernetes, or any orchestrator that does
  not override it) kept the setup-wizard admin in memory only. Every restart
  then reopened the first-run bootstrap window, which grants **unauthenticated
  RoleAdmin** to anyone who can reach the admin port. On a real binary started
  with the CMD's flags, an unauthenticated `GET /api/policy` returned 401
  before a restart and 200 after it. The CMD now passes
  `-ui-users-file /data/ui_users.json`, the same path `docker-compose.yml` uses
  and `--reset-password` already defaults to. Compose deployments were not
  affected. An existing `docker run` deployment has no roster on disk yet, so
  its next start shows the setup wizard once; complete it right after
  upgrading.

- **A YARA rule reload no longer loosens the in-flight cap (CHAOS-137).**
  `LoadDir` ended with a blind reset of the in-flight regex gauge. That gauge is
  the live count of running matches, booked and given back one for one, so the
  reset raced the releases still owed by abandoned matches and left the counter
  **negative** by that many — permanently, until the next reload. The
  saturation gate decides with `inflight < max_inflight` and that gauge is its
  only backstop, so a negative counter admitted that many concurrent matches
  **past the configured cap**, and the 80 %-of-cap warning was delayed by the
  same margin. Every rule create and delete reloads, so editing one rule was
  enough. The reload now writes the counter not at all: it is self-balancing,
  because every match gives its slot back exactly once. Capacity decisions
  additionally read it through a clamp that can only tighten and that **counts**
  any correction, surfaced as `yara_inflight_underflows` on the scan status and
  the Security panel (critical at one — the right value is zero). `yara_inflight`
  itself still reports the raw number, so a counter that has gone wrong is
  visible rather than laundered.

### Changed

- **`trusted_proxy_cidrs_saved` is now written only when the trusted-proxy
  CIDRs are saved (ADR-0066 RC3, owner decision "per-setting, align trust").**
  Every admin-settings save used to write it, so after any GUI change (a
  session timeout, OTLP, the metrics token) the trusted-proxy list live at that
  moment, usually empty, replaced `proxy.trusted_proxy_cidrs` and
  `-trusted-proxy-cidrs` on every later start, and a change to them was
  ignored. It is now written only by `POST /api/settings/network` (the Network
  & TLS page), whose request always carries the list. A list saved there, an
  empty one included, still replaces the YAML and CLI value on every start.
  - **Upgrade.** A file that already carries `trusted_proxy_cidrs_saved: true`
    keeps it and stays authoritative, even when an earlier build wrote it
    during an unrelated save: such a file cannot be told apart from a
    deliberate save, and this build never clears a persisted admin choice. To
    return the list to `config.yaml`/CLI ownership, stop the node and remove
    `trusted_proxy_cidrs_saved` from `admin_settings.json`.

### Added

- **Diagnostics says when PAC exception governance records were lost at startup
  (Product Experience).** A corrupt or unreadable `pac_exceptions.json` made the
  governance store start empty, so every DIRECT bypass suddenly read
  `ungoverned` with only a server-log line explaining why. The new
  `pac_exceptions_load_failed` warn row on Infrastructure → Diagnostics states
  it and points to re-entering governance from the DIRECT Bypass Inventory card.
  Report-only; the served PAC and the store's load behavior are unchanged.
- **Diagnostics names a scan sidecar whose window is narrower than this node's
  (Product Experience).** When the remote scan sidecar refuses a body as larger
  than its own `security.max_scan_mb` window (HTTP 413), the node forwards it
  unscanned (fail-open, unchanged). That was counted only in the shared
  `stat_scan_skipped` figure, which also counts bodies larger than the node's
  own window, so telling a fleet misconfiguration from an accepted cost meant
  querying the sidecar's `/health` by hand. A new `scan_sidecar_window_narrower`
  warning shows the refusal count, how long ago the latest was, and the size
  the sidecar must accept. It clears 24h after the last refusal. Report-only:
  scanning, windows and posture are unchanged.

- **Rules that share a priority can be fixed from the Policy panel.** When the
  `policy_priority_ties` Diagnostics row warns, drag and move refuse the tied
  rules, and the only remedy was a hand-written `PUT /api/policy?priority=`
  call or an exported file edited and re-imported. Editing the first rule
  listed at a shared priority now shows a Priority field and suggests a free
  priority that keeps the current evaluation order; the other tied rules point
  to it. The Edit button now opens the rule on its own row instead of the
  first rule stored at that priority. The save uses the existing endpoint, its
  version fence and its no-new-tie check; nothing is renumbered automatically.
- **The health report says when `CULVERT_CA_PROVENANCE` was rejected.** A
  value other than exactly `culvert-managed` or `imported` (for example
  `culvert_managed` or `Culvert-Managed`) was logged once at boot and ignored,
  leaving a record-less inspection CA unclassified and never renewed, while
  the report kept telling the operator to set the variable they had already
  set. A report-only `inspection_ca_provenance_unrecognised` WARN row now says
  the value was ignored, names the accepted spelling a near miss most likely
  meant, and never echoes the raw value. Classification and renewal are
  unchanged.

- **A leader arms the publication gate when its standby states a lineage it
  does not know (ADR-0064 part D7b), state only.** A standby that preserved a
  commit now states that commit's lineage, version and ancestry record on
  every HA sync. If any lineage in it is unknown to the leader (the leader
  never led or followed it), or the statement cannot be read, the leader
  starts a new configuration lineage and arms the gate for it, both on disk,
  and only then acknowledges. The standby stores the acknowledgement in
  `ha_preserved_ack.json` and stops stating that commit; a new preservation
  is stated again. A failed arming is not acknowledged and is retried on the
  next sync; it never fails the sync. `GET /api/cluster/ha` shows whether
  the preserved commit was acknowledged (`preserved_snapshot.acknowledged`).
  This closes a legacy split brain healed by reconfiguring the other leader
  as a standby, which nothing else armed.

- **A demoted HA leader preserves its last commit (ADR-0064 part D7a), state
  only.** When a leader leaves the leader role and begins resynchronising from
  the new leader, it first writes `ha_preserved_snapshot.json` beside its
  ancestry record: the exact committed bytes of its last commit, with their
  own lineage, version, digest and provenance tag, and its ancestry record as
  it stood. A node that never led in this process preserves nothing new. A
  failed write never holds the resync. `GET /api/cluster/ha` shows the
  preserved tuple (`preserved_snapshot`). Nothing served depends on it yet.

- **An operator's leadership assertion on a restarted legacy HA leader arms
  the publication gate (ADR-0064 part D6e), state only.** `POST
  /api/cluster/ha/promote` on a revalidating node now arms the gate, on disk,
  before the assertion's new term is saved, because an assertion is not
  evidence that the standby did not lead meanwhile. If the gate cannot be
  written the assertion records nothing and is refused. Resumes on the
  standby's evidence arm nothing.

- **A running leader that re-acquires its lapsed lease arms the publication
  gate in place when another node may have led meanwhile (ADR-0064 part D6d),
  state only.** Lease recovery now decides from the same lease history as a
  restart: after another holder, an unreadable history, or a grant for a
  lineage this node never opened, it starts a new configuration lineage and
  arms the gate for it, both on disk, before write authority returns. If the
  arming cannot be written the recovered lease is dropped and the recovery
  retries. A recovery after this node's own grant arms nothing.

- **A lease-mode leader restart arms the publication gate when another node
  may have led meanwhile (ADR-0064 part D6c), state only.** Every lease grant
  now records the lineage it is for in the etcd lease history key. A restarted
  leader arms the gate, before its leader role is visible, when that history
  shows a grant to another node, or a grant to this node ID for a lineage it
  never opened (a copy restored from backup), or cannot be read. An etcd role
  granted only the exact lease key (so the history key is refused) arms on
  every resume and logs the fix: grant the role the lease key's prefix. The
  first resume after this upgrade arms once, because earlier grants carry no
  lineage. A gate that cannot be written refuses the resume, which is retried.
  Because a grant replaces the history it is judged by, each resume and lease
  recovery first records its grant as pending (`ha_lease_pending.json`), so a
  decision lost to a refused write, a crash or a recovery still arms on the
  next resume; if that record cannot be written, nothing is acquired. The
  arming disarms by itself as in D6b. Nothing served depends on it yet.

- **The publication gate arms on promotion (ADR-0064 part D6b), state only.**
  Every promotion arms the gate, durably in `ha_publish_gate.json` beside the
  ancestry record, before it takes the lease; a gate that cannot be written
  refuses the promotion, which stays retryable. The gate disarms automatically
  once every enrolled data plane has reported a trusted version since the
  arming, on demotion, and when a promotion does not complete; HA genesis
  starts unarmed. Arming and disarming are audited (`ha.publication_gate.arm`,
  `ha.publication_gate.disarm`). `GET /api/cluster/ha` shows the armed state,
  the promoted-from segment and the disarm progress. Nothing served depends on
  the gate yet: its serving rules land with the operator release.

- **Alerts on data-plane provenance conditions (ADR-0064 part D5b).** Two new
  webhook events, with Alerts-panel checkboxes:
  - `publication_gate_not_ancestry`: data planes hold a validly tagged version
    this control plane never received (unreplicated commits of a previous
    leader, or a split brain).
  - `publication_gate_contradiction`: a data plane's tag contradicts the
    ancestry record (restore from backup, memory revert, or key compromise).

  Each pages once on entering, with the node count. `publication_gate_recovered`
  fires only after ten clear minutes, and a flapping condition never re-pages.
  Only nodes that reported within five minutes count. A page is spent only when
  an enabled webhook subscribes to its event, so subscribing during an episode
  still pages. Evaluation runs at most every 15 seconds, off the poll path.

- **The fencing lease records every grant (ADR-0064 part D6a).** Each
  acquire also writes `/culvert/ha/leader-history`, in the same etcd
  transaction as the lease key. That key holds the holder and a caller note,
  and is bound to no lease, so it survives a lapse. The acquire returns the
  previous grant's holder, note and epoch (`halease.HistoryAcquirer`). Nothing
  reads it yet; arming will. If etcd enforces role-based access, grant the
  prefix `/culvert/ha/leader` (see `docs/operator/ha-lease-failover.md`). A role
  granted only the exact lease key, which was enough before, still elects a
  leader: the acquire falls back to the lease key alone and reports the history
  unrecorded. The test fake can now model revision gaps.

- **The control plane classifies what each data plane says it holds
  (ADR-0064 part D5a).** Every `GetConfig`, `GetConfigDelta` and heartbeat
  report is classified against this node's ancestry record and provenance
  keyring: holds nothing, trusted, not ancestry (a validly tagged version this
  node never received), contradiction, or unknown. One in-memory entry per
  node (bounded at 4096, with an overflow count), pruned when the node is
  removed, re-enrolled or revoked. `GET /api/cluster/ha` reports it as
  `publication_gate` (counts, the lineage-less aggregate, up to 50 non-trusted
  nodes, operator lines), and the HA panel shows the lines. Display only:
  nothing served changes. Under `--cluster-insecure` a caller without a
  certificate is accounted to the node ID it states, or its address, and is
  never authenticated.

- **Data planes now report the provenance of the configuration they hold
  (ADR-0064 part D4b).** A data plane keeps the lineage, digest and tag of the
  last snapshot or delta it applied, including across a restart, and states
  them on its config polls and heartbeats. Applying an untagged snapshot
  clears them. A delta is now offered only from a base with the lineage the
  node states, so the same version from another lineage gets a full resync.
  Older nodes and control planes ignore the new fields.
- **Config snapshots now carry their provenance (ADR-0064 part D4a).** Each
  snapshot a control plane commits records the activation lineage that
  committed it, and every copy served to a data plane (full, delta and the
  bootstrap path) carries the digest of the committed bytes and a provenance
  tag over lineage, version and digest. A commit made without a keyring is
  served untagged. The "unchanged" replies now report the committed version
  and lineage. All fields are additive: older data planes ignore them, and
  nothing yet acts on a tag.
- **HA standbys now receive the leader's provenance keyring (ADR-0064
  part D, step 3c-2b; nothing uses it yet).** The HA bundle carries the
  keyring encrypted with the HA token, bound to its own field, so it cannot
  be opened under another token or as another field. The leader re-encrypts
  it only when the keyring changes. The standby adds the leader's keys to
  its own and saves the result next to its cluster CA before applying
  anything else from the bundle. If the keyring cannot be opened or saved,
  or the standby's own keyring is unreadable (it is never overwritten), the
  standby logs it, still applies the bundle's policy and revocations, and
  retries every 15 minutes or when the leader's keyring changes. It cannot
  be promoted while its own keyring is unreadable. A leader on an older
  build sends no keyring, and the standby keeps its own.

- **Control planes now hold a provenance keyring (ADR-0064 part D, step
  3c-2a; nothing uses it yet).** Each control-plane activation loads
  `provenance-keyring.json` from the cluster CA directory, or generates it
  on the first activation of this build. It is stored like the cluster CA
  key: encrypted under the same KEK when `CULVERT_CLUSTER_CA_ENCRYPT` is
  set, with the same migration of a plaintext file. A keyring that cannot be
  read or decrypted is never replaced. On an HA-configured node, a keyring
  that cannot be loaded or saved stops the node from becoming a control
  plane (and is held HA-gated), and HA enable or a promotion is refused
  before taking the fencing lease; a standalone node logs it and
  continues. `--backup` archives the keyring with the CA, and a trust-root
  restore restores it; an archive without one keeps the live keyring.

- **Each configuration commit now records a digest of the exact bytes it
  committed (ADR-0064 part D, step 3c-1; no behavior change).** The commit
  is stamped with its version and time before the existing size check
  measures it, and SHA-256 over those bytes is kept beside the published
  snapshot for the publication gate. No extra marshal is made. The HA
  first-publish preflight now measures the snapshot as it will be
  committed (with its version and time), so it refuses a snapshot whose
  first commit would exceed the size budget, instead of passing it.

- **An HA standby now records whose configuration history it holds
  (ADR-0064 part D, step 3b).**
  - The leader's HA bundle carries its lineage and ancestry record (both
    omitted by older builds, which newer standbys accept).
  - Before applying a bundle from a leader it does not already follow, a
    standby writes `ha_ancestry.json` as resyncing (trusting nothing); if
    that write fails the bundle is not applied and the next poll retries.
    After the apply is durable in every store and in the standby bundle
    file, the record follows the leader's, capped at the version just
    applied. A leader on an older build leaves the standby's record
    resyncing, and so does a restart whose bundle replay did not restore
    what the record followed.
  - Nothing decides by the record yet; the publication gate will.

- **The control plane now records which configuration versions it issued,
  per activation (ADR-0064 part D, step 3a).**
  - Every control-plane activation, HA promotion and HA enable opens a new
    lineage, and every configuration commit while leading is written to
    `ha_ancestry.json` (beside the version floor) before data planes can
    see it. A node that stops leading stops recording on that lineage.
    Nothing decides by the record yet; the publication gate will.
  - On an HA-configured node, a lineage or commit that cannot be written is
    refused: a promotion stays standby; a boot activation does not start
    the Control Plane and holds the node HA-gated (leader-gated requests and
    distributed configuration changes refused, `/healthz` 503) until it is
    restarted with working storage; the commit is rejected, and its
    `config_snapshot_rejected` page names the record, not the snapshot size;
    HA enable fails. A standalone node logs the failure and continues.
  - The version counter refuses a commit at the top of its range instead of
    wrapping.

- **Foundations of the HA publication safety gate (ADR-0064 part D, steps 1
  and 2; no behavior change).**
  - `internal/ancestry`: the record of which configuration versions, per
    control-plane activation, are ancestors of what a node holds. The gate
    decides by it (an allowlist) instead of by version numbers.
  - `internal/provenance`: the tag that proves a control plane really
    committed a version, so a data plane's report can never make it act on
    a version that was not issued.
  - Neither is wired yet. ADR-0064 now carries part D's design (revision 3,
    from draft PR #2146) and the implementation status.

- **A configuration commit is no longer recorded durable while a session
  secret or cluster enrollment change is still unwritten (durability
  workstream, generation race part 3b).**
  - The session secret and `cluster.json` now count their changes, and
    `config_store_durability` names them while memory is ahead. Every
    configuration store on the durability ledger is now tracked.
  - Node heartbeats and connected/disconnected status are not counted: they
    change every few seconds, are not configuration, and would keep
    `cluster.json` listed almost permanently.
  - A session key that lives only in memory by design (the boot key, an
    environment override, a data plane's received key before any rotation is
    persisted) is not counted either: there is nothing to write.
- **A configuration commit is no longer recorded durable while an SSL bypass
  or DPI change is still unwritten (durability workstream, generation race
  part 3a).**
  - The SSL bypass list and the DPI patterns and bypass hosts now count
    their changes like the other stores, and `config_store_durability` names
    their files while memory is ahead.
  - Saves of the SSL bypass list now run one at a time. Before, two saves
    could overlap and the older snapshot could be renamed last, silently
    dropping the newer change from disk.
  - A reload that races a save of these files is not recorded durable.
  - The session secret and `cluster.json` follow.
- **A configuration commit is no longer recorded durable while a policy,
  category group, decryption profile, URL category or category override
  change is still unwritten (durability workstream, generation race part
  2).**
  - These five stores now count their changes the way the blocklist and
    threat feed do, and `config_store_durability` names their files while
    memory is ahead.
  - They change memory first and roll back when the save fails or the change
    is refused. A rollback of a store whose memory matched its file before
    the change is not reported; one over an unsaved change still is. Loading
    a file is not a change; a load that assigns IDs or migrates values is,
    until its save lands.
  - Policy rules rolled back after a failed save stay listed until the next
    policy save (the failed save is already reported).
- **A configuration commit is no longer recorded durable while a blocklist or
  threat feed change is still unwritten (durability workstream, generation
  race part 1).**
  - Before, a commit that captured a store's new memory while that store's
    save was still running was recorded durable, and stayed so if the save
    then failed: the durability ledger learns a save's outcome only when it
    ends.
  - The blocklist (main file and `.manual` sidecar) and the threat feed
    database now count each change to their memory and the change their last
    landed write held (`internal/storegen`). While memory is ahead of the
    file, `config_stores_durable` is false, the commit record's
    `stores_durable` is false, and `config_store_durability` names the file.
  - Every configuration store the ledger tracks now declares how this window
    is closed for it; the remaining stores (SSL bypass, DPI, session secret,
    `cluster.json`) are named pending and follow.
  - Saves of one blocklist file, and of the threat feed database, now run
    one at a time. Before, a feed merge and an admin edit could save at
    once and the older snapshot could be renamed last, silently dropping
    the newer change from disk.
- **A promoted standby makes the configuration it adopted durable
  (durability workstream PR8).**
  - Before, a node promoted from standby enforced and published the leader's
    memory-only settings (default action, IP filter, rate limit, rewrite
    rules, base URL, OTLP) but never wrote them, so a restart as leader came
    back on its own pre-promotion settings and published those fleet-wide.
  - `promote()` now saves `admin_settings.json` once, after the lease grant
    and before the Control Plane activation's first publish. Every promotion
    path is covered, including a demoted ex-leader re-promoting.
  - A promotion waits for a bundle apply already in progress, and the sync
    loop applies no bundle once a promotion has begun, so the handover and
    the activation's first publish never see a half-applied bundle.
  - A failed save never refuses the promotion: it is logged, and the
    durability ledger keeps leader commits recorded not durable until a
    later save lands. Syncing a bundle still never writes the file.
- **An HA standby persists the leader bundle it applied and replays it at
  boot (durability workstream PR7).**
  - Before, a restarted standby rebuilt its memory-only slices (default
    action, IP filter, rate limit, rewrite rules, base URL, OTLP) from its
    own boot settings, not from the bundle it had been serving.
  - The bundle's config is one atomic file,
    `ha_standby_config_snapshot.json`, written once per leader generation
    and replayed in `startHAStandby` before the standby syncs. One file means
    one generation: a restart never mixes slices from different versions.
  - A replay does not mark the node synced, so automatic promotion still
    needs a fresh sync. A file at or below the node's own committed version,
    a corrupt file and an unknown format stamp are not replayed. A failed
    write is reported and does not fail the sync.
  - The file never holds the session signing key; `.session_secret` remains
    its only at-rest copy, so a replay cannot roll back a key rotation.
  - `GET /api/cluster/ha` gains `standby_bundle_replay`,
    `standby_bundle_replay_reason`, `standby_bundle_version` and
    `standby_bundle_durable`; the OpenAPI contract and generated frontend
    types are updated.
  - Data planes and standalone nodes never write the file. A promoted node
    still restarts as leader on its own settings until PR8.
- **`GET /api/cluster/convergence` shows each data plane's configuration
  durability (durability workstream PR6).**
  - New per-node fields: `last_good_version` (the snapshot version a restart
    would re-apply), `stores_durable` (the node's store files are registered
    and their last writes landed) and `durability_reported` (false for an
    older build, whose values are unknown).
  - They travel in the data-plane heartbeat as additive `omitempty` fields
    behind a capability bit, so mixed-version clusters keep working.
    `converged` is unchanged. The OpenAPI contract and the generated
    frontend types are updated.
  - A failed DPI pattern write during a snapshot apply is now logged; it was
    silently ignored. The patterns stay enforced and the ledger marks the
    file.
- **`/healthz` and `GET /api/cluster/ha` report configuration durability
  (durability workstream PR5b-3).**
  - `config_stores_durable`: whether a config commit made now would be
    recorded durable, by the same predicate the commit record uses.
  - `config_restart_trust`: the startup verdict on the commit record
    (`verified`, `unverified`, `no_record`; Control Plane only).
  - The viewer-gated HA status also carries `config_restart_trust_reason`
    and `config_restart_durable_through`; the unauthenticated `/healthz`
    carries the states only. Neither field changes a status code or
    `status`. Additive response fields; the OpenAPI contract and the
    generated frontend types are updated.
- **Each config commit records whether it was durable, and a restarted
  Control Plane reports it (`config_restart_trust`, durability workstream
  PR5a).**
  - Every commit writes `stores_durable` and `durable_through` into
    `cp_config_version.json`, in the same atomic write as the version floor,
    so the version and its durability claim cannot disagree and no extra
    fsync is taken.
  - At startup the record is read back. A new `warn` diagnostics row,
    `config_restart_trust`, appears when it does not show the last committed
    configuration as durable. The row is report-only: no commit is refused
    and `/ready` does not change. Like any `warn` row it holds the
    diagnostics verdict at `warn` until the next restart after a durable
    commit; the verdict gates nothing.
  - Compatibility: older builds read only `version` and ignore the new
    fields. A record written by an older build reads as unverified.

- **Diagnostics now name each configuration store file whose latest save did
  not land (`config_store_durability`, durability workstream PR2).** The
  `storage_path` row reports the data volume as a whole and recovers as soon
  as ANY later write succeeds — typically the config version the same change
  records — so a store whose own save failed (blocklist, SSL bypass, admin
  settings and the rest) was invisible by the time anyone looked. A new
  per-file ledger tracks the configuration-store files registered at startup
  (every store the cluster snapshot captures, plus `admin_settings.json` and
  `cluster.json`): a failed write names the file, and only a later
  successful write to the SAME file clears it. A write whose content landed
  but whose directory sync failed is listed separately ("may not survive a
  crash"); a filesystem without directory sync counts as clean. The new row is
  `warn`, absent while every file is current, lists base names only, and is
  report-only: no save path, HTTP response, readiness verdict (`/ready`) or
  diagnostics verdict changes. A store whose save is durable-or-nothing
  (policy rules, PAC, IdP profiles) is also listed after a failed save, until
  its next successful save, even though its memory was rolled back.

### Changed

- **An autonomous image change now needs evidence that implicates the image
  (`CHAOS-132`, contracts `UPG-901`/`AGT-010`/`AGT-900`).** `/ready` answers one
  question for a load balancer — should this node take traffic? — and the
  maintenance agent read that same answer as if it answered a second one: is
  this image at fault? For four of the five critical rows the two coincide. For
  `clamav` they do not: scanning fails closed (`CHAOS-116`), so a node that
  cannot reach the daemon correctly answers `503` — but clamd is a **separate
  container** over TCP (`-clamav-addr tcp:clamav:3310`) with its own restart
  policy, its own OOM and a ~250 MB signature load, and nothing the proxy image
  does can cause or cure any of it. Measured on the production handler: a
  refused dial gives `503` with `clamav` failing as `critical`, the agent's
  probe reports `ReadyOK=false`, and from there, with no operator in the loop,
  two paths replaced the image. With `runtime_recovery = restore_last_gated`,
  three consecutive samples — **three minutes** at the minimum
  `runtime_health_interval` — put back the image the last upgrade replaced, up
  to twice, which cannot start a daemon in another container and leaves the node
  running an image the operator never installed. And a resumed gate
  (`resume_interrupted_gate`, on by default under converge) wrote
  `rollback_armed` **durably** and tagged and started the previous image in the
  same start — the case a host reboot produces, because Docker's restart policy
  does not honour the compose file's
  `depends_on: clamav: condition: service_healthy` (only `compose up` does), so
  the proxy answers while clamd loads the signatures the compose healthcheck
  allows `start_period: 300s` for, against a probe budget of 30 s (measured:
  `ready_timeout` at 28.0 s after 15 attempts). Each critical `/ready` row now
  carries a **fault scope**, `image` or `environment`, from one table covering
  exactly the critical rows, and `clamav` is the only `environment` one. **No
  verdict moves:** `/ready` still answers `503` for every failing critical row,
  and every maintenance gate an operator asked for — upgrade, image rollback,
  restore and data-rollback health check — still refuses to pass one, whatever
  its scope. Only the two autonomous paths changed: a sample whose every failing
  critical row is environment-scoped is recorded `unhealthy` with the reason
  `not_ready_environment` (the state and the operator's signal are unchanged)
  and counts toward no recovery streak; and a resumed gate that fails that way
  arms nothing, calls no Docker and keeps its record, reporting
  `recovery_required` / `resumed_gate_environment_not_ready` — it does **not**
  adopt the target either. Fail-closed by default: a transport failure, a body
  that is not the readiness JSON, a critical row with no scope (a proxy image
  older than this) or an unknown scope, and any image-scoped failing critical
  row all behave exactly as before, each pinned by a negative control. The
  owner approved the narrowing of `AGT-010`'s trigger on 2026-12-23.
- **The maintenance agent now finishes an upgrade's interrupted health check
  by default (`resume_interrupted_gate`, contract `AGT-900`, ADR-0062 slice
  7).** With `reconcile_on_startup = "converge"`, an upgrade or image rollback
  whose agent died after starting the new image and before its health check
  finished used to be reported (`target_live_ungated`) and the unchecked image
  kept serving until an operator acted. The next start now runs that check
  once, on what Docker shows: only for the image the operation pinned (its
  digest, and the id the restart recorded), with no rollback armed, no other
  start in between and, after a death inside `compose up`, only once Compose
  is shown to have finished. Passed: the image is accepted with no Docker
  change. Failed (including a failing critical readiness row): the image that
  ran before is restored in the same start. Every other case is still
  reported, and the operation is never replayed. **Upgrade note:** an install
  whose `config.toml` does not set the key changes behaviour; set
  `resume_interrupted_gate = false` to keep reporting only.
  `runtime_recovery` stays off by default (`AGT-010`).
- **The maintenance agent now recovers an interrupted upgrade or rollback by
  default (`reconcile_on_startup = "converge"`, contract `AGT-900`).** The old
  default `"off"` only reported such an operation and left the proxy as the
  crash left it, possibly down, until an operator acted. The next start now
  brings back the image that was serving before, finishes a rollback the
  journal proves was armed, or keeps an upgrade that had already passed its
  health gate and digest check; it never pulls and never starts an image that
  has not passed the health gate, and everything it cannot prove safe is still
  reported as `recovery_required`. While Docker does not answer it defers and
  tries again in the same process. **Upgrade note:** an install whose
  `config.toml` does not set the key changes behaviour; set
  `reconcile_on_startup = "off"` to keep reporting only (contract `AGT-004`).
  `runtime_recovery` stays off by default. Made the
  default only after the combined real-Docker qualification of the ADR-0062
  closure (both privilege modes, both image stores, negative controls).

### Fixed

- **Admin URL categories survive a container recreate and are backed up.**
  With no `proxy.url_categories_file`, the Layer-1 URL category store
  defaulted to a working-directory `categories.json` (`/app` in the shipped
  image), so every upgrade that recreated the container discarded admin
  category edits, and `--backup` never captured them. The default is now
  `<dataDir>/categories.json`; a missing store is copied once from a legacy
  working-directory file, which is left in place.
- **Category drift no longer blocks an HA promotion (POL-902, owner decision 4).**
  - Every fenced HA transition first commits the committed configuration,
    unchanged, with only its new fencing epoch.
  - That commit re-checked category references against the node's current
    categories. If a feed update had since dropped a category one of the rules
    names, the commit was refused, the grant was abandoned and the node stayed
    standby on every attempt.
  - The epoch-only commit now skips that one check. Every other check still
    runs, and a full or address publish still checks references.

- **A configuration publish refused for a dangling reference no longer tells
  the operator to shrink a collection.** The cluster's reference check judges
  category names against the node's current category authorities, so after a
  feed generation or an override drops a category that a rule or category
  group names, full publishes, address publishes and HA epoch commits are
  refused. Their `config_snapshot_rejected` alerts carried the size gates'
  advice ("reduce the oversized collection"); they now name the dangling
  reference and say to fix or remove it, or restore what it names. Size
  refusals keep their advice. The refusals themselves are unchanged; what
  should happen on such drift is open (POL-902,
  `roadmap/POL-902-CATEGORY-DRIFT-PROPOSAL.md`).

- **A new priority tie can no longer be installed through a draft commit or a
  replace-mode config import (POL-006, owner decision C: strict priority
  validation).**
  - The draft commit checked each rule against the rulebase excluding its
    own priority, so it never saw a second rule at the same priority; a
    replace import missed two rules at priority 0 or below, such as two
    unnumbered rules, which it installed as a tie at 0.
  - Both now refuse a new shared priority (400, naming both rules; a refused
    commit keeps the draft and a refused import changes nothing). A tie
    already in the running policy for the same rules does not block a draft
    commit. Nothing is renumbered.
  - Merge import and the policy API still give an unnumbered rule a free
    priority. Upgrade note: a replace import of a hand-written backup with
    two unnumbered rules is now refused; number them.

- **A config commit is no longer recorded durable while a store file that
  could not be loaded at startup still holds older content (durability
  workstream PR5b-2).**
  - Several stores keep running when their file exists but cannot be
    loaded: bandwidth, node groups, file blocking and file-type profiles,
    decryption profiles (also when invalid entries were skipped), category overrides and groups, the threat-feed
    database, the blocklist `.manual` sidecar, `cluster.json`, IdP profiles
    dropped as invalid, and state files that could not be moved aside. They
    start with defaults or partial content, so the first commit after boot
    captured memory that a restart would not reload, yet was recorded
    durable because no write had failed.
  - Each such file is now carried by `config_store_durability` until a save
    of it lands, and commits are recorded not durable
    (`stores_durable=false`) for that span. A missing file is not affected.
    Nothing is refused and no load or save behaviour changes; an unreadable
    decryption-profile file is now reported as a load error instead of being
    treated as a first run (the store still starts empty).
  - Known and unchanged: saving such a store replaces its file with what
    memory holds, so its older content is lost unless the file is fixed and
    the node restarted first.
- **A config commit is no longer recorded durable while an admin settings
  save is still running, and a rollback's unsaved settings are reported
  (durability workstream PR5b).**
  - Many admin settings doors save `admin_settings.json` in the background,
    so a publish could commit before that save finished and record the commit
    as durable even when the save then failed. Each save now counts as
    outstanding from the moment it is requested. A publish waits up to 2
    seconds for the saves requested before it, and a commit made while one is
    still outstanding is recorded not durable (`stores_durable=false`).
  - A configuration rollback restores the default action, IP filter and rate
    limit without saving them (CHAOS-46, unchanged). The
    `config_store_durability` row now lists `admin_settings.json` until the
    next admin settings save, and the rollback's commit is recorded not
    durable, so `config_restart_trust` reports it after a restart. No request
    is refused, and `/ready` does not change.

- **SSL-bypass and file-block-extension changes whose save fails no longer
  report success (durability workstream PR3b).**
  - The add and remove doors for both lists answered 200/204 and recorded a
    config version even when the save never landed. A restart then silently
    reverted the change.
  - On a failed write they now take the same response as the blocklist doors
    (PR3a):
    - the change stays applied in memory;
    - the reply is a 500 "… applied in memory but failed to persist";
    - the audit action is `<action>.unpersisted`;
    - no config version is recorded.
  - Enforcement does not change: an SSL-bypass pattern whose save failed is
    live until restart, exactly as it was before this change. Only the reply
    stops claiming it is durable.
  - A healthy save responds exactly as before.

- **Bandwidth-policy and node-group changes whose save fails no longer report
  success (durability workstream PR3c).**
  - The create and delete doors for both stores answered 200 even when the
    save never landed. A restart then silently reverted the change.
  - On a failed write they now take the same response as the blocklist,
    SSL-bypass and file-block doors (PR3a, PR3b):
    - the change stays applied in memory;
    - the reply is a 500 "… applied in memory but failed to persist";
    - the audit action is `<action>.unpersisted`.
  - These doors never recorded a config version, and still do not.
  - A validation refusal is still a 400 that changes nothing, and a healthy
    save responds exactly as before.

- **Admin-settings changes whose save fails no longer report success
  (durability workstream PR4).**
  - The default-action, security (IP filter and rate limit), connection-limit,
    network, OTLP and session-timeout doors saved `admin_settings.json` on a
    detached goroutine and answered 200 before the write finished, even when
    it failed. A restart then silently reverted the change. The default-action
    and security doors also recorded a config version over it.
  - They now wait for the save. On a failed write they take the same response
    as the blocklist and other store doors (PR3):
    - the change stays applied in memory;
    - the reply is a 500 "… applied in memory but failed to persist";
    - the audit action is `<action>.unpersisted`;
    - no config version is recorded.
  - The request now includes the settings write (it carries the IP filter
    list). Other admin-settings writers keep the detached save for now.
  - A healthy save responds exactly as before.

- **Blocklist changes whose save fails no longer report success (durability
  workstream PR3a).** Eight blocklist doors used to return 200/204 even when
  the save failed: add, remove, bulk remove, mode, the unattributed cleanup,
  exception add and remove, and feed delete with `purge=entries`. Most also
  recorded a config version over a file that never landed, so a restart
  silently reverted the change.
  - On a failed write they now answer the same way the DPI and
    threat-allowlist doors already do:
    - The change stays applied in memory, so enforcement is unchanged.
    - The response is a 500 "… applied in memory but failed to persist".
    - The audit action is `<action>.unpersisted`.
    - No config version is recorded.
  - A lost `.sources` attribution sidecar counts as a failure. Without it, a
    restart turns feed entries into unattributed ones, which the cleanup door
    would then purge.
  - A healthy save responds exactly as before.
  - The legacy admin panel already shows a failed response's message, so it
    needs no change. The OpenAPI spec documents the new 500 on each affected
    operation.

- **A resumed health check or startup reconcile that passed with a failing
  degraded readiness row no longer drops the warning (contract `UPG-901`).**
  The upgrade, rollback and restore gates already reported `WARNING degraded:
  <rows>`; the reconcile's readiness probe kept only pass or fail. The record
  now carries `warnings: ["readiness degraded: <rows>"]` in the
  `reconcile.startup` operation result and `GET /v1/status`, and the agent logs
  it. The pass/fail verdict is unchanged. Found by the real-Docker
  requalification of the resume default.
- **An OIDC identity provider with certificate verification turned off is no
  longer invisible.** `tlsSkipVerify` on an OIDC profile was kept in a hidden
  field of the Identity Providers form and reported only by a log line, so an
  operator could neither see nor clear it from the GUI. The form now shows it
  as a "Skip TLS certificate verification (unsafe)" checkbox, the provider card
  marks it "TLS unverified!", and Diagnostics adds an `oidc_tls_unverified`
  warning naming each enabled provider that skips verification (the OIDC
  counterpart of `ldap_tls_unverified`). Authentication behavior is unchanged.
- **Restore now works on the Docker Compose deployment.** A restore commit
  swapped `/data` by renaming the directory itself, with its staging and
  backup directories beside it in `/`. In the shipped compose file `/data` is a
  volume mount point (which cannot be renamed) and the container runs as the
  unprivileged `proxy` user (which cannot create anything in `/`), so every
  commit failed — measured on real Docker: `mkdir /data.staging.…: permission
  denied`, after the proxy had already been stopped. The commit now detects
  that layout and swaps the directory's content inside the volume, under
  `/data/.restore/`, behind the single-writer lock (a restore never runs beside
  a live holder, whatever `CULVERT_ALLOW_MULTIPLE_WRITERS` says). Each file
  taken from the archive is read back and compared with the backup manifest
  before the restore is reported as committed. A restore that fails, or is killed mid-swap, ends with the
  previous content back in place: the next start of the proxy undoes it before
  reading the directory. A `/data` that is an ordinary directory with a
  writable parent is swapped exactly as before.
- **A restore that cannot start no longer stops the proxy.** The maintenance
  agent's `restore.commit` (and `rollbacks` with `mode=data`) now runs the
  restore's read-only dry-run first, with the proxy still serving, and reads
  its new last line (`RESTORE-PREFLIGHT v1 commit=ok|refused …`). An
  unreadable archive, a guard that would refuse, an unwritable volume or too
  little free space fails the operation at the new `preflight_restore` stage
  with the stack untouched. Operations gain that stage in `progress`. With a
  proxy image that predates the line the agent behaves as before.
- **A restore interrupted by an agent restart is now reported instead of
  vanishing.** If the maintenance agent died in the middle of
  `restore.commit` — after `docker compose down`, during or after the restore
  command — the restarted agent answered `404` for the operation, listed
  nothing under `interrupted_operations`, left the audit log at `started`, and
  the proxy stayed down with `compose_stack_up: false` as the only sign
  (measured on real Docker). `restore.commit` is now recorded in the agent's
  crash journal before it runs, and both it and `rollbacks` with `mode=data`
  record each step before taking it. After a restart the operation is
  `failed` / `agent_restart_interrupted`, has one audit entry, and is listed
  in `GET /v1/status` with `restore_stage`, `stack_touched`, `data_changed`
  (`no` / `yes` / `unknown`), `previous_state`, `restart_safe` and an
  `operator_action` for that stage. `unknown` is reported whenever the commit
  command was started and the agent cannot vouch for the result, including a
  commit that returned an error. The agent still changes nothing by itself: it
  does not start the stack, repeat or undo the restore, with or without
  `reconcile_on_startup = "converge"`. The entry is cleared by a later restore
  or data rollback that commits and passes its health check (or by a later
  upgrade or image rollback, as before); a restore never clears an interrupted
  upgrade's entry. If the journal cannot be written the restore now stops
  before `compose down`, or before the commit command; and a commit that
  succeeded but could not be recorded ends `failed` / `command_error` with
  `result.restore_committed: true` rather than as a plain success. New in the
  API, all additive: the fields above, `result.restore_committed` on
  `restore.commit`, and the reconcile reason `restore_window_manual`. See
  docs/operator/release-management-agent.md.

### Security

- **A source-address sweep can no longer grow the admin-plane rate-limiter
  tables without limit between janitor passes.** The admin API limiter is
  charged in the security middleware, ahead of the session check, and the
  Basic-auth failure limiter by any caller that submits credentials — so each
  holds one entry per distinct client address an UNAUTHENTICATED caller
  presents, and an IPv6 source makes distinct addresses free. The only bound
  was the 5-minute cleanup pass, which also scanned the whole table under the
  mutex every mutating admin request takes. Measured in the package at
  1 000 000 addresses: 125 MiB of reachable heap, a 205 ms sweep holding that
  mutex, and 53 MiB still held afterwards (a Go map never returns its
  buckets). Each limiter is now capped at 65 536 windows: expired windows are
  dropped as new ones start, and at the cap the oldest window is evicted
  rather than the new address refused — a full table must not lock
  administrators out of the mutating API, and forgetting a count early gives a
  flooder nothing, since every one of the addresses it needed to fill the
  table already carries its own full allowance. The same flood now retains
  11 MiB, the sweep is 4–8 ms, and the janitor returns the table's memory once
  the flood has drained. Rate decisions below the cap are unchanged (pinned by
  a differential test against the previous implementation).
- **An `https://` URL on the threat feed was still delivered on an inspected
  host in the domain allowlist.** The exact-URL check ran only for plain HTTP,
  never for the requests decrypted inside an inspected tunnel. The feed's
  domain entry usually refused the connection first; on an allowlisted host it
  does not, so the listed URL was fetched. The check now runs on every
  decrypted request before the origin is contacted. **Behaviour change:** such
  a URL is refused with 403 and logged as `THREAT_BLOCKED`; the rest of the
  allowlisted host is unaffected. A feed entry still matches only its own
  scheme. Proven by
  `TestInspectURLThreat_ListedURLIsRefusedBeforeTheUpstreamIsContacted`.

- **Adding `Upgrade: websocket` and `Connection: Upgrade` to a plain-HTTP
  request reached a URL on the threat feed.** The two headers exempted the
  request from the full-URL threat check, so the proxy dialled the listed
  server and sent it the whole request, body included, before checking
  anything. If the server declined the upgrade the client saw a block page,
  but the request had already been delivered; if it answered `101` it was
  given a raw two-way tunnel. The URL check now runs for upgrade requests
  before the origin is dialled. **Behaviour change:** a WebSocket upgrade to
  a URL on the threat feed is refused with the block page. Proven by
  `TestWebSocketUpgradeHeaders_DoNotBypassURLThreatBlock`.
- **An admin-console session cookie no longer authenticates proxied traffic.**
  The console cookie (`ps_ui_session`) and the proxy session cookie
  (`ps_session`) share one signing key and one payload, so a console token
  copied into `ps_session` was accepted by the proxy as an authenticated
  identity with source `local`. Any console account could do it, a read-only
  viewer included, although such an account has no proxy credential. The
  proxy now refuses a console-minted token; the console already refused the
  opposite direction. Proxy sessions issued by OIDC or SAML are unaffected.
- **Deleting an account revokes its sessions for as long as they could last.**
  The revocation lasted for the session timeout in force at the deletion. If
  the timeout had been lowered since the account logged in, its cookie outlived
  the revocation, and re-creating the username let the old cookie in. The
  revocation now covers cookies issued under the earlier, longer timeout, and a
  repeat deletion never shortens it. Known limit: the earlier timeout is
  forgotten at a restart.
- **A URL on the threat feed is blocked however its path is spelled.**
  `/dl//payload.exe` and `/dl/./payload.exe` did not match a listed
  `/dl/payload.exe`, on plain HTTP and inside inspected tunnels alike.
- **An interim response no longer mispairs replies on an inspected HTTP/1.1
  connection.** A `100` or `103` from the origin was delivered as the final
  response, so every later response was scanned and logged against the wrong
  request. Interim responses are now dropped, which also drops `103 Early
  Hints` preload hints under inspection.
- **Uploading an unusable inspection CA no longer replaces the working one.**
  A CA that is expired, not yet valid, or whose key usage forbids signing
  certificates was accepted and written over the active CA. Inspected
  connections then failed, and with an expired one the next start came up with
  no CA. The upload is now refused with the reason.

- **A URL-category pattern written as a Unicode domain name, or with
  surrounding whitespace, now matches its destination.** Category patterns are
  stored as typed (the category API, config import and rollback, cluster
  apply and the legacy SaaS merge keep them verbatim), and the category store
  indexed them lower-cased only while every request host is IDNA-normalised.
  So a pattern such as `bücher.example`, or ` blocked.example ` pasted from a
  list, matched no traffic in any spelling, and a Block or Drop rule over that
  category enforced nothing (fail-open), on both the category and the
  category-group path. For built-in categories the signed-feed view already
  matched those patterns, so the decision also changed with whether the view
  was armed. The store now indexes every pattern in the request's canonical
  form (`hostutil.NormalizeHost` of the trimmed pattern), the form the view
  uses; stored patterns, the persisted file, the cluster wire form and the
  category fingerprint are unchanged. Patterns that do not IDNA-encode are
  indexed as before, and a blank pattern names no host.

- **A legacy HA leader no longer resumes leadership on its saved role alone
  (ADR-0064 part C).** Without a fencing lease, a leader that restarted read
  `role: leader` from `ha_config.json` and led again — also when its standby
  had promoted while it was down. It now resumes only on evidence: no standby
  ever synced from it; its standby **promises** not to promote for 60 seconds
  (granted on the standby's own poll, persisted by the standby before it is
  sent, authenticated with the HA token both ways), and the node commits
  within 45 seconds of asking, measured on its own clock; or an operator
  asserts it with the promote endpoint (audited, with a warning).
  If the configured peer answers as leader of any term, the node joins it as
  standby by itself. That the peer cannot be reached is never evidence.
  **Operator-visible effect:** until authority is established the node holds
  no HA role: `GET /api/cluster/ha` shows `authority: revalidating`, `/healthz`
  is 503, leader-gated cluster RPCs and CA issuance are refused, and changes to
  distributed configuration are refused — the admin API answers 503
  `ha_write_hold` (identity-provider profile mutations included; reads, logins
  and the HA endpoints are not) and a SIGHUP reload skips them. The same hold
  applies while `ha_config.json` cannot be read. The hold is
  per route: settings that belong to the node itself (upstream proxies, log
  level, syslog, metrics token, admin-UI allowlist, alert webhooks, OCSP,
  YARA, scanner settings, certificates, CDR instances, release dispatch)
  stay writable. The proxy
  keeps serving its last configuration. While a legacy standby holds such a
  promise it does not promote — automatically or on a manual promote, which
  answers 409 `promise_pending` with the remaining time unless the request
  carries `{"break_promise": true}` (audited; use it only when the leader is
  known to be down) — and does not page for a manual failover; when a promise
  ends without a sync the standby needs three fresh failed rounds. An
  auto-failover standby promises for at most 5 minutes per episode. The HA
  status shows `promise_status` on the leader and `promise_remaining_s` /
  `promise_refused` on the standby. The leader accepts a promise from the
  standby on record, from its advertised IP or from the IP its syncs were
  observed from (`standby_observed_ip`, for a multi-homed or NATed standby);
  an ignored promise is shown with the reason. A standby whose observed IP was
  never recorded (an address recorded by an older build) or that changed is
  still ignored until it syncs again. The break of a promise is audited
  (`cluster.ha-promise-break`) when it happens, also if the promotion then
  fails. **Upgrade the standby first:** an older
  standby never promises, so a new legacy leader beside it waits for the
  standby's own failover (then joins it) or for an operator. An operator's assertion still asks the
  peer first, on the scaled sync deadline: if it answers as leader the
  request is refused (409) and the node joins it; if it answers without
  leading (starting, refusing, slow) the request is refused (409) with a
  retry message. Otherwise it starts a new term two above the old one (never
  the standby's promotion term) with no standby on record, so later restarts
  resume without an operator, and keeps the former standby as an address to
  ask, so a wrong assertion heals by joining that peer once it answers as
  leader.
  It fails closed: it never resumes by itself on time alone, and a standby's
  poll is never evidence by itself. The distributed-configuration hold is armed at boot, before the Control
  Plane listener (and, after a failed first bind, the admin API) can take a
  request. Every step that commits a leadership decision (exposing the
  leader role, adopting a peer and entering standby, persisting a scope or
  config) re-checks it atomically with its effect: an HA transition since the
  attempt began refuses it, and a decision past its deadline is not applied
  (the node stays revalidating), so a resume that stalls while the standby
  promotes never leads beside it, and a probe in flight across a fresh
  **Enable HA** no longer turns the newly enabled leader back into a standby.
  **Enable HA** is refused (409) on a node that already holds an HA role, and
  a standby's config save no longer overwrites a transition that overtook it.
  The probe's deadline is sized from this node's own published snapshot
  (15 s to 300 s). A peer that rejects this cluster's HA token is not gone
  for a restart either; the refusal names the safe exit (redeploy this node as
  a standby of the node that leads; take HA off only once that node no longer
  serves the fleet). Legacy mode still cannot guarantee a single
  leader; the fencing lease is the supported way to get exclusive leadership.
  The HA panel offers the assertion while revalidating and hides the
  fresh-enable form. An assertion whose new term was saved but whose resume
  failed is audited as recorded (409 "promote incomplete"), since the next
  check resumes leadership under it without a further assertion. A SIGHUP reload during the hold skips only the
  distributed settings and still applies node-local ones. A publish refused
  because the node does not lead no longer raises the "config snapshot
  rejected — reduce the oversized collection" alert. This revalidation does not apply
  in lease mode, where the lease decides.
- **A control plane that holds the leader role without the fencing lease no
  longer serves configuration.** A restarted leader that the lease refused,
  with no standby to rejoin, kept the leader role read-only but still answered
  config polls and standby syncs from the snapshot it held. The lease is the
  authority: such a node now answers `GetConfig`, `GetConfigDelta` and `HASync`
  with `Unavailable` (`CULVERT_PUBLISH_NOT_AUTHORIZED`), publishes nothing and
  refuses configuration changes (503 `ha_write_hold`; a SIGHUP reload skips the distributed settings).
  Data planes keep their last applied configuration, as on any failed poll. A
  data plane that has never received a configuration cannot get its first one
  from such a node. A legacy standby counts that answer as a live leader for
  at most half the freshness window.
- **The record that a standby has synced is durable before the first bundle
  leaves, and stays.** `standby_synced` is written to `ha_config.json` before
  the leader answers its first `HASync`, serialized so that an overlapping
  second sync waits for it, independent of the standby-address record, and
  scoped to the leadership (HA token and term) it was recorded under. Every
  writer of `ha_config.json` is now serialized and carries a role-transition
  generation; a resume persists what it loaded before the leader role is
  visible. Previously a resume's last save could overwrite the record made by
  the first sync it served. A leader that cannot write the record answers
  `Unavailable` marked `CULVERT_LEADER_REFUSED`, which a standby counts as an
  answer from a live leader (as it does a rejected HA token) instead of as an
  unreachable one: a disk fault on a healthy leader no longer promotes its
  standby.

- **SOCKS5 now checks the threat-intelligence feed, and no longer accepts the
  admin-console credential (SWG-901).** A SOCKS5 CONNECT to a domain on the
  threat feed was served; it is now refused, in every policy mode. SOCKS5
  username/password authentication had its own check, which accepted the admin
  account's console password and ignored directory users in an LDAP profile.
  It now uses the shared proxy credential resolver, restricted to providers that
  can check a username and password directly (LDAP), and never the admin
  account. See "Changed (breaking)" below for every behaviour difference.

- **A plain-HTTP WebSocket upgrade no longer forwards the client's proxy
  credential to the origin.** `handleWebSocket` serialised the client request
  to the origin without the hop-by-hop strip the plain-HTTP and SSL-inspect
  paths apply, so `Proxy-Authorization` — the local/LDAP password or OIDC
  token the client presented to Culvert — reached whatever origin the request
  named, in cleartext, whenever the request carried `Upgrade: websocket` and
  `Connection: Upgrade` (whether or not the origin upgraded). The path now
  strips hop-by-hop headers and restores only the `Connection: Upgrade` /
  `Upgrade` pair. Operators whose users authenticate with Basic proxy
  credentials and use `ws://` destinations should consider those credentials
  exposed to those origins.

- **A session secret rotated from the admin GUI now survives a restart.**
  `POST /api/session-secret` installed the new key in memory and returned 200,
  but nothing wrote it down, so a restart went back to `session_secret` from
  `config.yaml` or a random key. A YAML key the operator had rotated away from
  became valid again. The rotated key is now written to its own node-local
  file, `<dataDir>/.session_secret` (mode 0600, atomic write). Start-up order
  is now `CULVERT_SESSION_SECRET` > the persisted rotation > `session_secret` >
  random. A start where the environment variable shadows a persisted rotation
  logs that it does, and so does a start on a file whose mode allows group or
  other access (the key is still used: chmod it to 600 and rotate).
  - If the write fails, the door answers 500 "session secret applied in memory
    but failed to persist" and audits `settings.session_secret.unpersisted`.
    The new key stays in effect.
  - With `CULVERT_SESSION_SECRET` set, a rotation still answers 200, now with
    `"overridden_by_env": true`; the audit detail and the legacy UI warn that
    the environment variable wins at the next restart. `GET` adds
    `"persisted"`, and the status line no longer says "random key" after a
    rotation.
  - A rotation is refused with 409 on an HA standby and on a managed data
    plane: both take the key from the leader, so rotate there.
  - **Keys from the leader keep the file on the cluster key.** An HA standby
    always persists the key in the leader's bundle, so a promoted standby
    restarts on the cluster key, not on YAML or random. A node that already
    holds `.session_secret` (for example a former leader) rewrites it to the
    key it receives, so its own older rotation can never come back when it
    restarts. A data plane without the file does not create one; its
    last-good snapshot already carries the key. A node with
    `CULVERT_SESSION_SECRET` set never writes a received key. A failed write
    on these paths keeps the key in memory, is logged and degrades storage
    health; it never fails the sync.
  - **A node that was down during a rotation** boots on its own older key
    until its first sync. After it rejoins, confirm it has synced. A manual
    promotion of an unsynced node distributes that older key; the promotion
    warning now says so, and you should rotate right after it.
  - **A persisted file that cannot be used fails closed.** The node does
    **not** fall back to the config-file key. It starts with a random key,
    which invalidates every session.
    - A corrupt file is quarantined to `.session_secret.corrupt.<ns>` and
      raises the `state_file_session_secret` row on `/ready` (non-gating) and
      in diagnostics, plus the `state_file_corrupt` alert. Later starts keep
      failing closed to a random key, never YAML, while a quarantined copy
      exists and no valid file replaced it.
    - An unreadable file is left in place and raises the diagnostics row and
      the alert only, not `/ready`.
    - To recover, rotate from the GUI on the leader (a data plane or standby
      recovers when it next receives the cluster key) or set
      `CULVERT_SESSION_SECRET`. A successful rotation or received key deletes
      the quarantined copies and clears the row (also when the copy could not
      be made, for example on a read-only data directory); if the deletion
      fails, delete `.session_secret.corrupt.*` by hand after a valid key is
      in place.
  - The file is never in `admin_settings.json`, a config export, a config
    version, a support bundle or a backup. A restore refuses an archive that
    carries it and keeps the node's own. After a disaster-recovery restore
    onto a fresh node, rotate the key: the archive's `session_secret` may be
    one you rotated away from.
  - **Upgrade notes.** After you rotate once from the GUI, editing
    `session_secret` in `config.yaml` no longer changes the key; rotate from
    the GUI, or delete `.session_secret`, to go back to the YAML key. **If you
    downgrade** to a release without this change, a rotation made there is
    not persisted while the older `.session_secret` stays on disk; upgrading
    again would bring back that older key. Delete `.session_secret` before
    upgrading again, or rotate again right after the upgrade.

- **A category-group Deny rule now blocks a host whose category lists it with
  a trailing dot.** A category host entered as `example.com.` (the same name
  as `example.com`) made the host a member of the category but classified it
  as no category, and a `destCategoryGroup` rule decides from the
  classification first, so a group Deny rule forwarded traffic that the
  equivalent `destCategory` rule blocked — over plain HTTP, CONNECT and every
  other path through the policy engine. The category index now uses one key
  for membership and classification. The URL lookup API (`/api/urlcat/lookup`)
  and request-log category of such a host now report the category instead of
  none. The change applies to every category-group rule, not only Deny: a
  group **Allow** (or any other action) rule placed above other rules now also
  matches such a host, as the equivalent `destCategory` rule always did.
  Operators who entered category hosts with a trailing dot should review the
  category-group rules that cover them.

- **SOCKS5 now applies the blocklist and plugins to IPv6 destinations, and
  IPv6 SOCKS5 connections can succeed.** An IPv6 destination (ATYP 0x04)
  reached the blocklist and plugin checks in brackets (`[2001:db8::1]`), so a
  blocklist entry `2001:db8::1` never matched it, while HTTP CONNECT to the
  same address was refused. The dial target was also bracketed twice
  (`[[2001:db8::1]]:443`), so every IPv6 SOCKS5 CONNECT failed at resolution:
  that accidental failure kept the blocklist miss from forwarding traffic, and
  recorded it as a private-destination refusal. Both now use the bare
  address, as CONNECT does. Clients that relied on IPv6 SOCKS5 failing should
  note that it now connects when policy allows it.

- **A restarting control plane no longer hands data planes an empty
  configuration, and a restarting data plane no longer loses the control
  plane's state.** Cluster start-up ran before the node's configuration stores
  had loaded. A control plane therefore made its first publish — and, once its
  listener was bound, served it — from empty stores: data planes and standbys
  received a snapshot with an **empty blocklist, no policy rules and the
  default action `deny`**, and kept it until the next administrative change
  published again. A data plane replayed its last-good snapshot before its own
  policy file loaded and before the boot default-action derivation, so after a
  restart the policy file won over a newer last-good snapshot and the default
  action was re-derived from the rule count instead of being the control
  plane's (a fleet set to `allow` with rules came back `deny`). Start-up is now
  one ordered sequence in four phases — identity, configuration stores, role
  activation, traffic gates and listeners:
  - Cluster identity stays early: node identity, the cluster DB, the cluster
    CA and the HA fencing lease are loaded and armed where they were.
  - A control plane publishes, binds its listener and resumes HA leadership
    (in that order, unchanged) only after every store has loaded; a standby
    joins its leader at the same point. **The control-plane gRPC listener
    therefore binds later in the boot** than before, by the time the stores
    take to load. Until then data planes get connection refused, keep their
    last-good configuration and back off (or fail over); the first thing they
    are then served is the loaded configuration.
  - A data plane replays its last-good snapshot after its stores have loaded
    and **before any listener that enforces policy opens**: the SOCKS5
    listener's pre-posture gate is now released after the replay, followed by
    the admin UI and the proxy listener. After a restart its rules and default
    action are the last-good snapshot's, and its policy file is rewritten to
    match. Bandwidth policies and node groups in the last-good snapshot are no
    longer skipped at boot. A data plane whose cluster certificate, key or CA
    cannot be loaded still stops before any of this, as it did.
  - **On a data plane, node-local admission settings no longer win over the
    control plane at boot.** The default action, IP-filter mode and list, and
    rate limit saved in the node's own admin settings used to be applied
    after the last-good replay, so a local override survived a restart until
    the control plane next published a new configuration version. The
    snapshot is now applied last, which is what a live sync has always done.
    The security settings page still accepts such edits on a managed data
    plane; they take effect until the next sync or restart and are then
    overwritten (unchanged; refusing or labelling those edits on a managed
    data plane is a follow-up). The same holds for the other slices a
    snapshot carries — blocklist feed, categories, SSL bypass.
  - A last-good snapshot that is absent, unreadable or refused is not
    replayed: the node keeps its file-loaded state until it next syncs. A
    last-good file whose last write failed is older than the node's local
    files and is replayed over them; the next successful sync corrects it.
  - **A starting control plane answers instead of being unreachable.** It
    binds its cluster port right after its identity and cluster CA are
    established — about 0.1 s after process start, whatever the size of its
    stores — and answers every request `CULVERT_NODE_STARTING` (gRPC
    `Unavailable`, carrying the start-up phase and elapsed seconds) until its
    stores have loaded and its role is active. That early listener is a
    separate, minimal server: it cannot serve a configuration, enrol a node,
    publish or lead. Data planes treat the answer as they treat any
    unavailable control plane (keep last-good, back off). A node's start-up
    phase, readiness, leadership and publication authority are now reported
    separately on `/health` (`startup`), `/ready` (a gating `startup` row),
    `/healthz` and `/api/cluster/status`.
    Those HTTP surfaces are served by listeners that open only once the node
    is ready, so there they always read `ready` in this release; while a node
    is starting, its phase is visible in the `CULVERT_NODE_STARTING` answer
    and in the log.
  - **High availability:** a legacy-mode standby (no etcd lease) now reads
    `CULVERT_NODE_STARTING` as "the leader is alive": such a round does not
    count toward the failover threshold and is not a sync. This is bounded —
    after five minutes of nothing but starting answers they count as failures
    again, so a leader hung in start-up cannot block failover. Without it, a
    leader whose stores take more than about fifteen seconds to load would be
    failed over on every restart and then resume as a second leader.
    **Known limit:** if a leader is still loading after those five minutes,
    the standby promotes while the old leader is alive, and the old leader
    resumes when its load completes — two leaders, until the restart authority
    revalidation ships. Earlier releases avoided that promotion only because
    a restarting leader served within a fraction of a second, from stores it
    had not loaded yet.
    **Upgrade the standby before the leader:** a standby on an earlier release
    counts the starting answer as a failure, as it counted a closed port. In
    lease mode nothing changes: a starting node holds no lease, so a leader
    whose store load outlasts the lease TTL comes back as a standby (safe;
    leadership moves). With a two-million-host blocklist the measured time to
    ready is about four seconds.
  - **"Before any listener that enforces policy" means SOCKS5 and the proxy.**
    The MCP runtime listener (off by default) binds earlier in start-up,
    before a data plane's replay, and enforces its own durable local state.
  No data migration is needed; existing data directories start as they are.
- **A legacy HA standby no longer promotes itself against a leader that is
  still answering.** With `--ha-auto-failover` and no etcd lease, every sync
  round that did not apply counted toward the three-round "leader unreachable"
  threshold — including a round in which the leader answered and the standby
  refused its bundle (for example a ruleset this build cannot enforce). A
  standby that had synced seconds earlier therefore promoted about 15 seconds
  after such a ruleset was saved, while the leader kept serving: two leaders,
  both publishing. A round the leader answered is now never counted and
  restarts the streak. **Operator-visible effect:** the standby stays a
  standby; it logs `HA: the leader … answered but its state bundle was NOT
  applied`, fires the `ha_sync_panic` ("HA standby sync fault") alert once,
  reports `sync_refused` on `GET /api/cluster/ha` and the HA panel, and the
  cluster diagnosis turns unhealthy. Replication stays stalled until the
  refusal is fixed. Lease mode is unchanged. Limit: a leader that answers with
  an RPC error (for example a rejected HA token) is still treated as
  unreachable.
- **A demoted HA leader no longer re-promotes itself on state it synced before
  it led (lease mode).** A node that synced as a standby, was promoted, then
  lost the fencing lease and re-entered standby against the new leader kept
  its old "last successful sync" time. If the new leader died before the node
  had synced from it — after the 30-second re-promotion cooldown and within 10
  minutes of that old sync — the node promoted itself again and published its
  pre-demotion state, without the changes the new leader had accepted.
  Entering standby now clears the record. **Operator-visible effect (a
  lease-mode behaviour change in this one case):** such a node shows
  `auto_promote_blocked` until its first successful sync from the new leader,
  and if that leader is lost first, failover needs a manual promotion.
- **Automatic HA failover without a fencing lease no longer promotes a standby
  that has not synced the leader's configuration.** With `--ha-auto-failover`
  and no etcd lease, a standby promoted itself after three failed sync rounds
  whatever it held. A standby that had never completed a sync, or whose every
  sync had been refused, became leader on its own empty state and published it
  to every data plane as the current configuration: no policy rules, an empty
  blocklist. The lease-based path already refused this; both paths now decide
  through one check — the standby must have applied a bundle from the leader
  within the last 10 minutes. **Operator-visible effect:** a legacy pair whose
  standby has not synced (never, not within 10 minutes, or not since the
  standby's last restart — the record is kept in memory only) does **not** fail
  over by itself. The standby stays read-only and keeps retrying. It serves no
  configuration (a standby that was never promoted runs no Control Plane
  listener, so data-plane polls to it fail to connect), and data planes keep
  enforcing the configuration they last applied; the log says `HA:
  auto-promotion refused — …`, the `ha_manual_failover_required` alert fires
  once, and `GET /api/cluster/ha` and the HA panel show `auto_promote_blocked`
  with the reason (shown as soon as the standby is not failover-ready, before
  any outage, in both modes). To recover, restore the leader, or promote the
  standby manually if the leader is gone and you accept serving the standby's
  state. Manual promotion is unchanged and still never refused; when the
  standby is unsynchronized its response now carries a `warning`, and the log
  and the `cluster.ha-promote` audit entry record it. **Remaining limits:** the record of a
  successful sync is not persisted, so a standby restart makes it ineligible
  until its next sync; staleness is measured when the three-round threshold is
  reached, and with very large configurations (sync deadline up to 300 seconds
  per round) a leader that accepts connections but never answers can keep a
  synced standby waiting past the 10-minute window, after which promotion is
  manual; and a promoted standby still serves whatever it last applied — up to
  10 minutes behind the old leader. (ADR-0005 addendum 2026-11-24; contract
  `CLU-004`.)

- **A policy edit on a control plane now reaches data planes when it is
  committed.** Creating, updating, deleting, disabling, reordering or moving a
  policy rule, bulk-deleting rules, the same operations on auth-policy rules,
  committing a policy draft, reloading the policy file (SIGHUP) and renaming a
  category group, decryption profile or file profile that rules reference all
  changed the control plane's running rulebase without publishing a
  configuration version. Data planes kept enforcing the previous rules — a
  deleted Allow stayed allowed, a new Block was not enforced — until some
  unrelated change that does publish (network settings, PAC, identity
  providers, import, rollback) or a control-plane restart happened to follow.
  This was never the intended behaviour: the runtime inventory lists "Admin:
  any config mutator (e.g. policy upload) → `globalConfigStore.Update(...)`"
  (`roadmap/CLUSTER-RUNTIME-DISCOVERY.md`), and the PAC handler records the
  same gap being closed there ("without this, an exclusions change (including
  a wipe) waits for an UNRELATED mutation to bump the snapshot version",
  `pac.go`). Each of those operations now publishes once, after the change is
  durably committed. A refused or failed edit publishes nothing, nor does a
  request that leaves the rulebase as it was (a bulk delete matching nothing,
  a reload of an unchanged policy file), an edit staged in a draft (its commit
  publishes), or an edit on a standalone or data-plane node. A control plane
  whose cluster listener has not bound yet does publish, so an edit made in
  that window is in the configuration it serves once bound. Every publisher —
  policy, settings, PAC, identity providers, import, rollback, CA rotation —
  now captures the configuration inside the commit, so two overlapping
  publishes can no longer leave the fleet on the older of the two at the
  higher version. If the publish is rejected because the configuration is
  over a cluster-sync cap, the local edit stands and the rejection is logged,
  alerted and shown in Diagnostics as for every other publisher; draft commit
  and the three rename responses also carry `cluster_publish_rejected`.
  **After upgrading:** the first policy edit on a control plane publishes its
  whole current configuration, so any policy difference that had been waiting
  for a publish reaches the fleet at that moment — review the control plane's
  rulebase before making that first edit. Edits to the default action,
  blocklist, SSL-bypass list, URL categories, category groups, rewrite rules,
  file-block lists and profiles, bandwidth policies and node groups still do
  not publish on their own; they are delivered by the next publish, which a
  policy edit now is.
- **A policy rule whose JSON keys this version cannot honour is refused, at
  every door, instead of being loaded with a condition missing.** A rule object
  can hold a key the build has no field for (a typo such as `"destFQDN "`,
  `"sourceIPs"` or `"srcIP"`, or a condition added by a newer release), or the
  same key twice (`"sourceIP":"203.0.113.0/24","sourceip":""`, where the last
  value won). Either way a match condition written in the document was not
  enforced and the rule matched more than was written: an Allow for one source
  range, loaded from the policy file, a stored config version, a pending draft
  or a control-plane snapshot, allowed every source. Such a ruleset is now
  refused whole by the same gate as an unrecognised `ruleType`: a policy file
  stops startup (a reload keeps the running rules and default action), a
  rollback and an import answer `400`, a snapshot is refused and the node keeps
  its last accepted configuration, with the
  `policy_ruleset_refused_unenforceable_rule` Diagnostics row. The refusal
  names the rule and the keys. The rule API and the config import already
  refused an unknown key with `400 invalid JSON`; they now name the rule and the
  keys, and also refuse a duplicate key, which they used to accept. Key names
  are still matched without regard to case (`"destFqdn"` is `destFQDN`), and
  sections of a control-plane snapshot that this version does not know are
  still ignored.
  **API contract 2.1.0 → 2.2.0 (MINOR):** the policy rule schema gains the
  optional `annotations` property; a duplicated key in a rule object is now a
  `400` on the policy API (it was accepted, last value winning).
  A rule list given twice in one document (`"policyRules":[…],"policyRules":[…]`
  in a backup, `policy_rules` in a snapshot, `rules` in a draft) is refused the
  same way: the first list used to be discarded.
  **New: `annotations`.** A rule may carry one `annotations` object. Culvert
  never interprets its contents; it keeps them in canonical form (compact
  JSON, with `<`, `>`, `&` written as `\uXXXX` escapes, as Culvert's own
  encoders write them) through the policy file, exports, stored versions and
  snapshots. The limits, 4096 bytes and 8 levels, are measured on that form:
  whitespace does not count, each of `<` `>` `&` counts as 6 bytes, and a rule
  accepted once stays accepted however often it is saved, exported or
  published. `null` is the same as absent. It is the place for notes in a
  hand-edited file, and from now on the only place a release may add
  information that is not a match condition. Editing a rule in the admin UI
  replaces the rule and removes its annotations.
  **Upgrade impact:** a hand-edited policy file in which a rule has an extra,
  misspelt or repeated key (including a note such as `"_comment"`) stops
  startup. Before upgrading, run `culvert policy-check <policy file>` with the
  new binary: it lists every such rule and key and changes nothing; move notes
  under `annotations`. In `main`'s history no key of a rule or its schedule was
  ever removed or renamed, so files, versions and snapshots written by Culvert
  itself are unaffected.
  **By design:** when a later release adds a new match *condition* and a rule
  uses it while older data planes are still deployed, those nodes refuse the
  whole snapshot and stay on their last accepted configuration, including for
  blocklist and IP-filter changes, until they are upgraded. That is what an
  unrecognised `ruleType` already does; the alternative is enforcing the rule
  without the condition. Diagnostics on the node shows the refusal; the control
  plane only sees the node as behind.
  `culvert policy-check` now also reads a control-plane snapshot (a data
  plane's `dp_last_config_snapshot.json`), which it used to report as
  `OK — 0 rule(s)`, and a data plane whose last-known-good snapshot is refused
  at startup shows it in Diagnostics. Record:
  `docs/engineering/security-reviews/2026-11-24-unknown-rule-fields-refused.md`.
- **A replace-mode config import no longer installs policy rules the policy
  API refuses.** `POST /api/config/import?mode=replace` checked only that
  every rule was of a type this version can enforce, then replaced the whole
  policy. It therefore accepted, with `200 {"ok":true}` and no warning, rules
  that `POST /api/policy` answers 400 to. The one that changes traffic: a Drop
  or Block rule whose `sourceIP` is not an address or a CIDR
  (`"10.0.0.5-10.0.0.9"`, `" 10.0.0.5"`, `"10.0.0.0/33"`) never matches, so
  importing it over a working restriction let that traffic fall through to the
  default action or to an Allow behind it. Also accepted: duplicate rule names
  or priorities, a Redirect with no `redirectURL` or one pointing at a private
  address, an impossible schedule timezone, a rule with no name, and a rule
  whose `action`
  is missing or is not exactly `Allow`, `Drop`, `Block_Page` or `Redirect`.
  Every door where an operator submits rules now runs the same validation
  through one shared function: the policy and auth-policy API, config import
  in both modes, and policy-learning acceptance. No door has rules of its own.
  - **Replace mode** validates the incoming set before anything is applied
    (the dry-run preview too). One invalid rule refuses the whole import with
    a 400; no section is applied, nothing is audited or versioned, and the
    running and saved policy are untouched.
  - **Merge mode** still skips an invalid rule and lists it in `warnings`, as
    before, and now also skips a rule whose `sourceIP` can never match instead
    of installing it or overwriting a working rule with it.
  - **Not changed:** how a rule is evaluated (a stored rule with no action
    still resolves to Allow), and the doors that read stored or published
    policy: the policy file at startup and reload, config-version rollback,
    control-plane snapshots and a pending draft. They keep loading what they
    held, so no node fails to start, roll back or follow its control plane
    because of this change.

  - **A Redirect host this node cannot resolve is not an invalid rule.** When
    the DNS lookup of a Redirect rule's host fails, or is not made within the
    10 seconds an import allows for verification, an import (both modes, dry
    run included) still installs the rule and returns one `warnings` entry
    naming the rule and the host, so a backup of a healthy policy restores on
    a node whose DNS is down. This is the only finding treated this way, and
    only because it is fail-closed where it is used: a Redirect is re-checked
    every time it matches and answers 403 until its host resolves to a public
    address. Decided without DNS, and always refused: a host that is a
    private, loopback, link-local, unspecified or metadata address literal
    (bracketed IPv6 with or without a port, zoned addresses), `localhost` in
    any spelling, and numeric-looking hosts that are not canonical addresses
    (`2130706433`, `0x7f.1`, `127.1`). A name that resolves to a private
    address is refused. `POST`/`PUT /api/policy` still answer 400 to a host
    they could not resolve; the message now says so instead of calling the
    URL malformed. An import whose request is cancelled applies nothing.
  - **A schedule timezone the node cannot load is refused, never installed.**
    On a node with a timezone database an unknown name is a typo (`invalid
    schedule timezone: … is not a known timezone`). On a node with no
    timezone database the rule is refused with a message saying so and what
    to install. Replace refuses the import; merge skips the rule and leaves
    any existing rule of the same name untouched. Installing it would not be
    safe: an access rule's schedule would run on UTC hours, and an
    authentication rule would stop matching, which removes the
    authentication requirement when the default outcome is Exempt.
  - The merge-mode dry run now runs the merge itself against a silent copy of
    the policy, so its `upsert N: U update, A add` line counts skipped rules
    (`…, S skipped as invalid`) and returns the same `warnings` as the commit.
    The backup `version` is checked before the rules.

  **Upgrade impact:** a replace-mode import that used to succeed can now be
  refused. The response says which rule and why, for example `import refused:
  policy rule 3 of 12 ("quarantine") is not valid: sourceIP
  "10.0.0.5-10.0.0.9" must be a single IP address or a CIDR`. Correct that
  rule in the file and import again; `?dryRun=true` gives the same answer
  without applying anything. This includes a backup exported by this system
  if its policy held such a rule, which is possible when the rule came from a
  hand-edited policy file, a control-plane snapshot, a restored config
  version, or a release older than the API check concerned. The shapes a
  self-made export can hold and a replace import now refuses: a `sourceIP`
  that is not an address or CIDR; duplicate rule names; duplicate priorities;
  a rule with no name; an `action` that is missing, in another letter case,
  or unknown to this version (such a rule is kept and blocks when it comes
  from a policy file or snapshot, but cannot be imported); a Redirect with an
  empty or non-http(s) `redirectURL`, or one whose host is or resolves to a
  private address; and a schedule timezone the importing node cannot load (on
  an image without zoneinfo that is every named zone: install tzdata first).
  Not changed here, and worth knowing: the policy file, config-version
  rollback and control-plane snapshots still load a rule with an unloadable
  timezone, and evaluate an access rule's schedule in UTC or never match an
  authentication rule.
- **The SSRF guard classified a zoned IPv6 address as public.** The pre-flight
  check that keeps outbound requests and redirect targets away from internal
  addresses read the resolver's answers with a parser that does not understand
  a zone (`fe80::1%eth0`) and skipped any answer it could not read. A zoned
  link-local, loopback or unique-local literal, and a name the resolver
  answered with one, were therefore accepted as public and the verdict cached
  for 30 seconds. Every caller of the guard was affected at this layer:
  redirect targets (a policy `Redirect` rule's URL, at write time and each
  time it is served), identity-provider metadata and discovery URLs, feed,
  release and telemetry endpoints, and the tunnel pre-flight. Outbound
  connections were still refused, because the connect-time guard fails closed
  on a zoned peer address, and a zoned CONNECT or SOCKS5 destination was
  already refused before this check; the exposure was the redirect target,
  where nothing dials: `http://[fe80::1%25eth0]:80/` was accepted and served
  as a 302. Answers are now parsed zone-aware and classified by the address
  with the zone removed, and an answer that is not an address at all refuses
  the destination instead of being skipped. No configuration change; a
  stored rule or URL of this shape is now refused where it is used.

- **A config import no longer reports success when the imported policy rules
  could not be written to disk.** The policy save on `POST /api/config/import`
  discarded its error: the import answered `200 {"ok":true}` while the policy
  file still held the previous rules, so a restart silently reverted the
  import (in either direction, including back to a rule set without a newly
  imported block). It now answers `500` with `status:imported_not_durable`,
  `applied:true`, `policy_persisted:false`, the audit entry records the failed
  write, and the admin UI says the rules are live but not saved. The running
  configuration is unchanged from before: the import is still applied.
  **API compatibility:** this is a new response on an existing operation, for
  a condition that used to answer `200`. It is not a breaking change by the
  contract's rules (oasdiff reports none; no operation, field or success
  response changed), but a client that treats any non-2xx from this endpoint
  as "nothing was imported" must read the body: `applied:true` means the
  configuration is live. `retry_safe` says whether re-sending the same import
  is idempotent (`true` in replace mode; `false` in merge mode, where alert
  webhooks would be appended again) and `recovery` gives the fix. A write
  that replaced the policy file but could not sync its directory is treated
  as persisted, as every other policy writer treats it. A refused import
  remains a `4xx` with nothing changed.
- **A control-plane snapshot whose identity-provider profiles are refused no
  longer leaves the node with new policy rules over the previous category
  groups.** The IdP sync is the one step of a snapshot apply that can refuse
  after validation. It ran after the rules had been replaced and saved, and
  before the category groups they reference, so a refusal left group-scoped
  Block rules matching nothing until a later snapshot succeeded, including
  across a restart. The sync now runs before any policy state is replaced, on the full and
  the delta path: a snapshot refused there leaves the rules, the category
  groups and the policy file as they were.
- **A category groups file that cannot be loaded no longer silently disables
  every rule scoped to a group.** A rule scoped to a category group matches a
  destination only when the group resolves. If the groups file failed to load at
  startup (corrupt JSON, an envelope written by a newer release) the store
  stayed empty, the failure was a single log line, and startup continued: a
  group-scoped Block rule stopped blocking and a group-scoped
  credential-required rule stopped challenging, so the traffic fell through to
  the default action or to an Allow behind it. An existing file that could not
  be **read** (permissions, I/O) was worse: it was treated as a first run and
  produced no error at all. Now, when an enabled policy rule is scoped to a
  category group and the groups cannot be loaded, **startup stops** with an
  error naming the rules and the file, as it already does for the policy file
  and the URL categories. When no enabled rule depends on a group, startup
  continues, the failure is a warning, and Diagnostics shows
  `category_groups_load_failed` until groups are present again. An unreadable
  file is reported as an error; a missing file is still a first run.
  **Recovery:** restore the file from a backup or a stored config version; on a
  data-plane node, removing it lets the next control-plane sync rebuild it.

- **An authentication rule that says "not in" is no longer enforced as "in".**
  A rule's subject selector (`subjectMatch`) takes typed predicates; each has
  an optional `op`. The matcher implements one operator, membership, but any
  `op` value was accepted and then ignored. `{"type":"cidr","op":"not_in",
  "values":["10.0.0.0/8"]}` therefore matched clients **inside** `10.0.0.0/8`:
  a credential-required rule meant for everyone except a network challenged
  only that network, and an exemption meant to exclude a network exempted
  exactly it. Likewise any `schemaVersion` of 1 or more was accepted, so a
  selector written under a newer schema was enforced with this version's
  semantics. Both are now validated: `op` must be absent or `in`, and
  `schemaVersion` must be `1`. The admin API answers `400`; a policy file,
  snapshot, import or stored config version holding such a rule is refused
  whole (`POL-005`). The admin UI has only ever written the accepted form.
  **Upgrade note:** a rule created through the API with another `op` was being
  misapplied; `culvert policy-check <policy.json>` lists it, and the policy
  file will stop startup until it is corrected.

- **Replacing the policy can no longer silently remove a rule that restricts
  (`POL-005`, widened).** The bulk policy doors refused four rule shapes this
  version cannot enforce — an access rule carrying a `subjectMatch`, an access
  rule carrying an `auth` spec, an invalid auth rule, a null entry in the policy
  file — by
  **dropping that one rule and installing the rest**. That is safe for a scoped
  Allow and the wrong direction for anything that blocks: a Block rule carrying
  a `subjectMatch` was dropped by a bulk replace and, under
  `default_action=allow`, the request it was written to stop was forwarded
  (measured: no rule left, `200`, backend reached). A ruleset holding any such
  rule is now **refused whole**, exactly as one holding an unknown `ruleType`
  is, and the running and persisted policy stay as they were: policy-file load
  and reload, control-plane snapshots (publish and apply), config import in both
  modes and its dry run, config-version rollback, a pending policy draft, and
  bulk replace. An **empty rule entry** (`null` or `{}`) is refused the same
  way at every one of those doors: outside the policy file it used to become a
  nameless rule with no conditions and no action, which matches every request
  and allows it. A **config-version rollback now restores every rule** in the
  stored version, exactly as stored. It used to skip any rule the write-time
  validator refused and restore the rest, which silently removed live rules: a
  rule whose action is written in lower case in the policy file (enforced at
  runtime, refused by that validator) disappeared on every rollback.
  Diagnostics shows `policy_ruleset_refused_unenforceable_rule`; the old
  `policy_rules_dropped_on_load` row is gone because nothing is dropped. The
  same refusal repeated by a data plane polling a control plane it cannot
  follow is logged once and then at most every 15 minutes, with the running
  count in Diagnostics (a refused policy-file reload is logged each time it is
  requested). Rules with an unknown *action* are unaffected and still block; a
  valid policy, including an empty one under default allow, behaves as before.
  **Upgrade note — check before upgrading:** run `culvert policy-check
  <policy.json>` (it also reads config backups, stored config versions and
  policy drafts). It lists
  every rule this version would refuse and changes nothing. A policy file that
  holds one stops startup, as a malformed file does.

- **A rule with a rule type this version does not know no longer disables
  itself silently (`POL-005`).** A policy rule's `ruleType` selects the stage
  that evaluates it (`access`, `auth`, or empty for access). A rule carrying any
  other value — written by a newer release, or by hand — was installed and then
  skipped by both stages, so with `default_action=allow` or a lower-priority
  Allow the traffic it was meant to restrict was **forwarded** (measured: a
  single Block rule with an unknown type, default allow, `200` and the backend
  reached). Unlike an unknown action (`POL-004`), an unknown type cannot be
  enforced by keeping the rule, and dropping it is the same failure. A ruleset
  that contains one is now **refused whole** and the running policy is left
  exactly as it was: the admin API (`400` on create and update), config import
  in both modes (dry run included), config-version rollback, control-plane
  snapshots (on publish and, on a data-plane node, before anything is applied),
  a pending policy draft on disk (not reloaded) and policy-file reload. A
  refused reload also leaves the running default action in place, so a new
  default is never combined with the previous rules. Diagnostics shows
  `policy_ruleset_refused_unknown_ruletype`, naming the rule, until a ruleset
  is next accepted. **Upgrade note — check before upgrading:** earlier releases
  accepted *any* `ruleType` string through the admin API and config import and
  saved it, so such a rule may already be in `policy.json`, in stored config
  versions or in the snapshot a control plane publishes. Spelling counts:
  `Access` or `AUTH` is not `access` or `auth` and was already being skipped.
  After upgrading, a node whose policy file holds one **stops at startup** with
  an error naming the rule, exactly as it does for a malformed policy file
  (a data-plane node too: its policy file is written from the snapshot); a
  stored config version holding one cannot be restored; and a data plane
  refuses a snapshot holding one and keeps its last applied policy. Search for
  `"ruleType"` values other than `access` and `auth` and correct or remove
  those rules first. Rules with an unknown *action* are unaffected and still
  block.

- **A rule with an action this build does not know now blocks its traffic
  instead of disappearing (`POL-004`).** `PolicyStore.Load` (the policy file)
  and `ReplaceAll` (control-plane snapshots and replace-mode import) dropped
  any access rule whose action was not one of Allow, Drop, Block_Page or
  Redirect. With `default_action=allow`, or a lower-priority Allow rule, the
  traffic that rule was written to restrict was then **forwarded** — a
  rulebase written by a newer release became more permissive on an older
  node. Such a rule is now kept with its action intact, still matches, and a
  match is a terminal block; it is written back unchanged on save, so a
  mixed-version cluster round-trips it. Every retained rule is announced in
  the log at load and at bulk replace (`retaining rule … with unrecognized
  action …; matching traffic will be blocked`) and listed in Diagnostics as
  `policy_rules_unknown_action` for as long as it is in the running policy.
  A config-version rollback restores such a rule instead of skipping it, and a
  draft commit is no longer refused because the running policy contains one.
  The admin API still refuses an
  unknown action on a new or edited rule. Rules with a known action, rules
  with no action, an explicit default allow and an empty rulebase behave as
  before.

- **A zoned IPv6 destination can no longer slip past a rule for the same
  address.** A request for `[::1%25lo]` reached the proxy as the authority
  `[::1%lo]`. No literal matcher canonicalizes a zoned address, so a Block rule
  for `::1` did not match it — and the dialer honoured the zone and connected
  to `::1` anyway. Under `default_action=allow` the request was forwarded
  (measured on an IPv6 host: no rule matched, `200`, backend reached). A zone
  names an interface on the proxy host and has no meaning across a proxy
  boundary (RFC 9844), so such a destination is now **refused** rather than
  normalized: `400` with status `INVALID_HOST` (`source=ipv6-zone`) on plain
  HTTP and CONNECT, after the connection limit, IP filter and rate limiter and
  before authentication, any matcher or any dial. SOCKS5 does not evaluate
  access rules, but its DOMAIN form could carry the same text to the blocklist
  and the dialer; it is refused there with reply `0x02` (connection not
  allowed), after SOCKS5 negotiation and before any matcher or dial. The
  Policy Tester refuses the same input instead of reporting a policy answer
  for it. Zone-free IPv6 destinations and internationalized hostnames —
  including percent-encoded ones — are unaffected.

- **A SOCKS5 client can no longer erase its own request-log row by hanging
  up.** Making the connect phase cancellable introduced an outcome that is
  neither allowed nor blocked — the client left while the SSRF pre-flight was
  still resolving — and that outcome was logged but not recorded. On a cache
  miss the cancellation surfaces as an abandoned lookup, which is deliberately
  never an SSRF refusal, so the waiver applied to exactly the probes that
  matter: an internal-host sweep could leave no `status=BLOCKED` row at all,
  where before the guard always ran to completion and always recorded one. The
  attempt is now recorded with the non-verdict status `ABANDONED`, carrying the
  client IP and destination. The verdict is still withheld, because nothing was
  demonstrated about the destination, and nothing is dialled.
- **The end of a stale-feed episode is recorded again on nodes with no webhook
  configured — the default posture.** Making the paging latch consume an
  episode only on a delivered alert was right, but the same flag also gated the
  "recovered" / "fresh again" log line, so on a node that pages nobody the log
  kept every failure line and then said nothing when the threat feed or deny
  list started refreshing again — losing the end of the episode and the count
  of suppressed lines, the two facts that bound how long the gateway enforced
  against stale intelligence. "This episode was observed stale" is now tracked
  separately from "someone was paged". Paging behaviour is unchanged. The new
  ClamAV definition-freshness plane had the same shape and gets the same split.
- **A webhook repoint is audited with its destination.** `PUT` on an alert
  webhook accepts a new URL, and it recorded an empty detail while the create
  arm recorded the URL's origin — leaving the one mutation that changes where
  alerts go as the only one an auditor could not attribute. It now records the
  origin too: the scheme and host, never the path, query or userinfo that are
  the credential. The webhook name in the delivery-error log is also sanitized,
  matching its sibling line.
- **An anonymous client can no longer park ~1 GiB in each interactive-login
  state store.** The OIDC PKCE and SAML request stores are filled by
  unauthenticated requests (the proxy's captive-portal path and the public
  `/auth/select` page) and are capped at 1000 entries each — but every entry
  kept the client's own return URL whole, and neither listener bounds the
  request line below net/http's ~1 MiB. 1000 such requests from one source
  held ~1008 MiB of reachable heap per store for the 10-minute state TTL
  (measured; GOMEMLIMIT cannot reclaim reachable memory). The retained return
  URL is now bounded at 8 KiB: a longer one degrades to its origin root
  (`https://host/`), or to `/` when no origin can be read, and is still
  validated at the callback exactly as before. The request itself is still
  served and the login still starts; ordinary return URLs are unchanged. The
  same flood now retains ~0.3 MiB.
- **A raced OTLP save no longer strands a push loop that nothing can stop
  (`CHAOS-130`).** `Configure` published the collector endpoint, released its
  mutex, and only then re-took it to store the `cancel` of the loop it was
  about to start — the same shape in both the metrics and the trace exporter.
  Two concurrent callers (two admin saves, or a save racing a control-plane
  snapshot apply) overwrote each other's handle, and the loser's push loop was
  left with none: disabling OTLP export could not reach it, and neither could a
  reconfigure. Measured: 8 concurrent saves left 3 live span push loops where
  one is correct, 2 of them surviving the disable; 40 raced saves at the
  shipped 15-second cadence left 9, of which 8 survived. Because the metrics
  exporter POSTs a full cumulative snapshot on every tick, each stranded loop
  added a whole push cadence — 19 and 50 requests over 10 intervals against
  the 10 the operator configured, and turning export off and on again did not
  clear it. The whole transition now happens under one hold of the mutex, so
  exactly one push loop runs and disabling reclaims it; a disabled exporter
  holds no handle to anything.
- **OpenTelemetry export can no longer be left half on, and a control-plane
  disable now actually disables it (`CHAOS-130`).** Metrics and traces are
  configured together by startup, the admin API and the control-plane snapshot
  apply, but never atomically, so an interrupted or raced transition left one
  half running. That was permanent: the snapshot apply decided for BOTH halves
  from the METRICS exporter's state, so a trace exporter stopped on its own
  stayed dark through every later snapshot carrying the right endpoint
  (measured: still off after five), and spans simply stopped being exported.
  The same guard failed OPEN the other way — with metrics already off, a
  snapshot that disabled export stopped neither, so a fleet-wide instruction to
  stop shipping telemetry left the gateway still sending per-request client
  IPs, target hosts, matched rules and enforcement decisions to the collector
  while the control plane recorded compliance. The pair is now applied as one
  decision, each exporter is reconciled from its own state (an exporter already
  at the snapshot's endpoint is still left alone, so no apply discards buffered
  spans), and the diagnostics report gains an `otlp_export_partial` warning
  that names the half that is dark — previously a half-enabled export plane
  produced no row, no counter and no log line, while Settings reported
  "Exporting metrics + traces". A second warning, `otlp_export_split`, names a
  plane whose two halves are sending to different collectors, which was equally
  silent; neither row names an endpoint, because one may embed a token. When
  either half needs correcting both are reconfigured from the same inputs, so
  the two can never end up holding different collector credentials.
- **Request spans the collector never took are no longer destroyed, and the
  counter that reports the loss can finally see it (`CHAOS-126`).** The OTLP
  span exporter drained its ring buffer as the FIRST statement of every push
  and discarded the batch on any error, so a collector that was down, slow or
  returning 5xx destroyed every span it was handed. Because the ring was
  emptied on each tick whatever the outcome, it could never FILL — which left
  `droppedSpans`, documented as "ring-buffer overwrites (collector unreachable
  + buffer full)", structurally unable to observe the one scenario its comment
  named: 2000 spans recorded against a 502 collector produced 0 delivered,
  0 buffered and `droppedSpans` 0. The buffer cap's stated purpose ("prevents
  OOM when the collector is down") was vacuous for the same reason. A span is
  a one-shot record — the metrics exporter beside it pushes a cumulative
  snapshot, so a failed push there costs resolution and the next tick
  re-derives everything, and nothing re-derives a span. The endpoint is now
  read BEFORE the drain, and an undelivered batch returns to the front of the
  ring whenever the collector did not take it for a reason that can change (a
  transport error, 408, 429, any 5xx): retention, not a retry ladder — one POST
  per interval either way, a bounded 4096 spans of memory, and every eviction
  counted. Any other 4xx is the collector rejecting the batch itself, which
  re-posting the same bytes cannot fix, so it is dropped AND counted rather
  than pinning the buffer against spans that could still be delivered.
  `droppedSpans` now means "never delivered" and every uncounted exit is
  closed, including the buffer a disable or an endpoint change ends; the admin
  UI row no longer attributes the count to a collector outage, because an
  outage alone now loses nothing until the cap. Repointing at a different
  collector no longer ships the previous window's client IPs, hostnames and
  enforcement decisions to a destination the operator did not choose for them,
  while a headers-only reconfigure keeps the buffer — including when the
  repoint lands while a push is already in flight, where the batch is counted
  and logged rather than retained for a destination it was not collected for.
  `push` is serialized through a one-slot gate acquired under the caller's own
  deadline, so two in-flight batches can no longer invert the buffer's
  oldest-first order and make overflow evict the newest spans.
- **The OTLP exporters are flushed at shutdown (`CHAOS-126`).** The push loop
  has always carried a branch commented "Final flush on shutdown"; it could not
  flush on a shutdown, because nothing in the shutdown sequence cancelled that
  loop. The sequence flushed the cluster store, syslog, the community DB, the
  log store, the request log and the audit FD, and left the one sink whose
  entire state is a RAM ring buffer with no hook at all, so every graceful
  restart lost up to a full push interval of request spans — uncounted and
  unlogged. The only two callers that did cancel the loop were the disable
  path, which clears the endpoint first (so the flush drained the buffer and
  posted nothing), and a reconfigure, whose flush posted the old collector's
  spans to the new one. A new `otlp-flush` hook runs after every durable
  closer, so an off-box collector cannot spend reserve a local store needs, and
  before the log closer, so its own diagnostics still reach the log file. It is
  bounded to 2s and is a no-op when OTLP export is disabled, which is the
  shipped default. The metrics exporter is flushed with it: a cumulative
  counter's terminal value is the one an operator wants at a restart boundary,
  and the next process starts those counters at zero. On failure the terminal
  flush ENDS what it could not deliver and logs the count, rather than
  retaining it into a ring that dies with the process: retention is the right
  answer for a failure with a next interval ahead of it and the wrong answer
  at the exit, where the log line is the only form in which the number
  survives.

- **An inspected tunnel's setup window is bounded on both legs
  (`CHAOS-125`, closing `CHAOS-32`).** Between the `200 Connection Established`
  an SSL-inspect rule sends and the established tunnel its enforcement loop
  owns, nothing had a deadline: `net/http`'s `Hijack` clears the proxy
  listener's `ReadTimeout` from the socket (`rwc.SetDeadline(time.Time{})`), and
  `r.Context()` is cancelled when the handler returns, not when a hijacked
  client goes quiet. A client that completed CONNECT to an inspect-marked host,
  read the 200 and then sent nothing held the hijacked client socket, the origin
  socket and its handler goroutine indefinitely — on the strip path that origin
  socket is a COMPLETED TLS session, so the cheapest possible client also spent
  the gateway's handshake CPU and an origin connection slot. The concurrency was
  uncapped (`MaxConnsPerIP` is `0` by default) and uncounted
  (`registerDrainableTunnel`, which owns the `activeConns` increment and the
  drain's force-close handles, is only reached after both handshakes), so the
  first operator-visible symptom was descriptor exhaustion across the whole
  listener. A blackholing origin pinned the handler and the client's connection
  the same way, with no `502` ever delivered. Both dispatches (strip and
  native-ALPN) now arm `sslInspectSetupTimeout` (30 s — the listener's own
  `ReadTimeout`, restored for the window `Hijack` cleared it for) on the origin
  leg at the dial and on the client leg at the hijack, and clear BOTH at
  establishment, because the armed deadline is a write deadline too and would
  otherwise abort a healthy tunnel's response delivery one window later. The
  client-leg failure is now recorded through the existing ADR-0011 taxonomy cell
  (`client_hello`, `timeout`) — the native leg's peek failure previously
  returned with no log line, no metric and no row at all — and deliberately
  learns no auto-exclusion, so a client-side stall can never teach the gateway
  to stop inspecting a host. That attribution also covers a native-leg client
  that sends the `0x16` opening a ClientHello and then stalls: the deadline
  expires inside `peekClientALPN`, which used to swallow the read error as its
  "no ALPN offer" HTTP/1.1 fallback, so the gateway went on to handshake the
  origin for a dead client and charged the stall to the origin as
  (`upstream_handshake`, `other`). `peekClientALPN` now returns read failures
  (timeout, EOF, reset) as errors, which are recorded on the client leg exactly
  like a first-byte stall, with no origin handshake. A ClientHello that is
  delivered but carries no usable ALPN offer still falls back to HTTP/1.1 as
  before. No new metric, alert or configuration surface
  (`TestChaos125_SilentClientOnStripInspectLegIsReaped`,
  `TestChaos125_SilentClientOnNativeInspectLegIsReaped`,
  `TestChaos125_PartialClientHelloOnNativeLegIsAClientStall`,
  `TestChaos125_PeekClientALPNFallbackIsNotAFailure`,
  `TestChaos125_PeekClientALPNSurfacesClientReadFailures`,
  `TestChaos125_NativeLegClientWithoutALPNStillInspectsOverHTTP1`,
  `TestChaos125_StalledOriginHandshakeDoesNotPinTheClientLeg`,
  `TestChaos125_EstablishedInspectedTunnelOutlivesTheSetupWindow`).

- **A stale-ClamAV-signature page is no longer burned on an empty subscriber
  list.** The `clamav_signature_stale` alert (CHAOS-124) latched its
  once-per-episode flag before dispatching, and that latch clears only on an
  OBSERVED newer signature database, never on elapsed time. The signature
  watcher's immediate poll runs from `initBackgroundServices`, before
  `initPersistentAdminState` loads the webhook store, so a node that booted
  with month-old definitions always fired into an empty subscription index —
  even with the webhook configured on disk — consumed its one page, and never
  paged again for as long as freshclam stayed broken. `clamd` stays reachable
  and keeps returning CLEAN throughout, so no other surface moves and malware
  published since the database was built is reported to users as clean. The
  sink now reports whether it DISPATCHED and the episode is consumed only on
  delivery, so the next five-minute poll re-attempts and an operator who
  subscribes afterwards is paged. Same rule as the blocklist- and threat-feed
  planes' `latchOncePerEpisodeOnDelivery`; this plane needs no episode
  generation because its verdict is computed in the same critical section as
  the decision (`TestStaleEpisodeSurvivesAnUndeliveredPage`,
  `TestStaleAlertAtBootPagesOnceTheWebhookStoreHasLoaded`).

- **The alert-webhook store is capped at 100 webhooks (`alerts.MaxWebhooks`,
  CWE-770).** `POST /api/config/import` accepted an unbounded `alertWebhooks`
  list, and each webhook's `Add` rewrites and fsyncs the whole webhook file, so
  one admin request cost O(N²) fsync'd I/O: tens of thousands of minimal
  objects fit under the 1 MiB body cap, and the import holds the
  reference-integrity lock while it applies. The admin API's create arm
  (`POST /api/alerts/webhooks`) had no limit either. Both now refuse with a
  `400` before any mutation: the create arm when the store already holds 100,
  and the import when the count after import would exceed 100 (incoming plus
  existing in merge mode, incoming alone in replace mode). The whole import is
  refused, never partially applied, and a refusal is neither audited nor
  versioned. A webhook file already over the limit is grandfathered: it loads
  in full with one warning, and existing webhooks can still be updated and
  deleted, but new ones are refused until fewer than 100 remain. Merge-mode
  import still appends rather than upserting webhooks, so re-importing the
  same backup duplicates them and counts against the limit
  (`TestConfigImport_WebhookCap`, `TestAlertWebhookCreate_RefusedAtCap`,
  `TestStore_Init_OverMaxWebhooksIsGrandfathered`).

- **A viewer can no longer read alert webhook URLs.** For Slack, Teams and
  PagerDuty-style receivers the URL is the credential (a token in the path or
  query), and it was returned in full to any viewer by
  `GET /api/alerts/webhooks`, quoted inside failed-delivery errors in
  `GET /api/alerts/webhooks/history`, and stored as the detail of the
  `alert.webhook.create` audit entry. Below operator the listing now carries
  only `scheme://host`; delivery errors and the audit entry never carry the
  URL. Operators and admins still read the full URL in the listing
  (`TestAlertWebhookURL_NotReadableBelowOperator`).

- **The installer now creates the secret `.env` file private from the start
  (`SEC-INSTALL-ENVUMASK-1`).** `install.sh` sets no umask, and `env_put`
  created a fresh env file with a plain `touch` (mode `0666 & ~umask`) before
  narrowing it with `chmod 600`. Under a lax operator umask a local user could
  open the file read-only in that window, keep the descriptor, and read the
  secrets written into that inode afterwards (CWE-367); the
  `"${file}.tmp.$$"` fallback staging file, which copies every existing secret
  and is renamed over the env file, had the same window. Both are now created
  under `umask 077` scoped to env_put's locked subshell, so the rest of the
  installer keeps the operator's umask. In a stack dir the invoking user
  cannot write, the file was created by `sudo touch` under sudo's own umask
  (022 by default, world-readable), which no caller umask can change; it is
  now created by a privileged `sh -c 'umask 077 && set -C && : > FILE'`,
  which opens it `0600` with `O_EXCL` and never truncates a file a concurrent
  installer created after the existence check, then handed over with
  `chown` as before. The `chmod 600` stays as belt-and-braces and an existing
  file's mode handling is unchanged
  (`TestInstallScript_EnvPut_CreatesFilePrivateUnderLaxUmask`,
  `TestInstallScript_EnvPut_PrivilegedCreateDoesNotClobberAConcurrentWriter`).

- **The audit, request and process log files no longer follow a symlink, or
  block on a FIFO, planted at the log path (CWE-59/CWE-61).**
  `fileutil.NewRotatingFile`, and the reopen it makes after each rotation, opened
  the path with `O_CREATE|O_WRONLY|O_APPEND` only. A symlink at the final path
  component was followed, so the log was created at or appended to the file the
  link named. A FIFO there blocked the open until a reader appeared, which hung
  startup or the request-path `Write` that holds the writer's lock. Both open
  sites now share one guarded open. On Unix-like platforms it adds `O_NOFOLLOW`
  and `O_NONBLOCK`, fstats the descriptor, refuses anything that is not a
  regular file, and then clears `O_NONBLOCK` so writes block normally. Directory
  components of the path are still resolved, so a symlinked log directory keeps
  working. A log path whose last component is itself a symlink is now refused,
  so point the flag at the real file instead. Platforms without `O_NOFOLLOW`
  (the Windows convenience build) keep the previous open and only gain the
  regular-file check
  (`TestNewRotatingFile_RefusesSymlinkToExistingFile`,
  `TestNewRotatingFile_FIFOWithoutReaderReturnsPromptly`).

- **A ClamAV signature database that has stopped updating is now observable
  (`CHAOS-124`).** Culvert does not fetch virus definitions — `freshclam` does,
  out of process, in a container Culvert neither starts nor supervises — so a
  daemon whose definitions froze stayed invisible to every surface the product
  had: it remained reachable, answered `PING` and `VERSION`, scanned every body
  and returned `CLEAN`, so the `clamav` readiness row, the `clamav_scan`
  diagnostics row, the `scan_clam_error` alert and Compose's own
  `clamdscan --ping 3` healthcheck all passed, indefinitely, while malware
  published since the database was built went undetected and those downloads
  were reported to users as clean. A persistent `clamav-db` volume and
  `restart: unless-stopped` meant a restart reloaded the same stale database,
  so not even a reboot moved any of it. The node already learned the build date
  on every five-minute `VERSION` poll (`CHAOS-107`) and discarded it into an
  opaque cache key; the one metric that looked relevant,
  `culvert_scan_sigdb_invalidations_total`, counts *changes*, so a node whose
  updater died three weeks ago and a node that is current but quiet for an hour
  exported a byte-identical value — the mechanism `WK-5`/`CHAOS-59` closed for
  the threat feed and `CHAOS-123` closed for `culvert_blocklist_size`. The
  build date is now parsed into a time (`clamav.Version.DBTime`) and surfaced as
  the unlabelled `culvert_clamav_signature_*` family, a `clamav_signatures`
  diagnostics row, and a `clamav_signature_stale` alert fired once per episode
  and cleared only by an observed newer database. An unreadable build date and
  one dated ahead of this node's clock are reported as their own states and
  deliberately do **not** page: each is an inability to measure, not evidence of
  staleness, and neither may clear a live episode. Posture is unchanged —
  report-only, never gating, no dial from a `/metrics` scrape. Runbook:
  [`docs/operator/clamav-definition-freshness.md`](docs/operator/clamav-definition-freshness.md).


- **A blocklist feed truncated at the line cap is no longer reported as a clean,
  fresh sync.** A feed body that reaches the 1,000,000-line cap is deliberately
  truncated rather than failed — the merge is merge-only, so failing would
  freeze the list the first time a legitimate feed outgrew the cap — but the
  round then advanced `last_sync` and cleared `last_error` like any other, and
  the CHAOS-123 freshness plane asserted "fresh" over a deny list whose tail was
  never imported (2026-11-19 security regression review, "Reported, not
  fixed"). The engine now records the latest successful round's truncation per
  feed (`Feed.Truncated`, cleared by the next round that fits under the cap) and
  logs it once per round without the feed URL; the plane reports it on its own
  unlabelled gauge, `culvert_blocklist_feed_truncated`, and its own
  `blocklist_feed` WARN diagnostics row telling the operator to split the list.
  Truncation deliberately moves neither `culvert_blocklist_feed_sync_ok` nor the
  `blocklist_feed_stale` alert: both mean "failing or not refreshing", and an
  oversized list is neither — folding it in would hold the paging signal at 0
  for as long as the list stays oversized. The per-feed `/api/blocklist/feed`
  response does not carry the mark yet (an API schema change, left open). The
  truncation itself, and the 64 MiB byte budget that fails the round, are
  unchanged (`TestTruncatedSyncIsRecordedOnTheFeedAndClearedByAFullOne`,
  `TestTruncatedFeedIsReportedOnItsOwnSurfaces`).
- **A stale blocklist-feed alert that reached nobody no longer consumes the
  node's one page for that episode (`SEC-BLFEED-STALE-LATCH-1`).** The
  CHAOS-123 freshness plane fires `blocklist_feed_stale` at most once per
  episode, and the episode clears only on an observed clean sync, a feed
  removal or a restart — never on elapsed time. The latch was set before the
  alert was dispatched, while the sink drops the alert when nothing subscribes,
  which is the default posture. So an appliance that booted with an unreachable
  feed origin burned the episode on the first failed round after the grace, and
  an operator who added the `blocklist_feed_stale` webhook afterwards was never
  paged while the deny list went on not refreshing for the life of the process.
  The latch now tracks DELIVERY: it is consumed only by a dispatched alert, with
  the decision still inside the lock so concurrent failed rounds page at most
  once. Detection was degraded rather than dark throughout — the
  `blocklist_feed` WARN row and the `culvert_blocklist_feed_stale*` gauges are
  derived on read and stayed correct — but the push surface the feature exists
  for was lost (`TestChaos123_UndeliveredStaleAlertDoesNotConsumeTheEpisode`).
- **A stale threat-feed alert that reached nobody no longer consumes the node's
  one page for that episode (`SEC-TFEED-STALE-LATCH-1`).** The threat-feed
  staleness plane had the same shape as `SEC-BLFEED-STALE-LATCH-1` on both of
  its paths. A failed round latched `threat_feed_stale` before the sink, which
  drops the alert when nothing subscribes; and a node that booted with an
  already-stale database latched when the alert was accepted into the startup
  queue, although the flush hands it to `Dispatch`, which reaches nobody when
  no webhook is loaded — the default posture. Either way an operator who
  subscribed afterwards was never paged while the gateway went on enforcing
  against intelligence that was not refreshing. The runtime path now latches
  only on a dispatched alert, and the startup path decides at the flush — the
  only point at which the webhook store is real — under the same lock: a
  queued alert that reaches a subscriber counts as the episode's page and is
  not re-sent, one that reaches nobody leaves the episode open, and one whose
  episode was already paged between the webhook load and the flush is dropped.
  The fire-once rule is now one helper, `latchOncePerEpisodeOnDelivery`, shared
  with the blocklist plane so the two copies cannot drift. It also closes a
  narrower race in both planes: the staleness verdict is read outside the
  plane's lock, so a clean round (or, for the blocklist, a feed removal) that
  ended the episode between the verdict and the latch decision was overwritten
  by a latch for the episode it had just ended, silencing the NEXT episode until
  another clean sync. Every episode end now bumps a generation under the lock,
  the verdict carries the generation read before it, and a decision for an
  ended episode neither pages nor latches; a queued boot-time alert whose
  episode recovered before the flush is dropped rather than delivered late. The
  `threat_feed` WARN row and the `culvert_threat_feed_*` gauges were unaffected
  throughout (`TestThreatFeedStale_UndeliveredAlertDoesNotConsumeTheEpisode`,
  `TestThreatFeedStale_StartupAlertFlushedToNobodyDoesNotConsumeTheEpisode`,
  `TestThreatFeedStale_RecoveryBetweenVerdictAndLatchIsNotOverwritten`,
  `TestChaos123_EpisodeEndBetweenVerdictAndLatchIsNotOverwritten`).
- **A withdrawn CDR pool member is unpublished before its connection is closed
  (`SEC-CDR-REDIAL-CLOSE-ORDER-1`).** The automatic re-dial publishes the
  members it dialled and then re-validates them, withdrawing any whose registry
  entry disappeared in between. That post-publish pass closed a withdrawn
  member's connection while the member was STILL in the published pool, and
  nothing filters a closed client out of selection: `cdrClientPool.pick`
  selects on breaker state alone and `CDRClient.closedAt` is written by `Close`
  and read by nothing. A concurrent `PickReserved` could therefore hand a dead
  connection to a sanitize RPC, and under `fail_mode: open` the document it was
  drawn for passed CDR unsanitized. The decision and the teardown are now
  separate: the pass reports what to withdraw, `cdrPool.replace` unpublishes it,
  and `replace` — which already closes exactly the clients not carried over —
  does the closing afterwards
  (`TestCDRRedial_WithdrawnMemberIsUnpublishedBeforeItIsClosed`).
- **`bootstrap-resolve`'s positional-argument refusal no longer prints flag
  values.** The refusal echoed the whole discarded tail; `sanitizeLog`
  neutralizes newlines but does not redact values, and that FlagSet owns
  `--catalog-url`, an operator-supplied origin that can carry userinfo
  credentials. Since `scripts/install.sh` collects this stderr into the install
  log, a mirror credential landed in a file that is routinely attached to
  support bundles. The refusal now echoes only the first token and the flag
  NAMES, through the same position-based `redactArgValuesWith` the main binary's
  CHAOS-122 refusal uses — so a dash-leading secret is redacted too and an
  unknown flag name is treated as taking a value. `--data-dir` still appears by
  name, so the operator can still see that the anti-rollback floor was among the
  discarded flags. Pre-existing; the main binary's copy was fixed separately
  (`TestChaos122_BootstrapResolveRefusalRedactsFlagValues`).
- **A policy rule on an IP-literal destination now matches every spelling of
  that address.** `destFqdn` literals were compared as text, so a Block/Drop
  rule on `192.0.2.7` did not match `[::ffff:192.0.2.7]`, and one on
  `2001:db8::1` did not match `2001:db8:0::1` or the bracketed `[2001:db8::1]`
  of a port-less request; the request took a lower rule or the default action
  and was forwarded to the address the rule names. Both the rule pattern and
  the request host are now compared by address. Hostname and wildcard rules
  are unchanged; an Allow rule on a literal likewise now covers the other
  spellings of the same address
  (`TestPolicyFlow_BlockedIPv4LiteralNotBypassedByMappedSpelling`).
- **A fail-closed scan-timeout cooldown is no longer the scan cache's standing
  eviction victim (`SEC-SCANCACHE-VICTIM-1`).** The new heap eviction dropped
  the live entry closest to absolute expiry, which is the right victim among
  content verdicts (all at the configured TTL) and the wrong one once
  `SetTTL` entries share the cache: `internal/secscan`'s 30 s fail-closed
  scan-timeout cooldown was always the heap root against a 1 h content TTL, so
  at capacity it survived exactly **one** insert of any new key. The
  anti-stampede guard — whose job is to absorb a burst of requests for one hot
  object while the scanner is unhealthy — was therefore inert in the regime it
  exists for, and each rescan it failed to suppress evicted another verdict in
  turn. "A miss just re-scans" is what makes dropping a verdict harmless and
  what makes dropping this entry harmful. `evictLocked` now defers to
  `liveVictimLocked`: the victim is the earliest-expiring entry carrying the
  full configured lifetime, and a shorter-lived one is chosen only when a
  bounded 8-slot scan offers no alternative, so the bound stays exact and the
  path stays O(log n). Uniform-TTL behaviour is unchanged
  (`TestLiveEviction_ShortLivedEntrySurvivesNewKeyChurn`).
- **A webhook update that omits the URL no longer blanks the stored
  destination.** The admin API's shared payload gate admits a URL-less `PUT`
  on the stated promise that "an empty URL on an update preserves the stored
  one (see `Store.Update`)" — and `Store.Update` assigned the payload
  wholesale, so a partial update that only renamed a hook or toggled it
  cleared the URL while leaving the subscription in place. The subscription
  index then still reported a subscriber, every matching alert was dispatched,
  and each delivery died at the URL barrier: security alerts stopped arriving
  with nothing failing loudly. `Store.Update` now carries the stored URL
  forward, mirroring the existing `Secret` branch; an empty URL is never a
  valid stored state, so no intent to clear is masked
  (`TestUpdate_PreservesStoredURLWhenPayloadOmitsIt`).
- **The `internal/alerts` "persistence never runs under `mu`" gate detects
  again.** `HasSubscriber` became lock-free with the subscription index, and it
  was the only reader probe in both regression tests for that invariant — so
  an implementation that fsynced under `mu` passed the whole package. Both
  probes now use `List`, which still takes `mu.RLock`, with the lock-free
  answer asserted separately.
- **Startup audit/request-log fallback lines sanitise their error text**
  (CWE-117). Both printed `%v` on an error embedding the operator-configured
  path and, for a wrapped syscall error, arbitrary OS-supplied bytes, while
  the deferred-open retry code in the same block already applied the barrier.
- **The deferred request-log open releases `writerMu` by `defer`.** The unlock
  was explicit and straddled `startPersist()`, so a panic there left the lock
  held for the process's life while the guarded retry loop recovered and
  carried on — no crash, no alert, and every reader of the sink blocked. Since
  the persistence queue blocks rather than load-sheds, a full queue would then
  wedge every proxied request in `reqlog.Add`. Not reachable at the previous
  revision; the invariant the retry loop documents now actually holds.
- **`culvert-maint` rejects `.` and `..` as `ComposeFile` at the runner layer
  too**, matching the installer and the config loader rather than leaving the
  runner's copy of that acceptance set as the weakest of the three.
- **`requiredScope` / `requiredAudience` are documented as credential-path
  only** (`auth_oidc.go`, `config.example.yaml`). Both are evaluated on the
  introspection response, so the browser SSO flow — which receives an ID token
  carrying no scope claim, with its audience already pinned to the client id —
  is not gated by them, and the captive-portal path must be restricted with
  group/claim mapping. Documented rather than changed: enforcing it needs the
  authorization request and the token-response check changed together, and
  RFC 6749 §5.1 makes the response's `scope` optional, so getting either half
  wrong locks every SSO user out. See `SEC-OIDC-FILTER-SCOPE-1` in
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-11-18.md`.

- **The CHAOS-122 argv refusal no longer prints a credential that begins with
  `-`.** Its "values redacted" tail decided what was a value by the leading
  dash alone, so `culvert STRAY -pass -Hunter2` echoed `-Hunter2` to stderr,
  which every orchestrator collects. A value is now identified by position: the
  token after any `-flag` written without `=` is redacted unless that flag is a
  defined boolean flag, which is how the flag package itself consumes it
  (`TestChaos122_RefusalRedactsADashLeadingValue`).

- **An OIDC profile's `requiredScope` / `requiredAudience` are now enforced for
  every token presented as a proxy credential.** The registry OIDC provider
  accepted a JWT that validated locally against the JWKS before it consulted
  introspection, and the two filters are evaluated on the introspection
  response only — so any token the IdP had signed for the profile's client id
  (an ID token, which carries no scope at all) authenticated on the
  `Proxy-Authorization` path whatever the filters said. With either filter
  set, the local shortcut is now skipped and introspection is the only path
  that can admit; a profile with a filter and no introspection endpoint admits
  nothing on that path. Profiles with neither filter, the browser SSO flow and
  the legacy single-provider backend are unchanged
  (`TestOIDCFlowCredential_RequiredFiltersApplyToLocallyValidJWT`).


- **A non-TLS client can no longer opt out of HTTP/2 TLS inspection
  (`SEC-INSPECT-PLAINTEXT-1`, native-ALPN leg).** The strip-ALPN inspect path
  began refusing a client whose first byte is not a TLS handshake record; the
  native-ALPN leg — the one an `InspectHTTP2` decryption profile or an explicit
  `stripAlpn: false` rule selects — kept its raw-relay fallback, and its comment
  still called itself a mirror of the strip path's. A client that issued
  `CONNECT`, waited for the `200` and sent any first byte other than `0x16`
  therefore received a raw TCP tunnel instead of an inspected session: no
  inner-host pin, no file block, no file-profile block, no DPI, no malware scan
  and no per-request log row, on a destination an operator had explicitly marked
  for inspection — and recorded as a benign `non_tls_fallback` rather than as a
  refusal. It was the MORE reachable of the two legs: the strip path handshakes
  the origin before it peeks, so its fallback needed a TLS-speaking origin and a
  non-TLS client, whereas the native leg must wait for the client's ALPN offer,
  so the upstream handshake is still ahead of the peek and the client alone
  decided — against any origin, TLS or not (proven against a plain-TCP origin,
  which the strip path would have `502`'d). The native leg now refuses and closes
  both legs, recording the refusal through the ADR-0011 taxonomy, and the two
  refusals are ONE function (`refuseNonTLSInspectClient`), because the drift
  between them was the vulnerability. `maybeFailOpenClient` is deliberately not
  consulted: learning an auto-exclusion here would bypass inspection for the host
  on the next connection. CWE-693, with CWE-350 for the unpinned inner host.
  **Behaviour change:** a genuine non-TLS protocol over `CONNECT` (SSH, RDP) to a
  host matched by an `InspectHTTP2` rule is now refused rather than tunneled —
  unlike the strip path, that case was reachable here. Give such a destination an
  explicit Bypass rule, which is auditable; a silent per-connection opt-out
  chosen by the client is not.
- **The HA join token no longer travels in culvert's command line
  (`SEC-HA-TOKEN-ARGV-1`).** CHAOS-121 fixed an HA compose whose startup script
  was never executed — the image's `ENTRYPOINT ["./culvert"]` received the script
  text as argv, so `$HA_TOKEN` was never expanded. Making the script run expanded
  it into culvert's argv for the first time, and `-ha-token` was the binary's
  only channel. `/proc/<pid>/cmdline` is readable by any account in the PID
  namespace while `/proc/<pid>/environ` is restricted to the process owner, and
  this token is not merely a join bearer: it is the AES-256-GCM key-wrapping
  passphrase for the CLUSTER CA private key in the HA state bundle
  (`CAKeyEncrypted`, its only transport), so an unprivileged local reader could
  join as a standby, pull the bundle and mint node certificates. Root or
  docker-socket access was always sufficient via `docker inspect`, so the new
  exposure was specifically to unprivileged local readers. `CULVERT_HA_TOKEN`
  is now the env channel — mirroring `CULVERT_CA_PASSPHRASE` and
  `CULVERT_LOG_PASSPHRASE`, whose own comments state this preference — and the
  shipped compose uses it. The leader's "Enable HA" panel was a second route to
  the same exposure: the deploy command it generates for the admin to paste on
  the standby emitted `--ha-token <value>`, putting the token in that node's
  argv for the life of the process. It now emits
  `CULVERT_HA_TOKEN=<value> ./culvert …`, which the shell passes in the child's
  environment rather than as an argv word. The operator deployment guide and
  `config.example.yaml` say which channel to use and why. `-ha-token` is kept and still wins when both are set,
  so an operator invoking culvert directly is unaffected. The env value is
  whitespace-trimmed (a token copied out of a deploy command easily acquires a
  trailing newline) while the flag value is passed through verbatim; a
  whitespace-only env value resolves to empty so the compose's split-brain guard
  still fires. CWE-214 → CWE-522. The DP service's `--enroll` URL shares this
  channel and is recorded as residual risk.
- **A config-backup import now validates alert webhooks
  (`SEC-ALERTS-EVENTNAME-1`, second ingress).** `POST`/`PUT
  /api/alerts/webhooks` share one definition of an acceptable payload, credited
  with keeping an unvalidated value from reaching the webhook file or a support
  bundle at all. `POST /api/config/import` reconstructed every webhook straight
  through `Store.Add` and ran neither the URL nor the event-name check, so a
  backup carrying `events: ["<img src=x onerror=…>"]` and `url: "javascript:…"`
  installed with a `200`. The downstream sinks hold — the Alerts panel escapes,
  and a bad URL is refused at egress by the scheme barrier plus
  `ssrf.SafeDialContext` — and the route is `RoleAdmin`, so this was defence in
  depth rather than a live XSS or SSRF; but the character class and the 64-byte
  bound exist so the value never reaches the file, and a control enforced at one
  of two ingresses is the shape of defect that produced the original finding.
  The incoming section is now validated in the import's pre-validation block
  beside the URL-category and PAC gates, so a bad backup is refused WHOLE rather
  than partially applied. CWE-20.
- **`SEC-INSTALL-ENVLINK-1` is now honoured at every privileged site on the
  `.env` path, not only the last one.** The contract landed as a guard inside
  `env_put`: `sudo` must never act THROUGH a symlink at `$INSTALL_DIR/.env`,
  because `sudo chown <me> "$file"` follows the link and hands the invoking
  sudoer the TARGET (`.env -> /etc/shadow`), and whoever can write the stack dir
  can plant one. Two other functions take ownership of the SAME path with the
  same primitive — `setup_at_rest_encryption` and
  `persist_host_env_session_secret` — guarded only by `-e`/`! -r`, which both
  FOLLOW links. Both run BEFORE the first `env_put` at top level, so the guard
  that existed was unreachable as a mitigation: the escalation completed first,
  and `setup_at_rest_encryption`'s own "Cannot read" warning no longer fired
  because the `chown` had just made the file readable. An unprivileged owner of
  the stack dir could therefore take ownership of any root-owned file on an
  ordinary installer re-run, with no race to win. A third site,
  `carry_forward_prior_secrets`, early-returns on `-f`, which is FALSE for a
  DANGLING link, so a planted `.env -> /etc/cron.d/x` fell through to
  `sudo install`, which opens its destination `O_CREAT|O_TRUNC` and wrote the
  prior stack's secrets through the link as root to a planter-chosen path. All
  three now test `-L` first; a link is left alone and the existing
  warn-and-degrade paths take over, so the self-heal still repairs a REGULAR
  unreadable `.env` (pinned by a positive control). CWE-59/CWE-61 → CWE-269.
- **Webhook event names can no longer carry markup into the Alerts panel
  (`SEC-ALERTS-EVENTNAME-1`).** `POST`/`PUT /api/alerts/webhooks` needs only
  `RoleOperator` and validated the URL but never the subscribed event names;
  `normalizeEventNames` only migrates retired names and de-dupes, so `Add`/
  `Update` persisted whatever was sent. The admin UI then rendered those names
  into the webhook table through `innerHTML` with no escaping, while the `name`
  and `url` cells beside them both used `escHtml` — so an operator could store
  `<img src=x onerror=…>` that executed in the session of every viewer,
  operator and ADMIN who opened the panel: a privilege escalation out of the
  operator role, since an admin session carries full configuration and RBAC
  authority. Both halves are closed: the cell renders through `escHtml` (which
  also protects a name already on disk from before), and the two
  operator-reachable endpoints reject a malformed name with 400 so it never
  reaches the webhook file, a support bundle or any other consumer. The check is
  a character class, not an allowlist of known events — the catalog grows as
  rounds add alerts and is discovered by a differential oracle rather than
  declared in one list, so an allowlist would silently unsubscribe a legitimate
  new event. The `*` catch-all is admitted as a WHOLE name, never as a
  character inside one, because refusing it would cause exactly the detection
  loss `normalizeEventNames` exists to prevent. `Init` (disk) deliberately does
  not validate, so a persisted name keeps dispatching rather than being dropped
  on load; the escaped sink is what makes that safe. CWE-79, OWASP A03.

### Changed (breaking)

- **The SOCKS5 `shadow` mode and `proxy.socks5_policy_mode` are retired
  (contract SWG-901, owner decision of 2026-12-05).** SOCKS5 always enforces
  the active access policy; no configuration value turns that off.
  - `socks5_policy_mode: shadow` (evaluate and record, never refuse) stops
    startup naming the key, as `legacy` already did, and so does any value
    other than `enforce`. Remove the key. Before upgrading a node that ran
    `shadow`, review its `would_block` evidence: each one becomes a refusal.
  - `socks5_policy_mode: enforce` still loads, has no effect, and is logged
    as retired.
  - Gone with the mode: the `SOCKS5 POLICY_WOULD_BLOCK` log line and the
    `culvert_socks5_policy_decisions_total{mode="shadow"}` and
    `verdict="would_block"` series. The enforce series keep their labels
    (`mode="enforce"`), so existing dashboards and alerts still match. The
    `socks5_policy_enforcement` diagnostics row is always `ok`.
  - Previewing a candidate rulebase is proposed as a protocol-independent
    policy-engine capability (`roadmap/CANDIDATE-POLICY-SIMULATION-PROPOSAL.md`),
    not a per-listener switch.
- **SOCKS5 is policy-enforced by default, and the `legacy` mode is retired
  (contract SWG-901, owner decision 4).**
  - A node with the SOCKS5 listener and no `proxy.socks5_policy_mode` now
    decides every SOCKS5 CONNECT with the same rules and default action as
    HTTP and CONNECT. It used to skip access policy. With rules present and
    none matching, the default action now denies SOCKS5 too. An Allow rule
    that requires TLS inspection refuses the connection, because SOCKS5
    cannot inspect.
  - `socks5_policy_mode: legacy` stops startup with a message naming the
    replacement. Remove the key, or set `shadow` to preview verdicts first.
  - The startup `WARNING` about unenforced SOCKS5 is gone with the posture
    it described. The `socks5_policy_enforcement` diagnostics row is `ok` by
    default, `warn` in `shadow`. The SOCKS5 policy metrics appear only on a
    node with the listener configured, so other nodes are unchanged.
  - Unchanged: the listener is off unless configured, and the threat feed
    and the LDAP-only credential check apply in every mode.

- **Proxy authentication, once established, never switches itself off (owner
  decision "Durable Authentication Posture", 2026-11-23; contract AUTH-006).**
  Each node now keeps a durable marker, `<data dir>/proxy_auth_posture.json`,
  set the first time a proxy identity provider becomes usable — an LDAP, OIDC
  or SAML profile enabled under **Identity Providers** (admin API/GUI, or a
  Control Plane snapshot on a Data Plane node), or a legacy `ldap`/`oidc` block
  loaded at startup. From then on, a node whose providers are all deleted,
  disabled or fail to load refuses every request that requires authentication
  (HTTP `407`; SOCKS5 never offers `NO-AUTH` and refuses username/password with
  reason `auth_established_no_provider`) instead of admitting it as `unauth`.
  Only an `Exempt` authentication rule or the `Exempt` default admits traffic
  without credentials, exactly as on a node whose provider is still configured.
  The marker survives restarts, configuration-version rollback (it is not on the
  rollback surface and creates no configuration version), config import, later
  Control Plane snapshots without providers, and backup restore (backups
  include it and a restore merges it: it can set it, never clear it). There is
  no API to clear it. A corrupt or unreadable marker is treated as established.
  In a cluster the Control Plane also sends its posture to Data Plane nodes
  (`ConfigSnapshot.proxy_auth_established`, merge-only): a Data Plane node that
  enrols after the last provider was removed is established on its first
  snapshot, and one that cannot record it rejects the snapshot.
  What each installation sees:
  - **Never had a proxy identity provider:** unchanged.
  - **A provider is configured and loads:** unchanged.
  - **Upgrading a node that stores identity provider profiles but none loads
    or all are disabled**, or that has a legacy `ldap` block: the first start of
    this release finds that evidence and marks the node established, so
    authentication-required traffic that was being admitted as `unauth` is now
    refused. Before upgrading, restore a working provider, or add scoped
    `Exempt` rules (or the `Exempt` default) for traffic that must stay
    credential-free.
  New Diagnostics row `proxy_auth_posture` (since/by; `fail` while established
  with no usable provider or with an unreadable marker), audit action
  `auth.proxy_posture.established`, and an `auth_exempt_kill_switch` state for
  an established node with no provider. Activating a provider now fails (`500`;
  a snapshot is rejected) if the marker cannot be written first. See
  [`docs/operator/proxy-authentication-posture.md`](docs/operator/proxy-authentication-posture.md).

- **Admin-console credentials no longer authenticate HTTP proxy traffic (owner
  Decision 2, 2026-11-23).** Management and data-plane identities are now
  distinct on every listener. The admin account the setup wizard creates, every
  account in the admin roster (`ui_users.json`) and the `-user`/`-pass`
  (`auth.user`/`auth.pass`) pair sign in to the admin UI and API only; a
  `Proxy-Authorization: Basic` credential is verified only by a proxy identity
  provider — an enabled LDAP or OIDC profile under **Identity Providers**, or a
  legacy `ldap`/`oidc` block in `config.yaml` — through the same shared resolver
  SOCKS5 uses. There is no fallback to the admin account in any configuration:
  not when no proxy provider is configured, and not when a configured provider
  rejects the credential. What each installation sees:
  - **Admin accounts only, `Require authentication` (the wizard's default):**
    every proxy request that requires authentication is refused with a `407`
    that nothing on the node can satisfy, and the admin pair is refused like
    any other credential (`AUTH_FAIL`); SOCKS5 already behaved this way. The admin UI,
    session login, RBAC and the `--reset-password` break-glass are unchanged.
  - **LDAP or OIDC configured:** unchanged for directory users and OIDC tokens.
    An admin who presented the console password instead of a directory/OIDC
    credential is now refused.
  - **No accounts and no provider:** unchanged (requests continue to Stage-2
    policy as `unauth`).
  - **Explicitly configured unauthenticated access** — an `Exempt`
    authentication rule or the `Exempt` global default ("open mode") — is
    unchanged for requests without credentials. A request that presents a
    credential is still never exempted, so the admin pair now gets a `407`
    there too.

  **What operators must do:** before upgrading a node whose clients
  authenticate to the proxy with the admin account, configure an LDAP or OIDC
  identity provider and move those clients to directory/OIDC credentials (or
  cover them with a scoped `Exempt` rule if they must stay credential-free).
  Dedicated local proxy users, managed separately from admin accounts, are a
  planned follow-up (`roadmap/LOCAL-PROXY-USERS.md`). The Diagnostics row
  `auth_exempt_kill_switch` gains an admin-only-installation state, and
  `auth_cr_no_credential_provider` now fires on a node whose only accounts are
  admin-console accounts. The credential-verification governor (CHAOS-57,
  `credential_verification`, `culvert_auth_verify_*`) is unchanged but is idle:
  no proxy request reaches a local bcrypt comparison any more.

These SOCKS5 changes are intentional (SWG-901, owner direction 2026-11-23). They
apply whenever the SOCKS5 listener is enabled (`proxy.socks5_port` /
`-socks5-port`), in every `proxy.socks5_policy_mode` unless stated. The full list
with migration notes is in `docs/operator/socks5-policy.md` ("What changed").

- **Threat feed blocks SOCKS5.** A destination domain on the threat feed is
  refused with SOCKS5 reply `0x02` and a `THREAT_BLOCKED` request-log entry,
  checked after the blocklist and before plugins, as for CONNECT. Previously it
  was served.
- **The admin-console credential no longer authenticates SOCKS5.** There is no
  fallback to it in any configuration. A gateway whose only accounts are
  admin-console accounts still requires SOCKS5 username/password, and now
  refuses every SOCKS5 client (reason `provider_not_supported_for_socks5`). An
  admin who is also a directory user signs in with the directory password.
- **SOCKS5 credentials are checked by directory (LDAP) providers only.** SOCKS5
  username/password goes through the shared proxy credential resolver: enabled
  LDAP profiles in the identity-provider registry, in profile order, then a
  legacy LDAP provider. OIDC (whose proxy credential is a bearer token and whose
  login is interactive) and SAML identities are refused with reason
  `provider_not_supported_for_socks5`; a wrong directory password is
  `invalid_credentials`. Both appear in the `AUTH_FAIL` request-log entry's
  action and in the new `culvert_socks5_auth_failures_total{reason}` counter.
  Previously directory users in a registry LDAP profile could not authenticate.
- **SOCKS5 requires username/password when an identity-provider profile is
  enabled**, even with no local account. Previously a registry-only gateway
  offered SOCKS5 without authentication.
- **SOCKS5 request-log entries carry the user.** Entries after authentication
  (`OK`, `BLOCKED`, `THREAT_BLOCKED`, `INVALID_HOST`, `SHUTTING_DOWN`,
  `TUNNEL_CLOSED`, and the policy statuses) record the identity and
  `auth_source` (`unauth` for a client without credentials).
- **In `enforce`, an Allow rule that requires TLS inspection refuses the SOCKS5
  connection** (`inspection_unsupported`) instead of tunnelling it uninspected.
- **`proxy.socks5_policy_mode` accepts `enforce`.** It was rejected at startup.
  The setting and the `legacy` default are transitional: once verification is
  complete, `enforce` becomes the default and `legacy` is removed.

### Added

- **A stored default policy action that is not exactly `allow` or `deny` is
  now reported instead of silently enforced as deny (owner decision D,
  `POL-007`).** Enforcement is unchanged everywhere: such a value is still
  denied (fail-closed) and is never reinterpreted as allow. What changes is
  that it is visible. An `admin_settings.json` value such as `Allow`, `ALLOW`,
  `block` or ` allow` logs `AdminSettings: default_action "…" is not "allow"
  or "deny"; enforcing deny (fail-closed)…`, raises
  `culvert_default_action_noncanonical{source="admin_settings"}` and a
  `default_action_stored_value` warn row on `/api/diagnostics`, and is written
  back verbatim on unrelated settings saves (previously the next save silently
  rewrote it to `deny`) until an operator sets Policy → Default action
  explicitly. A config-version rollback whose stored value is not canonical
  (including `""` from older versions and the legacy `block`) still applies
  deny, and now says `default_action applied as deny (stored "…")` in the real
  response's `warnings` and in the `config.rollback` audit detail (the dry-run
  `valid` verdict is unchanged). A config import with such a value still keeps
  the current action, and now returns `defaultAction "…" ignored: must be
  "allow" or "deny"` in `warnings` on both the preview and the commit. A DP
  applying a CP snapshot with such a value still enforces deny and applies the
  rest of the snapshot, and now logs once and counts it
  (`culvert_default_action_noncanonical_applied_total{source}`). YAML
  `default_action` validation is unchanged (already strict). The registry's
  stale `CULVERT_DEFAULT_ACTION` entry under `POL-002` was removed (no code
  reads it). `POL-900` (boot-only derivation) is untouched.

- **SOCKS5 access policy: `shadow` and `enforce` modes (SWG-901).** A new
  startup-only key, `proxy.socks5_policy_mode`, puts SOCKS5 CONNECTs through the
  Stage-2 access policy CONNECT uses: the same evaluator, rulebase and default
  action, with the SOCKS5 user's identity, groups and authentication source.
  `shadow` records the verdict without acting on it and charges no rule hit
  counters or request-log entries. `enforce` acts on it: Allow connects; Drop
  resets the connection without a reply; Block_Page, Redirect, an unrecognised
  action and the default deny answer SOCKS5 reply `0x02` ("not allowed by
  ruleset"); rule hit counters and request-log entries are charged as for
  CONNECT. SOCKS5 has no TLS inspection, so in `enforce` an Allow rule that
  requires inspection is refused (`inspection_unsupported`) rather than tunnelled
  uninspected, unless the host is on the SSL bypass list or a fail-open
  decryption profile has learned to exclude it — the same exceptions CONNECT
  has. Both modes expose `culvert_socks5_policy_decisions_total{mode,verdict,reason}`
  and `culvert_socks5_requests_total{atyp}`; shadow also logs a sampled
  `SOCKS5 POLICY_WOULD_BLOCK` line and enforce one `SOCKS5 POLICY_*` line per
  refusal. The default, `legacy` (or the key absent), still evaluates no access
  policy; making `enforce` the default is a separate, later change. Unknown
  values are rejected at startup; older releases reject the key, so remove it
  before downgrading. See `docs/operator/socks5-policy.md`.

- **SOCKS5 policy shadow mode (SWG-901 stage 2).** A new startup-only key,
  `proxy.socks5_policy_mode: shadow`, evaluates each SOCKS5 CONNECT that passes
  the existing gates against Stage-2 policy, using the same evaluator, rulebase
  and default action as CONNECT. It records the verdict without acting on it,
  through `culvert_socks5_policy_decisions_total{mode,verdict,reason}`,
  `culvert_socks5_requests_total{atyp}` and a sampled `SOCKS5 POLICY_WOULD_BLOCK`
  log line. A SOCKS5 connection is accepted or refused exactly as before in every
  mode. Shadow evaluation charges no rule hit counters and writes no request-log
  entry. SOCKS5 has no identity resolution yet, so it evaluates every client as
  `unauth`, and identity or group rules can't match in shadow mode. The default,
  `legacy` (or the key absent), is unchanged: no evaluation, no new series, no
  new log lines. `enforce` and unknown values are rejected at startup. Older
  releases reject the unknown key, so remove it before downgrading. See
  `docs/operator/socks5-policy-shadow.md`.

- **The SOCKS5 listener can be bound to one IP address (`-socks5-bind` /
  `proxy.socks5_bind`).** It has always bound every interface (`:<port>`), with
  no option to keep it off external interfaces other than a host firewall. An
  operator can now set an IP literal (for example `127.0.0.1`, or a management
  interface's address). Opt-in and startup-only: unset keeps the
  every-interface bind byte for byte, so existing installations are unchanged.
  Hostnames are refused at startup, naming the key, so the bound interface
  never depends on DNS; the flag is validated on the resolved value because it
  bypasses the config.yaml check. No admin API/UI setting, like the port
  (`TestSOCKS5Bind_ExplicitLoopbackBindsLoopbackOnly`,
  `TestSOCKS5BindAddress_Validation`, `TestFileConfig_SOCKS5BindValidatedAtLoad`).

- **The legacy SOCKS5 policy posture is now disclosed (SWG-901, stage 1).**
  The optional SOCKS5 listener has never called the policy engine: no policy
  rules, no default action, no threat-feed check, no Stage-1 authentication
  rules or IdP registry, and no inspection. Nothing said so - the README listed
  only "CONNECT only", the enterprise prerequisites table gave its auth as
  "Policy", and the deployment guide's copy-paste examples enable
  `-socks5-port 1080`. A node with the listener configured now logs one
  startup `WARNING` and shows a report-only `socks5_policy_enforcement` WARN
  row on `/api/diagnostics`; the README "Limitations & Known Gaps", the
  enterprise guides, the deployment guide and the SOCKS5 operator page state
  what SOCKS5 does and does not enforce. Visibility only: SOCKS5 traffic
  handling is unchanged, nothing appears on a node without SOCKS5, and
  `/ready` (default and `?strict=1`) is unchanged - it is unauthenticated, so
  it carries no posture row (`TestSOCKS5LegacyPolicyPosture_*`).
- **A stale GeoIP database is now visible to Prometheus and Diagnostics, not
  only to someone looking at the admin panel (`CHAOS-127`).** Culvert never
  refreshes the GeoIP country database and never re-reads a loaded one, so a file installed once at deployment simply ages — and the only
  staleness *judgement* in the product was a line of JavaScript in the Security
  panel (`g.dbAgeDays > 90`). Measured with a database built 1096 days ago,
  loaded and serving: `/metrics` carried 888 lines and none about the database,
  `/ready` reported `geoip: ok`, and `/api/diagnostics` produced no row. The
  `culvert_geo_*` series that look like coverage measure the resolution path's
  load, and `culvert_geo_policy_unresolved_total` counts lookups that resolved
  to *nothing* — a missing database's failure mode — so it stays at zero while a
  stale database resolves confidently to whoever owned the prefix years ago.
  What degrades is a `destCountry` rule, in the fail-open direction: traffic
  configured to be blocked is allowed, and vice versa, silently and
  self-consistently. Now exported as
  `culvert_geoip_database_{loaded,age_seconds,build_timestamp_seconds,stale,age_unknown}`
  — only on nodes that actually have a database, so a fleet-wide age rule is not
  silently satisfied by the nodes that do not — with a `geoip_database_age`
  Diagnostics row for the stale case and for the two shapes whose age cannot be
  measured at all (no readable build epoch, or a build date in the future),
  neither of which is ever reported as fresh. Alerting guidance, and why reading
  `age_seconds` without `age_unknown` is the mistake to avoid, are in
  `docs/operator/geoip-database-freshness.md`. Report-only: no rule, matcher,
  lookup or loader behaviour changes, and nothing fails closed or affects
  readiness.

- **Replacing the GeoIP database now tells you it needs a restart
  (`CHAOS-127`).** The panel advised "stale, consider updating", and an operator
  who did exactly that saw nothing change: a loaded database is never re-read,
  so the new file sat on disk while the old one kept serving. (A live reload is
  deliberately not added — closing the in-use reader unmaps memory an in-flight
  lookup may still be reading, which is a crash no recovery can catch.) A new
  `geoip_database_pending_restart` Diagnostics row appears when the file on disk
  carries a newer build than the database in use, meaning the download is done
  and only a restart is outstanding; the panel's own warning now says to replace
  the file **and restart**.

- **Adding to the blocklist now reports what the gateway actually stored
  (Product Experience).** The admin UI's "Added N host(s)" / "Imported N hosts"
  toast counted the lines it sent, not what `POST /api/blocklist` did with them.
  Three outcomes were invisible: an entry longer than 253 characters was dropped
  with only a log line; a repeat of an existing admin entry was a silent no-op;
  and an entry that can never equal a destination hostname — a URL pasted from
  an incident ticket (`https://evil.example/login`), a `host:port`, a trailing
  dot, a Unicode IDN — was stored, listed in the table and enforced nothing,
  because the blocklist is probed with the bare, normalized destination host.
  The operator saw a success toast and a row, and the destination stayed
  reachable (or, in allowlist mode, stayed blocked). The response now adds
  `unchanged`, `skipped_count`/`skipped` and `warning_count`/`warnings`
  (per-entry detail capped at 50, counts exact) next to the unchanged `added`,
  and the Blocklist panel shows the server's count plus a persistent, dismissible
  notice naming each affected entry and its reason. Description only: what is
  accepted, stored, audited, versioned and matched is unchanged, and the
  additions are fields on a response whose schema is an open object
  (`TestBlocklistEntryMatchWarning_AgreesWithTheMatcher`, a differential check
  against the real store, `TestBlocklistAdd_ReportsWhatActuallyHappened`,
  `TestBlocklistAdd_FeedbackIsBounded`).

- **Diagnostics now warns when SSL inspection does not verify origin
  certificates (Product Experience).** On an inspected tunnel the client sees
  only the certificate Culvert forges, so Culvert's check of the origin
  certificate is the only one made. A rule can turn it off inline
  (`tlsSkipVerify`) or through a decryption profile whose certificate
  verification is `skip`; users keep a valid padlock and the only trace was a
  per-connection log line. The rule list badges the inline toggle only, so a
  rule that skips through its profile looked verified. A new report-only
  `ssl_inspect_upstream_verify` WARN row counts enabled SSL-inspection rules
  whose effective verification is off, says how many skip through a profile,
  and points at the rule badge and the Decryption Profiles list. It uses the
  resolver the tunnel path uses. No row when every enabled inspect rule
  verifies; inspection, verification and policy evaluation are unchanged
  (`TestInspectUpstreamVerifyRows`).

- **A remote blocklist feed that has stopped being refreshed is now visible and
  pages (CHAOS-123).** Operator-configured feeds (Policy → Blocklist → Feeds)
  are a deny control whose imports are merge-only and persisted, so
  `culvert_blocklist_size` holds its last-good value: a node whose feed has not
  fetched in three weeks exported byte-identical metrics to one that synced ten
  minutes ago. There were no `culvert_blocklist_feed_*` series at all, so
  Prometheus and Alertmanager could not see feed freshness in any form, and
  nothing paged — the only surface was one diagnostics row gated on
  `LastError != ""`, which cannot see a feed that is never attempted. Two such
  states existed: a feed with auto-sync set to `off`, which `dueURLs` skips, so
  it recorded no error and the report stayed green forever while the feed
  contributed nothing; and the window after a settings restore, where
  `applyBlocklistFeeds` rebuilds each feed's state and clears `LastError`, so a
  persistently failing feed's row disappeared until the next round. Added: ten
  unlabelled `culvert_blocklist_feed_*` series (configured, auto-sync enabled,
  manual-never-synced, failing, never-synced, stale, stale age, oldest-success
  timestamp, sync-ok, consecutive failures), emitted only when at least one feed
  is configured; the `blocklist_feed` diagnostics row extended to the stale,
  never-synced and auto-sync-off shapes with the pre-existing failing-attempt
  row unchanged; and a `blocklist_feed_stale` alert, subscribable from the
  Alerts panel, fired once per episode and cleared only when every auto-synced
  feed is observed fresh. No series carries a per-feed label and no surface
  carries a feed URL or the fetch error — a feed URL routinely embeds a token
  and `/metrics` is commonly scraped unauthenticated. Enforcement, cadence,
  persisted state and wire formats are unchanged; staleness deliberately does
  not fail readiness. Runbook:
  `docs/operator/blocklist-feed-freshness.md`
  (`TestChaos123_*`, 19 tests).

- **Diagnostics now warns when a Sluice client certificate is about to
  expire without renewing (Product Experience).** Culvert renews each
  enrolled instance's CDR client certificate once fewer than 30 days remain,
  but a renewal that keeps failing (or never runs, because the poller is only
  armed when CDR is enabled at startup) was visible only as a `RenewCert
  failed` log line and a badge in CDR → Instances. Diagnostics stayed green
  until the certificate expired and the instance stopped authenticating. A
  new report-only `cdr_client_cert` WARN row counts enabled instances whose
  certificate has expired or has fewer than 14 days left and points at the
  Cert expires column and the revoke/re-enroll fallback. No row when CDR is
  off or every certificate is healthy; renewal, enrollment and CDR
  enforcement are unchanged.

- **Diagnostics now warns when CDR has recently fallen open (Product
  Experience).** Under `cdr.fail_mode: open` (the default), a Sanitize call
  that errors (engine `ERROR`, timeout, transport fault) passes the original
  document on unsanitized; DPI and ClamAV/YARA still run after it and may
  block it. The `cdr` row reports pool availability, so with every instance
  reachable it read `enabled-healthy` while documents were passing CDR
  unsanitized. The only signals were `culvert_cdr_fail_open_total` on
  `/metrics` and per-request `CDR_ERROR` rows; the CDR page shows the
  fail-open posture, not that it fired. A new report-only
  `cdr_fail_open_recent` WARN row gives the count since startup and how
  long ago the latest one happened (on the monotonic clock), points at the
  `CDR_ERROR` request-log filter and the `fail_mode` setting, and clears 24h
  after the last one. No row when CDR is off, under `fail_mode: closed`, or
  when nothing fell open. Fail mode, outcomes and counters are unchanged.

- **Diagnostics now warns before an SSL inspection Root CA that Culvert will
  not renew expires (Product Experience).** Only a Culvert-generated CA is
  auto-rotated. An imported CA, or a legacy bundle with no provenance record,
  keeps signing until it expires, and then every inspected HTTPS connection is
  refused. Inside the 30-day renewal window the only signals were a daily log
  line and a `cert_expiry` alert that fires only if a webhook subscribes to it.
  `root_ca` kept reading "root CA initialised" until the outage. A new
  report-only `inspection_ca_renewal` WARN row gives the days left and the
  provenance class, and names the GUI remedy (upload a renewed CA under
  Certificates, or classify an unknown bundle with `CULVERT_CA_PROVENANCE`). No
  row for a managed CA, for a CA with more than 30 days left, or for an expired
  CA, which `root_ca` already fails. Rotation, signing and trust are unchanged.

- **Diagnostics now flags the admin-route authorization break-glass (Product
  Experience).** Setting `CULVERT_C2_ENFORCE` to a false-ish value puts the
  admin-route metadata gate in shadow (log and count, never block). That was
  visible only in the startup environment and on the admin-only Governance
  page, whose `governance_health` still reads `healthy` in shadow, so a node
  left in break-glass after an incident looked identical to a healthy one on
  `/api/diagnostics`. A new report-only `admin_route_enforcement_shadow` WARN
  row names the switch, states that each handler's own role check still
  applies, carries the would-deny count and tells the operator to remove the
  variable and restart. No row in the default enforce mode; enforcement, the
  mode and the counters are unchanged.

- **A contained panic now tells an operator (CHAOS-120).** `recordCrash` is the
  single sink every recovered panic funnels into — the proxy plane, the admin
  plane, `runGuarded`/`recoverGoroutine`, and every `internal/*` background
  round through `obs.SetPanicSink`. It incremented
  `culvert_crash_records_total{component}`, stored a bounded record, wrote one
  ERROR line and one audit entry, and fired **no alert**, for 62 of the 63
  component labels the tree declares. The 63rd alerted itself from
  `HAState.notePanicRound`, whose doc comment states the rule the others were
  missing: "without them the containment would trade a loud crash for a silent
  one, which is the failure class the guard exists to remove". Four consecutive
  rounds recorded this as residual risk (CHAOS-116 `4`, CHAOS-117 `5`,
  CHAOS-118 `1`, CHAOS-119 `3`) without closing it. The new `panic_contained`
  event fires from the sink, so it covers every component and every round that
  adds one. The payload carries the component and the crash id and **nothing
  else** — a recovered panic value can embed a credential, `sanitizeLog` scrubs
  control characters rather than masking secrets, and a webhook is an egress.
  Latched to one alert per component per hour (the counter carries the repeat
  rate); magnitude-compared so a backward clock step costs one window, not a
  whole step (CHAOS-84). The alert-delivery plane is excluded from alerting
  about itself: it cannot deliver news of its own failure, and firing from
  there re-enters the sink through `fireAlert`'s own recover in a loop that
  never terminates. The subscriber gate deliberately sits INSIDE the dispatch
  goroutine, not before it as every other fault-driven producer does, because
  `internal/alerts` releases its store mutex with a bare trailing `Unlock` in
  `Add`/`Update`/`Delete` — so a panic inside one of those critical sections
  strands the mutex and re-enters the sink, and a gate on the sink path would
  have blocked the sink forever on a lock the panic itself stranded. A new AST
  gate holds the invariant: no function on the sink's synchronous path may
  touch a lock owned by another plane.

### Fixed

- **`install.sh` on Debian/Ubuntu recovers when the Docker apt key download
  failed on an earlier run.** `gpg --dearmor -o` creates its output file before
  reading input, so a failed download of Docker's signing key (network blip,
  proxy error) aborted the install and left a zero-byte
  `/etc/apt/keyrings/docker.gpg`. Every re-run then treated the key as already
  present, skipped the download and stopped at `apt-get update` with
  `NO_PUBKEY` / "repository is not signed" until the file was deleted by hand.
  The key is now dearmored into a temporary file and installed only when
  complete, an empty leftover keyring is replaced, and a failed download ends
  with a message naming the URL. A keyring that already holds a key is left
  untouched.

- **A stale open-attempt marker no longer destroys the healthy store that
  replaces the one it accused, nor the real corruption evidence beside it
  (`CHAOS-127`).** `storeguard` leaves a `.opening.<pid>-<ns>` breadcrumb
  before handing a Badger store to `badger.Open`, so a start that dies inside
  the open is detected by the next one, which quarantines the damaged
  directory. `recoverBeforeOpen`'s fault branch already handled the case where
  the accused store is simply *gone* — an operator reclaimed the space, or a
  previous start quarantined it and died before clearing the breadcrumbs — and
  cleared the marker, with the reason recorded in the source: keeping it "would
  report a phantom recovery on every start". The poison branch in the same
  `switch` had no such case. `ApplyQuarantine` reports an absent directory as a
  SKIP, and a skip is exactly what makes the marker clearing conditional, so
  the marker survived every open at which the directory was absent — for the
  life of the data directory. The first open that found a directory there again
  (Badger `MkdirAll`s a fresh one, and the admin history-store toggle re-opens
  within seconds) then fired `TriggerPoisonMarker` against that **healthy**
  replacement: it was renamed to `<dir>.corrupt.<T2>`, and because
  `MaxQuarantinedCopies` is 1, `pruneQuarantines` deleted `<dir>.corrupt.<T1>`
  — the genuine evidence from the original failure. Measured on the pre-fix
  tree: the second open reported `quarantined=true`, the rebuilt store was
  moved aside, and the original evidence survived = **false**. The affected
  stores are the request-history store (`logstore`, a retained compliance
  artifact) and the URL-category store (`catdb`, a full feed rebuild). A
  resolved poison marker is now cleared the way the fault branch clears its
  own, together with any fault marker recording the same resolved condition,
  and a removal that fails is reported rather than swallowed — so the open
  refuses to create a replacement it cannot protect, exactly as a failed
  `clearFault` already did. Nothing changes for a marker whose store is still
  present: that is a real incomplete open and is still quarantined before
  Badger is allowed near it.

- **A WebSocket upgrade to an origin that never answers no longer holds a
  proxy goroutine and two sockets indefinitely.** On the plain-HTTP WebSocket
  path the proxy dialled the origin, forwarded the upgrade request and waited
  for the response on a connection with no deadline and no link to the client.
  An origin that accepted the connection and stayed silent kept the handler,
  the origin socket, the client socket and the client's per-IP
  connection-limiter slot for as long as it kept TCP up — including after the
  client had disconnected. Measured through the real listener: 500 upgrades to
  a silent origin, each client disconnecting at once, left 470 goroutines and
  940 descriptors held 40 s later; now 0 and 0. The exchange is bounded by the
  30 s plain-HTTP origin budget (`upstreamRequestTimeout`) until the origin
  answers `101`, and is released immediately when the client disconnects. An
  established WebSocket tunnel is unaffected and keeps its own idle timeout.
  **Behaviour change:** a response to an upgrade request the origin *declined*
  (any status other than `101`) is now subject to the same 30 s whole-exchange
  limit as every other plain-HTTP response; it previously had none.

- **The maintenance agent no longer runs a keyed request a second time after it
  restarts.** The `idempotency_key` cache lived only in process memory. After a
  restart, a retry of a request that had already finished was admitted as a new
  operation and executed again (a backup ran its container again; a
  `restore.commit` stopped, restored and started the stack again), and
  `GET /v1/operations/{id}` for the finished operation returned 404. A keyed
  request is now recorded under `state_dir/idempotency/` before it is admitted
  and its outcome is recorded when it finishes. After a restart: a finished
  request is answered `200` with its original `op_id` and recorded result, runs
  no command, and needs neither the maintenance lock nor an execution slot; a
  request that was admitted but has no recorded outcome is answered `200` with
  its original `op_id` as `failed(agent_restart_interrupted)` and
  `outcome: "unknown"`, and is **not** run again — submit a new
  `idempotency_key` to run it deliberately. This is not exactly-once execution:
  an agent that dies after an operation's last side effect and before its
  outcome is recorded reports that operation as unknown, not as succeeded.
  Records are kept for the idempotency window (24h, or `operation_timeout` if
  longer), at most 1024 of them, each at most 64 KiB (an oversized result is
  omitted from the record). Two behaviour changes for clients: reusing a key for
  the same kind of operation with a **different payload** now returns
  `422 idempotency_key_reused` naming the original `op_id` (it used to return
  the first operation as if the request were the same); and if the record store
  cannot be read or written, requests that carry an `idempotency_key` are
  refused with `503 idempotency_store_unavailable` (or
  `409 idempotency_record_unreadable` for one unreadable record) while requests
  without a key are served as before. The key is still scoped by peer and by
  operation kind, and a request without a key is still never deduplicated or
  recorded. An older agent ignores the new directory.
- **The admin console now shows what a configuration rollback will change, and
  what it did.** The Rollback button applied the stored version immediately
  after a generic confirmation and then reported "Rolled back successfully",
  discarding most of what `POST /api/config/versions` answers: the pre-flight
  verdict (a version that cannot be restored) was never shown, and a rollback
  that was applied but could not be written to disk (`rolled_back_not_durable`)
  was reported as "Rollback failed" beside a raw JSON body, although the running
  configuration had changed. The confirmation now carries the server's own
  `dry_run` preview — which captured settings differ from the running
  configuration, and the warnings — and the outcome stays on the Config
  Versions panel: applied, applied with warnings, applied but not saved, or
  refused with nothing changed. The comparison behind the preview and the
  version diff also reports a rule whose action or conditions differ under the
  same name and priority; it used to compare names only and said nothing. No
  rollback behaviour, API field or status code changed.

- **The "retaining rule … with unrecognized action" warning is now said once per
  fact, and only where it is true.** It was written on every bulk replace of
  the rulebase, so an unchanged control-plane republish repeated it for every
  retained rule, and opening a policy draft wrote "matching traffic will be
  blocked" about a candidate rule that enforces nothing. The running policy now
  announces a retained rule when it first appears, when its action changes, or
  when it returns after being removed; an identical republish, a rollback to
  the same rulebase and a draft commit that carries the rule through are
  silent, and the draft's candidate store never announces. Loading the policy
  file still announces every retained rule each time. Enforcement is unchanged
  (such a rule still matches and blocks), and the Diagnostics entry
  `policy_rules_unknown_action` still lists every retained rule for as long as
  it is in the running policy.

- **The Policy Tester now answers for the host the proxy actually enforces
  when the request target is percent-encoded.** Go's request parser decodes an
  encoded international host before the proxy sees it, so a client that sends
  `b%C3%BCcher.de` is matched against the rules for `bücher.de`. The tester
  matched the literal percent string instead and reported "no rule matched"
  for a destination the data path blocks. `POST /api/policy/test` now resolves
  its `host` with the same standard-library request parser the data path sits
  behind: an encoded host is decoded once, exactly where the URL grammar
  allows it, and input the parser accepts is answered for its host as on the
  wire. **Behaviour change:** the tester now answers `400` where the proxy
  does — for a target the parser refuses (a non-numeric port such as
  `host:http`, a malformed or forbidden escape such as `%2F`, `%3A` or `%ZZ`)
  and for a host with no valid canonical form (the proxy's `INVALID_HOST`) —
  instead of "no rule matched, the default applies". A bare IPv6 address is
  still accepted and treated as bracketed. Enforcement is unchanged. This is
  an intentional compatibility correction, documented on the operation in the
  API contract; it needs no major contract version, because every refused
  input is one the data path already refuses.
- **Opt-in startup recovery for an image change the maintenance agent was
  killed in (`reconcile_on_startup = "converge"`, contract `AGT-900`).** The
  default stays `"off"`: startup reports the interrupted operation and changes
  nothing, exactly as before. With `"converge"`, after reporting it the agent
  holds the maintenance lock (state-changing requests get 409; reads are
  served) and acts only on proof: it moves the fixed tag back to the recorded
  previous image when the container still runs that image (the kill landed
  between `docker tag` and `compose up`); it finishes an inline rollback whose
  journal record says it was armed and whose tag is already on the previous
  image (`compose up`, health gate, verify by image id), or, when the agent
  was killed before that rollback moved the tag back, first moves the tag to
  the recorded previous image and then does the same (Docker is re-read before
  each change, and anything the recovery did not cause itself stops it); or it accepts,
  without touching Docker, an upgrade recorded as verified whose image runs
  under the tag and answers `/ready`. Everything else, including a new image
  that is running but never passed the health gate, is reported as
  `recovery_required` and left alone; so is a previous image that fails the
  health gate after a finished rollback, until it answers `/ready` (a record
  of an armed rollback is never removed before the previous image answers
  `/ready`, even when only the tag had to move back); with Docker
  unreadable it defers. It
  never pulls, never runs `down`, and tries an action at most twice per
  record. The interrupted operation stays `failed(agent_restart_interrupted)`;
  the recovery is a separate `reconcile.startup` operation, and a record is
  removed only after the result is verified and audited. `GET /v1/status`
  gains `recovery_required` and `reconcile` (only in `"converge"` mode), and
  each interrupted operation `reconcile_outcome`. A second agent process on
  the same state directory does not reconcile (instance lock). An older agent
  refuses to start with the new key in its config: remove it before a
  downgrade.

- **The maintenance agent's crash journal no longer names the previous image
  as an upgrade's target (ADR-0061 finding F1).** After `docker compose up`
  returned success, the restart stage recorded whatever image the proxy then
  ran as the record's `target_image_id`, even when `up` had not recreated it
  (for example under a compose override pinning another image). The id is now
  recorded only when that image's registry digests include the digest being
  installed; the verify stage applies the same rule. An image rollback inside a
  failed upgrade also writes an optional `rollback_armed` key to the record
  before it moves the fixed tag back. The write is best-effort: if it fails, a
  warning is logged and the rollback still runs, so a failed target is never
  left running for want of the marker; the record then stays unarmed, which a
  startup reconcile never acts on. Older agents ignore the key. No startup code acts on either
  value in this change; they are the evidence an opt-in startup reconcile
  (contract `AGT-900`) needs.

- **An upgrade's `final_running_digest` now reports only an image the agent
  actually saw running, and says so when it cannot.** The maintenance agent
  used to infer the field from its own progress flags, so after some failures
  it named an image no capture had shown: the rollback target while the
  upgrade's image still ran, or the new image while the container was stopped.
  In the shadow lifecycle model, 48 of 172 fault paths reported an image that
  was not running. The agent now reports the image from its last capture after
  the last `docker compose up`, and takes one read-only capture at the end of
  the operation when it has none. Two result fields are new:
  `final_running_state` (`verified` or `unverified`) and
  `final_running_image_id`. `final_running_digest` keeps its key and type; it
  is empty when the state is `unverified`, or when the running image has no
  allow-listed registry reference, which is now identified by
  `final_running_image_id`. Read `final_running_state` before treating an empty
  digest as meaningful. Nothing is pulled or restarted to establish it. Contract
  `AGT-006`; design `roadmap/FINAL-RUNNING-DIGEST-PROPOSAL.md`.

- **Automatic rollback after a failed upgrade works on hosts using Docker's
  containerd image store.** On such a host Docker reports two references for
  the running proxy image: the registry one (`ghcr.io/kidcarmi/culvert@sha256:…`)
  and a local one for the fixed tag (`culvert/proxy@sha256:…`), which sorts
  first. The maintenance agent took the first entry as its rollback target, the
  local name failed `image_allowlist`, and every `upgrades.apply` recorded
  `rollback_skipped_reason: "no_prior_digest"`. An upgrade to an image that
  failed its health gate was therefore left running instead of being rolled
  back. The agent now uses the first reported reference that passes the same
  digest-form and allowlist gate. Hosts on the classic image store were not
  affected. One visible consequence: on an affected host, an upgrade whose
  restart fails and whose rollback also fails now ends `rollback_failed`
  (rollback attempted) where it used to end `command_error` (rollback skipped).
  Confirmed against Docker 29.10 / Compose v5.7.1; pinned by
  `TestApply_RollbackTarget_IgnoresLocalTagRepoDigest` (contract `AGT-003`).

- **A failed upgrade no longer leaves `culvert/proxy:pinned` on the new image
  while the old container keeps running.** The agent moves the fixed tag to the
  new image and then runs `docker compose up -d`. When `up` failed before it
  replaced the proxy container (a compose or override file that no longer
  loads, another service's image that cannot be pulled, a refused command), the
  old container kept serving but the tag already named the new image. Automatic
  rollback normally moves it back, but not when it is disabled
  (`rollback_on_failure: false`), has no usable target, or fails at its own
  pull. The operation then finished with the tag ahead: the `cli`
  backup/restore service ran the new image against the old daemon's data, and
  the next `docker compose up -d` (a restore, a manual restart) switched the
  proxy to an image that had never passed the health gate. After a failed `up`
  the agent now re-reads the running container, and if it is still the image
  captured before the upgrade, moves the tag back to that image before the
  stage returns. It does not pull or restart anything, and it leaves the tag
  alone when the container was replaced or cannot be read. In this case
  `final_running_digest` now reports the previous image (it reported the new
  one, which was not running). When the previous image has no allow-listed
  registry reference the tag cannot be moved back; the operation log says so.
  Pinned by `pinned_tag_consistency_test.go` (contract `AGT-002`).

- **The CI-runner installer adds the runner account to the `docker` group
  even when a lookalike name is present.** `scripts/install-runner.sh` decided
  membership with `groups "$u" | grep -qw docker`, which also matches a
  username such as `docker-ops` or an unrelated group such as `docker-users`
  or `svc.docker`. The script then skipped `usermod -aG docker`, suppressed
  the closing re-login note and reported success, while every job on the
  runner failed with "permission denied" on the Docker socket. Both checks now
  use the exact-name `user_in_docker_group` helper `scripts/install.sh`
  already uses. Pinned by `install_runner_docker_group_membership_test.go`.

- **An upgrade or rollback cut short by a maintenance-agent crash is now
  reported in full, and stops being reported once it has been dealt with
  (ADR-0061, contracts `AGT-004`/`AGT-005`).** After the agent died
  mid-operation, its next start marked the operation
  `failed(agent_restart_interrupted)` and nothing more: no phase, no audit
  entry, no rollback reference, no mention in `GET /v1/status`, a `started_at`
  equal to the restart time — and, because the journal record was never
  removed, the same operation was announced as a new failure at every later
  start, long after the appliance had been repaired. A kill between
  `docker tag` and `compose up` leaves `culvert/proxy:pinned` on the new image
  while the container runs the old one, and nothing told the operator.
  The operation now carries `result.interrupted` (phase reached; whether
  Docker may have changed; the validated target and previous image
  references; what to do), the audit log gets one terminal entry, and
  `GET /v1/status` lists `interrupted_operations` from the journal on every
  request together with a live `pinned_tag.matches_running` and
  `running_image`. The record is retired, with an audit entry, when a later
  upgrade or image rollback succeeds after re-pinning the tag and passing the
  health gate; an already-current upgrade, which re-pins nothing, does not
  retire it. **Startup still runs no Docker command**: the agent does not roll
  back or complete an interrupted upgrade by itself (`AGT-900` remains open).
  Image references from the on-disk journal are returned only after the
  repo-bound digest check, and the journal file name, not the `op_id` inside
  it, identifies a record. The journal gains three optional keys an older
  agent ignores. Operator steps:
  `docs/operator/release-management-agent.md`.

- **An upstream mTLS client certificate that could not be loaded at startup is
  now loaded automatically once it becomes loadable, without a restart.** When
  the configured `proxy.client_cert_file` / `proxy.client_key_file` pair was
  missing, unreadable or mismatched at boot (a secret volume not mounted yet, a
  certificate the issuer had not written, wrong ownership), upstream
  connections carried no client certificate for the life of the process.
  Upstreams that require mutual TLS rejected the node, and the
  `upstream_mtls_client_cert` Diagnostics row said to replace the files *and
  restart*. Culvert now re-attempts the same two configured paths on the
  deferred audit-log cadence (10 s doubling to a 2-minute cap, with jitter, no
  attempt limit) and records a `system`-attributed
  `upstream_mtls.client_cert.auto_load` audit entry when the pair loads. New
  upstream connections then present the certificate as after a restart. It is
  not a rotation: a certificate that loaded at startup is never re-read, so an
  expired or replaced file on such a node still needs a restart, and the
  installation refuses when a client certificate is already in place. It never
  tries another path, and does nothing when no certificate is configured or
  only one of the two files is (a configuration error). The TLS floor is never
  lowered: with OCSP checking on it stays TLS 1.3 until the next restart. No
  configuration, settings or version change.

- **A GeoIP database that could not be opened at startup is now loaded
  automatically once it becomes readable, without a restart.** When the
  configured `-geoip-db` / `proxy.geoip_db` file was missing, unreadable or
  truncated at boot (a volume not mounted yet, a download that had not
  finished, wrong ownership), GeoIP stayed disabled for the life of the
  process. Destination-country rules cannot match without a database, so an
  enabled country block rule stopped blocking, and the
  `geoip_database_for_rules` Diagnostics row said to fix the file *and
  restart*. Culvert now re-attempts the same configured path on the deferred
  audit-log cadence (10 s doubling to a 2-minute cap, with jitter, no attempt
  limit) and records a `system`-attributed `geoip.database.auto_load` audit
  entry when it loads. Country rules then match exactly as after a restart.
  It is not a reload: it publishes only while no database is loaded, so it
  never replaces or closes a live reader (GEO-1 is unchanged, and a newer
  `.mmdb` on a node whose database loaded still needs a restart). It never
  tries another path and does nothing when no database is configured. No
  configuration, settings or version change.

- **The maintenance-agent installer no longer aborts on a double-quoted
  `image_allowlist`.** `extract_toml_string` in
  `packaging/culvert-maint/install.sh` copied a TOML basic (`"..."`) string's
  bytes verbatim, so `image_allowlist = "^ghcr\\.io/..."` (valid TOML that the
  agent decodes to `^ghcr\.io/...`) reached the installer's cross-check with
  both backslashes and failed it: the install died with "proxy_repo ... is not
  matched by image_allowlist" for a config the agent itself accepts. Basic
  strings now end at the first unescaped quote and decode `\\` and `\"`;
  literal (`'...'`) strings and backslash-free values read exactly as before
  (`TestCulvertMaintInstall_ExtractTomlString_BasicStringEscapes`).

- **Enabling CDR at runtime now starts the CDR health poller, without a
  restart.** Only `loadCDR` started the 15-second poller, and only when CDR
  was enabled at boot. A node that turned CDR on from the admin toggle
  (`PUT /api/cdr/config {"enabled": true}`) or through a first enrollment's
  auto-enable sent documents through the pool, but ran no health probes, no
  client-certificate auto-renewal, no server-fingerprint rotation and no
  automatic re-dial. Its client certificate would expire unrenewed unless an
  operator restarted the process. Both runtime enable paths now arm the same
  poller after the pool build (even a failed one, as at boot), under the
  process lifecycle context. `ensureCDRHealthPoller` keeps it to one poller
  per process: repeated enables, disable/enable cycles and a boot-enabled
  node toggled again never add a second. Nothing is armed on a disable, on an
  auto-enable whose sentinel write failed, or once shutdown has cancelled the
  lifecycle. Pool build, `fail_mode`, audit (`cdr.config.toggle`,
  `cdr.instance.enroll`) and the no-config-version contract are unchanged
  (`TestCDRRuntimePoller_*`).

- **`culvert --enroll` can enroll a Data Plane node again.** The enrollment
  client dialed the Control Plane without the cluster's raw JSON gRPC codec,
  so gRPC's default protobuf codec refused the request on the node itself
  (`proto: failed to marshal, message is jsontext.Value`) and the node exited
  with `Enrollment failed`. Every enrollment path was affected: the GUI's
  enroll command, the bootstrap compose document and `docker-compose.ha.yml`'s
  `dp` service. The token was never sent, so nothing was spent on the Control
  Plane (`TestRunEnrollment_EnrollsOverRealGRPCWire`).

- **CDR re-dials a Sluice instance whose credential bundle was unreadable
  when the pool was built, without a restart.** If an enrolled instance's
  `ca.pem` / `client.pem` / `client.key` cannot be loaded when the pool is
  built (volume not yet mounted, wrong ownership, at-rest key unavailable),
  the instance is skipped. Before this fix nothing ever tried it again: the
  health poll only probes members already in the pool, and the runbook said
  to restart, because the runtime toggle zeroes `fail_mode`. Until then, an
  empty pool refused every inspected document (`fail_mode: closed`) or
  delivered it unsanitized (`open`), and a partial pool scanned with reduced
  capacity.

  Now the 15-second health poll re-dials missing enabled instances, using the
  same bundle load and dial as a pool build, with a 10s→2m backoff. It
  appends each instance that dials and records a `system`-attributed
  `cdr.pool.auto_redial` audit entry.

  What is unchanged:
  - Live members keep their clients and breakers.
  - The active CDR config, registry, lineage and enable sentinel are not
    touched.
  - No configuration version is written.

  When it does not act:
  - CDR is disabled in the active config.
  - The shutdown hook has run.
  - The lifecycle has been cancelled.
  - An instance was disabled, deleted or re-pointed meanwhile: it is
    re-validated before and after publishing.
  - The registry was emptied by an admin delete: the empty-registry
    bootstrap client is retried only when the last pool build itself tried
    it and failed.

  `initCDRClient`, `shutdownCDRClient` and the re-dial now serialize on one
  lifecycle mutex (`TestCDRRedial_*`).

- **Two installer runs racing on a fresh stack dir could silently skip a
  `.env` update.** `env_put` checked its lock file with one compound test that
  read it twice; a concurrent `env_put` creating the lock between the two reads
  made it look like a lock "owned by another user", so the call warned and
  skipped its variable. The check now decides on a single observation of
  whether the lock exists. Reproduced at about 1 in 200 runs of eight
  concurrent `env_put` processes; 0 in 600 after the fix. The concurrency
  tests now fail on any skip warning instead of reporting only a missing var.

- **An unauthenticated request stream can no longer stall the admin plane
  through the audit-log recovery.** The deferred open charged each evicted
  backlog entry one at a time inside the critical section holding the
  process-wide audit mutex, and the drop count is bounded only by how many audit
  entries arrive while the configured log is unwritable — `auth.lockout` is
  audited on every blocked login at `/api/auth/login`, before anyone is
  authenticated. When the operator fixed the mount, the recovery spun that many
  iterations under the lock, each allocating an error and taking the observer's
  own mutex, stalling every `auditEvent` and every audit read behind it.
  `countWriteErrorsN` now charges the batch once: `WriteErrors` still moves by
  exactly the number of entries lost — it is the operator's count of what is
  missing from the durable trail — while the degraded observer, a latch plus an
  off-goroutine alert, is called once. CWE-400/CWE-770.

- **`culvert` accepted command lines it could not parse and booted anyway, with
  every flag after the first unparsed token at its default (CHAOS-122).** Go's
  `flag` package stops at the first argument that does not begin with `-` and
  leaves it, and everything after it, in `flag.Args()`. `main` called
  `flag.Parse()` with no `flag.NArg()` guard, and `handleOneShotCommands`
  dispatches on flags only, so an argv with an unparsed tail was not an error:
  the process fell through into normal startup. CHAOS-121 found this through one
  instance — `docker-compose.ha.yml`'s shell `command:` appended to the image's
  exec-form `ENTRYPOINT ["./culvert"]` — fixed that artifact, and recorded the
  generic guard as needing its own audit of every invocation shape. This is that
  guard, and it holds for orchestrators the repository does not ship (a systemd
  unit, a Kubernetes manifest, a hand-written `docker run`, or an operator
  pasting a documented command line into a `command:` key) which no static gate
  over the compose files can reach. **The partial case is the sharper one,
  because the surface still looks configured:** measured on the real binary,
  `-port 18080 -ui-port 19090 STRAY -policy <f> -audit-log <f> -ca-path <f>`
  brought the proxy and admin UI up on the expected ports with `/health`
  reporting `{"status":"ok", …, "ssl_inspection":"ready"}`, created none of the
  three files, and logged `Policy: default action: allow` where the same argv
  without `STRAY` logged `deny` — so discarding `-policy` does not merely lose
  rules, it **inverts the posture**, per the documented configured-vs-empty rule.
  The stray token was never named in any log line, on stdout or on stderr. The
  per-subsystem degradation *is* logged (`Policy: in-memory only`, `SSLCA: Root
  CA ready in-memory`), which is why this was a legibility failure rather than a
  dark one: those lines are identical to the ones a deliberately minimal
  deployment emits, so they cannot distinguish "the operator did not set
  `-policy`" from "the orchestrator discarded the operator's `-policy`". `main`
  now refuses such an argv with exit 2 (the flag package's own usage-error code)
  and a message naming the rejected tail, the discarded-flag consequence and the
  exec-form-ENTRYPOINT cause. The check runs **before** the one-shot dispatch and
  therefore before `checkInterruptedRestore`, `checkDataDirSingleWriter` and
  anything that writes to the persisted-state root, so a rejected argv changes
  nothing on disk; the ordering is pinned by a gate, because the refusal and its
  no-effect guarantee are separable. The audit behind it found exactly two
  positional consumers in the shipped surface: `culvert bootstrap-resolve …`,
  dispatched before the global flag set is defined and therefore never reaching
  this check, and `--prepare-downgrade … --confirm <word>`, which is the single
  exception — `--confirm` is an `IsBoolFlag`, so the Tier-3 word lands in
  `flag.Args()`, and `prepareDowngradeConfirmWord` already validates that tail
  itself, so the guard defers to it rather than adding a second, weaker owner.
  Everything else in the tree passes flags only: the Dockerfile `CMD`, every
  compose `command:` (the `cli` service's `["-h"]` included), the maintenance
  agent's compose-run templates, `scripts/install.sh` and the operator runbooks.
  **Deliberate behaviour change:** `--restore <archive> --confirm <word>`
  previously committed the restore and silently ignored `<word>`; it is now
  refused. The documented bare `--confirm` commit form is unaffected, as is the
  maintenance agent, which appends a bare `--confirm`.
- **The same defect in `bootstrap-resolve`'s own FlagSet discarded the
  anti-rollback floor (CHAOS-122b).** The subcommand parses into its own
  `flag.FlagSet` and had no `NArg()` check either. The flag that matters most
  there is `--data-dir`, which carries the rollback floor `scripts/install.sh`
  stages from a surviving `proxy-data` volume (`stage_rollback_floor`) so a
  reinstall cannot be silently downgraded below the version the host last
  accepted — exactly the mirror-replay downgrade the flag exists to close. A
  stray token ahead of it would have resolved with floor 0 and still printed a
  well-formed `image_ref`, so the installer's strict output-shape gate would not
  have caught it. The subcommand takes no positional operands and now refuses
  any tail with exit 2 and an empty stdout. The installer's own argv is
  correctly quoted and conditional, so it was not itself exposed; the hand-run
  form in the runbook was.
- **The privileged maintenance agent had it too (CHAOS-122c).**
  `cmd/culvert-maint` would have silently dropped `--config`, which selects the
  config file and through it the journal, the compose path and the command
  allowlist the agent runs under, and run against the built-in default path
  instead. The shipped systemd unit passes a `--config` equal to that default,
  so it was unaffected either way; a deployment whose config lives elsewhere was
  not. The agent takes no positional operands and now refuses any tail before
  the config is read or the socket is bound.

- **The maintenance agent no longer starts on a `compose_file` its own
  installer refuses.** `packaging/culvert-maint/install.sh` rejects
  `compose_file = "."`/`".."` and any value with whitespace, quotes, `|` or
  control characters before it renders the sudoers allowlist, but the agent's
  `config.Load` checked only for a path separator. A hand-edited
  `/etc/culvert-maint/config.toml` holding `".."` loaded cleanly and the runner
  joined it under `compose_project_dir` as the PARENT directory (`-f /srv`);
  whitespace or quotes split or broke the sudoers argument match. Every later
  operation then failed at sudo/compose instead of the agent failing closed at
  startup. `config.Load` now applies the installer's exact acceptance set
  (`cmd/culvert-maint/internal/config/config_compose_file_parity_test.go`).

- **The HA compose file never handed the binary its flags, so every Control
  Plane, standby and Data Plane node booted with all defaults while reporting
  healthy (CHAOS-121).** The image declares exec-form
  `ENTRYPOINT ["./culvert"]`, and Docker **appends** a container's `command:` to
  an exec-form entrypoint rather than replacing it. `docker-compose.ha.yml`'s
  `proxy` and `dp` services passed `command: > sh -c '…'`, so the real container
  argv was `./culvert sh -c '<the script>'`. Go's flag package stops parsing at
  the first token that does not begin with `-`, `main.go` has no `flag.NArg()`
  guard, and `handleOneShotCommands` dispatches on flags only — so nothing
  matched, nothing errored, and the process fell through into normal startup
  with every flag at its zero default: no `-ca-path` (a fresh Root CA every
  boot, so every client's installed trust anchor breaks on restart), no
  `-policy` (the Dockerfile's own comment calls this "CRITICAL: without this,
  rules are lost on restart"), no `-audit-log`, no `-cluster-db`, no
  `-clamav-addr` (no antivirus leg at all), no `-cp-grpc-addr` (the Control
  Plane gRPC listener never opened, so no Data Plane could reach it), no
  `--ha-join`/`--ha-token` (a standby came up as an independent **ACTIVE**
  Control Plane — the silent split-brain this file's own inline guard was
  written to prevent, inside a script that never executed) and no `--enroll` (a
  Data Plane never enrolled). `/health` returned 200 throughout, because
  `/health` is liveness and the process was alive. The shell now lives in
  `entrypoint:` and still `exec`s the binary, so culvert remains PID 1 and
  receives the SIGTERM the whole shutdown sequence depends on. Scope: v1.0.420
  already cleared the image entrypoint (`entrypoint: []`), so only deployments
  whose compose file predates v1.0.420 lost their flags and need to
  redistribute the Root CA trust anchor; a v1.0.420 deployment only recreates
  its containers to pick up the stop grace and ClamAV wait below.
- **The HA and Data Plane containers had no stop grace, so Docker SIGKILLed them
  at 10s against the 51s enforced shutdown envelope (CHAOS-121).** CHAOS-56 made
  the sequence bounded end to end and pinned it to the container's
  `stop_grace_period` with a cross-artifact gate — which reads
  `docker-compose.yml` **by name**. `docker-compose.ha.yml` declared no grace at
  all, so Docker's 10s default applied and the kill landed inside the *early*
  phase: the drain never ran (order 100 — every in-flight client tunnel severed
  instead of drained) and neither did the entire durability reserve (orders
  110-140 — syslog, community DB, log store, request log, **audit log**, log
  closer). An unclean badger close is the torn `MANIFEST` CHAOS-50's boot-path
  quarantine exists to survive, so the missing grace manufactured the corruption
  an earlier round had to build recovery for — on the nodes that hold the
  cluster store and the audit log, on every `compose restart`, node reboot and
  out-of-band HA upgrade.
- **HA and Data Plane nodes started before ClamAV was healthy, so every boot had
  an unscanned window (CHAOS-121).** Both services used the short-form
  `depends_on: [clamav]`, which waits only for the sidecar container to *start*.
  `docker-compose.yml` already used the long form with
  `condition: service_healthy` and a comment explaining why it is required;
  ClamAV's healthcheck carries `start_period: 300s` for the first-boot signature
  download, and an unreachable ClamAV is **fail-open** — bodies forwarded with
  no antivirus verdict.
- Three gates now hold these contracts over **every** compose artifact in the
  repository, discovered by a glob and a directory walk rather than named, so a
  new deployment file is in scope the moment it is added — which is the only
  shape of fix this defect has: each of the three contracts already existed in
  `docker-compose.yml`, with a comment explaining the failure it prevents, and
  none had reached the HA file. Registered exceptions carry a written reason and
  a stale entry is itself a failure. Mutation-verified against the real
  artifact: reverting `docker-compose.ha.yml` alone fails all three gates with
  six named violations.

- **A configured request log that could not be opened at startup no longer
  needs a restart.** When `request_log_file` / `-request-log` failed to open at
  boot (a missing directory, wrong ownership, a volume not yet writable), the
  traffic log stayed in the 5000-entry in-memory ring for the life of the
  process and the `request_log_persistence` row said to fix the path *and
  restart*. Culvert now re-attempts the same configured path, with the same
  rotation size, on the audit log's cadence (10 s doubling to a 2-minute cap,
  with jitter, no attempt limit) and records a `system`-attributed
  `request_log.persistence.auto_open` audit entry once it opens. Entries
  recorded before the open are not replayed into the file (they stay in the
  ring), which is what a restart would also have produced. It never chooses
  another path, never replaces a live sink and does nothing after the shutdown
  hook has closed the log. No configuration, settings or version change.

- **A configured audit log that could not be opened at startup no longer needs
  a restart.** When `audit_log_file` / `-audit-log` failed to open at boot (a
  missing directory, wrong ownership, a volume not yet writable), the trail
  fell back to the 500-entry in-memory ring for the life of the process and
  the `audit_log_persistence` row said to fix the path *and restart*. Every
  entry recorded in between never reached the durable record. Culvert now
  re-attempts the same configured path automatically (10 s doubling to a
  2-minute cap, with jitter, no attempt limit) and, once it opens, writes the
  entries recorded meanwhile in order and ahead of any newer one (up to the
  newest 500; anything evicted is charged to `culvert_audit_write_errors_total`),
  then records a `system`-attributed `audit.persistence.auto_open` entry. It
  never chooses another path, never replaces a live sink, does nothing after
  the shutdown hook has closed the trail, and is not armed by the one-shot
  `prepare-downgrade` command, which still refuses when its audit sink cannot
  be opened. No configuration, settings or version change.

- **The process-wide alert store is now read and swapped atomically, removing
  an intermittent data race from the race test lanes.** Alert delivery runs on
  detached goroutines (a dozen `go fireAlert(...)` / `go alerts.Fire(...)`
  producers) that read the store after the code that started them returned.
  Tests swap the store, so a goroutine left over from one test raced the next
  test's swap, and the race detector failed the root race shards under some
  shuffled orders (seen on #1911). `globalAlertStore` is replaced by an
  `atomic.Pointer` read through `alertStore()`. Production publishes the store
  once, so there is no behaviour change; a goroutine that already loaded the
  old store finishes against it.

- **The HA compose file's `proxy` and `dp` services never ran their startup
  script.** `docker-compose.ha.yml` sets `command: sh -c '... exec ./culvert
  $$ARGS'` on images built from the repo Dockerfile, whose ENTRYPOINT is
  `./culvert`. Compose prepends the ENTRYPOINT, so the container ran
  `./culvert sh -c ...`; flag parsing stopped at `sh` and the node booted
  HEALTHY (the healthcheck probes the default `:8080`) with every flag at its
  default — in-memory roster, CA and policy (nothing persisted to the `/data`
  volume), no ClamAV/YARA, no cluster DB, a standby that never used
  `HA_JOIN`/`HA_TOKEN` (and skipped the empty-token refusal), and DPs that
  never enrolled. Both services now set `entrypoint: []` so the script is the
  container process; a contract test derives the effective argv from the
  Dockerfile ENTRYPOINT and the compose service.

- **Ten alert events were fired by production code with no way to subscribe to
  them from the Alerts panel, and four of them could never be delivered at all
  (CHAOS-120).** The panel's checkbox list is the only place Culvert's alert
  vocabulary is discoverable. `admin_ui_unavailable`, `cdr_unavailable`,
  `dns_failure` and `yara_degraded` gate on `alerts.HasSubscriber` before
  building a payload — correct for a producer whose rate is set by a fault, and
  it means an event with no way to subscribe is an event that never fires, so
  for any deployment configured through Culvert's own UI those four were dark by
  construction: admin-UI access lost, CDR sanitisation unavailable, destination
  DNS failing, and YARA forwarding bodies with no verdict. `disk_critical`,
  `pac_profile_degraded`, `ha_self_fenced`, `ha_lease_reacquired`,
  `ha_resume_unfenced` and `ha_manual_failover_required` were deliverable only
  by POSTing the event string to `/api/alerts/webhooks` by hand — including the
  two HA states that do not clear on their own and say so in their own log
  lines ("operator action required", "only an operator can promote it").
  CHAOS-113 found and recorded all ten in `scanAlertGUIKnownGaps` rather than
  fixing ten operator-facing panels from a scan-sidecar round; this round's
  scope is the notification boundary, so it closes them. The panel goes from 29
  subscribable events to 40 and the known-gaps map is now empty — kept as an
  empty map, because an entry added back is a new event shipping
  unsubscribable and needs its reason recorded.

### Performance

- **Turning on the threat feed no longer costs two heap allocations on every
  allowed plain-HTTP request (`PERF-THREATFEED-URLKEY-1`).**
  `threatfeed.CheckRequestURL` runs on the request goroutine, before the policy
  engine, for every forwarded plain-HTTP request whenever the feed is enabled,
  and its per-request key derivation allocated twice for a destination that
  MISSES — which is every allowed request. One allocation was `net.ParseIP`
  reporting, via a constructed `netip` parse error, that an ordinary hostname is
  not an IP address; the other was the canonical `scheme://host/path` key, built
  on the heap purely to be looked up in a map and discarded. The IP-literal
  question is now answered by `couldBeIPLiteral`, a byte scan mirroring
  `netip.ParseAddr`'s own dispatch (1.5 ns against the 45 ns and 48 bytes the
  failing parse cost), and the key is rendered into a stack scratch and probed
  with Go's no-copy `m[string(b)]` form. Measured on a 4-vCPU Xeon @2.10GHz
  against a 100,000-entry feed, medians of n=5: a missing destination goes from
  265 ns / 112 B / 2 allocs to 177 ns / 0 B / 0 allocs serially (1.50x) and from
  93 ns to 49 ns across four workers (1.90x), which brings the full-URL check to
  roughly what the `CheckDomain` control has cost since 2026-11-17. The same
  guard removes one allocation per row from the ingest path (`NormaliseURL`,
  ~100,000 calls per urlhaus sync round). End to end, a new single-variable
  harness (`BenchmarkPerfQual_ProxyHTTPForwardPosture`) shows a deployed posture
  — a 110,000-entry blocklist plus an enabled 100,000-entry feed — going from
  +2 allocations per allowed request to zero; wall time is unchanged and not
  claimed to move, the saving being ~150 ns against a ~150 microsecond request.
  Every verdict and the on-disk DB format are unchanged, and the key bytes are
  pinned by the existing differential and fuzz target against the string path
  (`TestCheckRequestURL_MatchesCheckURL`, `FuzzCheckRequestURL`) plus new gates
  for the guard's superset property (`TestCouldBeIPLiteral_IsSupersetOfParseIP`,
  `FuzzCouldBeIPLiteral`, with
  `TestCouldBeIPLiteral_ActuallyRejectsOrdinaryHostnames` as the control), the
  spill boundary (`TestAppendParsedURLKey_SpillMatchesStringPath`,
  `TestCheckRequestURL_SpilledKeysDoNotCollide`) and the allocation claim
  (`TestBenchGate_CheckRequestURLAllocs` tightened to zero,
  `TestCheckRequestURL_MissIsAllocationFree`, with
  `TestCheckRequestURL_AllocationFree_LegacyIsNot` as its negative control).
  The superset differential caught a real defect in the first draft of the guard
  before it shipped: it refused `fe80::1`, because an IPv6 literal's leading
  bytes are hex digits rather than the colon the draft scanned for. See
  `docs/engineering/PERFORMANCE-GUARDIAN-REVIEW-2026-11-21.md`.
- **A blocklist feed sync no longer stalls every request while it parses the
  feed (`PERF-BLOCKLIST-MERGE-1`).** `blocklist.Store.MergeFromLines` parsed
  and merged the whole feed (up to 1,000,000 lines) inside one hold of the
  blocklist write lock, which excludes the `IsBlocked` check every proxied
  destination makes (HTTP, CONNECT, WebSocket and SOCKS5). It did so on every
  successful sync, including a re-sync of an unchanged feed. Measured on a
  4-vCPU host, the longest single `IsBlocked` during a merge was 640-710 ms for
  an unchanged 1M-line feed and 1.4-1.5 s for its first sync (49-67 ms and
  78-79 ms at 100k lines). The merge now parses under no lock, drops entries the
  store already holds under the cold read lock that request-path readers never
  wait on, and applies what is left in 1,024-entry write-lock holds. An
  unchanged feed takes no write lock at all (1-6 ms worst reader, which is
  scheduler and GC noise), and a first 1M-line sync measured 45-49 ms. The
  entries, attribution, return count and save behaviour are unchanged; the one
  difference is that a concurrent reader can see part of a feed listed before
  the rest, which is safe because a merge only adds
  (`TestMergeFromLines_MatchesSingleHoldReference`,
  `TestMergeFromLines_SteadyStateResyncTakesNoWriteLock`,
  `BenchmarkMergeFromLines_ReaderStall_*`).
- **The Control Plane's centralized audit ring no longer churns the heap on
  every Data Plane push (`PERF-CLUSTERAUDIT-1`).** `clusterAuditLog`, which every
  Data Plane's `PushAuditEvents` RPC funnels through under one mutex, was a
  growing slice re-sliced down to its 5000-entry window rather than a ring:
  each trim advanced the slice start by one entry, so append periodically had to
  reallocate and memmove the entire 760 kB live window with the mutex held.
  It is now a fixed-capacity circular buffer, allocated once on the first push.
  Measured on a 4-core Xeon @2.10GHz at the production size: a single-event
  push went from 562-719 ns and 655 B/op to 33-41 ns and 0 B/op, a saturated
  1000-event push from 309-328 us and 676 kB/op to 15.9-19.1 us and 0 B/op, and
  the contended fleet shape (concurrent pushes plus admin-UI reads) from
  13.8-15.9 us to 1.80-1.90 us per op. Resident memory for the saturated window
  fell from 999 kB to 762 kB. The window the admin UI reads is unchanged: a
  differential test against the frozen pre-change implementation checks
  `Count()` and every `Recent(n)` width across randomized push sequences. A
  negative ring size now disables the log instead of panicking
  (`TestClusterAuditLog_MatchesLegacy`, `TestClusterAuditLog_BufferNeverGrows`,
  `TestBenchGate_ClusterAuditAppendIsAllocationFree`,
  `TestBenchGate_ClusterAuditAppendBeatsLegacy`).
- **A SOCKS5 client that hangs up during the connect phase now releases its
  slot at once (`PERF-SOCKS5-HANGUP-1`).** The SOCKS5 pre-flight SSRF guard and
  the upstream dial ran under `context.Background()`, so a client that closed
  its connection while the resolver was slow kept the handler goroutine, its
  descriptor and its per-IP connection-limiter slot for the full 10 s guard
  budget (measured: 10.0 s) and then up to another 10 s in the dial. SOCKS5 now
  gets what HTTP CONNECT has from `r.Context()`: a background read on the client
  connection cancels the guard and the dial on EOF or reset. A byte a client
  sends early is kept and forwarded to the destination ahead of the relay, and a
  connection that cannot honour read deadlines keeps the previous behaviour.
  Verdicts are unchanged (an undetermined destination still fails closed, and
  `ssrfControl` still checks at connect time); a hang-up mid-check is logged
  instead of being recorded as an SSRF `BLOCKED`
  (`TestSOCKS5_ClientHangupReleasesWedgedGuardLookup`,
  `TestSOCKS5_OptimisticDataReachesDestination`).
- **An alert the dedup window was about to drop still paid two heap allocations
  and a process-wide mutex round trip to find that out (PERF-ALERTDEDUP-1).**
  `alerts.Store.Dispatch` is reached at REQUEST rate by fault-driven producers —
  `recordStats` per blocked request, `fireDNSFailureAlert` from four dial sites,
  `internal/secscan` per scan error, `cdr_proxy.go` per CDR submission — and
  those producers put a LOW-cardinality value in `Detail` (a rule name, a
  bounded reason class), so a flood against one rule collapses onto ONE dedup
  key that the 30 s window suppresses by construction. Suppression is therefore
  the COMMON answer on this path, not the rare one, and it was the expensive
  one: `payload.Timestamp` was defaulted BEFORE the dedup gate, so a dispatch
  about to be dropped formatted an RFC3339 stamp (~121 ns, one 24-byte
  allocation) nothing would ever read; and the gate was handed
  `event + ":" + Detail`, a 32-byte allocation built only to be looked up. The
  stamp now happens after the gate, and the key is rendered into a frame-local
  scratch so the read goes through `map[string(key)]`, which the compiler hashes
  in place. A suppressed dispatch is now **allocation-free**: measured on a
  4-core Xeon @ 2.10 GHz (n=5 medians, `RunParallel`, both shapes in ONE binary
  via the `_Legacy` controls), 240.5 → 91.3 ns at P=1, 286.1 → 131.0 ns at P=2,
  360.0 → 217.0 ns at P=4, and 2 allocations / 56 B → 0. The key BYTES are
  unchanged (`event` + `:` + `detail`), so every CHAOS-27 assertion that indexes
  `dedupMap` by that spelling still holds; event names are validated to
  `[a-z0-9_]` so the encoding stays unambiguous. A key longer than the 128-byte
  scratch is not truncated — it spills to the heap for the one allocation the
  old code charged every dispatch, so the uncommon case is never worse.
  Suppression semantics, the TTL, the `maxDedupEntries` cap, the amortised
  expiry scan and the delivered payload's stamp are all unchanged. Gates:
  `TestDedupSuppressedHitIsAllocationFree`,
  `TestDispatchSuppressedIsAllocationFree` with its
  `_LegacyIsNot` negative control, `TestDedupKeyEncodingUnchanged`,
  `TestDedupSuppressedKeyLongerThanScratch`,
  `TestDispatchStampsTimestampOnDeliveredPayload`,
  `TestDispatchPreservesCallerTimestamp`, and the
  `BenchmarkDispatchSuppressed*` / `_Legacy` pairs for the curve. The dedup
  MUTEX itself still does not scale (93.0 ns at P=1 → 195.4 ns at P=4) and is
  deliberately left alone: it runs on a detached goroutine rather than the
  request goroutine, and sharding buys nothing when a flood collapses onto one
  key.

- **A scan-timeout cooldown hit no longer spawns an alert goroutine per request
  when nobody subscribes to `scan_timeout` (PERF-SCANTIMEOUT-ALERT-1).** The two
  per-response scan sites (plain-HTTP inspect and the CONNECT-inspect leg)
  fired `go fireAlert("scan_timeout", …)` without the `HasSubscriber` gate every
  other fault-driven request-path producer uses. The assumption that a timeout
  is rate-limited by the multi-second scan budget does not hold: inside the 30 s
  timeout cooldown a refused object is answered from the scan cache without a
  scan, still with Source `timeout`, so every request for it paid a goroutine
  spawn, a payload build and a round trip through the alert dedup mutex on a
  node whose scanner is already stalled. Both sites now call one gated helper,
  `fireScanTimeoutAlert`; with a subscriber the dispatch is byte-identical.
  Measured on one binary (4 vCPU): ungated ~1.8 µs / 2 allocs per call
  (~1.0 µs / 2–3 allocs at `-cpu=4`), gated ~3 ns / 0 allocs. Held by
  `TestBenchGate_ScanTimeoutAlertAllocs` (bound 0) and the
  `TestFireScanTimeoutAlert_*` dispatch tests; the premise is pinned by
  `TestChaos_TimeoutCooldownHitIsServedWithoutAScan`.

- **A scan-result cache insert at capacity stalled every concurrent verdict
  lookup for O(`cache_size`) (PERF-SCANCACHE-1).** `internal/hashcache` is the
  SHA-256 ClamAV/YARA verdict cache consulted before every body scan. When full,
  the inserting `Set` swept the WHOLE map for expired entries and then dropped
  an arbitrary 25 %, synchronously, under the exclusive lock every `Get` also
  needs. `cache_size` is an operator knob that is floored but never capped, so
  the stall grew with configuration: measured on an idle 4-vCPU host, the worst
  single insert held the lock ~10–16 ms at 100 000 entries, ~110 ms at
  1 000 000, and ~205 ms at 1 000 000 when the cache had sat idle past its TTL
  (the sweep is slowest when it has the most to delete). Entries are now also
  held in a min-heap ordered by expiry: an insert at capacity reaps at most 64
  expired entries from the root, or, if none has expired, drops the single
  entry closest to expiry. Each insert is O(log n) under the lock independent of
  `cache_size` (worst single insert, same workload: 0.5–2.4 ms at 100 000,
  1.3–6 ms at 1 000 000, residual being GC/scheduler noise both designs show).
  Verdicts, TTLs, the "a live entry is never dropped while an expired one
  remains" rule, the tighten-only `SetTTLUnless` and the `SetIfGeneration`
  epoch are unchanged; the cache now stays full instead of falling to 75 %, and
  an overwrite no longer evicts. Cost: ~32 B more per entry and ~15–25 % on the
  amortized at-capacity `Set` (~+200 ns beside a scan measured in ms);
  `Get` is unchanged. Gates: `TestEvict_*`, `TestHeap_RandomOpsKeepInvariants`,
  `TestConcurrent_GetDuringOverwriteAndEviction` (`-race`), and
  `BenchmarkSetIntoFull_*` for the lock hold.

- **The alert gate that exists to protect a degraded node was itself a
  throughput ceiling on the degraded node (PERF-ALERTGATE-1).**
  `alerts.Store.HasSubscriber` answers "will firing this event reach anyone?", so
  a producer can skip the goroutine spawn, the payload allocation and the round
  trip through the process-wide dedup mutex needed to deliver an alert to nobody.
  Every producer behind it is FAULT-driven — its rate is set by an attack or an
  outage, not by an operator: `recordStats` calls it per BLOCKED request
  (`threat_detected`, `policy_block`), `fireDNSFailureAlert` calls it per request
  from four dial sites (`proxy_http.go`, three in `proxy_tunnel.go`),
  `internal/secscan` per oversized body and per scan error, `cdr_proxy.go` per
  CDR submission. It took `sync.RWMutex.RLock`, which is two atomic
  read-modify-WRITES on ONE process-wide word, so every blocked request wrote the
  same cache line purely to read a webhook list that changes only when an
  operator edits it — and in the default posture, to iterate a list that is
  EMPTY, which is also the state of every test binary. Both the function's own
  doc comment ("Cheap: one RLock, no allocation") and the block path's
  ("The gate is a pure fast path") asserted the opposite; `hostCounter` in
  `store.go` already carried the refutation verbatim ("It used to take mu.RLock
  around the map read, on the reasoning that a reader lock is cheap. It is
  not."). The subscription answer is now derived once per mutation and published
  as an immutable value behind an `atomic.Pointer`: a steady-state read is one
  atomic pointer LOAD (a shared-line read, which scales), a bool test for the
  `"*"` catch-all hoisted out of the map, and at most one lookup in a small
  `map[string]struct{}`. `mu` still owns `hooks` and is still the only way to
  mutate it; it is no longer taken by the read path. A second, independent defect
  went with it: the scan was `O(hooks × events)` and ran to COMPLETION on a miss
  — the common answer, since a hook subscribed to `cert_expiry` is asked about
  `policy_block` on every blocked request — so an operator fanning alerts to a
  large collector set paid for their own fan-out on the block path. Complexity is
  now `O(1)` in the hook count. Measured with the verbatim RWMutex arm compiled
  into the SAME binary (go1.27.4, 4-vCPU Xeon @2.30GHz, n=5 medians, RunParallel
  so ns/op is wall time across all workers): default posture 13.07/96.35/101.70
  ns at P=1/2/4 -> 2.06/1.02/0.52 (6x at one core, 197x at four); 3 hooks
  subscribed 13.87/122.30/129.50 -> 7.76/3.66/1.82 (71x at four); 5 hooks not
  subscribed 17.76/163.60/193.80 -> 9.08/4.54/2.28 (85x at four); 50 hooks not
  subscribed 200.80/352.20/335.10 -> 9.17/4.63/2.30 (146x at four). The SIGN is
  the finding: adding cores SUBTRACTED throughput in every posture (1->4 =
  0.09-0.13x, so four cores delivered a ninth of one core's) and now adds it in
  every posture (3.98-4.27x). State the cost honestly too: at P=1 with a handful
  of hooks the win is only ~2x, because an uncontended `RLock` is genuinely cheap
  and a map lookup is not free — the case is the concurrency curve, not the
  single-core constant. This is the FIFTH instance of the identical reader-lock
  ceiling in this tree (`internal/threatfeed`, `internal/connlimit`, the IP
  filter, the top-hosts counter and `internal/scanexcl` all record the same
  finding and the same answer) and the first on an alert-producer gate. The
  failure mode that matters is not slowness but a stale index silently
  UNSUBSCRIBING a configured webhook — nothing reports a skipped alert — so the
  change is held differentially, not by timing: `hasSubscriberScan` in
  `subscriptions_test.go` is a verbatim copy of the pre-change implementation and
  both arms are asked 16 hook configurations against every event name mentioned
  in each, including the two queries that probe the catch-all encoding itself;
  `Add`/`Update`/`Delete`/`Init` are each pinned to republish (this test found a
  real gap during the pass — `Init` returns early when no `alert_webhooks.json`
  exists, leaving the fast path unarmed in exactly the default posture that
  matters most, now fixed on every `Init` exit with disk I/O still off `mu`); the
  partial-`Unmarshal` path and 4 readers against 50 add/update/delete cycles are
  covered under `-race`. The pre-existing `TestHasSubscriber` contract test is
  untouched. One `HasSubscriber` call is ~13 ns against a CONNECT this box serves
  in ~200 µs, so no end-to-end benchmark moves and none is claimed to: what was
  removed is a non-scaling term on a fault-driven per-request path, and the
  removal makes the code simpler rather than more complex. No contract code path,
  API, UI, audit or persistence behavior changes, and the on-disk
  `alert_webhooks.json` format is untouched. Full round record in
  `docs/engineering/PERFORMANCE-GUARDIAN-REVIEW-2026-11-17.md`, which also
  records `handleRequest`'s front door, policy evaluation, `persistLogEntry` and
  a whole-tree in-function `regexp.Compile` sweep as measured and already
  appropriate, and flags `Store.Dispatch`'s per-fire `[]Webhook` copy — now
  reachable under a flood because this gate stopped being the bottleneck — as
  the next thing to measure.

- **Every response Culvert decrypted took a process-wide reader lock to ask an
  empty map a question (PERF-SCANEXCL-1).** `scanexcl.Store.IsHostExcluded` is
  called from `scanInspectBody` UNCONDITIONALLY — ahead of the content-type
  gate, with no "is any scanner enabled" guard — for every response on the
  SSL-inspection path, which is the primary SWG path; again from
  `scanHTTPResponseBody` for every plain-HTTP response whenever a body scanner
  is on; and the sibling `IsHashExcluded` runs once per body scan. All three
  took `sync.RWMutex.RLock`, which is two atomic read-modify-writes on ONE
  process-wide word, so every inspected response wrote the same cache line
  purely to read a map that in steady state never changes — and in the default
  posture, to read a map that is EMPTY, because the exclusion lists are an admin
  opt-in for known-good internal mirrors. Both maps are now published as one
  immutable view behind an `atomic.Pointer`; readers take one atomic pointer
  load (a shared-line READ, which scales) and no lock, and a store with nothing
  configured answers from a length check without paying the port strip or the
  case fold the lock used to be taken around. `mu` survives, guarding only the
  persistence path and serialising writers. Measured with the verbatim RWMutex
  arm in the same interleaved invocation (go1.27.4, 4-vCPU Xeon @2.10GHz,
  `-benchtime=2s`, RunParallel so ns/op is wall time across all workers): host
  check with nothing configured 41.7/141/154 ns at P=1/2/4 -> 3.52/1.75/0.889 ns
  (11.8x at one core, 173x at four); configured miss 50.2/156/171 ->
  42.1/23.0/12.6; hash check with nothing configured 79.0/88.2/96.6 ->
  2.62/1.37/0.651. The SIGN is the finding: adding cores subtracted throughput
  in every posture (1->4 = 0.27x) and now adds it in every posture (3.3-4.0x).
  Serially, the shapes that still do the full lookup lose the `RLock`/`RUnlock`
  pair and its deferred unlock: configured host hit 45.7 -> 40.5 ns, configured
  hash hit 93.0 -> 79.9 ns. This is the fourth instance of the identical
  reader-lock ceiling in this tree (`internal/threatfeed`,
  `internal/connlimit`, the IP filter and the top-hosts counter all record the
  same finding and the same answer) and the first on the inspection path. The
  change is held differentially, not by timing: `legacyStore` in
  `scanexcl_bench_test.go` is a verbatim copy of the pre-change implementation
  and both arms are asked a corpus of case, space, port, bracketed/bare IPv6,
  trailing-dot, empty and malformed-digest inputs under nine list
  configurations; the empty-posture shortcut is pinned by an allocation budget;
  the never-mutate-a-published-view invariant is pinned by pointer identity and
  under `-race`. One `IsHostExcluded` call is ~41 ns against a CONNECT this box
  serves in ~200 µs, so no end-to-end benchmark moves and none is claimed to:
  what was removed is a non-scaling term on a per-request path, and the removal
  makes the code simpler rather than more complex. Full round record in
  `docs/engineering/PERFORMANCE-GUARDIAN-REVIEW-2026-11-16.md`, which also
  records the two end-to-end paths profiled and found already at their floor,
  and confirms `internal/reqlog`'s `ringMu` has now met its own
  written-down trigger for a sharded-ring pass on appliance hardware.

- **Concurrent SSRF guard misses for one host now share one DNS lookup.**
  `ssrf.PrivateHost*` resolved through `net.Resolver.LookupHost`, which —
  unlike `LookupIPAddr` — does not merge concurrent calls, so every CONNECT,
  WebSocket and SOCKS5 pre-flight check that missed the verdict cache for the
  same host issued its own A + AAAA lookup. A herd forms whenever a busy host's
  30 s verdict expires, and it grows with resolver latency × arrival rate, so
  a slow resolver received the most duplicate queries. Misses are now
  single-flighted per host: 64 concurrent cold checks cost 64 lookups before
  and 1 after (`BenchmarkPrivateHostBudget_ColdHerd`). Each caller still waits
  under its own context and budget and gets the same error as before. The
  shared lookup is cancelled, with the last caller's cause, only once every
  caller has left. Verdicts, the never-cache-failures rule and the connect-time
  re-check are unchanged.

- **Victim selection in the local credential cache was a scan over every active
  client, under the mutex every credential verification needs
  (PERF-AUTHCACHE-1).** `authCacheStore.evictOneLocked` answered both of its
  questions — "is any bucket front expired?" and "which front is the fairness
  victim?" — by iterating `a.buckets` and calling `frontLocked` on each, whose
  cost is a hashed map lookup on a string key. The fairness key is
  `clientFairnessKey`, so that was one lookup per ACTIVE CLIENT per insertion,
  for as long as the cache sat at its 5,000 cap — which, with a 5-minute TTL, is
  the steady state of any deployment with a few thousand active addresses. The
  cost was linear in a number an UNAUTHENTICATED client contributes to: the
  cache is populated by unauthenticated requests, negative results included
  (CHAOS-57), so the fairness policy got more expensive with the very flood it
  exists to survive. One insertion at the cap, `benchstat` n=8 (Go 1.27.4,
  linux/amd64, 4 vCPU Xeon @ 2.10 GHz): **1.352 µs at 1 client, 5.522 µs at
  100, 58.802 µs at 1,000, 328.280 µs at 5,000** → **1.426 / 1.760 / 1.596 /
  2.007 µs** (−68.12%, −97.29%, **−99.39%**; geomean −71.59%), flat in client
  count instead of linear. On a realistic 31:1 read:write mix at 4-way
  parallelism — almost all reads, which could not start while an insertion held
  the mutex — average operation cost fell **−10.17% / −56.91% / −89.30%** at
  100 / 1,000 / 5,000 clients (geomean −65.40%). The fix is
  `internal/identcache`'s, whose eviction policy this cache already shares: two
  binary heaps over the buckets holding a live entry, maintained incrementally,
  so both questions are heap roots and an insertion at the cap is
  O(log clients). The selection is unchanged — `a.victims` is ordered by the
  same `betterAuthCacheVictim`/`identcache.BetterVictim` predicate the scan
  applied — with one deliberate refinement: an expired front is now chosen by
  earliest deadline rather than by Go's randomised map order, which is
  deterministic. Costs, measured: `authCacheBucket` grows 40 → 136 bytes (the
  memoised front plus two heap positions, ~560 KB at the cap). The
  expired-front arm is flat at 1 client and FASTER at scale (median of 5:
  1,000 clients 4.18 → 2.08 µs, 5,000 clients 8.62 → 2.55 µs). An earlier
  draft reported it +42.70% slower; that figure came from a control benchmark
  that did not keep its entries expired (Codex review), and the benchmark now
  resyncs the index and re-ages its entries so every timed insertion takes the
  expired path. Held by a differential oracle against the
  scan it replaced (6 seeds × 1,500 randomised steps, all five guards
  mutation-tested), an AST wall over `evictOneLocked`, and a machine-independent
  `TestBenchGate_` ratio gate (1.00x indexed, 62.31x with the scan reverted,
  bound 10x).

- **Every successful IdP document fetch left its connection open.**
  `fetchOIDCDiscoveryOverNetwork` and `fetchSAMLMetadataOverNetwork` each build
  an `http.Transport` for one request and drop it on return. A zero-value
  transport keeps connections alive and has no idle timeout, and a pool nobody
  holds can be neither reused nor closed, so each fetch parked one TCP
  connection, its file descriptor and the transport's two loop goroutines until
  the IdP hung up: for the life of the process against an IdP or load balancer
  that does not time idle connections out. A fetch runs on every provider
  compile of a remote-document profile (boot, an IdP profile write, a CP->DP
  snapshot apply, and the recovery and revalidation loops). Both transports now
  set `DisableKeepAlives`. Measured in-process over 200 fetches against a
  keep-alive server with no idle timeout (Go 1.27.4): 200 connections still
  open and +600 goroutines (two per connection in the transport, one in the
  test server) before; 0 and +0 after. No connection reuse is given up, because
  none was possible. The request now carries `Connection: close`; the URL
  guards, the SSRF dialer, the shared fetch budget and the returned document
  are unchanged. New `idp_fetch_conn_release_test.go` counts connections on the
  server side.

- **The pre-flight SSRF guard on every tunnel path resolved DNS with no
  deadline and no link to the client, so the 10 s dial bound behind it was
  unreachable during a resolver outage.** CONNECT (bypass and inspect),
  WebSocket and SOCKS5 each bound their upstream dial at 10 s, but ran
  `isPrivateHost` in front of it under `context.Background()`. On a verdict
  cache miss that is a second, unbounded resolution of the same name: a
  resolver that stops answering held each request goroutine — with its client
  connection, descriptor and per-IP connection-limiter slot — for the OS
  resolver's whole budget (timeout × attempts × nameservers, multiplied again
  by search domains), and kept holding it after the client hung up. Measured
  against a resolver that never answers (Go 1.27.4, a two-nameserver
  `timeout:2 attempts:3` resolv.conf): the guard returned after **12.0 s**
  with the client long gone; with glibc defaults and three nameservers the
  same arithmetic is 30 s before search domains. The guard now goes through
  `ssrf.PrivateHostBudget`: the lookup is cancelled when the request context
  ends (returned in 100 ms in the same experiment) and is capped at
  `tunnelGuardBudget` (10 s — the dial's own allowance for the same
  resolution, so no destination that could have been dialled is newly
  refused). Verdicts, the 30 s verdict cache, "failures are never cached" and
  the connect-time `ssrfControl` re-check are unchanged, and an undetermined
  destination still fails closed with the same 403 / SOCKS5 `0x02`; a budget
  overrun wraps the new `ssrf.ErrLookupBudget` and, like every resolver
  failure, never `ssrf.ErrBlocked`. The timer is created only on a cache
  miss, so a cached verdict — the per-request hot path — allocates exactly
  what it did before (pinned by
  `TestPrivateHostBudget_CacheHitPaysNothingForTheBound`). New
  `tunnel_guard_bound_test.go` pins all four call sites by the cancellation
  *cause* the resolver observes rather than by elapsed time. Not changed: the
  SOCKS5 dial still runs under `context.Background()` (bounded by its 10 s
  dialer timeout, but not cancelled by a client hang-up), and concurrent
  misses for one host are not single-flighted.

- **The syslog/SIEM request sink was the one request-log sink still paying a
  reflective `json.Marshal` plus three redundant copies per record, on the
  request goroutine.** Delivery was already asynchronous — a slow collector
  costs a caller a channel send and nothing more — but the part that BUILDS the
  line stayed on the caller, and for `WriteRequest` that caller is a proxy
  request goroutine, once per logged request, on every protocol. It boxed the
  352-byte `logstore.Entry` into an `any`, marshalled it into a fresh slice,
  copied that slice into a string for `send`, and then built the header with a
  `time.Format` plus a `fmt.Sprintf` and concatenated three strings; the drain
  goroutine then put the finished line on the socket through `fmt.Fprint`. The
  same record's two OTHER sinks already serialize with no per-record allocation
  at all (`internal/reqlog/persist.go`'s retained `Encoder` over a
  `bufio.Writer`, `internal/logstore/batchencode.go`'s retained encoder over
  one batch buffer); this sink was simply the third and had not been given the
  same treatment. One pooled buffer per line now carries both header and body:
  the header is appended with `strconv`/`AppendFormat`, a structured body is
  JSON-encoded straight into that buffer by a retained `json.Encoder`, the line
  is converted to a string exactly once, and the drain borrows a buffer from
  the same pool to write it. Measured on a real-shaped record (25 fields,
  ~375 bytes of JSON; Go 1.27.4, linux/amd64, 4 vCPU Xeon @2.10GHz,
  `-benchtime=2s`, medians), with the before row produced by running the SAME
  new benchmark arm against the parent commit in a worktree: 10 allocs /
  1,665 B / 3,420 ns per record before, **2 allocs / 768 B / 2,421 ns** after —
  80% fewer allocations and 54% less garbage inside the request goroutine
  wherever a SIEM collector is configured. Stage arms, both in one binary:
  header assembly 6 → 1 allocs (rfc3164) and 7 → 1 (rfc5424); the drain's
  per-line write 1 → 0. For scale, the whole in-process plain-HTTP forward path
  is 94 allocs and 11.9 KB per request, so this sink alone was adding ~11% to
  the per-request allocation count and ~14% to its garbage. No wire change:
  `json.Encoder.Encode` emits exactly `json.Marshal`'s compact bytes plus the
  one terminator the text path appended itself, and the new
  `TestLineFormat_ByteIdentity_*` tests compare every assembled line — header,
  body, terminator and the body offset a format handoff re-encodes from —
  against the retained `fmt.Sprintf` + `json.Marshal` implementation across
  both wire formats, HTML-escapable runes, U+2028/9, invalid UTF-8, a nil body
  and the zero record. The preserved failure contract is pinned too: a body
  `json` cannot serialize is still dropped silently rather than sent truncated,
  and is still not charged as a collector drop. The pool is bounded (a line
  above 16 KiB is sent and its buffer dropped rather than parked) and buffers
  are reset on acquisition, so a record abandoned mid-assembly cannot leak into
  the next line. `TestBenchGate_SyslogLineAllocs` bounds allocs/op and B/op for
  every arm and additionally asserts each is cheaper than the shape it
  replaced, so reinstating the intermediate slice or the string copy fails even
  if the absolute bound is generous; it sits behind the `benchgate` tag like
  every other allocation gate in the tree, and `internal/syslog` is added to
  the explicit package list the three benchgate runners iterate — a gate on no
  runner's list never runs. NOT addressed, and left measurable: the
  reflective encode itself is ~1.6 µs of the ~2.4 µs that remains, and closing
  it needs a hand-written encoder for a type this stdlib-only leaf package
  deliberately cannot name — a different change, behind the same differential
  oracle.

- **`BenchmarkHTTPForward_HandleHTTP` overstated the plain-HTTP forward path's
  memory by ~3.7x, against its own stated purpose of reporting "the real
  per-request total".** No production behavior changes: the inflation was in
  the measurement only. `handleHTTP` ends in `io.Copy(w, resp.Body)`, which
  takes `dst`'s `io.ReaderFrom` fast path when one exists — and the
  `*http.response` serving every production request has one, copying through
  net/http's *pooled* 32 KiB buffer. The benchmark passed a bare
  `httptest.ResponseRecorder`, which has no `ReadFrom`, so `io.Copy` fell back
  to its generic path and allocated a **fresh 32 KiB buffer on every
  iteration** — a cost production never pays. Measured (Go 1.27.4,
  linux/amd64, `-benchtime 3000x -count 5`): 44,685 B/op and 95 allocs/op
  before, 11,966 B/op and 94 allocs/op after, a 32,719 B/op drop that matches
  the 32 KiB buffer. The corrected total now sits just above the
  forward-step-only `BenchmarkHTTPForward_Direct` (10,734 B/op), as it should.
  The benchmark now writes through a `readerFromRecorder` that implements
  `ReadFrom` over a pooled buffer, modelling the production copy path while
  keeping the in-process isolation. `TestBenchGate_HTTPForwardAllocs` was never
  affected (it copies to `io.Discard`) and is unchanged at 82 allocs/op against
  its bound of 85. New `proxy_http_readerfrom_test.go` pins the load-bearing
  production property — that the forward path's `ResponseWriter` implements
  `io.ReaderFrom` — so that wrapping the proxy-plane writer the way
  `trackedRW` (admin plane) wraps its own, which masks `ReadFrom` behind the
  three promoted interface methods, is caught as the 32 KiB-per-response
  throughput regression it would be rather than passing as an invisible
  no-op at the `io.Copy` call site.

- **The SSRF guard's DNS verdict cache was unbounded and its 5-minute sweep
  stalled all CONNECT/SOCKS5 traffic.** The cache key is the client-named
  destination host, so a wildcard-DNS domain lets one client mint unlimited
  keys; entries were reclaimed only by a sweep that walked the whole map under
  the exclusive lock every CONNECT/SOCKS5 pre-flight check also takes, and the
  map never shrank afterwards. Measured on 1M keys (Go 1.27.4, linux/amd64):
  ~158 MiB live, a ~200 ms reader stall during the sweep, ~112 MiB still
  retained after it. `internal/ssrf` now keeps two bounded generations
  (16,384 keys each): a full generation rotates out and the oldest is dropped
  whole, and the periodic cleanup is the same O(1) rotation. Same 1M-key
  workload: ~2.8 MiB live, ~3 µs cleanup, ~0.1 MiB retained. Verdicts, the
  30 s maximum freshness, no caching of resolution failures and the dial-time
  rebinding check are unchanged; live hits in the retiring generation are
  promoted with their original expiry so hot hosts survive a key flood.

- **Session-cookie decoding consulted the revocation list twice per
  authenticated request, taking the same exclusive mutex each time, so the
  proxy authentication path serialised against itself at twice the necessary
  rate.** `session.Decode` runs on the proxy credential path and not only the
  admin UI — the signed cookie is the first arm `resolveRequestAuth` tries — and
  it called `IsRevoked(payload)` and then `IsUserRevoked(subject)`, each of
  which locks `RevocationList.mu` over a single map lookup. Measured on
  `BenchmarkDecodeParallel` (Go 1.27.4, linux/amd64, 4 cores, `-mutexprofile`)
  with an EMPTY revocation list, so the contention is purely on the lock:
  `IsUserRevoked` was 42.4% and `IsRevoked` 30.9% of all mutex delay in the
  run. `StatusFor` now answers both questions under one acquisition, and
  `Decode` asks once. The two checks' own cost falls 1.49x serial (44.4 ->
  29.8 ns for the pair) and 1.70x under contention (255 -> 150 ns at 4 cores),
  and the mutex delay they account for falls 64% per op (193 -> 69 ns).
  End-to-end `Decode` throughput at 4 cores is UNCHANGED (711 -> 709 ns/op):
  at this core count the lock is only a few percent utilised and is not yet the
  limiter, so what the change buys is headroom — halving the lock time per
  request doubles the core count at which this mutex becomes the authentication
  path's throughput ceiling, which a 4-core runner cannot demonstrate. Decode's
  rejection order (invalid signature, revoked, expired, user revoked) and every
  error it can return are unchanged; what moved is that a revoked cookie now
  pays the base64 and JSON decode before refusal, which is unobservable because
  the MAC verified above covers the payload, so a cookie reaching that point was
  encoded by this appliance and always decodes. Read-path benchmarks and a
  structural acquisition-count gate are new
  (`internal/session/revocation_readpath_bench_test.go`,
  `revocation_readpath_benchgate_test.go`); the gate is structural rather than a
  timing ratio for the reason this repository has now recorded four times — the
  size of a contention win is hardware- and core-count-dependent, so a bound
  loose enough to be safe everywhere catches nothing. Three lock-free read
  designs were built, measured and rejected before this one, and the reasons are
  recorded on `StatusFor` so they are not retried blind: an **RWMutex** on this
  field measured ~20% SLOWER under contention (~326 vs ~275 ns/op), because the
  critical section is one map lookup and `RLock`/`RUnlock` are two atomic writes
  to the same cache line; an **immutable copy-on-write view** published through
  an `atomic.Pointer` delivered the read win (2.8x) and cost a full map copy per
  revocation (`Revoke` 0.6 us -> 750 us, 787 KB/op at 4096 entries), which is
  unaffordable on a list the local MAC-verified path deliberately leaves
  uncapped and on the same logout path CHAOS-73 recorded quadratic write
  amplification; and a **`sync.Map` mirror beside the authoritative maps** keeps
  writes O(1) but makes the authoritative map no longer authoritative for the
  read path, so any writer that does not update the mirror — including the 47
  existing test sites that populate `tokens`/`users` directly — is silently
  ineffective. The lock-free read remains the right end state and needs the
  store itself to become concurrent, which is a redesign of a security-critical
  structure and belongs in its own reviewed change.

- **The identity-result cache on the proxy credential path chose its eviction
  victim by scanning every bucket, so a cached verdict cost one hashed map
  lookup per distinct client address — under the cache's single mutex, once per
  insertion, for as long as the cache sat at its cap.** `identcache`'s
  `evictOneLocked` answered both of its questions ("is any bucket front
  expired?" and "which front is the fairness victim?") by iterating
  `c.buckets` and calling `frontLocked` on each, and `frontLocked`'s cost is a
  `c.entries[k]` lookup on a string key. The fairness key is the client's own
  address (`clientFairnessKey`), so the scan was linear in the number of active
  clients, and at `maxAuthCacheSize` (5,000) a full cache is the steady state of
  any deployment with a few thousand of them — `clients=5000` at a 5,000 cap is
  one cached verdict per client, the ordinary shape, and the case where every
  bucket ties on live count so the scan had to visit all of them. Two things
  made this more than CPU time: the work is lock-held on the credential path, so
  it is also a latency floor for every concurrent `Get` queued behind the same
  mutex; and the term it is linear in is attacker-influenced, because these
  caches are populated by unauthenticated requests over a caller-supplied key
  space (ADR-0041/CHAOS-76), so the cost of the fairness policy grew with the
  very flood the policy exists to survive. Both answers now come from the root
  of a heap maintained incrementally as buckets change — `victims`, ordered by
  the same exported `BetterVictim` predicate the scan applied, and `expiries`,
  ordered by front deadline — over a front memoised on the bucket, with
  `bumpLiveLocked` keeping `frontLocked`'s map lookup off the common path where
  only the live count moved. The heaps are hand-rolled because this package's
  import surface is `sync` and `time` only, pinned by its boundary test.
  Measured at the real 5,000 cap (`benchstat`, `-count=6`): one insertion at the
  cap 275.9 us to 1.095 us at 5,000 clients (**-99.6%**), 44.5 us to 733 ns at
  1,000 (-98.4%), 4.25 us to 579 ns at 100 (-86.4%); the flood shape (one client
  holding most of the cache) 253.5 us to 686 ns (-99.7%); the concurrent
  credential path with one store in four 85.6 us to 659 ns per operation at
  5,000 clients (-99.2%) and 5.74 us to 290 ns with one in sixty-four (-94.9%),
  measured separately at `-count=8` with each goroutine counting locally, since
  a shared atomic inside the measured loop adds contention to a benchmark whose
  subject is contention; insertion over already-expired entries 154.4 us to
  1.46 us (-99.1%).
  Allocations per insertion are unchanged (`~`/`all samples equal` on every
  shape but one). The read path is untouched and measured so: `BenchmarkGetHit`
  is 123.1 ns to 122.4 ns (`p=0.781`, no change). One path is deliberately
  slower: re-verifying a credential the cache already holds moves the bucket's
  live count down and straight back up, and each move repositions it in the
  fairness heap, costing +362 ns (439 ns to 801 ns at 1,000 clients) where the
  old code did almost nothing because removing the existing key takes the count
  below the cap and the eviction loop then never runs. It is left alone on
  purpose: collapsing the two moves means deferring an index fixup past the
  eviction loop on the strength of a cross-function invariant inside a security
  control, bought for 362 ns on a path that runs once per cached credential per
  TTL and exists to avoid a millisecond-scale directory bind. Selection
  behaviour is unchanged and asserted to be: a differential oracle keeps the old
  scan as an executable reference and, over six randomised workloads of 4,000
  steps each, requires the index to drop exactly the entry the scan would have
  dropped — and on every step re-checks the heap order, the recorded positions,
  one-bucket-one-slot, and that each memo still describes its bucket's real
  front. The one deliberate refinement is that an expired front is now taken
  earliest-deadline-first where the scan took whichever one Go's randomised map
  iteration reached first; both satisfy the documented policy and the new choice
  is reproducible, which is the property `BetterVictim` exists to give the live
  path. Guards were validated by mutation: inverting the fairness ordering and
  dropping the live-count fixup each fail the oracle, and the new
  `TestBenchGate_EvictionAtCapIsFlatInClientCount` ratio gate measures 81.7x
  against the pre-change scan versus 1.59x after, against a 10x bound. A
  load-independent AST wall (`TestChaos76_WallNoBucketScanSurvivesInEviction`)
  fails the build if `evictOneLocked` iterates `c.buckets` again, so the
  regression cannot return even on a runner too loaded to time. `BetterVictim`
  is untouched, so `store.go`'s local credential cache keeps the shared
  definition. No wire, persistence or API change. `./internal/identcache` is
  registered in the three `benchgate` commands that run such gates.

- **The Layer-2 community-category domain walk opened a separate BadgerDB read
  transaction for every label of the destination authority — multiplying a
  process-wide serialization point by the host's label count, on the request
  path.** `catdb.Lookup` walks the host most-specific-first
  (`a.b.c.cdn.example.com`, then `b.c.cdn.example.com`, …, stopping before a
  bare TLD) and each probe called `db.View`, so each probe allocated a
  `*badger.Txn`, took badger's process-wide oracle mutex for a read timestamp,
  and sent **twice** on the single `WaterMark.process` goroutine's channel
  (`readMark.Begin`, then `Discard` → `doneRead` → `readMark.Done`). Every
  concurrent lookup in the process funnels through that one goroutine, so a
  5-label host cost 5 transactions, 5 oracle acquisitions and 10 sends where one
  answer needs one of each — and an uncategorised host, the overwhelmingly
  common outcome since the feed covers a small slice of the namespace, always
  runs the walk to completion. The cost was invisible to the policy benchmarks
  that drive it: `policy_hostcat.go` correctly memoizes the lookup once per rule
  scan, so the contention sat inside a single opaque call, on a resource shared
  with every other goroutine. The walk now runs on ONE transaction, armed by
  `Lookup` for exactly the reason CHAOS-74 already arms fault containment once
  for the whole walk, and the key is built once and re-sliced per label (every
  parent domain is a suffix of the normalized host) instead of converted per
  label. Measured on a 5-label uncategorised host (medians of `-count=6`, both
  shapes in the same run): wall clock 6,334 ns to 3,342 ns at 4-way parallel
  (-47%) and 4,214 ns to 2,912 ns single-threaded (-31%), with the negative
  scaling largely gone — the per-label shape got
  **slower** as goroutines were added (+50% from 1 to 4), the one-transaction
  shape costs +15%; allocations 35 to 27/op (-23%), bytes 2,048 to 1,456 B/op
  (-29%); mutex delay over 300,000 lookups at 4-way 1,763 ms to 675 ms (-62%),
  and block delay in `oracle.readTs` 1.54 s to 0.579 s (-62%). Behaviour is
  unchanged and asserted to be: a differential oracle runs 20 host shapes
  through the shipped walk and through a frozen in-tree copy of the per-label
  walk and requires identical answers AND identical `LookupFaults` deltas (the
  answer alone cannot tell "not in the feed" from "the store failed to answer",
  because `Lookup` returns `("", false)` from all three of its error arms), a
  depth-precedence test stores a distinct category at every depth of one chain
  so an answer taken from the wrong label is detectable, a structural wall in
  the CHAOS-74 guard-wall idiom requires exactly one badger transaction opened
  in `Lookup` and none in `walk`/`getExact` counting every constructor and not
  just `View`, and a `-race` test runs 2,000 lookups against 200 concurrent
  `BulkWrite`s to pin that a walk is never torn. Each guard was validated by the
  mutation it exists to catch; an independent review found two of the three
  vacuous as first written — the wall passed a `NewTransaction`-per-label
  regression and the oracle passed a store error collapsed into a clean miss —
  and both fixes are validated by those mutations. Collapsing the transaction also makes every label of one
  categorisation read at one read timestamp, so a feed `BulkWrite` landing
  mid-walk can no longer be half-visible to a single answer.

- **Every open tunnel held 128 KiB of relay buffer per direction that the relay
  never read — ~256 KiB per tunnel of resident heap, or ~2.4 GiB at 10,000
  concurrent tunnels.** `idleCopyCounted` took a pooled 128 KB buffer before its
  copy loop and returned it on function exit, so the buffer was held for the
  LIFETIME of the tunnel rather than for one copy. On every production relay
  shape `io.CopyBuffer` never touched it: `io.copyBuffer` delegates to
  `src.WriteTo(dst)` when `src` is an `io.WriterTo` and to `dst.ReadFrom(src)`
  when `dst` is an `io.ReaderFrom`, and in both cases the buffer argument is
  unused. Both ends of a CONNECT-bypass relay are `*net.TCPConn`, which
  implements both interfaces (the kernel splice path the function's own comment
  documents as deliberate), and each WebSocket relay's source is a
  `*bufio.Reader`, which implements `io.WriterTo`. The buffer is now checked out
  only for a pair whose copy will read it, using `io.copyBuffer`'s own dispatch
  condition, so no dispatch decision and no relayed byte changes and a pair that
  genuinely needs a buffer still gets a pooled 128 KB one. Measured over 48 idle
  splice-path relay directions: live heap per direction 131,177 B to 70 B
  (-99.95%), bytes allocated establishing the population 6.43 MB to 135 KB
  (-98%), relay throughput unchanged at 2,460 MB/s against 2,483 MB/s before
  (one spread, 2,337-2,851 MB/s across both arms), and the two interface
  assertions cost 2.97 ns against the 11.45 ns `sync.Pool` round trip they
  replace (0.81 ns against 2.81 ns at 4-way parallel). `allocs/op` could not see
  any of this — a warm `sync.Pool` reports ~0 either way — so the new gates
  measure residency directly, and a differential oracle asserts on every
  production pair shape that the predicate still agrees with what
  `io.CopyBuffer` actually does.

### Changed

- **Policy rules that share a priority now evaluate in stored order
  (POL-001 amended).** Publication sorted with an unstable `sort.Slice`: it
  left every already-sorted rulebase and every rulebase of 12 rules or fewer
  untouched, but on a larger unsorted rulebase with ties (a policy file, a
  config-version rollback, a CP snapshot, a gap add or a priority edit) it
  could silently swap the evaluation order of tied rules nobody edited — so a
  Drop stored before an Allow for the same host at the same priority could
  lose to the Allow. Ties now keep the order of the policy file, snapshot or
  backup; nothing is renumbered. The gauge `culvert_policy_priority_ties`
  (rules sharing a priority) and the `policy_priority_ties` diagnostics row
  report ties. `PUT /api/policy?priority=` (and the auth-rule equivalent) with
  no body priority, 0 or a negative one now keeps the rule's current priority
  instead of storing that value, which created ties at 0. Refusing new ties at
  the draft commit and at a replace import at priority 0 is not part of this
  change.

- **A policy rule can no longer be written with `destCategory` "any", "ANY" or
  any other case of `Any` except the exact wildcard (POL-008).** Only exact
  `"Any"` and an empty value mean any destination; category matching folds
  case, so `"any"` was a reference to a category of that name and matched
  nothing unless one existed — a Drop rule written that way silently dropped
  nothing. `POST`/`PUT /api/policy` (both `?priority=` and `?id=`),
  `POST`/`PUT /api/authpolicy` and policy-learning acceptance now answer 400 `destCategory "any" is not a
  category; use "Any" (exact) or omit destCategory for any destination`, and
  creating a URL category whose name is `Any` in any case (`POST /api/urlcat`,
  and the upserting legacy `PUT`) answers 400. The check is part of the shared rule-ingress validation
  (POL-006), so a config import refuses such a rule like the API does: a
  replace-mode import is refused whole with a 400 naming the rule, and a
  merge-mode import skips it and lists it in `warnings`. A draft commit whose added or
  re-pointed rule references a category or category group that disappeared
  since it was staged (for example a feed generation dropped the class) is
  refused with the structured 400 `{error, referenceType, name, rule}`, and
  nothing is activated. **Stored rules are untouched:** a policy file, draft,
  config-version rollback or cluster snapshot carrying `"any"` or a dangling reference loads
  and enforces exactly as before, and an existing category named `Any` stays
  editable and deletable. `"any"` is never rewritten to `"Any"` — that would
  turn a Drop that matches nothing into drop-all. Such rules are now reported
  instead: one log line per rule once the category authorities have loaded
  (and after each feed/override transition and SIGHUP reload), the gauge
  `culvert_policy_rules_unresolved_refs{type="category"|"category_group"}`,
  and the `policy_category_resolution` row on `/api/diagnostics`, all of
  which clear without a restart once the reference resolves. What to do
  about references that drift after they were written, and whether the data
  plane should judge them against the control plane's set, is recorded as
  the open question POL-902.

- **A panicking feed round in `internal/feedsched` now reaches the crash plane,
  and the cold-start predicate can no longer kill the process.** The scheduler's
  `Config.OnPanic` seam was defined, documented and set by no production caller,
  so every panic the package contained itself fell to a single WARN line —
  containment with no reporting: no crash record, no counter increment, no audit
  entry and no page. The nil fallback now reports to the shared panic sink under
  one fixed `feedsched_round` label (one label, not one per feed: the sink's
  component set is capped and fails closed past the cap, so a per-feed label
  would be an unbounded label in a bounded map; the feed's name rides the WARN
  line beside it). Separately, `Run` consulted `Config.RunNow()` outside every
  guard, while both shipped feeds' guards sit inside `Config.Run` and
  `internal/threatfeed` launches `Run` with a bare `go` statement — and
  `feedsync`'s predicate is `fs.db.Stats() == 0`, a BadgerDB call on a handle the
  scheduler does not own. A corrupt or already-closed store therefore killed the
  **gateway** at startup from the one line in the cold-start path nobody guarded.
  The predicate is now contained and answers "do not run now", so the loop falls
  through to its normal cadence and a real round reports its own outcome at the
  first tick; the stated cost is that such a node's first sync waits one interval
  instead of running immediately. Both containment paths report through one
  method, so neither can be fixed while the other stays silent, and a configured
  `OnPanic` still owns the report rather than double-counting the crash counter.

- **Diagnostics now warns when a configuration change was applied without a
  rollback point.** Version capture after a configuration change is
  best-effort: when the version file cannot be written, or capture is refused
  while rewrite-rule identity is not durable, the change stays applied, the
  admin UI reports success and the only trace was one process-log line. Config
  Versions simply gained no entry and every `config_versions_*` row stayed OK,
  so the missing rollback point was discovered only when a rollback was needed.
  A new `config_version_capture` WARN row (additive, report-only, absent while
  the latest capture succeeded) gives the number of changes without a rollback
  point, the time of the first one and a fixed cause class, never the error
  text or a path. It clears on the next recorded version, which captures the
  full current configuration. Capture, refusal and the mutation paths are
  unchanged.

- **Diagnostics now warns when the OpenTelemetry (OTLP) export is failing.**
  The push-loop failure count and last error were shown only under Settings →
  OpenTelemetry (OTLP); the one-page report read as healthy while the collector
  received nothing and the external dashboards built on this node's telemetry
  went quiet. A new `otlp_export` WARN row (additive, report-only, absent when
  export is off or the latest push was delivered) names the failing signal
  (metrics, traces or both) and never the endpoint, auth header or error text.
  Push, retry and buffering behavior are unchanged.

- **An unreachable ClamAV daemon is now a Diagnostics row.** With antivirus
  scanning configured, a daemon that cannot be reached is fail-open: content is
  forwarded without an antivirus verdict. That was visible on `/ready`,
  `/health`, `/metrics`, the `scan_clam_error` alert and the Security Scanning
  panel, while the one-page report read as healthy. A new `clamav_scan` WARN
  row (additive, report-only; no row when ClamAV is not configured, is
  answering, or body scanning is delegated to the remote scan service) states
  the consequence and carries a fixed message, never the daemon address or
  probe error. It reads the same cached, single-flight status `/health` and
  `/ready` already read. Scanning, readiness and fail-open behavior are
  unchanged.

- **A parent-proxy chain with no eligible parent is now a Diagnostics row.**
  When every configured parent proxy is unhealthy, circuit-open or
  credential-ineligible, plain-HTTP requests fail open to DIRECT egress. That
  was visible only as the `upstream_pool_down` alert, a log line, the
  `culvert_upstream_direct_fallback_active` metric and the effective mode on
  Network → Upstream Proxies, so the Diagnostics report stayed green while the
  configured chain was bypassed. The new `upstream_egress` WARN row names the
  mode (`no_eligible_parent` or `direct_fallback`), the configured count and the
  fallback total, and points to the Upstream page. It is report-only: it reads
  the same in-memory eligibility and fallback latch, never probes, and
  selection, fail-open behavior and alerting are unchanged. Counts only; no
  authority, URL or credential.

- **A refused upstream-pool configuration is now a Diagnostics row.** When the
  stored managed upstream document failed validation at load, the config.yaml
  upstream seed was refused whole, or the one-time legacy pool migration was
  abandoned, the configured parent proxies were not in use. That showed only as
  a banner on Network → Upstream Proxies and a startup log line, so the
  Diagnostics report stayed green. The new `upstream_pool_config` WARN row names
  each latched condition with its bounded reason and count and the action that
  clears it. It is report-only: it reads the same state as `/api/upstream`, and
  pool loading, validation and egress are unchanged. It carries no authority,
  URL or credential.

- **A partially tripped CDR pool is now a Diagnostics warning.** The `cdr`
  row only asked whether ANY Sluice instance could scan, so a pool with one of
  two instances' circuit breakers open still read `enabled-healthy`, and the
  lost capacity and redundancy were visible only by opening CDR → Instances.
  The row now reports `enabled-reduced` (N of M instances out of rotation) and,
  when every breaker has tripped and only recovery probes reach Sluice,
  `enabled-recovering`. Breaker state is read, never reserved or advanced; the
  row names no instance; CDR enforcement, fail mode and the `enabled-dark` /
  `enabled-broken` FAIL rows are unchanged.

- **A plain-HTTP admin UI is now a Diagnostics row.** When the self-signed
  certificate could not be generated at startup the GUI fell back to cleartext
  HTTP, announced only on the login banner and the Network page. The new
  `ui_tls_fallback_http` row states it, with the action to clear it. Report-only;
  TLS serving is unchanged and the raw error stays off the row.

- **A data directory shared by two processes is now a Diagnostics row, not only a
  startup log line.** Starting with `CULVERT_ALLOW_MULTIPLE_WRITERS=1` while
  another process holds the data directory (or a volume that cannot report its
  lock) was announced once in the startup log and then looked healthy. The new
  `datadir_multiple_writers_override` and `datadir_writer_lock_unverified` rows
  state it with the action to clear it. Report-only; the boot guard is unchanged.

- **A stale legacy PAC file is now a Diagnostics row, not only a startup log
  line.** When a legacy `pac_config.json` is newer than the active store (edits
  made by a downgraded build), those edits are ignored and clients are steered
  by older settings. That was visible only by grepping the startup log. The new
  `pac_legacy_config_newer` row on Infrastructure → Diagnostics states it with
  the remedy. Report-only: PAC loading, serving and enforcement are unchanged.
### Fixed

- **An automatically renewed Root CA could change its key identifier, so
  OpenSSL-based clients holding only the old root rejected every inspected
  connection during the overlap window.** Renewal keeps the key and subject
  (#1854), but the renewed certificate's Subject Key Identifier was left for
  the Go toolchain to derive, and that derivation changed in Go 1.25 (SHA-1 to
  truncated SHA-256). A root issued by an older build, or any managed root
  whose identifier is not today's derivation, was renewed under a different
  one; each new leaf then named it in its Authority Key Identifier, which
  OpenSSL (curl, Python, git) treats as "not issued by the old root". Go's own
  verifier only uses the identifier as a hint, which is why the existing
  overlap test passed. Renewal now carries the old root's identifier over
  verbatim. A freshly generated root is unchanged.

- **Re-running `scripts/install.sh` on RHEL, CentOS, Rocky, Alma, Oracle Linux
  or Fedora uninstalled the Docker Engine the first run had installed, took
  the proxy down and then aborted.** The "Cleaning up old Docker
  installations" step removed `containerd.io` along with the distro packages,
  but `containerd.io` is Docker CE's own runtime (installed by the script from
  download.docker.com) and `docker-ce` requires it, so `dnf remove -y
  containerd.io` removed `docker-ce` as a dependent package — stopping the
  daemon and every Culvert container. The run could not recover:
  `docker-ce-cli` and `docker-compose-plugin` survive the removal, so the
  install step read "Docker with Compose v2 already installed" and was
  skipped, `docker.service` no longer existed, and the recovery path's `dnf
  reinstall` only reinstalls packages that are still installed. Measured
  against the real dnf in `rockylinux:9` with Docker CE 29.9.3 /
  containerd.io 2.4.2. The step no longer removes `containerd.io`; distro
  `docker`, `podman-docker` and `runc` are still removed. New
  `install_script_rhel_rerun_keeps_docker_ce_test.go` fails before the change
  and passes after. Debian-family hosts were never affected (that arm removes
  the distro `containerd`, not `containerd.io`).


- **A SIEM/syslog collector that was unreachable while the node booted stayed
  unserved until an operator re-saved the target or restarted.** Both boot
  paths tolerate a failed connect and keep proxying, but nothing dialled
  again: the engine's reconnect belongs to a writer, and a failed boot dial
  produces none. A collector that came up a minute after the gateway (or
  whose name did not resolve until DNS was up) therefore lost every audit and
  request event for the life of the process. The failed boot dial is now
  retried in the background — about 10 s after the failure, doubling to one
  bounded attempt every 2 minutes, with jitter — until it connects, the
  operator disables or re-points forwarding, or the node shuts down. It dials
  the same configured target with the same format and publishes through the
  same transition as `InitSyslog`; a retry whose dial was in flight when the
  operator changed the target is discarded. Unchanged: the feed is still
  reported down immediately (`culvert_syslog_up 0`, `syslog_feed`,
  `syslog_feed_down`) until a writer exists, lost events are still counted and
  never replayed, a refused live re-point (400) still changes nothing, and no
  settings write or configuration version is produced. The automatic connect
  is logged and audited as `settings.syslog.auto_connect` with actor `system`.
  The alert Detail, the `syslog_feed` operator action and
  `docs/operator/siem-feed-delivery.md` no longer say "nothing retries".

- **`scripts/install.sh` aborted on every supported Fedora release before
  Docker was installed.** The Fedora branch registered Docker's repository with
  `dnf config-manager --add-repo <url>`. Fedora 41 replaced dnf4 with dnf5,
  whose config-manager dropped that option: it exits 2 with `Unknown argument
  "--add-repo" for command "config-manager"`, and under the script's
  `set -euo pipefail` the install stopped there on a host with no Docker yet.
  The branch now uses dnf5's `config-manager addrepo --overwrite
  --from-repofile=<url>` when `dnf --version` reports dnf5 (`--overwrite` so a
  re-run after a partial install does not fail on the repo file the first run
  wrote), and keeps the legacy form on dnf4. Reproduced and verified against
  dnf5 5.4.6 in `fedora:latest`; pinned by
  `TestInstallScript_FedoraDockerRepo_WorksOnDnf5AndDnf4`. The RHEL-family
  branch (`yum-config-manager`, dnf4) is unchanged.

- **A panic in the MCP telemetry shutdown drain killed the process from a
  shutdown hook that runs before every durability flush, so a "graceful"
  shutdown skipped the tunnel drain and every log/audit store close.**
  `telemetryRuntime.Close` performed its final denial flush, its full export
  drain and its manager close inside a bare `go func()`. The drain calls the
  same `exportStep` the periodic export loop has guarded since the previous
  release — reading the encrypted spool and calling the archive exporter, both
  fed by data the process does not author — so the identical fault was contained
  on the periodic path and fatal on the shutdown path. The hook is registered at
  shutdown order 66, which left orders 67-140 unrun: the tunnel establish-fence,
  the HTTP/2 GOAWAY wave, the in-flight tunnel drain, and the syslog, community
  DB, log store, request log and audit log closes. Because the goroutine is
  detached while `Close` waits on the shutdown budget, a hook abandoned on its
  deadline left the goroutine running, so the crash could instead land inside an
  unrelated later hook. The drain is now three independently guarded stages, so
  one partition's fault costs only that partition's pending batches and the
  manager close — the step that performs the final per-domain flush and releases
  the spool — always runs; the hook always answers, so it can no longer consume
  the budget it exists to honour; and a drain that died is reported as a failure
  rather than a clean shutdown. Committed events stay durable in the encrypted
  spool and export on the next start.

- **Five background rounds contained their panics without reporting them, so a
  round that failed on every tick was indistinguishable from one that was
  healthy.** The release catalog refresh tick, the catalog stale-watchdog tick,
  the SaaS feed refresh tick, the Control-Plane address republish retry and the
  HA leadership-resume retry each recovered their own panic and wrote a log
  line, which moved no `culvert_crash_records_total{component}` series, stored
  no crash record for the support bundle or health surface, and wrote no audit
  entry. The sharpest case states its own cost in its own log line: a panic in
  the leadership-resume retry permanently ends the only retry of the persisted
  HA intent, leaving the node serving with no write authority until it is
  restarted. All five now report into the crash plane under their own component
  while keeping their existing containment, log lines and outcome semantics.
  `Refresher.RunTicker`, a catalog verify/persist/publish round loop with no
  containment and no production caller yet, is guarded before it acquires one.

- **The crash sink's component-label cap was smaller than its own fixed label
  set, so past 32 distinct components a recovered panic lost its record, its log
  line and its audit entry entirely.** `maxCrashLabels` was 32 while the tree
  declares 56 fixed component labels. The cap exists to fail closed on
  dynamically-derived labels, and Culvert has none — every call site passes a
  compile-time constant. Past the cap the metrics counter folds a label into
  `component="other"` (attribution lost, series intact) but the throttle
  suppresses the record, the log line and the audit entry outright, and slots
  are first-crash-wins and never pruned — so they went to the frequent
  request-path components while the rare, high-severity background rounds lost
  their evidence. The cap is now 128, with a test that enumerates the labels
  from source and fails when a future change crosses it again.

- **A panic in any of the last five `go`-detached background rounds terminated
  the whole gateway, and guarding two of them without also fixing how they
  release their locks would have been worse than the crash.** Go terminates the
  process on an unrecovered panic in ANY goroutine, so a fault in one round of
  the syslog/SIEM health watchdog, the IdP metadata degradation watchdog, the
  Root CA recovery loop, or either MCP telemetry loop (denial flush and
  per-partition archive export) dropped every in-flight tunnel on an in-line
  security gateway. Three of the five exist for observability, so a
  non-essential reporting feature could kill the thing it reports on. All five
  rounds now go through `runGuarded`, reporting under their own
  `culvert_crash_records_total{component=…}` value, so a transient fault costs
  one interval and self-heals instead of costing the node.
  The paired half is the reason this took a round of its own. Four critical
  sections reached from those rounds held a mutex across work they do not
  control and released it with a TRAILING, non-deferred `Unlock`:
  `commitSyslogDegradation` and `syslogFeedState` (`syslogHealth.mu`, also taken
  by the drop observer on the logging path, `/healthz` and diagnostics),
  `idpMetadataDegradationSweep` (`idpMetadata.mu`) and `idpStaleCeilingSweep`
  (`idpServedMu`, also taken by every IdP metadata publish and by retirement). A
  guard over that shape contains the panic into a PERMANENTLY held lock — no
  crash, no restart, no alert and no recovery path, which is strictly worse than
  the crash it replaces. A function-level `defer` is also wrong: all four do work
  after the release that must not hold the lock (`commitSyslogDegradation`
  dispatches an alert that reaches a webhook; `idpStaleCeilingSweep`'s result is
  acted on with its lock released because retirement takes the registry write
  lock — the CHAOS-50 rule). Each section is therefore SCOPED, with a deferred
  release inside the scope, and every released-before-alert boundary and lock
  hold is unchanged.
  The Root CA recovery loop needed the opposite decision, because its caller
  BRANCHES on the round's result and both exits are terminal: `!attempted` means
  an operator already fixed the CA and `err == nil` means recovery succeeded. A
  contained panic inheriting those zero values would silently abandon the retry
  budget, or declare SSL inspection recovered while it stays disabled and
  inspect-matched TLS is forwarded UNINSPECTED. A panicked attempt is now
  charged as a FAILED attempt and retried on backoff, with the give-up log
  unchanged. No wire, persistence, API or configuration change; the five new
  crash components are label values on an existing series. Every gate was
  validated by mutation, including that reverting each rescoped section is
  caught, and the syslog lock-wedge test injects its fault INSIDE the critical
  section because a panic after the release — or one contained by a
  function-level defer, which still runs while a panic unwinds — cannot
  distinguish the fix from the defect. Two existing gates were corrected and are
  now stricter: CHAOS-81's retirement-lock wall resolves a deferred release's
  real boundary (the owning scope's closing brace) instead of comparing against
  the `Unlock` call's source position, and CHAOS-87's watchdog-enforcement wall
  pins the whole loop→round→five-calls chain after the tick body was split out
  for guarding. `funcSource` now anchors its reads to `pkgSourceDir()` so a
  concurrent `os.Chdir` cannot flake the CHAOS-105/117/118 source gates. See
  [the review](docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-11-12.md).

- **Automatic Root CA rotation broke inspected HTTPS for every client until the
  new root was distributed, and silently replaced imported CAs.** The rotation
  minted a new key, so a client trusting only the old root could not validate
  the new leaves, and it did this to any CA near expiry, including a customer
  root or an enterprise-issued intermediate. Now:
  - A root Culvert generated is *renewed* under the same key and subject, so
    the old and the new certificate both validate a leaf until the old one
    expires. Replacing the key remains the manual `POST /api/ca/rotate`.
  - An imported CA is never renewed or replaced. A `cert_expiry` alert fires
    daily inside the 30-day window; at expiry inspection is refused, not
    bypassed.
  - An imported intermediate is now served with every forged leaf, so a client
    trusting only the enterprise root can build the path.
  - **Upgrade note:** bundles from earlier releases carry no provenance record
    and are not renewed until classified with the new startup-only
    `CULVERT_CA_PROVENANCE` (`culvert-managed` or `imported`). The record is a
    separate PEM block that older builds skip, so a downgrade still loads the
    bundle. See `docs/operator/root-ca-expiry.md` §5.

- **One non-ASCII SAN downgraded the admin UI to plain HTTP.** The admin UI's
  self-signed certificate is minted from every SAN source (`-ui-san`, the
  network settings' `ui_sans`, `CULVERT_PUBLIC_IP`). A single name x509 cannot
  encode as an IA5String — typically an IDN typed in Unicode, e.g.
  `café.example.com`, instead of its `xn--` form — failed
  `x509.CreateCertificate` for the whole certificate, and `startUI` treats a
  self-sign failure as "serve HTTP", so the next start exposed the login page
  and credentials in cleartext. The unencodable name is now dropped (and
  logged) and the certificate is minted from the remaining SANs.

- **A whitespace-only `cluster.grpc_addr` passed config validation under `cluster.role: control-plane`.**
  The required-address check compared the raw string to `""`, so `grpc_addr: " "` loaded, resolved to a non-empty
  listen address and the node tried to bind a blank address instead of failing at load. The check now trims first.

### Security

- **Adding `Upgrade: websocket` and `Connection: Upgrade` to a plain-HTTP
  download bypassed file blocking and response scanning.** The two headers
  exempted the request from the URL checks, and when the origin ignored them
  and answered 200, `handleWebSocket` relayed the body with none of
  `handleHTTP`'s response checks. A non-101 answer now gets the plain-HTTP
  checks before it is relayed (`relayDeclinedUpgrade`). Real WebSocket
  sessions (101) are unchanged. Proven by
  `TestWebSocketUpgradeHeaders_DoNotBypassPlainHTTPFileBlock`.

- **An SSL-inspect rule no longer relays a non-TLS client into the proxy's own
  TLS session to the origin.** On the default strip-ALPN inspect path, a client
  that did not start TLS had its plaintext request raw-relayed into the
  already-established upstream TLS connection. It reached the HTTPS origin with
  no inner-host pin, file block, DPI, scan or per-request log row, and could
  reach any vhost on a shared front end through a tunnel authorized for another.
  The fallback existed for SSH/RDP but could not serve them: those origins fail
  the upstream TLS handshake before the peek. Such a client is now refused: both
  legs close and a `DECRYPT_FAILED` entry records a client-hello protocol
  failure. The auto-exclusion learner is deliberately not fed, so the refusal
  cannot turn into a bypass on the next connection. The native-ALPN
  plaintext-to-plaintext fallback is unchanged. Owner decision on #1929.

- **`install.sh`'s `env_put` no longer acts through a symlink at `.env` with
  `sudo`.** This is the `.env` half of the link-following issue #1909 closed
  for `.env.lock` (residual R1 of the 2026-11-15 review). A DANGLING `.env`
  link was treated as a missing file (`-e` is false for it), so the installer
  created its target, as root through `sudo touch` when the stack directory
  was not writable. A LIVE link the invoker could not write went to
  `sudo chown`, which follows the link and hands the target to the invoking
  sudoer (`.env -> /etc/shadow`). A dangling `.env` link is now refused with a
  warning. A live one is never handed to `sudo`: it is used when it is already
  writable, and otherwise `env_put` warns and skips, as it does for any `.env`
  it cannot take. Symlinked `.env` files the installing user can write keep
  working (owner decision on #1898/#1909). CWE-59/CWE-61.

- **An installer re-run in a stack directory it could not write started the
  stack with encryption at rest silently DISABLED, while reporting it as
  configured.** `env_put` deliberately degrades to success (warn +
  `return 0`) when it cannot take `.env` or `.env.lock` from another user, so a
  re-run in a `/srv/culvert` that a first `sudo`/cloud-init install left
  root-owned reaches `docker compose up` instead of aborting on
  `env_put CULVERT_INSTALL_CHANNEL …` under `set -euo pipefail`. That trade is
  right for a channel name, a catalog URL or a GID. It was also applied to the
  three at-rest secrets, because `env_put` is one function and no caller checked
  its status — and a `CULVERT_CA_PASSPHRASE` that never reaches `.env` is not
  "unset until the operator fixes it": `docker compose up` resolves
  `${CULVERT_CA_PASSPHRASE:-}` to EMPTY and the proxy persists its
  SSL-inspection **Root CA private key unencrypted**, saved request logs lose
  at-rest encryption, and a missing `CULVERT_SESSION_SECRET` sends every node
  back to its own random per-process signing key. `setup_at_rest_encryption`
  then printed `IMPORTANT — SAVE YOUR ENCRYPTION PASSPHRASE … Stored in:
  $envfile (chmod 600)`, or `Encryption passphrase already configured`, for a
  value that was nowhere. The CA key is the one secret a later re-run cannot
  re-encrypt in place. Executed at both revisions: before the lock-file fix this
  state aborted the installer (exit 1, `.env.lock: Permission denied`); after
  it, `env_put` returned 0 with no `.env` written at all — so the loud failure
  became a silent downgrade. `env_put` keeps its degrade contract unchanged; a
  new `env_put_required` wrapper verifies through the shared
  `env_file_value_set` predicate that the write actually landed and otherwise
  exits via `error()`, naming the variable and the remediation — the same
  fail-closed posture this script already enforces on a short passphrase, an
  unsafe charset and a degraded generator. The six secret call sites use it; the
  non-secret ones keep the degrade, so the re-run fix is preserved and only a
  value that genuinely did not land can abort. CWE-311 via CWE-636 (and CWE-392
  for the false report), OWASP A02:2021, Medium. New
  `install_script_env_put_required_test.go` covers the degrade (must fail
  closed), the writable-directory positive control, the root-owned-directory
  re-run where the secret DOES land (so the abort is not reintroduced), an
  empty-resolving value, and a source gate asserting no secret is ever written
  through the degrading `env_put`.

- **`install.sh`'s `env_put` followed a symlink planted at its lock file, with
  `sudo`, turning an installer re-run into an arbitrary root-owned file
  creation.** `env_put` serializes its read/modify/write transaction on
  `"$file.lock"` beside the stack's `.env`, and three users of that path follow
  symlinks: `sudo touch "$lock"` CREATES the link's target as root,
  `sudo chown "$(id -un)" "$lock"` then hands it to the invoking sudoer, and the
  `9>"$file.lock"` redirection TRUNCATES whatever it points at with the
  invoker's own privileges on every call. The two `sudo` calls were added so a
  re-run against a stack directory owned by ANOTHER user would stop aborting —
  which is exactly the topology in which someone else can plant the link. A
  group-writable or foreign-owned `/srv/culvert` therefore let that account aim
  `.env.lock` at, say, an absent `/etc/sudoers.d/zz-local` and wait for a
  routine upgrade: `-e` is FALSE for a dangling symlink, so the creation branch
  fired and the operator's own sudo created the file and gave it away.
  `.env.lock` is the sharp path precisely because, unlike `.env`, it normally
  does NOT exist, so the creation branch was live on an ordinary upgrade rather
  than only on a first install. The lock path is now refused outright when it is
  a symlink or any non-regular file — `-L` is the only test that sees a dangling
  link — degrading through the warn-and-skip path `env_put` already has, so the
  installer neither aborts under `set -euo pipefail` nor follows the link. A
  non-regular file is refused too, not only a link: a planted FIFO makes `9>`
  block forever, wedging the installer rather than aborting it. The identical
  pre-existing pattern on `$file` itself is deliberately unchanged, because
  operators do legitimately symlink an env file and narrowing that would be a
  functional regression. New `install_script_env_put_lock_symlink_test.go`
  covers the truncation, the privileged creation and the FIFO wedge, plus a
  positive control proving the guard refuses links and not the foreign-owned
  re-run it sits in front of. CWE-59/CWE-61.

- **The dropped-record re-enrollment alert shared ONE dedup key across every
  node, so a batch of identity replacements delivered one webhook and silently
  dropped the rest.** `recordDroppedNodeReenrollment` is the only operator-facing
  signal that a node ID whose stored record was dropped as an unusable null
  entry has been re-enrolled under a certificate whose predecessor can never
  reach the CRL, and its contract is to fire once per enrollment. The webhook
  path did not keep that contract: `internal/alerts` suppresses a duplicate on
  `event + ":" + Detail` within 30 s, and the producer's detail was a CONSTANT —
  the node ID lived only in `Host` and the audit record's `Object`, neither of
  which is part of the dedup key. The multi-node batch is the NORMAL shape of
  this event, not an edge case: one corrupt `cluster.json` drops every null
  record it holds in a single normalisation pass, and the documented remediation
  is to re-issue tokens and let those nodes re-enroll together, so an operator
  was told about one replacement and nothing about the others. The detail now
  names the node, which makes the dedup key per-node — the same property
  `recordExpiredNodeReenrollment` has only incidentally, through its per-node
  serials. The node ID is client-supplied, so it passes `sanitizeLog` before
  entering the detail (CWE-117) and is printed with `%q`. Nothing else changes:
  not the admit decision (a single-use admin-issued token is still required),
  not the audit action, `Object` or ring behaviour (never deduplicated), not the
  alert event, `Host`, `Actor` or `Source`, and not the recording point, which
  is still after the node is registered so a failed enrollment claims nothing.
  The fix can only cause MORE deliveries, never fewer. Detection gap only: no
  policy, privilege or persistence behaviour is affected.

- **A Stage-1 auth rule's bare-IP subject decided on the SPELLING, so a
  `CredentialRequired` rule could be accepted and then never challenge anyone.**
  An auth rule's typed CIDR subject predicate accepts "a valid IP or a CIDR"
  (`validateCIDROrIP`, i.e. anything `net.ParseIP` accepts). The CIDR form was
  parsed, so it decided on the address; the bare-IP form was compared as a
  STRING against the peer address the proxy derives with
  `net.SplitHostPort(r.RemoteAddr)` — the canonical form Go prints. A rule
  scoped to `2001:DB8::10`, `2001:0db8:0000:0000:0000:0000:0000:0010` or
  `::ffff:10.0.0.5` was therefore stored, listed, shown in the dry-run, and
  silently inert: `matchSubjectAddr` returned false,
  `resolveAuthOutcomeFrom` fell through to the global default auth outcome, and
  the client was never asked for a credential. Of seven spellings the API
  accepts for two addresses, five could never match. This is the same defect
  PR #1873 fixed for an access rule's `SourceIP`; the authentication path kept
  the string comparison, where the fail-open direction is a missing credential
  challenge rather than a missing deny. `matchIPOrCIDRAddr` now falls back to
  the same `sourceLiteralPrefix` helper and compares `netip.Addr` values with
  both sides unmapped. The exact-string comparison is still tried first, so no
  rule that matched before stops matching, and a ZONED literal keeps the string
  comparison because a link-local peer address carries its zone in the client
  string too. Behaviour change in the other direction, named deliberately: an
  `Exempt` auth rule with a non-canonical bare-IP subject was inert and is now
  live, so it waives authentication for the address it names — review
  `Outcome: Exempt` rules with bare-IP subjects, and `Action: Allow` access
  rules with bare-IP `SourceIP`, when upgrading across this change. The Exempt
  kill switch still suppresses a subject matched by address.

- **A dropped cluster node record made the same node ID re-enrollable with no
  CRL entry, no carried-forward maintenance state and no audit.** CHAOS-117
  drops a null node record instead of crash-looping the control plane, and the
  normalisation comment called that a pure "availability cost". It is not: the
  dropped record was the only thing on the control plane naming that node's
  certificate serial, and `admitEnrollment`'s anti-identity-takeover denial keys
  on `GetNode(...)` returning `ok`. After a drop the same node ID was
  re-enrollable on a fresh token with no predecessor to supersede, so the
  superseded certificate never reached the CRL, the operator-set `draining`
  status and admin labels were not carried forward, and no audit entry or alert
  distinguished the identity replacement from a first enrolment. The admit
  DECISION is unchanged — a single-use admin-issued token is still required,
  and refusing would re-brick a node whose record was damaged by disk
  corruption — but the replacement is now evidence-producing:
  `ClusterStore.droppedNodeIDs` retains what `normalizeClusterState` dropped at
  both ingestion boundaries (deliberately not persisted; it accumulates for the
  life of the process because the lost serial never becomes revocable again),
  and an enrolment under such an ID logs, writes a
  `cluster.node.reenroll-dropped` audit entry and fires the existing
  `cluster_node_reenrolled` alert, whose detail states that the predecessor's
  serial was lost with the record and so stays valid until it expires. Recorded
  only once the node is registered, so neither an unauthenticated prober
  guessing node IDs nor a token holder whose CSR is then refused can drive the
  audit entry or the alert. The CRL leg is unfixable by
  construction and is recorded as a residual risk. Found by the 2026-11-12
  security regression review.

- **The policy API refuses a `sourceIP` the matcher can never match.**
  `POST /api/policy`, `PUT /api/policy` and `PUT /api/policy?id=` accepted any
  string, so a value that is neither an address nor a CIDR (`" 10.0.0.5"`,
  `"10.0.0.1-10.0.0.9"`, `"10.0.0.0/33"`) was stored and then never matched:
  fail-open for a Drop rule above a broader Allow. Those requests now get a 400
  naming the field. The bulk and restore paths (policy file load, config
  rollback, backup import, draft publish, cluster snapshot) are unchanged, so an
  existing configuration keeps loading; `PolicyStore.Load` keeps such a rule and
  logs a `WARN` naming it on every load until it is fixed. Owner decision on
  PR #1873.

- **The OIDC browser login merged a userinfo response into the session without
  checking whose it was.** `enrichFromUserinfo` filled the session's email, name
  and groups from the userinfo endpoint and never compared its `sub` with the ID
  token's, which OIDC Core §5.3.2 requires. A userinfo answer about a different
  subject therefore donated its groups, which group-scoped policy matches on, to
  the session being minted. A response whose `sub` is missing or different is now
  discarded and the login proceeds on the signed ID token's claims alone.
  Behaviour change: an IdP whose userinfo response carries no `sub` no longer
  contributes groups; put the groups claim in the ID token instead.

- **The CHAOS-116 status probe could publish the PREVIOUS ClamAV daemon's
  observation as the current one, so `/ready` reported a healthy scanner on a
  node whose scans were failing open (2026-11-11 security regression review,
  finding A).** The single flight had no notion of configuration generation.
  `Scanner.Init` clears the status cache precisely so "the next status read
  reflects the daemon configured now, never the previous one", then warms it
  with the same single-flight probe — and a probe already dialing the OLD daemon
  was a flight in progress, so the warm-up JOINED it. Two consequences at once:
  the newly configured address was never probed at all, and when the old daemon
  answered, its observation was stored under the new configuration with a full
  30 s TTL and logged with the NEW address, because `runClamStatusProbe` reads
  `clamStatusAddr` at store time. Reproduced as
  `SecurityScan: ClamAV connected at "127.0.0.1:1"` for a port nothing listens
  on. The `connected` direction is the one that matters: `coarseClamAVStatus`
  passes it through to the unauthenticated `/health`, `computeReadiness`'s
  `clamav` row takes its ok branch, and a ClamAV connection failure is
  classified as an engine fault that forwards content **UNSCANNED**
  (`statClamScanError`) — so an orchestrator kept a node in rotation whose
  malware scanning was down.

  `Scanner.clamStatusGen` is the fix. `Init` bumps it beside the cache clears;
  `startClamStatusProbe` coalesces only onto a flight of the SAME generation, so
  a reconfiguring caller starts its own probe for the daemon configured now, and
  the flight cleanup clears the handle only if it still owns it, so a superseded
  probe finishing later cannot erase the current flight. `runClamStatusProbe`
  compares the generation before storing and DISCARDS a superseded observation
  without storing or logging it: callers fall back to `clamStatusUnknown`, which
  fails readiness, until a probe for the configured daemon lands. Fail-closed in
  the uncertain direction, and the dial rate stays bounded by the reconfigure
  rate, not the request rate — the negative control
  (`TestChaos116_SameGenerationReadersStillShareOneProbe`) pins that 32
  concurrent readers at a steady configuration still produce exactly one dial.

  **Latent, not live:** `loadScanning` is `Scanner.Init`'s only caller and runs
  once at startup, so no shipped deployment could reach the window. `Init`'s own
  comment anticipates the runtime reconfigure caller that would make it live,
  which is why it is fixed rather than recorded. Gates:
  `internal/secscan/clam_status_probe_reconfigure_test.go` (regression, boundary,
  negative control, and a `-race` concurrency case), each verified to fail with
  the guards neutered.

- **`CULVERT_CA_PROVENANCE` was missing from the README environment-variable
  reference** (same review, finding B). The control that restores automatic
  inspection-CA renewal on an upgraded install was documented in
  `docs/operator/root-ca-expiry.md` §5 and here, but not in the canonical table
  an operator reads when writing a deployment manifest — so a manifest reviewed
  against that table could not be found incomplete, and the slow, announced
  failure it leads to (a root that is never renewed, and inspected HTTPS refused
  at its expiry) had no entry pointing at the fix.

- **One `null` in a persisted JSON map was a permanent, self-reinstating
  denial of service of the Control Plane — and the HA leader handed it to every
  standby (CHAOS-117).** `{"nodes":{"dp-1":null}}` is valid JSON, so CHAOS-07's
  quarantine-don't-overwrite response — which fires on a `json.Unmarshal`
  FAILURE — never saw it, and `ClusterStore.Load` normalised nil **maps**
  without normalising nil map **values**, publishing a nil `*EnrolledNode` to
  every consumer. The first consumer to touch it is `checkNodeLiveness`, on
  `StartHeartbeatMonitor`'s **detached, unguarded** 30 s ticker started at
  control-plane activation: Go terminates the process on an unrecovered panic
  in any goroutine, so the gateway exited — dropping every in-flight tunnel —
  and because nothing repaired the file it exited again 30 s after every
  restart, with restart supervision guaranteeing the next iteration.
  `ImportFullState` carried a copy of the same one-level-too-shallow defence
  and then **persisted what it imported**, so a standby that resynced from a
  damaged leader wrote the record to its own `cluster.json` and inherited a
  crash loop that outlived the leader. This was the third instance of a class
  the repository already tracked twice (the top-level nil maps, and
  `CARotation.RenewedNodes`, whose own test calls it "a second nil-map class
  defect"); it recurred because each ingestion boundary hand-rolled its own
  normalisation and the second was never deepened when the first was. Both
  boundaries now route through one `normalizeClusterState`, which DROPS a null
  record rather than zero-filling it — a zero node has no `NodeID` and no
  certificate serial, so materialising one would invent a nameless node in the
  admin roster and the CA-rotation count, while dropping cannot lose
  revocation evidence (`st.Revoked` is a slice of values) and leaves a dropped
  node to re-enrol rather than be trusted on a record that proves nothing. The
  file is deliberately **not** quarantined: it parsed, so every healthy node
  and the whole revoked-certificate list in it are usable, and renaming it
  aside would trade a one-node repair for a fleet re-enrolment; `/ready` is
  likewise unchanged, matching the posture `noteStateFileUnreadable` already
  records for a survivable degradation. The heartbeat round additionally runs
  under `runGuarded` per ITERATION, paired in the same change with converting
  `checkHeartbeats`' and `ImportFullState`'s trailing `cs.mu.Unlock()` to
  `defer` — the guard alone would have contained the panic into a permanently
  held `ClusterStore` lock, wedging every enrollment, heartbeat and admin
  cluster read forever with no crash, no restart and no alert, which is
  strictly worse than the crash it replaces. The repair is reported on
  `culvert_cluster_state_nil_entries_dropped_total`, a sanitised log line
  naming the dropped node IDs (token hashes are counted, never named, per the
  CL-9 contract), a viewer-safe `state_file_cluster` diagnostics row carrying
  the re-enrol action, and one `state_file_corrupt` alert — latched once per
  process on the replication path, since a standby resyncs on a timer and a
  persistently damaged leader must not page on every round.

- **An unauthenticated request could make this node dial ClamAV, and enough of
  them could make the daemon stop answering real scans — which this node
  forwards UNSCANNED (CHAOS-116).** `Scanner.ClamAVStatus` served a cache miss
  with an INLINE `clam.Ping()` on the caller's own goroutine: no single-flight,
  no concurrency cap, a budget of ~2x the 30 s scan timeout (the client applies
  it to the dial and again to the read), and `context.Background()`, so neither
  a deadline nor a client disconnect could end it. Its callers are `/health` and
  `/ready`, which `routeProxyListenerBuiltin` dispatches on the **proxy**
  listener ahead of `handleRequest` — therefore ahead of the IP filter, the rate
  limiter and the connection limiter. `handleHealth`'s own comment states the
  exposure: "every client that can use the gateway can read whatever is written
  here." And `clamav.clamSem` bounds concurrent **scans** "to prevent
  overwhelming the daemon" while `Ping` takes no slot, so this was the one path
  that could open unbounded connections to the daemon that semaphore protects.
  Measured on the pre-fix tree: **48 unauthenticated `/health` requests produced
  48 concurrent dials, and not one of them returned** while a daemon that
  accepts and does not answer stayed silent. Two consequences follow, and the
  second is the security one: the documented liveness endpoint stops answering
  inside any orchestrator's probe timeout, so a **healthy** gateway is
  restarted; and the ping flood fills the daemon's own connection queue, so real
  scans fail, which `internal/secscan` classifies as an engine fault and
  forwards **UNSCANNED** (`statClamScanError`, fail-open). `Init` made the
  window permanent rather than rare — it deliberately clears the status cache,
  so every boot and every reconfigure reopened it — and `Init`'s own ping held
  the scanner's **write lock** across that dial: **measured 30.03 s of startup
  delay** against a silent daemon, before the proxy listener came up at all.

  The dial now happens on one probe goroutine at a time, under its own 5 s
  budget, and never on a caller's context — so no caller's disconnect can cancel
  a probe the remaining callers are waiting on, which would otherwise hand any
  unauthenticated client a way to keep the status permanently unobserved. A
  caller waits at most 750 ms and is then answered from the previous observation
  (stale-while-revalidate, so a healthy row cannot flap at every TTL expiry) or,
  only before any observation exists at all, with a value that reads as
  unreachable on every surface that consumes it: `coarseClamAVStatus` collapses
  it and `computeReadiness` takes its failing branch, which is the conservative
  verdict for a security control this node has not been able to reach. The probe
  is panic-guarded (`obs.SafeCall`) because it is now a detached goroutine, per
  the CHAOS-24 contract. `Init` starts the same probe instead of pinging inline,
  which is what removes the startup stall.

  Preserved: a cache miss still triggers a real ping, a fresh hit is still a pure
  memory read, and the unauthenticated surface still publishes only the coarse
  enum. New: the probe logs the status **transition**, closing the gap
  `healthcheck.go`'s readiness comment records — "ClamAVStatus caches it and logs
  nothing", so a daemon that died at runtime produced a failing row with no
  corresponding log line anywhere. `culvert_clamav_status_probes_total`,
  `culvert_clamav_status_probe_coalesced_total` (the amplification that no longer
  reaches the daemon) and `culvert_clamav_status_stale_total` say which regime a
  node is in. `clamav.PingContext` is the bounded ping, reusing the scan path's
  own `effectiveDeadline`/`watchCancel` helpers; `Ping()` delegates to it with
  `context.Background()` and is behaviourally unchanged.

- **Security regression review 2026-11-10 (`d11ed3a..ac4e223`, PRs #1844-#1853):
  no regression; three Low findings, all corrected here.** Full record in
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-11-10.md`. (1) The
  category-group membership fix's upgrade note enumerated the widened rule
  actions as Allow and SSL bypass/inspect and omitted the one that removes an
  identity requirement: a Stage-1 auth `Exempt` rule keyed on a category group
  now WAIVES proxy authentication for destinations that belong to one of its
  categories without classifying as it. The matcher is correct and already
  gated; the note now names that direction, states that `CredentialRequired`
  widens fail-closed instead, and points at the rule surfaces and the Policy
  Tester. (2) `scanOnce`'s HTTP 429 branch still read "the shipped sidecar never
  emits 429 today" after CHAOS-115 made it do exactly that. 429 and 413 are the
  only non-200 statuses that branch classifies as something other than a fault,
  and a fault fails OPEN — so a future cleanup acting on that comment would
  convert a fail-CLOSED capacity refusal into a fleet-wide unscanned forward
  under the load the gate exists to survive. The comment now says the branch is
  live and what reclassifying it costs. (3) The IM-008 pseudonymizer extraction
  left the id-only mint expressed through `MintPair`, which mints a 32-byte key
  the caller discards and whose failure leg returns the EMPTY id — the exact
  value `KeyID()` reports for "no key installed", which beside a valid key is
  the state the 2E-B generation identity exists to rule out. No reachable
  behaviour regressed, because since Go 1.24 `crypto/rand.Read` never returns an
  error and crashes the process instead, so that leg (and `mintID`'s counter
  fallback, and the error returns on `Rotate`/`Ensure`/`MintPair`) cannot fire
  on the pinned toolchain. `Pseudonymizer.MintID()` now serves id-only callers,
  and `mintID` records the dead branch rather than advertising a guarantee the
  runtime will not honour. No posture, default, validation or dependency change.

- **The scan sidecar had no admission control, so its heap was sized by the
  network and an OOM failed the whole fleet open (CHAOS-115).** `POST /scan`
  buffered up to `security.max_scan_mb + 1` bytes per request before doing
  anything else, and nothing bounded how many handlers were inside that buffer
  at once: the exposure was `open_connections x (window+1)`, set by whatever
  the network delivered rather than by any configured capacity, the engines'
  concurrency or a memory budget. Measured with a 1 MiB window and callers that
  declare a `Content-Length` then stall one byte short, so every handler parks
  mid-read: **64 callers held 64 concurrent buffers and 75.8 MiB; 192 held 192
  and 244.5 MiB** — linear at ~1.27x the window per request, because
  `io.ReadAll` grows by doubling. That extrapolates to ~1.2 GiB at the shipped
  5 MiB default and ~4.9 GiB on a 20 MiB fleet, and no malice is required: a
  SHARED sidecar's concurrency is the sum over every node pointed at it, which
  is a deployment `scan_svc.go` itself offers as a reason to run one. The
  cascade is the point — an OOM takes the PROCESS, so CHAOS-113's supervisor
  (which rebinds a socket inside a living process) cannot help; every caller
  then takes the fail-OPEN branch (`remoteScanFail`, WK-2b) and forwards bodies
  **UNSCANNED** fleet-wide at peak traffic; and the restart meets the same
  queued storm. Scanning switched itself off, under load, by succeeding at
  accepting work.

  The sidecar now admits a bounded number of concurrent scans — a 256 MiB
  buffered-body budget divided by this process's own window, clamped to
  `[2, 32]` — and refuses the overflow with **HTTP 429** after a 5 s queue wait,
  so a transient burst is waited out rather than refused on sight. The gate is
  acquired BEFORE the body read, which is the whole fix: a queued request holds
  a goroutine and a connection it already had and no buffer, leaving its body in
  the kernel's socket buffer where TCP flow control pushes back for free.
  32 stalled callers through 4 slots now hold 4 buffers and 5.0 MiB, against 32
  and 36.4 MiB before. The bound is in BYTES rather than requests so that
  widening `security.max_scan_mb` narrows concurrency instead of multiplying
  memory; the ceiling of 32 is 8x ClamAV's own `clamMaxConcurrent` of 4, so the
  gate cannot be the bottleneck on a healthy deployment.

  **No caller change was needed, and that is the reason this shape was chosen:**
  `internal/secscan`'s `scanOnce` has classified HTTP 429 as capacity — fail
  **CLOSED**, counted as `culvert_remote_scan_saturated_total` rather than as a
  fault — since CHAOS-52, with its own test; the shipped sidecar simply never
  emitted it. 429 and not 503 is therefore load-bearing: any other non-200 is a
  FAULT at the caller, which fails OPEN.

  **Posture change operators can see.** Under genuine overload, downloads are
  now BLOCKED (`403 scan timeout`) where they were previously forwarded
  unscanned until the sidecar died. That is the documented posture for capacity,
  but an operator who was unknowingly relying on the fail-open will meet this as
  new blocking. New surfaces: `culvert_scan_svc_inflight`,
  `culvert_scan_svc_slots` and `culvert_scan_svc_saturated_total` on the
  sidecar host (behind the same `Configured` guard as the listener gauges), and
  `scan_slots` / `scan_inflight` / `at_capacity_refused` on the sidecar's
  `/health` beside `scan_window_bytes`, because the ceiling to size the
  container against is their product.
  `docs/operator/scan-capacity-and-timeouts.md` §6.2 is the runbook.

- **A sidecar at capacity was logged by its callers as a slow scan, sending
  operators after a healthy scanner (CHAOS-115).** `remoteScanRefused` serves
  both fail-closed remote outcomes and printed one sentence for both: "remote
  scan did not complete within 10s". For a capacity refusal that is false twice
  over — the round trip completed, and it completed in 5.26 s measured — and it
  collapses the add-capacity/fix-the-scanner split that
  `statRemoteScanSaturated` and `internal/clamav`'s `ErrQueueFull` both exist to
  preserve, in the one surface a human reads unprompted. The two classes now
  have their own sentence and their own rate gate, so a sustained saturation
  regime cannot be silenced by a single budget line. `Reason`, `Source` and both
  counters are unchanged: the posture is one decision and the alert dedups on
  `Reason`. Latent until the fix above gave the shipped sidecar a way to emit
  429.

- **The decision line's structured-field barrier was proven for `identity` and
  only ASSERTED for every other value on the line, in a comment that got the
  supporting detail wrong.** The 2026-11-08 fix folded SPACE and `{` in the two
  values rendered bare inside the `{req_id=… identity=… action=…}` block, and
  left `rule`, `host`, `cond` and `clientIP` alone on the argument that the JSON
  encoder's `LAST " {"` anchor protects them structurally — the real block is
  always emitted last, so a `" {"` injected earlier in the message loses the
  anchor race and a SPACE there never reaches the token split. The argument is
  correct. The comment stating it said `cond` was `%q`-quoted like `host` and
  `target`, and it is not: `emitPolicyDecision` appends it bare inside the `[…]`
  group, so the sentence named quoting as the protection when quoting is not
  what protects any of the three. Driven through the real emitter and the real
  encoder, 32 hostile values across those four slots produced the correct key
  set every time — exactly one `"action":` key in the bytes a first-wins SIEM
  extractor reads, `req_id` and `identity` intact — as did 10 hostile
  `X-Request-Id` values that the SEC-REQID-1 charset bound actually admits. That
  bound permits `{` (0x7b) and excludes SPACE, and the reqID slot's safety is
  conjunctive on the exclusion: re-anchoring needs the two-byte `" {"`, and
  inside a space-free value the byte before any `{` is a value byte or the `=`
  of `req_id=`. All three claims are now executable gates
  (`TestPolicyDecisionLine_MessagePartCannotForgeJSONFields`,
  `TestPolicyDecisionLine_BoundedReqIDCannotForgeJSONFields`,
  `TestTracingHeaderBound_StillExcludesTheGrammarSpace`), and the last is
  mutation-tested: widening the bound to admit SPACE fails it with the remedy in
  the message. The comment is corrected. No behaviour changed — the barrier was
  already closed on every slot; what was missing was anything that would notice
  if it stopped being. (CWE-117, CWE-93, CWE-1059; OWASP A09:2021.)
- **`apiDiagnostics` named the wrong protection for the IdP profile
  fingerprint.** The viewer-role disclosure note said
  `dpLastGoodConfigSnapshotStatus.IdPProfilesFingerprint` "is unexported". It is
  **exported** — a capitalised field on an unexported struct type — so that is
  not what keeps it out of the response. What does is that no value of the
  struct is ever marshaled: every reader takes individual fields, and the struct
  carries no JSON tags at all. A future handler returning the status struct
  whole, which is the natural thing to do if you believe the sensitive field is
  unexported, would serialise a deterministic digest of the tenant's
  canonicalised IdP profile set as a 32-element array under its Go field name,
  to the lowest authenticated role, with no gate catching it. Not exploitable
  today and no behaviour changed; the comment now states the invariant that
  holds and what breaking it would leak. (CWE-1059, would-be CWE-200; OWASP
  A09:2021, A01:2021 if the enabling change lands.)

- **Category-group rules failed open when an admin category overlapped a
  built-in one: a Block rule on a group stopped matching a host that a
  single-category rule on the same category still blocked.** A category-group
  rule decided "is this host in ANY category of the group?" from the ONE
  category the host classifies as, not from the categories it belongs to.
  Since the signed-feed source-aware resolution (`603e3401e`, F3b-4) put
  admin-created categories first on the effective-view path — which is armed
  on every startup — an admin category covering a host by PARENT suffix (admin
  `webmail` = `example.test`) wins that classification over a built-in EXACT
  entry (`News` = `news.example.test`), so a Block rule on the group
  `{Social Media, News}` let `news.example.test` through to whatever rule or
  default came next, while `destCategory=News` still blocked it. The same
  shape dropped every non-winning category of a many-to-many built-in host on
  both paths. Category-group rules now match on MEMBERSHIP — the host matches
  when it belongs to any category in the group — using the same primitive
  single-category rules use (finding F-1), for every scan that evaluates a
  destination: access policy and the Policy Tester, CDR policy, and Stage-1
  auth rules. The classification winner and the admin → SaaS → community
  resolution order are unchanged (decision logs and the URL-lookup API still
  report one category). **Behaviour change:** a group rule now also matches
  hosts that belong to one of its categories without classifying as it — for
  example a `{webmail}` group now matches `news.example.test` when `webmail`
  covers `example.test` — which widens Allow rules, and rules carrying an SSL
  bypass or inspect action, keyed on such groups the same way. **Audit
  category-group-scoped Stage-1 auth rules before upgrading:** the same widening
  reaches the authentication boundary, so an `Exempt` auth rule keyed on a
  category group now WAIVES proxy authentication for destinations that belong to
  one of its categories without classifying as it — the directions listed above
  widen what is allowed or left uninspected, this one widens what is
  unauthenticated. `CredentialRequired` widens in the fail-closed direction
  (more destinations challenged). Review group-scoped Allow, SSL-bypass/inspect
  and `Exempt` rules in Policy → Rules, and use the Policy Tester, which
  evaluates the same matcher. The scan stays allocation-free; a
  categorized host whose classification is not in a group pays one
  single-category membership probe per remaining group category.

- **A scan sidecar that kept binding and dying was invisible to every signal
  built for one that would not come back, so a fleet failed open unheard
  (CHAOS-114).** CHAOS-113 gave the sidecar listener a supervisor, an `up`
  gauge, a `scan_svc_listener` diagnostics row, a `/healthz` word, a `/ready`
  row and a subscribable alert — all keyed on one predicate, "not bound for
  longer than the threshold". A FLAPPING sidecar binds successfully on every
  cycle, so that predicate short-circuits on `Bound` and reads healthy for the
  whole of every serve generation, and `maybeAlertScanSvcDown` is only called
  from the bind-FAILURE path, which a flap never reaches at all. Measured on a
  sidecar whose serve died after 10 ms, twenty cycles across ~10 minutes:
  **0 alerts**, `/healthz` = `ready` in 20/20 mid-serve samples,
  `culvert_scan_svc_listener_up` = 1 in 20/20, and an `ok` diagnostics row in
  every mid-serve sample. Through all of it every caller pointed at that
  address forwarded response bodies **UNSCANNED** on every gap
  (`internal/secscan` `remoteScanFail`, fail-open, WK-2b) — the condition is
  what a ClamAV-socket failure or a YARA rule-compile failure inside a running
  sidecar looks like, and nothing ended it. (A whole-process crash loop, such
  as repeated OOM kills, restarts with no history and is outside these
  signals; the runbook names the process-restart signals to watch instead.) A flap is now tracked as its own episode:
  three consecutive serve generations that each died before lasting
  `scanSvcServeStableAfter`, over at least the same 30 s threshold the sibling
  listeners use, cleared the moment a generation proves stable — including
  while it is still running, so a sidecar that flapped and has since served
  for hours does not keep paging, and yielding to the down shape once a
  rebind has failed (no successful bind since) and the outage has crossed
  that threshold, so a port conflict that follows a flap is reported with the
  port remedy rather than as a crash loop, while an ordinary backoff gap
  between short serves still reads as flapping. The verdict is evaluated on
  the SERVE-EXIT path, which is the half of the defect no bind-failure path
  can see. The
  existing `culvert_scan_svc_listener_up == 0` paging rule now covers both
  shapes, so an alert on it starts catching this without being edited;
  `culvert_scan_svc_listener_flapping` and `culvert_scan_svc_unstable_serves`
  route the page (the port vs. the process); `/healthz` gains the word
  `flapping`; and the diagnostics row names the rate, the fail-open
  consequence and a remedy that points at the sidecar process rather than at
  the address — the bind remedies are wrong here, because the bind succeeded
  every time. The alert reuses the existing `scan_svc_listener_down` event
  with the bounded detail `flapping`, so no new subscription surface is
  needed; one page per episode, not per cycle. `Unavailable()` is deliberately
  unchanged: its `Bound` short-circuit is what stops a slow redeploy from
  paging forever, measured at `row=fail up=0 healthz=down` an hour into a
  perfectly healthy serve when it is removed. New runbook:
  `docs/operator/scan-svc-listener-health.md`, the fourth of the four
  listeners to have one. Thirteen gates in `scan_svc_flap_chaos_test.go`,
  including controls that a one-off lost socket, a five-minute stuck bind
  (after one short serve or after a flap), a slow redeploy and a graceful
  stop are each reported as themselves and not as a flap, and that a retry
  gap inside a flap still is one.

- **An IdP-asserted identity could forge structured fields in — or invalidate —
  every JSON policy-decision record (CWE-117).** In JSON log mode the encoder
  promotes a decision line's trailing `{key=value …}` block to top-level JSON
  fields: it finds the block at the LAST `" {"`, splits it on SPACE, and uses the
  text before each token's first `=` as a key, which it appended UNESCAPED.
  `emitPolicyDecision` renders `identity` into that block unquoted, guarded only
  by `sanitizeLog`, which scrubs control bytes but not SPACE or `{` — the two
  bytes that block's grammar is built from. `identity` is an OIDC/SAML
  `sub`/`email` claim, so a federated user who can influence it chose those
  bytes. Measured: `bob@corp.example severity=info verdict=clean` added
  `"severity"` and `"verdict"` to the record as the gateway's own fields; a value
  containing `action=allow` produced two `action` keys, and a first-wins SIEM
  extractor reads the forged one on a line whose verdict was `block`; a value
  containing `y"z=1` made the record UNPARSEABLE, so a strict shipper drops it
  and that request's decision never reaches the SIEM; and a value containing
  `" {"` re-anchored the block, taking `req_id` and `identity` out of the
  structured record. The tree already stated this hazard for `reqID` and closed
  it with an entry-point bound (SEC-REQID-1, "a SPACE forged extra key=value
  tokens inside this very block"); the space-freedom argument had been made for
  the bare set only, and the sibling field in the same block was left open.
  Fixed on both sides: the encoder now escapes the promoted KEY through
  `appendJSONString`, so a well-formed record is the encoder's own guarantee
  rather than a property of every call site — byte-for-byte identical for every
  key the tree emits, diverging only where the old append produced invalid JSON;
  and `sanitizeLogFieldToken`/`foldLogFieldToken` fold SPACE and `{` to `_` for
  the values that reach a field block bare, applied to `identity` and the
  field-block `rule` in `emitPolicyDecision` plus the `BLOCKED`,
  `POLICY_DEFAULT_DENY` and `POLICY_UNKNOWN_ACTION` emitters. The fold is a
  no-op for any value without those bytes, so every line a parser already
  consumes is unchanged. Present since the decision-line emitter landed; NOT
  introduced by the logger performance sweep, which preserved it faithfully.
  No policy decision changes — only the record of it. Gated by
  `logger_json_field_injection_test.go`, whose end-to-end case drives five
  hostile identities through the real emitter and the real encoder, and which
  fails against the unfixed code. Reviewed in
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-11-08.md`.

- **Every clustered Data Plane enforced a per-source-IP connection cap nobody
  configured, and the one gate that refused the traffic reported nothing
  (CHAOS-112).** `conn_limit_enabled` is the one admission surface
  `config_surfaces.go` declares NOT cluster-synced; `conn_limit_max_per_ip`
  beside it IS cluster-synced; and the Data Plane's only apply primitive was
  `ConnLimiter.Enable`, which writes BOTH. So every node that applied any
  configuration snapshot turned per-IP connection limiting on, at whatever cap
  the field carried. This was the normal path on every clustered deployment, not
  a fault case: the limiter ships disabled (register row `PX-6`), so "nobody
  configured it" is the default state. The field could not be read as an
  enablement signal either — `MaxPerIP()` answers with a cap while limiting is
  off, deliberately, so an operator's value survives an off/on cycle and
  `GET /api/connlimit` renders it rather than a misleading `0`, which means the
  publisher `snap.MaxConnsPerIP = connLimiter.MaxPerIP()` can NEVER emit the
  zero that the binding's recorded `semSkipIfZero` semantics would have skipped.
  Measured through the real publisher and the real apply: a Control Plane whose
  operator never configured the limiter publishes `max_conns_per_ip=1024`, and
  the pre-fix apply left the Data Plane at `Enabled()=true`, cap 1024. Worse, an
  operator who then turned the limiter OFF on the Control Plane published the
  cap it was last configured with, and no CP→DP path calls `Disable` at all — so
  their disable reached the fleet as "tighten the cap to 50 and stay on". The
  enforcement error's direction is fail-CLOSED, which is exactly why it survived
  unnoticed. `ConnLimiter.SetMaxPerIP` now applies the cluster cap and leaves
  the flag alone: a node with limiting on adopts the fleet value, a node with it
  off stays off while still RECORDING the cap, so enabling locally later adopts
  the fleet's number rather than this node's boot value, and a non-positive cap
  stays a no-op so an older Control Plane or an absent field still keeps live
  state. **Upgrade note:** a Data Plane that had been silently enabled by the
  pre-fix apply stops enforcing the cap once it applies a snapshot from the
  fixed binary, unless its own node-local configuration asks for it. That is the
  configured state, and the new `culvert_connlimit_enabled` gauge is what makes
  it observable rather than another silent flip; an operator who wants the cap
  enables it where enablement lives (startup configuration, admin settings, or
  `POST /api/connlimit`). The SECOND half is why the first could run on a live
  fleet: the per-IP connection-limit refusal in `handleRequest` was a bare
  `http.Error` and a `return` — no request-history row, no `statBlocked`, no log
  line, nothing in `/metrics`, `/healthz` or any alert. It was the only
  front-door gate in that function with no per-event observability; the IP
  filter and the rate limiter immediately below it each write a row AND a line,
  and its own SOCKS5 twin, whose comment claims symmetry with this very path,
  writes both. Measured over 200 refusals: `statBlocked` delta 0,
  `CONN_LIMITED` rows 0, log lines 0 — so a node refusing traffic over a cap
  nobody configured produced a `503` that appeared nowhere, and the only way to
  find the cap was to poll that one node's viewer-gated API and notice it
  contradicted the Control Plane. Every refusal now writes an ATTRIBUTED
  `CONN_LIMITED` row and charges `statBlocked`, and the narrative log line is
  rate-limited to one per minute carrying the number suppressed since the last
  one — the asymmetry is deliberate, because `handleRequest` fires per REQUEST
  rather than per session, `X-2` records `internal/logsink`'s queue as BLOCKING
  the caller when full, and CHAOS-54 measured a per-event line at 7.68 M
  attempts / 300 ms, ~40 MB/s into a 50 MB rotating log that erased its own
  diagnostic history; the gate stamps with `monoNanos`, so a backwards NTP step
  cannot latch it shut (CHAOS-83/84). `/metrics` gains the limiter's POSTURE as
  well as its refusals —
  `culvert_connlimit_{enabled,max_per_ip,active_ips,rejected_total,http_refused_total}`
  — because "is any node in this fleet enforcing a per-IP connection cap, and at
  what value?" previously had no fleet-wide answer at all. Reported and NOT
  fixed, with measurements: whether enablement should be cluster-synced at all
  (this round made the code match the registry, not the registry match an
  operator's expectations); the shard maps' capacity, which is never reclaimed —
  11.9 MiB retained after 500 000 distinct sources fully drained with
  `ActiveIPs()` reading 0; and three adjacent findings in other domains,
  the sharpest being that the dashboard's once-per-second tick schedules HTTP
  Basic credential re-verification in LOCKSTEP across every live
  `/api/events` stream. Full findings, the risk matrix and the eighteen mutation
  runs are in `docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-11-06.md`.
- **The public login endpoint's first-run bootstrap window minted a 30-day
  trusted-IP authentication-bypass grant from a login it had not verified
  (CHAOS-112 rider).** `POST /api/auth/login` is on `uiAuthMiddleware`'s public
  allowlist. Inside the bootstrap window it forces its own verdict —
  `role, ok = RoleAdmin, true`, with `cfg.VerifyUIUser`'s answer discarded — and
  then called `loginLimiter.RecordSuccess`, one line above the branch that
  deliberately refuses to issue a session because a pre-setup artifact must not
  outlive the window. `RecordSuccess` mints a tier-2 trusted-IP grant: that IP
  bypasses the account-wide lock for `TrustTTL` (30 days). Tier 2 is the only
  backstop against distributed, IP-rotating brute force — tier 1 caps one
  (IP, username) pair and cannot see a flood across addresses — so the grant is
  an exemption from the one control that would stop one, and an unauthenticated
  caller chose both of its map keys (the username from the POST body, the
  address from the peer or, behind a configured trusted proxy, from
  `X-Forwarded-For`). It outlived the window, because nothing in
  `apiSetupComplete` resets the limiter, so grants minted before any roster
  existed still bypassed tier 2 for the account the operator subsequently
  created; it appeared in no operator surface, because `Snapshot()` reports
  active LOCKS and not grants, so `GET /api/auth/lockouts` showed nothing; and
  it was cleared by no operator action, because `ResetUser` — the explicit
  unlock primitive — deliberately leaves the trusted set alone and `Cleanup`
  prunes a grant only past its 30-day TTL. The only remedy was a process
  restart, which `internal/lockout`'s own header designates as break-glass
  rather than routine. The rule was already written down twice in this tree:
  `apiSetupComplete` states it for itself ("there is no `RecordSuccess` here to
  ever build a trust grant that would bypass it") and `ui_basic_auth.go`
  enforces it for its own non-submission re-checks (SEC-BASICAUTH-5, which
  guards the success record as the more serious half). `internal/lockout` gains
  `ClearFailures`, which clears the pair's tier-1 counter and mints nothing, so
  the bootstrap branch keeps the half it needs — a first-run operator who
  fat-fingers the wizard must not lock themselves out of the window they are
  standing in — and gets none of the bypass; `RecordSuccess` now states the
  verified-credential precondition as a security precondition, and
  `EntryCount`'s doc stops asserting a premise the code did not enforce. Lockout
  state is in-memory only, so upgrading to the fixed binary is itself the
  remediation for any grant a running process had already minted. Still open and
  recorded: a trusted-IP grant is invisible and non-revocable even when EARNED,
  so an admin whose workstation address is later compromised holds a tier-2
  bypass for up to a month that no operator can revoke — a listing field plus a
  revocation action, which under `conventions.md` means the admin API endpoint,
  the `uiRoutes` entry and a UI surface together.

- **The scan sidecar's listener was the last one in the tree with no
  supervision, and a sidecar that is not listening is the condition under which
  the whole fleet forwards bodies UNSCANNED (CHAOS-113).** Culvert has four
  listeners. Three carry a rebind ladder, an `up` gauge, bind counters, an
  operator-contract row and an alert — the admin UI (CHAOS-57), SOCKS5
  (CHAOS-66/102) and the Control-Plane gRPC listener (CHAOS-71). The fourth,
  `-scan-svc-listen`, had one `logger.Printf` and a goroutine that returned.
  Measured on the pre-fix tree: closing the listener under `Serve` returned
  `accept tcp …: use of closed network connection`, the goroutine exited, the
  PROCESS stayed up, and the sidecar's own address was FREE — nothing rebound
  it, and no counter, gauge, health row or alert existed anywhere to say so; a
  bind failure at boot was worse, one log line and then a process that would
  serve nothing for its entire life, with no retry ever. For the other three
  listeners that costs the availability of a surface. For this one it costs a
  SECURITY CONTROL on every node pointed at the address, because
  `internal/secscan`'s `remoteScanFail` is fail-OPEN (WK-2b) — correctly, since
  CHAOS-52/53 made a merely SLOW scan fail CLOSED and left only genuine faults
  on the open path. A second defect in the same file made a SIGTERM during
  startup lie about itself: `ScanService.server` was written by the goroutine
  running `Start()` and read by the shutdown hook, unsynchronised, and
  `Shutdown`'s `if ss.server == nil { return nil }` reported SUCCESS when it
  landed before that write, having closed nothing — `/health` then answered 200
  after a `Shutdown` that returned nil, with the socket still held, and the
  shutdown registry discards the error anyway. Under `-race`, 50 iterations
  produced 3 data-race reports on that field (write `scan_svc.go:92` vs. reads
  `:108`/`:111`). A third defect made the first two invisible end to end:
  `remoteScanFail` gates on `alerts.HasSubscriber("scan_svc_down")`, so an
  event with no way to subscribe is an event that NEVER FIRES — and a
  differential over the tree found 13 production alert events fired with no
  Alerts-panel checkbox, the scanning plane having one of four
  (`scan_clam_error`), with `scan_svc_down` missing from the event registry too.
  Drift in the other direction was zero, which makes it a process gap rather
  than ten independent mistakes. Fixed: `superviseScanSvcListener` owns bind → serve →
  rebind (1 s doubling to a 30 s ceiling, ±25% jitter, ladder reset after a 60 s
  stable serve); the `http.Server` is built in `NewScanService` so a `Shutdown`
  that precedes `Serve` is terminal and releases the port, and `Listen` refuses
  afterwards; five `culvert_scan_svc_*` rows, the `scan_svc_listener`
  operator-contract row beside its three siblings; the `/healthz` `scan_svc`
  field beside the `socks5`/`admin_ui`/`cp_grpc` fields its siblings already
  publish there, omitted entirely on a node that never asked for a sidecar and
  carrying the posture only (the attempt count and bind reason class stay on the
  role-gated diagnostics row, because `handleHealth` is unauthenticated on the
  proxy port); the report-only `/ready` `scan_svc` row, which must NOT gate the
  default verdict for the same reason `cp_grpc` does not — a node whose sidecar
  cannot bind is proxying its own traffic perfectly, so ejecting it would turn a
  scanning outage into a traffic outage, and report-only is a judgement about
  this node's rotation rather than about whether unscanned traffic is acceptable;
  a `scan_svc_listener_down`
  alert fired once per episode with a bounded bind class as its detail; and four
  new Alerts-panel checkboxes (`scan_svc_listener_down`, `scan_svc_down`,
  `scan_timeout`, `scan_skipped`). The fail-open posture itself is UNCHANGED and
  remains the recorded owner decision — what changed is that the condition which
  triggers it is now observable and self-healing. `culvert_scan_svc_listener_up`
  is the one gauge in `metrics.go` whose zero means a security control is off
  rather than a surface being unavailable; it stays 1 while the sidecar is merely
  rebinding inside the threshold, so an ordinary redeploy does not page. One
  threshold governs both the never-bound and the lost-socket case — `EverBound`
  chooses which fail row and remedy, never whether there is one. The first form
  of this change got that wrong (`!EverBound && BindFailures > 0` as its own
  fail arm, in the row and the gauge, paging on the FIRST failed bind at boot)
  and it passed every other gate, because the only rebinding control drove a
  sidecar that had already served; `ControlNeverBoundInsideThresholdDoesNotPage`
  is the missing direction and two mutations reintroduce it. The ten
  remaining GUI-unsubscribable events are recorded in EXECUTABLE form
  (`scanAlertGUIKnownGaps`) behind two gates — one that stops a new event joining
  the list, one that fails if an entry has since been fixed — rather than patched
  from a scan-sidecar round. Closes the scan-sidecar half of the 2026-10-13
  backlog's `L-5`. Full findings, measurements, the risk matrix and the mutation
  table are in `docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-11-07.md`.
- **The GO-2026-6909 SAML fork namespace-qualified the fields that carry
  identity and left every field that decides whether an assertion is FOR this
  service provider and STILL VALID on its namespace-blind tag.** `encoding/xml`
  matches a bare-tagged or untagged field against an element of that local name
  in ANY namespace, and it treats two shapes differently: a pointer or value
  field has its attributes OVERWRITTEN by a later same-local-name match, while a
  slice field is APPENDED to. Patch (b) fixed `Subject.NameID` and the attribute
  chain. `Assertion.Conditions`, `SubjectConfirmation.SubjectConfirmationData`,
  `AudienceRestriction.Audience`, `Subject.SubjectConfirmations` and
  `Conditions.AudienceRestrictions` kept theirs, and under patch (b)'s own
  precondition — an IdP-signed assertion carrying foreign-namespace elements —
  that defeated every check `validateAssertion` makes except the signature, the
  `Issuer` and `IssueInstant`+`MaxIssueDelay` (90 s): a foreign `<x:Conditions>`
  supplied both validity instants, a foreign `<x:SubjectConfirmationData>`
  supplied `Recipient`, `InResponseTo` and `NotOnOrAfter`, a foreign
  `<x:Audience>` overwrote the chardata inside the IdP's own
  `<saml:AudienceRestriction>`, and a foreign `<x:AudienceRestriction>` was
  appended — which is enough on its own, because `validateAudienceRestriction`
  accepts when ANY entry matches. Measured end to end through
  `SAMLProvider.ExchangeAssertion` with `AllowIDPInitiated: false`: an assertion
  the IdP minted for ANOTHER service provider, audience-restricted to it, bound
  to its ACS URL and expired 30 minutes earlier authenticated here as that
  assertion's subject, with its group claims. That is cross-SP assertion reuse,
  an authentication bypass. All six fields are now qualified to
  `urn:oasis:names:tc:SAML:2.0:assertion`. `validateAssertion` additionally
  rejects an assertion whose `SubjectConfirmations` slice is EMPTY — a fail-open
  that pre-dates the fork (the loop over it is the only place `Recipient` and
  `InResponseTo` are checked, so zero iterations skipped both) and that the tag
  change makes mandatory to close, since a foreign-namespace-only confirmation
  would otherwise have become NO confirmation checks at all. Scoped to the
  fields the authentication decision reads; `Assertion.AuthnStatements`,
  `AttributeValue.NameID`, `Conditions.OneTimeUse`,
  `Conditions.ProxyRestriction` and `LogoutRequest.NameID` are read by nothing
  in Culvert and are left alone and recorded. No byte Culvert emits changes: all
  six types build their outbound XML with `Element()`, and the only production
  `xml.Marshal` calls marshal metadata. The complete upstream v0.5.1 suite —
  including the key-dependent tests this tree drops — was run as a three-arm
  differential (clean / fork-before / fork-after) and the fix adds NO new
  failure; the three SAML-namespace spellings a real IdP uses are pinned as a
  positive control on both arms. Nine new attack subtests, three conformance
  controls, and two end-to-end cases through the real callback, one of which
  asserts that an ignorable foreign element still authenticates so the fix stays
  "bind correctly" rather than "reject anything unusual".
  `third_party/saml/PATCHES.md` documents patch (d) and corrects two statements
  in its own record: the slice fields are appended to rather than replaced, and
  `TestSPCanProduceSignedRequestRedirectBinding` passes on clean v0.5.1 at the
  pinned toolchain, so it is not the pre-existing baseline failure the
  verification note claimed.
- **The intercepting CA's leaf-cache memory bound became counter-driven in the
  same change that removed its only independent oracle.** `b80a415` moved the
  cache to a `sync.Map`, which has no `len()`, so `certCacheMaxSize` (10,000) is
  now enforced against the hand-maintained `cm.cacheLen`. A forward proxy's
  client chooses the SNI, so it chooses this cache's keys and that bound is a
  remote-memory-exhaustion control. The same change rewrote the one assertion in
  the package that read the map's real size (`len(cm.cache)` in
  `TestGetCert_CacheOrderDoesNotGrowOnRefresh`) into a read of the counter, and
  `TestCertCache_LenDrivesEviction` compares `cacheLen` with `cacheOrder` — both
  maintained by the same two statement pairs, so one omission moves them
  together. The bookkeeping is correct today; the guard was not.
  `TestCertCache_LenAgreesWithTheMapItCounts` now counts what the `sync.Map`
  actually holds with `Range` and asserts it against both, at every stage of the
  lifecycle. Proven necessary by mutation: one untracked sibling
  `cm.cache.Store` leaves all three pre-existing tests green while the map holds
  twice the entries the bound allows. Test-only; no production code changed.
- **CHAOS-111's cached gossip generation narrows remote rate-limit enforcement
  for up to one second, and the comment said it lost nothing.** A known peer's
  update deliberately does not invalidate the generation, and pass 1 of
  `ClusterTotalsExcluding` skips any IP the generation does not track, so a peer
  count that lands after `gen.builtAt` reaches no reply until the next rebuild
  and `FreshCount` reads the missing IP as zero: that one address is enforced
  locally-only on that one node for the rest of `rlTotalsCacheTTL` plus the wait
  for the requester's next round. `ee0f2ab` summed the per-node slots live
  inside the RPC and did include such a count, so this is a narrowing. It is
  ACCEPTED, not fixed: ≤6 s against a 60 s broadcast freshness window, one
  address on one node for one round, the local half of the limit never stops
  applying, and not attacker-steerable — while both candidate fixes reintroduce
  the O(nodes² × hot IPs) collapse CHAOS-111 exists to eliminate. The pass-1
  comment claimed "absent from the reply is exactly what the pre-fix code
  produced for an IP no OTHER node reported", which is wrong in the one case
  that matters; it now states the real bound.
  `TestCHAOS111_PassOneStalenessStaysInsideTheGossipRound` pins the constant
  relations that keep the window negligible and demonstrates that it closes on
  the next rebuild rather than persisting. Verified by mutation: raising
  `rlTotalsCacheTTL` to 10 s fails the gate.
- **The maintenance agent could not be installed on Ubuntu 26.04: its sudoers
  allowlist used argument wildcards that sudo-rs rejects. The variable-argument
  operations now run through a root-owned wrapper that is tighter than the
  wildcards it replaces.** sudo-rs, the default sudo on Ubuntu 26.04 (and on
  GitHub's `ubuntu-latest` runners), refuses any `*` or `?` inside a sudoers
  command argument except a sole trailing `*`, and `visudo -c` then rejects the
  whole file. `packaging/sudoers/culvert-maint` had 30 such entries:
  `--backup /backup/*` (encrypted and unencrypted backup), the 24 enumerated
  `--restore /backup/* --mode …` restore lines, the
  `--older-than * --keep-last *` cleanup pair, and the passphrase `Cmnd_Alias`.
  `packaging/culvert-maint/install.sh` therefore aborted, and so did the QA
  gate's `visudo -c` step and
  `TestCulvertMaintInstall_SudoersRender_DefaultRepoStillValid`. Those 30
  entries are replaced by ONE exact, argument-less rule for
  `/usr/local/libexec/culvert-maint/compose-cli`. install.sh renders the
  compose path into that wrapper (`packaging/culvert-maint/compose-cli`) and
  installs it root:root 0755 before the sudoers file that grants it, after
  checking that every directory above it is root-owned and not
  group/world-writable. The wrapper accepts only the argv the agent's runner
  emits: a `/backup/<name>` path that follows the agent's filename rules
  (no `/`, no leading `.`, no whitespace, newline or metacharacter, at most 255
  bytes), the 3 restore modes × 4 flag sets × {dry-run, commit} in canonical
  order only, an `--older-than` value of the agent's shape between 1h and
  8760h, and a canonical `--keep-last` of 0..100. It then execs the same
  `docker compose` command, with a fixed PATH and locale, no `eval`, and every
  expansion quoted. Classic sudo's `*` matched any characters, spaces
  included, so the old `/backup/*` rule also admitted `/backup/../…` traversal
  and extra appended flags; the wrapper refuses both. `CULVERT_BACKUP_PASSPHRASE`
  stays command-scoped. The `env_keep` alias now names the wrapper, and the
  wrapper unsets the variable for unencrypted backup and cleanup, so docker
  receives it for exactly the two commands the old alias covered. In
  `privilege_mode=sudoers` the runner calls
  `sudo -n /usr/local/libexec/culvert-maint/compose-cli <subcommand> <args>`.
  `docker_group_lab` still runs docker directly, and the fixed-argv
  operations (`ps`, `--list-backups`, `down`, `up -d`) keep their exact
  direct rules. **Upgrade note:** re-run `packaging/culvert-maint/install.sh`
  (the quick-start installer does this) so the wrapper and the new sudoers
  file are installed together with the new agent binary. A new agent with the
  old sudoers file fails closed at sudo. Gates:
  `TestSudoers_NoWildcardInCommandArguments` applies the sudo-rs argument rule
  to the sudoers file and every template on any runner image, with negative
  controls for the shapes that broke main. `wrapper_test.go` runs the real
  wrapper under every available POSIX shell. It feeds the wrapper every
  runner-emitted argv (158 calls, including all 24 restore combinations) and
  requires the exact docker argv the runner would run without sudo. It also
  checks more than 120 refused shapes, the passphrase forwarding, and a
  differential oracle that the wrapper never accepts an `--older-than` value
  the agent rejects. `install_script_maint_compose_cli_wrapper_test.go`
  renders the wrapper with compose paths containing `$( )`, backticks,
  backslashes, `&`, `;`, `:` and `,`, and requires docker to receive the path
  byte-for-byte. **The upgrade path moved behind the same wrapper.** sudo-rs
  also compares arguments literally, so the 53 enumerated
  `docker inspect --format {{json\ .Image}} [0-9a-f]…` rules (one per
  container-id length) and the digest-pinned
  `docker pull`/`docker tag {proxy_repo}@sha256\:[0-9a-f]…` pair parsed but
  never matched there: `[0-9a-f]` is five literal characters, and the
  backslash-escaped space splits `{{json .Image}}` into two arguments. The
  upgrade's capture, verify and pull were refused ("I'm afraid I can't do
  that") on every sudo-rs host. Those 55 rules are removed, and the wrapper
  gains three subcommands. `inspect-image <id>` accepts exactly one 12..64
  lowercase-hex container id (the agent's own bound; `docker compose ps`
  reports the 12-character short id) and execs
  `docker inspect --format '{{json .Image}}' <id>`, so nothing can follow the
  id and `--format` stays fixed. `pull <ref>` and
  `tag <ref> culvert/proxy:pinned` accept only `<proxy_repo>@sha256:<64
  lowercase hex>`, where `proxy_repo` is rendered into the wrapper by
  install.sh and compared byte-for-byte. A tag, another or lookalike repo, a
  digest of the wrong length or case, or a retag to any other destination is
  refused. All three unset `CULVERT_BACKUP_PASSPHRASE`. install.sh refuses to
  render a `proxy_repo` outside the agent's own shape (1..255 bytes,
  alphanumeric first, then `[A-Za-z0-9._/:-]`). The runner calls
  `sudo -n … compose-cli inspect-image|pull|tag` in sudo mode; the
  `docker_group_lab` argv is unchanged. `TestSudoers_NoWildcardInCommandArguments`
  now also flags glob character classes and backslash-escaped spaces in
  arguments: it flagged exactly those 55 entries before this change. The
  wrapper suite now covers 166 runner-emitted argvs and more than 200 refused
  shapes. The install-lifecycle e2e verify-stage step now asserts that
  `sudo -n /usr/local/libexec/culvert-maint/compose-cli inspect-image <id>`
  escalates and returns the image config digest.

- **The DPI engine's new saturation lead indicator fired at no load on a
  single-vCPU node, and a status-map comment named the wrong trust boundary.**
  `approachingCheck` truncated its 80% threshold DOWN, so on the two-slot gate
  `defaultMaxInflight`'s `inflightFloor` gives a `GOMAXPROCS=1` container the
  threshold was `2*80/100 == 1` — one ordinary scan. Such a node logged
  "DPI: approaching saturation: 1 of 2 in-flight scan workers" every
  `saturationLogInterval` forever, at zero load. That line is the lead indicator
  for the CHAOS-110 gate's fail-closed refusal, so an operator who learns to
  ignore it loses the only warning they get before clean content starts being
  blocked uninspected. The threshold now rounds UP and is clamped to the cap
  (1→1, 2→2, 3→3, 8→7, 64→52): the two- and three-slot gates warn only at the
  cap, which is the honest threshold where there is no lead time to be had, and
  every larger gate keeps its lead. Strictly more conservative than the previous
  form at every cap, so it cannot introduce a warning anywhere, and it changes a
  log trigger only — no scan verdict moves. Separately, the comment introduced
  with the new `dpi_*` rows in `secScanStatusMap` claimed a "Role-gated surface".
  That holds for `apiSecScanStatus`, which carries
  `requireRole(w, r, RoleViewer)`, but the OPTIONAL scan sidecar
  (`-scan-svc-listen`) serves the same map unauthenticated from
  `ScanService.handleStatus`, as its own header documents. The comment now names
  both surfaces; no role check was added to the sidecar, because that would
  change a deliberate, documented, opt-in trust model. Two new test files pin
  what the gate COSTS and what the pooled decompressors must never do:
  `internal/scanner/inflight_cost_test.go` measures the refusal stall (a refused
  scan waits the FULL budget before failing closed) and the wait-then-win
  ceiling, holds slot conservation across repeated abandonment, confirms a
  gateway with no DPI patterns never reaches the gate, and tables the threshold
  above with a negative control against the truncating form;
  `internal/secscan/decompress_pool_leak_test.go` is the negative control the
  pooled scan-path decoders needed — a pooled `compress/flate` decompressor keeps
  a 32 KiB history window between responses, and on a gateway consecutive
  responses through one pool slot belong to different users, so a hostile body
  built with `flate.NewWriterDict` (whose back-references reach BEFORE its own
  start, with no dictionary negotiation in `Content-Encoding: deflate` to have
  supplied one) is tried against both arms over 200 interleaved rounds and must
  never return the prior response's canary. It does not: the guarantee is
  `compress/flate`'s own `dist > histSize()` check with `histSize()` counting
  only what the current stream wrote, which lives in the toolchain rather than
  here and is therefore now asserted rather than reasoned about. The companion
  case pins that `release()` leaves no origin-supplied gzip `Name`/`Comment`/
  `Extra` and no source bytes in a pool slot. Full findings, including the
  reported-not-fixed 5 s refusal stall and the absent operator control for the
  DPI cap, are in `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-11-05.md`.
- **Distributed rate limiting could be switched off by the flood it exists to
  stop, which handed an attacker N times the configured limit on an N-node
  fleet (CHAOS-111).** `SyncRateLimits` is the one CP↔DP RPC whose body is sized
  by hostile traffic: it carries one entry per "hot" IP, and an IP is hot at 50%
  of the configured limit with a FLOOR OF ONE — so at a tight limit (1-3 per
  window) every distinct source address seen in the window was exported, for one
  request each. Nothing bounded the export, what the Control Plane retained per
  node, the reply, or the work either side did per round, and the fleet total
  map was rebuilt INSIDE EVERY CALL under one global mutex. Measured on a
  50-node fleet at 50 000 distinct hot IPs per node: one RPC took 5.542 s
  against its own 5 s deadline (1.844 s aggregating, 3.698 s marshalling a
  2.45 M-entry, 57.3 MiB reply), so a round owed ~277 s of serial work against
  the 5 s gossip interval — a 55x oversubscription that cannot drain while the
  traffic continues, because the work scales with what the traffic sets. The end
  state is a SECURITY failure, not only an availability one: a timed-out sync
  never reaches `ApplyRemoteCounts`, the broadcast ages out, and CHAOS-61
  deliberately stops consulting an expired broadcast — so every node degrades to
  LOCAL limiting. Measured: a limit of 10 with no broadcast admitted 500
  requests across 50 nodes, 50x the limit. The Control Plane also retained
  164.2 MiB of attacker-keyed reachable heap at 50 x 100 000 (pruned only when a
  NODE goes quiet for two minutes, never by cardinality), and `Stats()` walked
  every node's map under the same mutex — 1.736 s from the viewer-gated
  `GET /api/cluster/rate-limits`, so the panel that REPORTS the overload
  competed with the data path's ingest. The only operator signal was CHAOS-61's
  freshness `WARN`, which names an OUTAGE rather than an overload.
  **Fixed with four bounds and one cached generation.** The export is capped at
  `MaxExportedHotIPs` hottest first (`internal/admission`); the Control Plane
  applies the same bound on INGEST, because a peer must not choose how much heap
  it spends; one aggregation generation now serves every node for
  `rlTotalsCacheTTL` and the reply is built OUTSIDE the mutex, making the
  per-RPC cost independent of fleet size; and the reply is bounded at
  `maxBroadcastHotIPs`, built own-set first then filled from the fleet's
  hottest. Measured after: a 50-node round costs 636 ms against the 5 s
  interval, 12.7 ms per call against its 5 s deadline. **No new fail-open path
  exists** — every bound replaces a state in which the plane carried nothing at
  all — and two guarantees carry the safety argument: an omitted export keeps
  its LOCAL limit (`AllowClusterAware` sums local + remote), and a requester
  always receives the cluster sum for every hot IP it reported itself, so a node
  never loses the cluster view for traffic it is handling. This plane
  deliberately DIVERGES from AU-50's revocation budget: counts are
  replace-semantics inside a seconds-long window, so rotating a backlog would
  make an IP's total oscillate between counted and zero every tick, and
  truncation by hotness is the correct shape. The wire schemas are unchanged, so
  a mixed-version fleet interoperates in both directions. Surfaced on
  `culvert_cluster_ratelimit_hot_ips_omitted_total{leg}` (magnitude),
  `culvert_cluster_ratelimit_hot_ips_omitted{leg}` (present tense, rewritten
  every round including the clean ones, which is what clears it),
  `culvert_cluster_ratelimit_tracked_ips`, six new
  `GET /api/cluster/rate-limits` fields and two admin-UI tiles with a banner
  that names the other cause beside the stale-broadcast one; one `WARN` per
  minute at most, never per round. **The root cause is a precedent cited and not
  applied:** AU-50 budgeted `SyncRevocations` below `maxClusterInboundMsgSize`
  and wrote the rule into that constant's own doc — *a new inbound RPC whose
  body can grow must be budgeted the same way* — while `SyncRateLimits` stayed
  named in the same comment's "all tiny" list four lines above. Closes the
  2026-10-13 backlog's `X-6`. An ALERT is deliberately left open and attributed;
  see §8.1 of the dated review.
- **GO-2026-6909: SAML login no longer takes the identity or groups from a
  foreign-namespace element, and a malformed signed assertion is rejected
  instead of panicking. The fix is a patched fork of `github.com/crewjam/saml`,
  pending an upstream release.** GO-2026-6909 covers `crewjam/saml` through
  v0.5.1 and has no fixed version, so `govulncheck` (Gate · govulncheck +
  gosec) was red on every code PR. Culvert reaches it through
  `ServiceProvider.ParseResponse` in `SAMLProvider.ExchangeAssertion`.
  `Subject.NameID` had no namespace in its struct tag, so encoding/xml bound a
  `<NameID>` from any namespace. A signed assertion carrying a foreign-namespace
  NameID, either instead of `<saml:NameID>` or after it (last match wins),
  logged the user in as that value. The same flaw on
  `AttributeStatement`/`Attribute`/`AttributeValue` let a foreign-namespace
  statement supply the email fallback identity and the groups that feed
  policy. `validateAssertion` also dereferenced `Subject`,
  `SubjectConfirmationData` and `Conditions` without nil checks, so a signed
  assertion that omitted one panicked after signature verification. The fork
  also closes a bypass of the NameID fix. The parser re-declared every
  namespace prefix found anywhere in the document onto the assertion, so when
  only the assertion is signed, the relayed Response wrapper could rebind a
  foreign prefix to the SAML namespace. Parsing now uses the bindings in scope
  at the assertion. `go.mod` replaces the module with `third_party/saml`: the
  v0.5.1 release byte for byte, plus the patched `schema.go`,
  `service_provider.go` and one upstream test. Upstream tests, testdata and the
  xmlenc fuzz harness were dropped because they carry real PEM private keys.
  `third_party/saml/PATCHES.md` records provenance, every change, what was
  dropped and the fields deliberately left as they are. Both Dockerfiles copy
  the fork's `go.mod`/`go.sum` before `go mod download`, which needs them for a
  directory replacement. `TestCanonicalHeaderKeys_Tree` now skips
  `third_party/` as it already skipped `vendor/`, so vendored upstream code is
  not edited for a Culvert style rule. The regressions are
  `auth_saml_go_2026_6909_test.go` (end to end through the callback, with a
  negative control proving the re-signed edit path is accepted when the NameID
  is genuinely SAML) and `third_party/saml/go_2026_6909_test.go`. Each test fails or panics against
  unpatched v0.5.1. Removal plan: when upstream ships a fix, delete the
  `replace`, bump the `require`, delete `third_party/saml/` and the two
  Dockerfile `COPY` lines, then rerun `govulncheck` and the SAML tests.

- **A dependency bump silently flipped a crypto/x509 trust-store default on the
  macOS and Windows release binaries; the reviewed defaults are now pinned and
  walled.** The root `go.mod` `go` line is not only a language minimum — it
  SELECTS the default value of every GODEBUG compatibility setting, and the
  compiler bakes the resulting non-base defaults into the binary as
  `DefaultGODEBUG`. `sigstore-go` v1.4.0 declares `go 1.27.0`, so bumping it
  raised this module's `go` line from 1.26.6 to 1.27.0, and Go 1.27 changed
  `x509sslcertoverrideplatform` from 0 to 1. At 1, a `SSL_CERT_FILE` or
  `SSL_CERT_DIR` in the process environment REPLACES the platform certificate
  verifier on darwin/windows, displacing the root pool `upstreamVerifyRoots`
  loads once and shares across every upstream `tls.Config` — the pool that
  verifies the real server's certificate on SSL-inspected tunnels. Because the
  gateway re-signs with its own CA after that verification, a displaced anchor
  set is an undetectable MITM for every inspected flow: the client still sees a
  valid padlock. Nothing in CI compared the two: the toolchain wall guards the
  `toolchain` line, which did not move, and the `go` line carries no GODEBUG
  assertion. `godebug x509sslcertoverrideplatform=0` is now declared in `go.mod`
  with its rationale, restoring the behaviour that shipped before the bump and
  keeping the platform verifier authoritative rather than environment-
  displaceable. Verified end to end: the linux and darwin/arm64 binaries both
  record `DefaultGODEBUG=x509sslcertoverrideplatform=0`. Linux is unaffected in
  either direction — `crypto/x509` consults the setting only under
  `GOOS=windows/darwin/ios` and honours both variables on linux regardless — so
  the container deployment path does not change. The durable half is
  `godebug_pins_test.go`: an exact pin allowlist (never a count) checked against
  `go.mod`, plus an exact reviewed baseline of the compiled `DefaultGODEBUG`
  bound to the reviewed `go` line (1.27). Adopting a new default REMOVES a
  compatibility entry rather than adding one, so the baseline fails on an entry
  that disappears as well as one that appears, and the language guard fails a
  `go` line raised together with the toolchain, where the compiled set never
  moves. `tracebacklabels` (a traceback-format setting) is recorded as adopted
  at 1.27. Its negative controls replay the measured 1.26.6 → 1.27.0 sets, feed
  the parser each directive form and `diffPins` each disagreement shape; a
  misspelled setting name needs no control because the go command refuses to
  load such a `go.mod` at all.

- **The canonical-header-key gate now covers the direct map index, which is the
  failure it exists to prevent.** `TestCanonicalHeaderKeys_Tree` required every
  header key in production Go to be spelled in textproto canonical form, and
  its own documentation named the reason: `scrubForwardedHeaders` reads
  `r.Header[hdrForwardedFor]` as a direct slice, and indexing a map does not
  canonicalise, so a non-canonical key there misses the header outright rather
  than merely costing an allocation. The matcher checked only two shapes — a
  literal handed to `Header.Get`/`Set`/`Del`/`Add`/`Values`, and a declaration
  named `hdr*`/`header*` — so an `*ast.IndexExpr` (`r.Header["X-Real-IP"]`), a
  `delete(r.Header, "X-Real-IP")`, and any constant named outside that
  convention were all invisible. Rewriting the scrub's `X-Real-IP` branch in
  the direct-index form the function already uses two statements above it, with
  the spelling every external document uses, left the gate green over a live
  scrub bypass: the private hop survives and is forwarded upstream, and on the
  `X-User-Identity` leg a client-supplied identity claim reaches the upstream.
  Three arms are added to the one matcher the self-check exercises — index,
  `delete()`, and constant resolution so a key is judged by its declared value
  rather than by the spelling of its identifier — each package is type-checked
  with stubbed imports so an identifier resolves by lexical scope to the
  declaration Go binds it to, and an unrelated function-local constant of the
  same name can neither excuse nor convict a package-level one — proved in both
  directions against the real tree. The map-keyed arms require a hyphen in the
  key, because a JOSE token's `Header` claim map is spelled identically to an
  `http.Header` index and telling them apart otherwise needs net/http's real
  types, which the stubbed-import check does not load; the
  single-token field names in this tree are declared under the `hdr`/`header`
  convention and stay covered at their declaration. No production behaviour
  changes; latent at the time of the fix, with every header-name constant in
  the tree already canonical.

### Fixed

- **`scripts/install.sh` built a nonexistent Docker apt repo for Debian derivatives.**
  The `ID_LIKE` fallback in `detect_distro` forced `DISTRO_ID=ubuntu` while keeping
  the Debian codename (e.g. Raspberry Pi OS: `linux/ubuntu bookworm`), so
  `apt-get update` failed. Pure Debian derivatives now use `linux/debian`; Ubuntu
  derivatives use `UBUNTU_CODENAME`.

- **The DPI scan engine's abandoned worker goroutines are now counted and
  capped, and the gateway no longer blocks clean traffic in proportion to its
  own load (CHAOS-110).** `patternSet.scan` must run each regex match in a
  goroutine to enforce its per-pattern budget, because `re.Match` is not
  interruptible, and on overrun it abandons that goroutine — which keeps
  running and keeps the whole response body reachable. Nothing counted or
  capped them: measured, 200 concurrent abandoned scans held 200.3 MiB of
  reachable heap after every parent had returned, and 64 at an 8 MiB scan
  window held 512.1 MiB, which is heap `GOMEMLIMIT` cannot reclaim and
  `recover()` cannot see. The second half was not a memory bug — the budget is
  wall clock, so without a cap a match's elapsed time grew with the number of
  other matches competing for the same cores and clean content was failed closed
  because the gateway was busy: on one core, a match needing 68ms against a
  200ms budget blocked 0 of 1 bodies at concurrency 1 but 4 of 4 at concurrency
  4 and 32 of 32 at 32, with each block leaving another abandoned worker making
  the next scan slower, and every one of those blocks logged against the
  operator's pattern rather than against capacity. A counted gate of
  `2 × GOMAXPROCS` now admits scan workers, with the slot released by the worker
  rather than the parent so an abandoned worker keeps occupying the cap for as
  long as it occupies the heap; a scan that finds the gate full waits, bounded
  by the budget one pattern may run for, and only then fails closed — the same
  verdict the timeout branch already returned, so no new fail-open path exists.
  Bounding concurrency removes the false blocks rather than causing them: 0 of 4
  where the baseline blocked 4 of 4, and the retained ceiling fell from 512.1
  MiB to 64.0 MiB on the same workload. The worker's pattern walk is also now
  wrapped in `obs.SafeCall` — it had no panic guard at all, and root's
  `safeDPIScan` only looked like one because its `recover()` runs on the calling
  goroutine and cannot see the worker's, leaving the class CHAOS-25 and
  CHAOS-105 closed everywhere else open on the response-scanning path.
  `dpi_inflight`, `dpi_inflight_max`, `dpi_saturation_blocks`,
  `dpi_abandoned_workers` and `dpi_match_panics` are exposed on the role-gated
  `/api/security-scan/status` with two tiles in the admin UI; the saturation log
  names capacity and is rate-limited, and an approaching-saturation warning
  fires at 80% of the cap. No new operator setting: the cap is derived from the
  CPU allowance, so it tracks a container's cgroup quota automatically.

- **A category-feed archive of exactly the ingest byte budget is accepted
  instead of failing every round.** The category feed's `boundedReader`
  rejected the read taken after a budget was reached without checking that any
  byte had actually exceeded it. A body of exactly the budget whose final read
  returns data with a nil error and reports `io.EOF` only on the next call — the
  shape of a chunked response that flushes its last payload before the
  terminating chunk — was therefore charged as an origin overrun, which fails
  the whole sync round and leaves the category database frozen at its last-good
  contents for as long as the feed stays that size. The same off-by-one was
  corrected in the remote-blocklist and threat-feed copies of this reader, but
  the category-feed copy, which carries a budget on the compressed body and a
  second on the decompressed archive, was missed. At the boundary the reader now
  probes for one more byte: a clean `io.EOF` completes the body, a real byte is
  the overrun, and a transport error passes through as itself so an origin is
  not blamed for a budget it did not overrun. Enforcement is unchanged one byte
  past the budget, and the sentinel that routes an overrun to a failed round
  rather than to the log-and-continue arm a corrupt member takes is preserved.
- **Feed ingestion now has a declared byte budget, so a third-party feed origin can no longer exhaust the gateway's memory.** The UT1 category feed is a 50+ MB gzip tarball fetched from a community GitHub mirror and expanded in-process on every node, and the only limit on how much that origin could spend was a five-minute HTTP timeout. The per-category domain cap was charged to a counter local to one archive member, and tar permits duplicate member paths, so an origin stepped around it by repeating a path (measured: 40 duplicate members produced exactly 2,000,000 live map entries without any member reaching the cap). Live-heap amplification was ~50x and linear, the domain map is reachable for the whole parse so the GOMEMLIMIT backstop could not reclaim it, and the round's panic guard cannot see an out-of-memory — and because the feed syncs immediately when the category database is empty while the write that populates it is the step that never runs, a broken or hostile mirror was a crash loop rather than a transient outage. The category feed now bounds the compressed body, the expansion and the aggregate entry count; the remote blocklist feed, which retained every line with no ceiling, bounds its body and line count; and the threat feed bounds its body so a comment-only response cannot be scanned for the full timeout. Byte overruns fail the round and leave the last-good data authoritative; entry and line caps truncate and log, which cannot remove existing coverage because the writes overwrite and never delete. A legitimate feed is unaffected.

- **`install.sh` no longer writes invalid TOML when `allow_peers` has a trailing comma.** Wiring Release Management into an existing `/etc/culvert-maint/config.toml` with `allow_peers = ["alice",]` produced `["alice",, "1000"]`, which the maintenance agent refuses to parse. The append now reuses the existing comma.

### Performance

- **A policy publication no longer allocates one object per rule condition just
  to render the matched-conditions summary, cutting `sortLocked`'s allocation
  count by ~45% and the publication stall it imposes on all policy evaluation by
  ~10-12%.** `buildMatchedConditions` renders the compact `srcIP=... group=...
  destCat=...` summary that is persisted on every published rule
  (`PolicyRule.matchedConds`), emitted on every `POLICY_*` log line and surfaced
  in the request feed. It runs once per rule inside `sortLocked`, which holds
  `ps.mu` — the WRITER lock that `Evaluate`'s `evaluationSnapshot` must take the
  matching `RLock` behind — so its cost is a data-plane latency figure and not
  merely a reload figure, exactly as `sortLocked` already records for its own
  layout. Every policy edit, draft promote/rollback, config-version restore and
  cluster config sync pays it.

  It built a `[]string` and joined it, which is one allocation for the
  concatenated `"key="` + value of EVERY configured condition, plus the doubling
  growth of the parts slice (1, 2, 4, 8), plus the join's result, plus a second
  join for the country list. The cost therefore scaled with how SPECIFIC a rule
  is, so the most specific rules — the ones an enterprise rulebase is actually
  made of — paid the most: a rule configuring all nine conditions cost 13
  allocations and 944 B. A heap profile of
  `BenchmarkPolicyPublish_ReplaceAll/rules=10000` put this one function at
  **33% of every object the whole bulk-replace path allocated**, the single
  largest contributor, ahead of the definition clone itself. It now renders
  straight into one frame-local scratch buffer and converts once at the end:
  **one allocation — the returned string — for every shape**, with the
  no-condition shape still returning the `"any"` constant and allocating nothing
  (the fast path is tested BEFORE the scratch is declared, so a broad catch-all
  rule does not pay to zero a buffer it never writes to).

  Measured on go1.27.3, linux/amd64, 4-vCPU Xeon @ 2.10GHz. Per call, medians of
  n=6 with both forms timed in the SAME run against the same rule values
  (`BenchmarkBuildMatchedConditions`): no conditions 2.70 -> 2.40 ns / 0 -> 0
  allocs, `destFQDN` only 65.8 -> 39.1 ns / 2 -> 1, a typical four-condition
  rule 211 -> 54.6 ns / 5 -> 1, six country codes 248 -> 61.1 ns / 6 -> 1, all
  nine conditions **785 -> 121 ns / 13 -> 1**. In situ on the existing
  publication benchmarks (`benchstat`, n=8): `PolicyPublish_SortLocked`
  **allocs/op -44.8% at 10 000 rules (29 006 -> 16 007)**, -44.7% at 1 000,
  -43.9% at 100, all p=0.000, and **sec/op -12.2% at 1 000 rules (416 -> 365
  µs) and -10.3% at 10 000 (3.54 -> 3.18 ms)**, p=0.000, with no significant
  change at 100 (p=0.878); `PolicyPublish_ReplaceAll` allocs/op **-18.8%**
  (69 041 -> 56 041 at 10 000) and sec/op -4.8% at 100 / -6.6% at 1 000, with no
  significant change at 10 000 (p=0.065, where minting ULIDs for ID-less
  imported rules dominates). Those in-situ figures are a LOWER bound on what a
  real rulebase sees: the existing publication benchmarks install rules carrying
  one or two conditions, and the per-call table shows the saving grows with rule
  specificity.

  The evaluation path was checked for a regression rather than assumed safe:
  `PolicyEvaluate_NoMatch` stays allocation-free and `PolicyEvaluate_FirstMatch`
  stays at 1 alloc / 640 B, both within noise at every rule count. The rendered
  string is wire-visible, so equivalence with the join form is exact and pinned
  by a differential test against a verbatim copy of the old implementation, a
  20 000-iteration randomized subset sweep, and a differential fuzz target
  (380 000 executions, no divergence). The one-allocation property is held by a
  per-shape allocation budget (`TestBuildMatchedConditions_AllocBudget`) rather
  than a timing threshold, because what the removed `mallocgc` calls are worth
  is hardware- and GC-state-dependent while the allocation count is not.
- **JSON-mode request logging no longer allocates, so the per-record encoding
  the async sink deliberately leaves on the request goroutine stops being a
  per-request GC source.** `jsonLogWriter.Write` encodes one log line into one
  JSON object, and `setupLogger` keeps that work on the CALLER's goroutine on
  purpose: the async `internal/logsink` drain coalesces several queued lines
  into one downstream write, which is correct for a byte stream but would fold
  several records into a single object, so in JSON mode the encoding must happen
  once per record, before the sink. The justification recorded for leaving it
  there is that JSON marshalling is "pure CPU that scales with cores" — and
  allocation is precisely what falsifies that, because the allocator and the
  resulting GC are process-wide, not per-core. `handleRequest` emits one line
  per proxied request, so every allocation here was paid once per request.
  There were four sources, all avoidable and none of them the JSON structure:
  `line := string(raw)` copied every log line onto the heap purely to obtain
  string-typed helpers; `time.Now().UTC().Format(time.RFC3339)` allocated the
  timestamp instead of appending it; and `json.Marshal` was called once for the
  message and once PER promoted structured field, each call entering the
  reflection encoder to marshal a plain string — at `memprofilerate=1` that
  showed up as `reflect.unsafe_New` plus a `bytes.Clone` of each result,
  together **55% of the allocated objects on the path**. The encoder is now
  append-based end to end: it works on the incoming `[]byte` and never converts
  it, the pool holds `*[]byte` instead of `*bytes.Buffer` so every field is
  appended straight into the pooled bytes, the timestamp uses `AppendFormat`,
  and printable-ASCII string values are encoded in place.
  `encoding/json` is retained as the FALLBACK, not deleted: a value containing
  a control byte or any byte >= 0x80 is handed to it whole, because the encoding
  of a multi-byte sequence is not a per-byte function — it needs UTF-8
  validation (invalid bytes become U+FFFD) and U+2028/U+2029 rewriting, and
  reimplementing that is how a logging path starts emitting subtly different
  bytes. The fast path deliberately covers the five escapes (`"`, `\`, `<`, `>`,
  `&`) and not merely verbatim bytes: the proxy's own per-request decision lines
  (`emitPolicyDecision`) embed `%q`-quoted rule names and hostnames, so a quote
  appears in essentially every hot-path record, and a fast path that bailed out
  on the first escape handed the hottest line in the process straight back to
  the reflection encoder — which is what the first draft did, and what the
  before/after numbers below would otherwise have hidden. The escape table is
  DERIVED from `encoding/json` at init rather than written out as a byte range,
  because the exact set is not obvious and the first draft's hand-written
  `[0x20,0x7e]` was wrong: it excluded DEL (0x7f), which `encoding/json` in fact
  emits verbatim. Measured on go1.27.3, linux/amd64, 4-vCPU, `-benchtime=20000x
  -count=5`, medians, before → after: a `POLICY_ALLOW` record **1790 → 545
  ns/op, 528 → 0 B/op, 14 → 0 allocs/op**; `POLICY_BLOCK` 1621 → 524 ns, 14 → 0
  allocs; `IP_BLOCKED` 1177 → 298 ns, 11 → 0 allocs; a 26-alloc record with
  eight promoted fields 2665 → 695 ns, 26 → 0 allocs; the same `POLICY_ALLOW`
  record under `RunParallel` 608 → 222 ns. Every printable-ASCII record is now
  zero-allocation; the non-ASCII records that still fall back keep their
  `encoding/json` cost but are 45–60% faster anyway, because the record frame,
  the level split and the field parse around it no longer allocate. Output is
  BYTE-IDENTICAL: `logger_json_bench_test.go` keeps the pre-sweep encoder as a
  differential oracle, and `logger_json_equiv_test.go` pins equivalence over a
  corpus that includes the real per-request proxy lines and the escaping edge
  cases, re-derives the escape table against `encoding/json` over all 256 byte
  values, checks the multi-byte and invalid-UTF-8 sequences a per-byte walk
  cannot, and fuzzes the two encoders against each other
  (`FuzzJSONLogRecord_MatchesLegacy`, 1.4 M executions across two runs, no
  divergence). A negative control asserts each record is still exactly one line
  of valid JSON, since two encoders agreeing proves only that they match each
  other. The allocation contract itself is now gated in the normal suite rather
  than behind the `benchgate` tag, because an allocation COUNT is an exact
  integer and machine-independent where a wall-clock ratio is not: 
  `TestAllocGate_JSONLogRecordIsAllocationFree` requires zero allocations for
  every printable-ASCII corpus record, with a companion bound on the fallback
  arm and a check that the pooled buffer is actually reused through `Write`.
  The pool now also declines to retain a buffer grown past 4x its starting
  capacity, so one pathological line — a 64 KiB authority in an `INVALID_HOST`
  refusal — cannot pin that capacity in the pool for the life of the process.
  No log line's content, level, field promotion or ordering changes. Scope is
  bounded and worth stating plainly: `log_format` defaults to `text` and is
  startup-only, so this reaches only deployments that opt into
  `log_format: json` — the realistic configuration when records are shipped to
  a SIEM, but not the default one. The text path never constructed a
  `jsonLogWriter` and is untouched.

- **The leaf-certificate cache hit path no longer takes the process-wide CA
  lock, and no longer allocates.** `ca.Manager.GetCert` is the
  `tls.Config.GetCertificate` callback for every SSL-inspected CONNECT, so its
  cache-hit path runs once per inspected connection and is ~all of production
  on a warm gateway. It read the leaf cache under `mu.RLock`, on the usual
  reasoning that a reader lock is cheap. It is not: `RLock`/`RUnlock` are two
  atomic read-modify-writes on ONE shared word, and `mu` is the MANAGER-wide
  lock (`caCert`, `caKey`, `leafKey`, the secondary CA), so every inspected
  handshake in the process wrote the same cache line purely to read a map that
  in steady state never changes — the sixth appearance of the shape this tree
  has already recorded in `internal/threatfeed`, `internal/connlimit`, the IP
  filter, the latency histogram, `topHosts`, and the sign stampede in
  `internal/ca/signflight.go`. The cache is now a `sync.Map`, which is the
  shape this access pattern wants: a host's entry is written once on the miss
  that signed it and then read for the whole 1 h TTL, so a hit is an atomic
  pointer load plus a map read with no read-modify-write on any shared word.
  Separately, `GetCert` ran `net.SplitHostPort` unconditionally on the SNI
  name; SNI carries a bare hostname (RFC 6066 forbids a port and an IP
  literal), so that call essentially always failed — and it reports failure by
  allocating a `*net.AddrError` which is immediately discarded. At
  `memprofilerate=1` that error was **100% of the hit path's allocations**, one
  per inspected connection. Measured on go1.27.3, linux/amd64, 4-vCPU Xeon,
  both arms in ONE invocation of `BenchmarkGetCert_Hit` (`RunParallel`, so
  lower ns/op is more throughput), `-cpu 1,2,4 -count=9`, medians: **93.7 ->
  69.2 ns at one core, 143.6 -> 96.6 at two, 158.9 -> 91.1 at four** (0.74x /
  0.67x / 0.57x), and **32 B and 1 alloc/op to zero**. State the limit as
  plainly as the gain: this did NOT make the path scale. One-to-four throughput
  is 0.59x before and 0.76x after — better, still negative — because a CPU
  profile of the new arm at four cores attributes 42% of samples to `GetCert`'s
  own frame (`cacheHits.Add`) against 11% to `cachedLeaf`. The leaf cache is no
  longer the contended word; `cacheHits`/`cacheMisses` are, and they are an
  operator-visible metric (`CacheStats`, read by `ca_metrics.go` for `/metrics`
  and by the support bundle), so sharding them is a separate change with its
  own contract. Nothing about the cache's MEANING moves: the presence, TTL and
  leaf-expiry decisions are byte-identical, the LRU still evicts the oldest 10%
  at `certCacheMaxSize`, the CA-generation fence and the single flight are
  untouched, and the cold-burst gate still measures 1.000 signs/host against
  the legacy arm's 1.5-1.68. Two invariants the new storage introduces are
  pinned rather than assumed. Entries are IMMUTABLE once stored, because the
  hit path reads them unlocked — `AgeCacheEntryForTest` now REPLACES an entry
  instead of writing through the pointer, and a concurrent reader/ager test
  holds that under `-race`. And the reset stays a SINGLE atomic transition:
  `sync.Map.Clear` is one atomic store of a fresh trie root, exactly the
  property the `cm.cache = map[...]{}` assignment it replaced had, so a
  handshake racing a CA replacement can never observe a half-emptied cache;
  `Range`+`Delete` would not be, and the comment says so. `sync.Map` has no
  `len()`, so the bound `certCacheMaxSize` enforces is now an explicit
  `cacheLen` atomic (the `hostCounter.n` pattern from `store.go`), with gates
  that an insert crossing the bound evicts and leaves `cacheLen` and
  `cacheOrder` in agreement, and that a reset zeroes it — a counter left behind
  would make the next insert look like an overflow and discard 1,000
  just-signed leaves. Three new gates fail on the defect and were each verified
  to do so: the lock gate holds `mu` EXCLUSIVELY across a `GetCert` that must
  hit (reintroducing the `RLock` deadlocks the test with a goroutine dump
  naming the frame, rather than failing statistically), the allocation gate is
  an exact `AllocsPerRun == 0` (restoring the unconditional `SplitHostPort`
  reports 1.0), and the structural CA-generation gate was taught the new reset
  shape so it still names an open-coded cache clear instead of passing
  vacuously on a tree where the assignment it used to look for no longer
  exists. A port-bearing `ServerName` still resolves to the bare host's cache
  entry, so the guard cannot split one host into two entries and two signs.
  `New()` no longer initialises anything, which is the point: package main's
  whitebox tests construct `&CertManager{}` directly, and the zero `Manager` is
  now usable by construction.

- **The scan path no longer rebuilds a gzip or deflate decoder for every
  response it inspects.** `secscan.DecompressForScan` expands a compressed
  response body so ClamAV, YARA and DPI see the content rather than the frame,
  and it runs once per scanned response on both primary SWG paths —
  `scanInspectBody` for every decrypted HTTPS response and `handleHTTP` for
  every scanned plain-HTTP one. Its `gzip` and `deflate` arms constructed a
  decoder per call, and `compress/flate` sizes its state on construction and
  never shrinks it: a fixed 32 KiB history window plus the Huffman tables, with
  gzip's 512-byte header scratch on top. That was ~41 KB of garbage per
  response whose only content is a window about to be overwritten, and `gzip`
  is the Content-Encoding the open web actually serves, so it is the arm
  carrying the traffic. It was also the last unpooled fixed-state arm: the
  `zstd` arm has been pooled since CHAOS-106 for exactly this reason. Both arms
  now `Reset` a pooled reader. Measured on a 16 KiB markup body (go1.27.3,
  linux/amd64, 4 vCPU Xeon, medians of n=6): gzip **74,000 B/op and 7
  allocs/op to 32,775 B/op and 1 alloc** (the remaining bytes are the shared
  32 KiB output buffer, which both shapes pay), **35.2 us to 24.3 us**
  serially, and **25.9 us to 14.3 us under 4-way parallelism** — the gap
  widens with concurrency, because what is removed is allocator and GC work
  every core was doing at once. Deflate is the same shape (6 allocs to 1,
  33.3 us to 22.8 us, 27.9 us to 13.5 us parallel). The saving is a fixed cost
  per response, so it is largest on the small responses that dominate real
  traffic and fades on large ones (256 KiB: 27 allocs to 21, ns/op inside the
  noise). Each pooled reader OWNS the `bytes.Reader` it decodes through and
  resets it to nil on release, so a pooled decoder never pins the scan buffer —
  up to 5 MiB by default — in a pool slot, which matters most on the CHAOS-106
  refusal path where that reference would be the last thing holding a buffer
  just declared hostile; it also keeps the hot path free of a 4 KiB `bufio`
  wrap, since `*bytes.Reader` already satisfies `flate.Reader`. The decompressed
  output is byte-identical: a differential oracle runs both arms against the
  frozen pre-pool shapes over interleaved repeated reuse, including
  window-spanning, truncated, empty, malformed and origin-named-header streams,
  plus a concurrent differential and the bomb-refusal control. The brotli arm is
  deliberately NOT pooled and says so: a brotli decoder's ring buffer is sized
  from the window the ORIGIN declares (up to 16 MiB), so pooling it would trade
  a bounded allocation for an origin-controlled retention — that needs its own
  measurement and its own bound. A new `benchgate` allocation gate holds the
  saving against the frozen arms and is wired into the Fast PR Gate, QA gate and
  weekly stress job that run the tag.

- **Folding admin category overrides onto the SaaS feed snapshot is no longer
  quadratic, so a large override set cannot stall a feed activation.**
  `catoverride.ComposeView`/`ComposeMembership` asked, for every host in the
  feed-owned snapshot, whether any override key covered it — by scanning the
  key list and building `"." + key` for each pair. Composition therefore cost
  O(feed x overrides), and the concatenation shed one transient string per pair
  once a key passed the 32-byte stack buffer Go uses for a non-escaping concat,
  which a realistic tenant subdomain does. This runs over the ENTIRE snapshot
  (capped at an 8 MiB artifact, roughly 240,000 entries) on every signed
  activation and every override-only recompose, under the activation
  coordinator's lock, and again on every bulk category apply's reference
  validation — an admin request path. Nothing caps the override count, so the
  second factor is operator-controlled and unbounded: at 100,000 feed hosts and
  1,024 override keys one composition measured **1,322 ms, now 16.8 ms
  (-98.7%)**, and a long-key set shed 320,018 transient allocations where it now
  sheds 22. Suppression now collects the override boundary keys once and walks
  each host's ancestor suffixes against that set — the idiom the package's own
  `checkSuffixConflicts` already used — so it is O(labels(host)) and
  allocation-free. The set also carries its longest key length and skips any
  longer candidate unhashed, which bounds the walk by the key length rather than
  the host length; without it the fix would have traded a quadratic in the
  override count for a quadratic in a dot-dense host's length.

  **No behavior changes.** The removed predicate and the pre-change composition
  bodies are kept frozen in-tree as a differential oracle and asserted equal
  over degenerate host spellings and 4,000 randomized override sets. A single
  non-covering override key is 14-26% slower (one `strings.HasSuffix` beats a
  hashed probe plus a label walk); the crossover is between 1 and 16 keys, and
  the +1.8 ms that costs an activation is not worth a branch in a
  security-relevant composition.

### Changed

- **Diagnostics now warns when a remote blocklist feed's latest sync failed.**
  The failure was visible only in the Blocklist feed panel; the one-page report
  read as healthy while the blocklist stopped refreshing. A new `blocklist_feed`
  WARN row (additive, report-only, no row when no feed is configured or all
  succeeded) carries failing/total counts and never a feed URL or error text.
  Feed sync, retry and blocking behavior are unchanged.

- **Diagnostics now shows an uploaded admin UI certificate that is saved but not
  yet serving.** The upload takes effect only after a restart (and never while
  `-tls-cert`/`-tls-key` are set), but only the Certificates panel said so, so
  the report read healthy while the GUI kept the old certificate. New
  `ui_tls_cert_pending` WARN row (additive, report-only, absent once active or
  corrupt). It compares the saved certificate chain with the one the listener
  bound, so a replacement uploaded while an earlier upload is serving, including
  the same leaf with corrected intermediates, also reads as pending. TLS serving
  is unchanged.
- **Diagnostics now warns when destination-country rules cannot match because
  no GeoIP database is loaded.** An enabled `destCountry` rule never matches
  without a database, so a country block silently stops blocking; this was
  visible only in the startup log (and `/api/geoip` for a failed load). The new
  report-only `geoip_database_for_rules` row names the affected rules and says
  whether the database is unconfigured or failed to load. No policy, matcher or
  loader behaviour changed.
- **A remote blocklist feed whose origin fails is now retried on a bounded
  ladder instead of waiting out the full sync interval, and an HTTP error
  response is no longer accepted as feed content (CHAOS-108).** The
  operator-configured blocklist feed was the fourth periodic feed loop and the
  only one never migrated onto `internal/feedsched`, so a failed sync stamped
  the attempt time and the due-check gated on it: any transient failure — a DNS
  blip, a 503, a connection reset — pushed the next attempt a full interval
  away, 24 hours on a stock install, with nothing retried in between. The worst
  shape was the boot pass, which runs because nothing has been attempted yet, so
  a node booting into a feed outage merged no domains from that feed at all and
  did not try again for a day. Separately, the fetch never checked the response
  status, so a 4xx/5xx error page was merged into the blocklist as entries
  (`upstream down` lists the host `upstream`) — durable and merge-only — while
  the feed reported "synced just now, no error". Each feed now carries a
  `feedsched` ladder (bounded exponential backoff, floor and ceiling both
  clamped to the live interval so a retry is always faster than a healthy sync,
  reset on the first success) and one stable jitter offset so a restarted fleet
  no longer syncs in phase against a third-party origin; non-200 responses are
  refused and charged to the ladder. The scheduler's fetch is also now parented
  to the lifecycle context, so shutdown interrupts an in-flight sync; manual
  "Sync Now" deliberately still is not, so an operator who navigates away does
  not abort it. Manual-only feeds (interval 0) are unchanged, and shortening the
  interval still takes effect immediately. This feed still has no staleness
  alert or health row, unlike the threat feed — recorded as the open half.
- **Every HTTP header key the gateway looks up is now spelled in canonical MIME
  form, which removes a per-request allocation from the forward path.**
  `Header.Get`/`Set`/`Del` canonicalize the key they are handed: an
  already-canonical spelling is scanned and returned verbatim, while any other
  spelling copies the key into a `[]byte`, rewrites the casing and allocates.
  `scrubForwardedHeaders` runs on every forwarded request (HTTP, CONNECT and
  WebSocket alike) and looked up `"X-Real-IP"` — an acronym the canonical rule
  lower-cases — so it allocated once per request purely to re-derive a
  compile-time constant. The common forwarded request is now
  allocation-free (measured 489.7 → 396.0 ns/op, 16 B and 1 alloc → **0 and 0**;
  the timing share is hardware-dependent and noisy, the allocation removal is
  not). The same spelling fix applies to the MCP listener's per-request
  `Mcp-Protocol-Version` and `Dpop` reads and its `Www-Authenticate` challenge,
  the PAC `Etag`/`X-Culvert-Pac-Version` response headers, and the admin UI's
  `X-Xss-Protection`.

  **No behavior, and no wire bytes, change.** `Get`/`Del` canonicalize the
  *lookup* key, and the map being probed was itself populated under
  `CanonicalMIMEHeaderKey` — by `Header.Set` for a request Culvert builds, by
  `textproto.ReadMIMEHeader` for one it received — so both spellings always
  addressed the same slot, and `Header.Write` already emitted the canonical key.
  Only the redundant re-derivation is gone. A tree-wide AST gate
  (`TestCanonicalHeaderKeys_Tree`) now fails any non-canonical header key in
  production Go, for cost on a lookup and for *correctness* on the keys also
  used as direct map indices, where a non-canonical spelling misses the header
  outright. `_test.go` is deliberately out of its scope so deliberately
  non-canonical client fixtures stay as negative controls.

- **The request-log history store no longer allocates per entry when it
  flushes, removing ~3 allocations and ~1 KB of garbage per proxied request.**
  The store takes one entry per request, and its flush path encoded each one
  with its own `json.Marshal` — an API that returns a freshly heap-allocated
  slice every call — so the garbage it produced scaled with request rate. A
  256-entry batch (the flush cap) cost 768 allocations and 271 KB. The batch is
  now encoded through one retained buffer and one retained `json.Encoder`, with
  Badger handed a subslice per entry: the encode step measures 382,893 →
  257,023 ns/op and 271,447 → 793 B/op with **768 allocations → 0**, and the
  whole flush including the Badger write 863,955 → 629,234 ns/op and 399,669 →
  129,875 B/op. The win holds at every batch size the 500 ms flush ticker
  produces, down to a single entry, so a lightly loaded gateway gains too. This
  is the shape the JSONL request-log sink (`internal/reqlog`) already used; the
  history store is its sibling on the same entry type and had not been given it.

  **No behavior, and no stored bytes, change.** `json.Encoder.Encode` writes
  exactly `json.Marshal`'s compact output plus one newline, with the same
  default HTML escaping, so dropping that byte reproduces the previous value
  exactly; a differential test pins every record against `json.Marshal` across
  the empty entry, HTML-escapable runes, invalid UTF-8, U+2028/U+2029, the
  nested `dec` block and a buffer-growing record, so a future change in
  `encoding/json` fails the build rather than silently rewriting stored
  records. An unencodable entry is still skipped without consuming a sequence
  number, a failed flush still drops the batch without crediting the byte
  counter, and the TTL is still read per entry. `internal/logstore` previously
  had no benchmark coverage; it now carries the before/after arms, batch-size
  regression arms and contended-producer arms.

- **An unreadable `admin_settings.json` is now visible in Diagnostics and
  alerted, not just logged.** When the file exists but cannot be read
  (permissions or a volume error) the node boots on defaults, so every
  GUI-saved admin setting silently stops applying; the only trace was one
  startup log line. The authenticated diagnostics now carry a failing
  `state_file_admin_settings` row ("could not be read", path-free) with the
  recovery action, and the existing `state_file_corrupt` alert fires. The file
  is never moved or modified, and `/ready` rows and gating are unchanged.

### Added

- **Diagnostics now warns when identity providers exist only in memory.** Without `-idp-profiles-file` every IdP profile is lost on restart or upgrade and SSO/LDAP sign-in stops; previously visible only in the IdP panel banner and a log line. New `idp_profiles_persistence` operator-contract row (warn only when profiles exist, no file is set, and the node is not an enrolled data plane whose last-known-good config snapshot carries them). Read-only; no persistence, authentication or enforcement change.
- **Administrators can now tune the CHAOS-106 decompression ratio bound
  (default unchanged at 64:1).** The bound refuses a compressed response whose
  declared `Content-Encoding` expands past 64x the bytes the origin transferred,
  which also refuses legitimate, highly repetitive downloads — a large CSV or
  log export of near-identical rows can compress past 64:1 and was refused on
  every retry with no recourse short of a rebuild. `GET/PUT
  /api/security-scan/decompression` (`{"ratio_limit": N}`; viewer read, admin
  write, handler-level `requireRole`, optional `ifRevision` fence) and a
  **Decompression Bound** control on the Security Scanning panel now move the
  factor within **16–256**. The ceiling is deliberately below every bomb ratio
  CHAOS-106 measured (408:1, ~1030:1 for zeros), so the setting cannot switch the
  protection off: a zeros bomb is still refused at the maximum, and content more
  repetitive than 256:1 is indistinguishable from a bomb by ratio and stays
  refused. The 1 MiB small-response floor, the flat 64 MiB per-response ceiling
  and refuse-not-truncate are unchanged and not tunable.

  Validated twice — by the handler (400 on an out-of-range, fractional, quoted
  or missing value) and by `internal/secscan` itself, which refuses an
  out-of-range value and keeps the current bound, so no caller can install one.
  The hot path reads the ratio from a single atomic (no lock), loaded once per
  expansion so the ceiling and the refusal log agree. A value above the default
  is a relaxed posture and is said so everywhere: the audit entry
  (`security.scan_decompress_ratio`) carries `RELAXED` in its detail, a log line
  is written, and the operator contract gains a `scan_decompress_ratio` row that
  is `warn` for as long as it is set (`ok` at or below the default).

  Mirrors the YARA engine settings on every axis: persist-before-apply through
  `admin_settings.json` (a failed write is a 500 with the live bound
  untouched), node-local, and deliberately **not** a configuration version,
  not exported/imported and not replicated Control Plane → Data Plane (D-sec,
  `CONFIG-VERSIONING-TRIAGE.md` §4.2: a rollback could silently re-raise a ratio
  the operator chose to tighten). It is registered as a rollback exclusion, so
  `GET /api/config/rollback-scope` lists it. The default is persisted as absent,
  so an untouched node keeps following the shipped default; a hand-edited
  out-of-range value is refused on load and the default installed. API contract
  additive (`getScanDecompression` / `setScanDecompression`). Runbook:
  `docs/operator/scan-capacity-and-timeouts.md` §4.

### Fixed

- **A store opened without one of its tables no longer clears its own crash
  marker, so a corrupt table can no longer leave the category or request-history
  store in a crash loop by luck.** The poison marker that breaks the
  corrupt-`.sst` crash loop (CHAOS-50/62) assumed that when badger dies on a
  damaged table, `badger.Open` never returns. On badger v4.9.6 it can: each
  table opens in a goroutine whose deferred throttle release runs while the
  table-open panic unwinds, so `badger.Open` may return the store *without* the
  panicking table moments before the panic ends the process. The guard then
  cleared the marker, and the next start handed badger the same corrupt
  directory — reproduced in roughly 1 boot in 600 under load, where the CHAOS-50
  gate either failed ("abandoned markers … = []") or skipped as though badger had
  stopped panicking. Both stores now open through `storeguard.OpenBadger`, which
  compares the tables badger loaded with the tables the manifest lists (a
  manifest re-read discounts a table a compaction retired during the open, so the
  check is deterministic rather than timed). A missing table — including one
  badger skips on `CHECKSUM_MISMATCH` — closes the store and reports
  `storeguard.ErrIncompleteOpen`; `storeguard.Open` then keeps the attempt's
  marker instead of clearing it and reports the attempt as `incomplete_open`, and
  the next open (a restart, or re-enabling history) quarantines the directory
  before badger reads it. The quarantine is deliberately not attempted in the same
  call: the process is usually about to die mid-way through it. Both stores'
  panic gates now assert recovery on that path instead of skipping it.

- **`culvert_cdr_bytes_out_total` no longer counts a CDR replacement that was
  refused.** In `runCDRStage`'s sanitized-swap branch the replacement body was
  added to the counter before the CHAOS-106 decompression check, so a sanitized
  document that was then refused as a decompression bomb was reported as bytes
  delivered. The counter now moves only after the replacement survives that
  check; an ordinary sanitized replacement is still counted in full.

- **The Auth Exempt kill-switch operator-contract row no longer predicts the
  opposite of what the gateway does on a roster with no usable administrator
  (SEC-KSROSTER-1).** `SEC-AUTHENABLED-1` armed the Stage-1 gate for a roster
  that holds admitted accounts but has no present admin and no provider — the
  clamped-admin state a restore from a newer build reaches, and the legacy
  pre-RBAC empty-role state — and excluded it from the no-backend inert guard,
  so the forced-Default arm answers with a 407 nothing can satisfy. That is the
  intended fail-closed answer, but `currentKillSwitchBackend` was not updated
  with it: both of its probes are false in that state, so it reported
  `killSwitchBackendNone` and the row told the operator that engaging the
  break-glass "does not make formerly exempt clients authenticate" and that
  their requests "are decided by the remaining authentication rules and Stage 2
  policy". In fact every formerly exempt client is refused, so an operator
  following the row during an incident would have taken a full traffic outage
  the contract said could not happen — and the row named the wrong repair, a
  failed IdP profile, instead of the `--reset-password` break-glass that is the
  only one. A fourth backend state (`killSwitchBackendNoVerifier`) now reports
  the refusal and names the break-glass. Report-only: no enforcement behaviour
  changed, and the genuine no-backend row and its Stage-2 fall-through are
  pinned unchanged by a negative control.

  The new state is admin-roster posture, so its detail is admin-only on the
  viewer-readable contract (`/api/diagnostics`, `/api/health/explain`): the
  restore clamp that reaches it leaves the restored accounts signing in as
  viewers, who could otherwise read that their roster holds no administrator
  and what effective role the accounts carry. Below admin the row keeps its
  code, warn status, engaged layer and traffic impact (formerly exempt clients
  are challenged and refused) and carries the fixed redacted action, through
  the same precomputed-viewer-row pattern as `access_cidr_lists`; the other
  three backend states reach every role unchanged. `currentKillSwitchBackend`
  is reclassified on the roster wall from a probe to a roster input. The admin
  row's remediation also no longer says all proxy traffic stays refused once
  the switch clears: traffic that requires authentication does, until an
  administrator exists, while credential-free requests an Exempt rule or the
  Exempt default covers resume when the switch is cleared.

  The operator-contract roster wall lost coverage in the same window and is
  restored with it: `AuthEnabled` and `IsConfigured` both gained a
  `len(c.uiUsers)` term (`SEC-AUTHENABLED-1`, `SEC-SETUPANCHOR-1`) and so became
  roster reads, but neither was added to `rosterAccessorMethods`, leaving two
  unregistered paths from a contract row to roster state. Nothing leaks through
  them today — both answer a boolean and every reachable caller is already
  classified for other reads — but the wall exists to catch the row that has
  not been written yet. Both are now listed, which flags nothing in the current
  tree.
- **A compressed response can no longer allocate 64 MiB of heap from 160 KiB of
  traffic (CHAOS-106).** The transparent decompression that lets ClamAV/YARA/DPI
  signatures match actual content rather than compressed bytes had no bound
  related to anything an operator controls. The scan pipeline buffers at most
  `maxScanBufferBytes()` per response (default 5 MiB, the only per-response size
  knob an operator has), and `secscan.DecompressForScan` then expanded that
  prefix under a flat `MaxDecompressBytes` of 64 MiB — a constant unrelated to
  the window, so a 1 MiB window and a 64 MiB window produced the same expansion.
  Measured across 32 concurrent expansions, i.e. one inspected HTTP/2 connection
  at `h2MaxConcurrentStreams`: **160.6 KiB of gzip bought a 64.0 MiB expansion
  (408:1), and 5.0 MiB of traffic reached 2048.0 MiB held and 3642.3 MiB of peak
  heap.** `proxy_tunnel_h2.go` states the per-connection ceiling as
  `maxScanBufferBytes × h2MaxConcurrentStreams` (160 MiB at defaults) and sizes
  the stream cap at 32 by that arithmetic; with the expansion stage counted the
  real figure was 2 GiB, so the cap was chosen against a budget the pipeline did
  not honour. An in-line gateway that exhausts memory is a full loss of egress
  for everyone behind it, and the attacker needs only a client that can reach an
  origin it controls.

  The expansion is now bounded by `min(MaxDecompressBytes, max(64 ×
  compressedBytes, 1 MiB))`. Reaching the ratio half **refuses** the response
  (fail-closed, blocked like a scanner verdict with `source=decompress`);
  reaching the flat half keeps the previous truncate-and-scan behavior verbatim
  (including never reading past the ceiling, so a stream corrupt only after
  64 MiB still yields its decoded prefix), because content large enough to
  reach it transferred its bytes honestly.
  Refusal rather than truncation because a 400:1 ratio is what a padded archive
  hiding a payload produces, so the one shape that trips the bound is the shape
  where an uninspected tail matters most. The factor sits several times above
  legitimate web content (3–10:1 for HTML/JS/CSS, 10–20:1 for JSON, ~50:1 for
  the most repetitive real text) and several times below a bomb (400–1000:1);
  the 1 MiB floor exists because the ratio alone is unfair to small responses,
  where a few hundred bytes of framing legitimately expand far past 64x. Every
  pre-existing fallback is unchanged: an absent, unknown or malformed
  `Content-Encoding`, a truncated or corrupt stream and an empty expansion all
  still hand back the original bytes with no refusal, so a header typo never
  blocks traffic.

  The refusal is reported to the caller rather than silently downgraded to a
  compressed-byte scan — a bound the caller can ignore is a bypass the attacker
  selects by choosing the ratio — and all three call sites fail closed. The same
  measurement post-fix: 32/32 refused, 0 bytes held, **289.6 MiB peak (12.6x
  lower)**. New counter `culvert_scan_decompress_bombs_total`, with
  `stat_decompress_bombs` on the scan-status API (the proxy's own count in
  `-scan-svc-url` mode too, since the refusal happens before the sidecar is
  asked and the sidecar's figure is structurally 0), `decompress_bombs` in the
  support bundle, a tile on the Security panel and one rate-limited log line
  naming the class — the condition was previously invisible, since the existing
  `scan_inflight` gauge covers body *scans* and the expansion happens before
  `ScanBody` is called. The aggregate across concurrent responses and the
  absolute 64 MiB per-response ceiling remain open; see
  `roadmap/CHAOS-REVIEW-2026-10-30.md` §7.

- **A Control Plane restart during a cluster-CA rotation no longer locks every
  un-renewed node out of mTLS (CHAOS-104).** The dual-CA overlap that makes a
  rotation survivable was memory-only: `commitImport` demotes the outgoing CA
  into `secondaryCert`/`secondaryPEM`/`secondaryExp` and `AllCACertsPEM`
  publishes it into the Control Plane's mTLS client-CA pool, but `loadFromPEM`
  restores only `cert`/`key`/`certPEM`. A restart anywhere inside the overlap
  came back trusting only the new CA and refused every Data Plane node still
  presenting an old-CA certificate — exactly the set `cluster.json` records as
  pending renewal — with nothing logged and `/api/cluster/ca` still reporting
  normal rotation progress. Recovery was per-node re-enrollment by hand,
  because renewal itself rides the channel that had just been refused. Both
  entry points open that window and `RotateIfNeeded`'s is unattended.

  No new durable state was needed: the rotation's bookkeeping already persists
  (`StartCARotation`, carrying `OldFingerprint` and `OldExpires`) and so does
  the outgoing CA's PEM (`backupCAFiles` → `cluster-ca.crt.bak`, through
  `fileutil.AtomicWrite`); only the binding between them was lost. `InitOrLoad`
  now re-derives the secondary from those two records. Because the backup path
  is fully predictable, the durable fingerprint carries the decision: the file
  is admitted only when its SHA-256 matches the one the rotation recorded, it
  must pass the production CA validator, and what enters the pool is re-encoded
  from that single verified certificate rather than the file's bytes. A lapsed
  window is never reinstated and, with no rotation recorded, a stale `.bak` is
  ignored. Every refusal keeps the previous posture (new CA only) and now says
  what it could not restore and how many nodes that strands. `backupCAFiles`
  also reports a backup write that did not land, since that file is now
  load-bearing for recovery.

- **A panic in any of five background-worker rounds no longer terminates the
  gateway (CHAOS-105).** Go ends the process on an unrecovered panic in any
  goroutine and all five workers are `go`-detached, so one bad round was a
  total outage — proxy data plane included. Four of the five serve
  observability or housekeeping (the live-dashboard SSE broadcaster, the
  decryption-coverage trend sampler, the support retention janitor and the
  support upload worker), so a non-essential feature could kill the thing it
  reports on; the fifth is the debug-level watchdog, the active auto-stop for
  an elevated capture level. Each round now runs through CHAOS-24's
  `runGuarded` under its own crash-component id, so a fault costs one interval
  and is recorded in the same crash pipeline as a proxy or admin panic. The
  retention janitor's synchronous boot sweep is guarded too: unguarded, a panic
  there killed the process during startup.

- **install.sh no longer replaces an at-rest passphrase it could not read.** A
  root-owned `0600` `.env` re-run unprivileged made `setup_at_rest_encryption`
  treat the file as having no passphrase, so a host-env `CULVERT_CA_PASSPHRASE`
  (or a freshly generated log passphrase) overwrote the real one and orphaned
  the encrypted CA bundle. It now takes ownership first and, if the file is
  still unreadable, leaves it unchanged with a warning.
### Performance

- **The per-inner-request `SSL_INNER` trace line costs one allocation instead
  of six, and 24 bytes instead of 96, at every request-path length.** No
  runtime behavior changes and no log output changes — byte-identity is the
  acceptance condition, pinned by `TestSSLInnerLine_RenderIsByteIdentical`
  (every branch, each awkward value driven through every operand position) and
  `FuzzSSLInnerLine` against the frozen pre-change format string. On an
  inspecting gateway this is the highest-frequency log site in the product: the
  enclosing CONNECT is logged once and then carries every HTTP request on that
  connection, so where the policy decision line is paid per TUNNEL this one is
  paid per inner REQUEST, unconditionally, with no level gate. Both transports
  (the H1 keep-alive loop in `proxy_tunnel.go`, the H2 stream handler in
  `proxy_tunnel_h2.go`) held their own copy of one `logger.Printf` with six
  %-verbs; fmt pays for that in objects — the variadic `...any` slice, one heap
  box per string operand, and `strconv.Quote` behind `%q`.

  The line is now rendered by appends (reusing `appendQuotedForLog`) into a
  pooled carrier and handed to the logger as BYTES (`%s` on a `[]byte`), which
  is what keeps the win: `log.Logger.Printf` appends into its own reused buffer
  and never materializes the line, so bytes/op stays flat at 24 whatever the
  line's length. Measured (`BenchmarkSSLInnerLine`, go1.27.3, 4-core Xeon
  @2.80GHz, medians of n=5) by path length: 843→554 ns at 8 bytes, 984→509 at
  40, 1018→671 at 200, 1141→931 at 500, and 2082→1727 at the 2 KiB retention
  bound — 6 allocations to 1 throughout. H1/H2 parity is now structural (one
  emitter, `proxy_sslinner_line.go`) rather than two format strings kept in step
  by hand.

  Recorded because it was nearly shipped the other way: applying the
  `emitPolicyDecision` shape verbatim — appends into a stack scratch, handed to
  `logger.Output` as a `string` — is the fastest form on a tiny path and **1.32x
  SLOWER** than the code it replaces at a 500-byte path and 1.80x slower at the
  bound, because `string(b)` allocates and copies the whole line. Paths here are
  bounded at 2 KiB rather than the ~240 bytes a policy line tops out at, so that
  crossover is inside this line's live range. The rejected form stays in the
  benchmark as a third arm, and
  `TestBenchGate_SSLInnerLineLongPathIsNotSlower` gates the long-path arm on
  wall clock as a same-run ratio, so a future refactor that reintroduces a
  line-sized allocation fails CI instead of passing an allocations-only gate.

- **The category-group leg of the policy scan no longer allocates once per
  rule.** No runtime behavior changes. `catgroup.Store`'s membership probe took
  the display-cased category NAME and derived its `catSet` key with
  `strings.ToLower` on every call, and `categoryGroupMatchesHostScratch` calls
  it once per category-group rule inside the scan every proxied request walks.
  The key it derived is the destination host's resolved category — a value
  `hostCatScratch.fusion()` already resolves exactly once per scan — so a
  request-invariant cost was being multiplied by the rule count. It was an
  ALLOCATING cost on every real deployment rather than only in principle:
  `strings.ToLower` returns its input unchanged only for an all-lowercase
  string, and every category the product ships is display-cased ("Social
  Media", "Gambling", "HR & Recruiting", ...), so the no-allocation fast path
  never applied to an actual taxonomy. Only a CATEGORIZED destination reaches
  the probe at all; an uncategorized one is answered by the existing
  short-circuit, and that shape was already allocation-free.

  The key now comes from a lazy `hostCatScratch.fusionCatKey` memo beside the
  scratch's existing ones, and `catgroup` grows `MatchesCategoryKeyByID` /
  `MatchesCategoryKey` that accept it, plus `CategoryKey` as the single
  definition of the derivation — shared with `buildCatSet`, so a memoized key
  cannot drift from the keys the sets are built with. The two string-argument
  matchers remain as wrappers, so every other caller is untouched and the
  existing differential oracle in `categorygroup_uncategorized_test.go` now
  pins this hoist as well. Measured on the end-to-end `PolicyStore.Evaluate`
  (4-core Xeon @2.80GHz, go1.27.3, shipped taxonomy, ID-stamped rules as
  `stampObjectRefIDs` writes them, categorized destination): allocations go
  from one per rule to a CONSTANT one per request — 10 → 1 at 10 rules, 200 → 1
  at 200 — and 3 200 → 16 B/op at 200 rules. `benchstat` over the existing
  end-to-end arms (count=8, p=0.000) reports 2.83 µs → 1.15 µs (-59%) at 20
  rules, -54% on the by-name arms and -53% on the parallel arm, with the
  uncategorized arms unchanged. `TestBenchGate_PolicyEvalCategoryGroupAllocs`
  bounds the categorized scan at a constant across 1/10/50/200 rules — the
  contract `TestBenchGate_PolicyEvalAllocs` already held the plain-FQDN leg to,
  which could not see this leg because it scans FQDN rules — and a companion
  gate keeps the uncategorized shape at zero.

  The group-NAME lowering on the denormalized-name fallback leg is
  deliberately left in place and recorded rather than fixed here: it is a
  per-RULE value, so no per-request scratch can hoist it, and retiring it means
  precomputing a normalized group name on the rule at publish time the way
  `normFQDN` is precomputed — a different blast radius. It costs nothing on the
  ID leg production takes (1 alloc/op for a display-cased group name on the
  name leg, 0 for a lowercase one; `BenchmarkMatchesCategoryKey_NameLeg`).

- **The per-request policy decision snapshot is now measured on the rule shapes
  deployments actually run, and its allocation floor is gated.** No runtime
  behavior changes. `BenchmarkPerfQual_Evaluate` reported a matched request at
  1 alloc/op, and that figure was an artifact of its fixture: its rules are
  `PolicyRule` literals carrying only Priority/Name/DestFQDN/Action, so every
  optional pointer field is nil and the detaching copy behind `PolicyMatch`
  (`copyPolicyRuleForMatch`) takes none of its per-field branches. `PolicyStore.Add`
  fills `Enabled` on every rule created through the admin API, so the smallest
  real rule already costs 2 allocs/op per matched request, a rule that also sets
  the logging/ALPN switches costs 4, and a time-scoped rule costs 6 at 835 B/op.
  The Stage-1 auth resolver detaches through the same helper and shows the same
  per-field growth. `BenchmarkMatchSnapshot` / `BenchmarkAuthMatchSnapshot`
  (`policy_match_snapshot_bench_test.go`) measure each shape and
  `TestBenchGate_MatchSnapshotAllocs` bounds both allocs/op and B/op.

  Folding the three `*bool` cells into the snapshot allocation was implemented
  and REJECTED on the measurements, which the benchmark file records so the
  attempt is not repeated. It removes allocations exactly as predicted (Stage-2
  logging 4 → 1) and is still a loss: `enabled` went 518.7 → 543.1 ns/op (+4.7%)
  and 641 → 704 B/op. A detached `*bool` is a 1-byte pointer-free object served
  by Go's tiny allocator, so it is already nearly free, while an object over 512
  bytes that contains pointers carries an 8-byte malloc header that counts
  against its size class — putting `PolicyMatch` (632 B) and `PolicyRule` (568 B)
  exactly at the top of the 640- and 576-byte classes. The next byte added to
  either costs a full 64-byte class step on every matched request, which
  `TestBenchGate_MatchSnapshotSizeClassHeadroom` now records and enforces.

- **The SSL-inspect decryption-profile resolve no longer walks the whole
  profile store, and no longer scales with how many profiles an operator
  created.** `decryptprofile.Store` resolves a profile by its stable ID on two
  proxy paths, and both did it by ranging the entire name-keyed map comparing
  `p.ID`. `FailOpenScopeByID` still carried the original reasoning for that —
  "a small admin set, only on the SSL-inspect CONNECT path" — and it was true
  when written. It stopped being true when Inspect-as-HTTP/2 landed:
  `resolveH2StallTimeout` resolves the matched rule's profile **per HTTP/2
  stream** inside `h2InspectStream`, to read one `int`, and one inspected H2
  connection multiplexes many streams. The CONNECT path pays it three times
  over as well (`resolveStripALPN` once, `upstreamInspectTLSConfigForMatch`
  twice). It is the same lesson `handleRequest` records for CHAOS-69: a bound
  is a property of the POSITION as well as the value.

  The store now carries a stable-ID index, rebuilt whole from the name map
  under the write lock on every mutation rather than patched key by key — the
  rebuild is wholly derived, so it cannot drift the way an incremental update
  can when a later writer forgets a branch (`s.order` already carries a scar
  from exactly that bug class in `Rename`).

  Measured on an idle 4-core Xeon @2.10GHz with both arms timed in the same run
  against a verbatim copy of the replaced walk, medians of `-count=5`:
  `GetByID` 152→120 ns at 1 profile, 174→121 at 8, 354→120 at 32 and
  934→116 at 128; `FailOpenScopeByID` (the no-copy accessor, so the lookup
  undiluted) 51.8→26.2 ns at 1 and 741→24.7 ns at 128. The result is the
  SHAPE, not any one number: the cost is now flat in the profile count where
  it grew at ~5.5 ns per installed profile, and even one profile improves
  because ranging a Go map costs iterator setup a hashed lookup does not.

  Behavior is unchanged with one deliberate exception. `replaceContents`
  de-duplicates by name and not by ID, so a config import or CP→DP snapshot can
  install two differently-named profiles sharing an ID; the walk resolved such
  an ID to whichever one Go's randomized map iteration reached first, differing
  between calls in one process. The index resolves it to the first in insertion
  order — the tie-break `replaceContents` already applies to duplicate names.

  The index costs one extra pass per mutation: ~6-7% of the in-memory bulk
  rebuild (376 ns of 6.5 µs at 8 profiles, 58 µs of 825 µs at 1000), before the
  JSON marshal and fsync a real install then performs.

### Changed

- **Diagnostics now warns when the admin UI's TLS certificate is expiring,
  expired, or the uploaded pair is corrupt.** These were visible only on the
  Certificates panel; the one-page report read as healthy until browsers refused
  the GUI. New `ui_tls_cert_expiry` (30 days or less) and `ui_tls_cert_corrupt`
  WARN rows (additive, report-only, nothing for the self-signed fallback) carry
  only a day count. TLS serving is unchanged.
- **Diagnostics now warns when the cluster rate-limit broadcast is stale.** A
  Data Plane that stops receiving the Control Plane broadcast falls back to its
  local limit by design, but that was visible only in a log line, a metric and
  the Cluster page banner; the one-page report read as healthy. A new
  `cluster_ratelimit_freshness` WARN row (additive, report-only, no row unless
  cluster rate limiting is armed and stale) carries no node or address data.
  Rate limiting is unchanged.
- **Diagnostics now warns when an enabled alert webhook's latest delivery
  failed.** Failed deliveries were visible only in the Alert Webhooks delivery
  history; the one-page report read as healthy while security alerts stopped
  reaching a receiver. A new `alert_delivery` WARN row (additive, report-only,
  no row when every enabled webhook's latest attempt succeeded) carries a count
  only, never a webhook name, URL or error text. Dispatch, retry and signing are
  unchanged.

- **Diagnostics now warns when the MCP gateway was enabled but is not serving.**
  A gateway that failed to start, degraded or stopped was visible only on
  `/readyz`, `/metrics` and the alert; the one-page report read as healthy. A
  new `mcp_gateway` WARN row (additive, report-only, no row when MCP was never
  requested or is healthy) carries a fixed message and never the activation
  reason. MCP startup and readiness behavior are unchanged.

- **Diagnostics now warns when the upstream mTLS client certificate failed to
  load, has expired, or expires within 30 days.** That state was visible only in
  the OCSP panel API; the one-page report read as healthy while upstream servers
  requiring mutual TLS rejected the node. A new `upstream_mtls_client_cert` WARN
  row (additive, report-only, no row when unconfigured or healthy) carries no
  file path or error text. No certificate-loading behavior changes.

- **The on-demand backup audit action stays `backup.trigger`; `backup.create`
  is recorded as its alias (T-71).** A terminology review proposed renaming it
  to match the `<noun>.create` convention, but `backup.trigger` has shipped in
  every release since v1.0.254 and SIEM rules and saved audit searches match it
  verbatim, so it is kept as the stable identifier on every surface (audit trail,
  SIEM/syslog JSON, `/api/audit` JSON and CSV export, OpenAPI
  `x-culvert-audit-event`). Each backup still records exactly one entry, so no
  per-action count or alert double-counts. Deprecation note: `.trigger` is
  deprecated for **new** audit actions, which use `<noun>.create`;
  `backup.trigger` itself is grandfathered and will not be renamed. No action is
  needed by operators. Gate: `backup_audit_action_compat_test.go`; glossary:
  `docs/design/PRODUCT-TERMINOLOGY.md` ("Backup").

- **Diagnostics now warns when OCSP checking is enabled but does not cover
  inspected HTTPS origins.** The coverage gap (CHAOS-65 OCSP-8) was visible only
  on the OCSP panel and in a one-time log line; the one-page diagnostics report
  read as healthy. A new `ocsp_coverage` WARN row (additive, report-only, no row
  while OCSP is off) names the unchecked paths. No handshake behavior changes.

### Deprecated

- **Session-revocation refusal metrics renamed; the released names stay as
  deprecated aliases until v1.1.0 (T-70).** `culvert_session_revoke_refused_total`
  (unlabeled) and `culvert_session_revoke_rejected_total{reason}` shipped in
  v1.0.340 and used two near-synonyms for one plane with different scopes. The
  canonical names are now `culvert_session_revoke_unverifiable_total` (logout
  cookies this appliance could not verify) and
  `culvert_session_revoke_refusals_total{reason}` (every refused entry, same six
  reasons). Both released names keep emitting with the same name, labels and
  value from the same snapshot, so existing dashboards and alerts are
  unaffected. **They are removed in v1.1.0**; move queries to the new names
  before that upgrade. `culvert_session_revoke_refused_total` is never
  reassigned to another meaning. Gate: `session_revoke_metric_alias_test.go`.
  Runbook: `docs/operator/session-revocation-plane.md`.

### Security

- **The CHAOS-106 call-site gate let the first compliant caller in a file vouch
  for every later one.** The gate now discovers its inputs, and it requires each
  `decompressForScan` site to bind both results, name the refusal rather than
  `_`, and branch on that name — but it searched for the branch across the
  WHOLE FILE, and `bomb` is the name every conforming site in the tree already
  uses. So `proxy_tunnel.go`, `proxy_http.go` and `cdr_proxy.go` each already
  carry an `if bomb {`, and a SECOND site added to one of them that binds
  `bomb` and omits its own branch was classified conforming: the gate reported
  clean over a live scanner bypass, on the compressed bytes, with the origin
  choosing the expansion ratio. Those three files are exactly where the fourth
  response leg would land, and the identifier collision is not a coincidence —
  a copied-and-adapted call site inherits the house name for the value. The
  branch requirement is now scoped to the FUNCTION that holds the call, with
  every nested function literal given its own scope, so a refusal bound inside
  a closure cannot be excused by an `if` on the same name in the enclosing
  function; a call site in no function at all is a violation, because nothing
  there can fail closed. Kept permissive on the branch's shape and on where
  inside the function it sits, since only its ABSENCE reopens the bypass.
  Proved in both directions on one fixture holding a compliant site and a
  bypass that share the name: accepted by the gate as it stood
  (`sites=2 violations=[]`), refused with `file:line` by the gate as fixed, and
  the compliant neighbour is asserted NOT to be reported. Latent — no such
  caller exists, confirmed by the stricter gate over every non-test file in the
  package — and test-only: no production behavior moves. Review:
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-11-01.md`.
- **The one gate standing between a future response path and a CHAOS-106
  scanner bypass could not see a new file.** `DecompressForScan` returns
  `(nil, true)` when a declared `Content-Encoding` expands past the ratio
  allowance, and the bound is only a defense if EVERY caller fails closed on
  that second value — a caller that dropped it would scan the compressed bytes
  instead, with the origin choosing the ratio that silences ClamAV, YARA, the
  archive-magic check and the polyglot check at once. The compiler forces the
  value to be received but not consulted, so
  `TestCHAOS106_EveryDecompressCallSiteConsultsTheRefusal` was written as a
  source gate. It checked a hard-coded list of the three files that call the
  seam today, so the exact shape it bans — `scanData, _ := decompressForScan(…)`
  — passed it unseen in any NEW file, which is where the fourth response path
  (an H3 leg, a second CDR stage, a request-direction scan) would land. The
  wall now DISCOVERS its inputs: every non-test file in the package is parsed
  with `go/ast`, and each call of the seam must bind both results, name the
  refusal rather than `_`, and branch on that name. `chaos106RefusalFloor`
  asserts the three known call sites still exist, so a renamed seam that finds
  nothing fails instead of reporting a clean gate. Proved in both directions
  against a probe file carrying the banned shape: accepted by the wall as
  merged, refused with file:line by the wall as fixed. Latent — no such caller
  exists — and test-only: no production behavior moves. Two documentation
  defects from the same change are fixed with it; one is not cosmetic in kind,
  because `scanInspectBody`'s fail-closed outcome contract (the
  `scanBlocked` / `scanReadError` distinction whose conflation once turned an
  on-path origin reset into a cacheable empty 200 on the H2 path) had been
  detached from its function by the complexity extraction and was documenting
  `inspectMagicStage` instead. Review:
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-10-31.md`.
- **A scan verdict cached under one ClamAV signature set stayed authoritative
  for the whole `CacheTTL` after a set that detects the same content arrived
  (CHAOS-107).** The verdict cache is keyed on the SHA-256 of the content alone,
  so an entry carried no reference to the definitions that produced it. YARA
  rule changes already flushed it on every admin path — they arrive *through*
  Culvert — but ClamAV definitions are updated out-of-process by `freshclam`,
  several times a day, and nothing asked whether they had changed. So
  `freshclam` landing a signature did not re-arm the node for content it had
  already called clean: the same bytes kept being served from cache, to every
  user on the node, from any host, by exact hash, until the TTL lapsed
  (default 1 h, operator-configurable and unclamped). The node already read the
  signature counter every ten minutes and displayed it on the Security panel as
  current; the two facts were never compared, and no counter, log line or alert
  marked the window.

  The scanner now records the identity of the signature set its cached verdicts
  belong to (engine + database counter + database date) and flushes the cache
  when it observes a different one, driven by a background poller so detection
  does not depend on an operator having the dashboard open. Detection is within
  roughly one `VERSION` window of the update; the cost is one cold cache per
  signature update, the same trade the YARA path has always made. A scan
  already in flight when the cache is flushed (its ClamAV leg run under the
  old definitions, its YARA leg not yet finished) does not re-publish its
  verdict into the emptied cache: every flush advances a cache generation that
  each scan captures before its first engine runs, and the generation check
  and the cache write are one step under the cache lock. This applies to every
  flush, operator and YARA-rule ones included. The first identifiable
  observation (for example the first successful one after an opening
  `VERSION` failure) advances the generation even when the cache is empty, so a
  scan begun under definitions the node never identified cannot publish
  either; it counts as an invalidation only when it actually dropped cached
  verdicts. A **failed**
  `VERSION` query deliberately does not flush — it is a fault in the observer,
  not evidence the definitions moved, and flushing on it would let any daemon
  blip wipe the cache node-wide and send every subsequent body to the daemon
  that just failed to answer. New: `culvert_scan_sigdb_invalidations_total`,
  `stat_scan_sigdb_invalidations` in the security-scan status JSON (local mode),
  and `sigdb_generation` / `sigdb_invalidations` in the support bundle's scan
  section, beside the hash-cache gauges they make interpretable. It is a
  recovery counter: staying at zero while the reported signature counter
  advances is the alert condition.

- **A roster holding accounts but no present admin reopened the unauthenticated
  first-run bootstrap window (SEC-SETUPANCHOR-1).** `uiAuthMiddleware` grants
  RoleAdmin to every unauthenticated request while the first-run window is
  open, and `IsConfigured()` anchored that window on `c.user`, which
  `loadUIUsersFile` sets only from a record whose EFFECTIVE role is admin. A
  roster that plainly recorded a completed setup therefore left every term of
  the predicate false, and an anonymous `GET /api/auth/users` was granted
  RoleAdmin through the real `requireRole(RoleAdmin)` door — the whole admin
  control plane, including roster and policy writes, on a configured appliance.

  Two routes reach that state without touching the admin API, neither needing
  any prior authority. `loadedRosterRole`'s least-privilege clamp is the first:
  restoring a backup taken by a build that enrolls a role this one does not
  clamps the only admin to `RoleViewer`, so a control written to fail CLOSED
  against role-based privilege escalation was what handed the appliance to
  anonymous callers — the clamp did exactly its job, and the composition
  inverted the result. A legacy pre-RBAC roster is the second: its empty role is
  never equal to `RoleAdmin`, and such an account signs in as admin through the
  middleware's own compat branch, so those deployments served an anonymous admin
  plane on every boot. CHAOS-103's durable backstop did not help, because
  `rosterBytesConfigure` faithfully mirrored the clamp and so agreed with the
  in-memory predicate precisely where that predicate was wrong.

  Any ADMITTED roster account is now a setup anchor, independent of its role, on
  both the in-memory (`IsConfigured`) and durable (`rosterBytesConfigure`)
  sides. Setup created the roster; a roster with no usable admin is a LOCKOUT
  for the `--reset-password` break-glass to repair — which the
  `admin_roster_durability` diagnostics row already exists to name — never
  grounds to grant authority to callers who hold none. The new term only ever
  makes the predicate MORE true, so it can only CLOSE the window, and the
  first-run and rollback paths are untouched because both carry an empty roster:
  a quarantined corrupt roster (CHAOS-05) still loads none, and
  `SetAuthDurably`'s compensation restores "no accounts, empty legacy pair", so
  a genuine fresh install and a rolled-back setup both stay retryable. Pinned by
  `setup_anchor_roster_test.go`, whose anonymous cases drive real requests
  through `uiAuthMiddleware` and `requireRole` rather than asserting the
  predicate, and whose negative controls hold the five states that must keep the
  window open.

- **The same roster state silently turned SOCKS5 and HTTP proxy authentication
  off and let any SSE stream outlive its credential (SEC-AUTHENABLED-1).**
  `AuthEnabled()` had the `c.user`-only shape SEC-SETUPANCHOR-1 removed from
  `IsConfigured()`, so a roster whose only admin was clamped to `RoleViewer`, or
  a legacy roster with an empty role, answered false on a gateway that has
  accounts. `socks5Negotiate` then selected the SOCKS5 NO-AUTH method, and
  `sseAuthStillValid` returned true unconditionally, so a stream with no valid
  session or Basic credential kept receiving live telemetry. `AuthEnabled()` now
  takes SEC-SETUPANCHOR-1's role-independent term (any admitted roster account).
  `verifyAuthFrom`'s "no backend, authentication disabled" sentinel reads the
  same term from its snapshot, so it now refuses instead of accepting. Without
  that, requiring USERPASS would have accepted any credential, because the
  local data-plane credential is the admin pair alone.

  The HTTP proxy had the same gap through a different predicate.
  `resolveRequestAuth` armed Stage-1 only for a credential-capable or SSO
  backend (`hasCredentialCapableProvider()` reads `GetUser()`), and its
  no-backend inert guard fell through otherwise. Under the Default outcome,
  every request in that state left Stage-1 unauthenticated, with no credential
  or with any credential, and only Stage-2 policy decided it. A roster with
  accounts but no verifier now arms the gate and is not treated as "no
  backend". The Default outcome answers with the existing 407 challenge, which
  nothing can satisfy, so the HTTP proxy refuses too. Exempt outcomes are
  unchanged: an Exempt default, or a scoped Exempt rule, still admits a request
  that carries no credential. The extra probe is `cfg.AuthEnabled()` (one
  RLock, no allocation), evaluated only when there is no credential backend.

  **Operator impact:** in that state SOCKS5 and the HTTP proxy now refuse every
  client until an admin exists again (`--reset-password`). Before, they relayed
  without authentication. Two narrower consequences of arming the gate:
  - Under an Exempt default, a request that presents a credential is now
    answered 407, as it already is on any gateway with a backend. Before, it
    fell through.
  - With the Exempt kill switch engaged, the forced Default outcome now
    challenges instead of staying inert.

  A gateway with no accounts at all is unchanged: no-auth SOCKS5, the inert
  HTTP Stage-1, the empty-backend sentinel, and no SSE re-check. A normal admin
  roster is also unchanged. The informational `authEnabled` fields
  (`/api/stats`, `GET /api/security`, the support bundle, the cluster snapshot
  mirror) now report true in that state. Pinned by
  `auth_enabled_roster_test.go`, which drives the real SOCKS5 listener, the SSE
  re-check and `resolveRequestAuth` for both roster routes. Its negative
  controls are a fresh gateway, an admin roster with valid Basic, and an
  Exempt default or scoped Exempt rule.

- **CHAOS-102's own regression gate could be defeated by a one-line refactor
  that kept the arm and moved it below the bind (SEC-SOCKS5GATE-1).** The
  pre-posture gate is pinned at both ends by AST walls, but only the RELEASE end
  was pinned by statement ORDER (`releaseAt < loadAt` fails). The arm end was
  pinned by presence alone — `armSOCKS5PostureGate` anywhere in `initSOCKS5`'s
  callee set — and it had to be, because `callStatementIndexForTest` reports the
  index of the enclosing top-level statement and both the arm and `startSOCKS5`
  sit inside the same `if s.socks5PortVal > 0` block, so it returns the SAME
  index for the two and cannot order them. Inverting those two lines reopens an
  accept window in which a SOCKS5 client is admitted from any source IP,
  unrate-limited, uncapped and relayed to an arbitrary TCP destination, and all
  ten pre-existing CHAOS-102 tests passed on that inverted tree — measured, not
  reasoned. `TestCHAOS102_Wall_TheArmPrecedesTheBind` now compares `token.Pos`
  rather than statement indices and fails when the arm follows the bind; the
  arm-ABSENT shapes (the pre-fix boot order and the reorder remedy) are left to
  the callee-set wall that already owns them, so the two do not overlap. Its
  negative controls classify both synthetic `initSOCKS5` bodies and additionally
  assert the premise — that the index helper cannot separate the two calls — so
  the wall self-reports if a later refactor makes it redundant. Test-only: no
  production file changes and no runtime behavior moves. Review:
  `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-10-28.md`.
- **A second Culvert process on the same data directory was an unauthenticated
  admin control plane over the live gateway's configuration, and nothing
  detected it (CHAOS-103).** `uiAuthMiddleware` grants `RoleAdmin` with no
  credentials while `cfg.IsConfigured()` is false — the necessary first-run
  bootstrap window — and that predicate is per-process in-memory state read once
  at boot. A second process started against one `/data` before first-run setup
  therefore held the window open for its whole life: after the real gateway had
  persisted its admin account, the second process still reported
  `needsSetup:true`, answered admin APIs 200 with no credentials, accepted an
  unauthenticated `POST /api/policy` that persisted an `Allow` + `SSL Bypass`
  rule to the live `policy.json`, and accepted an unauthenticated `POST
  /api/setup/complete` that replaced the roster — all of which became the
  gateway's enforced state at its next ordinary restart, with the operator's own
  admin account gone. The bootstrap window is now decided by the DURABLE roster
  (`bootstrapWindowOpen`), re-read inside the setup critical section, at every
  gate that previously read the in-memory latch. A genuine fresh install, an
  in-memory-only roster and open (`unauth`) mode are unchanged.

- **Culvert now takes a single-writer lock on its persisted-state root and
  refuses to boot when a live process already holds it (CHAOS-103).** Two
  processes on one `/data` were two last-writer-wins racers over the roster,
  policy, admin settings, hit counters, cluster store and the config-version
  series — on boot (`saveHitCounters`) and on a graceful stop (the cluster and
  policy-learning flush hooks), so *stopping* an accidental second instance was
  itself a write of its stale world onto the live volume. Badger's own directory
  flock protected only the embedded stores, and `internal/storeguard`
  deliberately degrades on that signal rather than refusing, so nothing stopped
  the rest. A process-lifetime `flock` on `<dataDir>/.culvert-writer.lock` is now
  taken in startup beside the interrupted-restore refusal. Only a positively
  identified live holder refuses the boot; an unobservable lock state (a
  read-only or permission-denied volume, a filesystem without `flock`) degrades
  with a process-log notice, as CHAOS-05/07's posture requires. The kernel
  releases the lock when its holder dies, so SIGKILL, OOM and power loss leave
  no stale lock and nothing to clean up by hand. The guard creates the data root
  itself when it does not exist yet: it runs before the statement that otherwise
  creates it, so without that a first boot on a fresh install degraded and held
  nothing for the whole process lifetime while a second process could still take
  the lock. It stays ordered after the interrupted-restore refusal, which
  diagnoses a killed restore commit by that root being absent. `CULVERT_ALLOW_MULTIPLE_WRITERS=1`
  overrides the refusal for storage that reports lock state wrongly; it is loud,
  env-only, and not a supported deployment mode.

- **A Data Plane's revocation push reached the Control Plane's OWN session list
  unbounded, so one enrolled node could make the CP stop honouring every other
  node's logouts (SEC-REVMERGE-1).** CHAOS-68 gave the CP's `SyncRevocations`
  handler a second consumer of a peer's entries —
  `mergeAndPersistRevocations`, which writes them into the CP's own
  `sessionRevoked`, the list `Decode` enforces and `SaveRevocations` persists.
  `revocationAggregator.Update` already bounded the same slice at
  `maxRevocationsPerNode` (4096) for the fan-out slot and counted the
  overflow, but it did not RETURN the bounded set, and the new consumer was
  handed the raw `req.Entries`. The per-node cap therefore governed what the
  CP broadcast and not what it enforced and persisted. The RPC accepts 16 MiB
  and a minimal entry marshals to 33 bytes, so one request carried ~490k
  entries against the GLOBAL `MaxRevocationEntries` of 65536; past that cap
  `admitUntrustedLocked` refuses every further untrusted entry with
  `RevokeCapacity`, so a genuine logout performed on any other node was no
  longer honoured on the node that hosts the admin UI — the exact fail-open
  CHAOS-68 exists to close — and the junk persisted across restarts for up to
  the session lifetime. `Update` now returns the set it retained and the
  handler merges that, so ONE bound governs both consumers structurally and a
  future third consumer inherits it rather than having to re-apply the cap.
  Nothing else moves: the entries were already `Prov`-cleared, which the
  gossip merge ignores, and no revocation is removed from any list. Requires a
  compromised enrolled node (`verifyNode`'s mTLS check is unchanged and still
  precedes every side effect). Gate:
  `session_revocation_cp_merge_bound_test.go`, whose cap, fail-open, boundary
  and account-parity cases were each measured failing against the pre-fix
  handler. Review: `docs/engineering/SECURITY-REGRESSION-REVIEW-2026-10-27.md`.
- **SOCKS5 relayed connections from any source IP for the length of one boot
  statement, before the operator's persisted admission posture was installed
  (CHAOS-102).** `main` binds the optional SOCKS5 listener at `initSOCKS5` and
  restores the GUI-persisted posture on the next statement, via
  `LoadAdminSettings` → `applyAdminSecurity`. `startSOCKS5` returns with the
  accept loop already serving, and `handleSOCKS5` consults exactly the three
  globals `applyAdminSecurity` writes — the IP filter, the rate limiter and the
  per-IP connection cap. With no `-ip-filter-mode` and no YAML
  `ip_filter_mode`, which is the normal case once the allowlist was built in
  the GUI, `applyAdminSecurity` is their only writer, so inside that window an
  unconfigured IP filter admitted every address, there was no rate limit and no
  connection cap — and nothing distinguished a session the allowlist approved
  from one admitted because there was no allowlist yet.

  The window is the storage prefix `loadPersistentAdminState` runs before
  reaching `LoadAdminSettings` (a writability probe, config versioning, three
  store constructions, the alert store, hit counters and one fsynced atomic
  write): measured at ≈1 ms on a healthy volume, admitting ~7.6 SOCKS5
  sessions per millisecond from a single client. Because every item in that
  prefix is I/O on the persisted-state volume, the window widens exactly as
  that volume degrades.

  A SOCKS5 connection arriving before the posture is installed is now
  **refused** rather than relayed, recorded as `NOT_READY`, and counted. The
  listener binds where it always did and its health is reported at the same
  point in boot — the bind was deliberately not moved, because that would
  change startup ownership and when optional-listener failure becomes visible.
  Two new report-only series, emitted only on a node where SOCKS5 is
  configured: `culvert_socks5_posture_pending` (1 while the window is open)
  and `culvert_socks5_posture_refused_total`. One log line per boot names the
  gates that are missing; a boot that refused nothing logs nothing. **No
  operator action is needed and no setting changed.** `socks5_port: 0` (the
  default) is unaffected — with no listener there is nothing to refuse. Nodes
  with SOCKS5 enabled on a slow or contended persisted-state volume may see a
  small number of refused connections immediately after a restart, which
  clients retry; the counter records how many. Gates:
  `socks5_posture_gate_chaos_test.go`; review:
  `docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-10-27.md`.

- **The scan sidecar reported a truncated read as `clean: true`, so content past
  its own window was admitted with an affirmative clean verdict (CHAOS-101).**
  `scan_svc.go` `handleScan` read `io.LimitReader(body, maxBytes+1)` — the
  classic overflow probe — and then never compared `len(data)` against
  `maxBytes`, so it paid for the probe byte and discarded what it proved. The
  reply then carried the PREFIX's verdict as the whole object's, and
  `secscan.ScanResponse` has no truncation field to say otherwise.

  No code bug is needed to reach this, only configuration: each process derives
  `maxScanBufferBytes()` from its OWN `security.max_scan_mb`, and nothing
  reconciles the caller's window with the sidecar's — which is precisely the
  topology the handler's own doc comment recommends ("multiple proxy instances
  sharing one scanner"). A fleet of 20 MiB proxies in front of a sidecar left at
  the 5 MiB default had scanning silently off for every byte past 5 MiB, with no
  counter, no log line and no alert anywhere, and the caller's own overflow
  signal correctly did not fire because the body fit the CALLER's window. The
  in-process path has had a signal for this exact event since Finding 4.2
  (`logScanLimitExceeded`: counter, one log line, `scan_skipped` alert); the
  process-isolated deployment recommended as the *remedy* for the local path's
  failure modes was the one without it.

  `handleScan` now uses the probe byte and refuses with 413 rather than
  answering for a prefix. The probe byte is still scanned, so a signature that
  ends on it blocks exactly as before the fix rather than drawing a fail-open
  413. It also publishes `oversize_refused` and
  `scan_window_bytes` on `/health` — it is the only process that knows its
  window, and an operator needs it to compare against the caller's.

  **Ordering is the correctness argument.** Refusing on size FIRST — the obvious
  shape — turns a body whose malware sits inside the window into a 413, which
  the client classifies as a size limit and therefore forwards fail-open: the
  one case where the sidecar holds a real block verdict is the case the refusal
  would throw away, so the "safe" check would have admitted content the unfixed
  code blocked. The verdict therefore wins and truncation is not reported at all
  on a block, the same asymmetry `readScanPrefix` documents for the local path.
  A negative control pins it, and failed against the first draft of this fix.

  Client side, 413 is classified as the size limit it is and charges the LOCAL
  path's vocabulary — `statScanSkipped`, hence `culvert_scan_skipped_total`, and
  the `scan_skipped` alert with `Source: "size_limit"` — for the same reason
  `remoteScanRefused` reuses the timeout vocabulary: it is the same decision, so
  one phenomenon keeps one counter and one alert class whichever window clipped
  the object, and an operator already alerting on `scan_skipped` needs no second
  name. A load balancer in front of the sidecar enforcing its own smaller body
  limit returns 413 for the same reason, so the classification is right there
  too; every other status keeps its fault classification.

  Operators running a mismatched fleet will see NEW `scan_skipped` volume on
  upgrade. That volume is the defect becoming visible, not a regression; the
  remedy is named in the log line and measurable from `/health`. The posture for
  oversize bodies is the local path's, unchanged: fail-open, counted and
  alerted. Refusing the object outright is the safer answer and a real option,
  but it is a posture change for large downloads that no operator asked for, and
  is left to the owner as the open half of CHAOS-101.
- **The Basic-auth SSE re-check no longer counts as a login attempt
  (SEC-BASICAUTH-5, RISK-032).** A live dashboard stream re-checks its HTTP
  Basic credential about once a minute, through the same chokepoint as a real
  submission, so each re-check drew on the per-IP Basic failure budget and was
  recorded against the two-tier lockout. Streams still carrying a
  rotated-away password locked their administrator out of the new, correct
  password, and a legitimate stream on a shared egress reset a co-located
  attacker's failure count once per interval. `checkUIBasicAuth` is now the
  single `cfg.VerifyUIUser` call site behind `verifyUIBasicAuth` (submission,
  unchanged: atomic `Reserve`/`Refund` budget, lockout, per-attempt
  `auth.basic.fail` audit) and `revalidateUIBasicAuth` (re-check: every refusal
  still applies, so a rotated, deleted, TOTP-enrolled or locked credential still
  ends the stream, but nothing is reserved or recorded). Responses are
  unchanged: refused Basic requests get `401`, `/api/auth/status` answers
  `200 {"loggedIn":false}`, and only `POST /api/auth/login` returns `429`.
- **The admin public allowlist no longer pre-authorises `/api/auth/totp*`
  (SEC-PUBLICPATH-1, RISK-033).** The prefix matched no registered route, so
  the first TOTP enrol/disable handler would have been served without
  authentication. Removed (no behaviour change today), and every allowlist
  entry must now match a registered route
  (`TestPublicAllowlist_EveryEntryMatchesARegisteredRoute`).
- **New `culvert_login_limiter_entries` gauge** reports the live size of the
  admin credential lockout state, whose keys an unauthenticated caller chooses.
  New runbook `docs/operator/admin-api-credential-lockout.md`: clear a stuck
  lock with the admin-only `GET`/`POST /api/auth/lockouts` instead of a restart.

- **Cluster revocation sync no longer stops when the revocation list outgrows
  one message (AU-50, AU-71).** A Data Plane's `SyncRevocations` request
  carried its whole list, fleet entries included, inside the 16 MiB inbound
  limit; past it every sync failed and the node could neither publish nor learn
  a logout. Both legs are now byte-budgeted under their gRPC limits (15 MiB
  request, 127 MiB reply): the node's own logouts go first, then account
  revocations, then the rest rotate through later ticks. Nothing is removed
  from any revocation list. New counter
  `culvert_cluster_revocation_sync_deferred_total{leg="request"|"reply"}`.
- **The portal logout (`/auth/logout`) refuses cross-site requests and is
  rate-limited (AU-55, AU-54).** A request with `Sec-Fetch-Site: cross-site`
  no longer revokes or clears anything; it gets a same-origin confirmation page
  that POSTs back. A cookie-bearing logout now spends the same per-client
  budget as `/api/` mutations and answers `429` past it, without clearing the
  cookie. Own-site navigations and clients that send no `Sec-Fetch-Site` log
  out immediately, as before.

- **A Data Plane that synchronized during a revoked cookie's final second was
  told the session was not revoked, while the Control Plane went on rejecting
  it.** `revocationAggregator.MergedExcluding` is what a DP's
  `SyncRevocations` request is answered with, and both of its loops decided
  expiry with `time.Unix(e.Expiry, 0).Before(now)` — `now.After(exp)`
  transposed, which reads like a different question while being the same one.
  Every wire expiry is a whole second while `time.Now()` carries a sub-second
  remainder, so for the whole wall-clock second numbered `Expiry` the entry was
  omitted although `session.Decode` still accepted a cookie carrying that
  `Exp`.

  Nothing failed while this happened, which is what made it serious: the sync
  reported success, the CP's own copy stayed intact and kept rejecting the
  cookie, and the DP simply never heard about the revocation. A node restarting
  or reconnecting inside that second honoured a logged-out or deleted-account
  cookie with no error anywhere in the fleet.

  Both loops now call `session.RevocationLiveAt(now, e.Expiry)`, a new exported
  face of the single expiry oracle. It exists because the cluster surfaces live
  in package main and carry the int64 wire expiry, so they could not reach the
  unexported predicate at all — each was spelling the comparison itself. The
  `perNode` loop, which carried the same predicate before this change set, is
  fixed alongside the `cpLocal` loop this change set added: two dialects of one
  question inside one function is the defect, not a tidy-up. Strictly
  fail-closed, as with the earlier fixes — an entry can only be carried
  fractionally longer, never dropped sooner.

  Gates: `AU72_MergedExcludingRetainsTheFinalSecond` asserts both loops retain
  a final-second entry while still dropping a minute-old one, and
  `RevocationExpiry_ExportedFaceAgreesWithTheOracle` holds the exported face to
  a differential against the real `Decode` rather than against the predicate it
  wraps. Verified RED against the restored `exp.Before(now)` — the root gate
  fired on both assertions, so the `perNode` half was equally broken — and
  against a drifted exported face, which both gates caught.

- **Diagnostics reported "session revocation healthy … no drops" while a
  legitimate remote revocation had in fact been dropped (SEC-REVDIAG-1).**
  CHAOS-73 bounds what an untrusted origin — cluster gossip, or the on-disk
  revocations file — may insert into the revocation list, and charges a reason
  for each refusal. `checkSessionRevocation` summed two of the three:
  `RevokeOversize` and `RevokeCapacity`, but not `RevokeFarFuture`. A node that
  dropped only far-future entries took the `diagOK` branch and printed "no
  refusals, no drops" — on the one authenticated surface whose own contract is
  that a dropped entry "means a session an operator deliberately killed may
  still authenticate, here or on another node" (CWE-778; the underlying drop is
  CWE-613).

  `RevokeFarFuture` is the reason with a benign trigger, which is what made the
  omission matter. `admitUntrustedLocked` refuses a gossiped entry whose expiry
  exceeds `now + MaxSessionLifetime + revocationExpirySkew`; that is exactly 7
  days plus 1 hour, and `POST /api/session-timeout` admits `hours` up to 168 —
  so at the maximum *supported* session TTL the entire inter-node clock-skew
  budget is one hour. In a cluster at `session_timeout: 168h` with a peer whose
  clock runs more than an hour ahead, that peer's legitimate revocations are
  dropped on the receiving node, the revoked cookie keeps authenticating there
  for the remainder of its life, and Diagnostics affirmatively said revocation
  was healthy. The count is now summed, the row names the expiry bound among the
  causes, and the operator action names clock skew as the benign cause to check
  FIRST — this file's own rule that a refusal surface must not assert an attack.
  The bound itself is unchanged: widening `revocationExpirySkew` is a security
  behavior change and is recorded as an owner decision instead.
- **Peer-supplied Control Plane addresses reached the Data Plane's process log
  unsanitized (CWE-117).** `applyAddressesLocked` adopts the CP config
  snapshot's `cp_addresses` verbatim into the client's address list and states
  that both lists "are peer-supplied … so they are untrusted log values under
  the CWE-117 rule" — but four older sinks in the same file printed an address
  from that same list with a bare `%s`: both of `connect`'s lines and both of
  `failover`'s. `validateConfigSnapshot` count-caps `cp_addresses` at 100 and
  never validates an entry as `host:port`, so a newline inside one forged
  records in the DP's process log and in every downstream syslog/OTLP consumer.
  All four now use `sanitizeLog` with `%q`, and the failover line sanitizes the
  wrapped error too, since it carries the same address. Pinned by a source gate
  so a fifth sink cannot reintroduce it. A hostile Control Plane already
  dictates the Data Plane's policy, so the marginal impact is log integrity —
  but the convention is the convention, and the inconsistency sat inside one
  file.
- **A sixth log sink retained the decrypted inner request path, unbounded, after
  CHAOS-92 bounded the other five (CHAOS-92e).** The CHAOS-92 sweep enumerated
  three retaining sink families and clamped each at a chokepoint, with a source
  gate to keep future sinks bounded. The gate matches call sites carrying both
  `sanitizeLog(` and `URL.Path` — so it never examined
  `fileblock.LogBlock`, which sanitizes in the callee (`obs.Sanitize`, the
  independent internal twin, ADR-0003) and writes the client-chosen path into the
  50 MB/one-archive rotating process log as `FILE_BLOCKED (tunnel %s)`. Six
  `emitFileBlock` call sites reach it, four of them passing `req.URL.Path`
  straight from the decrypted inner request.

  It is worse per request than the five that were fixed: those are fed by a path
  net/http caps at `MaxHeaderBytes + 4096`, while this one is fed by
  `http.ReadRequest` on the decrypted stream — `readRequestLimit(b,
  math.MaxInt64)` over a `textproto.ReadLine()` with no limit — so the inner
  request line is unbounded on the wire. Measured through the emitter: a 1 MiB
  path wrote 1 048 646 log bytes, and a 1 MiB path of `0xFF` wrote 4 194 375,
  because `obs.Sanitize` folds control bytes but `0xFF` is not one and `%q`
  renders each as the 4-character `\xff`. Every write succeeds, so the logsink
  backpressure counter and every storage-health surface stay green while the
  retained record rotates away (CWE-778, OWASP A09:2021). Reachability is the one
  CHAOS-69 named for the inner path — an allowed destination with SSL inspection
  enabled — not CHAOS-92's stock-install reachability.

  `emitFileBlock` now clamps with the sweep's own `boundRetainedPath`, inside the
  `fileblock.LogBlock` argument so the sanitiser's scan and its copy are bounded
  too. It is package main's only route into `LogBlock`, so one edit bounds all
  six call sites, and a source gate now fails on a direct
  `fileblock.LogBlock`/`BlockConn` call from package main. **Enforcement and the
  client-visible response are untouched**: every matcher ran on the whole value
  at the call site before the emitter, and the 403 body derives from the
  extension and source only — pinned by a control that asserts the emitted bytes
  are identical at 16 B and 1 MiB. Recorded with its measurements in
  `roadmap/CHAOS-ENGINEERING-REVIEW.md` §53.11.
- **The `file_profile_resolution` diagnostics row went blind to the very rules
  SEC-POLICYACTION-1 taught the request path to honour.** That change made
  `applyPolicyDecision` (`proxy.go`) dispatch on `canonicalPolicyAction`, which
  folds ASCII case and resolves an EMPTY action to Allow — so a rule persisted as
  `"allow"`, `"ALLOW"` or with no action at all (the shape an operator-managed
  `policy_file` or a replayed CP snapshot produces) now reaches the `ActionAllow`
  branch and really does have `FileProfileBlocked` evaluated against it.

  `fileProfileEnforced` (`file_profile_health.go`) still compared the RAW action,
  so it answered "not enforced" for exactly those rules. With a dangling
  `FileProfileID`, every file-bearing transaction such a rule matched was blocked
  fail-closed — correctly — while the row reported `ok`. That row exists for one
  purpose: to tell an administrator whose users report "downloads are blocked"
  why, instead of sending them to SSH and `grep`. Its own stated contract is
  "ever evaluated by `FileProfileBlocked` on the request path", so it has to read
  the action the way the request path does, and it now does. Enforcement is
  untouched — the predicate feeds only the diagnostics row — and the negative
  control is pinned too: an action this build cannot dispatch at all is blocked
  outright by the fail-closed branch, so its profile is never evaluated and the
  predicate still says so.
- **An unauthenticated request chose how many bytes Culvert retained, on a stock
  install (CHAOS-92).** `r.URL.Path` was the last unbounded client-chosen string
  on the data path. Its two siblings were already closed and neither reaches it:
  `request_tracing_bounds.go` (SEC-REQID-1) bounds the tracing headers and
  `proxy_host_bounds.go` (CHAOS-69) bounds the destination authority, whose own
  "deliberately NOT done" note named the path as its own finding. The path was
  copied, unbounded, into three retaining sinks — the process log (5 sites), a
  **buffered HTML response body** (5 sites, through `serveBlockPage`) and the
  request-log `URI` field (4 sites, through `policyLogURI`). Measured through the
  real `handleRequest`, with no authentication, no operator opt-in and no
  configuration (`.exe` is in the shipped `fileblock.DefaultBlockedExts`): a
  1 048 581-byte path wrote **1 048 636 bytes** to the process log and served a
  **5 245 731-byte** block page when filled with `'`, because `html/template`
  escapes it to the 5-byte `&#39;` — so the amplification factor was the
  client's to choose. Wire-verified rather than only via `httptest`: that target
  arrives as `r.URL.Path` byte for byte through a real `net/http` server, since
  the proxy listener sets no `MaxHeaderBytes` and net/http's 1 MiB default
  governs the request line. The process log is a 50 MB `fileutil.RotatingFile`
  keeping exactly one archive, and every write **succeeded**, so the logsink
  backpressure counter, `storageDegraded()` and `storage_write_failed` all
  reported healthy while the whole retained forensic record rotated away in
  seconds (CWE-778, OWASP A09:2021). The bound is on **retention, not
  admission**: a long path can be legitimate, unlike an authority RFC 1035 caps,
  so refusing the request would be an egress outage — but a truncated path is
  still a usable log value. Every matcher continues to decide on the **complete**
  path; clamping what a matcher sees would be fail-open, because truncating the
  end removes the extension a file-block rule matches. `serveBlockPage` and
  `policyLogURI` clamp at the chokepoint so one edit bounds every present and
  future sink, the five log sites clamp inside the `sanitizeLog` argument so the
  scan and its copy are bounded too, the cut backs off to a UTF-8 boundary, and
  the retained value carries an explicit marker naming the original length. New
  counter `culvert_retained_path_truncated_total`. Thirteen gates, seven of them
  verified to fail against the pre-fix tree with the measured numbers and two of
  them source gates, so a new sink reintroduces the defect loudly. Full
  write-up: `roadmap/CHAOS-ENGINEERING-REVIEW.md` §53, which also records the
  CDR-sidecar filename sink and a >8 KiB refusal tier as open owner decisions.

- **An inspected tunnel's inner-host pin accepted an authority `net/http` will
  not send, so the upstream received no authority at all.** A CONNECT tunnel is
  authorized once, against the CONNECT authority, and `innerHostPinnedToTunnel`
  (`inspect_host_pin.go`) exists so an inner request cannot name a different
  destination on that already-authorized tunnel. Its own documentation refuses
  an EMPTY inner host for a specific reason: `Request.Write` serializes that as
  a literal `Host: `, and a shared front end answers an authority-less
  HTTP/1.1 request from its default or fallback vhost — a destination policy
  never evaluated, with the log row, scan verdicts and CDR decisions all still
  naming the CONNECT host.

  That refusal was reachable **through** the comparison. `hostutil.StripHostPort`
  ends in `net.SplitHostPort`, which splits on the last colon and never
  validates the port, so `Host: allowed.example.com:0/x` reduced to the
  authorized host and PINNED — while `Request.write` applied
  `httpguts.ValidHostHeader` to the same value, found the `/`, and (with
  `usingProxy=false`) zeroed the authority entirely. Measured on go1.27.3:
  `allowed.example.com:0/x`, `allowed.example.com:443?x` and
  `allowed.example.com:@blocked.example.com` all pinned and all put `Host: ` on
  the wire. This is the same defect class #1632's own review fixed for square
  brackets ("the pin compares a REPAIRED value while the origin receives an
  UNREPAIRED one"); two further repairs did the same thing and were not covered.

  The second was IDNA case. `NormalizeHostStrict` lowercases before
  `idna.ToASCII` while `httpguts.PunycodeHostPort` does not, and punycode
  carries case in its payload — so against tunnel `xn--bcher-kva.example.com`,
  an inner `BÜCHER.example.com` pinned while the wire carried
  `xn--BCHER-2pa.example.com`: a different label, not a case variant
  (`bcher-2pa` != `bcher-kva`), i.e. a name policy never evaluated. The comment
  asserting a U-label inner host was safe is corrected rather than left to
  invite a maintainer back toward the hole.

  Both are closed by one rule instead of a list of refused spellings:
  `innerAuthorityAsSent` canonicalizes through the SAME helpers `net/http` and
  the HTTP/2 header encoder use and refuses anything they would not forward
  verbatim, so the pin cannot drift from the wire because it now reads the
  wire's own definition. Nothing a conforming client sends is newly refused —
  every pre-existing accepted spelling (trailing root dot, lowercase U-label,
  `host:443`, bracketed IPv6, IP-literal tunnel) still pins, and the two shapes
  that look divergent but are the same destination (an ASCII-case A-label
  variant, an empty port) are now pinned explicitly by the table.
  `TestInnerHostPin_WireAgreesWithWhatWasPinned` is the differential oracle and
  the reason this is not a spelling list: for every inner authority the pin
  accepts, it drives the real `ReadRequest` → `Request.Write` path and asserts
  the serialized `Host` still canonicalizes to the tunnel host, with a
  non-vacuity guard. `go.mod` is unchanged (`golang.org/x/net` was already a
  direct dependency).

- **The new access-list Diagnostics row served the admin-only UI allowlist
  posture to a viewer.** `checkAccessCIDRLists` joined the operator contract,
  which `/api/diagnostics` and `/api/health/explain` serve at RoleViewer, but
  was not classified in `redactContractForRole` — so a viewer or operator read
  the rejected entry verbatim (the message embeds
  `fmt.Errorf("invalid IP/CIDR: %s", c)` over the configured value) together
  with whether the allowlist IN FORCE is empty, spelled out as "the admin UI
  accepts every client IP", or else its entry count. `GET /api/ui-allow-ips`
  requires RoleAdmin in both methods and nothing else reads that list, so the
  row answered "is admin-UI IP restriction in force on this node?" — the
  question asked before trying a stolen credential from off-network — to the
  lowest authenticated role.

  `accessCIDRListsRows` now renders the row twice from ONE read of the
  rejection state (the `rosterViewerRow` discipline, so the two renderings
  cannot straddle a settings save and disagree), and `redactContractForRole`
  swaps in the non-admin rendering. The status stays `warn` below admin — a
  non-admin must still see that a network list is misconfigured and escalate —
  and an `ok` row is returned identical to both roles. The **trusted-proxy**
  clause is deliberately carried through unredacted: `GET /api/settings/network`
  already returns `trusted_proxy_cidrs` at RoleViewer, so withholding it would
  cost an operator remediation detail without concealing anything. Both
  directions are pinned, including an over-redaction control and a positive
  control that the admin keeps the full evidence.

- **`scripts/install.sh` had two disagreeing answers to "is this secret already
  set?", and the looser one guarded the cluster session key.**
  `secret_already_set` knows what docker compose resolves — `VAR=`, `VAR=""`,
  `VAR=''`, `VAR=` with an inline comment and a CRLF-only value are all EMPTY —
  while `persist_host_env_session_secret` kept its own `^VAR=.+`, which matches
  every one of those shapes. Measured against both revisions of the real
  function: for all four empty shapes the installer reported "already
  configured" and declined to persist the operator's `CULVERT_SESSION_SECRET`,
  so compose interpolated `""` and every node fell back to its own random
  per-process signing key instead of the shared cluster key — admin sessions
  silently stop validating across nodes, which is exactly the failure that
  function's header comment exists to prevent. (The fallback key is freshly
  random, so this is a cluster-availability failure, not a weak-key one.)

  Both callers now delegate to one predicate, `env_file_value_set`, reporting
  0 = set, 1 = absent or empty, 2 = could not read. That third code is
  load-bearing and preserved: the session-secret path must tell "no entry, safe
  to add" from "could not look", because confusing them overwrites a signing
  key it was unable to read. An empty entry is overwritten; a non-empty one is
  still never touched.

### Fixed

- A SIEM outage could become permanently unpageable if a delivery landed at the
  wrong instant. A queue-full drop is charged on the request goroutine that
  suffered it, and the goroutine that begins an outage records the failure and
  then publishes the outage's start time. Descheduled between the two, it
  resumed after a delivery had ended its outage and a later drop had correctly
  dated a new one — and overwrote that good start with its own, now
  pre-delivery, timestamp. The health plane refuses a start that predates the
  last delivery, so the node then reported an unresolved outage with no start
  time: the five-minute degradation window could never elapse, and on a node
  that went quiet nothing ever re-dated it, so `syslog_feed_down` never fired
  for that outage. The start is now published only while no delivery has
  intervened, keyed on the delivery itself rather than on a timestamp
  comparison so it holds if the wall clock steps backwards.

- **The alert webhook retry queue lost its unattempted entries on an ordinary
  restart, and lost them silently (CHAOS-93 RT-1).** A retry pass moved every due
  entry out of the queue, persisted the truncated queue, and only then delivered
  them one at a time at up to 5s each — so for the length of that pass the
  not-yet-attempted alerts existed only in memory, absent from both the queue and
  the file. A `SIGTERM` on a config reload, the lifecycle context cancelled at
  shutdown while the pass ran on, an OOM or a node reboot therefore discarded all
  of them, and neither `retryExhaustedTotal` nor `retryDroppedTotal` nor the
  delivery history nor the log recorded it: the queue depth simply dropped, which
  reads as *drained* rather than *discarded*. Against a blackholing webhook the
  window was the whole pass — up to 500 × 5s ≈ 42 minutes — and the loss up to
  499 alerts, security events among them. An entry now stays in the durable queue
  across its own attempt and leaves only once that attempt has resolved; a crash
  mid-attempt leaves it queued, retried after a 60s lease with its attempt count
  intact, because an attempt that did not complete is not charged.
  A delivery interrupted by shutdown is not charged as an attempt: a cancelled
  POST returns the same failure a badly-answering webhook does, so without that
  distinction a shutdown during an entry's last attempt removed the alert and
  counted it "exhausted after 3 attempts" though the webhook was never reached.
- **A retry pass could not be interrupted or bounded (CHAOS-93 RT-2).** The pass
  took no context and each delivery built its own from `context.Background()`, so
  the loop only checked for shutdown *between* passes and a full queue against a
  blackholing webhook occupied it for ~42 minutes. The pass is now cancellable
  and bounded; the bound caps a pass's length, not recovery, since the next tick
  resumes from the durable queue. Delivery throughput is unchanged.
- **Every webhook re-delivery was recorded as attempt 1 (CHAOS-93 RT-5).** The
  retry pass delivered through the first-attempt entry point, so the delivery
  history the admin surface renders could not distinguish a third attempt from a
  first. It now records the entry's real attempt number.
- **A release dispatch's Apply retries ran back to back with no delay
  (CHAOS-93 RT-3).** The three attempts existed for one fault — a maintenance
  agent that is briefly unreachable, nearly always because it is restarting — and
  that fault refuses the connection in microseconds, so the whole retry budget
  burned in well under a millisecond and the dispatch terminated
  `FAILED_NEEDS_ATTN`, needing a manual re-dispatch, for an agent that was
  serving again a second later. The attempts are now spaced by bounded
  exponential backoff (2s then 4s), interruptible so a shutdown does not sit out
  the backoff of a doomed dispatch, and a cancellation is reported as such rather
  than as an agent fault.
- **The threat-feed and category-feed rounds ignored the scheduler's shutdown
  context (CHAOS-93 RT-4).** Both declared a context-taking round function and
  dropped the parameter, fetching on `context.Background()` instead, so a stalled
  feed origin could not be interrupted by `SIGTERM` and the round ran on for up
  to its 60s HTTP timeout past the point where the process was told to stop. The
  UT1 category round then went on to issue a 50+ MB bulk write into a store that
  shutdown was closing; it now checks for cancellation immediately before that
  write, is charged as a failed round so the health plane sees it, and leaves the
  last-good category data untouched. The admin "sync now" action deliberately
  still runs to completion rather than being bound to the request.
- **`README.md` documented the opposite of CDR's fail-closed guarantee.** The
  `-cdr-fail-mode` row still said that when no Sluice instance is available at
  all "CDR is skipped and the file passes through in either mode" — the exact
  behaviour the CDR unavailable fail-mode fix replaced, and which
  `docs/OPERATIONS.md` §6 and `config.example.yaml` were updated for while the
  README was not. An operator reading it concludes `fail_mode: closed` does not
  cover a Sluice outage, the one case the setting exists for. The row now states
  that the configured mode applies when no instance can be called, that `open`
  passes the file through unsanitized and that `closed` refuses it with block
  reason `cdr_unavailable`, counted in `culvert_cdr_fail_closed_total`.
  `TestREADMEDocumentsCDRUnavailableFailMode` asserts the row against the code's
  own `cdrUnavailableBlockReason` constant, with negative controls for the
  retired claim and a positive control that the fail-open half is still
  documented.

- **A deleted account's revocation was erased from disk and from every peer
  during the final second its cookies were still honoured.**
  `ExportRevocations` walks two maps, and SEC-REVEXP-1's shared expiry oracle
  reached only the first. The username-keyed loop eleven lines below it kept a
  raw `now.After(exp)`, under a comment explaining why the token loop above
  needed the oracle. Every user expiry is a whole second
  (`MergeRevocations` stores `time.Unix(e.Expiry, 0)`) while `time.Now()`
  carries a sub-second remainder, so for the whole wall-clock second numbered
  `Exp` that test was already true while `Decode` still accepted cookies
  carrying it.

  This loop is not an observability read — it is the body of the export behind
  `SaveRevocations`, the DP→CP sync push, the Control Plane aggregator and the
  HA bundle sent to the standby. So during that second the account revocation
  was deleted from memory, from the revocations file and from every node, while
  the deleted account's sessions authenticated. The record was destroyed rather
  than ignored, which is why no later sweep could repair it.

  The coverage hole was exact: `ExportDropsOnlyWhatDecodeRejects` drives
  `rl.Revoke`, which only ever writes the token map, and
  `UserRevocationHonoursTheSameOracle` asserts `IsUserRevoked` — the read path,
  not the export. Both loops now share one eviction test, and it is `Decode`'s
  acceptance test. Strictly fail-closed, in the same direction as the original
  fix: an entry can only be retained fractionally longer, never dropped
  sooner, and retention stays capped by the TTL that set the expiry.

  Gate: `RevocationExpiry_UserExportDropsOnlyWhatDecodeRejects`, keyed on the
  `User` field because that is what makes an entry an account revocation on the
  wire. Verified RED against the restored `now.After(exp)`, and the two
  pre-existing gates verified GREEN against that same mutation — which is what
  establishes the hole was real rather than the new gate a duplicate.

- **Two merge-gate workflows reached their actions through MUTABLE tags, and a
  repository-wide gate now refuses that.** `.github/workflows/pr-api-governance.yml`
  (designed to be a REQUIRED branch-protection check) and
  `.github/workflows/api-contract.yml` referenced `actions/checkout@v7.0.1`,
  `actions/setup-go@v7.0.0` and `actions/cache@v6` by tag while every one of the
  hundred-plus other `uses:` refs under `.github/` is pinned to a 40-character
  commit SHA with a `# vX.Y.Z` comment. A tag is a pointer its owner can move, so
  the commit that actually ran inside those jobs was not the commit anyone
  reviewed — and because those jobs *are* the gate, a moved tag could make a
  blocking check report green without having gated anything. That is the same
  failure shape `codeql_action_pin_test.go` exists for, where a mis-pinned SAST
  action produced a job that looked like it ran and executed zero queries.

  The convention was enforced per file, so these two drifted and kept drifting:
  the dependency sweep that rewrote `actions/setup-go@v7` to `@v7.0.0` touched
  those exact lines and left them mutable, because nothing failed. All six refs
  are now SHA-pinned to the revisions already in use elsewhere in the tree, and
  `workflow_action_pin_test.go` enforces the rule across every workflow and
  composite action under `.github/` — so a new file, or a bump that rewrites a
  ref, cannot reintroduce a mutable one silently.

  The gate enumerates refs by **parsing the YAML**, not by scanning for
  `^uses:`, because the line-based first revision had a hole of exactly the kind
  it exists to catch: YAML also accepts `uses : x@v7`, `"uses": x@v7`,
  `'uses': x@v7` and the flow mapping `- {uses: x@v7}`, all four of which
  GitHub Actions honours and none of which that regex matched — while the
  hundred-odd refs it did match kept its "scanned nothing" guard satisfied. A
  mutable tag in any of those spellings would have run with the gate green.
  `TestWorkflowActionRefEnumerationSeesEveryUsesKey` pins all four plus the
  job-level reusable-workflow form, so a future simplification back to a regex
  fails instead of silently un-seeing refs. A SHA pin's comment must also now
  *name* the revision (`# v1.2.3`, or `# branch @ YYYY-MM-DD` as `ci.yml` pins
  an action with no releases); the first revision accepted any `#`, so `# TODO`
  passed a check whose own message promised it named a release.

  Two further holes in the same gate, both measured: a repeated pin was checked
  against the FIRST occurrence's line, so in a file with fourteen
  `actions/checkout` steps — or the two `actions/setup-go` steps in
  `pr-api-governance.yml` — a later pin with no comment inherited an earlier
  one's `# v7.0.1` and passed; one ref is now emitted per matching source line.
  And a `docker://` container action was skipped entirely, on the incorrect
  grounds that registry digest rules covered it (they govern the release
  catalog's images, not a workflow's `uses`), so `docker://alpine:latest` would
  have satisfied every applicable check; it now needs an `@sha256:` digest, with
  `TestWorkflowDockerDigestRuleBites` proving the rule on fixtures because
  nothing in `.github/` uses the scheme yet.

  `slsa-framework/slsa-github-generator` is a recorded exception with its reason:
  the generator verifies its own provenance against the invoking tag and refuses
  to run from a SHA, so pinning it would disable release provenance rather than
  harden it. The exception is still constrained to an exact
  `vMAJOR.MINOR.PATCH` release, never a moving major alias, and the test fails if
  an exception stops being used — the allowlist is exact, not a dumping ground.
  No runtime, policy or proxy behaviour changes; this is CI trust only.

  The three `actions/checkout` steps in those two workflows also set
  `persist-credentials: false` (CWE-522, CodeRabbit on this PR): each job runs
  PR-authored code, which could otherwise read the run's `GITHUB_TOKEN` from
  `.git/config`. Nothing in them needs the credential — the base-ref
  `git fetch` reads a public repository.

### Changed

- **The pinned Go toolchain moves from go1.26.10 to go1.27.3.** The `go.mod`
  `toolchain` line, both production Docker builder stages and the maint-agent E2E
  builder move together, so CI, release binaries and images keep using one
  compiler (`toolchain_consistency_test.go`). The images are pinned to the
  multi-arch index `golang:1.27.3-alpine@sha256:b8c9b82a…`. The module minimum
  (`go 1.26.6`) is unchanged. The two prerequisites from roadmap/CI-REDESIGN.md §20
  landed first: golangci-lint v2.15.0 (#1683) and graceful GOAWAY for inspected
  HTTP/2 tunnels on the Go 1.27 x/net server (#1684). 1.27.3 rather than 1.27.2,
  because 1.27.2 is still affected by GO-2026-6809. The CI gates keep the gosec
  v2.29.0 rules, but now build them from a `tools/gosec` module that raises only
  `golang.org/x/tools` to v0.52.0. The released v2.29.0 cannot load Go 1.27
  export data, and v2.30.0 regressed package loading.

### Fixed

- `culvert_syslog_drops_total` could count one lost event twice, then go
  backwards, when forwarding was disabled while a scrape was in flight. The
  snapshot captured the serving collector and the process-lifetime totals under
  one lock, released it, and only then read that collector's own counters. A
  disable landing in between retires and seals the captured collector, so a
  request still holding it charges its loss to both the collector's counters and
  the process-lifetime late-drop total — and the snapshot added each of them.
  One lost event was reported as `2`, which the next scrape reversed to `1`, so
  `rate()` on the series that measures compliance loss saw a counter reset. The
  collector's counters are now read under the same lock as the totals beside
  them — the lock every retirement holds — so a snapshot's terms all describe
  one instant.

- **The backup archive was published world-readable, and a restore accepted an
  archive that was never encrypted (CHAOS-82).** Four defects on the two paths
  that decide who can read a backup and what a restore will install, all
  recorded with file and line by the CHAOS-74 sweep and unfixed until now.

  `writeBackupTarball` used `os.Create` — 0666 before umask, so **0644** as
  measured — with no `Chmod` anywhere in the file, while the archive aggregates
  files that are individually 0600: `cluster-ca.key` (the fleet's MITM-capable
  CA key), `ui_users.json` (password hashes, TOTP secrets) and
  `idp_profiles.json` (OIDC client secrets, LDAP bind credentials). Any local
  account or co-mounted container with read access to `/backup` obtained all of
  it. The same writer published through a fixed, symlink-following
  `<out>.tmp`: with the pre-fix writer restored, a symlink planted at that path
  **received the entire archive** (687 bytes onto a canary outside the output
  directory) and `runBackup` returned success — an exfiltration primitive for
  the CA key available to anyone who can create one directory entry in
  `/backup`. `os.Create` also truncates, so a stale file there was destroyed,
  and two concurrent backups to one `outPath` shared an inode and interleaved
  into a corrupt archive reported as success. Publication now goes through
  `os.CreateTemp` (`O_EXCL` on an unpredictable name) plus an explicit `Chmod`
  to 0600, which is what makes the mode independent of the process umask;
  streaming is preserved.

  On the restore side, `loadAndMaybeDecrypt` chose the envelope by magic-byte
  sniff and consulted the passphrase **only** in the encrypted branch, so a
  plaintext blob returned before the passphrase was ever examined. Anyone who
  could write into `/backup` substituted a hand-built unencrypted tarball
  carrying their own `ui_users.json`; the manifest is self-referential, so every
  content check still passed and the restore installed an attacker-authored
  admin roster. A plaintext archive is now refused when a passphrase is
  configured, symmetric with the KDF-iteration downgrade `backupcrypt` already
  refuses at the header level. The legitimate plaintext restore — no passphrase
  supplied, which is what the maintenance agent already does for an unencrypted
  archive — is unaffected, and is pinned by a negative control.

  Finally, `parseEncHeader` enforced an iteration floor and no ceiling, and
  `DecryptBlob` fed the archive-declared count straight to `pbkdf2.Key`: with
  the new `encMaxIters` removed, a declared `0xFFFFFFFF` did not complete in
  280 s before the harness killed it, against an instant refusal with the
  ceiling in place — four attacker-controlled header bytes on a blob that could
  never have authenticated.

  Every gate was mutation-tested against its reverted fix. Two backup-plane
  rows stay open with their reasoning recorded (§51.5): unbounded restore
  memory, and `modeFull` silently dropping live artifacts absent from the
  archive — the latter needs an operator-contract decision because
  `admin_settings.json` is where `default_action` persists.

- **A fault in any of the Data Plane's five control-plane sync workers killed
  the whole gateway** (CHAOS-79). `DataPlaneClient.Run` starts the config poll,
  the heartbeat, the rate-limit gossip, the revocation sync and the audit push
  inside the proxy's own process, and Go terminates the process on an
  unrecovered panic in any goroutine — so a fault in one auxiliary sync round
  dropped every in-flight tunnel and took the admin UI and health endpoint with
  it. A deterministic fault became an unattended crash loop under
  `restart: unless-stopped`, because the node replays the same last-known-good
  snapshot on every boot. Every round here parses and then *applies* state the
  node does not author (a snapshot that can reach ~60 MiB and drives the
  blocklist, IP filter, rate limiter, policy/SSL-bypass/rewrite compilers, URL
  categories, the IdP registry and a signed MCP envelope), so CP/DP version skew
  during a rolling upgrade reaches all of it.

  Each round now runs under the per-round guard the rest of the tree has carried
  since CHAOS-24 — including `dpCertRenewalLoop`, started one line below `Run`,
  which was already guarded. Containment is per ROUND, never per goroutine: a
  `recover` at the top of these goroutines would convert a loud crash into a
  silent permanent stall, with config never syncing again, revocations never
  propagating (a security fail-open) and cluster rate limiting frozen. A
  contained round costs one interval, keeps the ticker alive, and is counted
  under its own `culvert_crash_records_total{component}` label
  (`dp_config_poll`, `dp_metrics_push`, `dp_ratelimit_gossip`,
  `dp_revocation_sync`, `dp_audit_push`).

  Two rounds needed more than a wrapper, because containment alone would have
  made them worse than the crash. The **audit push** drains its batch out of the
  pending queue before sending, so a contained panic would have destroyed a
  batch every ten seconds, forever, with the process alive and every dashboard
  green; a panicked push is now treated exactly as a failed push and the batch
  goes back for the next tick. The **config poll** records an outcome at every
  payload-content rejection point, and a panic was the one way the apply step
  could fail without reaching one — leaving the apply-health surface reporting
  the previous success while the node enforced a half-applied snapshot; a
  panicked round now fails that surface closed. Recovery is unchanged:
  `lastVersion` advances only after a complete apply, so the next poll
  re-applies the same version. 13 gates, each verified failing against the
  pre-fix shape. See `docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-10-14.md`.
- Two states that the panic containment above newly created, both caught in
  review of the same change. **The revocation persist could be owed forever:**
  `revocationSyncRound` saved only when the merge reported new tokens, but
  `MergeRevocations` counts only tokens not already present, so a round
  contained between the merge and a completed `SaveRevocations` left them in
  memory with every later full-set response returning zero added — the write
  never retried, and the next restart loading a file that never received them
  and accepting those revoked session cookies. Process death used to lose the
  in-memory merge too, so the next round re-merged and saved; containment is
  what removed that self-healing. A dirty flag, set before the save is attempted
  and cleared only on success, now makes every round discharge an owed write.
  **And a pre-mutation panic claimed a configuration-content rejection:** the
  guard first latched the apply-health surface on any panicking round, which
  mis-reported a transport fault as rejected content and would never clear,
  since neither the unchanged sentinel nor the delta no-op reaches
  `markConfigSnapshotApplyOK`. The mutating region is now bracketed by a marker
  a panic cannot clear, so only a round interrupted after live mutation began
  fails that surface closed — which is also the signal that distinguishes "this
  node cannot vouch for its policy coherence" from a snapshot refused before any
  mutation.
- The interrupted-apply marker above covered one mutating path out of three on
  its first attempt. The full path mutates external-auth and IdP state (the IdP
  sync compiles every enabled provider) *before* `applyConfigSnapshot`, and the
  delta path never calls `applyConfigSnapshot` at all — it mutates through
  `applyBlocklistDeltaSnapshot`. On either live path a contained panic therefore
  left the apply-health surface reporting success over mixed-generation
  enforcement. Every mutating path now brackets itself, and since the full
  path's bracket encloses the inner one, the marker is a depth counter rather
  than a flag: with a flag the inner `end` would clear a marker the outer region
  still needs.
- Two defects in the fixes above, both found reviewing them. **The owed
  revocation persist was gated on the control plane:** the retry sat after the
  `SyncRevocations` RPC, so while the CP was unreachable every round returned
  early and the owed local write was never re-attempted — defeating the fix
  under exactly the condition that makes the fail-open dangerous. It is now
  discharged on every round exit and on the loop's shutdown branch. **And the
  interrupted-apply marker's consume raced a second applier:** the depth counter
  is process-global while an HA standby sync applies bundles through the same
  `applyConfigSnapshot`, and a node can run both roles, so an unsynchronized
  consume could swallow a concurrent apply's in-flight increment and drive the
  counter negative — after which the next pre-mutation panic falsely reported a
  configuration-content rejection, permanently. The consume now takes the apply
  gate, so it only ever observes balanced bracket states.
- A Data Plane boot **silently discarded the bandwidth/QoS and node-group
  slices** of its last-known-good config snapshot and still recorded a complete,
  version-advancing apply (CHAOS-80). `initCluster` replays that snapshot
  synchronously, 27 lines of `main()` before `initPersistentAdminState`
  constructs either store, so the apply's `!= nil` store guards — which read
  like the presence contract beside them — dropped both slices on every boot;
  the version ratchet then suppressed any re-apply until the control plane
  published a new version. Enforcement usually still converges because both
  stores reload the same content from their own node-local JSON moments later,
  but that is a property of those files: a restored or re-imaged volume breaks
  it and the node then enforces stale or absent bandwidth and node-group state
  while every surface reports a current config. A dropped slice is now logged
  with the slice and the config version. The ordering itself is unchanged here —
  it is an init-slice contract needing its own analysis, tracked in the review
  above.

- **The syslog/SIEM writer handle was published without synchronization, so a
  "disable forwarding" click could abort an in-flight proxy request, and every
  runtime retarget leaked a delivery goroutine and its collector socket
  (CHAOS-78).** `globalSyslog` was a plain `*syslogWriter`: written at runtime
  from the admin handler goroutine (`InitSyslog` via `POST /api/syslog`; the
  disable branch stored `nil`) and read unsynchronized on the proxy request
  path at `persistLogEntry` — the chokepoint every request-log record flows
  through — and on the audit SIEM hook.

  The nil check and the dereference were two separate unsynchronized loads, so
  a request goroutine could pass the check and then dereference the `nil` the
  disable branch had just stored. Measured: 14 reported data races under
  `-race` between `persistLogEntry` and `InitSyslog`. The proxy crash guard
  contains the panic per request, so the cost is a dead request or tunnel and a
  crash record, not a dead appliance.

  The subtler half is the one a nil guard would **not** have fixed. The engine
  sets its queue in `startAsync` *after* the struct literal and treats a zero
  queue as "deliver synchronously" — a path that holds the writer mutex across
  three serialized network ops, which the engine's own comment puts at ~15 s
  worst case (`writeTimeout` + dial + `writeTimeout`). A plain pointer write
  carries no
  release edge, so on a weakly ordered target (the appliance ships
  `linux/arm64`) a request goroutine could observe a non-nil writer whose queue
  was still zero, take that path, and pay ~15 s on the data path with every
  other logging caller queued behind it — exactly the proxy-wide stall the
  async design exists to prevent, reached through the pointer rather than the
  engine.

  The handle is now an `atomic.Pointer[syslogWriter]` read once into a local at
  every site, which supplies both the single load and the release edge. This is
  the pattern the codebase already uses for every other hot-path-read,
  runtime-reconfigured global (`globalLogStore`, `logSink`, `obs.sink`, and the
  syslog engine's own `panicObserver`); the pointer holding the engine was the
  one left plain.

  Separately, `InitSyslog` published over the previous writer without closing
  it, and the engine's `drainLoop` exits **only** via `Close` — so each runtime
  SIEM retarget stranded one delivery goroutine and one collector socket for
  the life of the process (measured: 8 retargets, 8 leaked, 7 still live after
  a disable). `InitSyslog` now closes the writer it displaces. The enable
  branch also dereferenced the global twice more with no nil guard at all, so a
  second admin's concurrent disable nil-panicked the admin handler; the format
  now resolves from one load.

  Closing that leak opened a narrower hole, which review caught: `send` read
  `closed` and only *then* enqueued, while `Close` closed `stop` and let
  `drainLoop` exit — so a sender preempted between its check and its enqueue
  could put a line on a queue whose drain goroutine had already returned.
  `Close` never closes the channel, so the send succeeds and the line is
  **neither delivered nor counted in `Drops`** — silent loss, in audit records.
  The leak had been masking it: a leaked `drainLoop` keeps running, so that same
  line was delivered. `Close` now stores `closed`, waits for in-flight senders,
  and only then closes `stop`, so every line is either delivered or counted
  provided the sender clears within the bound; the wait is bounded so it can
  never hang shutdown, and that bound is the one path that can still lose a
  line. Measured: against the pre-fix ordering the conservation test fails 6
  runs in 10, typically losing exactly one line (`delivered 2091 + dropped 5273
  = 7364; want exactly 7365 sent`), and the `Close`-waits-for-a-sender ordering
  is ~108 µs pre-fix against a required 150 ms.

  Closes `OBS-1` of the chaos register's §42, which nominated it as the
  recommended first follow-up. Gated by a `-race` reconfigure-versus-request
  test, a goroutine-leak test counting delivery goroutines by stack, an AST
  wall (the handle stays an `atomic.Pointer`, only `syslog.go` names it, and
  no caller may write `syslogHandle().Method()`), and a compile-time type
  assertion. Full write-up: `roadmap/CHAOS-ENGINEERING-REVIEW.md` §45.

- **Built with Go 1.27, the shutdown drain sent no GOAWAY to inspected HTTP/2
  tunnels.** Under `go1.27 && !http2legacy`, x/net v0.61 compiles a different
  `http2.Server` (`server_wrap.go`) that wraps net/http's HTTP/2 server. That
  server serves a `ServeConn` call with a non-nil `BaseConfig` through a one-off
  copy of the `http.Server`, so the shared base server's `Shutdown` never reached
  the tunnel. Clients kept opening streams until the 15 s drain deadline
  force-closed them along with their in-flight streams. This was not a policy
  bypass, but it broke the graceful-drain contract;
  `TestH2InspectDrain_GracefulGoawayCompletesInflightAndRefusesNew` failed 10/10
  on go1.27.3 and passed on go1.26.10. Inspected tunnels are now served through a
  single `serveConn` wiring that picks `BaseConfig` per implementation. The pick
  uses the same build constraint x/net uses, so both always agree. The wrapping
  server gets a nil `BaseConfig` and serves through the base server it was
  configured with. The original server keeps the base server, which is the only
  place it reads `MaxHeaderBytes` from. Both toolchains now get the GOAWAY and
  keep every limit. New tests pin the advertised `MAX_CONCURRENT_STREAMS`,
  `MAX_FRAME_SIZE` and `MAX_HEADER_LIST_SIZE`, a `431` for an over-cap header
  list, the per-tunnel context, and the GOAWAY re-fire for a tunnel that starts
  after the first wave. The default build (go1.26.10) is unchanged in behavior.

- **A bodyless `POST`/`PUT` was forwarded upstream re-framed as
  `Transfer-Encoding: chunked` instead of the client's own `Content-Length: 0`.**
  Both legs that serialize an outbound request wrapped the request body
  unconditionally — `prepareHTTPForward` with a `MaxBytesReader` plus a
  `countingReader`, and the SSL-inspected H1 inner loop with a
  `stallDetectReadCloser`. `net/http` keys its no-body fast path on the
  **identity** of `http.NoBody` (`Request.outgoingLength` returns 0 only for a
  nil body or that sentinel, and reads `ContentLength == 0` on any other
  non-nil body as "length unknown"), so wrapping the sentinel told
  `newTransferWriter` the length was unknown. For methods that normally *do*
  carry a body it does not probe — it chunks. A forward proxy re-framing a
  request the client framed correctly is wrong on its own terms, and origins,
  WAFs and CDNs do not all treat the two forms alike.

  Both legs now leave the sentinel alone, so the origin sees the client's
  framing. Pinned by `TestHandleHTTP_EmptyBodyPOSTKeepsContentLengthZero` on
  the plain-HTTP leg and `TestInspectInnerLeg_EmptyBodyKeepsClientFraming`
  through a real CONNECT / forged-leaf tunnel; reverting either guard alone
  fails its own test. The cost half of the same root cause is under
  **Performance**.
- **go-ldap v3.4.15 would have reclassified malformed-packet faults as "the directory answered".** v3.4.15 adds `ErrorMalformedPacket` (207) for decode
  faults that v3.4.14 returned as plain errors, which `ldapUserBindIsUnreachable`
  treats as unreachable. With the client-error ceiling still at 206, those faults
  would have fallen outside the range: they would no longer arm the CHAOS-47
  cooldown and would count as reachability evidence that clears it. The ceiling
  now tracks `ErrorMalformedPacket`, so classification is unchanged across the
  bump; `TestLDAPClientErrorCeil_TracksLibrary` caught the drift.

- The SIEM outage alert could go permanently silent after a recovery. The
  health watchdog samples the feed and then commits the verdict, refusing to
  act if the record changed in between — but a *recovery* changes nothing the
  record describes, so a sample taken during an outage that committed just
  after the feed came back was still accepted. It paged a collector that was
  already delivering again and re-armed the fire-once latch; since the latch is
  cleared only on the transition out of an outage, and that transition had
  already happened, nothing cleared it again and the **next** genuine outage
  fired no alert at all. A delivery that ends an outage now invalidates every
  verdict sampled before it.

- `culvert_syslog_drops_total` could decrease while a replaced collector was
  being retired. A retired writer carries two totals — its live counters, which
  keep moving, and the final snapshot its drain publishes on the way out — and
  the fold read them as two separate loads. A writer that published its
  snapshot between the two loads had a post-seal loss folded in twice (it is
  already counted in the process-lifetime late-drop total), and the next settle
  reversed the difference with the smaller final snapshot, so the exported drop
  counter went down. The two are now read in the one order that makes the pair
  safe — the live counters first, so an absent snapshot proves the value
  predates it — which is what the no-decrease guarantee actually rests on.

- A SIEM event is no longer destroyed on the collector a re-point just replaced.
  The replacement is named before the displaced writer is closed, and that close
  is asynchronous, so a request goroutine holding the old handle could find a
  writer that was already superseded but still open. If its queue had backed up
  — the ordinary *reason* for re-pointing — the event was dropped there and
  charged as a compliance loss while the healthy replacement sat idle. A full
  queue is now terminal only on the writer still in service; a replaced one
  passes the line along the successor chain, and nothing is charged when the
  replacement accepts it. A full queue on the live writer is still a counted
  `queue_full` drop.

- `syslog_feed_down` is no longer paged for a collector that is about to
  connect. Both startup paths record the configured collector and then dial it
  synchronously for up to 5 seconds, by which time the 30-second health
  watchdog is already running — so a tick landing inside that dial dispatched
  the outage webhook, and logged that the collector "could not be connected 0s
  ago and nothing retries", for a dial that had not returned. A recorded intent
  is now *pending* for the length of one dial; the window is a deadline that
  expires on its own, so it can never leave a feed unpageable, and a dial that
  returns without a writer is still reported immediately.

- `GET /api/syslog` now describes one collector per field. `addr` was the
  *serving* address while `degraded` was the verdict on the *configured* one,
  so a boot dial that failed answered an empty `addr` beside `degraded: true` —
  which the admin panel reads as "not configured", clearing the operator's own
  address out of the form and hiding the drop row on the one feed losing every
  event. `addr` is now the collector you configured, `servingAddr` the one
  actually being served and `targetMet` whether they are the same; the panel
  shows a green tick only when the configured collector really is the one
  receiving events, and names the previous collector when it is still
  delivering. The whole response is assembled from one snapshot, so no two
  fields can describe different generations.

- `POST /api/syslog/test` no longer confirms a collector you have replaced. It
  probed whichever writer was live, so after a re-point whose dial failed it
  reached the **previous** collector and answered `delivered` / `ok: true` —
  while `syslog_feed_down` was active and the diagnostics row was pointing you
  at that very endpoint to confirm the fix. The endpoint now answers a distinct
  `superseded` outcome with `ok: false` and sends nothing, and it takes the
  verdict from the same definition the alert and the recovery path use rather
  than comparing target strings of its own.

- `POST /api/syslog/test` no longer reports `dropped` for a collector that is
  working. The probe used a single-writer enqueue path that the ordinary send
  path had outgrown, so a probe submitted at the instant an admin re-points the
  collector was dropped against the **displaced** writer: the healthy
  replacement never saw the test event, and because the refusal went through a
  bare drop rather than the shared terminal charge, the loss also escaped
  `culvert_syslog_drops_total` and `/healthz` whenever the old writer had
  already sealed. The probe now follows the same successor chain an ordinary
  audit line follows.

- A SIEM line could be lost to a live collector that would have accepted it. The
  successor-chain walk in the send path followed one fewer link than the walk
  used for already-queued lines, so at exactly the bound's depth the final (and
  live) writer was never offered the line. Both walks now follow the same number
  of links, pinned by a parity gate that asserts they reach the same writer at
  several depths rather than asserting any one depth.

- **A Control Plane gRPC listener fault terminated the whole appliance, and a
  listener that died after binding was silent and terminal (CHAOS-71).** The CP
  boot path had exactly one error branch — `logFatalf("ControlPlane gRPC: %v",
  err)` — reached from `initCluster`, which `main.go` runs **before**
  `initSOCKS5`, `startAdminUI` and `buildAndStartProxyServer`. So an occupied
  gRPC address or an unreadable mTLS pair meant no proxy, no SOCKS5, no admin
  UI and no health endpoint; under `restart: unless-stopped`, an unattended
  crash loop recoverable only with shell access.

  Both triggers were reproduced against the real binary (`EXIT CODE: 1`,
  `proxy http_code=000`, `adminui http_code=000`). Neither is visible to
  `validatePortCollisions`, which compares the proxy, UI and SOCKS5 ports to
  each other — the CP gRPC address is not even among the three it knows about.
  Process death is *not* "fail closed": it delegates the posture to your
  topology (an explicit-proxy fleet loses all egress; a PAC/WPAD fleet with a
  `DIRECT` fallback goes unfiltered).

  Separately, `srv.Serve(ln)` ran in a bare goroutine whose only branch was one
  log line, so a listener that died after a successful bind never rebound —
  while `clusterRole.role` and `grpcAddr` stayed set, so
  `GET /api/cluster/status` reported a healthy Control Plane with its listening
  address, forever, on a node with no listener. This was the only listener in
  the appliance with no health plane at all.

  The listener now has a supervisor owning bind → serve → rebind: the boot path
  is non-fatal and retries at a bounded rate (1 s doubling to 30 s, ±20 %
  jitter, interruptible by shutdown), the mTLS material is re-read on every
  attempt so a cert-manager/certbot rotation self-heals with no restart, and a
  serve that ends is counted, classified and rebound. **The node's role is
  claimed only on an observed bind** — while the listener is down it reports
  `standalone`, so every surface says what is true — and the HA leadership
  resume rides the same rule, so a node never asserts a term it cannot
  exercise. The live admin path (`POST /api/cluster/mode`) keeps its
  synchronous `409`: an admin at the keyboard can retype an address, and a
  background retry there would report success for a Control Plane that may
  never exist.

  New surfaces, all on the **proxy** port (the CP's own gRPC port cannot report
  that it is unreachable): a `cp_grpc_listener` diagnostics row with a
  per-reason operator action, a **report-only** `/ready cp_grpc` row, a
  `cp_grpc` field on `/health`, and
  `culvert_cp_grpc_{up,unavailable,bind_failures_total,binds_total,bind_backoff_seconds}`
  — emitted only on a node that asked to be a Control Plane. Page on
  `culvert_cp_grpc_unavailable == 1`, not on `up == 0`, which drops for the few
  seconds of rebinding after an ordinary rollout.

  **Action required for alerting:** `cp_grpc_listener_down` is a new alert event
  (named per the `<contract-row>_down` convention) and will not reach existing
  webhooks until you add it to their subscriptions — the admin UI's webhook
  editor now lists it. See `docs/operator/cp-grpc-listener-recovery.md`.

  Also fixed in the same change: `StopControlPlaneGRPC` read
  `clusterRole.grpcSrv` with no lock — latent while that field was written once
  per process, a real data race once anything rebinds. The handle now lives on
  the supervisor under its own mutex.

  **HA interaction.** A lease-mode HA leader whose CP gRPC listener has been
  unavailable past the 30 s threshold (or whose listener supervisor stopped)
  now **stops renewing its fencing lease**: the fence no longer vouches for a
  leader no Data Plane or standby can reach, the node self-fences when its
  last confirmed window ends, and the standby acquires the lapsed lease
  through its ordinary fence-gated promotion. Renewal resumes if the listener
  serves again before the window ends. HA promotion through the synchronous
  `enableControlPlane` no longer risks main's `clusterRoleMu` self-deadlock
  (the pre-bind snapshot is taken with the role lock released), a promote whose
  listener cannot bind leaves the node a retryable standby, and once the role
  is committed the Data Planes' CP address list is updated to name the
  promoted node instead of only the dead leader (the CHAOS-71
  address-republish rider, ported from #1618). That update MERGES onto the
  latest committed config snapshot (it can no longer roll back an admin
  publish that committed in between), and a rejected update fails the
  activation — the role is rolled back and the listener retries — instead of
  reporting success. Because a retried bind can land long after boot, the
  activation also aborts once shutdown has begun (no HA resume after
  `globalHA.Stop`), never replaces an established Data Plane role (refused,
  alerted as `cp_grpc_listener_down`, reason `role_conflict`), and re-reads the
  persisted HA config before resuming leadership. The other way round,
  Data-Plane startup no longer overwrites a Control Plane role the listener
  already claimed: every role write goes through one arbiter, the role claimed
  first wins, and the refused claim is reported FAIL by the `cluster_posture`
  diagnostics row; every reader of the role takes one locked snapshot.
  A serve that ends on its own now stops the retired gRPC server (closing the
  Data Planes' transports to it) before rebinding, shares the bind path's
  threshold clamp and alert latch, and a full config publish can no longer
  overwrite the CP address list the activation published. A self-fenced
  ex-leader whose CP listener is still dark is no longer AUTO-promoted
  (manual promotion unchanged). Every exit of the listener supervisor —
  including a panic between bind and serve — now releases the server, the
  socket and the role claim it holds; a terminal listener failure pages even
  after a recoverable episode already paged; and a full publish validates the
  snapshot with the CP address list it actually commits. With HA on, every
  Control Plane RPC is now leader-gated: a self-fenced standby whose listener
  rebinds refuses Data Planes with a retriable error, so they fail over to the
  new leader instead of staying on its stale config; and a listener alert
  raised before the webhooks load at boot is queued, not lost. Every HA
  transition (enable, resume, standby entry, promote, self-fence) now
  republishes the Control Plane address list itself, so a persisted leader
  whose listener bound late no longer hands Data Planes a list without its
  standby. If that republish is rejected (a config at its sync size cap),
  the transition still stands; a new `cp_address_list` diagnostics row reports
  the pending list until a background retry publishes it. An unreadable
  Control Plane TLS file now reports `tls_certificate` instead of the
  bind-permission advice. Address-list publishes now carry the current
  fencing epoch, so Data Planes accept the new list after HA is enabled, and
  they no longer clear the "config publish rejected" banner left by an
  earlier rejected config change. A listener-down alert raised before the
  webhooks loaded is dropped if the listener recovered first. Concurrent config
  publishes now commit only onto the exact version they validated against, so a
  publish racing an HA promotion can no longer ship a stale fencing epoch. A
  re-promoted former leader no longer republishes below the version it
  replicated from the new leader. A Control Plane listener whose socket dies
  right after every bind is now treated as one continuous outage, so it pages
  and (in lease mode) gives up the fencing lease instead of resetting each
  cycle. An outage closes only after 60 s of stable serving. An admin HA
  enable made while a restarted leader is still re-acquiring its fencing lease
  is no longer overwritten by the restart's resume. A node whose Control Plane
  listener ends terminally (a Data Plane role won, or the loop crashed) no
  longer reports itself as an active Control Plane. The rebind-backoff gauge
  reads 0 while the listener serves. A restarted leader that is still waiting
  out its fencing lease when shutdown begins now stops at once instead of
  outliving the shutdown watchdog. A `role_conflict` listener alert now
  describes a local CP/DP configuration conflict rather than a fleet outage. A
  Control Plane address list that keeps being rejected at commit now pages
  once per episode instead of every 30 s. A refused admin/promote
  activation (409) now leaves the listener health plane unconfigured instead
  of reporting `stopped`. The rebind backoff now resets to its 1 s floor after
  a serve that stayed up for 60 s, so a one-off socket loss after a long
  healthy run is not charged the 30 s ceiling. The `ha_resume_unfenced` page
  for an HA config that cannot be read at boot and the read-only
  leader-resume page are now queued until the alert webhooks load, so they
  are no longer lost at boot; each is dropped if its condition cleared first.
  A fencing grant that a leader resume, promotion or lease recovery took but
  did not install (the HA config changed during the acquisition, shutdown
  began, another HA transition claimed the node, or the promotion failed) no
  longer leaves the node advertising that epoch with no role; the lease still
  runs out its TTL. An ordinary config publish no longer re-adds a Control
  Plane address that a terminal listener exit withdrew: a full publish now
  always carries the committed address list, and only the owned address
  publish changes it. While rewrite management identity is degraded, a
  Control Plane activation or HA promotion no longer fails at its address
  publish (full config publishes are still refused). A Control Plane listener
  that ends terminally is reported down, and stops renewing the fencing lease,
  before its address is withdrawn rather than after.

- A damaged data volume could kill the gateway outright from the proxy request
  path, with no log line and no containment available (CHAOS-74, §41 of the
  chaos register). badger v4 reads every `.sst` table through a memory mapping
  and removed the option to do otherwise, so when the pages behind that mapping
  stop existing — the file shrinks, the volume detaches, a page fault returns
  EIO — the read raises SIGBUS. Go delivers that as `fatal error: fault` rather
  than a panic, so neither `recover()` nor `crashguard.go` could see it. The
  Layer-2 community category lookup runs on the data path for every request that
  resolves a host category, which made one damaged table a total, evidence-free
  outage and, the damage being on disk, a restart loop rather than a recovery.

  Reproduced against the real store and contained with
  `debug.SetPanicOnFault`, which delivers a fault on mapped memory as a
  recoverable panic; the guard is armed once per domain walk and re-panics
  anything that is not a mapping fault, so a genuine bug still reaches
  `crashguard` instead of being reported as a failing disk. A Linux node that
  takes such a fault now latches Layer-2 categorisation off and keeps serving on the
  admin-managed Layer 1, which is the existing posture for a store that never
  opened. **The policy outcome is unchanged** — an affected host is still
  "uncategorised", not denied.

  Visibility was the other half. `culvert_catfeeddb_available` promises in its
  own HELP text to mean "open and serving lookups" but was sourced purely from
  the boot record, so it reported `1` for a store whose every lookup had stopped
  answering. It now reports `0` on a latched degradation, alongside two new
  counters — `culvert_catfeeddb_lookup_errors_total` and
  `culvert_catfeeddb_memory_faults_total` — and a `category_feed_db` diagnostics
  row that names the Layer-1-only impact and the restart that re-opens (and
  quarantines) the store. The fault is recorded durably beside the store
  (`<store>.faulted`), so that restart quarantines it with trigger
  `runtime_fault` and re-creates it empty for the feed to re-sync — badger's
  reopen error for a truncated table is not a recognised corruption signal, and
  without the record every later start stayed Layer-1-only.
  `culvert_catfeeddb_memory_faults_total > 0` is the
  alerting rule to add: it means a node's data volume is damaging a live store.

  Containment is **Linux-only**. A fault is contained only when its address can
  be shown to lie in one of the store's mapped files, which is checked against
  `/proc/self/maps`; anything else re-panics. On the Darwin and Windows release
  binaries a mapping fault keeps the prior behaviour, and the
  `category_feed_db` row says `runtime fault containment: unavailable on
  <GOOS>`. Production deployments (Docker/OVA) are Linux.

  Known limit: `SetPanicOnFault` is per-goroutine, so badger's own compaction
  goroutines remain exposed. This closes the reachable, request-driven exposure,
  not the class.

### Performance

- **The Stage-2 policy scan no longer streams a 568-byte rule definition to
  reject a destination.** Every proxied request on every protocol runs
  `PolicyStore.Evaluate`, a priority-ordered first-match scan over the whole
  rulebase, and that scan was the largest Culvert-owned CPU cost on the request
  path (7.4% of an end-to-end HTTP forward at 500 rules, where the rest is
  kernel and `net/http`). Its cost was the WORKING SET, not the comparisons:
  `PolicyRule` is 568 bytes spread over nine cache lines, the scan reads fields
  on five or six of them per rule, and at 10 000 rules the ~5.7 MB of
  definitions leaves L2 — which is why the engine scaled superlinearly,
  7.6 ns/rule at 1 000 rising to 29.3 ns/rule at 10 000. `sortLocked`'s own note
  diagnosed exactly this ("shrinking what the scan streams per rule is the only
  thing that can address it") and declined to attempt it. This is that change.

  A rule's destination FQDN is the first thing `matchDestNorm` tests and the
  most common access-rule scope in a gateway rulebase, so it is the
  discriminator worth packing. Publication now also emits a **16-byte row per
  rule** in one contiguous array — four rows per cache line, hardware
  prefetchable — holding the two facts a mismatch is provable from without
  touching the definition: the shortest host that can match, and the pattern's
  trailing bytes packed into one word. `hostutil.MatchFQDNNorm` is
  suffix-anchored in every branch, so a host that is too short, or whose packed
  trailing bytes differ, cannot match.

  Measured with benchstat over 10 runs per side, back to back on one host
  (go1.27.3, 4-core Xeon @2.10GHz):

  | benchmark | before | after | delta |
  | --- | --- | --- | --- |
  | `PolicyEvaluate_NoMatch/rules=1000` | 10.06 µs | 1.20 µs | **−88.0%** |
  | `PolicyEvaluate_NoMatch/rules=10000` | 233.9 µs | 12.96 µs | **−94.5%** |
  | `PolicyEvaluate_MatchLast/rules=10001` | 236.8 µs | 12.76 µs | **−94.6%** |
  | `PolicyEvaluate_CIDRRules/rules=1000` | 15.51 µs | 1.24 µs | −92.0% |
  | `PolicyEvaluate_ScheduledRules/rules=1000` | 24.19 µs | 1.23 µs | −94.9% |
  | `PerfQual_Evaluate/rules=500/nomatch` | 5.08 µs | 638 ns | −87.4% |

  The superlinear knee is gone with it: 29.3 ns/rule at 10 000 rules becomes
  1.3 ns/rule. Allocations on the scan are unchanged (0 per evaluation on a
  miss, 1 for the returned `PolicyMatch` on a hit).

  **The index is one-directional and never authoritative.** A row can only make
  the scan reject a rule the full predicate would also have rejected; nothing is
  admitted, matched or skipped on a row's word, and every rule that survives the
  prefilter runs the complete unmodified check sequence. It is paired with its
  revision by SLICE IDENTITY, so an index published for another revision is
  discarded rather than applied, and a revision that never reached publication
  simply gets no prefilter and the pre-change scan. `TestPolicyScanIndex_`
  `DifferentialOracle` drives the real evaluator twice over randomized
  rulebases — with the index and without — and requires the selected rule to be
  identical; `TestPolicyScanIndex_NegativeControl` proves that oracle can fail
  by feeding it an over-eager row. The Policy Tester's trace path keeps the
  prefilter off, because it must reach the real predicate behind every reported
  skip reason.

  **Costs, measured rather than assumed.** Publication grows by one array and
  one struct — +2 allocations and +2.4% bytes per revision, ~+3–5% of
  `sortLocked`'s wall time — which matters because publication holds the writer
  lock that evaluation's RLock waits on. A rulebase no row can prefilter (
  category-, country- or source-only) publishes **no** index at all and stays on
  exactly the pre-change path; charging it was measured at +26% on
  `PolicyEvaluate_CategoryRules/rules=200` and is the reason that case is
  special-cased rather than tolerated. Two further shapes of the change were
  measured and backed out for the same reason — a per-width host-tail
  `[9]uint64` carried in the per-scan struct (+22% on the same benchmark,
  because the inlined comparison takes its address and the 72 bytes displace the
  scan's other per-rule state), and folding the scan's two eligibility checks
  into a helper returning the skip reason (+26%, ~9 ns/rule, because it
  materializes a string header per rule). Both rejections are recorded beside
  the code. Rules scoped only by category, category group or country get no
  prefilter by design; their predicates are not suffix-anchored and are already
  amortized to O(1) per rule by their own per-scan scratch.

- **A policy publication now allocates one array per revision instead of one
  object per rule.** `sortLocked` cloned every definition with its own
  `new(PolicyRule)` and sorted the clones; it now decides the order first, on a
  private copy of the live pointers, and clones into ONE contiguous
  `[]PolicyRule` in publication order. The permutation is identical by
  construction — the same comparator over the same input sequence, and the clone
  preserves `Priority` — so this is a layout and allocation change only.

  It is a control-plane cost with a **data-plane consequence**, which is the
  reason to care: `sortLocked` runs under `ps.mu`, the writer lock, and
  `evaluationSnapshot` takes the matching RLock before every scan, so a
  publication stalls ALL policy evaluation for exactly as long as it takes.
  Every policy edit, config-version restore and cluster config sync pays it.

  Measured with benchstat (n=10, 4-core Xeon @2.10GHz, go1.27.3) on the new
  `BenchmarkPolicyPublish_SortLocked`: allocations/op **-25% at every rule
  count**, wall time **1 000 rules 582.4 µs → 483.8 µs (-16.9%, p=0.000)** and
  **10 000 rules 4.932 ms → 4.034 ms (-18.2%, p=0.002)**, with **no significant
  change at 100 rules** (54.5 µs → 50.3 µs, p=0.105). `ReplaceAll` inherits it
  (**100 rules -8.5%**, **10 000 rules -16.1%**); bytes/op is essentially
  unchanged (-0.4%), because the same definitions are still copied — what goes
  away is the per-rule allocation, not the data.

  Two negative results are recorded on `sortLocked` itself so they are not
  re-derived. First, the layout does **not** measurably help the per-request
  scan: `BenchmarkPolicyEvaluate_NoMatch`/`MatchLast`/`CIDRRules` came out at
  -3.75% geomean with every size at p > 0.05, because the replaced per-rule
  `new(PolicyRule)` loop already drew from a single 576-byte size-class span and
  so was near-contiguous before this change. Second, the engine's superlinear
  scaling above ~1 000 rules (**7.6 ns/rule at 1 000 → 29.3 ns/rule at
  10 000**) is the touched working set (~5.7 MB of definitions) leaving L2, not
  heap scatter; only shrinking what the scan streams per rule can address it,
  and this change deliberately does not attempt that.

  `TestPolicyPublish_RevisionIsOneContiguousArray` is the regression gate and is
  **structural, not timed**: the property is worth one allocation out of the ~3
  a definition clone costs, so a wall-clock or allocation-count bound would have
  a thin margin and would rot. It asserts the published definitions sit at
  one-struct stride from a single base, in scan order, and it fails against the
  pre-change shape (verified). `TestPolicyPublish_OrderingIsUnchangedByTheLayout`
  is the behavioral control for ordering and for the precompute still landing on
  the published definitions. `BenchmarkPolicyPublish_EvaluateDuringPublish` is
  the concurrency arm: evaluation latency with a background publisher holding
  and releasing the writer lock underneath it.

- A scheduled rule's **timezone is now resolved once per policy evaluation**
  instead of once per rule. Both halves of the per-rule work depend only on
  `(instant, timezone)` and never on the rule, yet `matchScheduleAt` redid both
  for every scheduled rule of every proxied request:

  - `scheduleLocationResolved` keeps tzdata off the hot path, but its
    process-wide `sync.Map` is **interface-keyed**, so each probe pays
    `runtime.nilinterhash` → `typehash` → `aeshashbody`. On a 1 000-scheduled-rule
    rulebase that probe alone measured **38.7%** of the evaluation
    (`scheduleLocationResolved` 41.0% cumulative) — a thousand identical
    lookups of the single timezone the deployment had configured.
  - `now.In(loc)`, `Weekday()`, `Hour()` and `Minute()` each re-split the
    absolute seconds: a further **~25%** of the same scan.

  `evalAccessRules` now shares one evaluation-scoped `scheduleClock` across the
  rulebase, the same lazy pointer-passed idiom `clientSource` and
  `hostCatScratch` already use — it stays on the caller's stack, is never
  retained, and a rulebase with no scheduled rule still reads no clock at all.
  The memo holds **one** entry keyed on the timezone string, which is the shape
  real postures have (one configured zone, or empty for UTC); a rulebase that
  alternates zones rule-by-rule simply re-derives, i.e. degrades to the
  pre-change cost and measured no worse (60.5 µs vs 69.9 µs at 1 000 rules).

  Measured with benchstat (n=6, 4-core Xeon @2.10GHz, go1.26.9):
  **10 rules 887.7 ns → 401.8 ns (-54.7%)**, **100 rules 7.289 µs → 2.525 µs
  (-65.4%)**, **1 000 rules 69.92 µs → 23.02 µs (-67.1%)**. Isolated, the
  per-rule schedule check went from ~66 ns to ~15.2 ns (**-77%**). Allocations
  stay at **0/op** — the zero-allocation scan contract is unchanged — and an
  unscheduled rulebase is untouched.

  `scheduleDayMatch` and `scheduleTimeMatch` split into shared cores taking the
  already-derived weekday and minutes-of-day, and `matchScheduleAt` became a
  one-shot use of the memo. There is therefore exactly **one** schedule-matching
  code path, so the Stage-1 auth gate, CDR policy and the policy simulator keep
  their behavior by construction rather than through a parallel implementation
  that could drift. `TestBenchGate_PolicyEvalScheduleOverheadBounded` gates the
  scheduled-to-unscheduled scan ratio at 3.5x (measured 2.19x; 4.63x with the
  memo un-shared); the existing allocation gate could not see this regression,
  because resolving per rule allocates nothing.
- A **known-empty request body is no longer wrapped** on either leg that
  serializes an outbound request, so `net/http` stops probing it. Wrapping the
  `http.NoBody` sentinel reports the body length as unknown (see the companion
  entry under **Fixed** for why), and for the methods that usually lack a body —
  `GET`, `HEAD`, `DELETE`, `OPTIONS`, `PROPFIND`, `SEARCH` —
  `transferWriter.shouldSendChunkedRequestBody` resolves that unknown with
  `probeRequestBody`: a fresh **goroutine** reading one byte, a buffered
  channel and a 200 ms `time.Timer`, with the request line blocked on that
  channel round trip. Bodyless methods are most of proxied web traffic, and on
  an inspecting gateway nearly every decrypted inner request takes the second
  leg too, so this was paid on the majority of requests the product serves —
  and it bought nothing: the probe's only conclusion was the emptiness the
  sentinel had already stated.

  Nothing is lost by skipping the wrappers. An empty body cannot exceed
  `maxRequestBody`, its byte counter would stay at 0 — exactly what the
  pre-existing nil branch contributes to `statBytesSent` — and a body with no
  bytes has no trickle for the inspect loop's stall detector to catch, with
  that loop's 60 s header read deadline still bounding a client that sends
  nothing. Scope is the sentinel's identity only: every other body, `nil`
  included, behaves as before.

  Measured on go1.27.3 (the `go.mod` toolchain pin), linux/amd64, 4-core Xeon
  @2.10GHz, medians of n=5, as *before* → **after** — the "before" arm being the
  frozen pre-change wrapping kept in `proxy_emptybody_bench_test.go` so the
  comparison stays reproducible in-tree:

  | | allocs/op | B/op | ns/op |
  |---|---|---|---|
  | bodyless `GET` forward | 80 → **69** | 10 485 → **9 662** | loopback-bound |
  | bodyless `POST` forward | 82 → **70** | 10 341 → **9 676** | loopback-bound |
  | inspected inner-leg `Request.Write` | 13 → **6** | 665 → **248** | 3 734 → **1 088** |

  The same benchmarks on go1.26.10 (the pin before the go1.27.3 bump) measured
  the forward pair one allocation lower on **both** arms — 79 → 68 and 81 → 69 —
  and the inner-leg pair identically. The absolute counts track the toolchain;
  the saving does not move: **−11** allocations on a bodyless `GET`, **−12** on a
  bodyless `POST`, **−7** on the inner leg, on both toolchains.

  The inner-leg pair is the strongest evidence: it carries no network at all,
  so its **~3.4× CPU** gap is the probe's channel round trip and nothing else,
  reproduced in all five runs on both toolchains with no overlap. The forward pair's `ns/op` is
  loopback- and scheduler-bound on a shared 4-vCPU runner and its medians
  overlap across runs, so it is **not** quoted as a result; allocation counts
  are deterministic, which is why `TestBenchGate_EmptyBodyForwardAllocs` and
  `TestBenchGate_EmptyBodyInnerWriteAllocs` key on them and assert the
  before/after relationship as well as an absolute bound.

  End to end, `BenchmarkPerfQual_ProxyHTTPForward` goes from **176 to 165
  allocs/op** and ~14 765 to ~13 895 B/op, identically at `rules=10/100/500`
  and in every run of an A/B against the pre-change tree. Its `ns/op` and
  `cpu-ns/op` move the same way (~−3%) but inside this runner's spread, so they
  are reported as directional only.

  The inspected **H2** leg is deliberately untouched: `x/net/http2`'s server
  never hands out `http.NoBody` (`newWriterAndRequestNoBody` always installs a
  `*requestBody`), so this guard cannot fire there and the analogous cost on
  that path is not one Culvert's wrapper introduces.
- **The per-request category-group match no longer takes a lock.**
  `matchDestNorm` calls `categoryGroupMatchesHostScratch` once per rule
  carrying a destination category group, inside the policy scan every proxied
  request walks, and each call took an `s.mu.RLock`/`RUnlock` pair — two atomic
  read-modify-writes on one shared word, so every request wrote the same cache
  line once per category-group rule to read tables that in steady state never
  change. (The ID leg's linear scan of every group was already retired by the
  `byID` index; this change removes the lock from every leg.) That is the
  throughput ceiling already found and fixed in `internal/threatfeed`,
  `internal/urlcat`, `internal/connlimit`, the IP filter and `topHosts`;
  `policy_category_bench_test.go` carried it as an **open** finding (91.9% of
  samples in `GetByName`, 68.6% in its `RLock` atomic).

  `MatchesCategoryByID`, `MatchesCategory`, `GetByName`, `GetByID` and
  `Revision` now read an immutable `readView` published under `s.mu` by the
  `bumpRevLocked` chokepoint: a `byName` map, a `byID` map projected through
  the same fail-closed `groupByIDLocked` resolution the writers use, and the
  `rev` memo counter, which travels **inside** the view so contents and change
  signal are one publication and cannot be observed out of step (published
  separately, a reader that loaded the bumped counter and then the
  pre-publication contents would memoize stale contents under the new revision
  — permanently stale, because the counter will not move again).

  Measured on the PR's development box (medians of n=5, 4-core Xeon @2.80GHz,
  go1.26.9, before the `byID` index landed), end to end,
  `BenchmarkPolicyEvaluate_CategoryGroupRulesParallel` with 50 category-group
  rules and an uncategorized destination:

  | GOMAXPROCS | 1 | 2 | 4 | 1→4 throughput |
  |---|---|---|---|---|
  | RLock | 1926 ns | 3699 ns | 3996 ns | 0.48x — cores *subtracted* throughput |
  | read view | 1748 ns | 980 ns | 537 ns | 3.25x |

  Re-measured against the `byID`-indexed store, which is the comparison that
  describes what this change still buys: both arms on one box, one toolchain
  (go1.27.3), medians of n=5, back to back — the base arm is `origin/main`
  with this package's benchmark file copied in.

  | benchmark, ns/op | main | +view | |
  |---|---|---|---|
  | `ByID_HitParallel` 8 groups, `GOMAXPROCS=1` | 64.1 | 47.2 | 1.4x |
  | `ByID_HitParallel` 8 groups, **`GOMAXPROCS=4`** | **194.2** | **11.1** | **17.5x** |
  | `ByID_HitParallel` 64 groups, `GOMAXPROCS=4` | 211.9 | 12.3 | 17.3x |
  | `ByID_HitParallel` 256 groups, `GOMAXPROCS=4` | 154.6 | 13.1 | 11.8x |
  | `MatchesCategory_NameParallel`, `GOMAXPROCS=4` | 124.0 | 16.0 | 7.8x |
  | `MatchesCategory_UnknownNameParallel`, `GOMAXPROCS=4` | 108.5 | 10.9 | 9.9x |
  | `MatchesCategoryByID_Hit` 256 groups, serial | 88.3 | 52.7 | 1.7x |

  The row that matters is the shape, not the ratio: on the `byID`-indexed
  store the parallel figures are **worse than its own single-core figures**
  (64.1 → 194.2 ns at 8 groups, 82.5 → 211.9 at 64), because with the scan
  gone the `RLock` is all that is left and it is the thing that does not
  scale. Off the view the same op costs ~11–13 ns at four cores regardless of
  group count. The serial gain is real but modest (1.4–1.7x on the ID leg:
  the view resolves an ID in one probe where the locked path walks
  `byID` → name key → group). `MatchesCategory_ByName`, main's own serial
  single-probe benchmark, is ~1.0–1.3x — unchanged, as expected for a shape
  with no contention to remove. Zero allocations on every path, before and
  after.

  Two **ownership** corrections made the lock-free read safe. `Update`,
  `UpdateByID` and `Rename` now copy-on-write instead of editing the live
  `*Group`: `GetByName` hands that pointer out and its doc comment claimed
  "catSet is immutable between mutations", but the mutators edited it in
  place, so a caller reading `g.catSet` or `g.Name` raced the writer. And
  `ReplaceAll` / `restoreSnapshot` now copy each `Group` rather than
  publishing `&groups[i]`: aliasing the *caller's* backing array cannot honour
  "a published Group is never mutated in place", and handing the same slice to
  `ReplaceAll` twice wrote groups a reader was mid-probe on. One behavioural
  consequence, deliberate: the caller's slice no longer has its IDs backfilled
  in place — no call site reads them back, and `Save()` persists them from the
  store.

  The view contract is pinned three ways — behaviourally through every public
  mutator including the `MutateDurable` rollback path, structurally by an AST
  wall over the package (every group-tree writer publishes, directly or
  through `bumpRevLocked`, which must itself call `publishLocked`) with a
  pre-fix control and a writer inventory, and as a differential oracle against
  a verbatim copy of the pre-fix linear scan.

- The destination host is now canonicalized **once per policy scan** instead of
  once per category-scoped rule. `urlcat.Store.MatchesHost` /
  `MatchesHostAdmin` and `effectiveCategoryView.MatchesCategory` each opened
  with `host = hostutil.NormalizeHost(host)`, and
  `hostCatScratch.matchesCategory` calls one of them per category-scoped access
  rule per proxied request — so a scan re-derived the same canonical host once
  per rule, and **twice** per rule on a signed-feed-armed deployment, where the
  `catStore` and view matchers normalized independently.

  Decomposing the probe (shipped taxonomy, 3-label uncategorized destination —
  the clean-traffic case that cannot short-circuit; medians of n=5, 4-core Xeon
  @2.10GHz, go1.26.8) put `NormalizeHost` at **45.97 ns of a 105.8 ns total,
  43%** and the largest single term. The per-rule `RLock` previously recorded
  as this path's open item is ~10.2 ns of it — the fourth-largest term. The
  scan already held the value: `matchDestNorm` receives a once-per-request
  `normHost` as a parameter and handed the matchers the *raw* host beside it.

  `hostCatScratch.normHost()` memoizes it lazily (a scan with no
  category-scoped rule still normalizes nothing) and the three matchers gained
  `*Norm` entry points taking the canonical host; the old names survive as
  normalizing wrappers, so every caller outside the scan is unchanged in cost
  and behaviour. The hoist relies on **no idempotence property** —
  `NormalizeHost` is not idempotent, since an empty ACE label decodes to
  nothing (`NormalizeHost("a.xn--") == "a."`, `NormalizeHost("a.") == "a"`) —
  because every consumer is handed `NormalizeHost(sc.host)`, the same function
  on the same input the pre-hoist body used. Only *where* it is computed moves,
  so no matching decision can change.

  The scan entry points already held that value — `accessEvalInput.normHost`,
  a `normHost :=` one line above the CDR scratch, and `authMatchScratch`'s own
  memo — so the scratch is **seeded** from it rather than re-deriving it
  (`newHostCatScratchNorm`), which also collapses the auth path's two memos of
  one value into one. The seed's contract is `normHost == normalizeHost(host)`,
  checked at all five production pairs and pinned by a gate that drives the
  real `Evaluate` with hosts whose raw and canonical forms differ.

  Measured: the per-rule probe **112.6 → 71.0 ns (−37%)**, both arms timed in
  ONE run. The real `DestCategory` policy scan cannot be timed same-run (that
  would need two production trees in one binary), so it is an **adjacent pair**
  — identical command, identical machine state: **1 rule 191.7 → 157.6 ns,
  10 rules 1035 → 933, 50 rules 2809 → 2519, 200 rules 9617 → 8452**, i.e.
  **~10–18%**, with **0 allocations preserved on every path**.

  An earlier draft of this entry quoted −28%/−38.6%/−44.3% for that scan.
  Those were **cross-run and overstated the gain by roughly 3–4x**: the
  baseline was measured hours before the post arm and this hardware drifted
  enough to move the same pre-change tree from 17292 ns to 9617 ns at 200
  rules. Run-to-run drift is up to ~12% even between adjacent pairs, so the
  claim is the direction and rough magnitude, not a precise percentage.

  One limit recorded rather than rounded away: the gain shrinks with core
  count (50-rule interleaved parallel scan, same-run: −39.5% at 1 core,
  −14.8% at 2, −8.7% at 4), because removing CPU work from a probe whose
  critical section is unchanged moves the bottleneck onto `catStore.mu`. Both
  arms take exactly the same number of read locks, so they converge under
  saturation and the hoist is never the slower of the two. (Those figures
  predate the lock-free membership probe in the next entry; the `*Norm` entry
  points now read the same published forward view, so neither arm takes
  `catStore.mu` any more.)

  Relationship to the IDNA memo landed separately in this window: that memo
  sits strictly BELOW `NormalizeHostStrict`'s already-canonical ASCII fast
  path, so it makes the *slow* (A-label / U-label) branch cheap and leaves
  the ASCII branch these figures were measured on untouched. The two are
  complementary rather than alternatives: the memo collapses a repeat across
  INDEPENDENT engines, which is the fan-out it was written for, while this
  hoist removes the repeat inside ONE scan's per-rule loop, where the
  multiplier is the rule count rather than the engine count. Re-measured on
  the merged tree, the same-run per-rule probe reproduces at 141.8 → 89.9 ns
  (−36.6%) against the −37% published here — the absolutes moved because the
  hardware did, the ratio did not, which is why this entry quotes ratios.

  Equivalence is the deliverable, not the speed: a divergence here is a
  silently mis-enforced Allow/Deny rule. Both differentials run against
  **verbatim frozen copies of the pre-hoist bodies** (comparing the new wrapper
  against the new `Norm` function would be vacuous, since the wrapper is now
  defined in terms of it), with randomized sweeps, their own not-vacuous
  checks, and two fuzz targets (299k and 101k executions, no divergence). The
  regression gate is **structural** because re-introducing a per-rule
  `NormalizeHost` changes no decision at all — every differential and control
  keeps passing while the cost silently returns — so
  `TestWall_PerRuleCategoryMatchersTakeTheHoistedHost` AST-walks
  `matchesCategory` and requires every membership matcher to be a `*Norm` entry
  point handed `sc.normHost()`, tracked PER MATCHER rather than as an aggregate
  count — a count of three is satisfied by three calls to the same entry point,
  so the aggregate form passed when `MatchesHostAdminNorm` was replaced by a
  duplicate `MatchesHostNorm`, leaving the admin tier unguarded (verified: the
  old form returned `ok` against that mutation, the new one fails it).

  A second structural wall pins that every SCAN seeds the memo
  (`TestWall_ScanEntryPointsSeedTheCanonicalHost`). Swapping
  `newHostCatScratchNorm` back to the lazy constructor is semantically
  identical — the scratch then derives the same value itself — so every
  differential, control, fuzz target and real-`Evaluate` gate keeps passing
  while the scan canonicalizes the destination twice again. It covers all
  three scan entry points (access-rule, CDR, Stage-1 auth) rather than the one
  that was reported; the three single-shot callers hold no precomputed
  `normHost` and are deliberately excluded.

  Thirteen reintroduced defects were each verified failing — four against the
  matcher wall, four against the differentials, two against the seeding
  behaviour, and three against the seeding wall (one per scan entry point).

  A pre-existing asymmetry is confirmed unchanged and now asserted so it is
  not mistaken for a regression: the forward index keys a pattern without
  IDNA-normalizing it while a query is normalized, so a unicode pattern is
  stored verbatim and never matches the A-label form its own queries
  canonicalize to.

- The per-rule URL-category **membership** probe no longer takes a read lock.
  `urlcat.Store.MatchesHost` / `MatchesHostAdmin` answer "is this host in
  category C?" and are called once per category-scoped access rule per proxied
  request (`hostCatScratch.matchesCategory`, deliberately not memoized — the
  answer depends on the rule's category, not just the host). Each took
  `s.mu.RLock` purely to read **one outer map entry**, and `RLock`/`RUnlock`
  are two atomic read-modify-writes on one shared word — so every request in
  the process wrote the same cache line once per category rule.

  That is a throughput **ceiling**, not a constant cost. A 4-core CPU profile
  of `BenchmarkStoreMatchesHost_Parallel` put **80.6% of all samples in the
  `RLock`/`RUnlock` atomic** (41.1% + 39.8% cumulative) against ~15% doing the
  real work, and the scaling curve is the finding: `MatchesHost` delivered
  **0.56x** the throughput at four cores that it did at one — adding cores
  *subtracted* throughput.

  Both entry points now read an immutable view through an `atomic.Pointer`: a
  single pointer load, with no read-modify-write on any shared word. Measured
  on a 4-core Xeon @2.30GHz with **both arms timed in one run** (the `_Legacy`
  benchmark arms call a verbatim copy of the pre-view body), medians of n=7:

  | | 1 core | 2 cores | 4 cores | scaling 1→4 |
  |---|---|---|---|---|
  | `MatchesHost` before | 85.2 ns | 158.1 ns | 151.0 ns | **0.56x** |
  | `MatchesHost` after | 83.7 ns | 43.0 ns | **21.3 ns** | **3.94x** |
  | `MatchesHostAdmin` before | 97.1 ns | 109.7 ns | 154.6 ns | 0.63x |
  | `MatchesHostAdmin` after | 95.1 ns | 47.4 ns | 23.8 ns | 4.00x |

  End to end through the real policy scan
  (`BenchmarkPolicyEvaluate_CategoryRulesParallel`, 50 `DestCategory` rules
  over 12 categories / 480 patterns, uncategorized destination — the
  clean-traffic case that cannot short-circuit): **8764 → 1025 ns/op at four
  cores (8.55x)**, scaling **0.46x → 3.71x**, allocations unchanged at 0.

  There is **no low-concurrency price and no gain either** — the serial arms
  measure 1.007x / 0.991x / 1.020x, i.e. parity. An uncontended `RLock` is
  cheap, so the entire win is the scaling, which is the axis the hardware this
  appliance ships to actually runs on.

  Semantics are unchanged exactly, which is the deliverable rather than the
  speed: this is a policy membership matcher, so a divergence would be a
  silently mis-enforced — or silently **unenforced** — Allow/Deny rule. The
  equivalence is pinned by a differential against verbatim copies of the
  pre-view bodies, and the publication contract three further ways (structurally
  per writer, structurally as an inventory, and behaviourally through all twelve
  public mutators), because a forgotten publish would leave the policy path
  probing a stale view — a Deny rule keyed on a just-added category host would
  fail **open**. The structural scan covers every non-test source file in
  `internal/urlcat` and any receiver name, so a writer added in a new file or
  under a renamed receiver is still caught. The two entry points now share one
  probe body (`matchesHostIn`) so they cannot drift apart.

  The publish's cost is a **benchmark, not a gate**. A wall-clock ratio bounded
  at 1.25x was tried and removed: run the way CI runs every non-root package
  (race detector + coverage + ~115 packages at once) it measured the shipped
  implementation at 1.453x and, in the same run, the deep-copy defect it existed
  to catch at 1.43x — converged, so it failed CI while no longer able to
  distinguish health from the pathology it asserted against. The invariant is
  asserted structurally instead, by map identity, which catches that defect
  deterministically including under `-race`.

### Security

- **CHAOS-73 review rounds.** A genuine revocation whose cookie exceeded the
  untrusted-origin key bound was dropped when the revocations file was
  reloaded, so the revoked cookie authenticated again after a restart;
  locally verified entries are now persisted with a provenance MAC
  (domain-separated, never the cookie's own signature, never on the gossip
  wire) and restored past both the size bound and the entry cap, while gossip
  and legacy entries keep the untrusted rules. Untrusted entries may no longer
  claim an expiry beyond the maximum session lifetime: such entries are never
  swept, and enough of them permanently fill the list so that legitimate
  remote revocations are refused at capacity. A revocation whose durable write
  failed is repaired by the browser's retry instead of being lost at the next
  restart. The Control Plane bounds the memory it retains per node, not just
  the entry count, and clears peer-supplied provenance before storing or
  re-broadcasting an entry. The refusal counter, its metric help, the
  `session_revocation` contract row and the runbook no longer assert that a
  refusal is an attack — a cookie signed under a previous session secret is
  genuine and unverifiable, and a key rotation makes ordinary browsers
  produce one. Concurrent revocation saves are serialized end to end: the
  snapshot and the write under the owner's lock, and the save together with
  the flag that records whether it landed under the coordinator's, so a
  writer whose save succeeded can no longer clear the retry a writer whose
  save failed had just recorded and leave the file behind memory with nothing
  owed. Reconciled with SEC-REVOKE-1 (already on main), which fixed the same
  unsigned-cookie write by gating `apiAuthLogout`'s revocation on
  `decodeSession`: the audit entry keeps that gate, but the revocation is
  routed through `revokeSessionCookie`'s own MAC verification instead, because
  `Decode` also refuses an already-revoked token and so blocked the replay that
  repairs a failed save or reconciles a shorter peer-imported expiry.

- `/api/auth/logout` is on the admin-UI auth middleware's **public** allowlist
  — correctly, since an expired or already-revoked session cannot authenticate
  a request and must still be able to clear its own cookie. But
  `revokeSessionCookie` then base64-decoded whatever cookie arrived, read the
  expiry out of the *decoded* payload, inserted the payload bytes as the
  session-revocation key, and rewrote the entire revocations file. **The HMAC
  was never checked** (CHAOS-73), and the call site's comment asserted the
  opposite — "HMAC already verified by decodeSession" is true of `Decode` and
  false here, because `apiAuthLogout` calls the function unconditionally; the
  `sess != nil` guard above it covers only the audit entry.

  So an **unauthenticated** caller chose the retained key, its **length** and
  its **expiry**. Measured against the real handler behind a real `net/http`
  server: a **524,389-byte** forged cookie answered `200` and was retained with
  a 100-year expiry, which the evictor — keyed on that same attacker-chosen
  value — can never reclaim; 200 requests carrying 16 KiB each (3.2 MB in)
  wrote **441 MB** to disk, the amplification running 17x → 34x → 68x → 135x as
  the request count doubled (**quadratic**, because every insert rewrites the
  whole file); and in a cluster the entry reaches the payload each Data Plane
  pushes to the Control Plane every 3 s, so one unauthenticated request to one
  node's admin port becomes durable state on **every** node. `MergeRevocations`
  separately accepted 50,000 peer-supplied entries with no cap at all.

  The fix **authenticates rather than bounds**: a revocation key is the payload
  half of a cookie this appliance signed, so a cookie it did not sign cannot
  name a session of its own and refusing it loses nothing. Verification costs no
  availability for the case the public route exists to serve — `Decode` checks
  the MAC before the expiry, so a genuine *expired* cookie still verifies and
  still logs out, and it is deliberately not counted as a probe. The two writers
  authentication cannot reach (cluster gossip, the on-disk file) keep a derived
  key-size bound and an entry cap with counted refusals; the MAC-verified local
  path is **exempt** from both, so a real session stays revocable however large
  its cookie grew. The Control Plane's revocation aggregator is bounded in the
  same change, the persist is gated on an actual change (which removes the rest
  of the quadratic term even for authenticated callers), and the expired-entry
  sweep no longer depends on a read of the exact key — previously an
  un-clustered node had no evictor at all.

  A refusal stays silent to the caller (same status, body and `Set-Cookie` as a
  genuine logout) so logout cannot become a cookie-validity oracle. New
  surfaces: `culvert_session_revoke_refused_total`,
  `culvert_session_revoke_rejected_total{reason}`,
  `culvert_session_revocations_tracked`,
  `culvert_cluster_revocation_drops_total`, a WARN-only `session_revocation`
  diagnostics row (counts only), and a rate-limited `SESSION_REVOKE_REFUSED`
  log line. No new alert event and no `/readyz` row. Gates: 21 functions in
  `session_revocation_chaos_test.go`, with ten mutations each verified failing
  its gate. Runbook: `docs/operator/session-revocation-plane.md`.
- The IDNA memo's value bound (`len(norm) > maxMemoHostLen`, 253 bytes) had no
  gate on its main-tier axis: an in-limit host that **expands** past the bound
  through punycode encoding. The long tier's oversize cases exercise the same
  branch, but nothing pinned that a host arriving inside the limit cannot be
  retained once encoded, so a tier-specific rewrite of the check could drop it
  silently; measured with the main-tier check removed, the table retains
  **969 KB against its 554 KB ceiling**, holding a 668-byte canonical form in a
  slot. The guard itself is present and correct, so no release was affected and
  no behavior changes here. The ACE overhead (`xn--`, the delimiter, the
  encoded deltas) is paid per **label**, so while a dense script compresses — a
  252-byte CJK host measures 98 bytes as an A-label — one non-ASCII rune in
  each of many short labels expands instead: `é.é.é…` at 251 bytes normalizes
  to 671 and `aé.aé.aé…` at 251 bytes to 629, up to ~2.7x the bound, from
  ordinary authorities well inside the 1 KiB HTTP raw pre-cap.
  `TestIDNMemo_PunycodeExpansionIsNotRetained` (per-shape retention, with both
  preconditions asserted so a future `x/net` encoding change fails loudly
  rather than passing vacuously) and `TestIDNMemo_ExpansionCannotBreachTheCeiling`
  (the bound under a stream of nothing but expanding hosts) now gate it, and
  `TestIDNMemo_StoredEntriesRespectTheBound`'s corpus carries the expanding
  shapes, which it previously reached for only through CJK. Verdicts were
  never at issue — an expanding host is still normalized, just not retained.
- `fileutil.AtomicWrite`'s new post-rename `fstat` duplicate was created
  without `syscall.ForkLock`, so the descriptor was briefly inheritable
  (CWE-403). `holdInode` ran `syscall.Dup` and then `syscall.CloseOnExec` as
  two separate calls; `dup(2)` cannot set `FD_CLOEXEC` itself, so between them
  the duplicate was an ordinary inheritable descriptor. A `fork`+`exec` started
  in that window by any goroutine would hand the child a **read** descriptor of
  the file the write is landing — and `AtomicWrite` is the single chokepoint for
  every durable write in the appliance, the admin roster, data-plane and cluster
  CA key-at-rest material and enrollment receipts among them.

  No shipped `culvert` binary execs a subprocess, so this was latent rather
  than reachable; the duplicate is new on every durable write regardless, and
  the exposure would turn on whenever a future caller does exec. The dup and
  the flag now run inside `syscall.ForkLock.RLock`, the pattern the `syscall`
  package documents for descriptor-creating code: `forkExec` takes that lock
  for writing, so no exec can begin in the window. The failure path releases
  the lock (holding it would wedge every later exec in the process).
  Pinned by `TestHoldInode_DuplicateIsCloseOnExec` and
  `TestHoldInode_ReleasesForkLockWhenTheDupFails`.
- Defensive zero-value hardening of the admission engine. No production crash
  is reachable today: every production `IPFilter`/`RateLimiter` (including the
  one `applySnapshotAdmission` builds before `AddAll`) comes from
  `NewIPFilter`/`NewRateLimiter`, and no non-test code constructs a bare value.
  The ADR-0039 admission extraction nevertheless left the zero value of both
  front-door gates usable only under a documented PRECONDITION, with nothing
  enforcing it.
  Three map writes panicked on a nil map — `IPFilter.addLocked`,
  `RateLimiter.Allow` and `RateLimiter.AllowClusterAware` — while
  `addExemptionLocked` in the same file already lazily initialized, so the
  package was internally inconsistent about an invariant it already asserts for
  the exemption path (`TestRLExemptView_BareLiteralLimiterIsSafe`: a bare
  limiter "must still accept a first mutation").

  Measured against the tree: a bare `IPFilter{}` panics on `Add` and on
  `AddAll`, and a bare `RateLimiter{}` that has been `Configure`d panics on
  `Allow`. The extraction makes that trap easier to reach rather than harder —
  both types now carry only unexported fields, so the complete literal package
  main used to write (`&IPFilter{single: map[string]bool{}}`) no longer compiles
  outside the package and `&IPFilter{}`, the silently broken shape, is the only
  literal form left. A future caller that wrote it would have panicked on its
  first `Add`/`AddAll`, or on the request path once a bare limiter was
  `Configure`d.

  The precondition is replaced by a guarantee using the idiom already present
  in `addExemptionLocked`. This is an availability hardening, not a policy
  change: the nil checks sit in the cold miss branch (a nil map reads as a
  miss), so the steady-state hot path pays nothing, the allocation benchgates
  still measure zero, and no allow/deny verdict moves — a bare instance is
  differentially pinned equal to a constructed one across every mode and probe.
  Gates: 5 in `internal/admission/bare_literal_safety_test.go`, each verified
  failing against the reintroduced pre-fix shape and four of them additionally
  against the cheapest wrong fix (skip the store when the map is nil, which
  silences the panic while silently not enforcing the entry). `doc.go` and
  ADR-0039 are amended rather than left asserting the narrower contract.
- OIDC credential/JWKS transports now dial the guarded destination directly:
  an inherited forward proxy could bypass the resolved-IP SSRF guard. A
  behavioral regression checks private destinations, DNS rebinding and
  redirect targets with a public-proxy hook configured. OIDC no longer uses
  environment proxies.
  G704 is enforced with scoped exceptions, the expired OpenSSL exception is
  removed, and CI records unfiltered findings and the actual image's package
  and static-binary evidence (RISK-002/RISK-006).
- The C2 route-metadata index resolved every wildcard admin route to the
  **public `/` catch-all** (SEC-C2WILDCARD-1). `buildMetadataIndex` classified a
  Go 1.22 `{name}` pattern as an *exact* path and stored it under its literal
  pattern text, so a real request path — `/api/support/bundles/csb_…` — never
  matched it, fell through the prefix list and landed on the SPA shell's entry,
  which is `Public: true`, `RolePublic`. For all ten such routes (the
  support-bundle download, sealed-export, delete, manifest and upload-consent
  surfaces, plus `/api/support/recipients/{name}`) that silently disabled C2
  role enforcement, the C4 role-divergence observation and the C2c audit-gap
  check — and because `Lookup` still answered "found", `c2ShadowMissingMetaTotal`
  never incremented, so nothing showed it in metrics either.

  Not exploitable as it stood: every one of those handlers carries its own
  handler-level `requireRole`, so what was lost is the second layer, not the
  only one. The mux itself resolves these patterns correctly; only the mirror
  did not. The index now keeps wildcard patterns in a segment-matched list,
  tried after the exact map and before the prefix list, with ServeMux's own
  semantics — literals byte-for-byte, `{name}` exactly one non-empty segment,
  `{name...}` the trailing segments, most specific first. Exact lookups and the
  catch-all fallback are unchanged, and the new matcher cannot over-claim:
  `/api/support/bundles/` and a path with one segment too many are both
  refused. `TestC2_MetadataIndex_ResolvesEveryRoute` passed vacuously because it
  iterates the pattern literals; the new gates substitute a concrete value for
  each `{…}` segment and were verified failing against the pre-fix index, where
  10 of 10 routes resolve to `"/"` with `public=true`.

  Resolution for a live request goes through the ESCAPED path. `*http.ServeMux`
  matches on `EscapedPath()` and unescapes each segment on its own, so a `%2F`
  stays inside one wildcard value — it routes
  `/api/support/bundles/foo%2Fbar` to `{id}` with `id="foo/bar"`, while
  `r.URL.Path` has already turned that into a second segment. Resolving from
  the decoded path therefore reopened the same hole for one percent-encoded
  character, which the built index confirmed by answering `("/", public=true)`
  for all three affected shapes. Matching the raw escaped text would be wrong
  in the other direction, because `appro%76e` really does reach the literal
  `approve` route, so each segment is unescaped separately; a malformed escape
  is left as-is, making the worst case a miss rather than a wrong route. The
  decoded path still feeds the exact and prefix tiers unchanged.

- Revoking a cluster **enrollment token** left no audit record
  (SEC-ENROLLAUDIT-1). `DELETE /api/cluster/tokens` destroys cluster trust
  material, yet it was the one mutation on that route with no `auditEvent`: the
  POST that mints a token audits, node revocation audits, and the route
  metadata claimed `"audit delegated"` for a method that had no delegate. With
  `AuditExpected` false, C2c's runtime audit-gap check could not notice the
  omission either, and `api/route-classification.yaml` agreed with the wrong
  answer. An admin-session holder could therefore remove enrollment capability —
  durably, the store is saved — with nothing recording who did it or when.
  The handler now emits `enrollment.token_revoked` **after** the store has
  persisted, so a record cannot claim a revocation that did not survive the
  write; the metadata and the manifest declare it. `saveConfigVersion` is
  deliberately still absent — enrollment tokens are outside the rollback
  surface. The write-failure path is covered too: `DeleteToken()` runs before
  `Save()`, so a failed store write leaves the token already gone from memory
  — this node has stopped honouring it whatever the 500 says, and a later
  successful save makes the deletion durable — which now records a distinct
  `enrollment.token_revoke_unpersisted` event rather than nothing. The token is
  not restored; putting live enrollment material back because a disk write
  failed is the less safe direction, and the 500 already says to retry.
  Gates include two negative controls (a 404 and a 400 must audit nothing),
  assert on unique entry content rather than a length delta because the audit
  ring is bounded, and mint a fresh token hash per invocation so a `-count=2`
  run cannot satisfy the positive assertion from the previous run's entry.

  Both findings were recorded as R2 and R4 in the 2026-10-17 review and are
  closed here. Full analysis, plus a review of the 28 open pull requests —
  including one that flips a fail-closed installer gate to fail-open and four
  pairs of mutually incompatible remediations of the same defect — is in
  `docs/engineering/security-reviews/2026-10-18-open-pr-fleet-and-metadata-audit-gaps.md`.
- Built with Go 1.26.10 (was 1.26.9) for GO-2026-6809: `crypto/x509` did
  not distrust compromised intermediate certificates. Culvert reaches it
  through certificate verification (`x509.Certificate.Verify`, for example
  the MCP acceptance PKI check). The `go.mod` toolchain line and both
  Docker builder images move together; the `go` language minimum is
  unchanged.
- An inspected (TLS-decrypted) tunnel enforced policy on the CONNECT authority
  but forwarded each inner request's own `Host` / `:authority` upstream verbatim,
  and nothing compared the two (SEC-TUNHOST-1). A CONNECT is authorized **once**:
  `handleTunnelInspect` derives `hostOnly` from the CONNECT line and everything
  downstream is decided against it — `policyStore.Evaluate` ran on it, the
  decryption profile resolved on it, the upstream TLS `ServerName` is it, and
  every log row, scan verdict and CDR decision the tunnel produces is attributed
  to it, because `runInspectExchange` threads `ex.host` and never `ex.req.Host`.

  The decrypted stream, however, carries its own destination on every request.
  `rq.Write` writes `req.Host` on the H1 leg and `upstreamCC.RoundTrip` sends it
  as `:authority` on the H2 leg, so a client could open a tunnel to a destination
  policy allowed and then ask that connection for a different one:

      CONNECT allowed.example.com:443   → evaluated, allowed, MITM established
        GET / Host: blocked.example.com → forwarded verbatim

  The upstream connection is pinned to the CONNECT target's address, so this is
  not SSRF — but any shared front end (a CDN, a cloud load balancer, any
  multi-tenant vhost) routes by `Host`/`:authority`, so the response is the one
  the **client** named, not the one policy allowed. Policy is consulted once, on
  a host the client then declines to use, and the request log records the
  authorized host for a retrieval of the unauthorized one, so the bypass is also
  invisible to the operator reviewing traffic afterwards. Scan and CDR verdicts
  are mis-keyed the same way. The H2 path's own comment had recorded the gap as a
  pending refinement ("strict `:authority` pinning / 421 handling").

  The inner host is now pinned to the CONNECT authority in `runInspectExchange`,
  ahead of the round trip and of the header scrub — so an unauthorized
  destination is never fetched, and the refusal does not depend on anything the
  scrub rewrites. Both sides are reduced identically (port and IPv6 brackets
  stripped, then IDNA-canonicalized), so the spellings the matchers already fold
  to one destination still pass: case, a trailing dot, an explicit port, and a
  U-label against the A-label the CONNECT carried. The pin anchors on the CONNECT
  authority rather than the client's SNI deliberately: a client controls both its
  SNI and its `Host`, so it can make them agree with each other and still name a
  destination policy never saw — only the authorizing value is a safe anchor.
  Fail-closed: a host that cannot be canonicalized on either side is refused
  rather than compared loosely. Refusing cannot break a conforming client, since
  the forged leaf carries a single SAN (`DNSNames` is exactly `[]string{host}`),
  so HTTP/2 connection reuse for a second origin (RFC 9113 §9.1.1) is never
  certificate-authorized; the client may open a tunnel for the host it actually
  wants, which then receives its own policy decision. One gate serves both
  protocols because `runInspectExchange` is the shared enforcement seam
  (invariant C5).

  **Scope, stated rather than implied:** the pin does not fire when the CONNECT
  authority is an IP literal. A client that resolved the name itself legitimately
  CONNECTs to an address and names the origin in SNI and `Host` (`curl
  --resolve`, any client with its own resolver, and the shape this repository's
  own inspect harness models by passing `target` and `serverName` separately to
  `connectAndTLS`), so there is no name to compare and refusing would break
  supported traffic. A deployment whose rules authorize by IP or CIDR therefore
  still gets no name-level enforcement on the inner request, exactly as before.
  Closing that means *evaluating* policy on the inner host rather than comparing
  it — re-running the rulebase, the decryption profile and the attribution per
  inner request — which is a policy-engine change, not a gate, and is the
  recorded follow-up. This change closes the case that is both exploitable today
  and decidable at this seam: a tunnel authorized for a **name**, reused for a
  different name.

  **Correction round — an absent inner authority is not harmless (Codex P1, PR
  #1632).** The first revision treated an empty inner host as pinned, reasoning
  that it names no competing destination and that an origin requiring a `Host`
  would reject it anyway. The second half was the real error: it assumed the
  ORIGIN's behaviour instead of enforcing here, which is the same fail-open
  asymmetry this gate exists to remove. Measured against the tree rather than
  argued — `runH1InspectLoop` reads inner requests with `http.ReadRequest`, NOT
  through an `http.Server`, so the server's "missing required Host header" 400
  never runs; `ReadRequest` accepts `"GET / HTTP/1.1\r\n\r\n"` and yields
  `req.Host == ""`, and `Request.Write` then serializes a literal `Host: ` and
  returns no error. A shared front end with a default or fallback virtual host
  (an nginx `server_name _`, a CDN catch-all) answers such a request from that
  vhost — a destination policy never evaluated, with the scan verdicts and the
  log row still attributed to the CONNECT host. Empty inner hosts are now
  refused, ahead of the IP-literal scope skip, because the default-vhost concern
  does not depend on the tunnel target being a name. Substituting the authorized
  authority was considered and rejected: it would have the gateway synthesize a
  `Host` the client never sent. `TestInnerHostPin_EmptyInnerHostIsRefused` gates
  it and states the mechanism rather than trusting the claim — it proves against
  the real stdlib that the request is both accepted by the reader this path uses
  and serialized with an empty `Host`, then asserts the refusal, so the branch
  cannot be reverted by repeating the original reasoning.

  **Correction round 2 — the comparison must not repair what the wire keeps
  (Codex P1, PR #1632).** Square brackets are legal only around an IP literal,
  but `hostutil.StripHostPort` ends in `strings.Trim(host, "[]")` — correct for
  its own callers, which must accept the de-bracketed IPv6 shapes that reach
  scan/bypass lookups — so it turned `Host: [allowed.example.com]` into the bare
  authorized name. Measured, not argued: `http.ReadRequest` accepts that header
  and keeps the brackets in `req.Host`, and `Request.Write` forwards those bytes
  **verbatim**. So the pin saw a match for the authorized host and forwarded a
  bracketed authority no vhost is configured for, letting a shared front end
  answer from its default vhost — this gate's own bypass, reached *through* the
  comparison rather than around it. The inner authority's bracket syntax is now
  validated before anything is stripped: brackets must enclose a value that
  parses as an IP, and a stray, unmatched or nested bracket is refused. The
  check sits in this gate, not in `StripHostPort`, because that helper is a
  shared seam the threat feed, DPI scanner, scan-exclusion matcher, autoexclude
  cache and traffic redactor all read through. Only the inner side is checked:
  `handleTunnelInspect` derives `hostOnly` through `net.SplitHostPort`, so a
  bracketed CONNECT authority is already de-bracketed consistently for policy,
  the dial and the upstream `ServerName`.

  The sibling spellings were measured too, and are deliberately still accepted
  because they are not this defect: a U-label is sent as the A-label by
  `Request.Write` (`bücher.example.com` goes out as `xn--bcher-kva.example.com`),
  so its forwarded bytes already match what was authorized; the `Host` field is
  case-insensitive; and a trailing root dot is a valid authority for the same DNS
  name. `TestInnerHostPin_BracketedDNSAuthorityIsRefused` gates the refusal and
  pins the U-label control beside it, both asserted against the real stdlib
  before the predicate is consulted, since the defect is exactly that the
  comparison and the wire disagreed.

  New counter `culvert_proxy_inner_host_mismatch_blocked_total` (always emitted,
  so a flat zero means "no client has done this", never "the gate is off") and an
  `INNER_HOST_MISMATCH` log line naming **both** hosts, since either alone says
  nothing; both are client-influenced and go through `sanitizeLog` + `%q`
  (CWE-117). Gates: the defect gate asserts the upstream was never *contacted*,
  not merely that the exchange was blocked — a refusal taken after the round trip
  would still have fetched the unauthorized resource — and was verified failing
  against the verbatim pre-fix body. Controls pin that the authorized
  destination still flows, that the client-resolved-address shape still flows on
  both IPv4 and IPv6, that a self-consistent SNI/`Host` pair naming an
  unauthorized destination is still refused (this fails CI if the pin is ever
  "simplified" to compare against the SNI), and that `MatchFQDNNorm`'s
  subdomain-inclusive semantics — correct for a policy rule, wrong here — are not
  reused for the comparison. Plus the boundary table (case, trailing dot,
  U-label/A-label, ports, IPv6 brackets, empty hosts, unnormalizable input), the
  403 wire bytes on each protocol responder, and 400 concurrent refusals under
  `-race`.
- An admin session was any session the cookie was *named* after
  (SEC-UISESS-1). `ps_session` (the proxy end-user cookie,
  `setSessionCookie`) and `ps_ui_session` (the admin operator cookie,
  `setUISessionCookie`) are signed with the same HMAC key and carry the same
  `Session` payload, with no audience or purpose field between them — so the
  cookie name was the only separation, and the caller picks the name.

  Both fields that could have refused the replay declined instead.
  `sessionRoleOrReject("")` resolves to `RoleAdmin`, deliberately, for
  pre-RBAC sessions minted before the role field existed — and a proxy
  session never sets `Role`, so every `ps_session` carried exactly the empty
  string that branch promotes. The roster-existence backstop that would have
  caught the unknown subject was gated on `sess.Provider == "local"`, and a
  proxy IdP session carries the IdP profile id, so the check was skipped
  rather than failed.

  The result was reproduced end to end by minting through the real proxy
  issuer and re-presenting the cookie value under the admin cookie name:
  HTTP 200 with injected role `admin`. An ordinary proxy end user who
  completed a normal captive-portal OIDC/SAML login with their own corporate
  credentials — no forgery, no XSS, no MITM, no knowledge of the signing key
  — was a control-plane admin, above every handler `requireRole` gate and
  every C2 metadata role. The CP distributes one signing key to every DP, so
  the token was admin on every node in the cluster. This contradicted
  `docs/enterprise/IDENTITY-AND-ACCESS-DEPLOYMENT.md`, which states that
  external IdPs authenticate proxy end users and "never issue an admin
  session" (GAP-IAM-02).

  The fix is the narrowest one available. `setUISessionCookie` is the only
  minter of `ps_ui_session` and has always stamped `Provider "local"`, so
  that value becomes the named constant `uiSessionProvider` — read by the
  issuer and by `uiAuthMiddleware`, deliberately one constant so the two
  cannot drift open — and a UI session naming any other provider is refused.
  The roster check loses its provider guard, which is not a widening: it
  already applied to every local session, and a non-local one is now refused
  by the clause before it. Together they leave the empty-role compatibility
  branch reachable only for a local session whose user is still on the
  roster, which is the pre-RBAC single-admin deployment it was written for.
  Nothing on the wire or on disk changes — admin cookies already carry
  `Provider "local"` — so no operator session is invalidated. An explicit
  `aud` claim would be the deeper fix and is recorded for follow-up; it would
  refuse every cookie currently in flight.

  Gates: a defect gate that mints through the production proxy issuer and
  asserts 401, a class gate over foreign providers crossed with every role
  value (including an explicitly elevated one, which a restored proxy-side
  roster could carry), and three controls — the pre-RBAC empty-role local
  session still resolves to admin, enrolled local roles pass through at their
  exact role, and a local session for a deleted user is still refused, so the
  fix did not trade one bypass for another.

- **`cdr.fail_mode: closed` was not enforced when CDR was unavailable — the
  one case it exists for.** `cdrErrorOutcome` has always applied the setting
  to a Sluice that *answers* with an error, but the unavailable path — every
  instance's circuit breaker open, or no instance enrolled — returned an
  unconditional `cdrPassSkipped("SKIPPED")` from both the proxy-side liveness
  gate (`runCDRStage`) and the picker inside `safeCDRSanitize`, and
  `runCDRStage` forwards a pass. So a fail-CLOSED deployment delivered every
  document **unsanitized** for as long as no instance was available, while
  `/api/cdr/*` and the startup banner still reported CDR enabled and
  fail-closed. The in-code contract said otherwise at both sites ("the
  caller's fail_mode then decides", "callers treat nil as skip CDR and apply
  fail_mode"), and so did the runbook — `docs/OPERATIONS.md` §6 tells an
  operator to switch to fail-open "to keep traffic flowing while you fix the
  engine", advice that was a no-op because fail-closed already kept it
  flowing.

  The gap was reachable, not merely theoretical: the breaker opens after
  `FailureThreshold` consecutive failures (default 5) and stays open for
  `ResetTimeout` (default 30 s), so anything able to make Sluice fail that
  often — a crafted document class that errors the engine, resource pressure,
  a network fault — opened a 30 s window in which nothing was scanned, and
  could hold it open by repeating, with only one probe per window getting
  through. The refused documents themselves were still blocked, so the
  attacker's own failing requests did not reveal the open window.

  Both sites now route through `cdrUnavailableOutcome`, which applies
  `fail_mode`: fail-closed refuses the document with reason `cdr_unavailable`
  through the same emission as a verdict-driven block (extracted as
  `cdrEmitStageBlock`, so the two cannot drift), counts it in
  `culvert_cdr_fail_closed_total`, and leaves the breaker untouched — the
  refusal takes no reservation, so it cannot strand a half-open probe
  (CHAOS-72). A **disabled** CDR never blocks, whatever `fail_mode` says: an
  empty pool is also what "off" looks like to the picker. Fail-OPEN
  deployments — the default, and any explicit `fail_mode: open` — are
  unchanged down to the counters the skip path does not touch.

  A second way to lose the posture was closed with it (Codex #1668 P1):
  `initCDRClient` returned its "every instance failed to dial / none enrolled"
  error **before** publishing the config it was applying, so `cdrActiveCfg`
  stayed at its zero value. An appliance configured enabled + fail-closed that
  booted while Sluice was unreachable therefore read ITSELF as disabled and
  forwarded every document unsanitized — the same hole, reached by the most
  ordinary route to it, since `initCDRInfrastructure` logs the init error and
  carries on by design. The failure path now publishes the config before
  returning the error, which also stops `checkCDR` reporting a broken appliance
  as `"disabled"`/OK instead of `enabled-broken`, and stops the two recovery
  re-inits (`propagateServerRotation`, the RenewCert poller — both calling
  `initCDRClient(cdrActiveConfig())`) being handed a disabled config that
  shut CDR down until restart rather than retrying. Breaker seeding is
  unaffected: nothing is constructed after that publish.

  `cdr_fail_closed_unavailable_test.go` pins both halves: every `fail_mode`
  spelling `CDRFailOpen` folds (`CLOSED`, `Closed`, padded), the two
  disabled-CDR negative controls, a healthy instance under fail-closed still
  returning its verdict, the `runCDRStage` gate blocking the tunnel and
  writing one block page, the fail-open gate forwarding the original bytes
  with no counter movement, and 24 concurrent refusals under `-race` that
  leave the breaker open with no stale probe. The cold-start pair
  (`TestCDRUnavailable_FailClosedSurvivesPoolInitFailure` and its fail-open
  negative control) drives the real `initCDRClient` failure and was confirmed
  to fail against the un-fixed `cdrstore.go` before it passed against the
  fixed one.
  The Diagnostics `cdr` row now keys on availability as well as pool size:
  enrolled instances whose breakers are all open report FAIL `enabled-dark`
  instead of `enabled-healthy` (ported from #1421, CHAOS-67), read without
  reserving a half-open probe.

- The CDR circuit breaker could strand itself in half-open for the whole
  process lifetime, silently disabling content sanitization (CHAOS-72).
  `Allow()` hands out a half-open probe reservation that only
  `OnSuccess`/`OnFailure`/`Reset` release, and the half-open branch had no
  timer of its own — the `ResetTimeout` re-check lives only under
  `cbStateOpen`. A single caller that took a reservation and never recorded
  an outcome therefore denied every later `Allow()`, verified to still deny a
  simulated year later.

  `runCDRStage` guaranteed exactly that unpaired `Allow()` on the first
  inspected upload past `ResetTimeout`: its liveness gate ran
  `cdrActiveClient()` → `Pick()` → `Allow()`, which issues no RPC and so can
  never report an outcome, and `safeCDRSanitize`'s own `Pick()` was then
  denied and took the skip-CDR branch. `Reset()` has no production caller and
  `cdrClientPool.replace` deliberately carries breaker state across pool
  rebuilds, so nothing cleared it short of a restart. Under the default
  fail-OPEN `cdr.fail_mode` every document was then forwarded **unsanitized**,
  indefinitely, signalled only by the `culvert_cdr_pool_breaker_state` gauge.

  Two independent guarantees now hold. `HalfOpenProbeTimeout` re-arms a budget
  whose reserved probe never reported an outcome, so the breaker self-heals
  against any non-recording caller; it is the larger of 2×`ResetTimeout` and
  the configured per-file deadline (`cdr.timeout_sec`, seeded from the config
  being applied) plus a 30s grace, with a 90s floor, so it cannot preempt a
  probe that is merely slow, and each re-arm is counted as `staleProbes` in the
  breaker stats because a non-zero value means some caller is taking a
  reservation it cannot release. And `Breaker.Available()` /
  `cdrAnyInstanceAvailable()` give the hot path a non-consuming liveness gate,
  leaving the probe for the call that can record the outcome. No persisted
  state, wire format or configuration default changes.

  The same reservation leaked on two more paths. Inside `safeCDRSanitize`
  the instance is picked (reserving the probe) before the oversize gate,
  which needs that instance's profile cap, and before the cache lookup —
  both return without calling Sluice and so without an outcome, so an
  oversize file arriving first after each re-arm kept the breaker half-open
  indefinitely. And the status/UI/diagnostic selectors (`cdrActiveClient()`
  behind `GET /api/cdr/config` and five other admin handlers, plus the
  revoke/recovery client pickers) reserved through `Pick()`/`Allow()` for a
  read. The API is now split by whether the caller issues the data-path
  RPC. Every `Sanitize` caller — `safeCDRSanitize` and the admin
  `POST /api/cdr/test` — reserves (`cdrPickPooledReserved`), owns the
  reservation, records the outcome on its RPC paths, and hands it back
  through a deferred, outcome-neutral, generation-scoped `Release` on every
  return that records none (oversize, cache hit, client-side
  `file_too_large`, panic). An admin test that finds no free probe slot gets
  `503 CDR is recovering; retry shortly` instead of running uncounted beside
  the recovery probe. `Pick()`, `cdrActiveClient()` and every other caller
  select through the non-consuming `Available()`; the control-plane RPCs
  (Health, RenewCert, RevokeClient, EnrollStatus) are deliberately outside
  the data-path breaker and never feed it. Two AST walls pin both
  directions: no production code reserves except the Sanitize callers
  (`TestCDRBreaker_ReservingCallsOnlyOnTheSanitizePath`), and every
  Sanitize call reserves and defers its Release, while every control-plane
  call site is individually classified
  (`TestCDRRPC_EverySanitizeCallOwnsAReservation`).

  The breaker's coupled state — state, reset timer, half-open generation,
  newest-reservation stamp, probe budget — is now changed under ONE
  per-breaker mutex per transition instead of as independent atomics, which
  had admitted a failed probe's cleanup erasing a concurrently re-armed
  half-open episode (half-open with no generation: every reserver spun) and
  two stale re-armers both admitted past a one-probe budget. The critical
  sections are a few loads and stores, never span the RPC, and run once per
  inspected document against a sanitize RPC measured in milliseconds. The
  wedge escape measures staleness from the newest reservation rather than
  the arm time, so a slot handed back and re-taken is never reclaimed while
  live.

  Probe age and the reset timer now run on a monotonic clock. They had been
  differences of wall-clock `UnixNano` readings while the probe's own deadline
  is monotonic, so a forward wall-clock step of `HalfOpenProbeTimeout` (NTP
  correction, VM resume) declared a live probe stale and admitted a
  replacement, and a backward step held an open breaker open for the size of
  the step. Outcomes are also generation-aware: `OnSuccess`/`OnFailure` take
  the reservation the RPC ran under, and a reservation that no longer belongs
  to the current episode — a probe the wedge escape reclaimed, or a request
  admitted before the breaker opened — is dropped and counted as
  `staleOutcomes` in the breaker stats. Its late failure previously reopened
  the breaker under the replacement probe (a fail-open window), and its late
  success closed it past the probe budget. `openedAt` in the stats stays wall
  time for display. The same rule covers closed-state reservations: every
  reservation records the state episode it was admitted under, the episode
  advances on every transition (closed→open, open→half-open, half-open→closed
  or open, `Reset`), and an outcome counts only for its own episode. Without
  that, closed-state RPCs still in flight when the breaker tripped and then
  recovered fed their late failures into the new closed episode's threshold,
  and `FailureThreshold` of them reopened a just-recovered breaker.

  `cdr.timeout_sec` is bounded below (30s) but not above, and its conversions
  wrapped instead of saturating. At `9223372036` the deadline fits but
  deadline + 30s grace wrapped negative, so `HalfOpenProbeTimeout` fell to the
  90s floor and could reclaim a live probe; one second more and the
  seconds→duration conversion itself wrapped, giving the Sluice client and the
  per-call context a negative deadline that expired every `Sanitize` at once.
  Every conversion of the setting (client deadline, call context, breaker
  seed) and the probe-timeout arithmetic now saturate at the largest
  `time.Duration`; accepted values and the configuration surface are unchanged.

- The viewer-readable operator contract rendered **admin-only roster state**
  (SEC-DIAG-ROSTER-1). `GET /api/diagnostics` is deliberately `RoleViewer` — a
  management-plane health surface must not require admin — but the oversize
  admin-username row added in this window became the first contract row derived
  from the admin roster (`cfg.ListUIUsers`/`GetUser`/`UserHasTOTP`), which
  `GET /api/auth/users` gates at `RoleAdmin` on every method. With no role
  filtering in `apiDiagnostics`, a viewer or operator could read the affected
  account count, the longest username's byte length, that a legacy single-user
  login exists and is oversize, whether it is mirrored into the roster, that
  login's effective role interpolated verbatim, and **whether at least one
  affected account has TOTP enrolled**.

  The second-factor fact is the one with real attacker value: it tells a
  lower-privileged insider — or a stolen read-only monitoring session — whether
  a high-value administrator is single-factor, which is precisely the input to
  choosing a credential-stuffing or phishing target. Before the row existed the
  only signal was a one-shot boot log line, not reachable through the API at
  all, so this was a new cross-role flow (CWE-497/CWE-200/CWE-1220,
  OWASP A01:2021). `TestApiDiagnostics_NoSensitiveValues` did not catch it and
  is not vacuous — it is a secret-*material* wall (session-secret symbols, PEM,
  `/data/` paths, long hex runs) and identity metadata was outside its scope.

  `redactContractForRole` now withholds that detail below admin. The row stays
  **visible** at every role (code, `warn` status and the rolled-up verdict are
  unchanged, so monitoring and the SPA still see the condition) and only the
  roster-derived detail is withheld — hiding the row would conceal a live
  management-plane fault and is pinned by a control. The redacted message is a
  constant carrying no roster-derived value, an `ok` row is never redacted, and
  the decision is fail-closed by construction: the only input that un-redacts
  is a proven admin. No allow/deny decision, proxy path, or admission behaviour
  changes. **Operator-visible change:** viewers and operators now see this one
  row without its remediation text; sign in as an admin for the full
  remediation.

  **Review round (P1):** the first version wired the redaction into
  `/api/diagnostics` only, while `GET /api/health/explain` renders the same
  contract at the same viewer floor and returned it raw — a complete bypass
  through the alternate endpoint. Both renderers are now redacted, and a wall
  enumerates every caller of `buildOperatorContract` repo-wide so a third
  renderer fails the build until it is redacted or granted a stated exception
  (the support-bundle collector is the one recorded exception: a separate,
  admin-approved trust boundary that writes through the bundle redactor).

- The **rendered audit `Actor` is now bounded** (`boundAuditActor`, applied to
  every `AuditEntry` at the single audit write chokepoint `addAuditEntry` behind
  `auditAdd`, `store.go`).
  `truncateForAudit` was being applied by call sites to the audit **Object**,
  which made each one look bounded, while `auditEvent` derives the **Actor**
  independently and rebuilt `name + "@" + ip` from the session with no bound —
  so a CONFIGURED account name longer than the 64-byte cap (which
  `-user`/`auth.user` and `--reset-password` can persist, and which is
  deliberately never refused for its length) was retained full-length in the
  audit ring. Measured: a 300-byte name produced a 314-byte Actor. Low severity
  (the name is configured, not attacker-chosen: a retention bound, not an
  unauthenticated amplifier). Found by Codex review of the
  `auth.password_change.fail` entry added in this same window, whose first
  version claimed in its comment that the actor was "still truncated" and whose
  gate was named `AuditActorIsBounded` while asserting only on `Object`. The
  bound (`boundAuditIdentity`) keeps a 64-byte prefix plus the original length
  AND a short SHA-256 digest of the full name, so two distinct oversize accounts
  stay distinguishable in the trail. **`auditActor` itself stays the full,
  unbounded principal**: a first version of this fix bounded it, and Codex
  review showed that is not display-only — the MCP publication and approval
  handlers cast it to `approval.PrincipalID`, so two distinct admins sharing the
  bounded prefix and length compared equal and the second one's legitimate
  four-eyes approval was refused as self-approval. Non-audit consumers (MCP
  four-eyes and tool-trust, policy learning, CDR receipts, release dispatch,
  support recipients) therefore keep main's behaviour, and so does the PAC
  intent's `AuditActor`, which is bounded when its entry is rendered. A second
  Codex round found that a bound living only in `auditEventDiffID` was bypassed
  by every producer that builds an `AuditEntry` itself — the release
  `DispatchService` handed the full `auditActor` straight to `auditAdd` — so the
  bound moved to the one write chokepoint every producer reaches, the two direct
  `audit.Add` callers were routed through it, and `TestAuditActorBoundWall`
  fails if any non-test file in main or `internal/` reaches `audit.Add` another
  way or `auditAdd` stops pointing at the chokepoint. Gates: `auth_change_password_reauth_audit_test.go` asserts both rendered
  fields and that `auditActor` is unbounded, with a control requiring an
  ordinary name to pass through verbatim; `audit_actor_principal_test.go` drives
  the four-eyes publication flow with two colliding names (verified failing
  against the bound-at-`auditActor` tree) plus a self-approval control. **The
  rules: a gate must assert the property it is named for, and a length bound
  belongs to the rendering, never to a value something compares for identity.**

- The **cluster CA private key** backup completed SEC-SECRETWRITE-1. That sweep
  was scoped to the four key writers introduced in its own review window, so
  `backupCAFiles` (`enrollment.go`) — which predates it — still wrote
  `cluster-ca.key.bak` and `cluster-ca.crt.bak` with `os.WriteFile` on a fully
  predictable path, with both halves of the same defect reachable: the open
  follows a symlink planted at the path, and `perm` applies only on *creation*,
  so a `0666` file pre-created at `cluster-ca.key.bak` receives the key and
  stays world-readable. The asset is larger than any of the four already fixed —
  the cluster CA signs every Data Plane node certificate, so disclosure lets an
  attacker mint a node cert, impersonate a DP to the Control Plane and receive
  the full `ConfigSnapshot`, which carries `SessionHMAC` and the IdP secrets.
  Both writes now use `fileutil.AtomicWrite` (random `O_EXCL` temp beside the
  target, chmod + fsync, rename over it). The POSTURE is unchanged: the
  plaintext branch is still plaintext (the recorded CA-3 trade) and the
  encrypted branch already routed through `secret.SealToFile` → `AtomicWrite`;
  only the primitive changed. Gates: `enrollment_ca_backup_secretwrite_test.go`
  — 3 defect gates verified failing against the reintroduced `os.WriteFile`
  shape, plus 4 controls verified failing against a `backupCAFiles` that writes
  nothing, because deleting the dual-CA overlap recovery copy is the cheapest
  way to pass every defect gate.

- A **failed re-authentication on the admin plane is now audited**
  (SEC-REAUTH-AUDIT-1). `POST /api/auth/change-password` re-verifies the
  caller's current password, and by SEC-BASIC-1's own analysis it is the only
  credential check in the admin API that consults no lockout — a deliberate
  trade, since charging `loginLimiter` there would let a session holder lock
  themselves out of the login flow. But it audited only on SUCCESS, so the one
  unlocked password oracle was also the only silent one: a caller holding a
  stolen or hijacked session could guess the account's password at the mutating
  `apiLimiter`'s rate, indefinitely, with no trace in the compliance record —
  and the password is durable persistence that outlives the session being
  revoked (CWE-778 / OWASP A09:2021). The rejection now emits
  `auth.password_change.fail` with a bounded actor and object, deliberately
  NOT reusing `auth.password_change.refused` (which `refuseRosterChange` already
  uses for the persistence refusal — an operator must be able to tell "wrong
  password" from "the disk failed"). The lockout trade-off is unchanged; this
  adds the missing EVIDENCE and alters no authentication decision. Gates:
  `auth_change_password_reauth_audit_test.go` — 4 defect gates verified failing
  against the pre-fix branch, plus 3 controls, two of them verified failing
  against the obvious wrong fix of auditing unconditionally on entry.
- An explicitly logged-out session cookie was still accepted for up to one
  second (SEC-REVEXP-1). Two predicates decided whether a session's lifetime
  had ended and they disagreed in the fail-open direction: `Decode` accepts
  while `time.Now().Unix() <= s.Exp`, while the revocation list retained an
  entry only while `!time.Now().After(exp)`. Every production revocation
  expiry is a whole second (`revokeSessionCookie` stores `time.Unix(s.Exp, 0)`,
  `MergeRevocations` stores `time.Unix(e.Expiry, 0)`) and `time.Now()` carries
  a sub-second remainder, so for the whole wall-clock second numbered `s.Exp`
  the revocation was evicted — and `delete`d — while the cookie it named was
  still honoured.

  Reproduced against the real `Decode`: a session with `Exp == time.Now().Unix()`,
  revoked the way the logout path revokes it, reported `IsRevoked=false` and
  `Decode err=<nil>`. `ExportRevocations` applied the same test, so the hole
  also propagated: the entry vanished from the on-disk revocations file and
  from the next DP→CP gossip export on the same tick. The window is predictable
  to anyone holding the cookie, because `exp` is in it.

  There is now one oracle (`internal/session/revocation_expiry.go`) and the
  revocation list is the side that moved, because a revocation must outlive the
  session it revokes and never the reverse. `Decode` was deliberately left
  alone: tightening it would shorten every session and change the meaning of
  the `exp` claim this appliance signs into a cookie. The change can only
  retain an entry longer — by under one second — and never drop one sooner, so
  it cannot resurrect a session, refuse a legitimate logout, or unbound the
  list. Applied at every site that decided the question: `IsRevoked`,
  `IsUserRevoked`, `MergeRevocations` and **both** loops of
  `ExportRevocations`, which walks the token map and the username-keyed map
  separately. The first pass routed only the token loop through the oracle and
  left the account loop on the raw predicate; that omission and its gate are
  the entry immediately below.

  Gates: 9 new tests in `internal/session/revocation_expiry_test.go` — **7
  regression gates**, each measured to fail against the pre-fix predicate and
  pass after it (the differential against `Decode`, the map-level boundary, the
  persistence and cluster-merge paths, the username-keyed list that gates a
  deleted account, and a concurrent storm across all five entry points under
  `-race`), plus **2 controls** that pass under both predicates by design and
  are therefore not regression evidence: `UnambiguouslyPastEntriesStillEvict`
  (2 s / 1 min / 24 h old entries still evict — had it flipped, the fix would
  have made the list an unbounded leak) and `MalformedPeerExpiries` (`Expiry` of
  `0`, `-1`, `-(1<<40)` refused, none panics — widening retention must not
  widen what a peer can inject). An earlier revision of this entry claimed all
  of them failed pre-fix; that was wrong and is corrected here, because
  presenting a control as a regression gate makes the evidence irreproducible.

  One pre-existing assertion (`TestRevocationList_PastExpiryEvicts`) used a
  `-1ms` expiry, which is inside the current second and therefore no longer
  expired; it now uses `-1m` and the boundary it used to straddle is pinned by
  two of the new gates.

  Review of the rest of the in-flight change set — the IDNA memo, the urlcat
  lock-free read view, the config BOM fix, and four reported findings against
  branches this change does not own — is recorded in
  `docs/engineering/security-reviews/2026-10-11-in-flight-session-and-category-plane-window.md`.

- Distributed rate limiting could admit a request over the cluster-wide limit
  whenever a Control Plane broadcast landed in the middle of a decision.
  `AllowClusterAware` samples its clock before taking the shard lock and hands
  that instant to `FreshCount`; the gossip loop's `ApplyRemoteCounts` stamps
  the broadcast with its own `time.Now()`. A broadcast applied between the two
  steps therefore carried a stamp a few microseconds *ahead* of the decision's
  clock, `FreshCount` computed a negative age, and CHAOS-61's clock-rollback
  rule zeroed the remote half of the decision — the node decided on its local
  count alone and admitted (observed in CI as
  `TestDistributedAdmission_ProductionWiring` admitting the SOCKS5 leg, 6 local
  + 2 remote against a limit of 8, with gossip every millisecond).
  `ClusterFreshness` never had the defect because it loads the stamp and then
  reads the clock, so diagnostics reported "fresh" while enforcement treated
  the same instant as stale. `FreshCount` now re-reads the clock once, only on
  a negative age and after the stamp was loaded: a stamp still in the future
  against that read is a genuine rollback and stays stale (all 17 CHAOS-61
  gates unchanged); one that merely postdates the caller's clock is fresh. The
  steady-state hot path takes no extra clock read. Gates:
  `internal/admission/cluster_ratelimit_inflight_broadcast_test.go`
  (deterministic injected-clock gate RED on the previous code; an end-to-end
  gate through `AllowClusterAware` that caught 2 fail-open admissions in 5000
  on the previous code; and the rollback control).

- The Control Plane → data-plane snapshot apply replaced the IP filter by
  storing a freshly built filter into the package-level `ipf` handle, which
  `proxy.go` and `socks5.go` read on every request with no synchronization
  (RISK-030). That is a data race on the first admission gate of an inline
  gateway — undefined behaviour under the Go memory model — reproduced with
  `go test -race` on main. The apply now replaces the live filter's contents in
  place through the new `IPFilter.Replace`: one writer lock, one immutable view
  publish, so a lock-free reader observes the previous configuration or the new
  one and never an intermediate, and the handle itself is never written after
  its declaration (the posture `rl` and `bl` already had). No allow/deny verdict
  changes: a differential gate compares every mode, including the fail-closed
  corrupt one, against the previous fresh-filter shape. A source wall now
  rejects any production reassignment of `ipf` or `rl`, and the snapshot test
  fixtures bind fresh owners into both handles instead of restoring the object
  the apply mutated. Gates: `controlplane_snapshot_ipf_race_test.go`
  (`TestRISK030_*`, RED under `-race` against the previous code),
  `TestIPFilterReplace_*` and the `Replace` republish case in the IPFilter
  mutator inventory.

- Deleting or disabling an identity provider revoked nothing it had already
  minted (**CHAOS-88**, register row **AU-2**). A `ps_session` cookie carries
  the asserting profile's id and **the groups that provider asserted**, and
  `resolveRequestAuth`'s session arm read all of it straight out of the
  verified cookie without consulting the provider — so a browser holding such a
  cookie kept its subject and groups for the rest of the session lifetime
  (8 hours by default, up to 7 days at a raised TTL) after the operator removed
  the federation. Those groups feed `policyStore.Evaluate` directly, so
  group-scoped **allow** rules kept matching for a provider that was gone, while
  `idpRegistry.Delete` answered `204` and the change was audited as a successful
  `idp.delete`.

  The asymmetry was inside one function: the `Proxy-Authorization: Basic` arm
  twenty lines below consults `EnabledCredentialProviders()` on every request,
  as does every other registry consumer — the session arm was the single
  outlier.

  Fixed as **derived state, not a revocation event**: `sessionProviderLive`
  (`session_provider_bounds.go`) asks the registry per request whether the
  session's profile still EXISTS and is ENABLED (`IdPRegistry.ProfileEnabled`),
  and a refusal degrades to exactly "no cookie" — the client is re-challenged
  through the existing no-credential dispatch. Only an explicit delete,
  disable, or removal by a registry replacement revokes: an IdP that is
  unreachable — a provider that failed to compile, or one retired at the
  metadata staleness ceiling — is degraded availability, not revocation, so a
  node restarted during an IdP outage does not log out that IdP's sessions. A `RevokeProvider` entry was deliberately
  not added: the admin handler is only one writer of the registry
  (`ReplaceAll` is also reached from config import, config-version rollback and
  the CP→DP snapshot), whereas the provider set is already durable and already
  synced fleet-wide, so the absence *is* the revocation and needs no
  persistence, no gossip, and no expiry.

  **That "already synced fleet-wide" claim was itself false for the one case an
  operator reaches for, and is fixed here too** (register row **AU-64**,
  §50.6d). `ConfigSnapshot.IdPProfiles` carried `omitempty`, so a Control Plane
  whose registry had just become empty serialised no `idp_profiles` key at all;
  the Data Plane read that as "absent — keep what I have" and skipped. Deleting
  the **last** identity provider therefore left it stored, enabled and live on
  every Data Plane node: its sessions kept authenticating with their asserted
  groups for the full TTL, **and new logins through the removed federation kept
  working**. Removing a provider while another remained always propagated, which
  is why it was invisible outside a single-provider deployment. The field now
  omits `omitempty` and its `config_surfaces` row is `semNilSkipEmptyWipe` +
  `WireWipeCapable`, which also brings it under
  `TestConfigSurfaces_SnapshotWireWipe` — the wall that exists for exactly this
  bug class and had skipped it because the row was labelled `semValidatedSkip`.
  The apply path already distinguished the two cases, so no logic changed: an
  empty list is an explicit clear, while a **missing** `idp_profiles` key still
  means "absent, keep what I have" — which is what an older Control Plane sends
  and what an unenrolled caller receives, since the field is redacted to nothing
  and a node polls `GetConfig` before enrollment completes.

  Sessions naming `"local"` (the admin-UI cookie, which has its own roster
  backstop) and pre-`pvd` legacy sessions are never refused. A session's
  provider must match an enabled profile id EXACTLY, the bare id every
  interactive provider stamps. An earlier shape also accepted the
  prefix-stripped spelling, which let a cookie from a removed `saml:corp`
  profile ride an unrelated enabled `corp` profile (AU-70).

  **Re-enabling or re-creating a provider under the same id no longer revives
  the sessions it minted** (register row **AU-65**, §50.6f). With the check
  being pure "is this profile enabled right now", disabling a compromised IdP
  and re-enabling it within the session TTL brought every pre-incident cookie
  back, with the groups it carried. A profile now holds a server-owned session
  cutoff, `sessionsNotBefore`, stamped when the profile is created (including
  a re-create under a deleted id) and when it goes from disabled to enabled.
  Session cookies now carry their mint time (`iat`), and a cookie minted
  before the cutoff is refused. Nothing else moves the cutoff: not an edit,
  not a disable, and not an unreachable or retired IdP. Existing profiles
  carry no cutoff, so the upgrade logs nobody out. The cutoff reaches every
  node through the existing configuration snapshot. It is visible read-only
  on `GET /api/idp/{id}` and in the `idp.update` / `idp.create` audit diff.
  An older release ignores it.

  **Operator-visible:** `culvert_session_provider_revoked_total` (always
  emitted; counts *requests*, not sessions), `sessionProviderRevoked` on
  `GET /api/stats`, a banner on the Identity Providers panel, and a
  rate-limited `AUTH_SESSION_PROVIDER_REVOKED` log line carrying the cumulative
  count. A step that settles after removing a provider is expected; a count
  that keeps climbing means clients are not re-authenticating. Runbook:
  `docs/operator/identity-provider-revocation.md`.

  **Request-forgery barrier on the OIDC discovery fetch.**
  `fetchOIDCDiscoveryOverNetwork` passed its raw, caller-supplied URL to
  `http.NewRequestWithContext` while every check in the function measured the
  *parsed* url beside it — functionally equivalent, since the parsed value came
  from that same string, but it left the fetched value outside the checks and
  raised a critical CodeQL `go/request-forgery` alert. It now mirrors the SAML
  fetcher exactly: a `MatchString` shape barrier on the raw value, and the
  request built from the parsed url. A structural wall
  (`idp_fetch_barrier_test.go`) now pins both properties on *both* fetchers, so
  the SAML/OIDC pair cannot drift apart again — it had produced four findings
  that way.

  **Recorded, not fixed:** there is still no lever to revoke a single federated
  subject — `RevokeUser` has one caller, the local account-delete handler, and
  no admin route (new register row **AU-63**).

- A read-only **viewer** could read the HA join token and from it obtain the
  **cluster CA private key** (SEC-HATOKEN-1). `GET /api/cluster/ha` is gated at
  `RoleViewer` — correctly, it is a dashboard — and on a leader it
  unconditionally included `deploy_cmd`, which interpolates the live
  `--ha-token` plus the gRPC address and the CP TLS cert/key/CA paths. That
  token is the *sole* credential for the `HASync` RPC (`VerifyToken` is the only
  gate, and the CP listener uses `tls.VerifyClientCertIfGiven`, so no client
  certificate is required), and `HASync` answers with the exported cluster
  state, the full published `ConfigSnapshot`, and the cluster CA private key
  wrapped under PBKDF2 of *that same token*. With that key an attacker mints
  node certificates the Control Plane trusts and enrolls as a data plane. The
  field is now suppressed per role rather than by raising the route's `MinRole`,
  which would have removed the HA panel from operators and viewers.

  The admin UI needed the same fix on its own side: the HA panel's
  `<pre id="ha-deploy-cmd">` was only ever *assigned* when a response carried
  `deploy_cmd` and never cleared, so in a single tab an admin who opened the
  Cluster panel and logged out left the join token in the DOM — and in the
  click-to-copy handler — for whoever signed in next. Three guards now close it:
  the render path clears on an absent field, `applySession` clears on any
  non-admin session, and the write re-checks the current role — `loadHA` is
  async, so an admin response still in flight could otherwise resolve after the
  session changed and write the token back into the DOM that had just been
  cleared.

- Host-header case variation evaded every country-scoped **deny** rule
  (SEC-GEOHOST-1). `geoHostKey` stripped a port and nothing else — no
  lowercasing, no IDNA, no trailing-dot trim — while `matchDestNorm` hands the
  country branch the raw host; its comment claiming country checks "normalize
  internally" was false, and every other destination matcher (blocklist, urlcat,
  policy FQDN) already normalized. Each spelling was a distinct host→IP cache
  key and the warm is off the request path, so every first request missed, the
  rule did not match, and evaluation fell through to a lower-priority allow. A
  19-character hostname has ~2^15 spellings, so the supply of misses is
  unlimited, and DNS is case-insensitive so the connection still reached the
  blocked destination. `geoHostKey` now returns `hostutil.NormalizeHost`, which
  is the chokepoint all four call sites share, closing case, trailing-dot and
  IDN U-label variance at once while passing IP literals through verbatim.

- A matched rule carrying an **action this build does not dispatch** was
  ALLOWED, and shadowed every deny rule beneath it (SEC-POLICYACTION-1).
  `applyPolicyDecision`'s `switch match.Action` had no `default:`, so an
  unrecognized action fell through to the trailing `return "OK", false`: the
  request proceeded, no decision was recorded, and because the scan is
  first-match-wins, no lower-priority rule was consulted. One such action on a
  priority-1 `destFqdn: "*"` rule disabled the whole rulebase under it. `Action`
  was validated only on the API ingress path, so `PolicyStore.Load` (the
  operator-managed policy file) and `PolicyStore.ReplaceAll` (the CP→DP snapshot
  apply and replace-mode import) installed one verbatim — reachable from a
  mixed-version cluster, a restored backup or a renamed action without any hand
  editing. Now fail-closed on both sides: `applyPolicyDecision` resolves the
  action through `canonicalPolicyAction` and blocks when it cannot, and
  `policyRulePersistable` refuses to install such a rule — both halves, because
  blocking at dispatch *without* dropping at install would turn a rule that
  previously allowed into one that blocks and shadows everything beneath it.

  `canonicalPolicyAction` is deliberately tolerant in two ways, neither ever
  more permissive than the pre-fix fall-through: **case is folded**, because
  policy files carry lowercase spellings and pre-fix `"allow"` was allowed (it
  still is, while `"drop"` and `"block_page"` now block where they previously
  allowed); and **unset is not unrecognized** — an empty action resolves to
  `Allow`, exactly what the fall-through did, so no deployment's traffic changes
  direction. The hole being closed is the version-skew case, which is never
  empty. The API ingress validator keeps its exact-spelling contract, because
  ingress refuses sloppy input at the door while this decides what to do with
  data already on disk. The sibling gate in the same engine already behaves this
  way: `IPFilter.Allowed` denies all traffic on an unrecognized mode.

- A policy file the load gate refused **in full** read downstream as "no policy
  configured" and flipped the startup default action to passthrough
  (SEC-POLICYDROP-1). With `proxy.default_action` unset, the derivation in
  `loadRewriteAndDefaultAction` selects `allow` for an empty rulebase and `deny`
  for a non-empty one — and the shim fed it `len(policyStore.List())`, the
  **installed** count. Because `PolicyStore.Load` drops the rules its
  fail-closed gate refuses, and `initPolicy` runs before
  `initRewriteAndDefaultAction`, a file whose every rule was refused installed
  nothing, counted zero, and turned the gateway into an open forward proxy on
  restart. The composition is the defect: a gate refusing one fail-open *rule*
  produced a fail-open *default*. Fixing SEC-POLICYACTION-1 made it reachable
  from the most plausible shape of all — a hand-written or downgraded-binary
  policy with one consistently wrong action spelling — so for that
  configuration the fail-closed fix alone would have admitted strictly more
  traffic than the defect it closed. The older `SubjectMatch` and invalid-auth
  refusals could empty a rulebase the same way.

  `PolicyStore.ConfiguredRuleCount()` now reports installed **plus** refused
  (banked per load by `droppedOnLoad`, cleared by a clean reload, untouched by a
  load that failed to read or parse), and the shim passes it. `Load` also emits
  one aggregate warning when it refused anything, since the per-rule warnings
  said what was dropped but not what it meant for the posture. The loader's own
  logic is unchanged — it was always correct for the question it was asked, and
  only the question changed — and an explicit `default_action` still wins in
  both directions. Rejecting the load outright was considered and not taken:
  `initPolicy` escalates a `Load` error to `logFatalf`, so one unrecognized
  action in an operator's file would become a boot failure, which is an
  availability decision for the product owner rather than a regression fix.

- An **unauthenticated** `POST /api/auth/logout` wrote attacker-chosen,
  **unsigned** entries into the persisted and cluster-gossiped revocation list
  (SEC-REVOKE-1). `apiAuthLogout` discarded `decodeSession`'s error
  (`sess, _ :=`) and then called `revokeSessionCookie` unconditionally — and
  that function does its own base64+JSON decode with no signature check, on the
  stated premise that the "HMAC [was] already verified by decodeSession", which
  was false on exactly this path. The route is on the public allowlist, so a
  cookie of the shape `base64({"sub":"…","exp":9999999999}).garbage` inserted a
  permanent entry (the expiry is attacker-chosen and eviction is lazy-on-expiry)
  into an unbounded map. `SaveRevocations` then rewrote the whole revocations
  file on every request — O(n) per insert over a set the caller is growing — and
  the cluster revocation sync gossiped the entries to every node, which merged
  and persisted them. The admin server sets no `MaxHeaderBytes`, and the 1 MiB
  `MaxBytesReader` bounds the body rather than the `Cookie` header, so each of
  the 60 requests/min/IP the API limiter allows could carry ~1 MiB of
  permanently retained key. The revocation write now requires a cookie whose
  HMAC actually **verified** — and deliberately not an *admissible* session: a
  token this build refuses (a deleted user's, or one minted for the proxy plane)
  is still a token the appliance signed, and revoking it is right. A signed
  token can only revoke itself, and whoever holds it could already use it. What
  must not be revocable is a payload nobody signed. Clearing the cookie stays
  unconditional and the answer stays 200, so a browser holding a junk cookie can
  still get rid of it and the endpoint is not an oracle.

- A **partial** `POST /api/security` silently disabled the per-IP rate limiter
  and persisted the change (SEC-SECPARTIAL-1). `rateLimitRPM` was a plain `int`
  guarded by `if body.RateLimitRPM >= 0`; an absent JSON field decodes to `0`
  and `0 >= 0` is always true, so every body omitting it called
  `rl.Configure(0, …)` = disabled, after which `adminSettingsSave` and
  `saveConfigVersion` made it durable. The endpoint's own published contract
  declares the body a "Partial update — supply only the fields to change" with
  `rateLimitRPM` optional, every other field honoured that, and three of the
  shipped admin UI's buttons send exactly such bodies (`{ipAdd}`, `{ipRemove}`,
  `{ipFilterMode}`) — so adding one IP to the IP filter turned off proxy rate
  limiting. The field is now a `*int`, so absence means unchanged and an
  explicit `0` still disables; a negative value is refused with 400 **before**
  any field is applied, where it was previously ignored in silence.

- Node-local key material was written with `os.WriteFile` on a predictable
  path, which follows a planted symlink and inherits a planted file's mode
  (SEC-SECRETWRITE-1). Four writers introduced in this window were affected:
  the upstream credential KEK (`.upstream_cred_key`, which unseals every
  parent-proxy password), the webhook KEK (`.alert_webhook_key`), the request
  history PBKDF2 salt (`<history>.salt`), and the CDR mTLS client bundle staged
  at `<bundle>.{crt,key}.tmp`.

  Both halves were reproduced against the tree. `os.ReadFile` on a **dangling**
  symlink reports `fs.ErrNotExist` — exactly the condition every mint treats as
  "no key yet" — so planting a link at a key path steers control flow into the
  mint branch and then redirects the write out of the state root entirely. And
  `perm` applies only on *creation*, so a `0666` file planted at
  `client.key.tmp` receives the CDR client private key and stays
  world-readable, no symlink required. In the escape case the appliance
  believes it persisted a key: remove the target and every sealed upstream
  credential becomes `credentialState: unusable`, no parent is eligible, and
  the pool fails **open to DIRECT egress** — the parent-proxy chain bypassed.

  The three mints with no rendezvous requirement now use `fileutil.AtomicWrite`
  — the repository's existing durable-write chokepoint, already used for the
  policy-learning subject key — whose `rename(2)` *replaces* a planted link
  rather than writing through it. `installRenewedPEMs` cannot: its `.tmp` names
  are a deliberate rendezvous `finishStagedRenewal` looks up by path at the next
  boot, so it uses the new `fileutil.WriteFileExclusive`, which clears any
  pre-existing entry and creates with `O_EXCL` at the requested mode (and
  fsyncs, which makes that function's existing "never a half-written file"
  promise true). No path, content or mode on disk changes; only the branch that
  *creates* a file is affected. Gates: 26 across five files, every defect gate
  verified failing against the verbatim `os.WriteFile` shape, with controls
  pinning that a stale rendezvous file is still superseded (refusing it would
  wedge CDR renewals after the first crash), that SEC-WHSIGN-1's "a failed
  decrypt never mints" and CHAOS-62's `ErrSaltUnusable` refusal are unchanged,
  and that 120 racing writers never leave a torn file. Review:
  `docs/engineering/security-reviews/2026-09-22-resilience-sweep-and-upstream-v2-window.md`.

- A role string this build does not enroll became FULL ADMIN
  (SEC-RBAC-ROLE-1). `POST /api/auth/users` validates the role it is given,
  but `LoadUIUsersFile` — the door the same roster arrives through from disk —
  validated nothing and stored `role` verbatim. `VerifyUIUser` then returned
  that value on a successful login, `apiAuthLogin` minted a genuinely signed
  session with it, and `uiAuthMiddleware`'s backwards-compatibility branch
  promoted it: the branch was written for the pre-RBAC *empty* role but keyed
  on `!role.HasRole(RoleViewer)`, and because `rolePriority` is a map whose
  unenrolled keys read as 0, that predicate is true of *every* unrecognized
  string — so `"read-only"`, `"Admin"` and `"superuser"` all resolved to
  `RoleAdmin`, on every request, for the full session TTL, with
  `/api/auth/status` reporting `role: admin` to match. Nothing is forged; the
  appliance signs the cookie itself. The reachable sources are the ordinary
  raw-persistence ones: restoring a backup taken by a newer build that enrolls
  a role this one does not, a hand-edited or partially-corrupted
  `ui_users.json`, or any future writer that bypasses the admin API. Fixed at
  all three layers — `HasRole` now refuses an unenrolled *requirement* (which
  also closes a latent hole where `MinRole: RolePublic` or a typo in
  `ui_routes_meta.go` would have admitted a viewer to an elevated method),
  `LoadUIUsersFile` clamps an unenrolled non-empty roster role to `viewer`
  rather than dropping the account, and the session resolver splits the compat
  branch so `""` still means admin for pre-RBAC deployments while every other
  unenrolled value is refused with a 401 and a cleared cookie. The clamp is
  surfaced as `culvert_admin_roster_role_clamped_total` and as
  `adminRosterRoleClamped` on `/healthz` and `/api/stats` when non-zero. The
  earlier names `culvert_ui_roster_role_clamped_total` and
  `uiRosterRoleClamped` (T-64) are still emitted with the same value as
  deprecated aliases for one release window.

- Session revocations did not survive a restart and did not reach the cluster
  (CHAOS-68). A Culvert session cookie is self-contained and is trusted on its
  HMAC alone — nothing re-consults the user roster on a request, and the admin
  role is read out of the cookie — so the revocation list is the only way to
  withdraw authority from a session that is already issued, for up to seven
  days. Four defects: an account-level revocation (`DELETE /api/auth/users`)
  was written only to memory, so an ordinary restart resurrected a deleted
  account's live sessions; it was never gossiped either, so on a cluster only
  the node that served the delete stopped honouring the cookie — including for
  identity- and group-scoped proxy policy, not just the admin UI; the Control
  Plane, which is the node the admin UI runs on, neither contributed its own
  revocations to the fleet nor applied what it received, so a logout performed
  on the Control Plane propagated nowhere; and a corrupt revocations file
  booted the node with an empty list behind one log line, after which the next
  save overwrote the evidence. Both revocation kinds now reach disk and the
  fleet, the Control Plane participates in both directions, and a corrupt file
  is quarantined through the existing `state_file_corrupt` path — including a
  document whose top-level value is the JSON literal `null`, which parses
  without error into an empty list and so used to be accepted silently. A
  revocation save that fails transiently is retried on a later cluster sync
  rather than skipped because the entry is already in memory — on an HA standby
  the replicated bundle is the only writer, so without the retry the volume
  could be repaired and the revocation still never reach disk. A backing file
  that disappears after startup — deleted, or carried off by a replaced mount —
  is likewise rewritten on the next sync instead of leaving the in-force
  revocations in memory only; nothing observes such a disappearance on its own,
  because no write is attempted and so no failure is recorded. The
  persisted document remains a JSON array so an older binary still parses the
  token revocations it understands.

  A revocations file that could not be READ is no longer overwritten. It is
  deliberately not quarantined, because its contents may be intact behind a
  transient permission or I/O fault — but the process boots with an empty list,
  and the first logout, account deletion or cluster sync used to rename a
  complete file over it. `AtomicWrite` needs only the parent directory to be
  writable, so an unreadable file in a writable directory was silently replaced
  by the few revocations that node happened to know about, and the operator's
  own remedy then loaded the truncated file. Saves are now refused while the
  file is unread; revocations applied in the meantime are enforced in memory,
  counted by `culvert_session_revocation_persist_refused_total`, and reported on
  the diagnostics row, which is the size of the re-apply job. A refusal is not
  counted as a write failure — no write was attempted and the volume may be
  healthy.

  A corrupt revocations file that could not be moved aside is no longer
  overwritten either. The quarantine's own failure message warned that "the
  next save WILL OVERWRITE it" and that warning was the only mitigation; the
  boot path now checks whether the rename succeeded and refuses writes when it
  did not, so the only copy of the damaged file survives until an operator can
  take it. And a revocations directory that disappears is no longer reported as
  durable: a deleted file is recreated by the next save, but a deleted parent
  directory cannot be, and the metric, the cluster API and the diagnostics row
  said otherwise until some later write happened to fail.

  The HA state bundle now stays inside the CP↔DP gRPC frame. That bundle is one
  message carrying the published config, the CA material, the cluster state and
  the leader's revocation set; the config alone may reach 120 MiB against a
  128 MiB frame, and the revocation set is the only member with no cap of its
  own. An over-size message is rejected wholesale, so the standby would lose the
  config, the CA material, the cluster state and the same revocations, with
  failover readiness gone until entries expired. The leader now trims the
  revocation set to fit — account revocations first, then longest-remaining-life
  — and reports it on two series that answer different questions:
  `culvert_ha_bundle_revocations_subset` is a gauge saying whether the standby
  is holding a subset **right now** (alert on this one; it also drives the
  `haBundleRevocationsDropped` field on `/healthz`, present only when non-zero)
  and `culvert_ha_bundle_revocations_dropped_total` is the cumulative
  magnitude. HA sync keeps working through a trim, so every other surface stays
  green. Both present-tense surfaces clear on their own once a later bundle
  carries the complete set — the usual outcome, since revocations are
  replicated only until their session expires and the trim keeps the
  longest-lived entries, so the dropped tail is the part that ages out first. A
  bundle that is over budget with no revocations left to give back is logged
  instead, because the overflow is then the config's and no trim can repair
  it. The bundle's byte budget is derived from the 128 MiB transport frame
  (127 MiB) rather than from the 120 MiB cap on the config it carries — set to
  the latter, a config published at its own limit consumed the whole budget and
  every revocation was dropped, which is the case the trim exists for.

  A repeat logout can now repair a revocation whose save failed. Logout
  authenticates the cookie before writing anything, and previously did so
  through the decoder that rejects an already-revoked token — so retrying a
  logout after a transient write failure was refused before it could reach the
  save. On a single node that was terminal: every other path that rewrites the
  file is driven by a cluster peer, so the node stayed degraded until some
  unrelated revocation occurred and a restart brought the logged-out cookie
  back. Clicking Log out again now repairs it. The retry writes only while
  durability is actually in doubt, so it cannot be used to force writes on a
  healthy node, and an unsigned cookie still writes nothing.

  This work is reconciled with the public-logout admission plane (CHAOS-73,
  listed above). Logout authenticates the cookie through `RevokeVerified`, and
  every revocation save (logout, account deletion and all three cluster merge
  paths) now goes through one save coordinator. A failed save on any of those
  paths therefore marks a retry as owed. The replayed-logout repair also covers
  a revocations file that disappeared after it was written, and a refused save
  (the file could not be read at boot) is counted once instead of being retried
  on every replay. User-level revocations from a cluster peer or from the
  on-disk file get the same size, expiry and count limits as token revocations,
  and the Control Plane bounds their username field. Every refusal is counted.
  The `session_revocation` diagnostics row combines both planes' checks, in this
  order: durability failures, then dropped or unverifiable entries, then the
  unconfigured-default warning.

  A Control Plane leader also repairs its own revocations file. Every repair
  path is driven by a peer, so a leader with an HA standby and no data-plane
  nodes calling in received nothing and its file could stay missing until the
  next logout. The diagnostics remedy has been corrected to match: a sync
  rewrites the file only on a node that receives revocations.

  The persist-failure counter is reported as failed save attempts rather than as
  affected revocations. It increments once per failed save, and both the startup
  probe and the cluster retry loop attempt saves on an unchanged list, so one
  fault could appear as hundreds of affected sessions and overstate the
  operator's re-application scope. The diagnostics row now names the attempts as
  the age of the fault and the in-force token and account counts as what a
  restart would actually lose.

  The two ways a load can fail now carry the recovery action that matches each.
  A file that was read and would not parse is quarantined and has a restorable
  `.corrupt.*` copy; a file that could not be read at all (permissions, I/O, a
  mount that went away) is deliberately left alone, so it has no such copy — and
  the diagnostics row used to print the quarantine remedy for both, sending an
  operator after evidence that was never produced. The read-failure row now
  names the permission/mount repair, and says that the unread file's contents
  stay recoverable only until the next logout or account deletion on that node
  replaces it.

  A revocations path that cannot hold a write is reported with the action that
  repairs it. Three conditions make every save fail — the parent directory is
  gone, a path component is a regular file, or the path is itself a directory —
  and they need three different remedies: restore the mount, clear what is in
  the way, remove the directory at the target. The second and third used to read
  as healthy (the checks for "does not exist" do not match a path component that
  is a file, and a directory at the target stats cleanly, so neither the missing
  file nor the missing parent check fired) while every save was lost and a
  restart discarded the in-memory list. All three are now detected and the
  diagnostics row names the one that applies; a condition that cannot be proved
  (a permission or I/O error rather than a definite absence) still reports
  nothing, because only definite evidence may move a surface whose claim is that
  a revocation applied now would survive.

  The read-failure row scopes the re-application job to the revocations actually
  in force. It had reported the refused-save counter, which counts attempts: an
  entry that later expires is dropped from the live set while the counter never
  decreases, and a repeated logout of one cookie increments it again. Nothing is
  loaded from the file in that state, so the in-force token and account counts
  are exactly what this boot applied and what a restart would lose — the same
  correction already applied to the persist-failure row. The runbook's metric
  table and its two recovery procedures, the counter's own documentation and the
  `/metrics` help text now all say the same thing, so an operator reading any of
  them is sent to the live counts for the re-application scope and to the
  counter only for the magnitude of the incident. The counter's unit is stated
  correctly for the first time, too: it counts revocation *entries*, and one
  refused save can add more than one, because the cluster merge charges every
  entry it had added while the logout and account-deletion paths charge one.

  `culvert_ha_bundle_revocations_subset` now says what it can observe. The gauge
  is recorded while a bundle is being marshalled — before it is delivered and
  before the standby applies it — and HA bundles are pulled with no
  acknowledgment, so a cancelled response or a failed apply leaves the standby
  short while the gauge reads zero. Its help text and the runbook's alert
  guidance say so and point at the HA sync freshness signals, because an
  operator reading it as delivery could treat a promotion as safe.

  A revocations path that cannot hold a write is now diagnosed ahead of the
  failures it causes. A directory at the configured path makes the boot read
  fail with a code that is not corruption, so the node reported that the list
  could not be read and told the operator to check permissions and the mount and
  restart — which fails identically — while claiming the file was left in place
  and its contents might still be intact, of a path holding no contents. Writes
  are fenced in that state, so nothing was ever persisted, behind an instruction
  that could not work. A definitively unusable path now takes the diagnostics
  row ahead of every load or write failure, because it is the cause of them and
  carries the only remedy that applies; a fault that cannot be proved still
  reports nothing and leaves the row to the generic branches.

  Recovering from a corrupt revocations file no longer destroys the revocations
  made since boot. The quarantine frees the path, so writes are not fenced and
  the next logout or sync creates a fresh file holding those entries — and the
  documented repair was to move the repaired file back, which replaced them.
  The procedure now records the live counts first and merges rather than
  overwrites, keeping the later expiry where an entry appears on both sides. The corrupt-file recovery procedure also no longer suggests
  disabling the compromised account as an interim step: administrator accounts
  have no disabled state, so deleting the account — which the procedure already
  covers — is the only action that answers.

  Counting revocations no longer deletes one a second before the cookie stops
  being honoured. The live-count helper behind the metrics gauges, the
  diagnostics row and the cluster revocations API pruned expired entries on a
  test that disagreed with the cookie verifier: session expiries are whole
  seconds while the clock carries a sub-second remainder, so for the whole
  second an expiry names, the prune considered the entry gone while the verifier
  still accepted the cookie. A metrics scrape landing in that second therefore
  destroyed the revocation and the logged-out cookie authenticated again for the
  rest of it. The prune now uses the same shared expiry test as the verifier, so
  an entry survives for exactly as long as some cookie could still be accepted.

  The corrupt-file diagnostics row now gives the same recovery action as the
  runbook. The procedure was corrected to require merging the quarantined copy
  with the file written since boot, keeping the later expiry on a collision,
  because a successful quarantine leaves writes unfenced and a plain restore
  replaces the revocations applied in the meantime. The diagnostics row — which
  an operator reads first — still said to restore and restart.

  Revocation persistence remains opt-in (`-revocations-file`) and is not
  changed here, but it is no longer silent: a new `session_revocation`
  diagnostics row and `culvert_session_revocation_*` metrics report whether a
  revocation applied on this node would survive a restart, and the row names
  the coupling that makes the default dangerous — a stable session signing key,
  which every clustered deployment configures, is what lets a cookie outlive
  the restart that discards its revocation. Operators running a cluster should
  set `-revocations-file`. See `docs/operator/session-revocation.md`.

- The proxy/portal logout did not revoke the session it ended (CHAOS-68,
  AU-29). `/auth/logout` cleared the cookie and nothing else — which is a
  request to the browser, not a withdrawal of authority — so the token stayed
  valid until its natural expiry and a retained or stolen copy replayed
  against this node or any other in the fleet. This is the proxy session,
  which feeds identity- and group-scoped policy on the data plane, so the
  window was an enforcement gap rather than an admin-console one; the admin
  logout had always revoked. Both paths now revoke.

  Closing it required hardening the shared helper first (AU-30):
  `revokeSessionCookie` read the expiry out of the cookie without verifying
  its signature, and both logout routes are on the public allowlist, while the
  revocation map is uncapped, each entry expires at a time taken from the
  cookie, and every call writes the whole list to disk and gossips it
  fleet-wide. One unauthenticated caller could therefore mint arbitrarily many
  effectively permanent entries across the fleet. The cookie is now
  authenticated before anything is revoked; a genuine logout is unchanged.

- Revocation durability was reported from configuration rather than evidence
  (CHAOS-68, AU-31). A configured-but-absent revocations file counted as a
  clean first run, so the diagnostics row, the cluster API and the metric read
  healthy even when the parent directory was missing, read-only or otherwise
  unwritable and the first save was certain to fail — the fault surfaced only
  when some operator's logout, hours later, happened to be the first write.
  The node now proves the path at startup by writing the file, so a bad path
  degrades at boot. This covers an existing file as well as an absent one: a
  file that is present and parses proves only that the path is readable, so a
  volume remounted read-only still reported durable until the first logout
  failed. The startup write is deliberately skipped when the file could not be
  read or could not be parsed — the content may be intact behind a transient
  fault, or be about to be quarantined, and writing would destroy it.
- An unauthenticated client could park a gateway core for minutes with one
  request by choosing a very long destination host (CHAOS-69, register rows
  PX-21/PX-23/PX-24/PX-25). The destination authority is written by the client,
  `net/http` admits its 1 MiB default of request line plus headers, and nothing
  bounded it. It was copied verbatim into the process log and the durable
  request-log entry — a 256 KiB host wrote 262,228 bytes to a rotating file that
  keeps one archive — but the copy was the smaller half: the authority is also
  walked label by label by every destination matcher, and two of those walks are
  quadratic in its length. The URL-category store probes every suffix beginning
  just past a `.` against its reverse index, and the Layer-2 community feed
  (enabled by default in the shipped compose file) opens one BadgerDB read
  transaction per label. Measured through the real request path with one
  ordinary category-group rule present: 4 KB of host cost 19.6 ms, 16 KB cost
  260 ms and 64 KB cost **3.94 s** of CPU — so roughly sixteen minutes at the
  1 MiB header default, inside the request goroutine, holding the connection and
  a per-IP connection slot, and spent *before* authentication. Roughly 256 KB/s
  from one client saturated a four-core gateway, and the three front-door
  limiters ship disabled. The same value was also retained as a top-hosts map
  key, whose 10,000-entry cap bounds the entry count and never bounded the key
  size (about 10 GiB of heap at the cap with megabyte keys), and reached the same
  quadratic lookup from two viewer-role admin endpoints.

  The destination is now bounded in two tiers, because the DNS limit governs the
  *canonical* form of a hostname rather than the bytes on the wire: a **1024-byte
  pre-cap on the raw authority** at the entry point, ahead of every sink and every
  matcher (in particular ahead of the IP filter and rate limiter, which both write
  the host into the request log), and a **253-byte bound on the normalized A-label
  form** at the existing canonicalization gate. The raw tier has to be generous
  because an internationalized domain name *shrinks* under IDNA — `é`×40 in four
  labels is 323 raw bytes and 187 canonical, and the widest legitimate case is 883
  raw to 251 canonical — so a raw bound at the DNS limit would have refused
  ordinary international destinations with a 400; its value is derived from the
  maximum Punycode expansion and re-measured against the shipped normalizer by
  test. The canonical tier is what keeps that generosity from being a hole, since
  dot-dense ASCII does not shrink and is therefore refused. A refused request
  answers 400 without echoing the value, creates no state, and is counted by
  `culvert_proxy_oversize_host_rejected_total` with a rate-limited log line naming
  the length and the tier rather than the value. Operator runbook:
  `docs/operator/destination-host-bounds.md`.

- An ordinary password change silently destroyed the account's TOTP second
  factor (SEC-TOTP-1 / RISK-029). `apiAuthLogin` refuses to issue a session for
  an enrolled account until `verifyLoginTOTP` accepts a code, so the enrolment
  is a real second factor whose purpose is to survive a password compromise —
  but `Config.SetUIUser` and `Config.SetAuth` assigned a freshly-built
  `uiAdminUser` record over the stored one, so every credential write dropped
  `totpSecret`, `backupCodes` and `totpLastCounter`. The removal was durable
  (the next roster save persisted it), carried no audit entry naming the
  de-enrolment, gave the account holder no signal, and required no proof of
  possession of the authenticator. Whoever held the current password could
  therefore permanently remove the control that outranks it, turning a
  temporary session or credential compromise into durable password-only access
  to the admin plane. Reachable from `POST /api/auth/change-password` (any
  principal from viewer up, for its own account), `POST /api/auth/users`
  (admin, any account) and `POST /api/settings/auth`. Resetting
  `totpLastCounter` to zero was a second defect on the same line: it reopens
  the one-time-password replay window (RFC 6238 §5.2) that the restore path
  refuses to reopen without `--allow-counter-rollback`. Every credential write
  now goes through one constructor that carries the enrolment across;
  de-enrolment stays the job of the explicit `ClearTOTP` primitive. The
  `--reset-password` break-glass keeps its outcome — an operator who lost the
  authenticator as well as the password depends on it — but now clears
  deliberately and prints that the account became single-factor. The replay
  counter is part of the enrolment, not a separate durable fact: `ClearTOTP`
  now clears it too, and `SetTOTPSecret` resets it when the KEY changes
  (but not when backup codes are re-issued for the same key, which would
  reopen the replay window for a live secret). Without that, the counter
  outlived de-enrolment and refused the re-enrolment the break-glass warning
  instructs the operator to perform — it had been zeroed only as a side effect
  of the record replacement this change removes. That comparison asks whether
  the KEY changed, not whether the stored string did: the verifier folds case
  and trims whitespace before base32-decoding, and Go's decoder ignores a
  secret's non-canonical trailing bits, so spellings that differ as strings can
  name one authenticator (`MZXW6` and `MZXW7` decode to the same key). A
  string comparison read a backup-code re-issue in a different spelling as a
  key change and zeroed the counter for a live key. The canonicalisation is now
  one function that the verifier itself uses and that backs the exported
  `totp.SameKey`/`totp.Usable`, so the comparison and the code generator cannot
  disagree, and an unusable incoming secret never counts as evidence that the
  key changed.

- **The tracing-header bound is now proven over a socket, and one of its stated
  exposures was not reachable (SEC-REQID-2).** Every SEC-REQID-1 gate drove
  `httptest.NewRequest` + `Header.Set`, which installs a header value the wire
  may not be able to deliver — the trap `bootstrap_host_injection_test.go`
  already exists for, and the reason the Host-header bound carries an empirical
  wall while these headers carried none. Measured against a real `net/http`
  server: of 256 byte values, **224 are delivered into a header value verbatim
  and 32 draw a 400 before the handler runs** — exactly `0x00`–`0x1F` minus
  `TAB`, plus `0x7F` — because `textproto.ReadMIMEHeader` refuses them, and
  `setupRequestTracing` has exactly one caller whose request always comes from
  that parser. So `ESC`, `NUL` and `BEL` never reached a log line by any path,
  and the claim that they did (in the code comment, this changelog and the
  operator runbook) came from measuring the function rather than the wire; all
  three are corrected. The archived agent note still carries it
  (`docs/agent-context/history/observability-and-alerts.md`), and that copy is
  hash-frozen by design — all 108 preserved blocks must reconstruct the
  original `CLAUDE.md` byte for byte — so the correction is recorded in
  `docs/agent-context/errata.md`, the mechanism that tree provides for a
  verified conflict in the preserved guide, rather than by editing the
  archive. The bound is **not** redundant for it: it is
  load-bearing on 130 delivered byte values — `TAB`, `SPACE` and every byte
  `0x80`–`0xFF` — and the length half is reachable in full. Seven new gates
  drive the real `setupRequestTracing` behind a real listener and pin the
  delivered/refused partition in both directions, so a future Go release that
  widens what a header value may carry fails the build instead of quietly
  widening what reaches the forensic log. No behaviour change: bound, charset,
  counters and emitted bytes are untouched.

- Client-supplied tracing headers reached the process log unbounded
  (SEC-REQID-1). `setupRequestTracing` runs on 100% of proxied traffic — the
  second statement in `handleRequest`, ahead of the connection limiter, the IP
  filter and authentication — and reads two headers the *client* chooses,
  `X-Request-Id` and `Traceparent`. It bounded neither. The accepted request id
  then reached roughly twenty process-log sites (every `POLICY_*` decision line
  plus `AUTH_FAIL` / `IP_BLOCKED` / `RATE_LIMITED` / `BLOCKED` / `INVALID_HOST`)
  as a bare `%s` inside the `{req_id=… identity=… action=…}` block, the response
  header, and the forwarded request. The only sanitisation was `strings.ReplaceAll`
  for CR and LF — the CWE-117 barrier, which correctly stops whole-record forgery
  but is not what `sanitizeLog` does, since `sanitizeLog` scrubs every byte below
  `0x20` and `0x7F`. A space or a `TAB` could therefore inject extra `key=value`
  tokens into the decision line's brace block, and any byte `0x80`–`0xFF` reached
  the log unchecked. (No other control character was among the reachable cases —
  see the SEC-REQID-2 entry above, which corrects an earlier version of this
  paragraph.) Nothing bounded the length at all: the proxy
  listener sets no `MaxHeaderBytes`, so net/http's 1 MiB default was the only
  ceiling, and eight requests carrying a 512 KiB request id wrote 4,194,968 bytes
  into the process log — the same amplification CHAOS-63 measured against the
  audit log, reached here through the unauthenticated data plane rather than the
  admin API, and invisible to every storage-health surface because each of those
  writes succeeds (CWE-778, OWASP A09:2021). Both headers are now bounded and
  charset-checked where they are read: at most 128 bytes (request id) or 255
  (traceparent), visible ASCII with no whitespace. A value that fails is treated
  exactly as an absent one — a fresh id is minted and overwrites the hostile value
  on the request, the response and the wire — so a tracing header can never decide
  whether traffic flows. Rejections are counted as
  `culvert_tracing_header_rejected_total{header=…}`, surfaced on `GET /api/stats`
  and in the admin UI, and logged once per minute without ever echoing the
  refused value. A repeated header is refused on the same grounds — `Header.Get`
  validates only the first field value, so an acceptable first `X-Request-Id`
  paired with a hostile second one previously reached the upstream uncounted —
  and the minted value replaces the whole field, so exactly one value is
  forwarded.

- **A request header could name a root-executed artifact (SEC-BOOTSTRAP-HOST-1).**
  The Control Plane's one-click DP bootstrap renders two artifacts a human is
  told to run with root authority — the install script it documents as
  `curl -fsSL … | sudo bash`, and the `docker-compose.yml` that script
  downloads. Two of the values interpolated into them came straight off the
  wire (`r.Host`, and `X-Forwarded-Host` when `proxy.trust_forwarded_headers`
  is on), and the script carried them inside a **double-quoted** shell word:
  `CP_BASE="{{.CPBase}}"`. A double-quoted shell word still performs command
  substitution, so a request whose Host header was `cp.example.com$(…)`
  produced a script that ran the attacker's command, as root, before it did
  anything else. Go's header validation is not a mitigation — measured against
  `net/http`, it rejects `"`, a backtick, `{` and space but accepts
  `$ ( ) ' ;`, and `X-Forwarded-Host` is filtered not at all.

  Both bootstrap endpoints and `POST /api/cluster/token` now **refuse** a
  derived authority that is not a plain `host[:port]` (400, nothing rendered),
  the renderers re-validate at the sink, and the templates single-quote what
  they interpolate. A compose document is also refused (503) when the cluster
  CA has no fingerprint to pin, rather than served with an unpinned enrollment
  URL. Refusals are counted on `culvert_bootstrap_host_refused_total` and
  logged once a minute; the caller is told only `invalid host`. Operators
  behind a reverse proxy should confirm it sets `Host` / `X-Forwarded-Host`
  explicitly rather than appending a client value — see
  `docs/operator/dp-bootstrap-artifact-safety.md`.
- Admin-roster changes reported success on a durable write that never landed
  (CHAOS-70). `ui_users.json` is the only durable home of the admin roster,
  password hashes, roles, TOTP secrets, consumed backup codes and the TOTP
  replay counter, and every mutation changes memory first and persists second.
  Three handlers logged the persist error and answered 2xx anyway — precisely
  the three an operator reaches for during an incident. On a full or read-only
  data volume, deleting a compromised administrator returned `204 No Content`
  and was audited as done while the account returned at the next restart with
  its original password hash, role and TOTP enrolment; a role downgrade returned
  `{"ok":true}` and the privilege came back; a password rotation returned
  `{"ok":true}` and the leaked password still authenticated. The response, the
  UI and the audit log all reported success, and the divergence between memory
  and disk stayed invisible until a restart materialised it. The same rule was
  already written down, reasoned out and tested twenty lines away — for the
  one-time setup wizard only. `POST/DELETE /api/auth/users` and
  `POST /api/auth/change-password` are now durable-or-refused: the in-memory change is
  rolled back wholesale (hash, role, TOTP secret, backup codes and replay
  counter together), the request fails with an actionable `500`, and the
  refusal is audited as `<action>.refused`. `fileutil.ErrReplacedNotSynced` is
  deliberately treated as committed — the content already landed. New counters
  `culvert_admin_roster_persist_failures_total` and
  `culvert_admin_roster_persist_degraded_total` name which administrative
  decision was affected, which the pre-existing `storage_write_failed` alert
  cannot. The two login-path roster writes (TOTP replay counter, backup-code
  consumption) stay fail-open by recorded decision — refusing them would lock an
  operator out of the appliance during the incident they need it to diagnose —
  but no longer discard their error. See
  `docs/operator/admin-roster-durability.md`.
- **Security (admin UI): the Settings panel's Save button changed the admin
  credential without ever writing it to disk, accepted an empty password, and
  could disable local authentication.** `POST /api/settings` called the
  credential setter and nothing else, and the admin credential is not carried in
  `admin_settings.json`, so a rotated admin password answered `200 {"ok":true}`,
  was audited as a successful `settings.update`, authenticated immediately — and
  **reverted at the next restart, where the previous (possibly leaked) password
  authenticated again**. No disk fault was required, which makes it worse than
  the three handlers above. Password complexity was validated only when the field
  was non-empty, so saving the panel with a blank password box installed
  `bcrypt("")` as an admin credential — and, for a changed username, a new admin
  account that authenticated with no password; clearing both fields disabled local
  admin authentication outright, behind a *"Settings saved"* toast. Empty user and
  empty password are now refused with `400` (run unmatched traffic without
  credentials via `defaultAuthOutcome=Exempt`, which says so), and the credential
  change is durable-or-refused through the same transaction as the other three.
  Fixing the persistence alone would have been a regression, because persisting is
  what would have made the two input faults survive a restart. The roster snapshot
  now also captures the legacy credential pair, so a refused rotation **restores
  the previous credential** instead of deleting the account — a control caught
  that the first version of this fix locked the administrator out.  See
  `docs/operator/admin-roster-durability.md`.

- Public release promotion ran ahead of the evidence that was supposed to
  authorize it. On `ci.yml` run 35507615339 (SHA `3d8c9bb`) the `docker` job
  published and cosign-signed the `latest`, `v0.0.N` and `0.0.N` image tags at
  11:40:09Z, while the Security and QA verdict for that same commit only
  concluded at 12:09:14Z — 29 minutes of publicly pullable, unverified bytes on
  a channel `packaging/culvert-maint/install.sh` seeds fresh installs from. The
  cause was one predicate written out by hand in four places and omitted from
  the fifth: `docker`'s gate step carried
  `if: startsWith(github.ref, 'refs/tags/v')`, and a main push is not a tag
  ref. In the same push Install Lifecycle E2E failed before reaching any
  lifecycle assertion and the SHA was tagged regardless. Release *assets* had
  the same shape on the tag path: `catalog-pipeline` and `release` uploaded
  into a live release while `verify-reproducible` and SLSA `provenance` were
  still running downstream, and the assets stayed public if either then failed.

  The predicate is now one script over one manifest
  (`.github/scripts/require-release-evidence.sh` +
  `.github/release-evidence.txt`), every publishing job calls it, and each row
  is explicitly classified mandatory or advisory with the not-applicable
  workflows and their reasons recorded in the manifest header. `docker` pushes
  only non-channel candidate tags (`candidate-<run_id>`, `sha-<short>`); a new
  evidence-gated `promote-image` job moves `latest`/semver onto that exact
  tested digest via `imagetools create`, after proving the candidate tag
  resolves to the digest this run built and after a re-run rule that skips a
  superseded run and refuses a divergent one. Every release asset is staged
  `draft: true`, and a new `publish-release` job — needing `release`,
  `catalog-pipeline`, `aggregate-subjects`, `verify-reproducible` and
  `provenance` — is the only place `--draft=false` runs, after
  `assert-release-complete.sh` proves every required binary, signature bundle,
  SBOM, the signed catalog and the SLSA provenance are present and non-empty.
  `require-gate.sh` now treats a `skipped` or `neutral` gate conclusion as an
  immediate refusal rather than letting `wait` mode poll for 30 minutes first.
  A `workflow_dispatch` on a branch no longer republishes `latest` at all.

  Two review rounds on the gating change itself, both real and both fixed:
  promotion targets are now split into IMMUTABLE (the exact `X.Y.Z`, always
  promoted — a version tag cannot be superseded) and FLOATING (`latest`,
  `main`, `X.Y`, `X`, deferred to the newer run), because a single
  supersession-gated list meant a tag run overtaken by a newer tag skipped its
  OWN version tag while `publish-release` still undrafted the release; and
  `--latest` is now decided against the highest `v*` tag rather than asserted,
  because `scripts/install.sh` resolves its bootstrap verifier through
  `/releases/latest` and an unconditional flag moved fresh installs onto an
  older verifier whenever a superseded tag's run finished last.

  A third round found three more, all in the same family and all fixed: the
  exact version aliases split across paths (the main run promoted `vX.Y.Z` and
  the tag run `X.Y.Z`, from deliberately different digests, so one version named
  two images and `vX.Y.Z` sat on a digest its own catalog did not pin) — exact
  aliases now belong to the tag run alone and move together; image promotion
  read the channel tip from a checkout snapshot and took no cross-ref lock,
  while ci.yml's concurrency key includes the ref, so an older tag run could
  roll `X.Y`/`X` back — promotion now holds a ref-independent job lock and
  refreshes tags from the remote inside it; and the `--latest` comparison was
  itself a check-then-act, so the un-draft now goes through the releases API
  with `make_latest: legacy` and GitHub arbitrates Latest atomically, which
  removes the race rather than narrowing it.

  A fourth round closed the last two. An exact version tag is now WRITE-ONCE:
  this image build is not reproducible over time (floating `alpine:3.24`, `apk
  upgrade`, and a GeoIP URL embedding `$(date +%Y-%m)`), so re-running a
  published tag's workflow builds different bytes, and repointing `X.Y.Z` at
  them would serve a released version content its own published catalog does
  not pin — promotion now refuses unless the tag is absent or already at this
  digest, and says to cut a new version instead. And channel ownership on the
  tag path compares TAG IDENTITY, not just the commit: two version tags can
  name the same commit, which let the lower one believe it owned `X.Y`/`X` and
  roll them back to itself.

  A fifth round closed two write-once holes that the fourth round's rule had
  opened rather than closed. Absence of an exact tag must be PROVEN, not
  inferred: `imagetools inspect` exits 1 for every failure, so reading any
  nonzero exit as "the tag is free" made a transient registry, auth or network
  fault indistinguishable from an unused tag, and the next step would repoint an
  already-published `X.Y.Z` at the rebuild — the exact overwrite the rule
  exists to prevent. Classification is now by message against a deliberately
  narrow not-found allowlist, anything unrecognised is ambiguous and refuses
  after a bounded retry, and the asymmetry is the argument: a missed not-found
  refuses a legitimate first promotion loudly and is recovered by re-running,
  while a missed transient failure silently overwrites a released version. And
  a PUBLISHED release is write-once too — every asset step stages with
  `draft: true`, which `action-gh-release` applies to an existing release as
  well, so a re-run of an already-published tag PATCHed the live release back
  to draft and could not put it back (the rebuild's digest is refused against
  the write-once exact tag, so `publish-release` is skipped), stranding a
  public release unpublished with a catalog asset pinning a rejected digest.
  `assert-release-unpublished.sh` now runs as the first step of every staging
  job and refuses before the first mutation, leaving the public release and its
  assets untouched; the catalog re-sign dispatch is the one sanctioned mutation
  of a published release and is deliberately unguarded, since it skips the
  whole staging chain and uses `gh release upload`, which does not touch draft
  state.

  A sixth round closed the deadlock the fifth had left. Write-once protects
  what a RELEASED version means, and the fifth round had no way to tell a
  released version from an unfinished publication — so a first tag run that
  promoted `X.Y.Z` and then lost `verify-reproducible` or `provenance` WEDGED
  PERMANENTLY: the release stayed a draft, the full re-run was allowed (nothing
  had been published), the rebuild produced a different digest because this
  build is not reproducible over time, write-once refused it, `publish-release`
  was skipped for want of promotion, and the only escape was deleting a public
  image tag by hand — which the runbook forbids. Both guards now key on ONE
  fact from ONE query: `catalog-pipeline` resolves the release's draft state
  before anything is mutated and exports it, `promote-image` consumes it, and a
  still-DRAFT release lets its exact tag be repointed to finish the publication
  while published, absent, unreadable and unset all still refuse. Exporting it
  rather than re-querying also keeps `promote-image` on `contents: read` —
  GitHub shows a draft release only to a token with push access.

  An OWNER CORRECTION reversed the sixth round and closed the ordering defect
  underneath it. The draft-state exception was wrong on its premise: a GHCR tag
  is public the instant it is written, so a GitHub Release's Draft flag is not a
  visibility boundary for the registry, and letting a Draft license a repoint
  weakened exactly the immutability it was guarding. It is removed — an exact
  version tag is write-once with no exception. The ordering defect that made an
  exception look necessary is fixed at the same time: `promote-image` depended
  only on `docker` and `catalog-pipeline`, so public version tags appeared while
  `verify-reproducible` and `provenance` were still running, and stayed public
  if either then failed. Promotion is now SPLIT — `promote-image` moves only
  `latest`/`main` on the main push, and a new `promote-release-channels` writes
  `vX.Y.Z`/`X.Y.Z`/`X.Y`/`X` only after every required release check has
  succeeded, so a reproducibility or provenance failure promotes nothing.

  Retry safety is bought properly instead of by exception. `resolve-candidate`
  binds each version to ONE candidate digest before anything is published —
  recorded as the write-once registry tag `candidate-vX.Y.Z`, read back to prove
  the write landed, and verified against this commit through the image's own
  `org.opencontainers.image.revision` label on the first run as well as on
  retries. Every downstream job (catalog generation, `cosign verify`, both
  promoters) reads the digest from the binding, never from the build, so a retry
  DISCARDS its own rebuild and resumes: aliases already written are idempotent
  no-ops, missing ones are completed, and no public version tag ever changes
  digest. Missing, unreadable, multi-valued or wrong-commit bindings all refuse
  with a named recovery, and nothing is ever deleted or overwritten
  automatically. No cross-service atomicity is claimed — GHCR and the Releases
  API fail independently; what the binding guarantees is that every attempt at a
  version converges on one digest, so partial publication is completed rather
  than re-decided.

  The binding is also the reference promotion is VERIFIED against, and getting
  that wrong defeated the whole mechanism: `promote-image-tags.sh` refuses a
  digest no candidate tag resolves to, and the tag path was handing it the
  run-scoped `candidate-<run_id>`. A re-run keeps its run id and force-pushes
  non-reproducible new bytes over that tag, so the promoter compared the bound
  digest against the rebuild and refused EVERY retry — the resume path dead on
  exactly the occasion it exists for. `resolve-candidate` now emits
  `candidate_tag` (the version binding on a tag, the run-scoped tag on main) and
  both promoters read it from there; the name is never re-derived at a call
  site, so the binding and the reference checked against it cannot drift apart.

  Pinned by `release_publication_gating_test.go` (16 structural walls over
  `ci.yml` and the manifest, each verified failing against the pre-fix tree)
  and `.github/scripts/test/release-gating-cases.sh` (65 behavioural cases
  against mocked `gh`/`docker`/`git` — no registry, no release, no Sigstore).
  Signing identities are unchanged: cosign keyless SANs are per workflow FILE
  and ref, and both new jobs live in `ci.yml`. See
  `docs/operator/release-publication-gating.md`.

- Release staging is DRAFT-AWARE end to end. `GET /releases/tags/{tag}` does not
  return drafts, and the #1441 staging design puts every asset on one, so every
  reader in the chain was blind to the release it was reasoning about. On
  v1.0.234 the SLSA generator's uploader (`action-gh-release@v2.2.1`, by-tag)
  404'd on the draft and CREATED A SECOND, PUBLISHED release carrying only the
  attestation; it became the repository's Latest, `assert-release-complete.sh`
  read it, reported 19 assets missing and refused, and `scripts/install.sh` —
  which resolves its bootstrap verifier through `/releases/latest` — broke for
  fresh installs. The generator now runs with `upload-assets: false` and a new
  `attach-provenance` job stages the attestation on the draft with the v3.0.2
  action (which enumerates releases and can see a draft); every other reader
  resolves the staged release by id through `resolve_staged_release_id`
  (`.github/scripts/lib/release.sh`), which prefers the draft, warns when a
  stray published release shares the tag, and refuses on ambiguity. The one
  legitimate by-tag lookup, `assert-release-unpublished.sh`, is allowlisted with
  its reason. Walled by `TestPublicationGating_NoDraftBlindReleaseLookup` plus 8
  behavioural cases including the exact v1.0.234 shape; both verified failing
  against the defect.

- GitHub Pages is retired as a release-catalog origin; Cloudflare R2
  (`https://catalog.culvertlabs.com`) is the sole publication target.
  `publish-catalog-pages.yml` is deleted, `verify-dual-publish.yml` becomes the
  R2-only `verify-catalog-publish.yml`, the weekly re-sign scheduler no longer
  dispatches a Pages publisher, and no workflow may grant `pages: write` or name
  `kidcarmi.github.io` (pinned structurally by `TestCatalogOriginIsR2Only`).

  **The trust contract is unchanged, which is exactly why the second origin was
  removable.** Catalog integrity comes from the keyless Sigstore signature
  verified IN-BINARY against the baked trusted root and the pinned `ci.yml`
  identity — never from the host. A second host of the same bytes therefore
  bought no trust while costing a divergence surface, a second freshness
  obligation and a second thing to keep serving. The verify workflow still
  applies every check it previously applied per origin: content match against
  the release's signed bundle, a baked-root served verify that must PASS (a skip
  is not a pass), availability convergence, and the weekly SEC-F5 freshness
  canary.

  **Migration impact:** the baked default client URL
  (`defaultReleaseCatalogURL`) was already the R2 origin and no Go, installer or
  packaging code references the Pages host, so no shipped client defaulted to
  Pages. Only an operator who explicitly set `CULVERT_RELEASE_CATALOG_URL` to
  the Pages URL is affected, and must repoint it. **A dormant publisher stops
  being safe** once R2 is the only target — `vars.R2_PUBLISH_ENABLED` being
  unset used to be a harmless skip and now means nothing is published at all —
  so `publish-catalog-r2.yml` gains an `assert-publication-target` job that
  FAILS in that state rather than skipping green. Disabling the Pages site
  itself is a repository-settings action an owner must still take; this change
  touches repository content only.

- The MCP live side-effect boundary's pre-send re-ask is documented and its
  concurrency premise is now pinned. PR #1370 added a second authority re-ask
  inside the upstream client's TLS dialer, after the handshake and before
  anything is written — the right place for the check, but net/http runs a dial
  on its own goroutine (`Transport.queueForDial` → `go dialConnFor`), and that
  goroutine is not joined to the request. When the caller's context is cancelled
  while a dial is in flight — an ordinary client disconnect or request timeout —
  `Call` unwinds at once while the dial goroutine completes its handshake and
  invokes the hook, so `CallOptions.PreSend` can still be running after `Call`
  has returned. Reading a refusal back out of variables the hook captured is
  therefore a data race, and synchronising them removes the race without
  establishing a hand-off, since a late hook can still write after the only
  reader has gone; the executor consequently carries the verdict in the returned
  error instead. That correction shipped with the read-first identity-band change;
  what is added here is the evidence and the contract it rests on.
  `TestPreSend_MayStillBeRunningAfterCallReturns` pins the lifetime property
  deterministically against the real transport — the executor's own gates use a
  fixture that joins the hook's goroutine, which is exactly the happens-before
  edge production lacks, so nothing else asserts it — and `CallOptions.PreSend`
  now states the contract for every future caller: it is a pure predicate whose
  lifetime is not `Call`'s, so everything a verdict needs in order to be
  diagnosed belongs on the error. What the gate asserts is the HAZARD, not the
  schedule: a transport that NARROWS the hook's lifetime by joining its dial
  goroutine leaves the carrier correct — conservative rather than required — so
  the gate skips with that finding rather than failing, and only a `Call` that
  will not return even once the hook is released is a real failure. Asserting
  that the hook DOES outlive `Call` would have made a safe narrowing look like a
  regression, and would have reported it as a 30-second deadlock.

- OCSP revocation checking accepted responses it should have refused
  (CHAOS-65). Every input the checker acts on comes from the peer's own
  certificate — the responder URLs live in its AIA extension — so the party
  being checked chooses which responder is asked and therefore what comes
  back. `ParseResponse` was called with a nil certificate, which takes the
  first status in the response and never compares the serial, so a genuine
  CA-signed "good" about any *other* certificate of the same issuer was
  accepted as this one's verdict: a revoked certificate went through, with no
  network position required. Alongside it, `ThisUpdate`/`NextUpdate` were
  parsed and never checked (the request carries no nonce and OCSP rides
  plaintext HTTP, so a pre-revocation "good" replayed indefinitely); an
  `unknown` status — which a CA returns for a certificate it never issued —
  was treated as a pass while an *unreachable* responder failed closed; and
  the verdict cache was keyed on the certificate serial alone, which is unique
  only within an issuer, so a cached "good" could admit a revoked certificate
  from a different CA. Responses are now bound to the certificate under test
  (`ParseResponseForCert`), validated for freshness with a 5-minute skew
  tolerance and a 24-hour ceiling, accepted only when affirmative, and cached
  under the full RFC 6960 CertID.
- The OCSP responder URL was an unguarded SSRF sink: it was fetched with
  `http.DefaultClient` with no scheme allow-list, no private-address check and
  redirects followed, so any operator of any destination the gateway reaches
  could name an internal address and have the proxy POST to it. It is now
  guarded inline, dialed through the SSRF-controlled dialer, and redirects are
  refused. The responder list was also walked in full under a *per-responder*
  5-second timeout: a certificate listing 200 blackholed responders held a
  request goroutine — and its connection, file descriptor and per-IP limiter
  slot — for about seventeen minutes inside one TLS handshake while aiming 200
  outbound requests at hosts it chose. At most four responders are now
  consulted, all inside one 5-second envelope, single-flighted per
  certificate.
- OCSP: binding a response to a certificate was only half the check — the
  *signer* was never bound to an authority. Go's OCSP library verifies an
  embedded responder certificate by asking only whether the issuer signed it,
  never whether it carries the `id-kp-OCSPSigning` extended key usage RFC 6960
  requires. A peer's own certificate is, by definition, one the issuer signed,
  and the peer holds its private key — so it could sign a "good" response about
  its own serial, embed its own certificate as the responder, and have a revoked
  certificate accepted with no other party involved. Only the issuer, and
  delegates it signed that carry the OCSP-signing usage and are within their own
  validity period, are now accepted as responders. Related: a confirmed verdict
  was cached for a fixed hour regardless of the response's own `NextUpdate`, so
  a response a minute from expiry kept admitting the certificate for another 59;
  cache lifetime is now capped at the responder's own deadline.
- **Behaviour change for operators running `proxy.ocsp_check: true`:**
  responder queries are now made directly and no longer honour `HTTP(S)_PROXY`
  from the environment, and a responder on a private address is refused. An
  egress-restricted deployment must allow the responder hosts named in its
  upstreams' certificates. See `docs/operator/ocsp-revocation-checking.md`.
- A flood of bogus credentials from a single unauthenticated client could
  evict another client's cached authentication verdict, and during an identity
  backend outage that turned a cache hit into a denial (CHAOS-76, register rows
  AU-67/AU-68). All three identity-backend result caches on the proxy
  credential path — the LDAP directory bind, the legacy RFC 7662 introspection
  backend and the IdP-registry introspection provider — evicted "an arbitrary
  entry" at their 5,000-entry cap: a Go map range that stops at the first key,
  so whichever entry Go's randomised map iteration yielded — **live or already
  expired**, and in either case unrelated to age, ownership or liveness. That
  is the same defect CHAOS-57 closed in the local credential cache, on three
  caches it was never ported to.

  The flood costs nothing to mount. The proxy credential path hands whatever
  username, password or bearer token the client supplied to the configured
  backend, and an authoritative denial is cached deliberately — RFC 7662 §2.2
  answers an unknown or expired token with `200 {"active":false}`, and a
  directory that answers "no such user" is authoritative — because not caching
  those would make every wrong credential a fresh round trip. So each bogus
  credential writes an entry, so a sustained flood displaces the honest
  verdicts: the gate measures a 3x-cap flood reliably removing a specific
  honest entry, which is the evidence this rests on. (As a first-order model,
  if each insertion past the cap took a uniform draw the survival probability
  would be `(1 - 1/N)^k`, about 37% at one cap-worth and 5% at three; Go's map
  iteration is randomised but gives no uniformity guarantee, so treat those
  figures as an illustration of the shape, not a measurement.) Fifteen
  thousand requests bearing nothing but bogus credentials is the whole
  cost. Nothing
  reclaimed an expired entry either — a lookup reported a miss and left it in
  the map — so the steady state under a flood was a cache full of dead
  verdicts while eviction destroyed the few live ones.

  Displacement alone costs the victim a full directory bind or introspection
  round trip on every subsequent request, which lands the attacker's
  amplification on legitimate traffic and on the customer's own IdP. The sharper
  consequence is the interaction with the unreachable-backend cooldown: when the
  backend is down the gate denies **without** a round trip, and a client whose
  verdict is cached is served from the cache and never reaches it. Evicting that
  entry means the next request falls through and is denied, for the whole
  cooldown, for a credential that was valid a moment earlier — inverting the
  cache's purpose for exactly the users it exists to serve. Authentication
  remained fail-closed throughout and no credential was ever wrongly accepted;
  what an anonymous client gained was the ability to make authentication fail
  for other people.

  The three caches now share one policy, the one `internal/authstate` defines
  and CHAOS-57 put in the local cache, in a new internal owner,
  `internal/identcache` (ADR-0041). The cap and the eviction sink are injected
  by package main, which keeps only a binding and the integration gates. The
  victim ordering moved with it as `identcache.BetterVictim`, and `store.go`'s
  `betterAuthCacheVictim` now delegates to it rather than keeping a copy. The
  tree still holds two definitions of that ordering, that one and the
  identical `better` in `internal/authstate`; consolidating the engines is
  recorded as follow-up, not done here. Entries are attributed to a client
  fairness key and eviction takes the oldest entry of the client holding the
  most, so a flooding source evicts itself and a client holding one entry cannot
  be displaced until every other client is down to one too. An expired entry is
  always the better victim, and a lookup now reclaims one in place. Work per
  insertion stays proportional to the number of active clients rather than to
  the cache size, which is what keeps the fix clear of the separate
  full-scan-under-the-mutex defect CHAOS-57 also closed. The fairness key was
  already computed on both data-plane paths and was being discarded at every
  provider dispatch point — the two in `store.go` and the IdP-registry loop in
  `proxy.go`, which is the one tried first in a registry deployment. All three
  now go through a single helper that prefers the client-attributed form, so a
  backend keeping no result cache (SAML, which is browser-mediated) is
  unaffected and a new call site inherits the behaviour instead of re-deciding
  it. Displacement is counted per backend and exposed as
  `culvert_identity_cache_evictions_total`, accumulated at the point of
  eviction into a process-owned total so it covers both the legacy provider and
  the registry providers and cannot fall when an operator edits an IdP profile
  (editing one has the registry compile a fresh provider, and a Prometheus
  counter that decreases reads as a restart). It sits beside the existing
  `culvert_auth_cache_evictions_total` for the local cache.

  One detail of the generalisation had to be unpicked again: a positive
  introspection verdict is bounded by the token's own declared `exp` rather
  than by the backend's configured TTL, and both original stores held that
  deadline exactly because they recorded it against the same clock sample the
  clamp had measured. Expressing it as a duration for the shared store
  restarted that clock on insertion, so an entry outlived its token by whatever
  elapsed in between (measured at 1.1 us and 553 ns for the two backends). The
  store now takes an absolute deadline where the caller has one and keeps the
  duration form only where the bound is a configured TTL. Gates: seventeen
  (nine of them now in `internal/identcache`), with every gate that pins a
  defect verified failing against the behaviour that defect describes, plus a
  root gate on the binding's cap and sink and the package's boundary and
  ownership tests.

- Two security-regression gates added for the memoized IDNA slow path
  (`internal/hostutil/idnamemo.go`), each run against **both** retention tiers
  and each verified failing in both against the specific defect it claims to
  catch. No runtime behaviour changes; ported from the closed PR #1617.

  `NormalizeHostStrict` is the fail-closed dispatch gate: `ok=false` means the
  request is REFUSED, so a host that cannot be canonicalized never reaches FQDN,
  blocklist or category matching un-normalized (RISK-013). The memo's slots are
  shared by design — each tier is direct-mapped and a colliding host overwrites
  the entry that was there — so the crossing that matters is a REJECTED host
  meeting a resident ACCEPTED entry, which the existing collision test cannot
  observe because it alternates two accepted hosts.
  `TestIDNMemo_RejectionIsNeverUpgradedToAcceptance` pins that crossing in
  both directions in the main tier, and in the long tier (which never retains a
  rejection) on every round. Against a memo whose hit skips the full-key
  re-verification, `xn--0.example.com` is answered as another host's A-label
  with `ok=true` — a client-chosen unnormalizable authority admitted and
  evaluated as a different destination than the one it names.

  `TestIDNMemo_StoredKeyDoesNotAliasTheCallerBuffer` pins that the stored key is
  a CLONE of the caller's string. The key arrives as a substring of whatever
  buffer the caller holds — on the request path, net/http's header buffer — so
  an entry that kept it would pin that whole backing array per slot while every
  byte-counting test still reported a short key. The gate drops every
  reference it holds to a 16 MiB buffer the probe host was sliced out of and
  asks the collector what is still reachable: a few hundred bytes when the key
  is cloned, ~16.8 MB against the un-cloned shape, for a 25-byte main-tier key
  and a 505-byte long-tier key alike. The review is
  `docs/engineering/security-reviews/2026-10-13-idna-memo-and-host-bounds-window.md`;
  its single-tier "un-memoized band is deliberate" finding is superseded by the
  long tier and its gate for that gap is intentionally not ported.
### Performance

- Category-group membership is now resolved by index instead of by walking
  every group. `categoryGroupMatchesHostScratch` runs once per category-group
  access rule per proxied request and prefers the rule's
  `DestCategoryGroupID` — the authoritative, rename-safe link the admin API
  stamps on every rule saved against an existing group — but
  `MatchesCategoryByID` resolved that id by ranging the whole group map
  comparing IDs, with the store's read lock held across the walk, because the
  map is keyed by *name*. So the path production takes was O(number of groups)
  while the denormalized-name fallback it supersedes was already an O(1)
  probe, and the store is capped at 1000 groups.

  Measured on a 4-core Xeon @2.10 GHz (medians of n=3, both arms in one
  session), one resolve: **117.6 → 89.5 ns at 4 groups, 349.3 → 82.2 at 64,
  1317 → 89.0 at 256, 5298 → 86.6 at 1000** — linear at ~5 ns/group before,
  flat after. End to end through the policy scan with 20 category-group rules
  and a categorized destination: **121 µs → 2.25 µs per request** at the
  1000-group cap (53.8×). An *uncategorized* destination — clean traffic to a
  host no tier classifies, and the common case — now short-circuits the whole
  per-rule probe at the call site, because neither branch can match an empty
  category: **125 µs → 395 ns** (317×). Verdicts are unchanged; the index is
  derived state rebuilt wholesale at the one content-mutation chokepoint, and
  a stale index degrades to "not resolved" rather than to a wrong group.

  Also fixes a **data race** on the same path, reported by the race detector:
  `MatchesCategory` resolved through `GetByName`, which releases the lock
  before returning the live group, and then read that group's category set
  with no lock held — while `Update`, `UpdateByID`, `Load`, `ReplaceAll` and
  the rollback path all *reassign* that field under the write lock. Reachable
  as proxy traffic evaluating an un-migrated category-group rule concurrent
  with an admin edit of that group. The probe now happens inside the single
  read-lock critical section, which also removes the old shape's second lock
  round trip. Only deployments using category groups in policy rules are
  affected; no configuration, API or metric surface changes.

- An enabled SAML or OIDC identity provider no longer depends on being able to
  reach the identity provider in order to EXIST. Compiling a profile performs a
  synchronous outbound fetch — SAML metadata, OIDC discovery — and it had no
  cache, no fallback and no retry, on three paths: appliance boot, the admin
  save, and every Control Plane → Data Plane config sync. Three consequences.
  An IdP that was briefly unreachable at boot left the profile enabled, stored
  and listed in the admin UI but with **no live provider**, permanently for the
  life of the process and with no metric, health row or alert to say so —
  browser SSO simply stopped, and a scoped `SSORequired` rule returned 403 for
  every user, against a green dashboard. An ordinary IdP maintenance window
  **aborted the whole config snapshot**, stopping policy, blocklist and
  threat-feed distribution to every data plane in the fleet. And because the
  config version could not advance, every data plane retried the fetch every
  30 seconds for the duration of the outage, aiming the fleet's full poll rate
  at the identity provider that was already down.

  The appliance now keeps the last document it successfully fetched and
  degrades to it, bounded by a 7-day staleness ceiling — withdrawing a key from
  published metadata is your IdP's revocation lever, so the fallback is a
  bounded degradation rather than an open-ended one. The network always wins
  when it answers, so an IdP-side key rotation is still picked up at the next
  compile; cached bytes are parsed and validated by exactly the same code as
  network bytes; and a cached document is bound to its source URL, so
  re-pointing a profile gets no cache. A profile that still cannot be compiled
  now retries on its own at a bounded, jittered rate and goes live on the first
  successful fetch — no restart. New: the `idp_metadata` diagnostics row,
  `culvert_idp_enabled_not_live` (page on `> 0`) and `culvert_idp_metadata_*`,
  and the existing `identity_backend_unreachable` alert with source
  `idp_metadata`. Nothing is added to `/readyz`: an IdP outage is fleet-wide,
  and failing readiness would eject a fleet that is still proxying fine. An
  unresolvable IdP hostname now falls back to the cached document instead of
  being reported as a configuration error (an OIDC discovery URL is admitted on
  structure; the DNS-backed check runs on the fetch, where its failure routes to
  the cache), the SAML pre-flight host check shares the fetch's deadline instead
  of resolving unbounded ahead of it, and switching a profile to inline
  `metadataXml` clears its now-unresolvable remote-fetch failure episode. The
  fallback is **stale-if-error** (RFC 5861): only a transport failure or an
  HTTP 5xx is answered from the cache. A 4xx, any other non-200, an empty body,
  or a document the appliance cannot accept (malformed metadata, or a discovery
  document naming an `authorization_endpoint` that resolves into a private
  range) fails the compile as before and never replaces the cached copy.
  Re-pointing a profile from one remote source to another retires the old
  source's failure episode on commit, so a repoint away from a broken IdP stops
  alerting instead of paging indefinitely for a URL that is no longer
  configured. The staleness ceiling is the EARLIER of 7 days and the SAML
  metadata's own `validUntil`, and it is enforced on a **running** appliance
  rather than only when a profile is next compiled: a provider whose cached
  document has expired is retired (logged as `IDP_METADATA_EXPIRED`), so new
  browser SSO through it fails closed instead of continuing to trust a signing
  certificate your IdP may have withdrawn, and the retry loop brings it back
  automatically on the first successful fetch. A provider that is live but
  serving from cache is also revalidated by the retry loop and replaced the
  moment the IdP answers again (`IDP_METADATA_REVALIDATED`), so a key rotated
  during the outage is adopted within minutes of recovery. None of this revokes
  sessions: the profile stays enabled and stored throughout, and a provider
  serving a freshly fetched document is never retired however old the cached
  copy beside it is. Deleting a profile discards its cached documents, and a
  metadata fetch still in flight when the deletion is saved can no longer write
  the deleted profile's document back, so a profile recreated under the same id
  and source during an outage cannot compile from the deleted profile's signing
  material. See `docs/operator/idp-metadata-availability.md`.
### Fixed

- Six support-domain durable writes bypassed `fileutil.AtomicWrite`, the
  repository's durable-write chokepoint (CHAOS-85) — the same chokepoint the
  SEC-SECRETWRITE-1 entry above adopted for key material. They hand-rolled
  `os.WriteFile(tmp)` + `os.Rename`, which is atomic for a *reader* (no torn
  file is ever visible) but is **not fsynced**, and — the serious half — is
  invisible to the storage-health plane. `storageDegraded()`, the rate-limited
  `storage_write_failed` alert, the degraded operator-contract row and the
  Prometheus series are all driven by the observers `storage_health.go`
  installs on `fileutil`, so a write that never calls `fileutil` cannot raise
  any of them: on a full or read-only volume these writes failed **silently**
  while the operator contract kept reporting healthy. Affected: the secure-upload
  config (whose `Enabled`/`Origin` gate egress), the upload queue entry and its
  sealed blob, the support-recipient registry, the debug-level elevation, and
  the support-bundle approval state. This is the defect class
  `audit_writefail_test.go` already pins for the audit JSONL (ST-8), in a domain
  whose own sibling `support_telemetry_config.go` already used the chokepoint.

  The durability half matters most at `writeBundleState`. `createSupportBundle`
  deliberately writes the PENDING state **first**, before the tgz and the
  manifest, because `readBundleState` grandfathers an **absent** state file to
  READY — which is exactly what the download gate checks, so a bundle whose
  manifest committed without its state would be downloadable with no admin
  approval, exporting its INTERNAL sections without the mandatory redaction
  preview. That ordering is correct and sufficient for a *process* crash, where
  the page cache survives. It is not sufficient for power loss or a kernel
  panic: with no fsync barrier, the relative durability of the state commit and
  the manifest commit is a filesystem- and mount-option-dependent accident the
  code never asserted. `AtomicWrite` supplies the barrier (fsync file, then
  parent directory). The bundle commit sequence (tgz, redaction report, preview,
  manifest) moves with it, since those are the artifacts the manifest commits.
  `cdr_health.go` is deliberately unchanged: it documents why it needs a
  predictable `.tmp` rendezvous and already fsyncs via
  `fileutil.WriteFileExclusive`. Gates: a table-driven chokepoint test over all
  six entry points (red before the change at 6/6) plus fault injection on the
  approval-gate path asserting degradation, exactly one alert, and the inherited
  base-name path-redaction contract (red before at 0 alerts).

- A support durable write that LANDED was reported as a failure, so the HTTP
  response and the audit trail could contradict the state on disk.
  `fileutil.AtomicWrite` returns `ErrReplacedNotSynced` only *after* its rename
  has succeeded — the target already carries the new bytes and every reader sees
  them; what is unproven is narrower, the rename's durability across an
  immediate crash. `apiSupportBundleApprove` returns 500 and returns *before*
  its `auditEvent`, so a bundle could be READY and downloadable (the
  mandatory-preview download gate reads exactly that landed file) while the
  admin was told the approval failed and nothing recorded who authorized
  exporting its INTERNAL sections. The same audit-after-save shape covers the
  `support.upload.config` egress posture flip and the debug-level elevation, so
  the fix sits at the writer: `durableSupportWrite` treats the sentinel as
  committed for every support writer. The storage-health plane keeps the signal
  — `AtomicWrite` notifies the write-failure observer on that branch before
  returning, so the failure is still counted, logged, alerted as
  `storage_write_failed` and reflected in `storageDegraded()`. This divergence
  arrived with the chokepoint conversion above: the previous `os.WriteFile` +
  `os.Rename` pair returned nil whenever the rename succeeded and so had no
  error-after-landing case at all. Found by Codex review on PR #1658. Gates: the
  unit contract with a negative control that a pre-rename ENOSPC is still an
  error, plus the handler contract that a landed approval returns 204 and leaves
  a `support.bundle.approve` entry; both verified failing against the unfixed
  shape.

- Every Data-Plane → Control-Plane poll failure was charged **twice**
  (CHAOS-86): `backoff()` incremented `failCount` that `pollConfig`'s error path
  had already incremented. Both of the function's documented contracts were
  violated. The delay schedule, promised as "2s, 4s, 8s, … capped at 60s",
  actually ran 4s, 16s, 60s — reaching the ceiling on the 3rd consecutive
  failure instead of the 6th, so policy and blocklist convergence lagged by up
  to 60s after a blip that had already cleared. And the failover guard
  `if c.failCount < 3`, written under the comment "Only attempt failover after 3
  consecutive failures", was already false on the **second** failure, so a ~10s
  network blip or a rolling CP upgrade moved an entire data-plane fleet off a
  healthy leader. `failCount` is owned by the caller and `backoff()` now only
  reads it, which corrects the schedule and the threshold together and makes the
  `backing off … (failure #N)` log line report the real streak rather than twice
  it. A `max(failCount, 1)` clamp keeps the documented 2s floor on the one path
  that reaches `backoff()` with a cleared streak — `failover()` zeroes it on
  success and its immediate retry can then fail. Gates: the single-count
  invariant, a success-resets control, the threshold (asserted on `activeIdx`,
  since a successful failover resets the streak), and the floor; nothing
  previously pinned either the schedule or the threshold.
- The parent-proxy circuit breaker and six operator signals stopped expiring
  when the wall clock stepped **backwards** (CHAOS-84). Go's monotonic reading
  protects an interval only while it stays inside a `time.Time`;
  `time.Unix(0, n)` and `time.UnixMilli(n)` rebuild one without it, so every
  interval measured from a stamp held as a bare `int64` is a wall-clock
  interval. An NTP correction after a wrong RTC, a resumed hypervisor snapshot
  or an operator fixing the date made those intervals negative, so each
  `elapsed >= limit` test stayed false until the clock caught up. Nothing
  errored, nothing was counted, nothing was logged.

  The parent-proxy breaker (`internal/upstream`) is the sharpest: it stayed
  open, and since the pool falls back to **direct egress** when no parent is
  eligible, one parent blip plus a clock correction left the appliance
  egressing around the parent-proxy chain long after the parents recovered. It
  now re-anchors its trip instant (published on `/api/diagnostics`, so it keeps
  its wall-clock basis) and serves one fresh window measured from the step,
  rather than probing at once at parents that may still be down. Five evidence
  and log gates read a future stamp as "already logged" and suppressed their
  notice for the whole step: the crash-evidence throttle (a backward step made
  `recordCrash` return before writing the stack-bearing log and audit entry for
  every subsequent same-component crash), the scanner and YARA degraded-log
  gates, the Sluice call-error line, the fail-closed file-profile block warning
  and the OCSP responder-cap notice. They now decide on the MAGNITUDE of the
  interval rather than its sign, so a rollback costs at most one suppressed line
  and a caller that loses a gate's compare-and-swap is not mistaken for a clock
  step. The tunnel idle reaper, the DP readiness grace and the roster-durability
  gates have the same defect and are fixed by CHAOS-83 (monotonic stamps); the
  CDR breaker was already monotonic on main. No configuration, metric, alert or
  persisted format changes, and behaviour with a sane clock is unchanged. See
  `docs/engineering/CHAOS-ENGINEERING-REVIEW-2026-10-17.md`.
- **A shrinking Control Plane address list crashed the Data Plane, and a
  de-listed but still-responsive CP kept serving it (CHAOS-91).** `activeIdx` is
  an index *into* `c.addrs` naming the address the live connection holds, and
  `updateDPAddresses` replaced that slice without re-resolving it.
  `reconnectActive` indexes it directly and its `len == 0` guard does not cover
  an index past a *non-empty* slice, so a shrinking list panicked with
  `index out of range [1] with length 1` — and `reconnectActive` is the
  certificate-renewal redial, which runs unattended on a healthy node. An HA
  promotion's one-element list (the CHAOS-71 address-republish rider already on
  main) is exactly that shrink. Fixed by re-resolving the active entry by
  **address** rather than clamping the index, and by redialling when the active
  address is no longer listed: `call` uses `c.conn`, so a de-listed CP that
  still answered would otherwise keep serving this node indefinitely. (The
  promotion deadlock and address republish this round also found were ported to
  main as CHAOS-71 riders, #1556.)

- **The Data Plane's backoff against its Control Plane was defeated three ways
  (CHAOS-89).** Measured, not inferred:

  The consecutive-failure streak was incremented twice per failed poll — once
  by `pollConfig`, once again inside `backoff` — so the ladder documented as
  `2s, 4s, 8s, …, 60s` was really **`4s, 16s, 60s`**: the ceiling on the third
  failed poll instead of the sixth, and the documented "3 consecutive failures"
  failover gate tripping on the **second**. The log line was wrong in the same
  way, reporting "backing off 4s (failure #2)" for a node's *first* failed
  poll, so an operator could not reconstruct the real cadence from it.
  `backoff` no longer increments; the streak has exactly one writer.

  Worse, `failover()` cleared the streak on a successful *dial*. A Control
  Plane pair that answered TCP while failing `GetConfig` — overloaded, fenced
  out, or timing out an oversized snapshot — therefore held every Data Plane on
  the ladder's low rungs **indefinitely**: the streak never passed the failover
  threshold, so no delay ever grew beyond the 30s poll ticker and the ladder
  never engaged at all. `pollLoop` is ticker-driven and `backoff` sleeps inside
  a tick, so the effect was not a faster poll rate — it was a Control Plane that
  was already failing being polled at the full 30s cadence by every node
  forever, with a fresh gRPC connection every other poll. Connectivity is not evidence that a Control
  Plane is serving config; only a successful poll is. The failover gate is now
  re-crossed every `dpFailoverAfterFailures` rather than tested once, so a
  sustained outage still probes each configured address periodically without
  redialling on every poll.

  Neither the ladder nor any of the five Control-Plane-facing tickers was
  jittered or phase-offset, so a fleet whose Control Plane went away — one
  shared event — retried in lockstep and reconnected in a single instant. The
  ladder is now jittered per attempt (±10%, matching `internal/feedsched`), and
  a one-time per-loop phase offset, bounded by both the loop's own interval and
  5s, staggers all five tickers. The cold-start poll is deliberately **not**
  staggered: a node with no last-known-good snapshot enforces nothing until it
  lands, so delaying it to smooth a one-time boot burst would trade a security
  property for load. This closes the registered WK-13/HA-11 herd rows for the
  cluster plane; they remain open for `internal/blocklistfeed` and
  `internal/otlp`.

- **An unbounded per-peer-IP map on the Control Plane (CHAOS-90).**
  `unenrolledConfigPull.attempts`, which throttles pre-enrollment config pulls,
  prunes a peer's timestamps only on that same peer's *next* pull, so an
  address that pulled once and never returned left a permanent entry — one
  request per source address was enough to grow it for the process lifetime, on
  a port reachable by any routable peer. The structurally identical
  `enrollRateLimit` has had a periodic sweep for exactly this, wired into the
  shared security-limiter janitor, and its own comment names the hazard; the
  fix had never been carried across. It is now, alongside its sibling. The
  throttle's *decision* is unchanged — a sweep reclaims aged-out state and does
  not re-admit an exhausted peer.

  Round report, risk matrix and the backlog it opened are in
  `roadmap/CHAOS-REVIEW-2026-10-13.md`.

### Changed

- A panic in either of the release-dispatch plane's detached worker goroutines
  no longer takes the appliance down, and no longer reports an upgrade that
  never started as a success (CHAOS-75). `POST /api/releases/dispatch` and
  `.../dispatch/resume` hand the upgrade to a goroutine that outlives its
  request — correctly, since the 202 ships before the watch finishes — and
  neither goroutine had a panic tap, so a fault anywhere under
  `DispatchService` killed the proxy data plane, the admin plane and `/healthz`
  together from one authenticated admin POST.

  Containment alone would have made it worse, which is the part that shaped the
  fix. The worker's only `defer` was `close(done)`, and a defer fires *during*
  unwinding — before the outcome assignment lands — so a panicking worker woke
  the parked handler on a zero report/error pair and `respondPreApply` fell
  through to its `default` arm: **`200 {"status":"ok"}`** for an upgrade that
  never started. That false success shipped in 6 of 30 runs against the
  pre-fix tree before the process died; with the panic merely contained it
  shipped in 10 of 10, because the process now survives to deliver it.

  Both workers now run under `runGuarded` (the existing background-worker
  primitive, so the panic lands on `culvert_crash_records_total{component}`
  under the new `release_dispatch` / `release_resume` labels, plus a
  `system`-actor `panic_recovered` audit entry), and the panic is converted
  into an explicit outcome rather than a silent one: **HTTP 500
  `{"status":"internal_error"}`** when no op had started, or a
  `FAILED_NEEDS_ATTN` status record over the live `op_id` — telling the
  operator to *resume*, not re-dispatch — when the agent had already accepted
  the apply. A no-outcome pair is now rejected ahead of `respondPreApply`'s
  switch independently of that, so a future detached writer cannot reproduce
  the 200. No route, request body, or successful-response shape changes.

  Left open with the reasoning recorded in
  `roadmap/CHAOS-ENGINEERING-REVIEW.md` §43: `DispatchResumeContext` is
  documented as a persistable restart-recovery record but lives only in an
  in-memory map, so a restart mid-upgrade still loses the `op_id` and recovery
  degrades to hand-assembling a `resume_context` from the audit trail.

- `GET /api/diagnostics` now carries a `saas_feed` row when the signed SaaS feed
  is stale, failing to refresh, waiting for authority, or critical. Previously
  that state was visible only on `/ready` and the Signed SaaS Feed tab, so the
  one-page health report read as an all-clear. It also reports an enabled feed
  that has never activated while every refresh fails. The row names the source
  actually serving and keys its remedy on the failure class. Additive and
  report-only; no row is emitted when the feed is healthy, disabled or serving
  the embedded baseline without failures.
- The pinned Go compiler moves from 1.26.8 to **1.26.9** (`go.mod` `toolchain`
  line and the digest-pinned `golang:1.26.9-alpine` builder images, index
  `sha256:cdfd4fe2…`, verified against Docker Hub), and `golang.org/x/net`
  from v0.59.0 to v0.60.0. Both are the fixes govulncheck named for twelve
  standard-library advisories (`html/template`, among others, fixed in
  1.26.9) and GO-2026-6617 (an HTTP/2 HPACK encoder race reachable from the
  inspected-HTTP/2 tunnel and the control-plane gRPC server); the Fast gate's
  `govulncheck` job was red on every code-classified PR until both moved.
  The candidate-promotion test fixtures now read the compiler from `go.mod`
  instead of repeating the literal. The frontend lockfile takes the semver-
  compatible `npm audit fix` for four dev-tree advisories
  (`http-cache-semantics`, `ip-address`, `postcss-selector-parser`,
  `source-map-js`); the committed `frontend/dist` is byte-identical.
- The Fast gate's agent-guidance checker (`docs/agent-context/check.py`) now
  runs as the `docs-guidance` job on every pull request that touches a
  guidance path, and root `CLAUDE.md` eagerly imports
  `docs/agent-context/conventions.md`. The golangci-lint analysis budget is
  10 minutes (it exceeded 5 with 0 issues on a cold runner).
- The production image now cross-compiles the proxy and the bundled
  maintenance agent on the build platform instead of compiling them under QEMU
  for arm64. The shipped binaries are byte-identical to before; only the build
  got faster. **Building the image now requires BuildKit.** It has been
  Docker's default builder since Engine 23.0 and is the only builder Compose v2
  uses. The deprecated legacy builder (`DOCKER_BUILDKIT=0`) stops at the first
  `FROM` with `failed to parse platform : ""`. Pulling the published image is
  unaffected.

- OCSP now reports which TLS handshakes it actually covers. Enabling it
  installs the check on the shared upstream transport only, which for a
  forward proxy means the handshake to an `https://` parent proxy — inspected
  HTTPS origin handshakes build their own TLS config and are **not**
  revocation-checked. Because every counter reads zero either way, "found
  nothing wrong" and "never consulted" were the same reading. Culvert now
  says so in a warning at the moment the control is enabled, in a banner on the
  OCSP panel, in `coverage`/`uncheckedEnforcingPaths` on `GET /api/ocsp`, and
  in `culvert_ocsp_path_checked{path}` — alongside a new `culvert_ocsp_*`
  series set (the only OCSP surface before this was an admin JSON endpoint
  nothing scrapes). Covering inspected HTTPS is tracked as an owner decision:
  doing it fail-closed would make every inspected HTTPS request depend on
  outbound port 80 to arbitrary responder hosts.

- Scan-service credential exposure on the viewer-role read surfaces
  (`GET /api/security-scan/svc`, `GET /api/security-scan/status`). The
  userinfo redaction added for those surfaces returned unparseable input
  verbatim, so a `-scan-svc-url` password containing a bare `%`, a control
  character or a space — all of which make `url.Parse` fail while remaining
  perfectly legal in a password — was echoed in cleartext to any viewer.
  The same input also produced a `*url.Error{Op:"parse"}` carrying the raw
  URL, which both surfaces spliced into their JSON. Redaction is now
  fail-closed (`internal/redaction.URLUserinfo`, lexical fallback), probe
  failures render a bounded reason class only
  (`internal/secscan.ProbeFailureReason`), and the two startup log lines
  that wrote the configured URL verbatim are redacted.
- MCP live side-effect boundary: `AdmitSideEffect` switched on the
  admission denial class with no `default`, so a class added later would
  fall through onto the admit path and authorize an irreversible upstream
  tool call. Every class defined today was handled, so the hole was latent;
  the boundary now denies what it cannot classify.
- `google.golang.org/grpc` bumped `v1.83.1` → `v1.83.2` (CVE-2026-84445,
  HIGH: gRPC-Go xDS servers, denial of service via crash). Module graph
  only; no code change.
- The Cluster panel's Distributed Rate Limiting card now shows **Stale
  Episodes** — the number of times this node's cluster-wide rate-limit
  broadcast has gone fresh→stale since startup (`GET /api/cluster/rate-limits`
  already returned `remote_counts_stale_episodes`; the panel never rendered
  it). The existing stale banner only appears while the broadcast is
  *currently* stale, so an operator reviewing the panel after a Control Plane
  blip had recovered saw a fully healthy panel with no way to tell "did this
  happen once overnight, or six times" without SSHing in and grepping the
  process log for the CHAOS-61 transition line. Read-only, no behavior change.

### Performance

- Session-cookie verification no longer builds HMAC state per request. The
  signed cookie is the FIRST credential arm `resolveRequestAuth` tries, so
  `session.Decode` runs on the proxy authentication hot path and not just the
  admin UI — every authenticated proxied request verified one MAC. Building the
  state, not hashing the ~250-byte payload, dominated that step:
  `crypto/hmac.New` costs five allocations (the HMAC struct, the ipad and opad
  blocks, an inner and an outer `sha256.Digest`), and the old form paid them per
  request plus a payload copy for `Write`, a digest for `Sum(nil)`, two for
  `EncodeToString`, and two more for the `[]byte` conversions `hmac.Equal`
  needed — nine allocations in `mac` alone, each with a named owner under
  `-memprofilerate=1`.

  HMAC state is explicitly reusable (`Reset` re-primes the inner hash with
  ipad), so it is now built ONCE per signing key and recycled through a pool
  published atomically beside the key, and the digest is summed and
  base64url-encoded through inline buffers so the verify path compares bytes
  without ever materialising the expected signature as a string. The hashing is
  untouched — same key, same two block compressions, same alphabet,
  byte-identical output — and `SetSigningKey` remains the single install
  funnel, now rebinding the engine only when the key actually CHANGED, because
  `applySnapshotSessionSecret` reinstalls the CP-synced secret on every
  snapshot apply whether or not it moved and an unconditional rebind would
  discard the warm pool on each of those no-ops. Because the engine now caches
  the key instead of re-reading it per MAC, `SetSigningKey` also stores a COPY:
  holding the caller's slice would let a caller that mutated the slice it had
  installed and then reinstalled it hand that comparison the same bytes on both
  sides, skipping the rebind — after which cookies from before the rotation
  would keep verifying and `SigningKey`, which feeds the Control Plane snapshot
  export, would report a key local verification no longer used. The copy sits on
  the rebind path, so the no-op reinstall stays allocation-free.

  Measured on the development box (linux/amd64, 4-core Xeon @ 2.80GHz, medians
  of 3 runs, each pair timed in the SAME run against a verbatim copy of the
  replaced form) under the toolchain this branch now pins, go1.27.3: the verify
  step 2 521 → 1 454 ns and 9 allocations / 896 B → ZERO; four-way parallel
  1 061 → 367 ns; a whole `Decode` 6 563 → 3 879 ns, 15 → 6 allocations,
  1 304 → 408 B; four-way parallel 2 565 → 1 290 ns.

  The same measurement under go1.26.9, the pin when this work began, read
  `Decode` 6 134 → 4 903 ns, 26 → 17 allocations, 1 648 → 752 B. Go 1.27 made
  the `encoding/json` half of `Decode` dramatically cheaper on its own — 17
  allocations to 6, none of it this change — while this change's own
  contribution is IDENTICAL on both pins: nine allocations and 896 bytes of
  HMAC construction. The relative timing win on `Decode` therefore GREW, from
  −20% to −41%, because a fixed cost removed from a smaller total is a larger
  share of it. The allocation gate's absolute bound was retightened 20 → 10
  with that remeasurement, since a bound set against 17 would have let a
  threefold regression pass once the measured value fell to 6.

  What remains in `Decode` is the base64 payload decode and `encoding/json`'s
  unmarshal into `Session`, deliberately left alone. The size of the timing win
  depends on how expensive the runner's
  allocator is relative to SHA-256, so the gate asserts the structural
  property instead — the verify step builds no HMAC state, no digest and no
  expected-signature string — and extends the zero bound to the reject path,
  so an unauthenticated client cannot drive allocation by replaying garbage
  cookies. Equivalence is pinned by a differential test (five key shapes x ten
  payload shapes x ten signature shapes, plus an end-to-end `Decode` oracle)
  and a fuzz target; the pooling-specific hazards — key rotation under
  concurrent verification, no-op reinstall keeping the pool, a real rotation
  swapping it, the engine owning its key copy — have their own tests.

- The per-IP connection limiter now does its whole job in ONE critical section
  per call, and stores the counter by value. `Acquire` + a deferred `Release`
  run on every proxied request (`handleRequest`, `socks5.go`), not once per TCP
  connection. Sharding the limiter reduced contention between distinct clients
  and left the per-request lock COUNT at three, because `Release` took the shard
  lock twice: once to look the counter up and again to delete the entry after an
  unlocked decrement returned zero. On a keep-alive connection with no second
  request in flight — the ordinary shape — the count returns to zero on every
  request, so every request paid an 8-byte allocation, a map insert, a map
  delete, three lock acquisitions and two atomic read-modify-writes.

  The profile named it. On the distinct-IP parallel benchmark at GOMAXPROCS=1,
  mutex `Lock`+`Unlock` was 34% of all samples and `mapdelete_faststr` 28%, with
  `Release` at 62% of cumulative time against `Acquire`'s 34% — the cheaper half
  of the pair costing nearly twice as much, structurally. In the single-NAT-
  egress case at four cores, mutex machinery was 64% of all samples, with
  `procyieldAsm` and `futex` showing real parking. That case is an ordinary
  enterprise deployment and the package header had recorded it, together with
  the three lock acquisitions, as deliberately unfixed.

  Storing the count as `map[string]int64` and collapsing both halves removes the
  allocation, the pointer chase, the GC write barriers, the per-counter atomics,
  one of `Release`'s two lock acquisitions, and `Acquire`'s increment-then-undo
  dance on the reject path (it simply never commits the count — the same net
  accounting with no window to guard). Measured with the pre-change shape frozen
  in-tree as the `_Legacy` benchmark arms so both are timed in one run (4-core
  Xeon @2.10GHz, Go 1.26.8, medians of n=6, ns/op per `Acquire`+`Release` pair):
  single NAT egress **103.2 → 66.3 (−35.8%)** at one core and **267.6 → 199.6
  (−25.4%)** at four; distinct IPs **105.7 → 70.0 (−33.8%)** and **108.3 → 85.6
  (−21.0%)**; entry churn **99.8 → 67.4 (−32.5%)** and **105.9 → 68.0
  (−35.8%)**; the reject path **62.6 → 29.6 (−52.7%)** and **245.1 → 101.3
  (−58.7%)** — with **1 → 0 allocs/op** on the shapes that create an entry per
  operation (distinct IPs and entry churn at both core counts, single NAT
  egress at one core). The reject and retained-entry arms, and single NAT
  egress at four cores, already report **0 allocs/op in both forms**: the entry
  exists before the timed operation, so neither form allocates a counter for
  it. End to end,
  `BenchmarkPerfQual_ProxyHTTPForward` goes 177 → 176 allocs/op and `connlimit`
  leaves the `alloc_objects` profile entirely.

  One of the ten measured shapes regressed and is recorded rather than rounded
  away: the retained-entry case (an IP with a second request already in flight,
  so the count never returns to zero) is 58.3 → 60.7 ns at one core, **+4.2%**
  with overlapping distributions at n=15, and parity at four cores — there the
  old form did a lookup plus an atomic add through the pointer already in hand,
  where this one does a lookup plus a `mapassign` in each half. It is bought
  with the two shapes that dominate a real gateway: entry churn, and the reject
  path an attacker drives, where a flood used to cost the limiter more per
  refusal than per admission.

  It is also a **fail-open fix**. `Release`'s second pass re-checked the
  counter's *value* without re-checking its *identity*, while `Acquire`'s reject
  path carried exactly that guard (`cur == ctr`) — the pattern was known and
  applied in one of the two places that needed it. Release A reads the counter,
  unlocks, decrements 1 → 0 and is descheduled; B acquires and releases,
  deleting the entry; C then misses, allocates a fresh counter and takes it to 1
  (a live, admitted connection); A re-locks, loads its stale pointer, sees 0,
  and deletes C's entry. C's accounting is destroyed and the IP goes on to hold
  `limit+1` concurrent connections — past a configured per-IP cap, the same
  direction as the #503 bug the unconditional-accounting contract exists to
  close (measured: 3 admitted against a cap of 2). Reproduced deterministically
  by `TestRelease_LegacyTwoPhaseLosesALiveSlot`, which owns a verbatim legacy
  copy with one injected pause point rather than racing for the interleaving.
  Every behavioural test in the package keeps passing against the two-phase
  shape, so the regression instruments are deliberately structural: an AST wall
  requiring exactly one `sh.mu.Lock()` and zero per-counter atomics in each half
  (with a not-vacuous control that rejects a verbatim pre-fix copy), and a
  `testing.AllocsPerRun` gate across the churning, steady-state and reject
  postures — the churn posture is load-bearing, since a gate measuring only the
  retained entry reads zero against the defect too. Both were verified failing
  against the reverted implementation. The admit/reject boundary, the
  unconditional-accounting contract and the delete-when-last behaviour are
  unchanged.

- The SIEM feed's current-episode loss count is no longer inflated when a drop
  races a successful delivery. A delivery resolves every loss that preceded its
  completion, but `noteDelivered` implemented that with an all-or-nothing
  compare-and-swap: when a queue-full drop landed between the count being read
  and the swap, the swap failed and kept **every** failure, including the
  prefix the delivery had just proved resolved. An episode of N losses followed
  by a successful write and one racing drop reported N+1 losses *since that
  delivery* instead of 1, on the `syslog_feed` contract row and
  `GET /api/syslog` — so an operator asking "how much have I lost since the
  feed last worked?" was handed the whole backlog. The degradation predicate is
  a boolean over this count, so no page was ever wrong; the number an operator
  acts on was. The resolve now subtracts exactly the observed prefix, leaving
  exactly the failures recorded after it, under a clamp so the count can never
  wrap.

- `POST /api/syslog/test` now reports the failure class of the collector that
  actually processed the probe. A queued probe handed to a successor writer and
  dropped there was described using the failure reason of the writer the probe
  was *called* on, which never attempted the send — so the endpoint reported
  `unknown` on a fresh chain, or an unrelated stale class on a busy one. The
  bounded reason now travels on the per-line acknowledgement, stamped by the
  writer that performed or refused the send, alongside the transport it already
  carried.

- A SIEM outage no longer serializes proxy requests in the syslog health
  plane. A queue-full drop is charged on the CALLER's goroutine — the audit or
  request-log fan-out, i.e. a proxy request goroutine — and the delivery
  observer ran the whole health-plane evaluation inline from there: the
  process-wide `syslogHealth.mu` taken, the retired writers settled under it,
  and the commit half taking the same mutex again, all while the caller still
  held `sendMu.RLock`. So precisely during the overload the asynchronous
  writer exists to absorb ("a slow SIEM must cost drops, not proxy latency"),
  every proxied request paid for it. Measured on a 4-core Xeon (medians of
  n=5): **149 ns/op at GOMAXPROCS=1 rising to 268 at 4 — four cores delivering
  0.56x the throughput of one**, the throughput-ceiling shape `internal/connlimit`,
  `internal/threatfeed` and the IP filter each record. It was self-reinforcing
  too: the same per-line cost on the drain goroutine slows the drain, which
  fills the queue, which puts more request goroutines on the path.

  Concurrent evaluations now collapse to one through a compare-and-swap claim.
  A caller that loses does **not** wait — it returns having done nothing — which
  is safe because `noteDrop` has already recorded everything durable about the
  loss (counter, timestamp, reason, all atomics) before it notifies; the
  evaluation is a pure reader whose answer is a function of that recorded state
  plus the clock, and two independent drivers ask again regardless (every later
  drop, and the 30s watchdog). A sequential caller is unaffected, so every
  existing gate holds unchanged. Post-fix: **268 → 74 ns/op at four cores
  (3.6x), with the curve direction flipped from degrading to improving**; one
  core is at parity to ~13% for the added CAS pair. The watchdog's own
  evaluation is deliberately not claimed — it is the driver that exists so a
  node which went quiet mid-outage still pages, and a burst of drops must not
  starve it.

- The request log's JSONL persistence gate no longer takes a process-wide
  mutex on every logged request. `reqlog.Add` runs once per logged request on
  the proxy request goroutine, and the `enqueue` it calls opened with an
  unconditional `persistMu.Lock()` purely to read two pointers that are `nil`
  for the whole life of the process in the **default** configuration — no
  request-log file is configured, so no drain goroutine is ever started. A
  `sync.Mutex` Lock/Unlock pair is two atomic read-modify-writes on one shared
  word, so every request in the process was writing the same cache line to
  discover that persistence is switched off: a throughput ceiling rather than a
  constant cost, the same shape already removed from `internal/threatfeed`,
  `internal/connlimit` and the top-hosts counter. A lock-free `atomic.Bool`
  gate now short-circuits the disabled path. Measured on a 4-core Xeon @
  2.80 GHz, both arms in one run, medians of `-count=5`: in `RunParallel` arms
  (where ns/op is wall time per op across all workers, so a genuinely parallel
  cost *falls* as cores are added) the gate goes from **15.5 / 28.6 / 74.4 ns**
  at GOMAXPROCS 1/2/4 — rising 4.8×, because it serialises — to **1.72 / 0.86 /
  0.43 ns**, halving as the cores double. That is the sharper statement of the
  defect: the mutex converted a read every core could do at once into a word
  every core had to take turns owning. One whole logged request goes from
  **52.2 / 104.1 / 185.5 ns** to **49.0 / 96.1 / 157.4 ns** — ~6% serially,
  ~15% at four cores, zero allocations either way. No entry, field or byte on
  any sink changes, and the enabled path is untouched: the shutdown-sweep
  invariant (every sender registered in the same critical section that
  published the channel) still holds, because the gate can only short-circuit
  ahead of that section. `Add` remains flat in core count; the ceiling left is
  the ring's own lock, which guards real shared state and is recorded on
  `BenchmarkAddParallel` rather than changed.

- Destination-host IDNA normalization is memoized, so an internationalized
  destination no longer re-runs `idna.ToASCII` once per engine on every request.
  `hostutil.NormalizeHostStrict` already had an already-canonical fast path
  covering pure-ASCII, ACE-free hosts at zero allocations, but everything else
  fell through to `idna.ToASCII` — and the same destination is normalized ~10x
  per proxied request by engines that each correctly canonicalize their own
  input (the strict dispatch gate, SOCKS5, `PolicyStore.Evaluate`, auth policy,
  category resolution, the blocklist, the threat feed, the SSL-bypass matcher,
  autoexclude, urlcat, traffic redaction). That fan-out is deliberate and
  correct, so the cost was ten conversions of one string per request: measured
  **6.90 µs and 70 allocations** for a single request to an A-label host,
  against **0.70 µs and 0 allocations** for the ASCII equivalent — an ~11x
  asymmetry on a path every request walks.

  This is not an exotic shape. Browsers put the A-label in the `Host` header
  and the CONNECT authority, so `xn--bcher-kva.example.com` is what a request
  to `bücher.example.com` actually carries; the seven-allocation row is the
  live cost of every request to an internationalized domain, not a Unicode
  edge case. It is also client-selectable at no cost to the sender.

  The slow path now answers a repeat from a fixed-capacity table: **0.55 µs and
  0 allocations** warm (−92% CPU, and the 70 allocations become none), and
  **1.82 µs / 6 allocations** (−73% / −88%) for a destination never seen
  before — the per-request fan-out supplies the reuse by itself, because one
  engine misses and the other nine hit. Verdicts cannot change: IDNA
  normalization is a pure function of its input, with no clock, configuration
  or I/O, so there is no staleness to invalidate and a hit is indistinguishable
  from recomputing. The existing `FuzzNormalizeHostStrict` differential against
  the pre-optimization reference ran 598k executions with no divergence.

  The key is a client-chosen authority, so the table is direct-mapped with
  fixed slots and a per-process random slot seed, and no entry retains a
  canonical value longer than the 253-byte DNS name maximum. That value bound
  is load-bearing rather than decorative: `handleRequest`'s raw pre-cap admits
  a 1 KiB authority and the 253-byte canonical refusal runs *after*
  `canonicalDestHost` has normalized it, while the zero-option `idna.ToASCII`
  profile enforces no length limit of its own, so an oversize A-label host
  would otherwise be retained whole (~2.1 MB across a full table). The table
  therefore cannot grow — 103 KiB retained after 65 536 distinct IDN hosts,
  against a 720 KiB absolute ceiling across both tiers — a collision costs a
  recomputation rather than a wrong answer, because every hit re-verifies the
  full key, and an adversary who could force collisions would obtain the
  pre-memo behaviour. Ordinary ASCII traffic is untouched: it returns from the
  fast path above the memo and never reads or writes the table, pinned by
  `TestIDNMemo_FastPathNeverTouchesMemo`.

  **Retention is bounded on two tiers, because one bound could not do both
  jobs.** The first version measured the 253-byte bound on the KEY as the
  client spelled it, on the stated reasoning that refusing such a host "costs
  nothing" because "no DNS server can resolve a longer name, and both dispatch
  gates refuse it immediately". Both halves were wrong, and the mistake was
  reading a bound on the raw spelling as a bound on the name. IDNA *shrinks* a
  U-label authority: `proxy_host_bounds.go`'s own derivation records the worst
  legitimate case as **883 raw bytes collapsing to a 251-byte A-label**, which
  is precisely why the raw pre-cap is 1 KiB and not 253. So a host whose raw
  spelling exceeded the bound could canonicalize comfortably inside the DNS
  limit, with every label inside the 63-byte A-label limit too — a resolvable,
  ordinary internationalized destination — and **both dispatch gates accepted
  it**. It was not refused; it walked the full ~10x fan-out with nothing
  memoized, which is the asymmetry the memo exists to close. Measured per
  normalization of one such accepted destination (eight U-labels of 20 CJK code
  points, 499 raw bytes against 227 canonical): `idna.ToASCII` **5.32 µs and 18
  allocations**, i.e. ~53 µs and 180 allocations per request across the
  fan-out, against **71 ns and 0 allocations** for a memo hit. Such a key is
  now retained in a separately bounded long tier — 128 slots, keys to 1024
  bytes, values still to 253 — which adds ~165 KiB to the ceiling and leaves
  the main tier's capacity untouched. The key bound is the request path's raw
  pre-cap itself, not the 883-byte empirical maximum, so "every authority a
  dispatch gate admits is memoizable" holds by construction rather than by a
  measurement; the root gate asserts that relation between the two constants,
  so raising the raw pre-cap fails there instead of re-opening the asymmetry
  for the newly admitted band.
  Per-request fan-out for that destination, both measured through the full
  `NormalizeHostStrict` body: **~85–94 µs and 200 allocations before, ~27–29 µs
  and 0 allocations after**. Verdicts are unchanged in both tiers — a host past *both*
  key bounds is still normalized, just not retained.

  Gates, both verified failing against the pre-fix bound:
  `TestIDNMemo_LongRawULabelHostIsAcceptedAndRetained` (proves the probe host
  is DNS-valid and that both gate predicates admit it *before* asserting it is
  retained, so the test cannot pass by accident) and the root
  `TestHostutilLongRawULabelReachesTheMemo`, which calls the real
  `rawAuthorityOversize` / `canonicalHostOversize` so the two bounds cannot
  drift apart again. Plus `TestIDNMemo_LongTierHitIsAllocationFree`,
  `TestIDNMemo_BeyondLongTierIsNormalizedButNotRetained` (outer boundary,
  including one byte over), `TestIDNMemo_LongTierBoundedFootprint` and
  `TestIDNMemo_LongTierConcurrentStress`;
  `TestIDNMemo_StoredEntriesRespectTheBound` now asserts the invariant over
  every live entry in both tiers against that tier's key bound.

  **What this does not fix, stated plainly.** `strings.ToLower` runs
  `strings.Map(unicode.ToLower, …)` for a non-ASCII input — a per-rune table
  walk over the whole authority — and it sits in `NormalizeHostStrict` *ahead*
  of both the fast path and the memo, so no tier can collapse it. At **2.84 µs
  per call** it is ~28 µs per request across the fan-out, against ~50 ns for an
  ASCII destination, and the client selects it with ~500 header bytes. That
  residual asymmetry is left open deliberately: narrowing or hoisting the
  lowering pass changes what canonicalization does to non-ASCII input, which is
  the IDN-homograph contract `NormalizeHost` exists to enforce (RISK-013), and
  that belongs to the differential fuzz harness and review rather than to a
  performance patch.

- The threat feed's full-URL check no longer re-parses a URL it was handed
  already parsed. `preDispatchBlocked` runs it on every forwarded plain-HTTP
  request, on the request goroutine, before the policy engine — and called it
  as `CheckURL(r.URL.String())`, so a `*url.URL` net/http had just parsed was
  serialised and the feed immediately parsed it back, purely to read the three
  fields (scheme, host, path) the caller already had. Measured against a
  100k-entry feed for an ordinary destination that misses — what every
  *allowed* request pays — the check cost **887 ns and 4 allocations**, against
  **109 ns and 0 allocations** for the domain check beside it doing the same
  amount of real work. The new `CheckRequestURL` takes the parsed URL:
  **376 ns / 112 B / 2 allocations** (330 → 162 ns at 4× parallel). Verdicts
  are unchanged and the equivalence is structural: the fast path is taken only
  for the URL shape on which `String()` followed by `Parse()` is provably the
  identity for those fields, and every other shape falls through to the
  verbatim string derivation. Only deployments with threat intelligence
  enabled are affected; with the feed off the check already returned early.

### Added

- The operator contract (`GET /api/diagnostics`, `GET /api/health/explain`)
  now carries an `admin_roster_durability` row (CHAOS-70 evidence): `warn`
  when no `-ui-users-file` is configured, so admin account deletes, role
  changes and password rotations revert on restart; when the configured file
  failed to load at startup or is not a usable regular-file target (a
  read-only check); when no write to the roster file has landed since
  startup (*not verified yet*); and when admin-roster
  changes were refused or login-time roster writes failed since process
  start. Counts, the remedy and the degraded login-write state are shown to
  admins only. Viewers and operators get a fixed message for "not durable" and
  "a change was refused", and the row shows nothing for a degraded write
  (SEC-DIAG-ROSTER-1). `GET /api/auth/users` (admin-only) adds
  `adminRosterPersistFailures` / `adminRosterPersistDegraded`. They feed a new
  Admin Users panel hint and are deliberately absent from `/api/stats`.
- The `admin_roster_durability` row reports persistence only on evidence: a
  roster save that landed in this process. Culvert does not write the roster
  at startup, so after every restart the row reads `warn` with the distinct,
  non-alarming *not verified yet* state ("the next admin account change
  verifies that it persists"; viewers see a fixed message) until the first
  admin account change lands, which turns it `ok`. That `ok` states evidence,
  never capability: "the last admin roster save was written to disk and the
  file is unchanged since" (viewers: "an admin roster file is configured; the
  file on disk is the last one Culvert wrote, unchanged since"). It does not
  claim that the roster "is persisting" or that the next save will be allowed.
  No read-only check can authorise that: an SELinux `add_name`/`remove_name`
  denial, AppArmor, an NFSv4 or server-side ACL, or a quota can refuse it
  while `faccessat` passes. The live checks below are advisory: they report
  what they detect, and passing them is no claim. A refused save is rolled
  back, answers `500` and is counted, and the next read of the row reports it
  in place of `ok`. A stat is not evidence: a
  readable roster on a read-only mount, or one owned by another user in a
  sticky directory, stats like a writable one. Hard problems found by the
  row's one live probe take precedence over *not verified yet*: a configured
  roster file that does not exist yet, a directory that no longer lets
  Culvert create and replace files (`faccessat(W_OK|X_OK, AT_EACCESS)` and
  `statfs`: a `chmod 0555`, a revoked ACL, a read-only remount), a roster no
  save can replace (immutable or append-only, a bind-mounted file, or an
  immutable or append-only directory; Linux, read-only
  `fileutil.ReplacementBlocked`), and storage that does not answer within
  2 s. After a landed save the row also warns when the roster file is
  removed, replaced or edited outside Culvert (each landed save records the
  size and SHA-256 of the bytes written), replaced by an identical copy owned
  by another account where that makes the next save's rename be refused,
  changed or replaced outside Culvert in any other way, or when the save's
  directory could not be synced. A landed save is evidence only for the exact
  file it wrote, unchanged since: on Linux and macOS it also records that
  file's device, inode and `ctime` (fstat of the written file after the
  rename), and any difference — a new inode, or a same-inode `touch`, `chmod`,
  `chown`, ACL, extended attribute or label change — reports the new
  `warn` *the roster file was changed or replaced outside Culvert since its
  last save* (no action needed if intentional; the next admin account change
  re-verifies). Deliberately, a `touch`, a `chmod` or an identical re-copy
  now warns instead of reading `ok`. Changed contents, a refused-rename owner
  change, a missing or immutable file and an unwritable directory take
  precedence. Other Unix systems compare size, SHA-256 and owner; Windows
  compares size and SHA-256 only. The probe runs on its own
  goroutine, holds no roster lock, runs at most once at a time, is reused for
  5 s, and is read once per diagnostics request (the viewer rendering reuses
  it), so a stalled volume costs a request at most one 2 s wait and never
  blocks admin changes or TOTP logins. `fileutil.AtomicWriteInfo` returns
  the landed file's own `FileInfo` and whether its directory was synced;
  `fileutil.AtomicWrite` is unchanged for its callers.
- The `admin_roster_durability` row now picks its state from one ordered list,
  and the admin and viewer renderings both use that list (Codex P2 4326470080).
  Previously each renderer ranked the states in its own order. That let a
  refused first save after a restart hide behind *not verified yet* ("No action
  is needed now"). The order is:
  1. setup incomplete
  2. no roster file
  3. storage not responding
  4. refused saves
  5. failed login-time writes (admin-only)
  6. unusable target
  7. missing target
  8. replaced
  9. owner changed
  10. immutable
  11. directory not writable
  12. changed externally
  13. directory not synced
  14. not verified yet
  15. ok

  The admin remedy for a refusal also names the highest-ranked problem the live
  checks see below it. The row now counts refused and failed writes from the
  last save that landed (from startup before the first one), so a refusal stays
  visible until a later save lands. The since-startup totals are still shown,
  and the counters, metrics and Admin Users panel are unchanged. The identity
  probe reports content, owner and inode changes as independent facts, and the
  list ranks them.
- A failed startup load of `ui_users.json` no longer pins the
  `admin_roster_durability` row (Codex P2 4327431894). Before, the row kept
  reporting "could not be loaded at startup" after a later save landed at the
  same path, and it skipped the live probe. Now a landed save clears the load
  error, under the same lock that records the save. Pointing at another path
  resets it as before. The live probe now runs whether or not the load failed.
- **Deferred:** the boot-time in-place rewrite of `ui_users.json` (which would
  verify persistence at startup instead of at the first admin change) is
  split out of this change into its own follow-up PR.
- `GET /api/policy` now reports `persisted` (whether the access-rule
  rulebase is written to disk vs. in-memory only), and the Access Rules
  panel shows a red banner when it is false. Every rule mutation already
  returned 200 OK regardless of persistence — `PolicyStore.SaveErr()` is a
  no-op when no `-policy`/`policy_file` path is configured, which is also
  `config.example.yaml`'s shipped default — so an admin editing rules
  through the GUI had no way to discover that a restart would silently
  discard the entire rulebase short of it actually happening. Mirrors the
  existing `idpRegistry.Persisted()` warning already shown for identity
  providers. No behavior change: read-only field + banner.
- New React/TypeScript admin frontend, Batch 2 (`CULVERT_EXPERIMENTAL_UI`,
  `/app/`): Policies (Access Rules, Authentication Rules, Policy Tester,
  Header Rewrite, Policy Learning), Objects (URL Categories, Category Groups,
  Decryption Profiles, File Profiles), Security (Content Security,
  Decryption, CDR Integration) and Network (PAC, Upstream Proxies), with the
  backend trust and concurrency corrections recorded in
  `docs/design/FRONTEND-MIGRATION-PLAN.md` §FE-5.
- Admin UI listener health surfaces (CHAOS-57), all on the **proxy** port so
  they survive the fault they describe: `admin_ui` on `GET /health`, a
  report-only `admin_ui` row on `GET /ready`, the `admin_ui_listener`
  operator-contract row on `GET /api/diagnostics`, the
  `culvert_admin_ui_{up,unavailable,listen_failures_total,binds_total,listen_backoff_seconds}`
  series, and the `admin_ui_unavailable` alert. The readiness row never gates
  the default verdict — a node whose admin UI is down is still proxying.
- `CULVERT_DATA_DIR` — startup-scoped override of the persisted-state root
  (default `/data`, unchanged when unset). Every persisted-state path —
  including the config-version store, registry settings, the CDR
  enrollment certs root and runtime marker, and the alert retry queue —
  follows the override.
- The admin UI's own serving certificate now reports its expiry
  (`ui_tls_cert_not_after`/`ui_tls_cert_days_remaining` on
  `GET /api/settings/network`, shown on the Certificates panel) whenever a
  custom pair (`-tls-cert`/`-tls-key`, or one uploaded via the panel) has
  bound — the one certificate in the product whose expiry was previously
  untracked; the MITM inspection root CA and the outbound upstream mTLS
  client cert already surfaced theirs.
- Admin API operations (contract 2.0.0): `GET /api/rewrite/state`,
  `GET /api/fileblock/profiles/state`, `GET /api/urlcat/state`,
  `GET /api/pac/profiles/{name}/lifecycle`, the Upstream v2 entry endpoints
  (`/api/upstream/entries`, `/api/upstream/entries/{id}`,
  `/api/upstream/entries/{id}/credential`) and the CDR enrollment recovery
  endpoints (`/api/cdr/instances/enroll/recover`,
  `/api/cdr/instances/enroll/receipts`).
- Admin API operations (contract 2.1.0): `GET/PUT /api/traffic/redaction` —
  the canonical name for the traffic-log destination-privacy posture
  (terminology governance T-17); `/api/decryption/redaction` remains a
  fully supported, non-deprecated alias of the same operations.

### Changed — API contract 1.2.0 → 2.0.0 (BREAKING)

The admin API contract takes a MAJOR bump. Every change below is the
documented behaviour of the appliance after the Batch 2 backend corrections;
consumers of the affected operations must migrate.

- **Structured refusals replace `text/plain` error bodies** on the policy,
  authentication-policy and upstream mutation operations (400) and on the
  PAC lifecycle operation (409): a refusal is now `application/json`
  `{error, code, current}` (the `RefusalBody`/`UpstreamRefusal` schemas).
  Consumers that parsed the plain-text body must read `code` instead.
- **Delete operations answer 204 No Content instead of 200**:
  `DELETE /api/authpolicy`, `DELETE /api/pac/pools/{name}`,
  `DELETE /api/pac/posture/exceptions/{name}`,
  `DELETE /api/pac/profiles/{name}`.
- **Revision fencing is required on PAC deletes**: `?etag=` on
  `DELETE /api/pac/pools/{name}`, `?revision=` on
  `DELETE /api/pac/posture/exceptions/{name}` and
  `DELETE /api/pac/profiles/{name}` (428 when absent, 409 `stale` when
  behind, 404 `vanished` when gone).
- **Identity parameters became required**: `?name=` on
  `DELETE /api/cdr/policies`, `?pattern=` on `DELETE /api/content-scan` and
  `DELETE /api/dpi`, `?id=` on `DELETE /api/security-scan/yara/rules`
  (the former `name` selector was removed).
- **Request bodies tightened**: `enabled` is required on
  `PUT /api/cdr/config`; the body is required on
  `POST /api/cdr/instances/revoke`; `proxies[].url` is required on
  `POST /api/upstream` (the credential-free v1 adapter); the decryption
  profile security fields are closed enumerations on
  `POST`/`PUT /api/decryption-profiles` (`permissive` is no longer
  accepted); `?dryRun=` on `POST /api/config/import` is the enumeration
  `1`.
- The credential-free `POST /api/upstream` adapter and
  `DELETE /api/upstream/entries/{id}` refuse while an entry holds credential
  material OR carries the `requiresReplacement` marker (409
  `credentialed_entries_present` / `credential_present`).

Migration: read `code` from JSON refusal bodies; treat 204 as success on the
listed deletes; echo the current `etag`/`revision` on PAC deletes; send the
now-required identity parameters and body fields; use the per-entry Upstream
endpoints for credentialed parents.

### Performance

- Concurrent leaf-certificate cache misses for one host are collapsed onto a
  single sign. `Manager.GetCert` is the `tls.Config.GetCertificate` callback
  for every SSL-inspected CONNECT, so a miss there is the most expensive unit
  of work the appliance performs per connection — `signLeaf` measures 144 µs,
  19.6 KB and 327 allocations on the reference box, 85% of it the irreducible
  P-256 sign inside `x509.CreateCertificate`. Nothing stood between the cache
  probe and the sign, so every handshake that arrived for a host while the
  first was still signing started its own, and the duplicates were pure waste:
  same host, same CA, same shared leaf key, same 24-hour window, with the last
  writer simply overwriting the others in the cache. The amplification grew
  with core count, because what bounded the herd was how many signs could be
  in flight at once — 64 workers over 256 cold hosts measured 1.00 signs per
  host at `GOMAXPROCS=1`, 1.35 at 2 and 1.61 at 4, so the 16/32-core hardware
  the appliance ships to sat further up that curve. It landed during exactly
  the cold-cache burst the cache exists to absorb: a restart, a TTL boundary
  (entries are created by traffic and expire on one uniform 1-hour TTL, so a
  working set goes cold together), or a traffic spike. A leader/follower
  single flight — the same shape already used for `hostIPCache`, `jwksCache`
  and `internal/ocsp` — takes that cold burst from 28.13 ms to 14.37 ms
  (−48.9%), 157,550 allocations to 92,329 (−41.4%) and 9.75 MB to 5.85 MB
  (−40.0%), at exactly 1.00 signs per host. A follower receives the leader's
  certificate, which is the one it would have signed itself, so the cache, its
  TTL, the LRU, the CA-validity refusal and the fail-closed posture are
  unchanged, and the steady-state hit path is at parity (190.1 ns against
  189.6 ns, same 32 B and one allocation). New counter
  `culvert_cert_sign_singleflight_joined_total` reports the duplicate signs
  avoided; `culvert_cert_cache_misses_total` keeps its meaning — hits plus
  misses is still the number of `GetCert` calls — but is no longer the same
  thing as the sign count, for which
  `culvert_cert_sign_duration_seconds_count` is exact.

- The per-request policy publication check is O(1) instead of O(rulebase).
  `PolicyStore.Evaluate` runs on every proxied request, and its first act —
  `evaluationSnapshot` — scanned the entire rulebase for a rule with a nil
  counters cell before returning. Production rules always carry one, so the
  scan never short-circuited: it ran to completion on every request to prove a
  negative, under the process-wide policy read lock. On a 4-core box the
  snapshot measured 15.4 ns at 10 rules, 51.3 ns at 100, 524 ns at 1 000 and
  29 761 ns at 10 000 — superlinear, because the scan is a pointer chase that
  leaves cache as the rulebase grows. Because it ran *before* evaluation it
  taxed even requests the engine decides in O(1): a request matching the
  highest-priority rule cost 465 ns at 10 rules and 30 900 ns at 10 000, so at
  10 000 rules roughly 98% of `Evaluate` was the pre-scan and 2% was the
  policy decision. The question the scan was really asking — "has this slice
  been published?" — is a property of the slice, so it is now answered once
  per publication instead of once per request: the snapshot is flat at ~13 ns
  from 10 to 10 000 rules (2 294x at 10 000) and the O(1)-match request is
  flat at ~390-460 ns (81x at 10 000), with zero allocations throughout.
  Verdicts are unchanged — pinned by a differential against a verbatim frozen
  copy of the pre-change body over 400 randomized mutation sequences, by
  per-mutator immediate-visibility tests, and by a race-detector reader/mutator
  run; the memo fails safe by construction (any write to the rulebase installs
  a different slice, so a stale memo costs one scan, never a wrong verdict).
  Operators with large rulebases see the largest gain; nothing about policy
  semantics, ordering or default-deny changes.

- The per-request policy decision line is built by appending rather than by
  `logger.Printf`, and the benchmark that measured it was measuring a disabled
  logger. `applyPolicyDecision` emits exactly one `POLICY_*` line per proxied
  request — HTTP, CONNECT, WebSocket and SOCKS5 all reach it — and the
  end-to-end allocation profile ranked it the largest Culvert-owned allocation
  site in the run, 7 objects per request. `log.Logger.output` returns
  immediately when its writer *is* `io.Discard`, so every benchmark that
  silenced the logger that way never formatted anything and under-reported the
  line by 3.6x (283 ns/op against `io.Discard`, 1042 ns/op against a sink
  `log.Logger` cannot recognise); the shared `benchSilenceLogger` behind the
  end-to-end proxy qualification had the same defect, so that figure was
  omitting ~1 µs of real per-request work. Measured correctly, the nine boxed
  format arguments were two thirds of the line's CPU profile before `fmt`
  parsed a verb, and the two `%q` verbs cost ~200 ns on their own
  (`strconv.AppendQuote` decodes rune-by-rune through `strconv.IsPrint`: 99 ns
  for a 17-byte ASCII host). The emitters now append into a stack buffer and
  `appendQuotedForLog` settles printable ASCII with one byte scan, falling back
  to `strconv.AppendQuote` for `"`, `\`, control bytes and everything at or
  above 0x80. Serial cost goes 1042 → 428 ns/op (-59%) and allocations 8 → 1;
  bytes per op rise 128 → 192 deliberately, one right-sized string in place of
  eight small objects, because GC mark cost is per object. The parallel gain is
  smaller (462 → 374 ns) because four cores queue on `log.Logger`'s own mutex,
  which this does not touch, and the end-to-end benchmark cannot resolve ~614 ns
  inside a 148 µs in-process operation — what it does show exactly is the
  allocation drop, 185 → 179 per request overall and 7.0 → 1.0 at this site.
  Emitted bytes are unchanged, which is the acceptance condition for lines that
  SIEM forwarders and log parsers consume: the four format strings survive as an
  executable specification and every branch is rendered both ways over a corpus
  of control characters, quotes, backslashes, and multi-byte and invalid UTF-8.

- The rate-limit exempt check is lock-free and flat in the exempt-CIDR count.
  `RateLimiter.IsExempt` is the first decision inside `Allow`, so once a rate
  limit is configured it runs on every proxied request; it took a
  process-wide `RWMutex` read lock and then ran a linear `net.IPNet.Contains`
  scan, which made the length of an operator's exempt list the price of the
  gate for every *other* client. On a 4-core box it measured 59.7 ns with no
  exemptions and 3.95 µs at 256 exempt CIDRs (~15 ns per configured CIDR);
  reading an immutable view and probing a prefix-length-bucketed set it
  measures 3.06 ns and 63.9 ns — flat from 1 to 256 prefixes. End to end the
  whole `Allow` gate goes 1176 → 279 ns at 256 exempt CIDRs at four cores,
  and the per-op cost now falls with core count (3.99x from 1→4) where it used
  to rise (0.65x). The prefix-bucketing machinery is now one implementation
  (`prefixSet`) shared with the IP filter rather than a second copy. Verdicts
  are preserved exactly, including an IPv4-mapped probe continuing *not* to
  match a plain-v4 single-IP exemption — canonicalising that would widen an
  exemption. `RateLimiter.AddExemptions` is added as the bulk-load primitive
  and used by the boot settings restore and config import, so restoring a
  large exempt list stays linear. No API, metric, or dashboard change.
- The top-hosts counter's tracked-host path is lock-free. `topHosts.Record`
  runs on every allowed request and took a process-wide `RWMutex` read lock
  to read a map that in steady state never changes; `RLock`/`RUnlock` are two
  atomic read-modify-writes on one shared word, so this was a throughput
  ceiling rather than a constant cost — on a 4-core box it measured 35.8 /
  92.6 / 96.8 ns/op at 1 / 2 / 4 cores, i.e. four cores delivered 0.37x the
  throughput of one. Backed by a `sync.Map` it measures 42.0 / 26.1 / 16.1
  ns/op — 6.0x at four cores and a curve that improves with core count. The
  distinct-host cap, the decay pass and `Top` are unchanged and still
  serialised. No API, metric, or dashboard change.
- Destination-category rules no longer allocate once per rule per request.
  `urlcat.Store.MatchesHost` / `MatchesHostAdmin` answer "is this host in
  category C?" and are called once per category-scoped access rule per proxied
  request. Both derived their index key with
  `strings.ToLower(string(cat))`, which allocates whenever the name carries an
  uppercase letter — and all 21 shipped SaaS category names do — so a rulebase
  with N `destCategory` rules charged N heap allocations to every proxied
  request to re-derive a value that is pure configuration: the rule's category
  name is fixed when the admin writes the rule. The key is now folded into a
  caller-owned stack buffer and the map is probed against those bytes
  directly. A category name too long for that buffer (the admin API accepts up
  to 256 bytes) or carrying non-ASCII keeps the string `strings.ToLower`
  already produced and is probed as a string, so no supported name became more
  expensive than it was before the optimization. On a 4-core box, with both
  arms benchmarked in one session (medians of n=5), the probe goes
  204.4 → 137.4 ns on a miss and 170.1 → 105.7 ns on a hit, at 1 alloc → 0 in
  every posture; through the real policy
  scan against an uncategorized destination it goes 2420 → 1635 ns at 10
  rules, 8572 → 5524 ns at 50, and 31670 → 19106 ns at 200, with 10 / 50 / 200
  allocs → 0. Under 4-way concurrency the same probe moves only 94.3 → 88.2 ns,
  because the per-call read lock — untouched here — dominates once several
  cores contend. Matching semantics are unchanged exactly: a pure-ASCII name
  folds byte-wise as `strings.ToLower` already did, and anything non-ASCII
  falls back to `strings.ToLower` itself, so Unicode folding is never
  reimplemented. Pinned by a differential against the verbatim pre-fix key
  expression, a fuzz target, and a deterministic zero-allocation gate. No API,
  metric, or dashboard change.

### Fixed

- Three decisions measured elapsed time on the **wall clock** and stopped firing
  across a backwards clock step — an NTP correction of a drifted clock, a VM
  suspend/resume, a container host's clock change, `hwclock` at boot. All three
  stamped with `time.Now().UnixNano()` and read back with
  `time.Since(time.Unix(0, stamp))`; `UnixNano()` discards the monotonic reading
  and `time.Unix(0, n)` reconstructs a value that has none, so Go subtracts two
  wall-clock values. A step backwards leaves the stamp in the *future* and the
  elapsed duration goes **negative**, which satisfies neither `>= deadline` nor
  `>= grace`, so each decision was suspended for however far the step went.

  The **tunnel idle reaper** (1h window) stopped reaping, and the tunnels it
  then held were precisely the idle, possibly half-open ones it exists to
  collect — peer still ACKs, never sends, never FINs — at two sockets, two
  goroutines and two pooled relay buffers each, on the CONNECT-bypass and
  SOCKS5 paths alike. Under many simultaneous connections or long-lived tunnels
  that is file-descriptor and memory exhaustion on the data plane; a step
  *forwards* is the mirror image and tears down every long-lived tunnel at once.
  The **data-plane readiness grace** (5min) stopped closing, so `/ready` kept
  reporting `cp_poll: ok` while the control plane was genuinely unreachable and
  the node's policy went stale. The default verdict is report-only on that row,
  so there the loss is the signal itself; on a strict probe (`/ready?strict=1`),
  which does gate on the row, the suppressed `fail` also kept the node's verdict
  `ready` and so held it in the load-balancer rotation. And both **roster durability-degraded log gates** latched
  suppressed (a negative age is always under the interval), silencing the only
  operator-visible signal that admin roster writes are not surviving a restart
  while the suppressed counter climbed where nobody reads it.

  Sorting the affected and unaffected sites by how they *store* the stamp makes
  the cause exact: every site that was wrong holds it in an `atomic.Int64`,
  which cannot hold a `time.Time` and so forces the `UnixNano()` conversion that
  drops the monotonic reading. `atomic.Int64` remains the right choice at all of
  them — a lock-free stamp shared between two relay goroutines, or read on a
  probe path — so the fix is one shared primitive (`monoNanos`/`monoSince`) that
  makes that representation safe by construction rather than four local patches.
  The HA self-fence deadline was already correct and explicitly so, because it
  keeps a `time.Time` field, which retains its monotonic reading for free.

  Deliberately *not* implemented as `internal/admission`'s negative-age guard:
  there a bad stamp must fail toward the local decision, but here "expired"
  tears a tunnel down or flips a readiness row to fail, so "negative means expired"
  would reap live tunnels and flap every node's probe on any backwards step,
  including the sub-second NTP corrections that are routine. A negative control
  pins that choice. Absolute-time decisions are untouched: session and IdP token
  expiry, certificate validity and log-timestamp rendering are civil instants
  and stay on the wall clock. Gates: 9, four verified failing against the
  pre-fix tree, including an AST guard over all 385 package-main sources that
  bans the `time.Unix(0, nanos)` elapsed idiom while leaving the legitimate
  `time.Unix(seconds, 0)` absolute uses alone. `internal/ocsp` has the same
  defect in a log gate, recorded as register row CA-21 rather than widening this
  change into another package. Review:
  `roadmap/CHAOS-ENGINEERING-REVIEW.md` §47 (CHAOS-83).

- A leaf-certificate sign already in flight could outlive the CA it was started
  against. Replacing the root CA (`InitCA`, `ImportBundle`, `LoadCustomCA`, and
  `ClearCache`) cleared the leaf cache, which is not sufficient on its own: a
  sign that began before the replacement was still running against the outgoing
  CA, and when it completed it repopulated the just-cleared cache with that
  outgoing CA's leaf — served to every client for the full one-hour cache TTL,
  and rejected by any client that trusts only the newly installed CA. A CA
  replacement is exactly the moment an operator expects the old CA to stop
  being used. The cache now carries a CA *generation* retired in the same
  locked step that clears it, a sign records the generation it started under,
  and a result whose generation has been retired is dropped rather than cached;
  a new CA-install path that cleared the cache without retiring the generation
  would silently reintroduce this, so that is pinned structurally rather than
  behaviourally. Found by Codex review on the leaf-sign single flight above,
  which briefly widened the same window: a caller arriving *after* the
  replacement could join the pre-replacement sign and be handed its leaf, where
  previously it would have signed against the new CA itself. Flights are now
  scoped to the generation, so generations never join each other.

- A SOCKS5 listener bind failure no longer terminates the whole appliance
  (CHAOS-66). `startSOCKS5` bound with a single `logFatalf` branch, and
  `initSOCKS5` runs *before* the admin UI and the proxy listener start — so an
  occupied SOCKS5 port meant the HTTP/HTTPS proxy and the admin UI never came
  up at all, and under `restart: unless-stopped` an unattended crash loop
  recoverable only with shell access. This is the CHAOS-57 fault one plane
  over and it lands harder: there the management plane killed the data plane,
  here an *optional*, off-by-default listener killed the primary data plane,
  the management plane and the health endpoints together. The triggers are
  routine and invisible to `validatePortCollisions`, which only compares
  Culvert's own three ports to each other: a predecessor container still
  draining, a privileged port after `CAP_NET_BIND_SERVICE` was dropped, an
  interface not yet up. The listener now rebinds with a jittered,
  interruptible backoff for as long as the process lives, and an accept-loop
  failure that invalidates the socket — previously terminal until a restart —
  recovers the same way. **No SOCKS5 fault requires a node restart any more**,
  and the `socks5_listener` diagnostics row no longer tells operators to
  perform one. New read-only surfaces: `culvert_socks5_unavailable`,
  `culvert_socks5_bind_failures_total`, `culvert_socks5_binds_total` and
  `culvert_socks5_bind_backoff_seconds`, emitted only on a node with a
  configured listener. `runProxyUntilShutdown`'s fatal proxy-listener branch
  is deliberately unchanged. See `docs/operator/socks5-listener-health.md`.
- A SOCKS5 listener outage is now reported the moment its threshold elapses,
  not on the next retry. Both episode durations were measured between the first
  and *last* recorded failure, so they stopped advancing between attempts: with
  the rebind backoff at its 30 s ceiling (±20% jitter), a failure landing at
  29 s left `/healthz` reporting *degraded*, `culvert_socks5_listener_up` at
  `1`, the `socks5_listener` row saying *retrying* and the `socks5_listener_down`
  alert unfired for up to 36 s after the documented 30 s outage threshold had
  passed. Durations are now aged against the clock, and one sleep per outage is
  shortened so it cannot carry the supervisor past the threshold without an
  attempt to observe it (the alert is attempt-driven). A clock that jumps
  backwards can no longer shrink an outage already observed. The accept plane
  carried the same shape with a 1 s ceiling and is fixed identically.
- The `socks5_listener` row's suggested action now matches the failure reason.
  One action string — check the port owner and bind permission — was printed for
  every class, so a node out of file descriptors, or one whose interface had not
  come up, was directed to hunt the owner of a port nobody holds. Each bounded
  reason class now carries its own remedy; `network_error` and `listen_failed`
  remain the unrecognised classes and point at the log line.
- Listener failures are no longer misreported as network faults. Every bind
  error arrives wrapped in `*net.OpError`, which satisfies `net.Error`
  unconditionally, so the admin UI listener's classifier labelled every
  unrecognised errno `network_error` — pointing an operator at network
  troubleshooting for a socket or permission fault — and could reach
  `listen_failed` only for an error the `net` package had not produced. Both
  listener classifiers now require an actual timeout for `network_error`.
- A `config.yaml` `auth.user` (or CLI `-user`) value written with a YAML
  literal block scalar (`user: |` instead of `user: admin`) silently
  appended a trailing newline to the stored admin username. Every other
  local-admin-credential entry point (the web setup wizard) already trims
  this field; the CLI/config.yaml startup path did not, so the operator was
  permanently locked out of the admin UI — nothing typed at a login prompt
  can produce a trailing newline — with no error at startup and no
  indication of the cause. `resolveAuthStartupConfig` now trims the
  resolved username (never the password, which may legitimately carry
  whitespace) before it reaches `cfg.SetAuth`. Two review-round follow-ups
  closed the same gap at its other two edges: the CLI/YAML precedence pick
  (`s.authU = firstStr(...)`) now trims both candidates first, so a
  whitespace-only `-user` can no longer shadow a real `config.yaml`
  `auth.user`; and a resolved-empty username paired with a non-empty
  password is now a fatal startup error instead of silently reaching
  `cfg.SetAuth("", pass)`, which disabled local authentication entirely
  and discarded the configured password.
- **The SIEM/syslog feed reported that it was forwarding when it had stopped
  (CHAOS-81).** The `syslog_feed` operator-contract row decided on two strings
  fixed at startup, so a collector that went away during ordinary uptime left
  the node reporting `ok` — *"remote syslog/SIEM forwarding is active"* — while
  every audit and request event was discarded. Measured against the pre-fix
  tree: 49 of 49 audit events dropped, row still `ok`. Delivery loss reached no
  Prometheus series (so no alerting rule could be written), no `/healthz`
  field, no alert and no log line; the one counter that existed was cumulative
  with no time axis, so it could not distinguish a feed that is dark now from
  one that healed last week. `internal/syslog` now records delivery with a
  timestamp and a bounded failure reason, and `syslog_health.go` exposes
  `culvert_syslog_*` (emitted only when a collector is configured),
  `syslogDrops` on `/healthz` when non-zero, a delivery verdict on the
  diagnostics row and a fire-once `syslog_feed_down` alert. LOSS-BASED
  degradation requires an UNRESOLVED loss (losses since the last delivery, not
  the cumulative count) plus five minutes without a delivery, so it cannot fire
  on an idle node and a healed blip cannot mark a working feed as down; the
  transition is evaluated both on loss and on an independent 30-second timer, so
  a collector that dies and is then followed by a quiet period still pages. An
  UNMET INTENT — a configured collector with no writer, or one superseded by a
  re-point whose dial failed — degrades on its own, with no loss required and
  without waiting out that window, because nothing retries it.
  Recovery is declared only on an event that actually reaches the collector. `GET /api/syslog` gains `delivered`, `degraded`,
  `neverDelivered`, `lastSuccessUnix`, `secondsSinceEvent`,
  `lastFailureReason`, `queueDepth`, `queueCap` and `deliveryProvable`
  (contract `SyslogConfig`). Note that `udp://` — the default when the address
  omits a scheme — cannot prove delivery at all; every surface now says so.

- **`culvert_syslog_drops_total` could go BACKWARDS when the collector was
  re-pointed (CHAOS-81).** The health snapshot copied the record's retired
  totals and the writer they belong to under one lock, then re-read the
  *currently active* writer after releasing it — so a re-point landing in that
  gap paired a new writer's counters with retired totals that had already
  absorbed the old one's finals, and a whole generation's losses vanished from
  the scrape. Prometheus reads a decreasing counter as a reset and discards the
  interval. The snapshot now reads the writer it captured.
- **The SIEM alert said nothing had ever connected when something was still
  delivering (CHAOS-81).** A node that connects one collector and then fails to
  connect a newly configured one keeps delivering to the first. That is
  correctly reported degraded, but the page read *"no connection was ever
  established"* and *"NOTHING is serving it"* — both false, and both send an
  operator to debug a dial that succeeded. The alert and log line now
  distinguish a superseded target from a feed that never came up, and say that
  events are still reaching the previous collector. Those events are
  deliberately not counted as drops: they reached a collector, and
  `culvert_syslog_drops_total` measures events that reached no SIEM at all.

- **`POST /api/syslog/test` could still report a UDP datagram as accepted
  (CHAOS-81).** The previous fix asked the writer the probe was handed, but a
  collector re-pointed while the test event is queued hands that event — and
  its acknowledgement — to a successor which may use a different transport, so
  a probe queued on TCP and sent over UDP was still reported as accepted by
  the collector. The acknowledgement now carries the transport of the writer
  that actually sent it.
- **Events lost at the end of a long re-point chain were counted nowhere, and
  a healthy collector could be blamed for them (CHAOS-81).** A queued line
  follows a bounded chain of replaced collectors; past that bound the loss was
  charged to a collector whose totals had already been folded into the
  exported counters, so it appeared in neither `culvert_syslog_drops_total`
  nor `/healthz`. The same walk also checked its bound one step too early, so
  it could charge the loss to a collector it had never offered the line to —
  recording a failure reason against a collector that is working. Both fixed;
  the loss is now counted for the process even when no live writer can hold it.
- **Turning the SIEM collector off while another request was turning it on
  could leave the two disagreeing (CHAOS-81).** The address the admin API
  reports and `admin_settings.json` persists was written after the collector
  was published rather than with it, so an interleaved disable could leave the
  process forwarding nowhere while every config surface said forwarding was
  on — and the next restart re-enabled a collector the operator had switched
  off. The address is now published and cleared in the same step as the
  collector itself, and every reader goes through an accessor that takes the
  same lock.

- **Disabling an unreachable SIEM collector could page about it and silence
  the NEXT one (CHAOS-81).** The guard that refuses a stale degradation commit
  compared the writer pointer the snapshot was taken from against the one the
  record now holds. A collector whose dial failed leaves no writer, and
  disabling forwarding also leaves no writer, so `nil != nil` was false and the
  stale commit landed anyway: it fired `syslog_feed_down` for a feature the
  operator had just switched off, and set that record's fire-once latch, so the
  first real outage after forwarding was next enabled would have been silent.
  The health record now carries a generation bumped by every install, disable
  and reset, and the commit compares that instead — an identity rather than a
  pointer that can collide with another absent writer's.
- **`POST /api/syslog/test` could report a UDP datagram as accepted by the
  collector (CHAOS-81).** The probe took the writer it sent through as an
  argument but then read the configured target address separately to decide
  whether the transport can prove delivery, so a collector re-pointed between
  the two reads made it answer *"the collector accepted the test event"* for a
  datagram nothing may have received. UDP cannot confirm receipt, which every
  other surface says; the probe now asks the writer that served the line.

- **A SIEM event lost while a write was in flight could report the feed DOWN
  even though that write succeeded (CHAOS-81).** The failure count was read
  when the delivery began rather than when its write completed, so a
  queue-full drop landing in between was never resolved by the success; once
  such a loss became datable it could outlast the degradation window on its
  own, and a node that then went idle paged DOWN off a delivery that had
  worked. A delivery now resolves every loss recorded before it completed; the
  loss itself is still counted.
- **Disabling a SIEM collector that never connected kept counting losses
  (CHAOS-81).** Turning forwarding off cleared the health record but left
  skipped-event accounting armed, so every later audit and request event was
  charged as a SIEM loss for the life of the process and the bogus totals
  reappeared when forwarding was switched back on.
- **`/healthz` omitted the SIEM losses `/metrics` reported (CHAOS-81).** The
  `syslogDrops` field was gated on a writer having been installed, so it was
  withheld for precisely the outage — a configured collector whose dial never
  succeeded — in which every event is being lost.
- **Events lost to a SIEM collector that never connected were counted nowhere
  (CHAOS-81).** A configured-but-unreachable collector was reported down
  (`culvert_syslog_up 0`, a failing `syslog_feed` row), but both the audit and
  request fan-outs skip when no writer exists, so every lost event was charged
  to nothing: `culvert_syslog_drops_total` read `0` and `/healthz` carried no
  `syslogDrops` throughout the worst outage the plane can report. The loss is
  now folded into the process-lifetime total and named on the contract row.
  Counting is armed only while an operator has asked for a collector and none
  is installed, so a node that forwards nowhere still reports nothing.
- **The Settings panel reported "no delivery drops" right after a SIEM
  collector was re-pointed (CHAOS-81).** The drop counters are
  process-lifetime and survive a re-point, but the save handler rendered them
  from the save response, which does not carry them — an absent field reads as
  zero in the browser, so the panel showed a clean feed for one that had just
  lost events, until the page was reloaded. The panel now re-reads the
  authoritative `GET /api/syslog`, which is the one source for those numbers;
  a failed re-read leaves the existing count rather than showing a zero.
- **A SIEM event lost while no collector was connected could be uncounted if a
  collector connected immediately afterwards (CHAOS-81).** The check for
  "is a configured collector currently unmet" was made when the loss was
  charged rather than when the event failed to find a collector, so a
  successful reconnection landing in between erased a loss that had already
  happened.
- **Re-pointing or disabling a SIEM collector discarded most of the loss
  history it had just recorded (CHAOS-81).** A displaced collector's totals
  were folded into the exported counters at the moment it was displaced,
  while its queue was still being flushed, so every loss recorded during that
  final flush was held by nothing. Measured against the real disable path with
  a dead collector, of 2000 lost events between 32 and 1999 were missing from
  `culvert_syslog_drops_total` and `/healthz` — in one run the exported total
  read **zero** for a feed that had just lost everything. A displaced
  collector is now tracked until its queue has drained and its final totals
  are published, and only then folded; losses recorded after that point are
  counted for the process instead, so each one is counted exactly once.
- **A SIEM feed serving a superseded collector paged repeatedly (CHAOS-81).**
  When a node connects one collector and then fails to connect a newly
  configured one, it keeps delivering to the first and is correctly reported
  down. But a successful delivery to that first collector cleared the
  fire-once latch for the configured one and logged "SIEM feed delivering
  again", so the watchdog re-fired the DOWN alert on its next tick — a page
  every half minute, and a log line asserting a recovery that had not
  happened. A delivery no longer resolves an episode while the configured
  collector is still unreachable.
- **An omnibus settings save could persist a SIEM address paired with the
  wrong collector (CHAOS-81).** The configured address and the collector
  serving it were read in two separate steps, so a disable in between
  persisted an address the operator had just switched off — re-enabled at the
  next restart — and a re-point persisted one collector's address with the
  previous one's wire format. Address, intent and collector are now read
  together, in the same step that publishes them.
- **A queued event could be sent to a collector the operator had already
  replaced (CHAOS-81).** The handoff walk reported "no successor" both when
  there genuinely was none and when its hop bound was exhausted; the drain loop
  read the second as the first and delivered through the displaced writer's own
  connection. Exhausting the bound is now a counted loss, never a fall-back.
- **A dropped event that raced a successful delivery left its outage undatable
  (CHAOS-81).** The delivery was dated when its bookkeeping ran rather than when
  the write was attempted, so a concurrent queue-full drop looked older than the
  success it raced; the health plane refuses to date such an episode, so the
  feed could never reach the degradation threshold and the diagnostics row read
  "FAILING NOW … failing for 0s" for as long as the node stayed quiet.
- **`POST /api/syslog/test` could not fail (CHAOS-81).** It answered
  `{"ok": true}` unconditionally, which was correct while delivery was
  synchronous and became a channel-send acknowledgement once it was not: it
  returned `ok` for a collector that had been dead for a week, while the
  diagnostics row pointed operators at it to "confirm connectivity". It now
  waits, bounded, for a real outcome and reports `delivered`, `sent`
  (UDP — unprovable), `dropped` with the reason, or `unknown`. The outcome is
  that of the probe's own message, acknowledged by the delivery goroutine,
  rather than an inference from node-wide counters that another request's
  success could satisfy.

- **Re-pointing the syslog collector leaked a goroutine and a descriptor
  (CHAOS-81).** `InitSyslog` overwrote the active writer without closing it,
  stranding the previous one's delivery goroutine on an unreachable queue while
  holding its collector socket open — the abandoned collector saw an
  `ESTABLISHED` connection that never closed. Reached on every boot of an
  appliance configured from both YAML and persisted admin settings, not only on
  an admin re-point.

- **The syslog writer handle was read on the request path while the admin plane
  mutated it (CHAOS-81).** `globalSyslog` was a bare package-level pointer
  written by `POST /api/syslog` and read by `recordRequest`, the audit fan-out
  and three health surfaces — a data race confirmed under `-race`. It is now an
  atomic pointer published by a single swap, with every call site loading once
  into a local.

- The root-CA recovery record (CHAOS-50) could report a recovery with the
  wrong attempt count. A successful attempt set `recovered` from inside the
  attempt while the campaign loop counted it only after the attempt returned,
  so a reader of `GET /api/ca/status` or `/metrics` landing between the two
  writes saw `loadRecoveryAttempts` one short of the attempt that recovered it
  — including zero. Each attempt is now recorded as one locked transition
  carrying its count together with its outcome (error or recovered), so no
  snapshot can pair one attempt's count with another attempt's result. No
  change to the retry schedule, the never-mint rule or the log lines.
- An admin UI listener failure no longer terminates the proxy data plane
  (CHAOS-57). `startUI`'s listen goroutine called `logFatalf`, so an occupied
  admin port or an unreadable `-tls-cert`/`-tls-key` pair exited the whole
  process — under `restart: unless-stopped`, an unattended crash loop with no
  proxy, no admin UI and no health endpoint. The listener now rebinds with a
  jittered, interruptible backoff for as long as the process lives, re-reading
  the certificate on every attempt so a rotation self-heals with no restart,
  while the proxy keeps enforcing policy throughout. `runProxyUntilShutdown`'s
  fatal proxy-listener branch is deliberately unchanged. See
  `docs/operator/admin-ui-listener-recovery.md`.
- `culvert --prepare-downgrade` now writes its counts-only audit record to
  the durable audit log named by `-audit-log` before exiting.
- The real-binary browser smoke and the upstream test suites are hermetic
  under any user and any shuffle order (per-instance data roots; the
  rejected-document latch is reset per test environment).
