# Culvert main binary: operator settings inventory, findings

Revision inspected: `8bc65dd` (clean worktree, the repository root). Read-only. Companion table:
`main_settings.tsv` (174 logical-setting rows, 15 columns). Helper outputs: `work/` (AST dumps of
`configSurfaces`, `uiRoutes`, struct fields, a handler call-graph scan, GUI path maps).

## Counts

| Metric | Count |
|---|---|
| Logical settings rows (some related fields grouped, e.g. `cdr.*` per field, `mcp.gateway.*` per field, one-shot CLI commands as 1 row) | 174 |
| Source: `yaml` only | 67 |
| Source: `yaml+flag` | 33 |
| Source: `yaml(+flag)+admin_settings` (YAML/flag seed, GUI value persisted in AdminSettings) | 19 |
| Source: `flag` only | 10 |
| Source: runtime API only (no YAML/flag key) | 43 |
| Has an admin API write path | 94 |
| Has an admin API read path but no write path | 62 |
| Has no admin API at all | 18 |
| Has any GUI (legacy `static/index.html` or React) | 137 (legacy 134, React 58) |
| Has a GUI write control (legacy 90, React 44) | about 90 |
| YAML/flag-only (no API write) | 80: 32 MCP gateway (a recorded startup-only deferral), 9 CDR (recorded later-phase), 8 legacy OIDC, 31 others |
| Rows traced deeply (handler to field to engine consumer to persistence) | 63 (rows marked `DEEP` in `notes`); the remaining 111 were traced shallowly (declaration, consumer, API, GUI) |

## Findings (ordered by impact)

### F1. Many cluster-synced settings are changed through the admin API but never sent to the Data Planes (HIGH, static evidence)
- **Evidence.** DPs get only *published* config. `GetConfig` serves `globalConfigStore.Get()`
  (controlplane_server.go:91-145). The store's version advances only through `UpdateFrom`, and only
  `publishCurrentConfigSnapshot` calls it (controlplane_snapshot.go:1361-1376). There is no periodic or
  middleware publish (I grepped every `publish*`/`UpdateFrom` caller, and auditEvent does not publish).
- **Handlers that change a `ClusterSynced` registry row and call no `publish*`:**
  - `apiDefaultAction` (ui_policy.go:2982-3010)
  - `apiBlocklist` / `blocklistAdd` (ui_policy.go:40, 169-176)
  - `apiSSLBypass` (ui_policy.go:3059)
  - `apiFileblock` (ui_security.go:605)
  - `apiSecurity` (IP filter mode, IP list, rate limit, exemptions; ui_security.go:250-325)
  - `apiConnLimit` (ui_config.go:2562-2581)
  - `apiOTLPConfig` (ui_config.go:2676-2714)
  - `apiRewrite` (ui_policy.go:1676)
  - `apiURLCat` / `apiURLCatHost` (ui_policy.go:1131, 1316)
  - `apiNodeGroups` (nodegroup.go:67)
  - `apiBandwidthPolicies` (bandwidth.go:41)
  - `apiDefaultAuthOutcome` (ui_config.go:2324)
- **Contrast.** These handlers do publish: `apiContentScan` (ui_security.go:553/590), `apiDomainAllowlist`
  (:971), `apiNetworkSettings` (ui_config.go:2488), PAC (pac.go:120), SaaS feed (saas_feed_api.go:260/407/435)
  and policy (`publishRunningPolicyChange`).
- **Impact.** In a CP/DP deployment, a GUI change stays local to the Control Plane until some unrelated
  publishing mutation happens. That includes default action allow to deny, a new blocked host, an IP
  allow-list change or a rate-limit change. Enforcement is inconsistent across the fleet. No test drives
  any of these handlers through to `globalConfigStore.Version()`.
- **Next step.** Confirm at runtime with a CP+DP bufconn test: call `apiBlocklist` POST and assert the version moved.

### F2. Turning a setting off or clearing it in the GUI does not survive a restart when config.yaml or a flag set it (HIGH for trust_forwarded_headers)
- **How it happens.** At startup, slices seed the values from YAML or flags:
  - ui_extras_startup.go:12-13
  - metrics_token_startup.go:12
  - observability_startup.go:49/63
  - connlimit_startup.go:46-61
  - ui_access_policy_startup.go:27/57

  `LoadAdminSettings` then applies only *truthy* values:
  - `if s.TrustForwardedHeaders {trustForwardedHeaders = true}` (admin_settings.go:721-723)
  - `len(s.UIAllowIPs)>0` (:712)
  - `len(s.UISANs)>0` (:718)
  - `s.BaseURL != ""` (:715)
  - `s.MetricsToken != ""` (:548)
  - `s.OTLPEndpoint != ""` (:544)
  - `s.SyslogAddr == "" → return` (:513)
  - `s.IPFilterMode != ""` (:435)
  - `s.RateLimitRPM > 0` (:441)
  - `s.ConnLimitEnabled && …` (:447)

  The save side also writes base_url and ui_sans only when non-empty (:827-831).
- **Impact.**
  - An admin who turns off forwarded-header trust in Settings > Network gets it silently turned back on
    at the next restart. The registry's own RollbackExclusion text says this re-enabling is the
    header-spoofing hazard it guards against.
  - "Remove restriction" on the admin-UI IP allow-list (GUI confirm at index.html:11322-11325; handler
    doc at ui_config.go:1974) brings the YAML list back after a restart.
  - The same happens when you disable syslog, OTLP, the rate limit, the connection limit or the IP
    filter, or clear the metrics token.
  - The reverse also holds. After the first GUI save, every non-zero value is pinned in
    admin_settings.json, so later edits to config.yaml for those keys are silently ignored.
    `AdminSettingsOverriddenSurfaces` (admin_settings.go:303-317) lists only the sentinel surfaces, so
    diagnostics do not show this.
- **Correct pattern already in the repo.** `TrustedProxyCIDRsSaved` (admin_settings.go:724-733) uses a
  sentinel, so an empty list survives a restart.

### F3. The legacy GUI's IP-filter "Off" radio does nothing (HIGH, GUI/API mismatch)
- **Evidence.** The radio is `value=""` (index.html:1483). `saveSecurity()` posts `{ipFilterMode:""}`
  (index.html:9809-9814). The handler acts only on a non-empty value and accepts only "allow"/"block"
  (ui_security.go:279-285).
- **Impact.** The request returns 200, writes an audit event and a config version, and the toast says
  "IP filter mode set to: off". The allow-list or block-list filter stays active.
- **No other way off.** No admin API turns the filter off, except a config import or rollback.
- **Pinned by a test.** `ui_security_partial_update_test.go:57` labels `""` as "no radio selected",
  which pins the no-op.

### F4. `POST /api/security` decodes `ipList` but never applies it (MEDIUM)
- ui_security.go:262 declares `IPList []string json:"ipList" // full replace`. No code reads `body.IPList`.
- **Impact.** A client following the field's contract gets 200, an audit event and a config version,
  with no change.

### F5. The Auth Exempt kill switch is in-memory only and stays on the Control Plane (HIGH, break-glass)
- **Evidence.** `PUT /api/authpolicy/killswitch` stores into `authExemptDisabledRuntime atomic.Bool`
  (authpolicy.go:383-387; ui_authpolicy.go:499-513). It is not persisted, not in AdminSettings or
  ConfigSnapshot, and has no publish.
- **Impact.**
  - A restart releases the switch, so exemptions come back with no signal.
  - Data Planes never engage it.
  - The GUI offers the control (index.html:16087-16096).
  - The comments at authpolicy.go:381-386 are stale: they still say "not exposed via API/UI yet".

### F6. The OCSP toggle is not persisted (MEDIUM)
- `POST /api/ocsp` enables or disables `globalOCSP` and audits (ui_security.go:1955-1993). It calls no
  `adminSettingsSave`, and AdminSettings has no field for it.
- **Impact.** After a restart the value comes from `proxy.ocsp_check` in YAML. Revocation checking an
  admin turned on in the GUI is silently off again. A rollback exclusion is recorded for this
  (config_surfaces.go:684), but durability is not.

### F7. SIGHUP hot reload changes live settings with no audit, config version or persistence (MEDIUM)
- **Evidence.** `applyHotReload` (main.go:1910-1979), called from the SIGHUP handler at
  main.go:1426-1438, re-applies these from YAML:
  - the blocklist file
  - the policy file and default_action
  - the rate limit
  - the IP filter mode (without the IP list)
  - rewrite rules
  - the upstream pool
- **What is missing.** It writes no audit event, no `saveConfigVersion` and no `adminSettingsSave`.
  Only a policy-file reload publishes.
- **Impact.**
  - GUI-managed values (rate limit, IP mode, default action, rewrite rules) are silently overwritten
    while the node runs.
  - admin_settings.json then disagrees with live state, and the GUI value wins again at the next restart.
  - When a CLI flag overrode a YAML key at startup, the YAML value wins on reload.

### F8. Session revocations persist only with the `-revocations-file` flag (MEDIUM)
- **Evidence.** The flag is at main.go:441 and is read at session_startup.go:25. There is no YAML key,
  no default under the data directory, and no API.
- **Shipped default.** `docker-compose.yml:132-150` does not pass the flag. The only signal is a WARN
  diagnostics row (session_revocation_health.go:666-672).
- **Impact.** The session signing key is now persisted to a node-local file (session_secret_persist.go),
  so logouts and deleted accounts become valid again after a restart, within the cookie TTL.

### F9. OTLP is validated differently by the API and by YAML/flags (MEDIUM)
- **Evidence.** The API applies `isPrivateHost` and refuses private or internal collectors
  (ui_config.go:2701-2708). YAML and flags apply no check (observability_startup.go:63-65).
  The YAML comment's own example is an internal host, `http://otel-collector:4318` (config.go:130-133).
- **Also.** Auth headers can be set only through the API (`otlp_headers`, admin_settings.go:69).
- **Impact.**
  - An on-prem collector on RFC1918 cannot be configured from the GUI.
  - A collector configured in YAML cannot send credentials.
  - Disabling OTLP in the GUI does not survive a restart (see F2).
  - The setting is cluster-synced but is not published (see F1).

### F10. Periodic upstream health probing exists only through YAML `upstream.health_interval` (MEDIUM)
- **Evidence.** The loop starts only when that interval is greater than 0 (upstream_pool_startup.go:32-35).
  An invalid duration is silently treated as 0 (upstream_pool_startup_config.go:43-48).
  `upstream.circuit_breaker.*` is also YAML-only, with the same silent fallback (:36-41).
- **Impact.** Upstreams configured only through the GUI or API get no periodic health check. They show
  `probe.configured=false` (ui_upstream.go:125) and the operator has no control to change that.

### F11. The admin-UI IP allow-list has no self-lockout guard (MEDIUM) — FIXED
- **Status.** Fixed on the API door. `POST /api/ui-allow-ips` (`postUIAllowIPs`, ui_config.go) now
  refuses with 409, changing nothing, a non-empty list that does not admit the caller's own client IP,
  resolved exactly as the IP guard resolves it (`realClientIP`, trusted-proxy aware) and tested with the
  guard's own predicate (`uiAllowlistContains`, ui_middleware.go). A caller whose address cannot be
  parsed is refused too; an empty list (allow all) is always accepted. The door also persists
  synchronously now (2E-A, `saveAdminSettingsForDoor`): a failed write answers 500 instead of 200.
  Tests: ui_allow_ips_door_test.go.
- **Original finding.** `SetUIAllowedCIDRs` (ui_middleware.go:75-99) and `apiUIAllowIPs`
  (ui_config.go:1978-2006) accepted a list that excluded the caller's own address.
- **Impact (before the fix).** The admin could lock themselves out. Recovery meant editing
  admin_settings.json by hand: the persisted non-empty list overrides YAML or the `-ui-allow-ip` flag (F2).
- **Still unguarded (not API writes of this setting).** YAML `ui_allow_ips`, the `-ui-allow-ip` flag
  and a hand-edited admin_settings.json apply at startup with no caller to check. Changing
  `trusted_proxy_cidrs` (`POST /api/settings/network`) changes the resolved client IP under an
  existing allow-list and can still lock the caller out. Other admins on other addresses can still
  be excluded by a list that covers only the caller.

### F12. Blocklist exceptions sit outside every config surface (MEDIUM)
- **Evidence.** `apiBlocklistExceptions` (ui_policy.go:402-460) audits each change and persists it to the
  `.exceptions` sidecar (internal/blocklist/blocklist.go:416-427).
- **What is missing.** Exceptions are not in configBackup (export, import, rollback). They are not version
  captured, not listed in `offRegistryRollbackExclusions`, and not in ConfigSnapshot.
- **Impact.** Data Planes block hosts that the Control Plane exempts. Exceptions are lost in an
  export/import migration.

### F13. Other settings that do not reach the Data Planes (MEDIUM)
- ~~`blocklist_mode` (registry row with no ConfigSnapshot binding)~~ — **fixed**: the mode is carried
  as the optional `ConfigSnapshot.BlocklistMode` (`blocklist_mode`, omitempty). A Data Plane installs it
  with the host list in one critical section and persists it to the `.mode` sidecar; a snapshot without
  it (an older Control Plane) or with an unrecognized value keeps the Data Plane's mode; a delta reply
  that changes it falls back to the full snapshot; the Control Plane door publishes it and a managed
  Data Plane refuses the local door with 409. Before this, a Control Plane in allow mode made every
  Data Plane block exactly the allowed hosts and allow everything else.
  Follow-up (CFG-001 owner decision): the blocklist exceptions are carried too
  (`blocklist_always_allowed`, installed with the list and mode), and under the
  Control Plane's allow mode a Data Plane enforces no local entry.
- ~~`dpi_bypass_hosts` (`content_scan_bypass_hosts` row, configBackup only)~~ — **fixed** (CFG-001
  owner decision): carried as `ConfigSnapshot.DPIBypassHosts` (`dpi_bypass_hosts`, a CLU-010 owner
  list, absent while unproven) and installed with the DPI patterns; on a managed Data Plane a local
  write never adds a bypass host and changes the list only by removal until the Control Plane has
  sent it (door 409); the Control Plane door publishes it.
- `scan_exclusions`
- `block_page_html`
- the kill switch (F5)

These change enforcement on the Control Plane only. The registry records them as not cluster-synced,
but the GUI does not say they are node-local.

### F14. Legacy GUI CDR Audit tab calls an endpoint that does not exist (LOW-MEDIUM)
- `cdrLoadAudit()` fetches `/api/requests?limit=200` (index.html:12373). No route exists; `/api/logs` is
  the registered one (ui_config.go:2728).
- The `.catch(() => ({entries: []}))` hides the 404, so the audit tab is always empty.
- This was the only unrouted path when I cross-checked all paths used by the legacy GUI and React
  against `uiRoutes`.

### F15. Customer-relevant settings that exist only in YAML or flags, with no API or GUI write (LOW-MEDIUM)
- **Community URL-category feed (UT1).** `-cat-feed-db`, `-cat-feed-url` and `-cat-sync-interval` are
  flags only, with no YAML key (main.go:435-437). An invalid interval silently becomes 24h.
- **Security scan tuning.** `security_scan.max_scan_mb`, `sync_interval`, `cache_ttl` and `cache_size`
  (scanning_startup_config.go:73-93):
  - Invalid durations silently fall back to the default, while other keys fail startup in
    `FileConfig.validate`.
  - Responses larger than `max_scan_mb` are forwarded unscanned.
  - `security_scan.enabled` is YAML-only.
- **Upstream mTLS client identity.** `proxy.client_cert_file` / `client_key_file` are YAML-only, with no
  flag and no upload; health is only shown (ui_security.go:1940).
- **SOCKS5.** `proxy.socks5_port` is YAML or flag only, and no settings API reads it.
- **Legacy OIDC introspection.** The `oidc.*` backend is YAML-only, with no read API or import path
  (unlike `ldap.*`, which has `/api/idp/legacy-ldap/import`). Includes `oidc.tls_skip_verify` and
  `ldap.tls_skip_verify`.
- **Admin UI over plain HTTP.** `-ui-no-tls` is a flag only.
- **CWD-relative defaults.** `proxy.url_categories_file` defaults to `categories.json` relative to the
  working directory (urlcategories_startup_config.go:57-60). `cluster.state_db` defaults to the same
  kind of path (cluster_startup_config.go:83). Sibling stores live under the data directory.

### F16. Weak validation on writes (LOW)
- **`POST /api/settings/network`** (ui_config.go:2441-2459):
  - `base_url` is stored unvalidated and drives OIDC/SAML callback URLs and PAC.
  - `ui_sans` is unvalidated. Bad names are dropped silently at the next boot by `encodableDNSSANs`.
    SANs take effect only after a restart; the GUI does say so.
  - The body is a full replace: an omitted `trusted_proxy_cidrs` wipes the list. The legacy GUI
    always sends all four fields.
- **`POST /api/metrics-config`** accepts an empty token (which opens `/metrics`) and has no minimum
  length. It stores the token in plaintext in admin_settings.json.
- **`POST /api/connlimit`** with `{enabled:true,maxPerIP:0}` is a silent no-op that returns 200
  (ui_config.go:2574-2578).
- **`blocklist feed interval`.** An empty value means OFF in the API (ui_policy.go:333-334) but the
  24h default in YAML (blocklist_startup_config.go:39).

### F17. Unsynchronized globals written by handlers (LOW)
- `trustForwardedHeaders` (store.go:2711), `uiExtraSANs` (tls.go:17) and `metricsToken`
  (metrics.go:776) are plain package variables.
- Admin handlers write them (ui_config.go:2458-2459, 2537) while request goroutines read them
  (auth_oidc_flow.go:1496, bootstrap.go:76, metrics.go:781).
- This is a data race under `-race`. The owners elsewhere use atomics or views.

### F18. Security-posture changes without a config version (LOW, possibly intended)
- `PUT /api/settings/default-auth-outcome` (ui_config.go:2324-2372) changes whether unmatched traffic
  needs authentication. It is audited but has no `saveConfigVersion` and no rollback-scope entry.
- `blocklist.feed.set/delete` (ui_policy.go:343/368) and `ocsp.toggle` are also unversioned. OCSP has a
  recorded exclusion.

### Secrets in GET or export responses: no defect found
Checked:
- `/api/metrics-config`: returns `tokenSet` only.
- `/api/otlp`: returns the header name only, and is admin-only.
- `/api/session-secret`: returns flags only.
- `/api/idp`: uses `publicIdPProfiles`.
- `/api/idp/legacy-ldap`: returns `bindCredentialConfigured` only.
- `/api/cluster/tokens`: returns hashes only.
- `/api/upstream` and export: `upstreamCredentialsOmitted`.
- Alert webhooks: `Secret` is blanked in `List`, and the URL is hidden from viewers per a test.
  `/api/config/export` (admin) still includes full webhook URLs, which are bearer credentials for
  Slack, Teams and similar receivers. That is deliberate (admin-only) but worth noting.

### Missing requireRole or auditEvent: no unrecorded gaps
- **GETs that rely only on uiAuthMiddleware.** `/api/settings`, `/api/default-action`, `/api/pac-config`,
  `/api/ocsp`, `/api/upstream/settings`. Each is recorded in a `uiRoutes` Note.
- **Mutations without `auditEvent`.** `/api/cluster/mode`, `/api/cluster/ha` POST and
  `/api/cluster/node-groups` are recorded "audit delegated" (they use `auditAdd` or helpers).
  `/api/syslog/test`, `/api/idp/discover` and `/api/releases/dispatch` are recorded as non-audited
  `M=true`.
- **Every settings mutation handler has a handler-level `requireRole`.**

## Discovery limitations
- **Static analysis only.** Nothing was run. F1, F2, F3, F5 and F6 come from code tracing and should be
  confirmed with focused tests before anyone acts on them.
- **Environment variables.** About 34 `CULVERT_*` variables are only noted, not inventoried row by row
  (examples: `CULVERT_SESSION_SECRET`, `CULVERT_AUTHBYPASS_DISABLE`, `CULVERT_CA_PASSPHRASE`,
  `CULVERT_DATA_DIR`, `CULVERT_RELEASE_*`, `CULVERT_MCP_*`).
- **Domains traced only shallowly.** Policy rules, auth/IdP/roster, MCP internals and release/backup
  flows. Their handlers were checked for role, audit and version calls, not field by field.
- **Engine consumers.** For shallow rows, the consumer cited is the startup resolver or store owner, not
  the final hot-path read.
- **React GUI.** Mapped by API-client usage in `frontend/src/api/*.ts`; component-level controls were
  not opened. Body fields matched the server structs for yara settings, scan exclusions, DPI bypass,
  domain allowlist, decryption redaction, logs retention, CDR and PAC config.
- **Registry coverage.** The `configSurfaces` registry (config_surfaces.go) covers only configBackup,
  AdminSettings and ConfigSnapshot. FileConfig, CLI flags and GUI parity are outside its parity tests
  (config_surfaces_test.go), so the YAML/flag rows here were built from the struct dump and grep, not
  from a registry.
- **Grouped rows.** Some related fields share a row, for example `tls_cert`/`tls_key`, the etcd TLS
  trio and the one-shot CLI commands, so 174 is a count of logical settings, not of struct fields.
  The raw totals are: FileConfig 113 declared fields (plus the nested LDAPConfig 9, OIDCConfig 8,
  CDRConfig 9 and upstream.Config 4), AdminSettings 72, configBackup 36, ConfigSnapshot 45, and about
  90 `flag.*` declarations in main.go.
