# Culvert environment-variable and deployment-configuration findings

Revision: `8bc65dd`, clean worktree. This was a read-only investigation, and no repository file was changed.
Companion files in this directory: `env_vars.tsv` (80 rows) and `deploy_config.tsv` (63 rows).

## Method and counts

- **Scanner.** A `go/packages`/`go/types` program in `../envscan/main.go` (x/tools v0.53, built with go1.27.4). It does the following:
  - Seeds on `os.Getenv`, `os.LookupEnv` and `syscall.Getenv`.
  - Promotes any function to a wrapper when it forwards one of its own parameters into a seed, and iterates to a fixpoint. This is how `secret.ResolveProvider` and `runner.syscallGetenv` were found.
  - Treats calls through any `func(string) string` value with a constant env-shaped argument as reads. This covers the `getenv` injection in `release_wiring.go`, `release_catalog_sigstore.go` and `feeds_gen.go`.
  - Resolves every argument with `types.Info.Types[...].Value`.
  - Ran on three modules: root, `cmd/culvert-maint` and `tools/gosec`. All loaded with 0 package errors.
- **Root module, non-test code:**
  - 58 constant-resolved read sites and 41 distinct names.
  - 3 sites whose argument is not a constant:
    - `internal/secret/provider.go:135`: a struct field `p.envName`. Every constructor caller passes `secret.EnvKEKName`.
    - `internal/secret/provider.go:213`: the wrapper parameter. All three callers pass `CULVERT_KEK`.
    - `keyatrest_diagnostics.go:119`: a loop over the three `*_ENCRYPT` constants.
- **`cmd/culvert-maint`, non-test code:**
  - 0 constant sites and 2 non-constant sites:
    - `runner/env.go:8`: the name comes from `EnvAllow`, which is hard-wired to `CULVERT_BACKUP_PASSPHRASE` in `main.go:96`.
    - `server/handlers_d16b.go:129`: the name comes from the request field `passphrase_ref`, which is validated against `EnvAllow`.
  - Effective set: one name.
- **Other binaries:** `cmd/catalogfetch`, `cmd/apibundle`, `cmd/mcp-observe-acceptance`, `cmd/contractcheck` and `tools/gosec` read no environment variables. `cmd/catalogfetch` honours proxy variables implicitly through `http.ProxyFromEnvironment`.
- **Test files (counted separately):**
  - Root module: 66 constant read sites, 57 distinct names, 30 `_test.go` files, plus 6 non-constant wrapper sites (`envOr`, `envOrDefault`, `requiredEnv`, `envIntOr` and the telemetry fixture). Examples of names: `CULVERT_KEYCLOAK_*`, `CULVERT_OPENLDAP_*`, `CULVERT_E2E_SEED_*`, `CULVERT_RELEASE_SPEC_*` and the `*_CHILD` re-exec markers.
  - `culvert-maint`: 3 sites, all `PATH`.
  - 256 `t.Setenv` calls.
  - Frontend Playwright tests read 10+ `CULVERT_E2E_*` and `CULVERT_EVIDENCE_DIR` variables. All are test-only.
- **Variables read outside Go:**
  - Compose files: `HA_JOIN`, `HA_TOKEN`, `CP_*`, `ENROLL_URL`, `GF_ADMIN_PASSWORD`, `CULVERT_MAINT_GID` and the ClamAV knobs.
  - `scripts/install.sh`: about 20 `CULVERT_*` knobs.
  - `packaging/culvert-maint/install.sh`: 10 knobs.
- **No other configuration path uses the environment.** There is no `os.ExpandEnv` anywhere, so `config.yaml` has no env interpolation. The only non-test `os.Environ()` is `cmd/rootshard/execute.go:402`, which appends `GOCOVERDIR` for a child process.

---

## F1. The appliance fetches a remote catalog by default, while the shipped compose file says it does not

- **Severity:** Medium
- **Evidence:**
  - `docker-compose.yml:137-141` says: "When set AND trust roots are present … unset ⇒ no fetch. The installer never bakes a default URL."
  - `docker-compose.yml:143-146` says the Sigstore trusted root is "Unset ⇒ baked defaults (scheme dormant in OSS)."
  - In code, `release_wiring.go:197-201` returns `defaultReleaseCatalogURL` when the variable is unset. That value is `https://catalog.culvertlabs.com/release-catalog` (`release_wiring.go:233`).
  - `release_catalog_sigstore.go:43-52` embeds the public-good `trusted_root.json`, "so the Sigstore scheme is ACTIVE by default".
  - With at least one active scheme, `resolveCatalogVerifyMode` resolves to enforce. In that mode, `release_wiring.go:379-381` runs `runStartupAutoSeed`, and a refresh loop then runs every 6h (`release_wiring.go:243-256`).
- **Impact:**
  - A default single-node install, OSS build included, makes outbound HTTPS requests to a vendor domain at boot and every 6h.
  - The operator-facing compose comments say the opposite. `README.md:218` ("Optional signed-catalog origin") does not correct it.
  - The only opt-out is an environment value, `CULVERT_RELEASE_CATALOG_URL=off|none|disabled`, and the compose file does not pass it through by default. There is a read-only `catalog_url_source` field on `/api/releases`.
  - Customers with egress policies or privacy expectations will be surprised.

## F2. The image's default CMD keeps the admin roster in memory, so the first-run admin window can reopen after a restart

- **Severity:** Medium-High (likely; confirm in a runtime test)
- **Status (2026-12-13):** Confirmed at runtime and fixed for the roster: the image `CMD` now passes `-ui-users-file /data/ui_users.json` (`TestDockerfileCMD_SetupAdminSurvivesRestart`). The other omitted flags listed below are still open.
- **Evidence:**
  - `Dockerfile:230-237` sets no `-ui-users-file`. It also omits `-blocklist`, `-request-log`, `-idp-profiles-file`, `-fileprofiles-file`, `-cat-feed-db` and `-clamav-addr`.
  - The flag default is `""` (`main.go:431`). `auth_startup.go:47` loads the roster only when a path is set, and `auth_startup.go:92-95` logs that the roster is "IN-MEMORY ONLY".
  - `store.go:1564-1568`: `IsConfigured()` is true only with a user, a roster, a provider or the Exempt default.
  - `setup_bootstrap_window.go:62-80`: when there is no configured path, `durableSetupComplete()` returns false, so `bootstrapWindowOpen()` is true after every restart.
  - `setup_bootstrap_window.go:8`: while the window is open, `uiAuthMiddleware` grants unauthenticated RoleAdmin.
- **Impact:**
  - This affects `docker run` and Kubernetes or orchestrator deployments that use the image CMD, which `docs/operator/audit-and-request-log-persistence.md:31` names as a supported mode.
  - After any restart, the admin UI on :9090 can be unauthenticated until someone re-runs setup. Policy and blocklist edits are also lost.
  - Compose deployments are not affected: `docker-compose.yml:149-171` passes the full flag set.
  - There is a log line. A diagnostics row exists for roster durability (`admin_roster_durability`, referenced in `store.go:1150-1154`).

## F3. Security-weakening variables and how visible each one is

| Variable | Effect | How it is surfaced |
|---|---|---|
| `CULVERT_C2_ENFORCE=false/0/no/off` (`ui_metadata_enforcement.go:89-96`) | Route-metadata RBAC gate becomes log-only. Handler-level `requireRole` remains. | Yes: governance snapshot `KillSwitchActive` (`ui_governance.go:186`), diagnostics `c2_enforce_diagnostics.go:20`, support-bundle governance section. |
| `CULVERT_ALLOW_MULTIPLE_WRITERS=1` (`datadir_writer_lock.go:161-168`, `restore_inplace.go:495`) | Boot or restore proceeds despite a live lock holder. | Yes: WARNING log plus `dataDirWriterPosture` diagnostics row. |
| `CULVERT_RELEASE_CATALOG_VERIFY=permissive/disabled` (`release_wiring.go:49-57,144`) | Unsigned catalog accepted, or verification skipped. | Yes: startup warning plus `verify_mode` on `/api/releases` (`release_api.go:441,479`). |
| `CULVERT_RELEASE_SIGSTORE_IDENTITY` / `_TRUSTED_ROOT` | Replace the pinned trust identity or root. | Partly: `sigstore_*_source` on `/api/releases` (`release_api.go:407-413`). |
| `CULVERT_CA_PASSPHRASE` unset | Root CA private key persisted as plain PEM (`internal/ca/ca.go:300-302`). | Weak: only the startup log `encrypted=false` (`rootca_startup.go:120`). No diagnostics or GUI row found. The installer prompt choice 3 leads here (`scripts/install.sh:2095-2099`). |
| `CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE` (`scripts/install.sh:2873-2879`) | Root-executes the agent installer and binary from an image that failed cosign verification. | Installer terminal warning only. No persisted marker. **Not in any operator doc** (only `docs/security-reviews/2026-07-16-…`). |
| `CULVERT_BOOTSTRAP_SKIP_VERIFY=1`, `CULVERT_INSTALL_ALLOW_TAG_DISCOVERY=1` (`scripts/install.sh:856,1162`) | Trust the verifier without cosign; select the image by tag. | Installer warning only. Documented in the runbook. |
| `CULVERT_MAINT_SKIP_VERIFY=1`, `CULVERT_MAINT_CERT_IDENTITY`, `CULVERT_MAINT_CERT_OIDC_ISSUER` (`packaging/culvert-maint/install.sh:320,370,377,424`) | Skip or redirect agent signature verification. `CERT_IDENTITY` also applies on the download path. | Warning only. `CERT_OIDC_ISSUER` is not even in `usage()`. |

**Impact.** The runtime flags are well surfaced. The weak points are the installer-time trust overrides: once the install finishes, the product has no record that they were used. The unencrypted CA key at rest is also not reported by diagnostics, even though diagnostics does report opt-in key-at-rest posture for the cluster CA, DP node and CDR keys (`keyatrest_diagnostics.go:87-135`).

## F4. Trust-policy inconsistencies between the two installers

- **Severity:** Medium (deployment)
- **Evidence:**
  - `packaging/culvert-maint/install.sh:576-596` seeds `culvert/proxy:pinned` from `${CULVERT_PROXY_SEED_REF:-$PROXY_REPO:latest}`, which is unsigned and a mutable `:latest`, whenever the tag is absent.
  - `scripts/install.sh:1118-1175` forbids `:latest` and tag discovery except as a break-glass, and uses the signed catalog as the only authority.
  - `scripts/install.sh:605-615` hard-codes the cosign SAN to `KidCarmi/Culvert` "on purpose". The agent installer instead derives the identity from `CULVERT_MAINT_GITHUB_REPO` (`packaging/culvert-maint/install.sh:328,338-340`).
- **Impact:** Running the agent installer on its own on a fresh host pins the proxy to whatever `:latest` is, without verification. That bypasses the release authority the main installer enforces.

## F5. Agent-driven encrypted backup and pre-upgrade backup need an undocumented systemd environment drop-in

- **Severity:** Medium (customer-relevant behaviour reachable only through the environment)
- **Evidence:**
  - The agent reads the passphrase from its own process environment (`cmd/culvert-maint/internal/server/handlers_d16b.go:124-134`). Only `CULVERT_BACKUP_PASSPHRASE` is allowed (`cmd/culvert-maint/main.go:96-97`).
  - The shipped unit sets no `Environment=` or `EnvironmentFile=` (`packaging/systemd/culvert-maint.service:49-56`).
  - The only instructions are in `roadmap/D1.6-runtime-validation-checklist.md:48-52`. No `docs/operator` file mentions `passphrase_ref`, a drop-in, or pre-upgrade backup (checked with grep).
  - On the proxy side, `release_dispatch.go:382-388` silently degrades a requested `pre_backup` to `false` when no `passphrase_ref` is supplied. It is audited as `BackupSkipped`.
- **Impact:** Operators following the operator docs cannot get encrypted agent backups or pre-upgrade backups. Upgrades may then run without the backup the operator expected.

## F6. Customer features that exist only through the environment, with no GUI or admin API

These are mostly recorded GUI-parity deferrals.

- **Customer-tunable settings:**
  - `CULVERT_RELEASE_CATALOG_URL` (egress opt-out; see F1).
  - `CULVERT_RELEASE_REFRESH_INTERVAL`.
  - `CULVERT_CLUSTER_GRPC_COMPRESSION`.
  - `CULVERT_{CLUSTER_CA,DP_NODE_KEY,CDR_CLIENT_KEY}_ENCRYPT` and `CULVERT_KEK`.
  - `GOMEMLIMIT`.
- **Deployment and trust settings:**
  - `CULVERT_DATA_DIR`.
  - `CULVERT_TAC_TRUST_KEYS` and `CULVERT_TAC_ACTIVE_KEY_ID`.
  - `CULVERT_MCP_DISTRIBUTION_TRUST_KEYS`.
- **Preview gates:**
  - `CULVERT_EXPERIMENTAL_UI`. Operator docs (`docs/operator/upstream-proxies.md:138`, `pac-traffic-steering.md:156`, `cdr-content-disarm-reconstruction.md:12`) direct operators to `/app/...` screens that return 404 unless this gate is on. `README.md:220` calls it "not yet a supported production surface".
  - `CULVERT_MCP_SHADOW_READY` and `CULVERT_MCP_LIVE_DEPS`.
- **Not passed through by any compose file:** none of the settings above appear in `docker-compose.yml:112-148` except the release-catalog ones. A compose operator therefore has to edit the shipped file, which the maintenance-agent upgrade may later re-render.
- **No baked trust keys in repo builds:** no Dockerfile or workflow injects `-X main.bakedTACTrustKeysJSON` or `-X main.bakedReleaseTrustKeysJSON` (checked with grep of `.github/workflows` and `Dockerfile:61`). Repo-built images therefore cannot seal TAC support uploads without `CULVERT_TAC_TRUST_KEYS`. Ed25519 catalog roots are environment-only, and Sigstore alone provides enforce mode.

## F7. Secrets handled inconsistently through argv and environment

- **Severity:** Low
- **Evidence:**
  - `main.go:31-45` and `docker-compose.ha.yml:155-172` deliberately move `HA_TOKEN` out of argv because `/proc/<pid>/cmdline` is world-readable.
  - The DP service still runs `--enroll $$ENROLL_URL` (`docker-compose.ha.yml:268-269`). That URL embeds the enrollment TOKEN.
- **Impact:** Limited. Enrollment tokens are single-use with a TTL (`controlplane_server.go:606`, `ui_cluster.go:192`). The token is still exposed to other PID-namespace readers until it is consumed, and stays in argv afterwards.

## F8. Weak default credential in the monitoring overlay

- **Evidence:** `docker-compose.monitoring.yml:22,28` publishes Grafana on 0.0.0.0:3000 with `GF_SECURITY_ADMIN_PASSWORD=${GF_ADMIN_PASSWORD:-changeme}`. The default is documented in `README.md:122`. Prometheus is published on 0.0.0.0:9091 without authentication (`docker-compose.monitoring.yml:11-12`).
- **Impact:** An operator who enables the overlay without exporting `GF_ADMIN_PASSWORD` exposes Grafana with a well-known password. Grafana's datasource exposes proxy metrics.

## F9. Implicit `HTTPS_PROXY` handling differs between outbound clients

- **Severity:** Low (informational)
- **Evidence:**
  - `release_catalog_http.go:115` and `internal/supportupload/upload.go:127` use `http.ProxyFromEnvironment` with a dial-time SSRF guard.
  - The support-upload client adds a per-request origin preflight, because "with HTTPS_PROXY set, the dial guard only ever sees the proxy address" (`internal/supportupload/upload.go:90,269`; `docs/security-reviews/2026-07-24-…md:541`).
  - The catalog client explicitly relies on the dial guard only (`release_catalog_http.go:408-409`).
  - The OIDC client disables the proxy for the same reason (`auth_oidc.go:215-221`).
- **Impact:** With `HTTPS_PROXY` set, the catalog origin's private-address check is effectively delegated to the proxy. The origin is environment-controlled, so the risk is low.
- **Undocumented:** no operator doc says the binary honours `HTTP(S)_PROXY`/`NO_PROXY`. `scripts/install.sh:241-245` only warns about the Docker daemon.

## F10. Documentation and code disagree

- **`README.md:208`:** says `CULVERT_CA_PASSPHRASE` is "**required** for TLS inspection". The code runs inspection with an unencrypted key when it is empty (`internal/ca/ca.go:286-302`, `rootca_startup.go:120`).
- **`diagnostics.go:586`:** tells operators to provide "a `-ca-bundle` path". The flag is `-ca-path` (`main.go:417`). No `ca-bundle` flag exists.
- **`authpolicy.go:345-347,367-368,378-384`:** still say "Phase 0 wires no behavior" and "no API/UI is wired". `proxy.go:387`, `ui_authpolicy.go:92-94` and `ui_authpolicy.go:510` consume the kill switch and runtime toggle.
- **`support_collectors_reused.go:35-38`:** claims session HMAC and CA passphrase are reported as presence booleans. The struct (L39-60) has only `MetricsTokenSet`. The drift is harmless.
- **Persistence flags:** the Dockerfile CMD uses `-yara-rules-dir /app/yara` while compose uses `/data/yara`. HA compose omits `-request-log`, which is documented in `docs/operator/audit-and-request-log-persistence.md:30`.
- **`scripts/install-runner.sh`:** defaults `GITHUB_REPO=Claude-Test`, a stale repository name. This is CI infrastructure, not product.

## F11. Variables that are undocumented or documented only outside operator docs

- **No `.md` mention at all:**
  - `CULVERT_MAINT_FORCE_BUILD` (`scripts/install.sh:2870`).
  - `CULVERT_MAINT_CERT_OIDC_ISSUER`.
  - `CULVERT_MAINT_VERSION`, `CULVERT_MAINT_BIN`, `CULVERT_MAINT_GITHUB_REPO`, `CULVERT_MAINT_RELEASE_BASE` and `CULVERT_MAINT_CERT_IDENTITY`. These appear only in the `packaging/culvert-maint/install.sh` `usage()` text.
  - `CULVERT_FEED_GEN_*`: CI-only, but compiled into the product binary (`feeds_gen.go:371-392`; its only caller is `feeds_gen_test.go:449`).
  - `GH_TOKEN` and `GITHUB_API_URL` (CI tool `cireport`).
- **Only in security reviews, roadmap or ADRs:**
  - `CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE`.
  - `CULVERT_MAINT_SKIP_VERIFY` (outside `usage()`).
  - `CULVERT_MAINT_COSIGN_IMAGE`.
  - `CULVERT_GO_IMAGE`.
  - `CULVERT_PROXY_REPO`.
  - `CULVERT_MCP_LIVE_CREDENTIAL_KEK` (ADR-0035 only).
  - `CULVERT_HA_TOKEN` (`docs/deployment-guide.md`, not `docs/operator`).
  - `CULVERT_PUBLIC_IP` (`docs/enterprise/ENTERPRISE-PREREQUISITES.md` only).
  - `HA_JOIN`, `CP_*` and `ENROLL_URL` (compose comments and engineering reviews only).

## F12. Secret variables and the support bundle and diagnostics

**Result: no leak found.**

- **What the bundle contains:** 19 sections (`support_collectors*.go`). The `logs` section is the request-log ring (`support_collectors_reused.go:307-321`), not application log lines. `config` is booleans and counts.
- **What it does not contain:** no collector reads `os.Environ`, `/proc/self/environ` or `cmdline` (grep of `support_*.go` and `internal/support`).
- **Diagnostics:** key-at-rest diagnostics expose enums and variable names only (`keyatrest_diagnostics.go:68-121`). `GET /api/session-secret` returns only `shared` and `persisted` booleans (`ui_config.go:1888-1889`). The only env value logged at startup is `GOMEMLIMIT`, which is not secret (`memory_backstop.go:80`).
- **Residual gap (defence in depth):** the free-form scrubber (`internal/redaction/scrubber.go:106-112`) matches `password|passwd|secret|…token` keywords. It would **not** redact `CULVERT_KEK=…`, `CULVERT_HA_TOKEN=…` (bare `token` is not a keyword) or `CULVERT_*_PASSPHRASE=…` (`passphrase` is not a keyword) if such a line ever reached a kept field. It does catch `CULVERT_SESSION_SECRET=` through `secret`.
- **Maintenance agent:** operation records carry only the `passphrase_ref` name (`backups_api.go:462-465`).

## Discovery limitations

- **Scanner scope:**
  - Static analysis only, with default build tags (linux/amd64). Grep found no OS- or tag-gated non-test files that read the environment.
  - Wrapper promotion follows only parameters passed directly to a seed. Values stored in struct fields (for example `secret.envProvider.envName`) and names coming from slices or loops were resolved by hand; see the 5 non-constant sites above.
  - The `func(string) string` heuristic accepts any env-shaped constant passed to such a function value. Every hit was checked by hand.
- **Implicit stdlib or runtime reads** were added from knowledge rather than from the scanner: `HTTP(S)_PROXY`/`NO_PROXY`, `SSL_CERT_*`, `TZ`, `GOGC`/`GOMAXPROCS`/`GODEBUG`/`GOMEMLIMIT`. The same applies to third-party library env reads, such as the etcd and gRPC clients' `GRPC_GO_*` variables, which were not enumerated.
- **Shell scripts** were inventoried with `${VAR…}` grep plus manual reading of the relevant blocks. Bare `$VAR` uses without braces may be under-counted. Of the 3,210 lines in `scripts/install.sh`, only the security- and config-relevant blocks were read in full.
- **Workflows:** GitHub workflow `env:` blocks (36 files) were not inventoried as product configuration.
- **Not runtime-verified:**
  - "documented_in" picks the most operator-facing `.md` match via `grep -w` (excluding `docs/agent-context/history`). It does not judge whether the documentation is complete.
  - "has_admin_api_or_gui" was established from code references, not by exercising the UI.
  - F2's "window reopens" is a code-path inference. Confirm it with a runtime test (restart a plain `docker run` container after completing setup).
