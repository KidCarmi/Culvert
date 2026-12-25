<p align="center">
  <img src="static/logo.png" alt="Culvert" width="200" />
</p>

<h1 align="center">Culvert</h1>

<p align="center">
  <strong>Self-hosted Secure Web Gateway &amp; identity-aware forward proxy</strong><br/>
  HTTP &middot; HTTPS &middot; SOCKS5 &middot; WebSocket &nbsp;|&nbsp; Single Go binary &middot; No runtime service dependencies
</p>

<p align="center">
  <a href="https://github.com/KidCarmi/Culvert/actions/workflows/ci.yml"><img src="https://github.com/KidCarmi/Culvert/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/KidCarmi/Culvert/actions/workflows/codeql.yml"><img src="https://github.com/KidCarmi/Culvert/actions/workflows/codeql.yml/badge.svg" alt="CodeQL" /></a>
  <a href="https://github.com/KidCarmi/Culvert/actions/workflows/security-release-gate.yml"><img src="https://github.com/KidCarmi/Culvert/actions/workflows/security-release-gate.yml/badge.svg" alt="Security Gate" /></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://goreportcard.com/report/github.com/KidCarmi/Culvert"><img src="https://goreportcard.com/badge/github.com/KidCarmi/Culvert" alt="Go Report Card" /></a>
</p>

---

## What is Culvert?

Culvert is a **Secure Web Gateway (SWG)** - a policy-enforcing forward proxy that sits between your users and the internet, deciding what traffic is allowed, inspecting it, and recording it. It delivers the capabilities enterprises buy from commercial appliances - TLS inspection, identity-aware policy, malware scanning, threat intelligence, SSO, and centralized management - as a **single Go binary** you run yourself.

There is no agent to install, no plugin marketplace to assemble, and no external database or message bus to operate. The binary is statically linked (no CGO); the only optional runtime companion is a ClamAV sidecar if you enable antivirus scanning.

**Who it's for:** security teams that need egress control and DLP-style inspection; network and platform teams that need a manageable forward proxy with SSO; and operators who want the transparency and cost profile of open source without giving up an admin console, metrics, and a control plane.

```bash
docker compose up -d          # a working proxy + admin UI, no config required
```

---

## Core Capabilities

| Domain | What you get |
|---|---|
| **Proxy** | HTTP/HTTPS forward proxy, full CONNECT tunneling, SOCKS5 (RFC 1928/1929, CONNECT), WebSocket relay, PAC auto-config, upstream proxy chaining |
| **TLS inspection** | Opt-in MITM with on-the-fly ECDSA P-256 leaf certs, per-host bypass, bounded leaf cache (10k entries / 1h TTL) |
| **Policy** | Priority-ordered, first-match rules across 8 condition types; default-deny (Zero Trust); Allow / Drop / Block Page / Redirect actions; per-rule TLS inspect-or-bypass |
| **Identity** | Proxy users: OIDC (Auth-Code + PKCE, token introspection), SAML 2.0, LDAP/AD; multi-IdP with email-domain routing. Admin console: local (bcrypt) accounts, TOTP 2FA, admin RBAC (admin/operator/viewer). Admin-console accounts never authenticate proxy traffic |
| **Content security** | ClamAV antivirus, pure-Go YARA engine, URLhaus + OpenPhish threat feeds, regex DPI on decrypted responses, file-type blocking, domain blocklists, UT1 URL categories, [CDR](docs/operator/cdr-content-disarm-reconstruction.md) (Content Disarm & Reconstruction via the Sluice sidecar) |
| **Observability** | Prometheus metrics, live SSE dashboard, structured JSON logs, syslog forwarding (RFC 3164/5424), signed webhook alerts, admin audit trail |
| **Distributed** | gRPC Control Plane / Data Plane with mTLS, config-snapshot sync, node groups, per-group bandwidth/QoS, config versioning, rolling upgrades, optional etcd fencing lease for HA |
| **Supply chain** | Signed release catalog (Ed25519 + Sigstore keyless), digest-pinned image dispatch, SLSA L3 provenance, Cosign-signed artifacts |

See the interactive **[architecture overview](docs/architecture.md)** and the **[Admin UI / Control Plane reference](docs/agent-context/domains/admin-control-plane.md)** for detail.

---

## Quick Start

### One-line install (Linux)

This script does more than start containers - it provisions the host. Tested on Ubuntu, Debian, RHEL, CentOS, Rocky, Alma, Fedora, Amazon Linux, and Arch.

```bash
curl -fsSL https://raw.githubusercontent.com/KidCarmi/Culvert/main/scripts/install.sh | bash
```

What it does:

1. Installs Docker Engine + Compose v2 from Docker's official repo (removing conflicting snap/distro packages first).
2. Provisions `/srv/culvert` (override with `CULVERT_DIR=...`) **without cloning the source repo**: it seeds the local `culvert/proxy:pinned` image (pulled from the public `ghcr.io/kidcarmi/culvert`), extracts the deployment files (compose files + maintenance-agent packaging) from the image's built-in `/app/deploy` bundle, and runs `docker compose up -d`. Running the script from inside a source checkout uses the checkout's files instead; images that predate the bundle fall back to a git clone.
3. Sets up **encryption at rest** - prompts for (or auto-generates) a passphrase and writes it to `.env`.
4. **Installs the host-side maintenance agent as a systemd service** (`culvert-maint`) - a best-effort, opt-out step that creates a `culvert-maint` user, a systemd unit, a scoped `sudoers` entry, and `/etc/culvert-maint/config.toml`, then wires Release Management to the proxy over a local Unix socket. The agent binary comes from the image's deploy bundle (falling back to the cosign-verified signed-release download, then a local source build). It never mounts the Docker socket into the proxy, and a failure here never fails the install. The `/srv/culvert` default is what makes the wiring work out of the box — a home-directory stack under a `0700` home (EC2, modern Ubuntu) is unreachable for the unprivileged agent user, and the installer then skips the agent fail-closed (the Release Management panel shows "Agent unreachable").

> **Opt out of the systemd agent** with `CULVERT_SKIP_MAINT_AGENT=1`, and skip only the Release-Management wiring with `CULVERT_SKIP_RELEASE_AGENT_WIRING=1`. If you want a containers-only install with no host-side service, set `CULVERT_SKIP_MAINT_AGENT=1` before running the script, or use the [Docker (manual)](#docker-manual) path below.

### Docker (manual)

```bash
git clone https://github.com/KidCarmi/Culvert
cd Culvert
docker build -t culvert/proxy:pinned .   # seed the local-only image tag the compose file resolves
docker compose up -d
```

No configuration is required - the setup wizard creates your first admin account on first visit.

> **`pull access denied for culvert/proxy`?** The compose file intentionally resolves the
> local-only tag `culvert/proxy:pinned` (the proxy image is pinned at the sudo boundary and
> never pulled by name). Seed it with the `docker build` line above, or:
> `docker pull ghcr.io/kidcarmi/culvert:latest && docker tag ghcr.io/kidcarmi/culvert:latest culvert/proxy:pinned`

### Endpoints

| Endpoint | URL | Notes |
|---|---|---|
| HTTP/HTTPS proxy | `http://localhost:8080` | Point your browser / PAC here |
| SOCKS5 proxy | `socks5://localhost:1080` | Disabled by default (`socks5_port: 0`); enable in config. Access policy applies, as for HTTP ([details](docs/operator/socks5-policy.md)) |
| PAC file | `http://localhost:8080/proxy.pac` | Browser auto-config |
| Admin UI | `https://localhost:9090` | Accept the self-signed cert on first visit |
| Health (liveness) | `http://localhost:8080/health` | `{"status":"ok", ...}` |
| Readiness | `http://localhost:8080/ready` | `200 {"status":"ready","checks":{…}}` or `503 not_ready` |
| Prometheus metrics | `http://localhost:8080/metrics` | Optional bearer-token protection |

> Note: `/health`, `/ready`, and `/metrics` are served on the **proxy** port (`8080`), not the admin-UI port.

```bash
curl http://localhost:8080/health
curl -x http://localhost:8080 https://example.com
```

### First-run checklist

1. **Setup wizard** - open `https://<host>:9090`, accept the cert, create the first admin. Required before any other API call. The admin account signs in to the admin UI/API only; it does **not** authenticate proxy traffic. To authenticate proxy users, configure an LDAP or OIDC provider under **Objects → Identity Providers** (see the [deployment guide](docs/deployment-guide.md)).
2. **Verify readiness** - `curl http://<host>:8080/ready` should return `200`; see [`docs/OPERATIONS.md`](docs/OPERATIONS.md) for the full checks map.
3. **Review Diagnostics** - Admin UI → **Infrastructure → Diagnostics** surfaces the operator contract (storage, policy load, root CA, session key, cluster TLS posture, release-management and config-version health). Resolve any `fail` rows before taking traffic.
4. **Enforce Zero Trust** - a fresh install with **no policy rules** starts in passthrough so you can't lock yourself out. Set `default_action: deny` (or add rules) to enforce default-deny from boot. See [Policy Model](#policy-model).

### Monitoring stack (optional)

> Requires a source checkout (see [Docker (manual)](#docker-manual)) — `docker-compose.monitoring.yml`
> and its `deploy/prometheus.yml` + `deploy/grafana` assets are not part of the one-line
> installer's source-free `/srv/culvert` bundle.

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
# Grafana → http://localhost:3000  (user: admin, password: $GF_ADMIN_PASSWORD, default "changeme")
```

The 12-panel **Culvert Overview** dashboard is auto-provisioned from `deploy/grafana/dashboards/culvert-overview.json`.

---

## Configuration

Culvert runs with sensible defaults and can be driven by the Admin UI, a YAML file, CLI flags, or any combination. See [`config.example.yaml`](config.example.yaml) for all documented fields.

### Minimal `config.yaml`

```yaml
proxy:
  port: 8080
  ui_port: 9090
  socks5_port: 1080        # 0 = disabled

default_action: deny       # allow (passthrough) | deny (zero-trust). Auto-detected if empty.

# LDAP is a TOP-LEVEL block (a sibling of `auth:`), not nested under it.
ldap:
  url: ldaps://ldap.corp.com:636
  bind_dn: "cn=svc-culvert,ou=Services,dc=corp,dc=com"
  base_dn: "ou=Users,dc=corp,dc=com"
  required_group: "proxy-users"

security:
  ip_filter_mode: allow    # allow | block | "" (off)
  ip_list:
    - 192.168.1.0/24
  rate_limit_rpm: 60       # requests/min per IP (canonical key; rate_limit is a deprecated alias)
  max_conns_per_ip: 256

upstream:
  proxies:
    - url: http://parent-proxy:3128
  health_interval: 30s        # sibling of `proxies` (a field on `upstream`, not on a proxy entry)
  circuit_breaker:
    threshold: 5
    timeout: 30s

rewrite:
  - host: "*.internal.example.com"
    req_set:
      X-Forwarded-By: Culvert
    resp_remove:
      - Server
```

### Key CLI flags

```
Core        -port 8080  -ui-port 9090  -socks5-port 0  -config <file>
TLS         -ca-path <bundle>  -tls-cert  -tls-key  -ui-no-tls
Auth        -ui-users-file <db>  -ui-allow-ip <cidrs>  -session-timeout 8
Filtering   -blocklist  -policy  -geoip-db  -clamav-addr  -yara-rules-dir  -threat-feed-db
Logging     -logfile  -log-max-mb 50  -request-log <file>  -request-log-max-mb 100  -audit-log  -syslog
Metrics     -metrics-token  -rate-limit-rpm  -otlp-endpoint <url>
Control Pl. -cp-grpc-addr  -cp-grpc-cert  -cp-grpc-key  -cp-grpc-ca
Data Plane  -dp-cp-addr  -dp-node-id  -dp-cert  -dp-key  -dp-ca
```

Less common flags (the full list is `culvert -h`). Unless noted, a non-empty / non-zero / `true` flag value overrides the matching `config.yaml` value; an empty, zero or `false` flag falls through to the YAML value, so a flag cannot clear a setting the config file makes:

| Flag | Purpose |
|---|---|
| `-ip-filter-mode allow\|block` | IP filter mode. Any other value aborts startup. YAML: `security.ip_filter_mode`. Filtering is off only when both are empty: `-ip-filter-mode=` does not disable a mode set in YAML; clear the YAML key instead. |
| `-trust-forwarded-headers` | Trust `X-Forwarded-Host` and `X-Forwarded-Proto` only (OIDC redirect URL when `proxy.base_url` is unset, CP/DP bootstrap URLs). It does **not** trust `X-Forwarded-For`: client-IP resolution for admin allowlists, rate limits, lockout and audit uses `-trusted-proxy-cidrs` / `proxy.trusted_proxy_cidrs`. OR-ed with `proxy.trust_forwarded_headers` (either enables it). Unscoped (any direct peer) - read [OPERATIONS.md](docs/OPERATIONS.md) item 6 first. |
| `-syslog-format rfc3164\|rfc5424` | Remote syslog message format (default `rfc3164`); used with `-syslog`. |
| `-revocations-file`, `-fileprofiles-file`, `-cluster-db` | Persistence paths for session revocations, file-extension profiles and cluster state (e.g. `/data/revocations.json`). |
| `-cat-sync-interval 24h` | Re-sync interval for the URL category community feed (with `-cat-feed-db`). |
| `-scan-svc-listen :8484` | Run as the scan-microservice sidecar on this address (the client side is `-scan-svc-url`). `/scan` inspects bodies only with ClamAV (`-clamav-addr` / `security_scan.clamav_addr`) or loaded YARA rules (`-yara-rules-dir`) on the sidecar process itself; configured DPI patterns apply separately to text content types. `security_scan.enabled` or a threat-feed DB alone does not scan bodies (threat feeds check URLs and domains only): `/health` still reports ok and `/scan` answers clean for every body it can read whole. A body past the sidecar's own scan window (`security.max_scan_mb` **in the sidecar process**, which nothing reconciles with the caller's) is refused with `413` rather than answered for the prefix it read; `/health` publishes that window as `scan_window_bytes` and the refusal count as `oversize_refused`, and the client counts the refusal as `culvert_scan_skipped_total`. |
| `-list-backups -backup-dir /backup` | Print every regular file in `-backup-dir` (absolute path, default `/backup`) as a JSON array and exit. Entries are not filtered or validated as Culvert backups (directories and symlinks are skipped; `encrypted` is a magic-byte probe only), so keep the directory free of unrelated files. |
| `-cdr-enabled`, `-cdr-endpoint`, `-cdr-certs-dir`, `-cdr-default-profile`, `-cdr-timeout-sec`, `-cdr-max-file-size-mb` | Sluice CDR client: enable, gRPC endpoint, bootstrap mTLS bundle directory (`ca.pem`, `client.pem`, `client.key`; read only while no instance is enrolled; UI enrollment writes `<data-dir>/integrations/sluice/<name>` instead), fallback profile (`default`), per-file deadline (>=30 s, default 35) and per-file size cap (default 50 MiB; larger files are not rejected: they skip sanitization and pass through unmodified, whatever the fail mode). `-cdr-enabled` can only turn CDR on; it cannot disable a config that enables it. |
| `-cdr-fail-mode open\|closed`, `-cdr-default-mode`, `-cdr-server-fingerprint` | Sluice CDR client: behaviour when a Sluice call fails (default `open` passes the original file through; `closed` blocks it; the same mode is applied when no instance can be called at all — initial dial failed at startup, nothing enrolled, or every circuit breaker open — where `open` passes the file through unsanitized and `closed` refuses it with block reason `cdr_unavailable`, counted in `culvert_cdr_fail_closed_total`), mode sent when no policy rule applies (`ENFORCE` default, `REPORT_ONLY`, `BYPASS_WITH_REPORT`) and the pinned SHA-256 of Sluice's server certificate (64 hex chars, optional `sha256:` prefix and `:` separators). An invalid `-cdr-fail-mode` or `-cdr-server-fingerprint` aborts startup; an unrecognized `-cdr-default-mode` is treated as `ENFORCE`. YAML: `cdr.fail_mode`, `cdr.default_mode`, `cdr.server_fingerprint`; config load validates these only when `cdr.enabled: true` is in the file, so a disabled block turned on later by `-cdr-enabled` or the admin UI is not re-checked (a bad fail mode then acts as `open`, a bad mode as `ENFORCE`, a bad fingerprint fails the Sluice dial and leaves CDR off). |
| `-ui-san host,ip,...` | Extra SANs for the self-signed admin-UI certificate. Unlike other flags it does not override YAML: the values are **merged** with `proxy.ui_sans`. A non-empty SAN list saved in `admin_settings.json` (admin UI settings) replaces both at startup. Only used for the auto-generated certificate: ignored with `-ui-no-tls` (plain HTTP) or when both `-tls-cert` and `-tls-key` are supplied; with TLS on and only one of the pair supplied, the self-signed certificate is used. |
| `-support-bundle <path>` | One-shot, headless recovery command: writes a redacted support bundle containing only the always-on (L0) sections (currently product, health, readiness, crash and support metrics; crash holds the most recent recovered panic, if any) to `<path>` (a new file is created with mode `0600`; an existing file is overwritten and keeps its mode), prints its bundle ID, section counts and SHA-256, and exits without starting any listener. For the full bundle use the admin UI; see [support-bundles-and-diagnostics](docs/operator/support-bundles-and-diagnostics.md). |

> In the shipped Docker image, persistence paths such as `/data/ca.bundle` and `/data/ui_users.json` are supplied by the compose command line, not by binary flag defaults.

### Environment variables

| Variable | Purpose |
|---|---|
| `CULVERT_CA_PASSPHRASE` | Encrypts the inspection CA bundle (`-ca-path`) at rest. **Set it in production.** TLS inspection also runs without it, but the CA private key is then written to disk as plain PEM (meant for development and testing only), and `/api/diagnostics` warns on the `root_ca` row. Setting it later does not rewrite an existing plain bundle; the next write encrypts it: upload the same certificate and key again if your PKI issued the CA, otherwise force a Root CA rotation. The installer generates one for you. |
| `CULVERT_CA_PROVENANCE` | Classifies an inspection-CA bundle that carries no provenance record (every bundle written before the record existed): `culvert-managed` (Culvert generated the root, so Culvert may renew it) or `imported` (your PKI issued it; never renewed automatically). Startup-only, and deliberately not an admin-API/UI setting: it asserts who owns a trust anchor. An unrecognised or unset value leaves the CA unclassified, which fails toward *not* renewing. See [root-ca-expiry](docs/operator/root-ca-expiry.md) §5. |
| `CULVERT_LOG_PASSPHRASE` | Encryption-at-rest passphrase for the persistent log store. Falls back to `CULVERT_CA_PASSPHRASE` if unset; empty (both unset) = encryption off. |
| `CULVERT_SESSION_SECRET` | Hex-encoded session-cookie HMAC key (≥ 64 hex chars). Set the same value on every node behind a load balancer so sessions are valid cluster-wide; takes priority over a key rotated from the admin GUI (persisted node-locally in `<dataDir>/.session_secret`, 0600, never exported or backed up) and over `session_secret` in the config file. The order is env > GUI rotation > `session_secret` > random. A persisted rotation file that is unreadable or corrupt never falls back to `session_secret`: the node uses a random key and reports `state_file_session_secret`, and keeps doing so on later starts until a rotation (or a key received from the leader) replaces it and deletes the `.session_secret.corrupt.*` copy. HA standbys and data planes keep the file on the leader's key; a GUI rotation there is refused (409). An invalid value here aborts startup. |
| `CULVERT_C2_ENFORCE` | Admin-API RBAC enforcement mode. Default `enforce` (fail-closed); set `false`/`0`/`no`/`off` for shadow (log-only). Read once at startup. |
| `CULVERT_AUTHBYPASS_DISABLE` | Authentication kill switch. `1`/`true`/`yes`/`on` forces every Auth Policy `Exempt` rule and the Open default to require authentication; it never disables authentication. Read once at startup, per node. See [`docs/operator/authentication-kill-switch.md`](docs/operator/authentication-kill-switch.md). |
| `CULVERT_RELEASE_PROXY_REPO` | Bare image repository allowed for release dispatch (default `ghcr.io/kidcarmi/culvert`; no tag/digest). |
| `CULVERT_MAINT_AGENT_URL` | Local maintenance-agent endpoint (default Unix socket `/run/culvert-maint/culvert-maint.sock`). |
| `CULVERT_RELEASE_CATALOG_TRUST_KEYS` | JSON array of **public** Ed25519 catalog trust roots. Public keys only. |
| `CULVERT_RELEASE_CATALOG_VERIFY` | Signature mode: enforce (default when a trust root is present), `permissive`, or `disabled`. **Break-glass only** - leave unset in production. |
| `CULVERT_RELEASE_CATALOG_URL` | Optional signed-catalog origin for verified auto-seed at startup (enforce mode only). |
| `CULVERT_RELEASE_SIGSTORE_IDENTITY` / `_TRUSTED_ROOT` | Optional overrides for the keyless (Sigstore-identity) release-trust policy. Public material only. |
| `CULVERT_EXPERIMENTAL_UI` | Arms the new React/TypeScript admin frontend at `/app/` + `/assets/`. Default off (both routes 404); the legacy `/` UI keeps serving regardless. Development/preview only — not yet a supported production surface. |

---

## Policy Model

The policy engine evaluates rules in **priority order and stops at the first match** (`policy.go`). Each rule combines any of **8 condition types**:

1. **Source IP / CIDR**
2. **Authenticated identity**
3. **IdP group membership**
4. **Auth source** (OIDC / SAML / LDAP / local)
5. **Destination FQDN** - exact + wildcard
6. **URL category or category group** (UT1 + curated: Social, Streaming, Gambling, Malicious, Adult, …; a group is a named set of categories)
7. **Destination country** (GeoIP; **fail-closed** - unknown country does not match)
8. **Time schedule** - day-of-week + time window + IANA timezone

**Category matching is by membership.** A host can belong to several categories (a built-in entry can carry more than one, and an admin-created category can cover it by parent domain). A URL-category rule matches when the host belongs to that category; a category-group rule matches when it belongs to **any** category in the group. An uncategorized host, or a group that no longer exists, matches neither. The URL Lookup tool (`GET /api/urlcat/lookup`) and the Policy Tester report **one** category: the first hit in the order admin-created → signed category feed → community (UT1) feed. A rule on a different category the host also belongs to still matches, so do not read that single category as the full list.

**Actions:** `Allow`, `Drop`, `Block Page`, `Redirect`. Every rule also carries a **TLS action** - `Inspect` (full MITM) or `Bypass` (transparent tunnel).

**Default-deny (Zero Trust):** once any rule exists or `default_action: deny` is set, unmatched traffic is blocked. A fresh install with **zero rules and no explicit `default_action`** starts in passthrough by design, so you can't lock yourself out - enforce deny explicitly for production.

**Conflict detection:** overlapping rules with the same priority but different actions are surfaced as warnings at load and in the UI. **Policy Tester** dry-runs any host/user/IP against the live ruleset. Per-rule hit counters are exported to Prometheus (cardinality-capped at 200 series).

---

## Security Model

Culvert is built defense-in-depth. Every claim below is enforced in code.

| Area | Implementation |
|---|---|
| **Zero Trust** | Default-deny policy engine (see [Policy Model](#policy-model)) |
| **SSRF prevention** | `isPrivateHost()` resolves DNS and rejects private/loopback/metadata IPs before every outbound dial, **and re-checks the resolved IP at connect time** to close the DNS-rebinding TOCTOU window |
| **Log injection (CWE-117)** | `sanitizeLog()` strips CR/LF/TAB and C0 controls; `%q` formatting; internally generated request IDs are safe by construction |
| **Open redirect** | `isSafeRedirectURL()` requires absolute URL, http/https scheme, and non-private resolvable host |
| **Brute-force** | IP + user lockout after 5 failures (15-min cooldown), plus a 20-failure account-wide tier over a 10-min window |
| **Admin API rate limiting** | 60 req/min per IP on mutating (`POST`/`PUT`/`DELETE`) `/api/` endpoints |
| **Slowloris** | 60s read deadline on TLS-inspected client connections, re-armed per read |
| **CSRF** | Origin-based same-origin enforcement on mutating requests + `X-Frame-Options: DENY` and CSP |
| **Session security** | HMAC-SHA256 signed cookies, per-session 128-bit `jti`, dynamic `Secure` flag, fresh token per login, disk-persisted revocation list synced across the cluster via the control plane |
| **CA key protection** | AES-256-GCM with PBKDF2-SHA256 (600,000 iterations, NIST SP 800-132) at rest; atomic bundle writes |
| **Certificate revocation** | OCSP checking (fail-closed when a published responder is unreachable), currently scoped to the upstream parent-proxy TLS handshake only - **not yet wired to SSL-inspected origin certificates**. CRL checking is **not yet implemented** - see [Limitations](#limitations--known-gaps) |
| **Hop-by-hop stripping** | RFC 7230-compliant - parses the `Connection` header for dynamically listed hop-by-hop names |
| **Header scrubbing** | Strips private IPs from `X-Forwarded-For`, drops private `X-Real-IP`, always removes `X-User-Identity` before forwarding |
| **Password complexity** | 8 bytes minimum and 72 bytes maximum (bcrypt's hard limit; both bounds count UTF-8 bytes, not characters), with at least one uppercase letter, one lowercase letter and one digit (`validatePasswordComplexity`, `store.go`) |
| **Admin RBAC (defense-in-depth)** | Metadata-driven enforcement layer *in addition to* per-handler `requireRole`; report-only audit-completeness and role-divergence detectors; read-only governance surface at `/api/governance/control-plane` |

### Post-Quantum key exchange

Culvert is built with the Go toolchain pinned in `go.mod` (`toolchain` line; currently 1.27.x), whose `crypto/tls` **auto-negotiates the hybrid X25519 + ML-KEM-768 key exchange** when the peer supports it - protecting confidentiality against "Harvest Now, Decrypt Later" attacks on all TLS connections. This capability is inherited from the Go toolchain rather than configured by Culvert, and adds ~1ms to the initial handshake with no ongoing cost. Certificate **signing** remains classical ECDSA P-256; PQC signatures (ML-DSA) will follow when the Go standard library adds native support.

### Supply-chain integrity

- **Signed release catalog** - the Control Plane loads a catalog validated with fail-closed manifest-hash binding and **Ed25519 signatures (enforce-by-default when trust roots are present)**, plus a second **Sigstore keyless (identity-pinned)** scheme; freshness (`expires_at`) and rollback (`catalog_version`) protection are enforced in enforce mode. An unsigned catalog is never auto-trusted.
- **Digest-pinned dispatch** - releases resolve to an immutable `repo@sha256:<digest>` ref; the image is pinned at the sudo boundary and retagged locally, so a compromised maintenance user can only run a digest of the one configured repo.
- **Provenance & signing** - releases ship **SLSA Level 3** provenance and **Cosign keyless** signatures on images, binaries, SBOMs, and the catalog itself.

---

## Observability

### Prometheus metrics (`GET /metrics`, proxy port)

| Metric | Type | Description |
|---|---|---|
| `culvert_requests_total` | counter | All proxy requests |
| `culvert_requests_allowed` | counter | Forwarded requests |
| `culvert_requests_blocked` | counter | Blocked requests (all reasons) |
| `culvert_requests_auth_fail` | counter | Authentication failures |
| `culvert_bytes_sent_total` / `culvert_bytes_recv_total` | counter | Bytes to client / from upstream |
| `culvert_request_duration_seconds` | histogram | Request latency (11 buckets, 5ms-10s) |
| `culvert_policy_rule_hits_total{rule="..."}` | counter | Per-rule hit counter (capped) |
| `culvert_clamav_blocked_total` | counter | ClamAV blocks |
| `culvert_yara_blocked_total` | counter | YARA blocks |
| `culvert_threat_feed_blocked_total` | counter | Threat-feed blocks |
| `culvert_blocklist_size` | gauge | Blocklist entry count |
| `culvert_uptime_seconds` | gauge | Proxy uptime |

> Metric names are authoritative as of `metrics.go`. Run `curl -s localhost:8080/metrics | grep culvert_` against your build for the full current set.

### OTLP export (metrics + traces)

Optional push export to an OTLP/HTTP collector (e.g. the OpenTelemetry Collector, Grafana Alloy), independent of the pull-based `/metrics` endpoint above. Configure via `-otlp-endpoint <url>` / `otlp_endpoint` in `config.yaml`, or from the Admin UI's OpenTelemetry (OTLP) panel — cluster-synced and admin-durable, no restart required to change the endpoint. Unset by default (no export). The collector must be reachable at a public address: a private address, including a Docker or Kubernetes service name, is refused. See the [OTLP export guide](docs/operator/otlp-export.md) for what is exported, the limits and troubleshooting.

### Logging & SIEM

- **Structured logging** - text or JSON, with rotating files (configurable size thresholds).
- **Syslog forwarding** - UDP/TCP, RFC 3164 and RFC 5424, for Splunk / Elastic / QRadar.
- **Live SSE feed** - the Admin UI dashboard streams request activity in real time.
- **Signed webhook alerts** - HMAC-SHA256 (`X-Culvert-Signature`) for security blocks and for node health conditions (scanning, feeds, certificates, HA, storage). The receiver must have a public address. See the [alert webhooks guide](docs/operator/alert-webhooks.md).
- **Admin audit trail** - JSONL of every admin action, enriched with the authenticated actor. The file is append-only by convention, not cryptographically chained: forward it off-host (syslog) if you need tamper evidence.

---

## Deployment

### Single node

A single node with TLS inspection + ClamAV comfortably serves ~500 concurrent users. Minimum footprint for a full-feature deployment:

```
2 vCPU | 1.5 GB RAM | 2.5 GB disk (SSD recommended)
```

Proxy-only (no AV, no inspection): `1 vCPU | 128 MB RAM | 100 MB disk`.

### Control Plane / Data Plane cluster

Beyond ~500 users or ~1 Gbps sustained, scale horizontally with a gRPC Control Plane and stateless Data Plane nodes.

| Component | CPU | RAM | Storage | Role |
|---|---|---|---|---|
| Control Plane | 2 vCPU | 512 MB | 500 MB | Config sync, enrollment, dashboard - **no proxy traffic** |
| Data Plane node | 2 vCPU | 1 GB | 1 GB | Handles proxy traffic; receives full config from CP on connect |
| DP + ClamAV | 2 vCPU | 2 GB | 1.5 GB | Add ~1 GB RAM + 300 MB disk for AV |

- **DP nodes are stateless** - they receive their entire config (policy, blocklist, PAC, threat feeds, session key, bandwidth policies, node groups) from the CP over mTLS gRPC. Lose one, spin up a replacement, it auto-enrolls in seconds.
- **HA fencing** - optional etcd fencing lease (`-ha-etcd-*`) provides fail-closed leader election with epoch-based fencing; without it, the legacy leader/standby model applies. See [`docs/operator/ha-lease-failover.md`](docs/operator/ha-lease-failover.md).
- **Config versioning** - every mutation snapshots automatically (50-version history) with side-by-side diff and one-click rollback.
- **Backup / restore** - via the profile-gated `cli` compose service; see [`docs/operator/docker-compose-backup-restore.md`](docs/operator/docker-compose-backup-restore.md).
- **Catalog-driven install** - a fresh install selects its image from the signed release catalog (not GHCR tags), verifying the verifier binary, catalog, and image under one pinned identity. Operator inputs, fallback matrix, release-cutover checklist, and identity-rotation runbook: [`docs/operator/catalog-bootstrap-install-runbook.md`](docs/operator/catalog-bootstrap-install-runbook.md).

Detailed single-node, multi-node, and upstream-chaining topologies are in the **[Deployment Guide](docs/deployment-guide.md)**. Full sizing tables (per-connection memory, cluster throughput) are in [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

---

## Development

Requires Go at or above the `go` line in `go.mod` (language minimum 1.26); CI, the Dockerfile and release builds use the pinned `toolchain` version (currently 1.27.3).

```bash
go build -o culvert .                        # build
go test -race ./...                          # full suite with race detector
go test -coverprofile=cover.out ./...        # coverage
go test -fuzz FuzzIsPrivateHost -fuzztime=30s  # fuzz the SSRF guard
```

**Repository layout:** everything is `package main` at the root (composition roots and thin shims); logic/state/persistence live under 70 top-level directories in `internal/` (`ls -d internal/*/ | wc -l`; some, like the MCP gateway, are further decomposed into dozens of subpackages — 109 directories under `internal/` in total contain non-test Go source). A handful of standalone tools (the Maintenance Agent, the OpenAPI bundler, CI diagnostics) live under `cmd/` instead. Coding conventions are in [`docs/agent-context/conventions.md`](docs/agent-context/conventions.md), the `internal/` decomposition in [`roadmap/PACKAGE-ISOLATION.md`](roadmap/PACKAGE-ISOLATION.md), and the admin-API route-metadata contract in [`docs/agent-context/domains/admin-control-plane.md`](docs/agent-context/domains/admin-control-plane.md); [`AGENTS.md`](AGENTS.md) routes to the rest.

**Fuzz targets:** `FuzzIsPrivateHost`, `FuzzIsSafeRedirectURL`, `FuzzParseClamResponse`, `FuzzNormaliseFeedURL`, `FuzzMatchDest`, `FuzzParseYARALiteral`.

### CI & security pipeline

Pull requests are gated by two required checks - **Fast PR Gate** and **Deep PR Gate** - covering fmt/vet/build, diff-scoped `golangci-lint` (22 linters), the full `-race` suite with a 55% coverage floor, `govulncheck`, `gosec`, `gitleaks`, Trivy, and image/compose validation.

The main/tag security-release gate adds **9 blocking checks** - gosec, govulncheck, Trivy (filesystem + image), gitleaks, staticcheck, hadolint, `-race` tests, the coverage floor, and a license denylist (`go-licenses` blocks GPL/AGPL/LGPL in the main module's Go dependencies only) - plus **CodeQL** SAST, an informational **CycloneDX SBOM** (Syft), **Cosign** keyless signing, and **SLSA L3** provenance on releases.

Licensing beyond that denylist is checked by the legal compliance gate in [`compliance/`](compliance/README.md): every Go module of every shipped binary must be declared with an allowed licence, each release and the container image carry the matching third-party notices, and suppliers and outbound hosts are declared. It records open findings and does not, on its own, clear any artifact for commercial distribution - see [`compliance/DASHBOARD.md`](compliance/DASHBOARD.md).

---

## Limitations & Known Gaps

Stated plainly, because a security product should be honest about its edges:

- **Revocation:** OCSP only - **CRL checking is not implemented**. OCSP fails open when a certificate publishes no responder. More significantly, the OCSP callbacks are wired to the upstream **parent-proxy** TLS handshake only (the `upstream.proxies` YAML block or the admin UI's Upstream panel) - the SSL-inspected **origin** certificate, the one your MITM policy is deciding to trust on the client's behalf, is **not currently OCSP-checked at all**. This is a deliberate, owner-tracked scope decision, not an oversight - attaching the same fail-closed check to every inspected handshake would make egress depend on reaching an external responder, which is unacceptable on networks where outbound port 80 is blocked by policy. See [`docs/operator/ocsp-revocation-checking.md`](docs/operator/ocsp-revocation-checking.md#6-why-inspected-https-is-not-covered-yet) for the coverage matrix and rationale.
- **Fresh-install posture:** with zero rules and no `default_action`, the proxy starts in passthrough (allow), not deny. Enforce Zero Trust explicitly.
- **Post-quantum:** key exchange is quantum-resistant (inherited from the Go standard library); certificate signing remains classical ECDSA P-256.
- **SOCKS5:** CONNECT only - UDP ASSOCIATE is rejected. Stage-2 access policy (rules, categories, groups, geo, schedules, default action) applies to SOCKS5 as it does to CONNECT, always: no setting turns it off (the retired `socks5_policy_mode` values `legacy` and `shadow` stop startup). SOCKS5 has no TLS inspection, so an Allow rule that requires inspection is refused. SOCKS5 username/password is verified by LDAP providers only - never by admin-console accounts, and not by OIDC or SAML. HTTP proxy authentication never accepts admin-console accounts either. See [`docs/operator/socks5-policy.md`](docs/operator/socks5-policy.md).
- **License gate:** blocks GPL/AGPL/LGPL; CPAL is not currently enforced by the license check.
- **Sizing figures** in the deployment tables are engineering estimates, not published benchmarks - validate against your own workload before capacity planning.

---

## Roadmap

Development phases, production-readiness items, and the engineering governance model are tracked under [`roadmap/`](roadmap/) and [`docs/engineering/`](docs/engineering/). Near-term focus: CRL support. The catalog-driven release path is no longer a near-term item - it shipped (legacy Docker updater sidecar removed, DEBT-008 closed) and is now the sole day-2 update mechanism, dispatched through the maintenance agent; see [`docs/operator/release-management-agent.md`](docs/operator/release-management-agent.md). GUI parity for the HA fencing lease's startup-scoped settings (`-ha-etcd-*`, `-ha-lease-ttl`) is a deliberate, permanent deferral rather than pending work - the panel already surfaces live lease status/epoch, while the connection endpoints stay boot-time config by design; see [`docs/operator/ha-lease-failover.md`](docs/operator/ha-lease-failover.md).

---

## Contributing

1. Fork and branch (`git checkout -b feature/my-feature`)
2. `go test -race ./...`
3. Keep the admin-API route-metadata and config-surface parity tests green (see [current conventions](docs/agent-context/conventions.md))
4. Open a PR - the full CI pipeline (CodeQL, security gate, golangci-lint) runs automatically

---

## License

[MIT](LICENSE)
