# Deployment Guide

Culvert supports three deployment modes. Choose the one that fits your scale.

> **Image tag:** the Compose examples below use `culvert/proxy:pinned` — a
> fixed **local-only** tag that must be seeded before the first `up`. If it
> isn't present, Compose falls back to a registry pull and fails with
> `pull access denied for culvert/proxy` (see README.md's troubleshooting
> entry). Seed it first via the
> [one-line installer](../README.md#one-line-install-linux)
> (`curl ... install.sh | bash`), which handles this for you, or build it
> yourself: `docker build -t culvert/proxy:pinned .`. See the `proxy:` service
> comment in `docker-compose.yml` for the full rationale (P1.4).

---

## 1. Standalone (Single Node)

Everything runs in one process — proxy, admin UI, policy engine, scanning.
This is the default and works for most deployments.

> **SOCKS5 (contract SWG-901).** The examples in this guide enable the
> optional SOCKS5 listener with `-socks5-port 1080`. Access policy decides
> SOCKS5 connections, as it does HTTP and CONNECT: policy rules and
> the default action apply. SOCKS5 has no TLS inspection, so an Allow rule that
> requires inspection refuses the connection. The IP filter, rate and
> connection limits, LDAP USER/PASS (never an admin-console account), the
> blocklist, the threat feed, plugins and the private-destination (SSRF) guard
> always apply. There is no setting that turns SOCKS5 enforcement off: the
> retired `socks5_policy_mode: shadow` and `legacy` stop startup; see
> [SOCKS5 policy](operator/socks5-policy.md).
> **Omit `-socks5-port` (and the `1080` port mapping) unless you need SOCKS5**,
> and consider `-socks5-bind` to keep it off external interfaces.

### Docker Compose

```yaml
# docker-compose.yml
services:
  culvert:
    image: culvert/proxy:pinned
    ports:
      - "8080:8080"   # HTTP/HTTPS proxy
      - "1080:1080"   # SOCKS5 (optional)
      - "9090:9090"   # Admin Web UI
    environment:
      CULVERT_CA_PASSPHRASE: "${CULVERT_CA_PASSPHRASE}"
    volumes:
      - culvert-data:/data
    command: >
      -port 8080
      -ui-port 9090
      -socks5-port 1080
      -ca-path /data/ca.bundle
      -ui-users-file /data/ui_users.json
      -idp-profiles-file /data/idp_profiles.json
      -policy /data/policy.json
      -blocklist /data/blocklist.txt
      -audit-log /data/audit.jsonl
      -threat-feed-db /data/threatfeeds.json
      -logfile /data/culvert.log

volumes:
  culvert-data:
```

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"
docker compose up -d
```

Open `https://localhost:9090` to complete the setup wizard.

> **Proxy authentication needs a proxy identity provider.** The administrator
> account the setup wizard creates (and any account in `ui_users.json`, or
> `-user`/`-pass`) signs in to the admin UI and API only. It does **not**
> authenticate proxy traffic, over HTTP or SOCKS5. To require proxy users to
> authenticate, configure an LDAP/Active Directory or OIDC provider under
> **Objects → Identity Providers** (or a legacy `ldap`/`oidc` block in
> `config.yaml`). Until one exists, a node with an administrator answers every
> proxy request that requires authentication with a `407` that nothing
> satisfies; requests an `Exempt` rule or the `Exempt` default covers
> ("open mode" in the wizard) are served as before. See
> [authentication rules](operator/authentication-rules.md).

> **SOCKS5 and access policy.** The examples on this page enable the SOCKS5
> listener (`-socks5-port 1080`). Drop the flag (and the `1080` port mapping)
> if you do not need SOCKS5. If you keep it, SOCKS5 connections are decided by
> the same access policy as HTTP and CONNECT (the default; no setting needed),
> in addition to authentication, the blocklist, the threat feed and the SSRF
> guard. SOCKS5 users sign in with a directory
> (LDAP) account; admin-console accounts cannot sign in to SOCKS5. See
> [SOCKS5 policy](operator/socks5-policy.md).

### Binary

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"

./culvert \
  -port 8080 \
  -ui-port 9090 \
  -socks5-port 1080 \
  -ca-path /data/ca.bundle \
  -ui-users-file /data/ui_users.json \
  -idp-profiles-file /data/idp_profiles.json \
  -policy /data/policy.json \
  -audit-log /data/audit.jsonl \
  -threat-feed-db /data/threatfeeds.json
```

### What you get

| Endpoint | URL |
|----------|-----|
| HTTP/HTTPS Proxy | `http://proxy-host:8080` |
| SOCKS5 Proxy (optional; policy not enforced, see caveat above) | `socks5://proxy-host:1080` |
| Admin Web UI | `https://proxy-host:9090` |
| PAC File | `http://proxy-host:9090/proxy.pac` |
| Prometheus Metrics | `http://proxy-host:8080/metrics` |
| Health Check | `http://proxy-host:8080/health` |

---

## 2. Multi-Node (Control Plane + Data Plane)

For high-traffic deployments, separate the admin UI / config management
(Control Plane) from the proxy workers (Data Plane). Data Plane nodes
poll the Control Plane every 30 seconds for config updates and push
metrics back.

```
                    ┌──────────────────────────┐
                    │      Control Plane        │
                    │   :9090 Admin UI/API      │
                    │   :50051 gRPC (mTLS)      │
                    │                           │
                    │   Config management       │
                    │   Metrics aggregation     │
                    │   Audit log               │
                    └─────────┬────────────────┘
                              │ gRPC (mTLS)
               ┌──────────────┼──────────────┐
               │              │              │
        ┌──────▼─────┐ ┌─────▼──────┐ ┌─────▼──────┐
        │  DP Node 1 │ │  DP Node 2 │ │  DP Node 3 │
        │  :8080     │ │  :8080     │ │  :8080     │
        │  Proxy     │ │  Proxy     │ │  Proxy     │
        │  traffic   │ │  traffic   │ │  traffic   │
        └────────────┘ └────────────┘ └────────────┘
               ▲              ▲              ▲
               │              │              │
          ─────┴──────────────┴──────────────┴─────
                      Load Balancer
```

### Step 1: Generate mTLS Certificates

The Control Plane and Data Plane nodes authenticate each other using
mutual TLS (mTLS). You need:

- A CA certificate (`ca.crt`)
- A Control Plane certificate + key (`cp.crt`, `cp.key`)
- A Data Plane certificate + key per node (`dp.crt`, `dp.key`)

```bash
# Generate CA
openssl ecparam -genkey -name prime256v1 -out ca.key
openssl req -new -x509 -key ca.key -out ca.crt -days 3650 \
  -subj "/CN=Culvert Cluster CA"

# Generate Control Plane cert
openssl ecparam -genkey -name prime256v1 -out cp.key
openssl req -new -key cp.key -out cp.csr -subj "/CN=culvert-control-plane"
openssl x509 -req -in cp.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out cp.crt -days 365

# Generate Data Plane cert (repeat per node)
openssl ecparam -genkey -name prime256v1 -out dp.key
openssl req -new -key dp.key -out dp.csr -subj "/CN=culvert-data-plane"
openssl x509 -req -in dp.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out dp.crt -days 365

# Clean up CSRs
rm -f cp.csr dp.csr
```

### Step 2: Start the Control Plane

The Control Plane runs the Admin Web UI and serves config to Data Plane nodes.

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"

./culvert \
  -ui-port 9090 \
  -cp-grpc-addr :50051 \
  -cp-grpc-cert /certs/cp.crt \
  -cp-grpc-key /certs/cp.key \
  -cp-grpc-ca /certs/ca.crt \
  -ca-path /data/ca.bundle \
  -ui-users-file /data/ui_users.json \
  -idp-profiles-file /data/idp_profiles.json \
  -policy /data/policy.json \
  -audit-log /data/audit.jsonl \
  -threat-feed-db /data/threatfeeds.json
```

> **Note:** The Control Plane can also proxy traffic itself (if you set `-port`).
> Omit `-port` to run it as a config-only node.

### Step 3: Add Data Plane Nodes (GUI Enrollment)

> The Data Plane examples below pass `-socks5-port 1080`. Policy is not
> enforced on SOCKS5 traffic - see the [SOCKS5 caveat](#1-standalone-single-node)
> in section 1 - so omit it unless you need SOCKS5.

The easiest way to add nodes is through the Admin UI enrollment system.
No manual certificate management needed.

1. Open the Admin UI at `https://control-plane:9090`
2. Navigate to **Infrastructure > Cluster**
3. Click **+ Enroll Node**
4. Configure optional constraints (node ID prefix, allowed CIDR, TTL)
5. Click **Generate Token**
6. Copy the enrollment command

On the new server:

```bash
# Download the Culvert binary (same binary used everywhere)
# Then paste the enrollment command from the GUI:

./culvert -enroll "culvert://enroll/control-plane.corp:50051/TOKEN?ca-fp=sha256:..."
```

The node will:
- Generate an ECDSA P-256 keypair
- Send a CSR to the Control Plane
- Receive a signed certificate + cluster CA
- Save certs locally (`dp-node.crt`, `dp-node.key`, `cluster-ca.crt`)

Then start the node normally:

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"

./culvert \
  -port 8080 \
  -socks5-port 1080 \
  -dp-cp-addr control-plane.corp:50051 \
  -dp-node-id $(hostname) \
  -dp-cert dp-node.crt \
  -dp-key dp-node.key \
  -dp-ca cluster-ca.crt \
  -ca-path /data/ca.bundle \
  -logfile /data/culvert.log
```

> **Enrollment tokens are one-time use and expire** (default: 24 hours).
> Generate a new token for each node.

### Step 3b: Manual Data Plane Setup (without enrollment)

If you prefer to manage certificates manually:

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"

./culvert \
  -port 8080 \
  -socks5-port 1080 \
  -dp-cp-addr control-plane.corp:50051 \
  -dp-node-id dp-east-1 \
  -dp-cert /certs/dp.crt \
  -dp-key /certs/dp.key \
  -dp-ca /certs/ca.crt \
  -ca-path /data/ca.bundle \
  -logfile /data/culvert.log
```

Repeat for each node, changing `-dp-node-id` to a unique identifier
(e.g. `dp-east-2`, `dp-west-1`).

### Node Management

From the Admin UI cluster panel you can:
- **View all enrolled nodes** with their status (connected/disconnected/revoked)
- **Revoke nodes** instantly — the node is immediately rejected on the next gRPC heartbeat
- **Monitor heartbeats** — nodes missing 3 consecutive polls (90s) are marked "disconnected"
- **Manage enrollment tokens** — view active/consumed/expired tokens

### Docker Compose (multi-node)

> The Data Plane examples below pass `-socks5-port 1080`. Policy is not
> enforced on SOCKS5 traffic - see the [SOCKS5 caveat](#1-standalone-single-node)
> in section 1 - so omit it unless you need SOCKS5.

```yaml
# docker-compose.multi.yml
services:
  control-plane:
    image: culvert/proxy:pinned
    ports:
      - "9090:9090"    # Admin UI
      - "50051:50051"  # gRPC
    environment:
      CULVERT_CA_PASSPHRASE: "${CULVERT_CA_PASSPHRASE}"
    volumes:
      - cp-data:/data
      - ./certs:/certs:ro
    command: >
      -ui-port 9090
      -cp-grpc-addr :50051
      -cp-grpc-cert /certs/cp.crt
      -cp-grpc-key /certs/cp.key
      -cp-grpc-ca /certs/ca.crt
      -ca-path /data/ca.bundle
      -ui-users-file /data/ui_users.json
      -idp-profiles-file /data/idp_profiles.json
      -policy /data/policy.json
      -audit-log /data/audit.jsonl
      -threat-feed-db /data/threatfeeds.json

  data-plane-1:
    image: culvert/proxy:pinned
    ports:
      - "8080:8080"
      - "1080:1080"
    environment:
      CULVERT_CA_PASSPHRASE: "${CULVERT_CA_PASSPHRASE}"
    volumes:
      - dp1-data:/data
      - ./certs:/certs:ro
    command: >
      -port 8080
      -socks5-port 1080
      -dp-cp-addr control-plane:50051
      -dp-node-id dp-1
      -dp-cert /certs/dp.crt
      -dp-key /certs/dp.key
      -dp-ca /certs/ca.crt
      -ca-path /data/ca.bundle
      -logfile /data/culvert.log
    depends_on:
      - control-plane

  data-plane-2:
    image: culvert/proxy:pinned
    ports:
      - "8081:8080"
      - "1081:1080"
    environment:
      CULVERT_CA_PASSPHRASE: "${CULVERT_CA_PASSPHRASE}"
    volumes:
      - dp2-data:/data
      - ./certs:/certs:ro
    command: >
      -port 8080
      -socks5-port 1080
      -dp-cp-addr control-plane:50051
      -dp-node-id dp-2
      -dp-cert /certs/dp.crt
      -dp-key /certs/dp.key
      -dp-ca /certs/ca.crt
      -ca-path /data/ca.bundle
      -logfile /data/culvert.log
    depends_on:
      - control-plane

volumes:
  cp-data:
  dp1-data:
  dp2-data:
```

```bash
export CULVERT_CA_PASSPHRASE="your-strong-passphrase"
docker compose -f docker-compose.multi.yml up -d
```

### Step 4: Verify Cluster

1. Open the Admin UI at `https://control-plane:9090`
2. Navigate to **Infrastructure > Cluster Nodes**
3. You should see both Data Plane nodes with their metrics

### What Syncs Between Nodes

| Synced (via gRPC) | NOT Synced (per-node) |
|---|---|
| Blocklist entries | Rate limit counters |
| IP filter list + mode | Session cookies |
| Rate limit config (RPM) | Connection counters |
| Auth enabled / default auth outcome | Leaf cert cache |
| OIDC/SAML IdP profiles | SAML AuthnRequest RelayState |
| External auth base URL | OIDC PKCE login state |
| Session HMAC signing key | Browser cookies (client-held) |
| Policy version | Scan result cache |

Browser sessions are designed to survive DP load balancing: once a DP
successfully completes OIDC or SAML login, the browser stores a signed
session cookie and any DP can verify it with the synced Session HMAC key.
The login callback itself still needs affinity while it is in flight:
SAML RelayState and OIDC PKCE state are node-local replay protections, so
`/auth/saml/callback` and `/auth/oidc/callback` should return to the DP that
started that login.

Each DP also persists the last successfully applied control-plane
`ConfigSnapshot` to its data directory as `dp_last_config_snapshot.json`
with `0600` permissions. On restart, the DP applies that snapshot before
its first CP poll. If the CP is temporarily down, the DP can continue
serving with the last-known-good local policy/auth configuration. Existing
browser sessions continue to validate as long as the cached snapshot
contains the shared session HMAC. New OIDC/SAML logins still require the
external IdP to be reachable, and in-flight callbacks still need load
balancer affinity to the DP that initiated the login.

### Load Balancer Setup

Place a TCP/HTTP load balancer in front of the Data Plane nodes.
Any load balancer works (HAProxy, Nginx, AWS ALB/NLB, etc.).

**HAProxy example:**

```
frontend proxy_frontend
    bind *:8080
    mode tcp
    default_backend proxy_nodes

backend proxy_nodes
    mode tcp
    balance roundrobin
    server dp1 10.0.1.11:8080 check
    server dp2 10.0.1.12:8080 check
    server dp3 10.0.1.13:8080 check
```

> **Tip:** Use sticky sessions (source IP affinity) for best performance,
> since each node maintains its own rate limit counters, cert cache, and
> short-lived IdP login state.

### Control Plane High Availability

A single Control Plane is a single point of failure for enrollment, config
sync, and the admin dashboard (Data Plane nodes keep serving proxy traffic on
their last-known-good config if the CP goes down — see "What Syncs Between
Nodes" above — but no new config or enrollments land until it's back).

Run a second Control Plane as a standby with `-ha-join <leader-cp>:50051` plus
the join token in **`CULVERT_HA_TOKEN`** (both are required — a node given
`-ha-join` with no token will not enter HA standby; the UI-generated deploy
command already includes the token).

Prefer the environment variable over the `-ha-token` flag. The token is the
key-wrapping passphrase for the cluster CA private key in the HA state bundle,
and a flag value is readable by any account in the PID namespace through
`/proc/<pid>/cmdline`, whereas `/proc/<pid>/environ` is restricted to the
process owner (`SEC-HA-TOKEN-ARGV-1`). `-ha-token` still works and takes
priority when both are set, and `docker-compose.ha.yml` already passes the
value by environment. By
default, a lost leader requires **manual** promotion of the standby
(`-ha-auto-failover` is off by default — a 2-node pair alone can't safely
tell "leader is dead" apart from "network partition"; with the flag on, the
standby still promotes itself only if it synced the leader's configuration
within the last 10 minutes). For **safe automatic**
failover, add an etcd fencing lease (`-ha-etcd-endpoints ...`) — see
[`docs/operator/ha-lease-failover.md`](operator/ha-lease-failover.md) for the
full setup and behavior.

---

## 3. Upstream Proxy Chaining

Culvert can forward traffic through one or more parent proxies instead
of connecting directly to the internet. This is useful for:

- Corporate environments with mandatory egress proxies
- Geographically distributed proxy tiers
- Adding Culvert's scanning/policy in front of an existing proxy

### Configuration

Via Admin UI: **Network > Upstream Proxies > Add Proxy**

Via `config.yaml`:

```yaml
upstream:
  proxies:
    - url: http://parent-proxy-east:3128
    - url: http://parent-proxy-west:3128
    - url: socks5://backup-proxy:1080
  health_interval: 30s
  circuit_breaker:
    threshold: 5       # failures before circuit opens
    timeout: 60s       # how long circuit stays open
```

Via CLI:

```bash
./culvert -config config.yaml   # upstream section in YAML
```

### Failover Behavior

1. Culvert tries the first proxy in the list
2. If it fails, the circuit breaker records the failure
3. After `threshold` consecutive failures, the circuit **opens** — Culvert
   stops trying that proxy for `timeout` seconds
4. Traffic automatically fails over to the next proxy in the list
5. After `timeout`, the circuit enters **half-open** — one test request is
   sent. If it succeeds, the circuit closes and the proxy is back in rotation.

### Client mTLS

If the upstream proxy requires client certificate authentication:

```yaml
proxy:
  client_cert_file: /certs/client.crt
  client_key_file: /certs/client.key
```

Or upload via Admin UI: **Certificates > SSL / TLS > Upload Client Certificate**

The pair is read at startup. If it cannot be loaded then (the files are not
there yet, are unreadable, or do not match), Culvert starts anyway, sends no
client certificate, and reports it under **Diagnostics**
(`upstream_mtls_client_cert`) and **CA Management > OCSP revocation**. It
keeps retrying the same two paths (every two minutes at most) and starts
presenting the certificate as soon as they load, with no restart; the load is
audited as `upstream_mtls.client_cert.auto_load`, actor `system`. A
certificate that did load is not re-read: replacing or renewing it, or
changing either path, still takes a restart.

---

## SSL Inspection — CA Distribution

When SSL inspection is enabled, every client behind the proxy needs
the Culvert Root CA in its trust store. After deployment:

### Download the CA Certificate

```bash
# From the API
curl -k https://control-plane:9090/api/ca/download -o culvert-ca.pem

# Or from Admin UI → Certificates → CA Management → Download CA Cert (PEM)
```

### Distribute to Endpoints

| Platform | Command |
|----------|---------|
| **Linux (Debian/Ubuntu)** | `cp culvert-ca.pem /usr/local/share/ca-certificates/culvert-ca.crt && update-ca-certificates` |
| **Linux (RHEL/CentOS)** | `cp culvert-ca.pem /etc/pki/ca-trust/source/anchors/ && update-ca-trust` |
| **macOS** | `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain culvert-ca.pem` |
| **Windows (GPO)** | Deploy via Group Policy: Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root CAs |
| **Windows (PowerShell)** | `Import-Certificate -FilePath culvert-ca.pem -CertStoreLocation Cert:\LocalMachine\Root` |
| **Chrome/Firefox** | Import via browser settings > Privacy > Manage Certificates > Authorities > Import |
| **MDM (Intune/Jamf)** | Upload as a Trusted Root Certificate profile |

### CA Auto-Rotation

Culvert checks the inspection CA's expiry at startup and every 24 hours. Inside
the **30-day pre-expiry window**, what happens depends on the CA's provenance
(see [root-ca-expiry §5](operator/root-ca-expiry.md#5-dual-ca-overlap-what-normal-rotation-looks-like)):

- **Culvert-generated root (`culvert-managed`)** — renewed automatically. The
  new root certificate keeps the old one's **key and subject** and only extends
  the validity, so endpoints that trust only the old root keep validating
  inspected connections **until the old root's own expiry date**. When renewal
  is persisted:
  1. A `cert_expiry` webhook alert fires (configure under Settings > Alert Webhooks; see the [alert webhooks guide](operator/alert-webhooks.md))
  2. The renewed CA is saved to the bundle path (`-ca-path`)
  3. Cached leaf certs are invalidated and re-signed on demand
- **Imported or unclassified CA** — **not** renewed. A `cert_expiry` alert and a
  log line repeat every 24h until you upload the re-issued certificate or
  classify the bundle with `CULVERT_CA_PROVENANCE`.

Recommended workflow:
- Set up a webhook alert for `cert_expiry`
- When notified of a renewal, download the new CA cert and push it via MDM/GPO
  before the old root's expiry date (shown in CA Management as the overlap end)
- A manual **Force Rotate** (`POST /api/ca/rotate`) replaces the key and breaks
  trust immediately for endpoints that do not yet have the new root; the 24-hour
  leaf validity does not extend that deadline

---

## Health Checks

```bash
# Proxy health (returns JSON)
curl http://proxy-host:8080/health

# Response:
# {"status":"ok","uptime":"14d 6h 23m","version":"1.0.0"}
```

For load balancers, use `/health` as the health check endpoint with
expected HTTP 200 response.

---

## Monitoring

### Prometheus + Grafana

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
# Grafana → http://localhost:3000 (user: admin, password: $GF_ADMIN_PASSWORD, default "changeme")
```

### Prometheus Scrape Config

```yaml
scrape_configs:
  - job_name: culvert
    metrics_path: /metrics
    bearer_token: "your-metrics-token"   # if -metrics-token is set
    static_configs:
      - targets:
          - "proxy-host:8080"            # standalone
          # or for multi-node:
          - "dp-east-1:8080"
          - "dp-east-2:8080"
          - "dp-west-1:8080"
```

### Syslog (SIEM Integration)

Configure via Admin UI: **Settings > Syslog Forwarding**

Or CLI:

```bash
./culvert -syslog udp://splunk.corp:514
./culvert -syslog tcp://elastic.corp:601
```

Supported SIEMs: Splunk, Elasticsearch, QRadar, rsyslog, syslog-ng.

Delivery is asynchronous: the request path enqueues formatted lines on a
bounded channel and a single drain goroutine owns the socket, reconnect, and
backoff — a slow or unreachable collector costs delivery drops, never proxy
latency. `format` selects `rfc3164` (BSD syslog, default) or `rfc5424` (IETF
structured syslog; preferred by modern SIEMs for structured data and
microsecond timestamps).

**Status and counters** — `GET /api/syslog` (admin role) returns:

| Field | Meaning |
|---|---|
| `addr` | Configured collector address, empty if forwarding is disabled |
| `format` | `rfc3164` or `rfc5424` |
| `drops` | Messages lost since forwarding started (queue was full when a send was attempted) |
| `panics` | Subset of `drops` caused by a recovered panic in the drain goroutine, rather than collector capacity |

Both counters reset when forwarding is reconfigured or disabled. There is no
Prometheus metric for these counters — `GET /api/syslog` and the **Settings >
Syslog Forwarding** panel (which shows the same drop/panic breakdown) are the
only surfaces.

**Troubleshooting drops** — `drops > 0` with `panics == 0` means the
collector could not keep up or was unreachable: check network connectivity
and the collector's own ingest capacity. `panics > 0` means some of those
drops came from a recurring internal formatting bug rather than collector
capacity — a different fix (check the process log, since `internal/syslog`
is a dependency-free leaf package and logs the recovered panic there, not to
syslog itself) is needed and increasing collector capacity will not help.

Send a one-off test message (admin role) with:

```bash
curl -X POST -u admin:pass https://proxy-host:9090/api/syslog/test
```
