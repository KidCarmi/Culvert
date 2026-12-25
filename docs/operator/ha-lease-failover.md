# HA automatic failover with an etcd fencing lease (ADR-0005)

This runbook covers enabling **safe automatic failover** for a 2-Control-Plane
HA pair by arbitrating leadership through a **fencing lease held in etcd**.

Without a lease, Culvert HA is manual-failover only (ADR-0004): on leader loss
the standby stays read-only until an operator promotes it. That is deliberate —
two nodes alone cannot distinguish "leader is dead" from "network between us is
down", and guessing wrong means split-brain. The lease adds the missing third
authority: leadership belongs to whoever holds the lease in etcd, and **only**
that node may promote or accept cluster writes.

## What the lease changes

| Behavior | Legacy (no lease) | Lease mode |
|---|---|---|
| Automatic failover | Opt-in flag, unsafe (15s timeout guess); split-brain possible. Promotes only a standby that synced the leader within the last 10 minutes (same check as lease mode) | Always on, fence-gated: the standby promotes only after **acquiring the lease**, which etcd denies while the leader lives |
| `--ha-auto-failover` flag | Governs the 15s trigger | **Ignored** (logged); the lease arbitrates |
| Partitioned leader | Keeps leading (split-brain) | **Self-fences**: demotes itself to read-only standby the moment it can no longer confirm the lease, then resyncs from the new leader |
| Cluster writes (enroll, cert renewal, revocations, config push) | Role-based only | Additionally **epoch-fenced**: a fenced ex-leader's writes are refused by Data Planes and the bundle verifier |
| HA term on `/healthz` | Incremented counter | Collapsed to the etcd lease **epoch** (strictly monotonic across all leadership changes) |

Two extra gates protect the **automatic** path only (manual promotion bypasses
both, and logs that it did):

- **Freshness** — a standby refuses to auto-promote on state older than
  10 minutes (or never synced). Prefer an availability gap over serving stale
  config as the new source of truth.
- **Hysteresis** — a node that just self-fenced refuses to auto-re-promote for
  30 seconds, so a flapping link cannot churn leadership.

## Prerequisites

- An etcd v3 endpoint reachable from **both** Control Planes. For real fault
  tolerance the witness must not share fate with a CP:
  - **Production**: a 3-node etcd cluster, or at minimum a single etcd on a
    **third machine**. An etcd on the same host as a CP cannot arbitrate that
    host's failure.
  - **Lab / evaluation**: the profile-gated `etcd` service in
    `docker-compose.yml` (`docker compose --profile ha up -d`) — single member,
    plaintext, compose-network only. Do not use it in production.
- TLS strongly recommended in production: give etcd a server cert and point
  Culvert at the CA (`--ha-etcd-ca`); add client certs (`--ha-etcd-cert/key`)
  if etcd requires client auth.
- If etcd enforces role-based access, grant the Culvert user read and write on
  the **prefix** `/culvert/ha/leader`. It covers the lease key
  `/culvert/ha/leader` and the grant history `/culvert/ha/leader-history`
  (ADR-0064 part D), which each acquire writes in the same transaction. The
  history key is bound to no lease and is never deleted. A role granted the
  exact lease key alone still elects a leader: the acquire falls back to the
  lease key and leaves the history unrecorded. Later HA safeguards rely on that
  history, so widen such a role to the prefix.

## Enabling

Set the endpoints on **both** Control Planes (leader and standby) and restart.
Configuration is **read once at startup** — the admin UI shows lease *status*
but cannot change the endpoints at runtime.

CLI flags:

```
./culvert ... \
  -ha-etcd-endpoints https://etcd1:2379,https://etcd2:2379,https://etcd3:2379 \
  -ha-etcd-ca /etc/culvert/etcd-ca.pem \
  -ha-etcd-cert /etc/culvert/etcd-client.pem \
  -ha-etcd-key /etc/culvert/etcd-client-key.pem \
  -ha-lease-ttl 10
```

or `config.yaml`:

```yaml
cluster:
  etcd_endpoints: "https://etcd1:2379,https://etcd2:2379,https://etcd3:2379"
  etcd_ca_file: /etc/culvert/etcd-ca.pem
  etcd_cert_file: /etc/culvert/etcd-client.pem
  etcd_key_file: /etc/culvert/etcd-client-key.pem
  lease_ttl_seconds: 10
```

On boot the log shows:

```
HA: etcd fencing lease ARMED (endpoints=..., ttl=10s, candidate=<nodeID>) — leadership is lease-arbitrated (ADR-0005)
```

Malformed lease config (unreadable TLS material, unparsable CA) is **fatal at
boot** — silently falling back to legacy mode would be an invisible safety
downgrade. An *unreachable* etcd is not fatal: the client connects lazily, and
until etcd answers, leadership acquisition is simply **denied** (fail-closed).

Roll out: restart the standby first, verify its panel/healthz shows
`lease_mode: lease`, then restart the leader (see the ghost-lease note below —
a fast leader restart re-acquires its own lease automatically).

## Choosing the TTL (`-ha-lease-ttl`, default 10s)

The TTL is the **failover-latency ↔ tolerance trade**:

- **Unplanned failover latency ≈ TTL**: the standby can acquire the lease only
  after the dead leader's lease expires in etcd.
- A partitioned leader keeps write authority for at most its last
  etcd-confirmed validity window minus a 1s write margin, then self-fences.
  The keepalive renews at TTL/3 (capped at 2s), so transient etcd blips
  shorter than roughly TTL−1s never fence a healthy leader.
- Lower TTL = faster failover but less tolerance for etcd/network hiccups.
  10s is a sane default; go below 5s only on a very reliable LAN. The
  enforced minimum is **3s** — a TTL at or below the 1s write margin would
  grant a lease that never confers write authority, so startup rejects it.

## Observing

- **`GET /healthz`** (both roles) and **`GET /api/cluster/ha`** include:
  - `lease_mode` — `"lease"` (fence armed) or `"none"` (legacy),
  - `lease_valid` — whether this node currently holds write authority,
  - `epoch` — the fencing epoch (0 = not held). Strictly increases on every
    leadership change; two nodes claiming the same epoch is impossible.
- **Admin UI → Cluster → High Availability**: a "Fencing Lease" card shows
  `held (epoch N)` / `not held`. Endpoints are startup config, so the panel is
  status-only.
- **Standby sync health** — `GET /api/cluster/ha` adds, standby-side only:
  - `sync_fail_count` — consecutive `HASync` failures since the last success
    (resets to 0 on every successful sync),
  - `sync_max_fail` — the threshold (3) at which the standby stops waiting and
    enters its leader-unreachable path. What happens next is **not** an
    unconditional self-promotion: in lease mode it triggers a
    `leaseAutoPromote` **attempt** that is still gated — it refuses while the
    standby has never synced, when its last sync is older than the freshness
    window, during the re-promote cooldown after a self-fence, or when the
    lease `Acquire` is denied because the current leader still holds it
    (`ha_failover.go`). With automatic failover off (and no lease), the
    standby stays read-only until an operator promotes it manually. Either
    way, reaching 3/3 means "stop waiting and try", not "leadership taken".
  - `last_sync_ok` — RFC3339 timestamp of the last successful sync apply.
  - `sync_refused` — rounds since the last successful sync (or since the node
    entered standby) in which the leader **answered** but this standby did
    not apply its bundle (refused, or failed while applying). Rounds the
    leader did not answer neither add to it nor reset it; it is always 0 in
    lease mode.
    The leader is up and replication is stalled; the log line before `HA: the
    leader … answered but its state bundle was NOT applied` names the refusal.
    In legacy mode these rounds do not count toward `sync_fail_count` and
    restart it, so the standby never promotes against a leader that is
    answering; the `ha_sync_panic` alert fires once. In lease mode they still
    count (the lease decides). A leader that rejects the HA token, says it
    is still starting, or answers the marked refusal `CULVERT_LEADER_REFUSED`
    (it is alive but could not record the sync on its disk) also counts as
    having answered; any other RPC error is counted as unreachable.
  - `auto_promote_blocked` — empty when an automatic promotion would not be
    refused on synchronization grounds; otherwise the reason (`no successful
    state sync yet …`, or `last state sync … ago exceeds the 10m0s freshness
    window …`). It is evaluated on every read, so a standby that is **not
    failover-ready** shows it before the leader is lost. It applies to lease
    mode and to legacy mode with `--ha-auto-failover`; with automatic failover
    off it is always empty. The record of a successful sync is held in memory:
    a restarted standby reports `no successful state sync yet` until its first
    sync after the restart. The same holds for a leader that was demoted
    (self-fence) and re-entered standby: the record is cleared, and it does
    not auto-promote until it has synced once from the new leader.
  - `auto_promote_listener_blocked` — lease mode only, present only while
    this node's own Control Plane gRPC listener is unavailable (typically an
    ex-leader that self-fenced because that listener died). An automatic
    promotion is then refused whatever the sync state, so a freshly synced
    standby can carry it. The HA panel shows it as `auto-failover blocked: …`;
    the `cp_grpc_listener` diagnostics row names the remedy. Manual promotion
    is not refused on these grounds.

  **Legacy mode with `--ha-auto-failover`:** when the leader becomes
  unreachable while `auto_promote_blocked` is set, the standby does not
  promote. It stays read-only, keeps retrying the sync, logs `HA:
  auto-promotion refused — …` each round and fires
  `ha_manual_failover_required` once. The standby serves no configuration (a
  standby that was never promoted runs no Control Plane listener, so
  data-plane polls to it fail to connect) and data planes keep enforcing the
  configuration they last applied. Restore the leader, or promote the standby
  manually (below) if the leader is permanently gone.

  **Limits of the synchronization check (both modes):**
  - The record of a successful sync is held in memory. A standby restart, or
    a demotion back to standby, clears it.
  - It bounds staleness, it does not remove it: a promoted standby serves
    what it last applied, which can be up to 10 minutes behind the old leader.
  - Staleness is measured when the threshold is reached. With very large
    configurations the sync deadline grows to as much as 300 seconds per
    round, so a leader that accepts connections but never answers can take up
    to 15 minutes to be declared unreachable; a standby that was synced when
    the outage began is then past the window and waits for a manual promotion.
  - In legacy mode a leader that answers with an RPC error is counted as
    unreachable, and nothing fences the old leader: `--ha-auto-failover`
    without a lease can still produce two leaders on a network partition.

  The HA panel mirrors this as a "Sync to Leader" stat card (green at 0,
  amber below the threshold, red at/above it) — the early warning before a
  standby silently hits `haStandbyMaxFail` and attempts failover.
- **Alerts**: `ha_self_fenced` fires when a leader demotes itself;
  `ha_resume_unfenced` fires when a restarted leader could not re-acquire the
  lease and has no standby to resync from.

## Failure scenarios

- **Leader host dies** — lease expires after ≤TTL; the standby's
  leader-unreachable path acquires it and promotes (if its state passes the
  freshness gate). Total unplanned failover ≈ TTL + a few seconds of retry.
- **Network partition (leader ↔ standby, leader ↔ etcd)** — the leader
  self-fences when its confirmed window ends; the standby acquires and
  promotes. When the partition heals, the ex-leader is already a standby
  resyncing from the new leader. **Bounded last-writer-wins window**: admin
  writes accepted by the old leader inside its final validity window (≤TTL)
  but not yet replicated are lost on resync — this is the documented LWW-A
  posture; the fence bounds the window, it does not make replication
  synchronous.
- **etcd unreachable from BOTH nodes** — the leader self-fences at window end;
  the standby cannot acquire. **Availability stops until etcd returns** — the
  cluster prefers read-only to split-brain. Admin UI stays up read-only;
  proxying continues (the data path never depends on etcd).
- **Leader process restarts quickly** (within the TTL) — the key in etcd is
  still held by the *previous process's* lease. The resume path recognizes its
  own ghost (holder == own node ID), waits it out (bounded at 45s), and
  re-acquires. A denial by any **other** holder is treated as real: the node
  re-enters standby against it.
- **Standby also down during failover** — nothing promotes; the lease sits
  expired until a node returns and acquires it.

## A leader role without the lease serves no configuration

A restarted leader that the lease refused, with no standby to rejoin, keeps
the leader role read-only. It now also distributes nothing: `GetConfig`,
`GetConfigDelta` and `HASync` answer `Unavailable`
(`CULVERT_PUBLISH_NOT_AUTHORIZED`), `GET /api/cluster/ha` shows
`publish_authorized: false` with `publish_hold_reason`, and configuration
changes are refused (admin API: 503 `ha_write_hold`; a SIGHUP reload skips
the distributed settings).
Data planes keep their last applied configuration, as on any failed poll; a
data plane that has never received a configuration cannot get its first one
from such a node. It ends when the node holds the lease again or joins the
lease holder as standby.

## Restarting a leader in legacy mode (no lease)

Legacy mode cannot guarantee a single leader: nothing outside the two nodes
arbitrates, so the rules below narrow the windows in which two leaders can
exist and make the node fail closed when it cannot tell, but do not close
them. Configure the fencing lease when you need exclusive leadership.

A leader that restarts does not resume on its saved role, and it **never
resumes by itself on time alone** (it fails closed). It resumes:

- at once, when no standby ever synced from it;
- when its standby **promises** not to promote. The restarted node asks in
  its answer to the standby's poll; the standby writes the promise to
  `ha_promise.json` (next to its `ha_config.json`) and sends it on its next
  poll, about 5 seconds later; the node then has 45 seconds, on its own
  clock, to resume. Nothing needs doing: a standby that is up does this on
  its own. An older standby build never promises — **upgrade the standby
  first**;
- never otherwise without you. If the peer answers as leader (whatever its
  term), the restarted node joins it as standby by itself — that is always
  safe.

While the standby holds a promise (60 seconds, renewed while the leader
asks): it does not fail over and does not page; a manual promote on it
answers 409 `promise_pending` with the remaining time; `GET /api/cluster/ha`
on it shows `promise_remaining_s` (and `promise_refused` when it refused,
with the reason). With automatic failover it promises for at most 5 minutes
per episode, then fails over as usual (if its last sync is recent enough).
If a leader is **stuck** while it keeps the standby promised, **stop that
leader and wait one minute**: the standby is then free. `POST
/api/cluster/ha/promote` with `{"break_promise": true}` on the standby
overrides the promise (API only) — use it only when the leader is
known to be down: against a live leader it makes two leaders. The break is
audited (`cluster.ha-promise-break`) the moment it happens, also when the
promotion then fails; a `break_promise` with no promise held breaks nothing
and is not audited as a break.

The restarted leader accepts a promise only from the standby on record
(`standby_addr` in `ha_config.json`). When that address is an IP, the
standby's connection must come from that IP or from the IP its syncs were
observed from, which the leader records as `standby_observed_ip` — so a
multi-homed or NATed standby (it advertises one address and connects from
another) is recognised once it has synced from a leader of this version. If
the standby's address was recorded by an older version, or the standby now
connects from a new IP, its promise is ignored: `promise_status` and
`authority_reason` say "grant from a poller that is not the recorded standby"
with the advertised, observed and recorded addresses. The leader then waits
for the standby's own failover or for you, as with no promise; advertise a
hostname, or let the standby sync once from the upgraded leader before you
restart it.

The hold below starts at boot, before the Control Plane listener is up: if
that listener's first bind fails, the admin API already refuses distributed
changes while the node waits for the bind.

Until one of these happens `GET /api/cluster/ha` reports
`authority: revalidating` with `authority_reason` and `authority_action`,
`/healthz` is 503, cluster RPCs that need a leader are refused, and changes
to **distributed** configuration are refused: the admin API answers 503
`ha_write_hold` (identity-provider profile changes included; reads and logins
are not affected). The same hold applies while `ha_config.json` cannot be
read: the node cannot tell whether it still leads until a read succeeds. This node's own settings stay writable — its upstream
proxies, log level, syslog, metrics token, admin-UI allowlist, alert
webhooks, OCSP, YARA and scanner settings, certificates, CDR instances and
release dispatch. The split is per route (`ha_write_classes.go`): a route is
held when what it writes is configuration data planes or the standby receive,
or the cluster store or CA. A SIGHUP reload skips the distributed settings (blocklist, policy
file, default action, rate limit, IP filter, rewrite rules), says so in the
log, and still applies this node's own upstream proxy settings. The proxy
keeps enforcing its last configuration.

**What to do when the standby is gone.** If it is coming back, start it:
this node resumes on its early poll, or joins it if it promoted. If it is
gone for good, assert leadership on the restarted node:
the **Assert leadership** button in the HA panel's banner, or
`POST /api/cluster/ha/promote`. What it does:

- It asks the standby once more. If the standby answers as leader, the
  request is refused (409, naming it and its term) and this node joins it as
  standby: the standby was not gone.
- If the standby answers but not as leader — it is starting, or it leads and
  refuses this node (disk fault, held publication), or it rejects this
  cluster's HA token (it was re-enabled under another token or runs with HA
  off, and still serves data planes), or it is still answering when the probe
  times out — the request is refused (409): the standby is not gone. Retry
  once it has settled; if it then leads, this node joins it by itself. If it
  never will:
  - while that node still serves this fleet, **redeploy this node as its
    standby** (`--ha-join` with its address and HA token) — the safe exit;
  - only once it no longer serves this fleet (repurposed or decommissioned),
    take HA off this node: stop it, remove `ha_config.json` (next to the
    cluster DB in its data directory) and start it again. Do not do this while
    the other node still serves the fleet: this node would come up as a
    second, ungated control plane in front of the same data planes.

  The same holds on a restart after an assertion when the former standby
  answers that way.
- If the standby polled this node just before, this node resumes on that
  evidence instead (same term, standby kept) and the response says the
  assertion was not applied (`asserted: false`).
- Otherwise this node leads a **new term** (two above the old one, so it never
  equals the term the standby would have promoted to) and forgets the standby
  as a synced standby (`standby_addr` and `standby_synced` are cleared). Its
  address is kept as `former_standby_addr`, which later restarts still ask: if
  that node turns out to have promoted, the next restart finds it leading and
  joins it. Later restarts otherwise resume by themselves; you are not asked
  again unless a standby syncs from this leader and is then lost again.
- The response and the audit entry carry a warning, because nothing can show
  that an unreachable standby did not promote, and the session-key note a
  manual promotion carries (rotate the session secret afterwards).

The probe waits as long as a standby would for this node's configuration
(15 s plus about 2 s per MiB of the published snapshot, at most 300 s), so an
older peer that answers with its whole state bundle is not mistaken for a
silent one.

A decision is taken on evidence and applied a little later; it is applied
only if it still holds. If an HA transition happened meanwhile (for example
an **Enable HA**), the decision is dropped. If it would take effect too late
(a resume more than 45 s after the node asked for the promise, or an
assertion more than 60 s after its probe — a stalled disk, for example), it
is not applied and the node stays revalidating: the next check joins the
standby if it promoted, and a dropped assertion has to be repeated. An
assertion whose new term was already saved when the resume was dropped is
**not** dropped: the request answers 409 "promote incomplete: the operator
assertion was recorded …", the audit log records it (`cluster.ha-promote`,
"RECORDED"), and the next check resumes leadership under that term by itself
(or joins the former standby if it then answers as leader). **Enable
HA** is refused (409) on a node that already holds an HA role.

While a node is revalidating, do not use **Enable HA** on it: that creates a
new HA token and orphans the standby. The panel hides that form in this state.

An HA **standby** is not subject to this hold: its admin API accepts changes
as before (its own log level, upstream proxies and alert webhooks are its
own; a sync replaces only the replicated state).

That a standby has synced is recorded in `ha_config.json` (`standby_synced`)
before the leader answers its first sync. Restoring an older copy of that
file loses the record, and the next restart then resumes at once. A leader
that cannot write the record refuses the sync with `CULVERT_LEADER_REFUSED`;
its standby treats that as an answer from a live leader and does not fail
over because of it — fix the leader's disk.

## Break-glass

- **Manual promotion** (UI button / `POST /api/cluster/ha/promote`) still
  requires acquiring the lease, but **bypasses the freshness and hysteresis
  gates** — use it when auto-promotion refuses on stale state and you accept
  serving that state. The same holds in legacy mode. When the standby never
  synced, or last synced more than 10 minutes ago, the promotion still
  succeeds; the response carries a `warning` naming the last successful sync
  (or that there was none), and the log and the `cluster.ha-promote` audit
  entry record it. A standby that never synced publishes its **own local
  configuration** — possibly empty — to every data plane once promoted.
- **etcd lost long-term / decided to abandon fencing**: remove
  `-ha-etcd-endpoints` (or the yaml keys) and restart — the node runs in
  legacy manual-failover mode (ADR-0004 posture). Do this on **both** nodes;
  never run one fenced and one legacy.
- **Force a specific node to lead**: stop the other node, delete the lease key
  if needed (`etcdctl del /culvert/ha/leader`), then use manual promotion (or
  restart-as-leader).

## Related

- `docs/adr/0005-ha-lease-witness-failover.md` — design, adversarial review,
  slice log (S0–S5).
- `docs/adr/0004-ha-split-brain-fencing.md` — the manual-failover
  baseline this builds on.
- `docs/engineering/TECHNICAL-RISK-REGISTER.md` RISK-001 — the split-brain
  risk this closes.

---

## See also

- **`docs/operator/ha-lease-recovery.md`** — the state where a node holds the
  leader role but *not* the fence (`culvert_ha_unfenced == 1`): what recovers on
  its own, what latches and needs you, and the alert rules for both (CHAOS-55).
