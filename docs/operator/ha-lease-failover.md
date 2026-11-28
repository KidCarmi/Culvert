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
    count (the lease decides). A leader that rejects the HA token, or says it
    is still starting, also counts as having answered; any other RPC error is
    counted as unreachable.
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

## Restarting a leader in legacy mode (no lease)

A leader that restarts does not resume on its saved role. It resumes when its
standby polls it (within one ~5 s sync interval of the standby seeing it
again), or at once when no standby ever synced from it. If the peer
answers as leader (whatever its term), the restarted node joins it as standby
by itself. The poll that establishes authority is answered "starting" and the
next one, about 5 seconds later, is served. `ha_config.json` keeps
`standby_synced`; restoring an older copy of that file loses it. Until
one of these happens `GET /api/cluster/ha` reports `authority: revalidating`
with `authority_reason` and `authority_action`, `/healthz` is 503, cluster
RPCs that need a leader and admin configuration changes are refused (503
`ha_write_hold`), and the proxy keeps enforcing its last configuration. If
the standby is permanently gone, promote the restarted node (HA panel or
`POST /api/cluster/ha/promote`); the response and the audit entry carry a
warning, because nothing can show that the standby did not promote.

## Publication hold after a failover

A promoted control plane checks the configuration version every data plane
reports. If one reports a version the promoted node never replicated (the old
leader published it and failed before the standby synced), that data plane is
left on its configuration and publication is **held**:

- `GET /api/cluster/ha` shows `publish_authorized: false`, `publish_hold_reason`
  and `publish_gate` with `watermark`, `first_own_version`, `ahead_nodes`
  (node, version, epoch, blocklist fingerprint, source) and `action`.
- Configuration changes return 503 `ha_write_hold`. Data planes that are not
  ahead keep receiving this node's configuration. Leadership is unaffected.
- It usually ends without you: the demoted leader kept a copy of what it had
  committed (`ha_preserved_snapshot.json` in its data directory), and this
  node fetches, validates and adopts it, then publishes and releases the hold
  (audit action `cluster.ha-auto-reconcile`). `publish_gate.reconcile_note`
  says why an attempt did not: the old leader is unreachable, both leaders
  changed configuration, the copy is older than what a node reports, or it
  failed validation. Attempts repeat every 15 seconds.
- If it cannot end that way, compare the listed nodes with what this node
  holds, then `POST /api/cluster/ha/publish-release`. The listed nodes are then given this
  node's configuration (they lose what only they had). While the previous
  leader still answers on the cluster port the call returns 409
  `ha_reconciliation_possible`; bring that leader back as the leader instead,
  or repeat with `{"force": true}`.

The release resolves exactly the nodes it lists in `rolled_back_nodes`.
Nothing else changes: a node that later reports a version from the range this
node never replicated holds publication again.

**Upgrading:** let an upgraded standby complete one sync (`last_sync_ok`)
before you take the leader down. A standby promoted before its first sync
after the upgrade has no record of what it replicated and holds every data
plane that reports a version, until you release.

A failover in which no data plane is ahead is not held. A data plane that
reports a version above everything this node has issued (another lineage) is
left on its configuration and listed under `publish_gate.other_lineage_nodes`;
it does not hold publication. `publish_gate.durable: false` means the gate
could not be written to disk and is being retried. `state_unreadable: true`
means the gate file was lost or damaged on a promoted node: publication is
held until you release it (no `force` needed: nothing can be adopted
automatically). A node listed under `other_lineage_nodes` stays on its
configuration until you resolve it with the same release call, which then
gives it this node's configuration. When such a node is recorded, this node
moves its own version counter about a million past the reported version and
lists the numbers it skipped under `publish_gate.other_lineage_ranges`: it
never issues a number another lineage has used, and any node that later
reports a version in such a range is kept on its configuration too. Reports
a release or an adoption has covered are listed under
`publish_gate.released_reports`; those nodes are served. Releasing a gate
with `state_unreadable` removes only the placeholder range that stood for the
lost bounds; ranges recorded by a later promotion stay.

Data-plane reports can move this node's version counter by about sixteen
million in total, no further. A node that reports a version beyond that is
listed with `"implausible": true`, alerted on, and kept on its configuration;
nothing is reserved for it and the counter does not move. The release call
resolves such an entry too and names it under `implausible_nodes`, but the
node will not accept configuration numbered below the version it claims:
re-enrol it or wipe its state. Identity-provider profile changes are
refused during a hold like other configuration changes; logins are not.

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
