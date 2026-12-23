# GeoIP resolution health

*Applies to deployments with a MaxMind GeoLite2 database loaded (`-geoip-db`)
AND at least one access rule carrying a destination-country condition. With no
`.mmdb` loaded none of this runs and none of these series are exported.*

## What has to be true for a country rule to match

Deciding a country-scoped rule needs **two** cached facts:

| Fact | Cache | Filled by |
|---|---|---|
| hostname → public IP | `resolvedHostCache` (5 min TTL; 30 s for failures) | the resolution warmer |
| IP → country | `internal/geoip`'s cache (50 000 entries) | the resolution warmer |

The policy path itself is **cache-only**. It never resolves and never reads the
MaxMind file — it runs inside the request goroutine, which holds the client's
connection and a per-IP connection slot while it runs, and `net.LookupHost`
cannot be given a deadline. On a miss the rule **does not match** (fail-closed)
and an off-path warm is armed, so the *next* request for that host decides
normally.

The practical consequence: **the first request to a host whose country is not
yet cached does not match a country-scoped rule.** For an allow-rule that is a
block the user can clear by retrying. For a deny-rule the request falls through
to whatever lower-priority rule matches. This is expected behaviour, not a
fault; the counter below is how you tell expected from broken.

## Diagnostics panel

`GET /api/diagnostics` (and the admin GUI's Diagnostics panel) carries a
`geo_resolution` row summarizing the warm pool's state, so a saturated pool —
which stops country-scoped rules from matching new hosts — is visible without
scraping `/metrics` or reading the process log. It warns only while the pool
is saturated, and stays `ok` (reporting the cumulative counts) the rest of the
time, including on an instance with no GeoIP database or no
destination-country rules, where it simply reports that no resolution has
been attempted.

The row deliberately does NOT compare `Unresolved` against `Started`: on the
ordinary cold-miss path a single request against an uncached host records
exactly one warm and one unresolved evaluation, and several applicable
country rules against the same host record several unresolved evaluations
against that one warm — so `Unresolved >= Started` is the expected shape
seconds after the first geo-scoped request, not a sign of trouble. Use
`culvert_geo_policy_unresolved_total`'s *rate* against request volume (below)
to judge real non-convergence; a single cumulative-counter comparison cannot
tell the two apart.

## Metrics

All eight are exported only when a GeoIP database is loaded **or** has
degraded after a memory fault (CHAOS-150). The second half of that gate is
deliberate: a degraded database reports `enabled: false`, and gating the block
on "loaded" alone would have deleted every series below at the exact moment the
country plane went dark. A series that disappears does not fire a `> 0` rule —
it goes stale.

| Series | Type | Meaning |
|---|---|---|
| `culvert_geo_policy_unresolved_total` | counter | Country-rule evaluations that did not match because the country was unknown |
| `culvert_geo_warm_total` | counter | Resolutions started off the request path |
| `culvert_geo_warm_dropped_total` | counter | Warms refused — the resolution pool was full |
| `culvert_geo_warm_failed_total` | counter | Warms that found no usable public address |
| `culvert_geo_warm_saturated` | gauge | 1 while warms are being dropped |
| `culvert_geo_warm_inflight` | gauge | Warm resolutions running now |
| `culvert_geoip_memory_faults_total` | counter | Contained memory faults reading the `.mmdb` mapping; latched at 1 per process |
| `culvert_geoip_degraded` | gauge | 1 when the mapping faulted and country lookups are off until a restart |

### Reading them

**`culvert_geo_policy_unresolved_total` rising slowly** — normal. One increment
per host per cache lifetime is the designed cost of keeping DNS off the request
path.

**`culvert_geo_policy_unresolved_total` rising in step with request rate** —
enforcement is **not converging**: country-scoped rules are effectively not
matching. Check `warm_dropped_total` and `warm_failed_total` next.

```promql
# geo enforcement is not converging
rate(culvert_geo_policy_unresolved_total[5m]) > 1
```

**`culvert_geo_warm_saturated == 1`, or `warm_dropped_total` rising** — more
distinct destination hosts are being asked about than the 64-slot pool can
resolve, almost always because DNS is slow (each slot is held for the full
duration of its lookup — tens of seconds against a blackholed resolver). This
is a **degradation of policy enforcement**, not just of telemetry.

```promql
culvert_geo_warm_saturated == 1
```

**`warm_failed_total` rising with `dropped` flat** — resolutions are completing
but returning nothing usable: NXDOMAIN, or hosts that resolve only to private
addresses. Internal hostnames legitimately produce this; a step change does not.

## Log lines

Onset is logged immediately, then at most one line per minute, then one
recovery line naming how many were suppressed:

```
GeoIP: resolution pool saturated (64 in flight) — country-scoped policy rules will not match hosts whose country is not yet cached
GeoIP: resolution pool still saturated — 1 843 further warm requests dropped since the last line
GeoIP: resolution pool recovered (1 843 warm requests were dropped while saturated)
```

Recovery is reported on **observed evidence** — a warm that actually got a slot
— never because time passed.

## Triage

1. **Is DNS healthy from the appliance?** `dig` / `getent hosts` a destination
   that is being reported unresolved. Warm slots are held for the resolver's
   full budget, so a resolver at 5 s per answer caps the pool at ~13 hosts/s.
2. **Is the resolver reachable but slow?** Check `resolv.conf` `timeout` and
   `attempts`, and whether a nameserver in the list is dead — Go tries them in
   order, so one dead server in front costs every lookup its full timeout.
3. **Is the MaxMind database loaded and current?** `GET /api/geoip` reports
   `dbBuildDate` / `dbAgeDays` and any load error. An unloaded database means
   none of these series exist at all and country rules never match. See
   "A database that failed to load at startup" below.
4. **Are the rules the ones you think?** A country-scoped rule that is not
   matching shows a zero hit count, which reads identically to "no traffic
   matched this rule". `culvert_geo_policy_unresolved_total` is what
   distinguishes the two.

## A database that failed to load at startup

If the configured `.mmdb` cannot be opened when Culvert starts (the file is
missing, unreadable, truncated, or its volume is not mounted yet), Culvert
starts with GeoIP disabled and **retries the same path in the background**:
after 10 s, then doubling up to once every two minutes, with jitter and no
attempt limit. When the file opens, GeoIP is enabled and destination-country
rules start matching. No restart is needed.

- The remedy is to put a readable, valid database at the configured path.
  Replace it by rename (write a temporary file, then `mv`), not by copying over
  it in place.
- `GET /api/geoip` keeps reporting `lastError` / `lastErrorAt` from the most
  recent failed attempt until the load succeeds.
- The load is recorded in the audit trail as `geoip.database.auto_load`, actor
  `system`, and in the process log.
- Until it loads, country rules do not match. That is unchanged, and the
  `geoip_database_for_rules` Diagnostics row keeps warning.

What the retry does **not** do:

- It does not reload a database that is already loaded. Picking up a newer
  `.mmdb` on a node whose database loaded still needs a restart.
- It does not try any other path. Changing `-geoip-db` / `proxy.geoip_db` is a
  startup setting and needs a restart.
- It does nothing when no database is configured.

## A database whose mapping faulted after a healthy open

Culvert reads the `.mmdb` through a memory mapping — that is how `maxminddb`
works, and there is no file-I/O mode. A mapping whose backing file can no
longer supply a page raises `SIGBUS`, which the Go runtime delivers as
`fatal error: fault`. That is **not** a panic: nothing in the process can
recover from it, so before CHAOS-150 one damaged database file killed the whole
gateway — the HTTP, HTTPS and SOCKS5 proxy, the control plane and the admin UI
at once — with no log line.

Culvert now contains that fault, switches country lookups off, and says so:

- `culvert_geoip_degraded` goes to **1** and stays there until the node
  restarts. **This is the series to alert on**, not the counter: the counter is
  monotonic and latched at 1, so a `rate()` over it is silent minutes after the
  event.

  ```promql
  # the GeoIP plane is off on this node and will not come back by itself
  culvert_geoip_degraded == 1
  ```

- `GET /api/geoip` reports `enabled: false` with the fault in `lastError`, and
  the Security panel's GeoIP row shows it.
- The `geoip_database_for_rules` Diagnostics row names the country rules that
  have stopped matching, and — unlike the failed-load cause above — explicitly
  does **not** promise an automatic retry, because there is none.
- One line is written to the process log, once, at the moment of the latch.

What it means and what to do:

1. **Treat the data volume as suspect.** The file was readable at startup and
   could not be read later. That is usually the filesystem or the device under
   it, not the database. Check the volume first — the request-history store and
   the category store sit on the same volume and have the same exposure.
2. **Country rules match nothing until you restart.** There is no reload path
   (see GEO-1 in `internal/geoip/geoip.go` for why closing a live reader is
   itself a process kill), and the startup-failure retry above does not apply:
   it only re-attempts a load that failed at **startup**.
3. **Replace the file by rename, never in place.** Writing over a `.mmdb` that
   a running Culvert has mapped — `cp new.mmdb GeoLite2-Country.mmdb`, an
   editor that truncates, an rsync without `--inplace` discipline — is one of
   the ways to cause this fault deliberately. Write a temporary file beside it
   and `mv` it into place, then restart.

Containment is Linux-only (`storeguard.FaultContainmentSupported`), which is
the production deployment target. Nothing else in the process reads this
mapping, so no other goroutine is exposed to it.

## What this cannot tell you

The counter is process-wide, not per rule: it says *some* country-scoped rule
evaluated against an unknown country, not which one. Per-rule attribution would
put a label with operator-controlled cardinality on an unauthenticated
`/metrics` surface, so it was not added.

## See also

- `roadmap/CHAOS-ENGINEERING-REVIEW.md` §28 — the failure analysis this design
  came from, including why the bound is a semaphore and not a deadline.
- `docs/operator/socks5-listener-health.md` — the same logging and
  recovery-on-evidence discipline on a different subsystem.
