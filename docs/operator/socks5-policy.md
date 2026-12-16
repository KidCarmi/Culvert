# SOCKS5 and access policy (SWG-901)

The SOCKS5 listener is off unless you set `proxy.socks5_port` (or
`-socks5-port`). When it is on, this page explains which controls apply to a
SOCKS5 connection. SOCKS5 follows the same access policy as HTTP and CONNECT by
default: the owner placed it inside the managed boundary (contract SWG-901,
`enforced`).

## What always applies

A SOCKS5 CONNECT passes these checks, in this order, before any access policy:

1. Startup posture gate, per-IP connection limit, IP filter, rate limit.
2. Authentication. If any account or credential provider exists (an
   admin-console account, the legacy provider, or an enabled profile in the
   identity-provider registry), the client must use username/password
   (RFC 1929). The credential is checked by the **same resolver HTTP proxy
   Basic authentication uses**, restricted to the providers in the table below,
   so a SOCKS5 user resolves to the same identity, groups and authentication
   source as over HTTP. With no account or provider at all, the client connects
   without credentials and is treated as `unauth`.
3. Destination checks: IDNA/length, the blocklist, the **threat-intelligence
   feed**, and plugins — the CONNECT order. A feed-listed domain is refused with
   SOCKS5 reply `0x02` and a `THREAT_BLOCKED` request-log entry, the same as a
   CONNECT.
4. After policy (below): the SSRF guard and the dial.

Request-log entries for authenticated SOCKS5 connections carry the identity and
`auth_source`.

## Which credentials work over SOCKS5

RFC 1929 sends a username and a password once, with no redirect, prompt or
second step. Only providers that can check a username and password directly
can answer it.

| Provider | SOCKS5 | Why |
|---|---|---|
| LDAP / Active Directory profile (identity-provider registry) | Yes | Directory bind with the username and password. Profiles are tried in registry order. |
| Legacy LDAP provider (`config.yaml`) | Yes | Directory bind. |
| OIDC profile, legacy OIDC provider | No — `provider_not_supported_for_socks5` | The proxy credential is a bearer token, and login is an interactive browser flow. |
| SAML profile | No — `provider_not_supported_for_socks5` | Browser-only. |
| Admin-console accounts | **Never** | An administrative credential is not a proxy identity, and SOCKS5 never falls back to it — not even when nothing else is configured. An administrator who is also a directory user signs in with the directory password. HTTP proxy authentication refuses it too: management and proxy identities are distinct on every listener. |

A refused credential gets the RFC 1929 failure status. The reason is recorded,
not sent to the client:

- `invalid_credentials` — a directory provider is configured and did not accept
  the credential.
- `provider_not_supported_for_socks5` — no directory provider is configured, or
  the username's email domain routes to an OIDC/SAML profile.
- `auth_established_no_provider` — proxy authentication was established on this
  node and no proxy identity provider of any kind is left
  ([proxy authentication posture](proxy-authentication-posture.md)).

The reason appears as the action of the `AUTH_FAIL` request-log entry, on the
`SOCKS5 AUTH_FAIL` log line, and in
`culvert_socks5_auth_failures_total{reason}` (present while the listener is
configured). A wrong password also counts toward the proxy authentication
failure total, as over HTTP.

Note: a gateway whose only accounts are admin-console accounts requires SOCKS5
username/password and refuses every SOCKS5 client. Add an LDAP profile, or
disable the listener. The same holds on a node where proxy authentication was
established and every provider has since been removed, disabled or failed to
load: `NO-AUTH` is offered only on a node that never had proxy authentication
established and has no account and no provider. SOCKS5 has no `Exempt` rules,
so nothing on SOCKS5 is admitted without credentials once the posture is
established.

## Access policy always applies

SOCKS5 is always decided by access policy (rules, categories, groups, geo,
schedules, default action), with the table below. There is no mode to choose
and no setting that turns enforcement off for the listener (contract SWG-901).

`proxy.socks5_policy_mode` is **retired**. It selected between `legacy` (policy
skipped), `shadow` (policy evaluated and recorded, never enforced) and
`enforce`. Both non-enforcing values are gone:

| Value in `config.yaml` | Result |
|---|---|
| absent or `""` | Starts. SOCKS5 enforces policy. |
| `enforce` | Starts, and logs that the key is retired and has no effect. Remove it. |
| `shadow` | **Refused at startup**, naming the key. |
| `legacy` | **Refused at startup**, naming the key. |
| anything else | Refused at startup. |

Upgrade note: a `config.yaml` that sets `socks5_policy_mode: shadow` or
`legacy` stops startup. Remove the key; SOCKS5 then enforces policy, as it
already did for every node that never set it. Before upgrading a node that ran
`shadow`, check the last `culvert_socks5_policy_decisions_total{mode="shadow"}`
values and `POLICY_WOULD_BLOCK` lines: every `would_block` there becomes a
refusal. Add rules first (see [Preparing for enforcement](#preparing-for-enforcement)).

Downgrade note: configuration loading rejects unknown keys and values (contract
CFG-002). A release without this key refuses to start with it present, and a
release without `enforce` refuses that value. Remove the key before
downgrading.

Previewing a candidate rulebase before it takes effect is a policy-engine
concern, not a SOCKS5 one: use the Policy Tester and draft review (commit
mode) for the rules you are about to activate. A protocol-independent
candidate-policy simulation is proposed separately
(`roadmap/CANDIDATE-POLICY-SIMULATION-PROPOSAL.md`).

## Enforce

| Policy outcome | SOCKS5 result | Request-log status |
|---|---|---|
| Allow rule | Connects (after the SSRF guard) | `OK`, rule name, `Allow` |
| Allow rule that requires TLS inspection | Reply `0x02` | `POLICY_BLOCK`, action `inspection_unsupported` |
| Drop | Connection reset, no reply | `POLICY_DROP` |
| Block_Page | Reply `0x02` | `POLICY_BLOCK` |
| Redirect | Reply `0x02` (a raw tunnel cannot be redirected) | `POLICY_REDIRECT` |
| Unrecognised action | Reply `0x02` (fails closed) | `POLICY_BLOCK` |
| No rule matched, default allow | Connects | `OK`, `default-allow` |
| No rule matched, default deny | Reply `0x02` | `POLICY_DEFAULT_DENY` |

`0x02` is the SOCKS5 reply "connection not allowed by ruleset". The evaluator,
the rulebase and the default action are the ones CONNECT uses; there is no
SOCKS5-specific default. With zero rules and no `default_action` the default is
allow; with any rule it is deny.

Enforce charges what a CONNECT charges: the rule's hit counter and last-hit
time, the rule-hit metric, the blocked counter, and one request-log entry per
decision with the rule name and ID, the identity and the authentication source.
A rule with "log traffic" off still counts an allowed connection without writing
a feed entry, as for CONNECT.

**TLS inspection is never silently skipped.** SOCKS5 has no inspection path.
An Allow rule with SSL action Inspect would give a CONNECT client an inspected
tunnel; a SOCKS5 client gets `0x02` instead, with reason
`inspection_unsupported` in the log and the metric. The only exceptions are the
ones that already turn a CONNECT inspection into a plain tunnel: a host on the
SSL bypass list, and a host a fail-open decryption profile has learned to
exclude. There is no SOCKS5-specific exception. If SOCKS5 clients must reach a
destination that your rules inspect, give them a rule with SSL action Bypass
(for example scoped by source or group).

Log line for a refusal (one per refused connection, like CONNECT):

```
SOCKS5 POLICY_BLOCK 192.0.2.10 -> "casino.example" {mode=enforce reason=rule rule="block-gambling" rule_id="…" action="Block_Page" identity=alice auth_source=local action_taken=Block_Page}
SOCKS5 POLICY_DEFAULT_DENY 192.0.2.10 -> "unlisted.example" {mode=enforce reason=default identity= auth_source=unauth action_taken=deny}
```

## Metrics

Present on a node with the SOCKS5 listener configured, absent otherwise:

- `culvert_socks5_policy_decisions_total{mode,verdict,reason}` — `mode` is
  always `enforce` (kept so existing dashboards and alerts keep matching);
  `verdict` is `allow` or `block`; `reason` is `rule`, `default` or
  `inspection_unsupported`.
- `culvert_socks5_requests_total{atyp="ipv4"|"ipv6"|"domain"}`, the address type
  the client sent. Clients that resolve DNS themselves send `ipv4`/`ipv6`. FQDN
  and category rules can't match those requests (the same as a CONNECT to an IP
  literal); source, identity, group, geo and schedule conditions still apply.

## Preparing for enforcement

Before turning the SOCKS5 listener on, or before upgrading a node that ran the
retired `shadow` value:

1. Expect a refusal with `reason=default` for traffic no rule allows when the
   default action is deny, and `reason=inspection_unsupported` for destinations
   your Allow rules inspect.
2. Check the rules SOCKS5 clients will meet with the Policy Tester (protocol
   CONNECT: SOCKS5 is decided exactly as CONNECT is), for each client identity
   or source you expect. Add rules (for example an Allow + Bypass rule for the
   SOCKS5 clients that need inspected destinations) until the remaining
   refusals are ones you want.
3. After enabling, watch `culvert_socks5_policy_decisions_total` and the
   request log's `POLICY_*` entries for SOCKS5.

## What changed from earlier releases

These changes are intentional. They apply whenever the SOCKS5 listener is on.

| Before | Now | Applies |
|---|---|---|
| A domain on the threat feed was served. | Refused with `0x02` and `THREAT_BLOCKED`, after the blocklist and before plugins. | all |
| The admin-console username and password authenticated SOCKS5, and were the only local SOCKS5 credential. | Never accepted. A gateway with only admin-console accounts refuses every SOCKS5 client. | all |
| SOCKS5 checked only the legacy provider or the admin account. Directory users in a registry LDAP profile could not sign in. | The shared resolver checks registry LDAP profiles, then a legacy LDAP provider. | all |
| An OIDC token sent as the SOCKS5 password was checked by a legacy OIDC provider. | Refused (`provider_not_supported_for_socks5`). | all |
| A gateway with an enabled identity-provider profile but no local account offered SOCKS5 without authentication. | Username/password is required. | all |
| SOCKS5 request-log entries had no user. | Entries after authentication carry the identity and `auth_source` (`unauth` without credentials); `AUTH_FAIL` carries the refusal reason. | all |
| Access policy was never evaluated (the old default, `legacy`). | Always decided by policy; `legacy` is refused at startup. | all |
| `socks5_policy_mode: shadow` evaluated and recorded policy without enforcing it. | Retired: refused at startup. The `POLICY_WOULD_BLOCK` line and the `mode="shadow"` metric series are gone. | all |
| — | An Allow rule that requires TLS inspection refuses the connection (`inspection_unsupported`). | all |
| `socks5_policy_mode: enforce` stopped startup. | Accepted, with no effect (the key is retired). | — |

Unchanged: the listener stays off unless configured; the SSRF guard, admission
(IP filter, rate limit, connection limit), the startup posture gate, the
blocklist and plugins apply as before.

## See also

- [SOCKS5 listener health](socks5-listener-health.md)
- Contract SWG-901 in `contracts/registry.yaml`
