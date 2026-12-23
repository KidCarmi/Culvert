# Operator documentation index

This directory holds Culvert's operator-facing runbooks and reference guides — one
file per subsystem, each written as the operator contract for that subsystem
(what it does, how to configure it, how it fails, how to recover it). It has no
narrative order, so this index exists purely for discovery: find the subsystem,
follow the link.

For the product-level overview, quick start, and feature list, start at the
repository [`README.md`](../../README.md) instead — it links directly to the
runbook for anything it calls out as needing operator attention. For the
underlying design/engineering record behind a given behavior (ADRs, chaos-
engineering sweeps, technical registers), see the [agent-context
index](../agent-context/README.md), the ADRs under `docs/adr/` and `docs/engineering/`.

## Install, upgrade, and release management

- [`catalog-bootstrap-install-runbook.md`](catalog-bootstrap-install-runbook.md) — catalog-driven fresh install: operator inputs, fallback matrix, release-cutover checklist, identity-rotation runbook.
- [`release-management-agent.md`](release-management-agent.md) — wiring Release Management to the maintenance agent, the sole day-2 update path (no Docker socket).
- [`release-publication-gating.md`](release-publication-gating.md) — how a release becomes publishable and what blocks it.
- [`enterprise-release-catalog-plan.md`](enterprise-release-catalog-plan.md) — the release-catalog trust design (signing, freshness, rollback); historical plan doc, superseded sections are marked inline.
- [`catalog-hosting-r2-activation.md`](catalog-hosting-r2-activation.md) — activating Cloudflare R2 as the release-catalog origin.
- [`catalog-resign-runbook.md`](catalog-resign-runbook.md) — the weekly catalog re-sign pipeline (M1-4) and how to recover it.
- [`sigstore-trusted-root-lifecycle.md`](sigstore-trusted-root-lifecycle.md) — keyless (Sigstore-identity) catalog signature verification and trusted-root rotation.
- [`feeds-hosting-r2-activation.md`](feeds-hosting-r2-activation.md) — activating the public SaaS URL-category feed origin (`feeds.culvertlabs.com`).
- [`docker-compose-backup-restore.md`](docker-compose-backup-restore.md) — backup, restore, and cleanup via the profile-gated `cli` compose service.
- [`support-bundles-and-diagnostics.md`](support-bundles-and-diagnostics.md) — collecting redacted support bundles and running on-appliance diagnostics.

## Cluster and high availability

- [`ha-lease-failover.md`](ha-lease-failover.md) — automatic HA failover backed by an etcd fencing lease (ADR-0005).
- [`ha-lease-recovery.md`](ha-lease-recovery.md) — recovering a fencing lease that could not be reacquired (denied promotion, denied resume, self-fence).
- [`cluster-ca-expiry.md`](cluster-ca-expiry.md) — cluster (enrollment) CA expiry and the resulting control-plane trust outage, plus (§6) a restart during a rotation and the dual-CA overlap it reinstates.
- [`cluster-state-recovery.md`](cluster-state-recovery.md) — a corrupt `cluster.json` or dropped null node/token records: what stays in effect, the signals, and re-enrollment (CHAOS-07, CHAOS-117).
- [`cluster-config-capacity.md`](cluster-config-capacity.md) — CP→DP config-sync capacity limits and operations.
- [`cluster-rate-limit-freshness.md`](cluster-rate-limit-freshness.md) — how cluster-wide rate limiting degrades during a Control Plane outage.
- [`dp-bootstrap-artifact-safety.md`](dp-bootstrap-artifact-safety.md) — why the Control Plane refuses to render a one-click Data Plane bootstrap script or compose file for a non-`host[:port]` authority.
- [`cp-grpc-listener-recovery.md`](cp-grpc-listener-recovery.md) — Control Plane gRPC listener degradation and recovery (CHAOS-71).

## Authentication and identity

- [`identity-backend-availability.md`](identity-backend-availability.md) — LDAP / OIDC / JWKS backend availability, caching, and fail-closed behavior.
- [`ldap-identity-provider.md`](ldap-identity-provider.md) — configuring LDAP / Active Directory as an identity provider.
- [`oidc-proxy-credentials.md`](oidc-proxy-credentials.md) — OIDC tokens as proxy credentials: local JWT vs introspection, and what `requiredScope` / `requiredAudience` require (an introspection endpoint) and do not cover (browser SSO).
- [`ldap-directory-stalls.md`](ldap-directory-stalls.md) — what happens when a directory accepts a connection and then stops answering.
- [`credential-verification-cost.md`](credential-verification-cost.md) — the bounded credential-verification governor and the `auth_verify_saturated` alert.
- [`admin-login-input-bounds.md`](admin-login-input-bounds.md) — why the admin login endpoint bounds the submitted username, and what it protects.
- [`admin-basic-auth.md`](admin-basic-auth.md) — HTTP Basic on the admin API: lockout, audit and username bounds now enforced, and why TOTP-enrolled accounts are refused (breaking change).
- [`admin-api-credential-lockout.md`](admin-api-credential-lockout.md) — what a locked-out admin client sees, finding and clearing locks with `GET`/`POST /api/auth/lockouts` instead of a restart, and the `culvert_login_limiter_entries` gauge.
- [`admin-roster-durability.md`](admin-roster-durability.md) — with a roster file configured (`-ui-users-file`, set by the shipped `docker-compose.yml`), admin account changes are durable-or-refused: what a failed `ui_users.json` write now returns and the recommended alerts. Without one (the flag's empty default) the roster is in-memory only: changes succeed but revert on restart, with a boot warning.
- [`session-revocation.md`](session-revocation.md) — session revocation durability, cluster reach, and recovery (CHAOS-68).
- [`session-revocation-plane.md`](session-revocation-plane.md) — what the admin-UI revocation list, `/api/auth/logout` and cluster revocation gossip bound, and what a refusal means (CHAOS-73).
- [`identity-provider-revocation.md`](identity-provider-revocation.md) — what deleting or disabling an IdP cuts off on the proxy data path (`ps_session`) versus the admin UI session (CHAOS-88).
- [`authentication-rules.md`](authentication-rules.md) — authentication rules (Auth Policy): the `Exempt`, `CredentialRequired` and `SSORequired` outcomes, rule fields, the admin API, the default authentication behavior (`defaultAuthOutcome`), and the Diagnostics rows, log lines and metrics that report on them.
- [`proxy-authentication-posture.md`](proxy-authentication-posture.md) — the durable "proxy authentication established" marker: once a proxy identity provider has been activated, losing it refuses authentication-required traffic (HTTP 407, SOCKS5 USER/PASS refused) instead of admitting it; only Exempt policy admits traffic without credentials; upgrade migration, backup/restore and Diagnostics.
- [`authentication-kill-switch.md`](authentication-kill-switch.md) — the Authentication kill switch (`CULVERT_AUTHBYPASS_DISABLE` and the Auth Policy runtime toggle): what it forces off, what each layer survives, what clients see, and how to return to normal.
- [`idp-metadata-availability.md`](idp-metadata-availability.md) — SAML `metadataUrl` and OIDC discovery availability for interactive identity providers (CHAOS-87).

## TLS inspection, certificates, and decryption

- [`root-ca-expiry.md`](root-ca-expiry.md) — root (inspection) CA expiry and the resulting SSL-inspection outage.
- [`decryption-profiles.md`](decryption-profiles.md) — configuring decryption (SSL inspection) profiles.
- [`decryption-auto-exclusions.md`](decryption-auto-exclusions.md) — the adaptive, fail-open decryption-exclusion cache and its tunables.
- [`http2-inspection.md`](http2-inspection.md) — native HTTP/2 SSL inspection.
- [`ocsp-revocation-checking.md`](ocsp-revocation-checking.md) — what OCSP revocation checking covers, how it fails, and how to read its counters.
- [`key-at-rest.md`](key-at-rest.md) — key-at-rest encryption for stored secrets and CA material.

## Networking and traffic steering

- [`upstream-proxies.md`](upstream-proxies.md) — parent-proxy chaining (upstream proxies): identity, credentials, and eligibility.
- [`pac-traffic-steering.md`](pac-traffic-steering.md) — PAC-based traffic steering.
- [`socks5-listener-health.md`](socks5-listener-health.md) — SOCKS5 listener accept-loop health, backoff, and degradation reporting.
- [`admin-ui-listener-recovery.md`](admin-ui-listener-recovery.md) — why an admin-UI listener failure never takes down the data plane, and how it recovers.
- [`dns-resolution-health.md`](dns-resolution-health.md) — destination-host DNS resolution health, bounding, and recovery.
- [`geoip-resolution-health.md`](geoip-resolution-health.md) — GeoIP policy resolution health and the warmer that backs it.
- [`traffic-log-destination-privacy.md`](traffic-log-destination-privacy.md) — controlling how much destination detail lands in traffic logs.
- [`destination-host-bounds.md`](destination-host-bounds.md) — the bound on client-supplied destination authority length across protocols, what is refused, and the `OVERSIZE_HOST` log line.
- [`request-tracing-input-bounds.md`](request-tracing-input-bounds.md) — how client `X-Request-Id` / `Traceparent` headers are bounded and replaced rather than refused.

## Security scanning and threat intelligence

- [`scan-capacity-and-timeouts.md`](scan-capacity-and-timeouts.md) — content-scan (ClamAV/YARA/remote sidecar) capacity, timeouts, and posture, including the sidecar's own admission plane and how to size it (CHAOS-115, §6.2).
- [`scan-svc-listener-health.md`](scan-svc-listener-health.md) — the scan sidecar's own listener: down vs. flapping, what to alert on, and why both mean the fleet is failing open (CHAOS-113/114).
- [`blocklist-feed-freshness.md`](blocklist-feed-freshness.md) — operator-configured remote blocklist feeds: sync cadence, staleness detection, the auto-sync-off case, and recovery.
- [`clamav-definition-freshness.md`](clamav-definition-freshness.md) — ClamAV virus definitions: how Culvert observes their age, why a stale database is invisible from every liveness probe, and the freshclam-side checklist (Culvert does not update them).
- [`geoip-database-freshness.md`](geoip-database-freshness.md) — the GeoIP country database's age: why a stale database is invisible from every liveness probe and from the `culvert_geo_*` resolution metrics, the `culvert_geoip_database_*` series, and why recovery needs a restart as well as a new file (Culvert never re-reads a loaded database).
- [`threat-feed-freshness.md`](threat-feed-freshness.md) — threat-feed sync cadence, staleness detection, and recovery.
- [`threat-feed-domain-allowlist.md`](threat-feed-domain-allowlist.md) — managing the threat-feed domain allowlist.
- [`policy-learning-mode.md`](policy-learning-mode.md) — Policy Learning Mode: observation, aggregation, and recommendation generation.
- [`cdr-content-disarm-reconstruction.md`](cdr-content-disarm-reconstruction.md) — Content Disarm & Reconstruction (CDR) via the Sluice sidecar: eligibility, configuration, failure behavior.

## Storage and recovery

- [`category-store-recovery.md`](category-store-recovery.md) — community category store corruption detection and recovery.
- [`request-history-recovery.md`](request-history-recovery.md) — request-history store corruption, encryption, and recovery.
- [`alert-webhooks.md`](alert-webhooks.md) — alert webhooks: the payload and signature, the public-address requirement, retries and limits, delivery monitoring, backup and import behavior, and the event catalog.
- [`audit-and-request-log-persistence.md`](audit-and-request-log-persistence.md) — the audit and request log JSONL files: configuration, rotation, the persistence Diagnostics rows, and recovery without a restart when the path was unwritable at startup.
- [`graceful-shutdown.md`](graceful-shutdown.md) — the shutdown envelope, its phases, and what a stall costs.
- [`tunnel-drain-on-shutdown.md`](tunnel-drain-on-shutdown.md) — draining long-lived tunnels (WebSocket, SOCKS5, CONNECT) on shutdown.
- [`secure-upload.md`](secure-upload.md) — secure upload of support bundles to TAC.
- [`siem-feed-delivery.md`](siem-feed-delivery.md) — SIEM / syslog feed delivery health for audit events and request-log entries (CHAOS-81).
- [`otlp-export.md`](otlp-export.md) — OpenTelemetry (OTLP) metrics and trace export: what is sent, the public-address requirement, cluster behavior, span loss accounting, and troubleshooting.

## MCP Agent Security Gateway (ADR-0024, disabled by default)

Operator runbooks:

- [`mcp-rollout-durable-state.md`](mcp-rollout-durable-state.md) — rollout durable state and the Shadow transition mechanics.
- [`mcp-shadow-activation.md`](mcp-shadow-activation.md) — controlled MCP Shadow activation.
- [`mcp-qualification-inventory.md`](mcp-qualification-inventory.md) — the Gateway Qualification tool/server inventory (QUAL-2).
- [`mcp-qualification-policy.md`](mcp-qualification-policy.md) — Gateway Observe qualification policy (QUAL-4).
- [`mcp-qualification-telemetry.md`](mcp-qualification-telemetry.md) — Gateway Qualification telemetry (QUAL-3).
- [`mcp-observe-acceptance-harness.md`](mcp-observe-acceptance-harness.md) — the Observe acceptance test harness (QUAL-6).
- [`mcp-observe-acceptance-runbook.md`](mcp-observe-acceptance-runbook.md) — running the Observe acceptance harness.
- [`mcp-observe-acceptance-decisions.md`](mcp-observe-acceptance-decisions.md) — the Observe acceptance decision worksheet.
- [`examples/README.md`](examples/README.md) — copyable Observe acceptance inputs, including the [`mcp-observe-acceptance-authoritative.json`](examples/mcp-observe-acceptance-authoritative.json) specification template.
- [`mcp-tool-trust-approvals.md`](mcp-tool-trust-approvals.md) — MCP tool-trust approvals (ADR-0034).

Point-in-time rollout evidence and review reports (historical record of a specific
rollout stage, not living reference docs — kept for audit trail):

- [`mcp-first-controlled-canary-review.md`](mcp-first-controlled-canary-review.md)
- [`mcp-shadow-first-controlled-run-report.md`](mcp-shadow-first-controlled-run-report.md)
- [`mcp-shadow-soak-report.md`](mcp-shadow-soak-report.md)
- [`mcp-shadow-exit-review-report.md`](mcp-shadow-exit-review-report.md)
- [`mcp-shadow-exit-gap-closure-report.md`](mcp-shadow-exit-gap-closure-report.md)

See `docs/design/mcp/` for the ADR-0024 trust-boundary/threat-model design and
`docs/adr/0024-mcp-agent-security-gateway-trust-boundary.md` for the ADR itself.
