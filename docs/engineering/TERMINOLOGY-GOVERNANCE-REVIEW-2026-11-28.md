# Culvert Language & Terminology Governance Review — 2026-11-28

> **Status:** Point-in-time review. **Window:** `ef94311..0597679` (ADR-0062 maintenance-agent runtime health observer,
> runtime recovery, data-epoch compatibility, installed-image provenance, `/api/maintenance-agent` additions,
> `maint_agent_runtime_unhealthy` / `maint_agent_runtime_recovery` alerts, startup ordering, AGT-010).

## Executive Summary

No production-worthy terminology improvements were identified. Terminology Health Score: 93/100 (unchanged).

## What was checked

- **Last-known-good image:** the concept is spelled `last_good` (agent status field, `last_good.json`), "last-known-good
  image" (operator doc) and "Last known good" (Support panel row). That is the same *last-known-good* vocabulary used
  by the IdP metadata cache and the data-plane config snapshot, so the product has one phrase for it. No change.
- **`restore_last_gated`:** the one divergent spelling. It is a startup-only policy value of a default-off feature,
  defined where it is used (the operator doc explains *gated* as "passed the runtime health check"), approved in
  contract AGT-010 on 2026-11-28 and covered by contract tests. A rename would amend a just-approved contract to save
  one cross-reference. Watch item only: if the value is ever extended, prefer last-known-good wording.
- **Runtime health / runtime recovery:** the config keys (`runtime_health_interval`, `runtime_recovery`), the status
  fields, the console rows ("Runtime recovery"), the alert events (`maint_agent_runtime_*`), audit and the operator
  doc all use the same two names. "Recovery" is always qualified by "runtime" and does not collide with Backup
  (disaster-recovery archive) or configuration rollback.
- **Agent naming:** "maintenance agent" is used consistently; "Maintenance Agent" matches the glossary's Upgrade entry.
- **Data epoch:** one name across the contract, agent report, docs and tests.

## Priority

Critical none · High none · Medium none · Low none.

No identifiers, wire fields, metrics or GUI labels were changed.
