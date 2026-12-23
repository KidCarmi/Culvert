# Culvert Language & Terminology Governance Review — 2026-12-21

> **Status:** Point-in-time review. **Window:** `5948f75..6da9cd3` (CLU-010 seeded-configuration adoption, managed
> data plane DPI bypass and blocklist mode snapshot fields, SIGHUP reload audit, maintenance-agent recovery-policy
> write path, object delete doors, CI redesign docs).

## Executive Summary

No production-worthy terminology improvements were identified. Terminology Health Score: 93/100 (unchanged).

New surfaces use the glossary consistently: **Control Plane / data plane**, **managed data plane**, **blocklist
mode**, **Bypass** (inspection skipped; DPI and content-scan) versus **Exception** (never blocked), **seeded list**
and **adopt** (GUI panel "Seeded configuration", routes `/api/cluster/seeded-lists[/adopt]`, audit `seeded_list.adopt`).
Retired-term sweep (unauth mode, blacklist/whitelist, admin users file, UI roster, "enrolment", "publish gate") found
no new operator-visible use.

## Checked and not recommended

- **`maint_agent.policy.update` audit action vs `/api/maintenance-agent/policy` route.** The `maint.policy.update` and
  `/api/maint/*` spellings appear only in the management-surface prototype fixture
  (`docs/engineering/management-surface/prototype/behave/fixture.go`), not in shipped code. The shipped route, handler
  and audit action agree on "maintenance agent". No action.
- **`config.reload` audit action (SIGHUP) vs `settings.*` actions.** Distinct concepts: a host-driven reload of the
  YAML file is not an administrator settings change, and the actor `system:sighup` marks the difference. No action.
- **`start-up` (1 GUI use, "Seeded configuration" hint) vs `startup` (24 GUI uses, 129 operator-doc uses).**
  Single-word spelling variance with no ambiguity; a cosmetic fix does not meet the bar. Not recommended.
- **"Adopt Seeded List" confirm title** is title case where the glossary asks for sentence case; the legacy panel mixes
  both and is under the frontend migration. Not recommended.
- **`fleet authority`** (8 uses, one panel and its operator text) is used for one concept only: a list the Control
  Plane publishes to data planes. No synonym found. Candidate for a glossary row if a second surface adopts it.

## Priority

Critical none · High none · Medium none · Low none. No identifier changed.
