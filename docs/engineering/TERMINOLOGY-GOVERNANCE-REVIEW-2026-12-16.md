# Culvert Language & Terminology Governance Review — 2026-12-16

> **Status:** Point-in-time review. **Window:** `609203e..d2fc865` (seeded-configuration adoption CLU-010, maintenance
> agent recovery policy, HA publication gate follow-ups, YARA in-flight underflow gauge, policy-evaluation ownership ADR-0040).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The recovery-policy surface uses *recovery policy*
consistently (≈100 occurrences; `maint-policy` appears once, in a branch-era commit title only). Webhook events
`maint_agent_recovery_required`, `maint_agent_policy_changed`, `maint_agent_policy_invalid` and their GUI labels
("Recovery required (agent)", "Recovery policy changed (agent)", "Recovery policy invalid (agent)") agree with the
glossary's Maintenance Agent entries. The `publication gate` vocabulary stayed qualified. The new `seeded_list.adopt`
audit action follows the `<noun>.<verb>` rule.

## Finding 1 — "Seeded configuration / seeded list / adopt / fleet authority" unrecorded (Low)

- **Business concept:** a list a Control Plane filled itself at start-up (built-in defaults or YAML) that is not yet
  fleet authority until an administrator adopts it.
- **Current names:** panel "Seeded configuration"; rows "seeded lists"; dialog "Adopt Seeded List"; API
  `/api/cluster/seeded-lists[/adopt]`; audit `seeded_list.adopt`; source label "Built-in defaults" vs "YAML configuration"
  (wire `yaml-seed`); code comments "seeded defaults" (36 uses, also used for the built-in source only);
  "fleet authority" in operator text; `emptyAuth`/`allowlistAuth` in code. Other contexts use "seeded" differently
  (the URL-category catalogue "seeded automatically", an MCP "seeded tool", the Release catalog "seeded").
- **Recommended canonical name:** **Seeded list** (unit), **Seeded configuration** (the set / panel), **Adopt** (the
  action), **fleet authority** (the outcome). Recorded as a glossary row; "adopt" is explicitly distinct from HA
  **Promote**.
- **Why not rename:** every surface above is already internally consistent; the API path, audit action and
  `seeded_adoptions.json` are shipped wire names. The risk is only that a later list-bearing feature coins "promote",
  "accept" or "golden list".
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. GUI/API/config/code: none. **Migration complexity:** none.
  **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
