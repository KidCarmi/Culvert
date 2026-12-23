# Culvert Language & Terminology Governance Review — 2026-12-19

> **Status:** Point-in-time review. **Window:** `5948f75..1327992` (recovery policy console write path, CLU-010 seeded
> configuration adoption, publication gate vocabulary, management-surface contract, YARA in-flight gauge).

## Executive Summary

Two Low findings, both documentation-only. Terminology Health Score: 93/100 (unchanged). The new operator surfaces use
the glossary's *policy*, *rule*, *default action*, *publication gate*, *Control Plane* and *Data Plane* consistently.
Two concepts introduced in the window had no glossary entry and share a bare word with an existing concept.

## Finding 1 — "policy" in the Maintenance Agent recovery policy (Low)

- **Business concept:** the four host-agent keys controlling automatic recovery after a restart or failed upgrade.
- **Current names:** GUI/docs say "Recovery policy" (qualified); wire names are bare: `/api/maintenance-agent/policy`,
  `policy_lock`, `maint_agent_policy_changed`, `maint_agent_policy_invalid`, audit `maint_agent.policy.update`, config
  surface `maint_agent_recovery_policy`. The glossary reserves **Policy** for the Access/Authentication evaluation domain.
- **Recommended canonical name:** **Recovery policy** in all operator text; wire names stay.
- **Why not rename:** shipped webhook events and audit actions are matched by SIEM rules and alerts; cost exceeds gain.
- **Why record it:** without an entry a later surface can print bare "policy" for it and blur two unrelated concepts.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. **Migration/compat risk:** none. **PR size:** XS.

## Finding 2 — "seed" has five meanings (Low)

- **Business concept:** a list populated at start-up that is not yet fleet authority (CLU-010).
- **Current names:** "Seeded configuration" panel, "seeded list", `seeded_adoptions.json`; the same root also means a
  release-catalog first fetch, `CULVERT_PROXY_SEED_REF` (image seed), built-in category defaults and the decryption
  on-ramp profile.
- **Recommended canonical name:** **Seeded configuration** for the CLU-010 concept; qualify every other use.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md`. GUI/API/config unchanged. **Risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 2 (glossary rows added, no identifier changed).
