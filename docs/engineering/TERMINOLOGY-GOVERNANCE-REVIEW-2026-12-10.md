# Culvert Language & Terminology Governance Review — 2026-12-10

> **Status:** Point-in-time review. **Window:** `609203e3a..f08d88eff` (CLU-010 seeded-configuration adoption, Maintenance
> Agent recovery-policy console write path, seeded-list admin doors, object delete, POL-902 category drift).

## Executive Summary

Two Low findings, both documentation-only. Terminology Health Score: 93/100 (unchanged). Retired-term sweep (unauth mode,
blacklist/whitelist, admin users file, UI roster, "enrolment", publish gate) found nothing new in operator text. The new
surfaces are internally consistent (GUI "Seeded configuration", API `seeded-lists`, audit `seeded_list.adopt`, doc
"seeded-configuration adoption"), and the Maintenance Agent doc and GUI say "recovery policy" consistently. Neither concept
had a glossary row, so a later feature could reuse bare "policy" or "seeded/default" for something else.

## Finding 1 — "policy" in the Maintenance Agent vs the Access/Authentication Policy (Low)

- **Business concept:** the agent's runtime-recovery settings (reconcile on startup, resume interrupted gate, health
  interval, runtime recovery).
- **Current names:** operator text "recovery policy"; wire/code `policy`, `policy_lock`, `policy.update`/`policy.applied`/
  `policy.overlay_invalid`, `PUT /api/maintenance-agent/policy`, alerts `maint_agent_policy_*`, "overlay".
- **Collision:** the glossary reserves **Policy** for the Access/Authentication evaluation domain.
- **Recommended canonical name:** **Recovery policy** (always qualified). Wire names are shipped and SIEM/alert-matched:
  grandfathered, not renamed.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. **Complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Finding 2 — "seeded" / "adopt" (Low)

- **Business concept:** a list a node populated at start-up (defaults or YAML) that is not fleet authority until an
  administrator explicitly adopts it.
- **Current names:** "Seeded configuration", "seeded list", "adopt"/"adoption", `seeded_list.adopt`; "seeded or refreshed
  catalog" (release catalog, a different use); "adopt" in HA lineage adoption (ADR-0064) and the CP bind (internal).
- **Recommended canonical name:** **Seeded configuration** / **Adopt**, restricted to this meaning; release catalog text
  should say "release catalog"; internal uses stay internal.
- **Affected:** glossary row added. **Complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 2 (documented, no identifier changed).
