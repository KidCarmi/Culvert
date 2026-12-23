# Culvert Language & Terminology Governance Review — 2026-12-15

> **Status:** Point-in-time review. **Window:** `5948f75..6a2b9bf` (CLU-010 seeded-configuration adoption, maintenance
> agent policy, object delete, event-policy contracts, dependency bumps).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The retired-term sweep (unauth mode, blacklist/whitelist,
admin users file, enrolment, auth engine, rule processor) found only the already-recorded legacy-alias description of
the unauthenticated-mode endpoint (an API description that names the alias on purpose). The CLU-010 vocabulary is
internally consistent across code, API, console and audit, but the glossary had no entry for it.

## Finding 1 — CLU-010 vocabulary (seeded list, fleet authority, adopt) is unrecorded (Low)

- **Business concept:** a list this node filled at start-up that the fleet does not yet treat as authoritative, and the
  operator act that makes it authoritative.
- **Current names:** console panel "Seeded configuration"; rows, button and dialog "seeded list" / "Adopt" /
  "Adopt Seeded List"; API `/api/cluster/seeded-lists[/adopt]`; audit action `seeded_list.adopt`; code `seededList*`,
  `AdoptSeed`; "fleet authority" in the hint and toasts; design doc "seeded-configuration adoption".
- **Recommended canonical name:** keep. **Seeded list** (one list), **seeded configuration** (the feature/panel),
  **fleet authority**, **adopt**. Recorded as a glossary row.
- **Why not rename:** the names already agree everywhere; renaming the panel or the shipped identifiers would be cosmetic.
- **Why record it:** "authority" and "adopt" are easily conflated with Authentication, Accept or Restore, and a later
  feature could introduce a second word ("default list", "starter list", "import") for the same concept.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. **Migration complexity:** none. **Compatibility risk:** none.
  **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
