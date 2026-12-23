# Culvert Language & Terminology Governance Review — 2026-12-20

> **Status:** Point-in-time review. **Window:** `609203e..HEAD` (CLU-010 seeded-configuration adoption, ADR-0066
> surface-discovery channels, SIGHUP reload auditing, `ui_object_delete`, CI redesign, test hardening).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). Most of the window is test, CI and contract-tooling
work with no operator-visible vocabulary. The retired-term sweep (unauth mode, blacklist/whitelist, admin users file,
UI roster, "enrolment", "publish gate") found nothing new in operator text. The new CLU-010 surface uses one name per
concept end to end: **seeded list**, **adopt**, **fleet authority** are identical in the REST paths and `operationId`
summaries, the generated frontend types, the legacy GUI panel "Seeded configuration", the audit/version action
`seeded_list.adopt` and the engineering doc.

## Finding 1 — "Seeded list / fleet authority" is not in the glossary (Low)

- **Business concept:** a list a node seeded at start-up that the Control Plane does not treat as authoritative until an
  admin adopts it.
- **Current names:** operator text — *seeded list*, *Adopt*, *fleet authority*; internal comments — *owner-authority
  list*, *peer authority*, *CP authority* (the same authority property, three internal spellings); "seeded" also
  appears for an unrelated release catalog ("until a catalog is seeded") and category defaults ("Seeded from the
  embedded business-category set").
- **Recommended canonical name:** **Seeded list** / **fleet authority** / **Adopt**; internal spellings stay internal.
- **Why not rename code:** comments only, no wire effect; operator text is already uniform. Renaming comments is cosmetic.
- **Why record it:** without an entry a later list, panel or alert could invent "promote", "trust" or "claim", and
  "seeded" would keep stretching across unrelated concepts.
- **Change:** one glossary row in `docs/design/PRODUCT-TERMINOLOGY.md`. GUI/API/config/code: none.
  **Migration complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Observed, deliberately not recommended

- GUI confirm dialogs use Title Case ("Adopt Seeded List") against the sentence-case rule, but 31 existing dialogs do the
  same; a sweep is cosmetic.
- One operator string spells "start-up" where 24 others say "startup"; cosmetic, not recommended.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
