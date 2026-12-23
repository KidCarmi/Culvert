# Culvert Language & Terminology Governance Review — 2026-12-23

> **Status:** Point-in-time review. **Window:** `5948f75..8b05324` (CFG-001 configuration authority on managed data
> planes, CLU-010 seeded-list adoption, DPI bypass and blocklist exception ownership, generated OpenAPI refresh).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). Operator-visible text is already uniform: every 409
refusal, the four React callouts and the OpenAPI descriptions say "control-plane managed on this data-plane node".
The retired-term sweep (unauth mode, blacklist/whitelist, admin users file, UI roster, "enrolment") found nothing new.
Seeded-list vocabulary (CLU-010) is API-only and has no competing GUI label.

## Finding 1 — "control-plane managed" has four internal synonyms and no glossary entry (Low)

- **Business concept:** a setting a managed data plane may not change locally because the control plane decides it.
- **Current names:** operator-visible *control-plane managed* (9 refusal strings, GUI callouts); legacy panel
  "managed by the control plane"; code/comments *governed*, *owned*, *held*, *authority*; wire `held_by_control_plane`,
  `editable:false`. "Fleet authority" (CLU-010) means something else (proven contents a control plane may publish).
- **Recommended canonical name:** **Control-plane managed** (setting) / **managed data plane** (node), recorded in
  `docs/design/PRODUCT-TERMINOLOGY.md`.
- **Why not rename:** the divergent spellings are internal or shipped wire names; renaming adds churn for no
  operator gain. Recording the glossary entry stops a new GUI label or error string from adding a fifth synonym and
  stops "fleet authority" being read as "who may edit".
- **Affected:** docs only. GUI/API/config: none. **Migration complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
