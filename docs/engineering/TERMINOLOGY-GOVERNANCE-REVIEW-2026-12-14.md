# Culvert Language & Terminology Governance Review — 2026-12-14

> **Status:** Point-in-time review. **Window:** `5948f75..6a2b9bf` (CLU-010 seeded-configuration adoption, rewrite-rule
> and object-delete surfaces, policy drafts, Maintenance Agent settings API, ADR-0064 gate follow-ups).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The retired-term sweep found nothing new. The new
Maintenance Agent settings, policy-draft and object-delete surfaces reuse glossary terms (*Maintenance Agent*,
*overlay*, *policy*, *category group*, *decryption profile*). The CLU-010 operator feature introduced a concept with
no glossary entry.

## Finding 1 — Seeded list / fleet authority has three spellings (Low)

- **Business concept:** a list the node seeded at start-up that is not yet what the fleet uses, and the act/state of
  making it so.
- **Current names:** UI panel "Seeded configuration", rows "Seeded (not published)" / "Fleet authority", button "Adopt";
  API field `proven`, errors `already_authoritative` / `not_seeded`; design doc and code "unproven"/"proven";
  audit action `seeded_list.adopt`.
- **Recommended canonical names:** **seeded list** and **fleet authority** (the names the administrator sees), with
  `proven`, `already_authoritative` recorded as grandfathered wire names.
- **Why not rename:** the endpoints, the JSON field and the error codes are pinned by tests and the new status table;
  the feature is days old but the contract is public. Gain does not justify a migration.
- **Why record it:** `proven` is an implementation word (provenance proof) and would otherwise leak into later UI or
  docs, growing a fourth vocabulary.
- **Done in this PR:** glossary row "Seeded list / Fleet authority" in `docs/design/PRODUCT-TERMINOLOGY.md`.
- **Affected:** `seeded_lists.go`, `seeded_adoptions.go`, `ui_seeded_lists.go`, `static/index.html`,
  `docs/engineering/seeded-configuration-adoption.md`. **Migration complexity:** none (docs only).
  **Compatibility risk:** none. **PR size:** XS.

## Noted, not actioned

Confirm-dialog titles in Title Case ("Adopt Seeded List") match the 30 existing dialogs; no change recommended.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
