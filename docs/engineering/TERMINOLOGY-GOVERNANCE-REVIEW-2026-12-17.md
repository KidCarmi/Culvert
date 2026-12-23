# Culvert Language & Terminology Governance Review — 2026-12-17

> **Status:** Point-in-time review. **Window:** `5948f75..386d1b4` (CLU-010 seeded-configuration adoption, maintenance-agent
> policy write path, object delete, ADR-0040 policy-evaluation ownership, dependency/CI changes).

## Executive Summary

Two Low findings, both documentation-only. Terminology Health Score: 93/100 (unchanged). No identifier, API path, wire
value or GUI label is renamed. The new CLU-010 vocabulary is internally consistent across the GUI panel, the
`/api/cluster/seeded-lists` API, the `seeded_list.adopt` audit/configuration-version action and the code, but it had no
glossary entry, which is how the previous review's "grandfathered label" drift starts.

## Finding 1 — Seeded list / Adoption / fleet authority has no glossary entry (Low)

- **Business concept:** a list a node seeded at start-up (built-in defaults or YAML) that is not fleet authority until an
  admin adopts it.
- **Current names:** "seeded list", "Seeded configuration" (panel title), "seeded-configuration adoption" (docs),
  "adopt"/"adoption", "fleet authority" (18 uses) beside "control-plane authority" (3) and "cluster authority" (1);
  wire source value `yaml-seed` shown as "YAML configuration".
- **Recommended canonical name:** **Seeded list** (object), **Adoption** (act), **fleet authority** (state). Record the
  panel title and the wire value as shipped. Reserve "adopt" for this act: a node joining a cluster is *enroll*.
- **Why:** the three "authority" spellings and the generic verb "adopt" (also used in code comments for unrelated
  hand-offs) would otherwise spread. Recording costs nothing; renaming would break the audit action SIEM rules match.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` (new row). Code, API, GUI, config: none.
  **Migration complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Finding 2 — File profile vs "File Extension Profile" (Low)

- **Business concept:** a named set of file extensions assigned to a policy rule.
- **Current names:** glossary and API `file profile` / `file_profiles`; GUI field "File Extension Profile"; the new
  seeded-list table "File-extension profiles".
- **Recommended canonical name:** **File profile** in prose; the GUI field label stays as shipped. Recorded as one
  concept so no third name ("extension set", "file-type profile") appears.
- **Affected:** the same glossary file. **Migration complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Checked, no finding

Retired-term sweep (unauth mode in operator text, blacklist/whitelist, enrolment) found only historical contexts.
`default action` is used consistently (290 `default_action` wire uses, GUI "Default action"). New JSON fields
(`policy_lock`, `overlay`, `config_digest`) are maintenance-agent internals with no GUI/API synonym.

## Priority

Critical none · High none · Medium none · Low 2 (documented, no identifier changed).
