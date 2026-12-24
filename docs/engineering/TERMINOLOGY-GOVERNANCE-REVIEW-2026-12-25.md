# Culvert Language & Terminology Governance Review — 2026-12-25

> **Status:** Point-in-time review. **Window:** `a6061990..2697db12` (F-018 per-request content-inspection outcome,
> scan-health status, threat-feed provider controls, compliance register work).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The new `inspection` outcome vocabulary is closed,
documented and identical across Go, OpenAPI, the operator doc and both consoles except for one label.

## Finding 1 — "scan allowlist" names a list the product calls "Scan exclusions" (Low)

- **Business concept:** the admin-managed host/hash list whose matches skip body scanning (`skipped_excluded`).
- **Current names:** GUI (both) and API "Scan exclusions"; value `skipped_excluded`; but the new traffic-row label
  (legacy `INSPECTION_TEXT`, React `trafficStatus.ts`), the operator doc and two Go comments say "scan allowlist".
  The glossary reserves *allowlist* for the blocklist mode and feed allowlists.
- **Recommended canonical name:** **Scan exclusions** (host-only regex list: **DPI bypass**).
- **Applied in this PR:** legacy label, operator doc row, two Go comments, glossary entries (a "Content inspection
  outcome" row; "Inspection" row now says body scanning is *content inspection*).
- **Deferred:** React `trafficStatus.ts` string (needs a `frontend/dist` rebuild that CI verifies; no node toolchain in
  this run). Recorded in the glossary row.
- **Affected:** 1 legacy GUI label, docs, comments. API/config: none. **Migration:** none. **Compatibility risk:** none.
  **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1.
