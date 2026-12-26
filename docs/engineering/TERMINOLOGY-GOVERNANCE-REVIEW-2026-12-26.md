# Culvert Language & Terminology Governance Review — 2026-12-26

> **Status:** Point-in-time review. **Window:** `2163050e..044c618e` (batch merges only; no new vocabulary introduced).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The glossary
(`docs/design/PRODUCT-TERMINOLOGY.md`) already covers every concept touched by the window. A sweep of retired terms
(`unauth mode`, `admin users file`, `UI roster`, `publish gate`, `bootstrap window`, `hash cache`, `expansion ratio`)
across `static/`, `docs/operator/`, `docs/support/`, `README.md` and `frontend/src` found one operator-text residue.

## Finding 1 — "hash cache" in the scan capacity runbook (Low)

- **Business concept:** the node-local cache of content-scan outcomes.
- **Current names:** runbook said "hash cache"; the glossary canonical name is **Scan verdict cache** and lists
  "hash cache" as retired in operator text (it is also ambiguous with the CDR result cache).
- **Recommended canonical name:** **Scan verdict cache**.
- **Applied in this PR:** `docs/operator/scan-capacity-and-timeouts.md` (one phrase).
- **Deferred (not recommended now):** the OpenAPI `ratio_limit` description still says "Expansion ratio" while the
  glossary canonical name is **decompression ratio**. Fixing it means regenerating `openapi.json` and
  `frontend/src/api/types.gen.ts` under a CI-verified drift gate for a description string only; batch it with the next
  functional OpenAPI change. Code comments in `frontend/src/api/auth.ts` ("bootstrap window", "unauth mode") are
  internal/code spellings the glossary permits.
- **Affected:** 1 operator doc. API/GUI/config: none. **Migration:** none. **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (applied) + 1 deferred.
