# Culvert Language & Terminology Governance Review — 2026-12-24

> **Status:** Point-in-time review. **Window:** `a6061990..2697db12` (traffic-log content inspection outcome F-018,
> disguised-file refusal, scan-health status, destination-privacy sinks, compliance registers).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The new outcome vocabulary is internally uniform: the
ten values are identical in `secscan.Outcome`, OpenAPI, the operator runbook and the React label table, and the GUI row
detail says "Content inspection". The only drift is that the glossary reserved **Inspection** for TLS interception
while the new wire field `inspection` means content scanning. Retired-term sweep found nothing new.

## Finding 1 — "inspection" names two concepts (Low)

- **Business concept:** what content scanning did with one response body (vs. TLS interception of a tunnel).
- **Current names:** glossary "Inspection = TLS MITM"; wire/API `inspection`; GUI "Content inspection"; Go
  `secscan.Outcome`, `logstore.Entry.Inspection`; docs "request-log row … says about the scan"; the same row's TLS
  decision is `sslAction` (`inspect`/`bypass`), and tunnels are "inspected tunnels".
- **Recommended canonical name:** **Content inspection outcome** (concept); bare "inspection" stays TLS-only in prose.
- **Why not rename the field:** it is shipped OpenAPI/JSONL/SIEM wire; a rename costs consumers a migration while the
  glossary entry plus the already-correct GUI label remove the ambiguity.
- **Affected:** docs only (`docs/design/PRODUCT-TERMINOLOGY.md`). GUI/API/config/code: none.
  **Migration complexity:** none. **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
