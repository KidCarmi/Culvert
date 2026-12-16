# Culvert Language & Terminology Governance Review — 2026-12-06

> **Status:** Point-in-time review. **Window:** `ef94311..5948f75` (ADR-0064 HA publication gate, ancestry record and
> provenance tag; configuration durability on health/HA status; SOCKS5 shadow-mode retirement (SWG-901); policy
> priority-tie refusal; maintenance-agent runtime recovery and image provenance).

## Executive Summary

Terminology is consistent on every operator-visible surface in the window. Terminology Health Score: 92/100 (was 93: the
glossary had not caught up with ADR-0064's new vocabulary). One Low finding, resolved by a glossary row in this PR. No
identifier, wire field, metric, audit action or GUI label changed.

## Canonical concepts checked

| Concept | Names in use | Verdict |
|---|---|---|
| Publication gate | API `publication_gate`; audit `ha.publication_gate.arm/disarm`; alerts `publication_gate_*`; logs and operator lines "publication gate"; CHANGELOG | One name across API, audit, alerts, logs and docs. Consistent. |
| Lineage / ancestry record / provenance tag | wire `lineage`, `provenance_tag`; file `ha_ancestry.json`; alert suffix `_not_ancestry` | Three distinct roles, used consistently. Undocumented in the glossary (finding below). |
| Configuration durability | `durability`, "not durable" in health, HA status and convergence | Consistent. |
| SOCKS5 policy enforcement | shadow mode and `proxy.socks5_policy_mode` retired (SWG-901) | Retirement recorded in contract, docs and E2E. No stale operator-facing spelling found. |

## Findings

### L-1 (Low) — HA vocabulary is operator-visible but not in the glossary; "provenance" has two meanings

- **Business concept:** the HA publication gate and its lineage/ancestry/provenance vocabulary (ADR-0064).
- **Current names:** "publication gate" (API, audit, alerts, logs); `publish_gate` (file `ha_publish_gate.json`, Go
  `publishGate*`); "provenance" also names the maintenance agent's installed-image record
  (`cmd/culvert-maint/internal/runtimehealth/provenance.go`), a different concept in a different binary.
- **Recommended canonical name:** "publication gate" everywhere operators read; "image provenance" for the maintenance
  agent's record when it appears in operator text.
- **Why it is a problem:** the alert labels in `static/index.html` explain conditions without naming the gate, so a
  support engineer cannot map "Data planes hold configuration this control plane never received" to
  `publication_gate_not_ancestry` without reading the ADR. The shared word "provenance" can mislead once the maintenance
  agent's output reaches runbooks.
- **Fix:** one row in `docs/design/PRODUCT-TERMINOLOGY.md` (done here). The row records the shipped identifier spellings
  as stable, so nothing is renamed.
- **Affected code / API / GUI / configuration:** none. **Documentation:** glossary only.
- **Migration complexity:** none. **Compatibility risk:** none. **Estimated PR size:** one glossary row plus this record.

## Considered and rejected

- Renaming `ha_publish_gate.json` / `publishGate*` to `publication_gate`: a persisted file name and internal helpers that
  no operator surface prints as a concept. It would be a cosmetic rename with a migration cost, so it is not recommended.
- Renaming `provenance` in `culvert-maint`: it is internal data (`installed.json`, `gated.json`). A glossary qualifier is
  enough.

## Priority

Critical none · High none · Medium none · Low 1 (resolved here).
