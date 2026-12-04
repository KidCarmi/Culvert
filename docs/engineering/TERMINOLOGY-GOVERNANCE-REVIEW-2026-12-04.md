# Culvert Language & Terminology Governance Review — 2026-12-04

> **Status:** Point-in-time review. **Window:** main at `c3020ec` (configuration durability reporting, HA standby
> applied-bundle persistence, policy default-action reporting, verification-program docs).

## Executive Summary

One production-worthy improvement was identified and applied. Terminology Health Score: 93/100 (unchanged).

## Finding (Low)

| Field | Value |
|---|---|
| Business concept | The durability of MCP gateway and management events (whether an event was confirmed committed to durable storage) |
| Current names | "PR-8 durability" (GUI subtitle of *MCP Health & Durability*, OpenAPI description of the MCP health response, generated TypeScript type comment, Go doc comment) next to "durability" / "MCP Health & Durability" everywhere else |
| Recommended canonical name | **Event durability** |
| Why the current name is a problem | "PR-8" is the delivery-slice number from `docs/design/mcp/IMPLEMENTATION-SLICES.md`. It is a project-planning label, not a product concept. It appears in operator-visible text and a published API contract, and means nothing to administrators, support or integrators. It also describes how the feature was shipped, not what it represents. |
| Why the new name is better | Names what is measured and stays correct after the slice number is forgotten. It matches the screen title. |
| Affected GUI | `static/index.html` `viewMeta['mcp-health'].meta` |
| Affected API | Description text of the MCP health response only. No field, path or enum value changes. |
| Affected documentation | Generated: `api/openapi/openapi.{yaml,json}`, `frontend/src/api/types.gen.ts` (regenerated with `make api-bundle`). `docs/design/mcp/*` keep "PR-8" as slice-planning vocabulary, where it is correct. |
| Affected code | Doc comment in `internal/mcp/adminapi/health.go`. |
| Affected configuration | none |
| Migration complexity / compatibility risk | Trivial / none (description strings only) |
| Estimated PR size | XS (5 files, one line each) |

## Checked, no change

- **Configuration durability surface** (`config_store_durability`, `config_restart_trust`, `config_durability_reported`,
  "not durable"): one stem, consistent across diagnostics rows, `/healthz`, HA status and the GUI save-failure copy.
- **Glossary retired-term sweep:** unchanged from 2026-11-21; no regressions.

## Priority

Critical none · High none · Medium none · **Low 1 (applied)**.
