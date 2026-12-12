# Culvert Language & Terminology Governance Review — 2026-12-12

> **Status:** Point-in-time review. **Window:** `609203e..f08d88e` (CLU-010 seeded-list adoption, DPI persist-failure
> reporting on config import, maintenance-agent policy/runtime-recovery fields, CHAOS-137, HA publication gate seams).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). New identifiers swept: `culvert_*` metrics, `CULVERT_*`
environment variables, JSON fields and `/api/*` routes added in the window. The maintenance-agent fields
(`runtime_recovery`, `resume_interrupted_gate`, `reconcile_on_startup`) reuse the recorded *Gate* / *Maintenance Agent*
vocabulary. The new concept, CLU-010 **seeded list** adoption, is internally coherent (API path, audit action
`seeded_list.adopt`, GUI panel, OpenAPI and Go all say "seeded list" / "adopt" / "fleet authority") but was missing
from the glossary.

## Finding 1 — Seeded list / Adoption / Fleet authority not in the glossary (Low)

- **Business concept:** a start-up-installed (built-in or YAML) configuration list that an operator explicitly makes
  fleet authority.
- **Current names:** *seeded list*, *seeded configuration*, *seeded default* (docs/comments), *owner-authority list*
  (Go comments in `controlplane_snapshot.go`), *fleet authority* / *fleet-authoritative* (GUI, API, OpenAPI),
  *Built-in defaults* / *YAML configuration* (GUI source column) = `yaml-seed` (wire).
- **Recommended canonical name:** **Seeded list**, action **Adopt**, resulting state **Fleet authority**. "Seeded
  default" and "owner-authority list" are recorded as non-operator synonyms.
- **Why record it:** without an entry the next list (the feature is explicitly list-by-list) would pick a third verb
  (promote/accept/claim) or a fourth state name, and operator docs for the Cluster panel do not exist yet to anchor it.
- **Why not rename:** every operator-facing surface already agrees; `source` wire values and `seeded_adoptions.json` are
  shipped. No identifier changes.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. GUI/API/config: none. **Migration complexity:** none.
  **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
