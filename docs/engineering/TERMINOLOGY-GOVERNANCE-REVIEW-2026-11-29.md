# Culvert Language & Terminology Governance Review — 2026-11-29

> **Status:** Point-in-time review. **Window:** `ef94311..52a2e95` (Maintenance Agent converge-by-default
> reconcile, readiness row classes `critical`/`degraded`/`advisory` (UPG-901), runtime health alerts, ADR-0062
> closure, GUI-rotated session secret persistence).

## Executive Summary

One Low finding, fixed in this PR (a code comment). Everything else is consistent. Terminology Health Score:
93/100 (unchanged).

## What was checked

- **Maintenance Agent:** GUI (`Maintenance Agent`), OpenAPI descriptions (`Maintenance agent …`), operator docs and
  `/api/maintenance-agent` agree; `culvert-maint` is the binary name only. No new second name (the earlier
  "host agent" family stays fixed).
- **Readiness classes:** `critical` / `degraded` / `advisory` are used identically in `readiness_classes.go`, the
  `/ready` `class` field and `docs/OPERATIONS.md`. "Degraded" as a component status elsewhere (`/health`
  `ready·degraded·unavailable`) is a different axis and is documented per surface; not a conflict.
- **Reconcile vocabulary:** `reconcile_on_startup = "converge" | "off"`, the `reconcile.startup` operation and the
  operator docs say *startup reconcile*.

## Finding T-1 (Low) — "startup recovery" vs "startup reconcile"

| Field | Value |
|---|---|
| Business concept | The Maintenance Agent's boot-time gate that finishes an interrupted operation |
| Current names | "startup reconcile" (operator docs, `reconcile.startup`, config key); "startup recovery" (`readiness_classes.go` header comment) |
| Canonical name | **startup reconcile** |
| Why | "Recovery" is already the name of the separate *runtime recovery* (AGT-010); the comment's list of gates therefore had two "recovery" entries for two different mechanisms |
| Affected code | comment in `readiness_classes.go` only |
| API / GUI / docs / config | none |
| Migration complexity / compatibility risk / PR size | trivial / none / 1 line |

Not changed (reviewed, deliberately): `startup recovery` in `internal/mcp/cpdp` and `saas_feed_*` comments refers to
those packages' own durable-state restore, a different concept.

## Priority

Critical none · High none · Medium none · Low T-1 (fixed).

No identifiers, wire fields, metrics, audit actions or GUI labels were changed.
