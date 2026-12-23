# Culvert Language & Terminology Governance Review — 2026-12-22

> **Status:** Point-in-time review. **Window:** `609203e..f5da4b4` (about 490 commits: seeded-list adoption,
> Maintenance Agent policy write path, DPI bypass audit actions, config-authority and publication work).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The retired-term sweep (unauth mode, blacklist/whitelist,
admin users file, "enrolment") found only historical, code-comment or already-recorded contexts. New routes and audit
actions (`/api/cluster/seeded-lists`, `/api/maintenance-agent/policy`, `maint_agent.policy.update`,
`blocklist.exception.*`, `security.dpi_bypass`) follow the existing `<noun>.<verb>` convention. The agent's own socket
API path `/api/maint/policy` and the console's `/api/maintenance-agent/policy` are different surfaces of two binaries and
are documented as such; not a defect.

## Finding 1 — "Seed" names four unrelated concepts (Low)

- **Business concept:** a *seeded list* — a ConfigSnapshot list installed at start-up from built-in defaults or YAML and
  not yet adopted as fleet authority (CLU-010).
- **Current names:** `seeded list` (API, Go, contracts), `seeded configuration` (owner decision text), `seed`
  (`yaml-seed`/`builtin` sources). Elsewhere "seed" means the installer image seed (`CULVERT_PROXY_SEED_REF`), the
  release-catalog auto-seed, and the Decryption-profile on-ramp seed. The glossary had no entry.
- **Recommended canonical name:** **Seeded list**, verb **adopt**; qualify every other use (image seed, catalog
  auto-seed, on-ramp seed).
- **Why not rename:** routes, audit action `seeded_list.adopt`, provenance file and contract tests pin the spelling.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. GUI/API/config: none. **Migration complexity:** none.
  **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
