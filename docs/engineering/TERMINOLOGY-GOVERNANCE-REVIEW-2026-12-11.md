# Culvert Language & Terminology Governance Review — 2026-12-11

> **Status:** Point-in-time review. **Window:** `609203e..f08d88e` (CLU-010 seeded-configuration adoption, peer
> owner-authority proof, publish-reject remedies, object delete, YARA in-flight gauge, POL-902 category drift proposal).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The new CLU-010 vocabulary is internally consistent
across code, API (`/api/cluster/seeded-lists`), GUI ("Seeded configuration" panel, "Seeded (not published)", "Fleet
authority", "Adopt"), audit (`seeded_list.adopt`) and the design doc. It was missing from the glossary, and "seed" /
"adopt" already mean other things elsewhere in the product.

## Finding 1 — "Seed" and "Adopt" carry several meanings (Low)

- **Business concept:** a start-up-derived list that is not yet fleet authority, and the operator action that promotes it.
- **Current names:** seeded list / seeded configuration / seed-only / unproven / fleet authority / owner-authority list /
  adoption. Elsewhere: release-catalog "seed" and "auto-seed", `CULVERT_PROXY_SEED_REF` "image seed", decryption
  "on-ramp seed", and `culvert-maint` `adopt` (take over a running container).
- **Recommended canonical name:** **Seeded list**, **Adoption**, **Fleet authority**; always qualify the other "seed"
  and "adopt" senses (glossary row added).
- **Why not rename:** the identifiers, endpoint, audit action, env vars and wire fields are shipped or pinned by
  tests; the senses live in different subsystems and binaries. Migration cost exceeds the clarity gain.
- **Why record it:** without an entry the next feature reuses "seed" for a fourth meaning.
- **Affected:** `docs/design/PRODUCT-TERMINOLOGY.md` only. GUI/API/config: none. **Migration complexity:** none.
  **Compatibility risk:** none. **PR size:** XS.

## Sweep results

Retired terms (unauth mode, blacklist/whitelist, "enrolment") found only in historical or already-recorded contexts.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
