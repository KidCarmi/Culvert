# Culvert Language & Terminology Governance Review — 2026-12-07

> **Status:** Point-in-time review. **Window:** `cd486dd..5948f75` (ADR-0064 HA publication-gate work, SOCKS5 policy and
> listener-health pages, proxy authentication posture, bandwidth policy persistence failures, non-canonical default
> action metrics, backup/restore and release-management operator pages).

## Executive Summary

No production-worthy terminology improvements were identified. Terminology Health Score: 93/100 (unchanged).

## What was checked

- **Default action vs. default authentication behavior:** the new `culvert_default_action_noncanonical*` metrics refer to
  the Stage-2 default policy action; operator pages keep "default action" (Stage 2) and "default authentication
  behavior" (Stage 1) distinct, matching `docs/design/PRODUCT-TERMINOLOGY.md`. The GUI label, the OpenAPI text and
  `authentication-rules.md` agree.
- **Authentication kill switch:** the HA route table comment says "auth-exempt kill switch", an internal code comment
  that names the identifier `authExemptKillSwitchEngaged`. Operator and GUI text carry the qualified glossary name.
  Not operator-visible, so no change.
- **SOCKS5 pages:** "SOCKS5" is spelled one way in all new documents; policy wording is "Stage-2 policy", "rulebase" and
  "default action", as elsewhere.
- **Persistence-failure audit actions** (`*.unpersisted`, `bandwidth.create`/`bandwidth.delete`): the suffix follows the
  existing `threatfeed.allowlist.update_unpersisted` convention. "Bandwidth policy" is the concept; "bandwidth limits"
  is only the descriptive value a policy sets.
- **Retired-term sweep:** no "unauth mode", "blacklist", "whitelist", "admin users file", "UI roster", "auth engine" or
  "rule processor" in the window's new documents.

## Priority

Critical none · High none · Medium none · Low none.

No identifiers, wire fields, metrics or GUI labels were changed.
