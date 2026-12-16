# Culvert Language & Terminology Governance Review — 2026-12-08

> **Status:** Point-in-time review. **Window:** `155df09..5948f75` (SOCKS5 shared policy/enforce mode, policy tie and
> unresolved-reference gauges, non-canonical default action metrics, ADR-0064 HA publication gate).

## Executive Summary

One Low finding. Terminology Health Score: 93/100 (unchanged). The retired-term sweep (unauth mode, blacklist/whitelist,
admin users file, UI roster, British "enrolment" in operator text) found only historical, code-comment or already
recorded contexts. The new metrics `culvert_policy_priority_ties`, `culvert_policy_rules_unresolved_refs` and
`culvert_default_action_noncanonical*` use *policy*, *rule*, *priority*, *default action* and *category group*
consistently with the glossary.

## Finding 1 — SOCKS5 decision metric labels `verdict` / `mode` (Low)

- **Business concept:** the outcome of a Stage-2 policy **decision** for a SOCKS5 CONNECT.
- **Current names:** metric `culvert_socks5_policy_decisions_total{mode,verdict,reason}` with `verdict` = `allow`/`block`;
  the log line says `action_taken=deny`/`Block_Page`; the glossary reserves "verdict" for Diagnostics checks and the
  Scan verdict cache and names the rule outcome an **Action**. `mode` is always `enforce` since `socks5_policy_mode`
  was retired (SWG-901, 2026-11-23).
- **Recommended canonical name:** **Decision** / **Action** in prose; record the two labels as grandfathered Prometheus
  wire names (glossary row "Decision outcome (metric label)").
- **Why not rename:** Prometheus labels are matched by operator dashboards and alert rules; the contract tests and the
  `test/socks5-e2e` evidence driver pin them. Migration cost exceeds the clarity gain.
- **Why record it:** without an entry a later metric would copy `verdict`/`mode` and grow a third vocabulary.
- **Affected:** `socks5_policy.go`, `docs/operator/socks5-policy.md`, `docs/design/PRODUCT-TERMINOLOGY.md`.
  GUI/API/config: none. **Migration complexity:** none (docs only). **Compatibility risk:** none. **PR size:** XS.

## Priority

Critical none · High none · Medium none · Low 1 (documented, no identifier changed).
