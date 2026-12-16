# Culvert Language & Terminology Governance Review — 2026-12-05

> **Status:** Point-in-time review. **Window:** `ef94311..d491e00` (ADR-0064 publication-gate alerts and fencing-lease
> history, default-action non-canonical metrics, SOCKS5 policy/auth metrics, MCP telemetry metrics, bandwidth audit
> persistence, Maintenance Agent resume/recovery gates).

## Executive Summary

One low-priority finding. Terminology Health Score: 92/100 (was 93). The new HA work introduced "gate" as an
operator-visible word, and the Maintenance Agent already uses it for a different mechanism. The glossary had no entry
for either, so the bare word could drift.

## Finding — "Gate" shares one word between two concepts (Low)

| Field | Value |
|---|---|
| Business concept | (1) **Publication gate**: HA check that data-plane provenance is a known ancestor of what the control plane published. (2) **Maintenance Agent health/verify gate**: the post-upgrade check, and the "last gated" image restored by `runtime_recovery`. |
| Current names | `publication_gate_*` events, `gatealert`, `crashComponentPublicationGateAlert`; `health_gate`, `rc_gate`, `resume_interrupted_gate`, `restore_last_gated` |
| Recommended canonical name | Keep both, always qualified: **Publication gate** and **Maintenance Agent health gate**. Record both in `PRODUCT-TERMINOLOGY.md`. |
| Why problematic | The bare word "gate" means two unrelated things to a support engineer reading a webhook, a log or an ADR. |
| Why better | A glossary entry fixes the qualifier rule, as the Kill switch entry already does. |
| Affected code / API / GUI / config | None. No identifier is renamed. |
| Affected documentation | `docs/design/PRODUCT-TERMINOLOGY.md` (new "Gate" row) |
| Migration complexity / compatibility risk / PR size | None / none / XS (documentation only) |

## Checked, no change

- `publication_gate_*` webhook names, the Alerts-panel plain-language labels, the CHANGELOG and ADR-0064 agree.
- New metrics (`culvert_default_action_noncanonical*`, `culvert_policy_priority_ties`, `culvert_socks5_*`) use the
  existing "default action" / "policy" / "SOCKS5" vocabulary. The Auth Policy "Default Authentication Outcome" is a
  separate concept and is not conflated with them.
- New audit actions (`bandwidth.create`, `connlimit.update`, `*.unpersisted`) follow the `domain.verb` pattern.

## Priority

Critical none · High none · Medium none · Low 1 (documentation only).
