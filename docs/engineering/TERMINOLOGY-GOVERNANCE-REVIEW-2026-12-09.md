# Culvert Language & Terminology Governance Review — 2026-12-09

> **Status:** Point-in-time review. **Window:** `155df09..fade220` (about 280 non-merge commits since the
> 2026-11-21 review: HA publication gate and lease recovery (ADR-0064), maintenance-agent runtime recovery,
> SOCKS5 policy decisions, policy priority ties, default-action canonicalization, bandwidth and connection-limit audit
> actions, `config.import`/`config.rollback` audit detail).

## Executive Summary

No production-worthy terminology improvements were identified. Terminology Health Score: 93/100 (unchanged).

## What was checked

- **Control plane / data plane.** New GUI strings and operator docs use "data plane" and "control plane" (spelled out,
  as the glossary requires). The prefix forms in prose ("data plane node", "data-plane node") are a hyphenation
  difference only; hyphenated forms are the compound-modifier spelling. No second concept is named.
- **Publication gate.** The name appears in the HA status API (`publication_gate`), the OpenAPI schema, alert event
  ids (`publication_gate_*`), code and ADR-0064. The GUI never exposes the bare name; it labels the three alerts in
  plain language ("Data planes hold configuration this control plane never received", "provenance tag contradicts the
  ancestry record", "provenance condition cleared"). That is the preferred direction (business meaning in the GUI,
  stable identifier on the wire). Renaming the alert ids would break webhook subscriptions for no product gain.
  A glossary entry was considered and judged not worth a change: the term is not operator-visible, and the
  glossary governs what the administrator reads.
- **Maintenance agent.** New alert labels ("Proxy runtime unhealthy (agent)", "Runtime recovery attempt (agent)")
  use "maintenance agent" and "proxy image" consistently with the glossary's *Upgrade* and *Maintenance Agent* entries.
- **Audit actions.** New actions (`bandwidth.create`, `bandwidth.delete`, `connlimit.update`, `security.update`,
  `config.import`, `config.rollback`, `settings.session_secret`, `*.unpersisted`) follow the existing
  `<domain>.<verb>` form. The `.unpersisted` suffix is applied uniformly.
- **Metrics.** New `culvert_socks5_*`, `culvert_policy_*` and `culvert_default_action_*` families follow existing
  `culvert_<domain>_<noun>[_total]` naming.
- **Retired-term sweep.** "unauth mode" survives only as the retained `/api/settings/unauth-mode` alias and in
  historical or migration contexts, as the glossary records. "blacklist"/"whitelist" do not appear.

## Priority

Critical none · High none · Medium none · Low none.

No identifiers, wire fields, metrics or GUI labels were changed.
