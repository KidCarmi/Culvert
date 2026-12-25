# ADR-0066: Management Surface Contract

- Status: **Accepted with conditions**, 2026-11-30 (owner decisions D1–D5 and
  requirements 1–7, recorded in [§16 of the design](../engineering/MANAGEMENT-SURFACE-CONTRACT.md#16-owner-decisions-and-implementation-plan-2026-11-30)).
  This document changes no production behavior, gate or registry. Blocking
  enforcement waits for real-product behavioral verification (requirement 1).
- Numbering: ADR-0065 is the highest file on main at `6c86db6`. ADR-0063 and
  ADR-0064 are claimed by open pull requests (#2060; #2146/#2171), so this
  takes 0066.
- Builds on:
  - the product contracts gate (`contracts/registry.yaml`, `internal/contracts`,
    `cmd/contractcheck`, `.github/workflows/product-contracts.yml`;
    docs/engineering/PRODUCT-CONTRACTS.md)
  - the config-surface registry (`config_surfaces.go`)
  - route classification and the OpenAPI gate (ADR-0018, `internal/apicontract`)
  - ADR-0062, whose `resume_interrupted_gate` is the reference case
- Design, evidence, prototype and negative controls:
  [MANAGEMENT-SURFACE-CONTRACT.md](../engineering/MANAGEMENT-SURFACE-CONTRACT.md).
- Implementation status, owner actions and evidence:
  [MANAGEMENT-SURFACE-CONTRACT-STATUS.md](../engineering/MANAGEMENT-SURFACE-CONTRACT-STATUS.md).

## Context

`resume_interrupted_gate` is implemented, documented, qualified and on by
default. Yet no customer surface shows its configured or effective value. Its
"GUI-parity deferral" exists only as a code comment
(`cmd/culvert-maint/internal/config/config.go:122-138`). The read-only surface
that comment relies on is dropped by the proxy's status reader
(`maint_agent_status_api.go:37`).

A repository-wide inventory found the same class of gap across every channel:
- env vars
- CLI flags
- agent TOML
- startup YAML
- handlers that accept a field and ignore it
- restores that drop an "off" value
- handlers that change the control plane but never publish to data planes

That last case is proven by an executable probe at `6c86db6`:
`POST /api/default-action` leaves the published snapshot unchanged.

The existing gates govern lists that someone chooses to register into, so they
cannot see what was never registered.

## Decision (proposed)

Add a Management Surface Contract to the product-contracts architecture. It is
a new subpackage, `contractcheck` subcommand and workflow step, not a parallel
framework.

1. **Independent discovery.** A type-checked analyzer finds every declaration
   point in the product binaries: env reads, including wrappers, injected
   getters and aliases; flags; decoded YAML and TOML keys; mux routes; config
   surface rows; binaries; and GUI calls and bindings through the TypeScript
   compiler.
2. **Mandatory classification.** Every declaration is claimed by exactly one
   capability in `contracts/management-surface.yaml`. Each capability carries
   one of nine classes (eight plus `dependency` for modules outside the checkout, added after ASTRA round 4). The class requirements and prohibitions are code,
   built from the base branch.
3. **A ratchet.** The base manifest is the reference. Debt and the
   `unclassified` baseline can only shrink. Weakening needs a new
   `amended`/`retired` record.
4. **Signed loosening.** Exemptions, and entry into a low-requirement class
   (`internal_invariant`, `bootstrap`, `secret`, `break_glass`), require an
   OpenSSH signature over the entry's content. The signing key must be in the
   base branch's allowed-signers list. The checker validates these
   mechanically, and a widened entry voids its approval.
5. **A behavioral harness** driven by a typed binding table, registered as
   product contract `MGT-001`. For every customer-managed capability it proves
   RBAC, audit, apply-to-engine (including the fleet), configured vs
   effective, restart persistence, validation, secret non-disclosure, GUI
   wiring, concurrency and direct-path parity.

## Alternatives considered

- **Extend `config_surfaces.go` only.** Rejected. It covers three
  persistence/sync structs and is reflection-based within package main, so it
  cannot see env, flags, the agent, startup YAML or the GUI. It is kept as the
  authority for struct-to-surface bindings and is consumed by the new contract.
- **Put entries in `contracts/registry.yaml`.** Rejected. That registry is
  invariant-centric, and hundreds of mechanical rows would bury about 40
  customer invariants. The same package, record semantics and gate are reused.
- **Regex/grep discovery.** Rejected. The prototype found 4 env vars read
  through injected getters that `os.Getenv(` text search misses, and
  struct-field smuggling defeats it entirely.
- **AI or reviewer classification as the gate.** Rejected as authoritative. It
  can propose a class; the gate validates mechanically.
- **GitHub approving review or label for exemptions.** Rejected. With a single
  code owner and agents acting under that account, neither distinguishes the
  owner from an agent. A key kept off agent environments does.

## Consequences

- From activation (PR-2), a new setting, env var, flag, route outside
  `uiRoutes`, binary or GUI binding cannot merge unclassified. A
  customer-managed capability cannot merge without its surfaces and
  behavioral tests. An internal, secret or break-glass control cannot be
  declared on an API or GUI surface.
- The departure from the product-contracts gate's "no human approval" rule is
  confined to loosening the contract. Strengthening stays free.
- Cost: one manifest row per new capability, a binding row and tests for
  customer-managed ones, and about 1 to 2 minutes of type-checking in the
  trusted job.
- Limits are in §13 of the design. The most important: discovery is complete
  only for modeled patterns, classification correctness stays a signed human
  decision, and the behavioral harness has so far run on a fixture plus one
  real probe.

## Owner decisions (2026-11-30)

- **D1** The classification model is accepted.
- **D2** Cryptographic owner authorization is accepted for genuine contract
  weakening, security exceptions and exposure-boundary changes, without a
  recurring human bottleneck for ordinary work. Routine classifications go
  through narrowly scoped, signed **standing policies** that agents cannot
  author, widen or use to authorize exceptions.
- **D3** Customer-facing recovery visibility now; the secure management write
  path is designed as the target. Read-only visibility is an intermediate
  milestone.
- **D4** Recovery policies that are legitimate customer operational decisions
  are `customer_managed`. Unqualified runtime recovery and internal safety
  invariants are not exposed for parity's sake.
- **D5** RC2 is a security-relevant fleet-consistency defect with its own
  remediation workstream. Every suspected handler defect is proven by a
  failing test first, and consistency, failure handling, crash recovery,
  concurrency, ordering and convergence are proven, not assumed.

The seven additional requirements and the resulting plan are in §16 of the
design.
