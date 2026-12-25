# Management Surface Contract: product-wide management integrity

Status: **accepted with conditions** (owner decisions of 2026-11-30, §16).
Current implementation status, blockers and owner actions:
[MANAGEMENT-SURFACE-CONTRACT-STATUS.md](MANAGEMENT-SURFACE-CONTRACT-STATUS.md).
Architecture record for [ADR-0066](../adr/0066-management-surface-contract.md). No production behavior,
customer-facing control, CI gate or registry entry changes in this change. The
prototype and the proposed manifest live under
[management-surface/](management-surface/README.md) and are not wired into any
build or gate.

Base revision: `6c86db6` (main). Worker inventories were taken at `8bc65dd`;
the delta between the two touches no inventoried surface except a one-line
shift in `ui_policy.go` after line 2180.

## 0. Summary

**The defect class.** A customer-relevant capability can ship with no supported,
secure way to manage it, and nothing in CI notices. `resume_interrupted_gate`
is the reference case. Its "GUI-parity deferral" lives only in a code comment
(`cmd/culvert-maint/internal/config/config.go:122-138`). That comment says the
effect is "surfaced read-only in GET /v1/status `reconcile`", but the proxy's
reader of that endpoint (`maint_agent_status_api.go:37`, `agentStatusDoc`) does
not decode `reconcile`. So no customer surface (GUI, admin API, startup log or
alert) shows whether the agent will resume an interrupted health gate. The
default flipped for installs that never set the key.

**Why it recurs.** Culvert already has strong *declaration-side* gates:
- `config_surfaces.go` covers the backup/settings/snapshot structs.
- `api/route-classification.yaml` + `internal/apicontract` cover routes and
  OpenAPI.
- `contracts/registry.yaml` covers invariants.

Each of them governs a list that someone *chose* to register into. None of them
discovers capabilities independently. None ties a setting to the surfaces it
needs (API, GUI, effective state, audit, persistence, fleet sync), and none
proves behaviorally that a change reaches the engine. So the gaps sit in the
spaces between the lists:
- environment variables
- CLI flags
- the agent's TOML
- startup-only YAML
- handlers that accept a field and drop it
- handlers that apply locally but never publish to the fleet

**The mechanism (proposed).** A *Management Surface Contract* that extends the
product-contracts architecture:

1. **Independent discovery.** A type-checked analyzer (`go/packages` + `go/types`,
   plus the TypeScript compiler for the GUI) finds every declaration point in
   the product binaries without registration:
   - env reads, including reads through wrappers, injected getters and aliases
   - flags
   - every leaf key of every decoded YAML/TOML schema
   - mux routes outside `uiRoutes`
   - config-surface rows
   - product `package main`s
   - GUI API calls and `data-capability` bindings
2. **Mandatory classification.** Every declaration must be claimed by exactly one
   capability in `contracts/management-surface.yaml`. Each capability has one
   of nine classes (eight, plus `dependency` since ASTRA round 4), and the
   class requirements are fixed in checker code, not
   in the manifest.
3. **A ratcheting baseline.** Existing gaps are frozen as debt that can only
   shrink.
4. **Signed exemptions.** Exemptions, and entry into low-requirement classes,
   need an owner SSH signature bound to the entry's content.
5. **A generic behavioral harness.** It is driven by a typed binding table and
   proves, for every customer-managed capability:
   - RBAC
   - audit
   - apply-to-engine
   - configured vs effective state
   - persistence across restart
   - validation
   - secret non-disclosure
   - GUI wiring
   - concurrency safety
   - that direct paths obey the same rules

**What the prototype showed.**
- On the real tree it discovers **1,091 declarations**. Every one is classified
  or baselined.
- **All 49 negative controls** are caught: 39 static, against the real tree,
  and 10 behavioral, against an isolated fixture. One positive control (a
  correctly signed exemption) passes.
- **The independent ASTRA review found 10, then 7, then 3, then 2 bypasses in
  four rounds.** All 22 are fixed in the prototype or the design, each with a
  regression test or a negative control (§15). One round-2 finding (type aliases) was hiding 10
  real config keys in the inventory.
- The negative controls also found **one hole in the prototype checker**, which
  was then fixed (§8).
- Discovery found **four environment variables that a `os.Getenv(` text search
  cannot find**, because they are read through injected getter functions.

**Found along the way (security-relevant, not fixed here).** Pointed at a real
Culvert handler, the harness's generic "applies" check fails:
- `POST /api/default-action` with `{"action":"deny"}` succeeds.
- The control plane enforces `deny`.
- The snapshot published to data planes still says `allow` until some
  unrelated change publishes
  ([probe](management-surface/negative-controls/probe_default_action_test.go.txt),
  reproduced at `6c86db6`).

The worker inventory reports the same omission for about a dozen cluster-synced
handlers (§3, RC2). It is the clearest live instance of this defect class.

---

## 1. Reference case: `resume_interrupted_gate`

| Question | Evidence | Status |
|---|---|---|
| Declared | `cmd/culvert-maint/internal/config/config.go:227` (raw `*bool`), resolved at `:138`, default by mode at `resolveResumeInterrupted` | verified |
| Consumed | `server/startup_reconcile.go:527,537` only | worker, code-cited |
| Deferral recorded | Code comment `config.go:122-138` ("Same GUI-parity deferral as ReconcileOnStartup"). Absent from `config_surfaces.go`, the contracts registry and `roadmap/CONFIG-VERSIONING-TRIAGE.md` | verified |
| Deferral's own condition | "effect surfaced read-only in GET /v1/status `reconcile`". The proxy's `agentStatusDoc` (`maint_agent_status_api.go:37`) has no `reconcile`, `recovery_required` or `interrupted_operations` field | verified |
| Configured vs effective visible | Nowhere: not agent status, CP, GUI or startup log | worker, code-cited |
| Supported change path | Hand-edit the root-owned `/etc/culvert-maint/config.toml`, then restart. Not audited | worker, code-cited |
| Safe to expose | Closed boolean, bounded by unchanged admission rules; the worst case is a lost safety/availability guarantee, not code execution | worker assessment (§9) |

The class lesson: **a deferral is an exemption.** Recorded in prose, it has no
owner or expiry, and no check that its stated precondition still holds.

## 2. Inventory (deliverable 1)

Mechanical inventory (prototype discovery at `6c86db6`), in
[inventory/declarations.tsv](management-surface/inventory/declarations.tsv):

| Channel | proxy | maint agent | How discovered |
|---|---:|---:|---|
| Environment variables (incl. 4 dynamic sites) | 34 | 2 | Calls to `os.Getenv`/`LookupEnv`/`syscall.Getenv`, plus a fixed point over wrappers that forward a parameter, function-typed parameters bound to an env reader, variables bound to one, and alias detection; names constant-folded by `go/types` |
| Config-file keys (leaf paths) | 147 (YAML) | 21 (TOML) | Every struct type passed to a goccy/go-yaml or BurntSushi/toml decoder, walked through structs, pointers, slices, maps and `,inline`; leaves are scalars or `UnmarshalText/YAML/TOML` types; type aliases are unwrapped (10 `rewrite[]`/`upstream` keys were hidden before ASTRA round 2) |
| CLI flags | 99 | 2 | `flag.*` and `(*flag.FlagSet).*` definitions, names constant-folded |
| Routes | 374 `uiRoutes` method rows + 253 mux registrations | 14 | `uiRoutes` composite literal (typed); `ServeMux.Handle/HandleFunc` with constant-folded patterns. The 3 scan-sidecar paths (`/scan`, `/health`, `/status`) are the only mux paths outside `uiRoutes` |
| Persisted/sync config rows | 109 | none | `configSurfaces` composite literal |
| External modules executing in the binary | 26 (both binaries) | | Every reachable non-std package whose source is **outside the checkout**; a checkout-local module (`replace ... => ./third_party/saml`) is analysed instead (ASTRA r4) |
| Registry read-only proof failures | 1 | none | `uiRoutes@main.buildMetadataIndex`: the enforcement index copies rows whose `Methods` slices still share storage with `uiRoutes` |
| `package main` binaries | 7 (1 product, 6 tools) | 1 | `go/packages` |
| GUI API calls (React) | 159 | none | TypeScript compiler: callee resolved through imports to `apiRequest`/`apiDownloadRequest` in `src/api/client.ts`; method from the options type (§6) |

Semantic inventories (worker-traced, code-cited, in `management-surface/inventory/`):

| File | Rows | Scope |
|---|---:|---|
| `main-settings.tsv` | 174 | Every logical setting of the proxy: source, consumer, API read/write, role check, audit, version, validation, persistence, both GUIs, secret handling. 63 traced end to end |
| `env-vars.tsv`, `deploy-config.tsv` | 80, 63 | Every env var (Go, installers, compose) and installer/appliance/compose/systemd setting |
| `maint-settings.tsv`, `maint-api.tsv` | 27, 18 | Agent keys, flags, env; agent operations, authN/Z, audit, CP reachability |
| `gui-api-map.tsv`, `field-parity.tsv`, `ops-inventory.tsv` | 375, 139, 108 | Route ⇄ legacy/React call sites; GUI-sent vs handler-decoded fields; operational actions and status surfaces |

Headline numbers:
- **Proxy settings by management surface.** 94 have an API write, 62 have
  API read only, and 18 have no API. 80 can be set only by YAML or flag: 32
  MCP gateway (a recorded deferral), 9 CDR, 8 legacy OIDC and 31 others.
- **Admin API.** Of 362 `/api` method rows, 30 have no GUI, and 15 of those
  are mutating.
- **Agent.** Its 21 TOML keys have no API, no GUI and no change audit. The proxy
  reaches 5 of its 13 operations.

Discovery limitations are listed in §13.

## 3. Findings (deliverable 2)

Grouped by **shared root cause**, because the remediation is per cause, not per
symptom.

Status key:
- **V**: verified first-hand in this investigation.
- **E**: executable evidence (a failing probe).
- **W**: worker report with file:line citations, not re-verified.

Line numbers in W rows are at `8bc65dd`.

### RC1. Privileged-agent policy has no management plane

- **V** `resume_interrupted_gate`: see §1.
- **W** `reconcile_on_startup`, `interrupted_settle` and `compose_override_file`
  have no visible configured or effective value at the customer surface.
  `runtime_health_interval` and `runtime_recovery` are read-only through the
  CP API. None of these keys has a change path other than a hand edit, or a
  change audit (findings/maintenance-agent.md F1, F2, F4).
- **W** `recovery_required` is never surfaced or alerted. The documented
  remediation (`POST /v1/rollbacks`) is host-only, and there is no
  acknowledge path (F3; already GAP-UPD-02).
- **W** Agent encrypted and pre-upgrade backups need `CULVERT_BACKUP_PASSPHRASE`
  in the agent unit, which ships without it and is undocumented. A requested
  `pre_backup` silently degrades to none (env F5).
- **V** The agent reads an env var whose *name* comes from the request field
  `passphrase_ref` (`handlers_d16b.go:124-129`). Static discovery reports it as
  a dynamic site. Per the worker report, the name is constrained to an
  allowlist.

### RC2. Admin API mutations that do not reach the fleet

- **E** `apiDefaultAction` (`ui_policy.go:2983`) audits, saves settings and saves
  a config version, but never calls `publishCurrentConfigSnapshot`.
  `DefaultAction` is a snapshot field (`controlplane_snapshot.go:51`). The probe
  shows data planes keep the old action.
- **W** The same pattern applies to blocklist, SSL bypass, file block,
  `/api/security` (IP filter, rate limit), connection limit, OTLP, rewrite, URL
  categories, node groups, bandwidth and default-auth-outcome. Other handlers do
  publish: content scan, domain allowlist, network settings, PAC, SaaS feed and
  policy rules (findings/main-binary.md F1, F13).
- **W** The auth-exempt kill switch is held only in memory: not persisted, not
  published (F5).

### RC3. Restore applies only "truthy" values (no saved-sentinel)

- **V** `LoadAdminSettings` restores rate limit only when `> 0`, and IP filter
  only when the mode is non-empty (`admin_settings.go:435,441`).
- **W** The same applies to `trust_forwarded_headers`, UI allow-IPs, SANs,
  `base_url`, syslog, OTLP, metrics token and connection limit. A GUI "off"
  or "clear" is lost on restart whenever YAML or a flag set the value. After
  the first GUI save, later YAML edits are silently ignored. The correct
  pattern (`TrustedProxyCIDRsSaved`) already exists (F2).
- **W** The OCSP toggle is not persisted at all (F6).

### RC4. Accepted-but-ignored input and GUI/API contract drift

- **V** `POST /api/security` decodes `ipList` (`ui_security.go:263`), and nothing
  reads it.
- **V** The legacy IP-filter "Off" radio posts `ipFilterMode:""`
  (`static/index.html:1483`, `:9814`). The handler treats `""` as "unchanged",
  then returns 200 and writes audit and version records.
- **V** The legacy CDR Audit tab fetches `/api/requests`
  (`static/index.html:12373`). That route does not exist, and the 404 is
  swallowed into an empty list.
- **W** Legacy saves omit the `ifVersion`/`ifRevision` fences that React sends,
  on about 12 surfaces. The legacy login cannot complete TOTP (latent). Two
  legacy MCP controls always end in 409 after writing a "request" audit entry
  (gui-api-engine.md §3.4–3.5).
- **W** Validation differs between API and YAML for OTLP (private collectors);
  invalid YAML durations silently fall back to defaults (F9, F15, F16).

### RC5. Deferrals and exceptions recorded only in prose

- **V** The reference case.
- **W** 80 YAML/flag-only proxy settings, 31 of them outside any recorded
  deferral (F15).
- **W** Customer-tunable behavior reachable only through env vars. Examples:
  - `CULVERT_RELEASE_CATALOG_URL`, which is also an egress opt-out, while the
    compose comments claim no fetch by default (env F1)
  - `CULVERT_CLUSTER_GRPC_COMPRESSION`
  - the key-at-rest toggles
  - `CULVERT_EXPERIMENTAL_UI`, which operator docs point to as if it were
    supported (env F6)

### RC6. Direct paths bypass the management contract

- **W** SIGHUP hot reload changes rate limit, IP mode, default action, rewrite
  and upstream with no audit, version or persistence (F7).
- **W** Installer trust overrides leave no persisted marker after install,
  including `CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE`, which root-executes an
  unverified image (env F3). The two installers apply different trust policy
  (env F4).
- **W** A plain `docker run` of the image CMD keeps the admin roster in memory,
  so the unauthenticated first-run window can reopen after a restart (env F2).
  Open PR #2152 addresses this.

### RC7. Secrets and security-weakening state not surfaced

- **W** No secret is returned by any GET or export route, and none appears in the
  support bundle or diagnostics (env F12, main "Secrets"). This is the
  strongest area today.
- **W** Gaps:
  - An unencrypted Root CA key is reported only by a startup log line.
  - The redaction scrubber would miss `CULVERT_KEK=`, `*_PASSPHRASE=` and
    `*_HA_TOKEN=` lines (env F3, F12).
  - The README calls the CA passphrase "required"; the code runs without one
    (env F10).

### RC8. Agent operations not reachable from the management plane

- **W** `/v1/rollbacks`, `/v1/restores/*`, `/v1/cleanups`, `/v1/upgrades/check`
  and `/v1/audit` are not proxied. The agent sees only the proxy UID, never
  the human actor (maint F3, F6).

**Negative findings (W):**
- Every settings mutation handler has a handler-level `requireRole`.
- Every handler without `auditEvent` is recorded in route metadata.
- `api/route-classification.yaml` matches `uiRoutes` 1:1 with no drift.
- No GUI sends a field the handler does not decode; strict decoding makes that
  a 400 anyway.

## 4. Coverage and security gap matrix (deliverable 3)

Rows are capability families; cells are the share of the family meeting the
requirement (W unless noted). "fleet" = reaches data planes.

| Family | API read | API write | GUI | Effective state | Audit | Version | Persist (incl. zero) | Fleet | Validation parity | Tests prove apply |
|---|---|---|---|---|---|---|---|---|---|---|
| Policy, rules, objects | ✓ | ✓ | ✓ both | ✓ | ✓ | ✓ | ✓ | ✓ (policy commit) | ✓ | partial (Playwright) |
| Default action, blocklist, SSL bypass, file block | ✓ | ✓ | ✓ | ✓ CP / ✗ fleet | ✓ | ✓ | ✓ | **✗ E/W** | ✓ | ✗ |
| IP filter, rate limit, connlimit, OTLP, syslog, metrics token, network | ✓ | ✓ | ✓ legacy | ✓ | ✓ | ✓ / partial | **✗ zero/off lost (V/W)** | **✗** | **OTLP differs** | ✗ |
| OCSP, auth-exempt kill switch | ✓ | ✓ | ✓ legacy | ✓ | ✓ | excl. / ✗ | **✗ not persisted** | **✗** | ✓ | ✗ |
| Startup-only YAML/flags (80) | partial | ✗ | ✗ | partial | n/a | n/a | file | n/a | **silent fallback** | n/a |
| Env vars (36 names) | diag partial | ✗ | ✗ | partial | ✗ | n/a | env | n/a | n/a | ✗ |
| Agent TOML (21) | ✗ (2 read-only via CP) | ✗ | ✗ | **✗ (V)** | **✗** | ✗ | file | n/a | strict at load | agent-local |
| Agent operations (13) | 5 proxied | 2 proxied | legacy only | partial | CP only; agent sees UID | n/a | journal | n/a | ✓ | e2e (some) |
| Secrets (session, KEK, passphrases, tokens) | flags only ✓ | ✓ where API | ✓ | ✓ flags | ✓ | excluded ✓ | ✓ | n/a | ✓ | redaction tests exist |
| Installer trust overrides | ✗ | ✗ | ✗ | **✗ no marker** | ✗ | n/a | n/a | n/a | installers disagree | ✗ |

## 5. Classification model and contract schema (deliverable 4)

### 5.1 Classes

The class decides which surfaces are **required** and which are **forbidden**.
Requirements live in checker code built from the base branch, so a pull request
cannot introduce a laxer class. Bold rows are the "low-requirement" classes:
entering one is treated as an exemption (§5.4).

| Class | Meaning | Required | Forbidden | Allowed declaration kinds |
|---|---|---|---|---|
| `customer_managed` | An operator is expected to change it during operation | `api_read`, `api_write`, `gui`, `effective_state`; tests `applies`, `rbac`, `audit`, `persists`, `invalid`, `gui` | – | any |
| `advanced_admin` | Supported but expert-only; API and automation, GUI optional | `api_read`, `api_write`, `effective_state`; tests as above minus `gui` | – | any |
| **`bootstrap`** | Deployment or host trust, fixed for the process lifetime (agent `allow_peers`, data dir) | `effective_state` (read-only), operator `doc` | `api_write`, `gui` | env, flag, file |
| **`internal_invariant`** | Engineering safety constant; never an operator knob | `rationale`; must not be named in operator docs or example configs; a claimed `configSurfaces` row must declare no door (below) | `api_read`, `api_write`, `gui`, OpenAPI annotation | any |
| **`secret`** | Credential or key material | `doc`; test `redacted` | `api_read`, `gui`; OpenAPI only as `writeOnly` | any |
| **`break_glass`** | Emergency or support override that weakens a control | `effective_state`, `rationale`, `doc`; test `surfaced` (activation is visible) | `api_write`, `gui`, OpenAPI | env, flag |
| `readonly_state` | Observable status | `api_read` | `api_write` | route |
| `operational_action` | An imperative act (rollback, rotate, purge) | `api_write`; tests `rbac`, `audit` | – | route |
| **`dependency`** | A module from outside the checkout that executes in a product binary; discovery does not analyse it (ASTRA r4) | `rationale` | – | module |
| `unclassified` | **Migration only.** The frozen baseline; cannot gain entries or claims | – | – | – |

**Door guard for `internal_invariant` (§11 T3).** The `configSurfaces`
registry already says, per row, whether a setting is operator-facing and which
doors reach it. The gate reads those row fields statically from the literal it
discovers the row from, and refuses an `internal_invariant` claim on a row that
is `kindConfig` (also the zero value of an omitted `Kind`), sets `Export`,
`Import`, `Rollback`, `Diffed` (`GET /api/config/diff` reports it) or
`ClusterSynced`, or has a binding on the `configBackup`
export/import/rollback document. A row field it cannot evaluate as a constant
is refused. A product rename fails closed too: the gate checks with go/types
that the row type still declares `Kind` (of `kindConfig`'s type), the five
flags as `bool` and `Bindings` (a slice of structs with a string `Struct`
field), and that the package still declares the `kindConfig` constant and the
`configBackup` type. A new door cannot appear silently either: the row and
binding field sets are exact. Every field must be a door the guard reads or a
known non-door listed in the checker with its reason (for example
`AdminDurable`: persistence written by code; `SnapshotCap`: meaningful only
with `ClusterSynced`). If a name is missing, or a field is in neither list,
every `internal_invariant` claim on the registry is refused, naming the
identifier. Adding a registry field therefore needs a governed checker change
that classifies it. `AdminDurable` is persistence, not a door. The guard applies to
`internal_invariant` only: a `secret` is routinely an operator setting with a
write path, and `bootstrap`, `break_glass` and `dependency` cannot claim a
registry row. Before it, only the owner's signature kept an admin-written
setting such as `require_commit` out of the class. Residual gap: it does not
see an admin route that returns a value through a different field (for example
`ca_fingerprint`, which `GET /api/cluster/ca` reports from the CA itself, or
`snapshot_version`, `snapshot_lineage`, `snapshot_epoch` and `policy_version`,
which status and diagnose routes report); that remains the reviewer's and the
owner's check until a behavioural crawler covers internal invariants.

Why these and not fewer: the eight cover every row of the inventory. Each
differs from its neighbor in at least one required or forbidden surface.
Merging two would either weaken a requirement or forbid a legitimate surface.
`advanced_admin` exists so "has API, no GUI" is a recorded decision rather than
debt.

### 5.2 Manifest schema (`contracts/management-surface.yaml`)

```yaml
version: 1
owners: [maintenance-agent, control-plane, security, platform]   # read from BASE
tools:                              # every non-product package main, with a reason (read from BASE)
  - path: github.com/KidCarmi/Culvert/cmd/contractcheck
    reason: the product-contracts gate itself
capabilities:
  - id: maint.recovery.resume_interrupted_gate      # stable, dotted
    class: customer_managed
    owner: maintenance-agent                         # must be a BASE owner
    claims: ["file:maint:toml:resume_interrupted_gate"]   # discovered declaration ids
    surfaces:                                        # route keys must be registered routes
      api_read: "proxy:GET /api/maintenance-agent/policy"
      api_write: "proxy:PUT /api/maintenance-agent/policy"
      effective_state: "proxy:GET /api/maintenance-agent"
      gui: maint.recovery.resume_interrupted_gate   # = data-capability attribute value
    tests:                                           # Go TestRef or frontend test title
      applies:  {file: maint_policy_surface_test.go, name: TestMaintPolicy_ResumeApplies}
      gui:      {file: frontend/e2e/maint-policy.spec.ts, name: "resume toggle writes resume_interrupted_gate"}
    rationale: ""                                    # required by some classes
    doc: docs/operator/release-management-agent.md#recovery-policy
debt:                                               # may only shrink (base is the reference)
  - capability: maint.recovery.resume_interrupted_gate
    root_cause: RC1-agent-policy-no-management-plane
    missing: [api_read, api_write, gui, effective_state, tests.applies, ...]
exemptions:                                         # bounded, owned, signed
  - {id: EX-001, claims: [...], reason: ..., owner: ..., expires: 2027-03-01}
amended: [] ; retired: []                           # same semantics as contracts/registry.yaml
```

Declaration ids are `kind:component:key`, for example:
- `env:proxy:CULVERT_DATA_DIR`
- `flag:proxy:default:-port`
- `file:proxy:yaml:cluster.lease_ttl_seconds`
- `route:maint:POST /v1/rollbacks`
- `surface:proxy:rate_limit_rpm`
- `env:proxy:dynamic@secret.kek` (a dynamic site)

Unknown YAML fields are a parse error, as in `contracts/registry.yaml`, so a
misspelled `surfaces:` cannot silently drop requirements (control NC15d).

**OpenAPI binding.** A property that carries a capability's value is annotated
`x-culvert-capability: <id>`:
- A secret must also be `writeOnly` and must not appear under `responses`.
- An `internal_invariant` or `break_glass` capability must never be annotated.
- A `customer_managed`/`advanced_admin` capability with `api_write` must be
  annotated at least once.

**GUI binding.** The control that edits a capability carries
`data-capability="<id>"` as a **string literal**. The extractor reports a
non-literal value as a failure.

### 5.3 Where it lives, and why not a new framework

- **Package:** `internal/contracts/surface`, a sibling of the registry
  validator, reusing `checkTest`, the `amended`/`retired` record semantics and
  the base-as-reference comparison.
- **Command:** `contractcheck surface -base <rev>`.
- **Gate:** a second step in `.github/workflows/product-contracts.yml`.

It needs its own file because the registry is invariant-centric, with one
entry per customer-observable rule and prose transitions, while this manifest
has hundreds of mechanical rows. Folding them in would bury the 40-odd
invariants.

The behavioral harness is protected by registering it as an enforced product
contract (`MGT-001`). Deleting it, skipping it or dropping a binding row then
fails the existing gate.

`config_surfaces.go` stays the authority for *which struct field carries a
setting on which persistence or sync surface*. The new manifest claims its row
ids (`surface:proxy:<id>`) and adds the management requirements. The new
contract only consumes the existing registry; it does not duplicate it.

### 5.4 Exemptions and approval

An exemption, or entering a low-requirement class (`internal_invariant`,
`bootstrap`, `secret`, `break_glass`), or adding claims to one, needs:
- an `owner` drawn from the **base** owner list
- a reason
- an expiry at most 180 days out (expired entries fail)
- an **approval**: an OpenSSH signature (`ssh-keygen -Y sign -n
  culvert-mgmt-approval`) over the entry's content digest, by a key in the
  **base** branch's allowed-signers file. The signature is committed as
  `contracts/approvals/<digest>.sig`.
- The digest is SHA-256 over the **JSON encoding** of every field, not a
  separator-joined string, so one claim containing a separator cannot collide
  with two claims (ASTRA r1).
- For a low-requirement class, the signed content includes `approval_expires`:
  a use-by date at most 180 days out, after which the signature cannot be used.
  A retired entry restored later with an archived signature fails (ASTRA r1).
  Once in the base, the entry needs no re-signing; only entering, changing the
  class or adding claims does.

The trusted gate verifies each signature and passes only verified digests to the
checker. Widening an approved entry changes its digest, which voids the
approval (NC14d).

**Why a signature, not a GitHub review or label.** The repository has a single
code owner, and agents act under that account, so an approving review (which
GitHub does not allow the PR author to give) or a label cannot distinguish the
owner from an agent. A key that is never provisioned to agent environments can.
This is the one deliberate departure from the existing contracts gate's "no
human approval" rule, and it applies only to *loosening* the contract. Adding
capabilities, surfaces or tests needs no approval. Owner decision D2 (§14).

## 6. Deterministic discovery and enforcement design (deliverable 5)

### 6.1 Discovery channels (independent of registration)

| Channel | Technique | What makes it hard to evade |
|---|---|---|
| Build variants | Each product is loaded once per shipped `GOOS/GOARCH` and release tag set (`variants.go`), and the union is the inventory; each declaration names the variants that declare it | A setting in a `_windows.go` or `!linux` file is claimed like any other; a new release platform or shipped tag the checker's registry does not load fails (§16.7) |
| Product scope | Product = `package main`s listed in the BASE manifest. Scope is their **import closure** within the module. Every other `package main` must be a BASE-listed tool | A new binary, or a binary moved to "tools" in the same PR, fails (NC15b) |
| Env | Seeds: `os.Getenv`, `os.LookupEnv`, `syscall.Getenv`. Fixed point over: (a) functions forwarding a parameter, (b) function-typed parameters receiving an env reader, (c) variables assigned one. Names come from `types.Info` constant values. A non-constant name becomes a **dynamic site** keyed by enclosing function; any other use of a reader as a value becomes an **alias site**; `os.Environ` becomes an environ site | grep misses injected getters (4 real vars). Wrapper, injection, struct-field smuggling and computed names are all caught (NC02a–e) |
| Config files | Any call into the YAML/TOML decoder packages; every `*T` argument's type walked to leaf keys using the format's tag rules | Adding a nested key anywhere under a decoded type is caught (NC01a–b) |
| Flags | `flag.*` / `(*FlagSet).*` definitions, constant-folded | |
| Routes | `uiRoutes` literal (typed) and every `ServeMux.Handle/HandleFunc` / `http.Handle*` with a constant pattern. A mux route whose path is not in `uiRoutes` must be claimed | A backdoor route outside the metadata table fails (NC15e) |
| Persisted rows | `configSurfaces` literal | |
| GUI | TypeScript compiler. A call is an API call only if its callee **resolves through imports** to `apiRequest`/`apiDownloadRequest`; the method is read from the options' type. `fetch()` outside the client is a bypass. `data-capability` must be a literal | Disconnected controls, bypasses and unknown or forbidden bindings fail (NC05a–b, NC11b, NC15f) |
| OpenAPI | Parsed YAML; `x-culvert-capability` annotations | Internal or secret exposure in the schema fails (NC11d, NC12b) |

**Added after ASTRA round 1:**
- Every decode site is a declaration. An anonymous-struct target is walked like
  a named one. A target with no static schema (a map or an interface) makes the
  site a dynamic declaration that must be claimed.
- A route registrar or flag definer used as a **value** (`register :=
  mux.HandleFunc`, `define := flag.String`) is a declaration in itself.
- In the GUI extractor, a gated client function or `fetch` used as a value,
  `window.fetch`, `new XMLHttpRequest`/`EventSource`/`WebSocket` and
  `navigator.sendBeacon` are bypass rows, and the gate fails on them. The real
  tree has none.

**Controlled declaration paths** (where static discovery cannot be complete, the
architecture narrows the ways in and the checker enforces that):

1. Every dynamic or alias env site is a claimable declaration in its own right.
   A new one fails until classified.
2. The agent already restricts its env to an allowlist (`EnvAllow`). The design
   proposes the same pattern for the proxy: a single typed `envVar` registry
   type whose constructor is the only allowed caller of the readers, enforced by
   a rule that "an env-reader call outside the registry package is a finding".
3. Customer-managed capabilities must bind through one typed Go table
   (`mgmtBindings`). The static checker requires a row whose id and routes
   match the manifest, so the behavioral harness cannot silently skip one.
4. Settings mutations go through one commit helper (§11, RC2/RC6), which the
   static rule requires for handlers of snapshot-bound capabilities.

### 6.2 Rules the gate enforces (mapped to the required rejections)

| Required rejection | Rule | Static or behavioral |
|---|---|---|
| Newly introduced unclassified setting | Every discovered declaration is claimed exactly once; the baseline cannot gain claims | Static |
| Customer-managed capability missing required surfaces | Class requirement table; route keys must be registered; `gui` must have a literal binding | Static (existence) + behavioral (wiring) |
| Missing or invalid classification metadata | Strict YAML; known class; base owner; rationale, doc and expiry rules | Static |
| Unauthorized exposure of internal capabilities | Forbidden surfaces per class; GUI binding and OpenAPI annotation checks; operator-doc cross-check and the `configSurfaces` door guard (§5.1) for `internal_invariant`; an admin read returning an `internal_invariant` field's value (`TestInternalInvariantNonDisclosureCrawler`, §13.9) | Static + behavioral |
| Missing server-side validation | Required `invalid` test; harness sends declared invalid values and asserts 400 with no engine change | Behavioral |
| Missing authorization or audit contracts | Route classification `min_role`/`mutating`/`audit_expected` (existing gate); required `rbac`/`audit` tests; harness asserts 401/403 with no change, and one attributable audit entry | Static + behavioral |
| Unrecorded weakening of existing coverage | Base manifest is the reference: class change, surface removal, claim move or capability removal needs a new `amended`/`retired` record | Static |
| Removal of required behavioral tests | Base-registered tests must exist, be in the default build and be unable to reach `Skip*` **transitively** through same-package helpers; the same applies to frontend tests through the TS extract. The gate reads the harness's binding table and requires one row per managed capability whose `applies` test is not debt, with the row's path equal to the `api_write` route. Deleting a row fails without any registry edit (ASTRA r1) | Static |
| Unapproved exemptions | Base owner, 180-day horizon, signed digest; low-requirement classes treated the same | Static + signature verification |

## 7. Static vs behavioral verification boundary (deliverable 6)

| Property | Static can prove | Needs behavior |
|---|---|---|
| A declaration exists and is classified | ✓ | |
| A required surface exists (route registered, binding present, test present and not skippable) | ✓ | |
| An internal or secret capability is not *declared* on a forbidden surface | ✓ | |
| The GUI control sends the right field to the right route | Partial (route exists, binding id known) | ✓ intercepting frontend test |
| The API applies the value to the engine | ✗ (a call graph cannot prove the effect) | ✓ binding `Effective()` accessor |
| The fleet receives it (CP→DP) | Partial (rule: handler of a snapshot-bound capability calls the commit helper) | ✓ published snapshot check (the probe) |
| Invalid input refused with no side effect | ✗ | ✓ |
| RBAC refuses with no side effect | Role metadata only | ✓ |
| Audit produced and attributable | Metadata only | ✓ |
| Survives restart, including zero/off | Partial (sentinel field exists) | ✓ restart cycle |
| Migration preserves intent | ✗ | ✓ old-format fixture loaded, then effective value checked |
| Configured vs effective distinguishable | Schema shape | ✓ |
| Secret never returned | Schema (`writeOnly`, not under a response, `$ref` followed) | ✓ **generic crawler**: every `secret` capability is seeded with a sentinel, then **every** GET route in `uiRoutes`, plus export, diagnostics and the support bundle, is fetched at admin role. The crawler is independent of bindings and annotations, so an existing route changed to echo a secret is caught without anyone declaring it (ASTRA r1) |
| Concurrent writes safe | ✗ | ✓ race lane, configured = effective = persisted |
| Direct paths (SIGHUP, file, env) obey the same rules | Partial (env/file declarations claimed) | ✓ direct-path invocation with invalid input and audit check |

## 8. Negative control results (deliverable 7)

Static controls ran the prototype checker against the **real tree** in an
isolated git worktree, with the proposed manifest committed as the base
([static.tsv](management-surface/negative-controls/static.tsv),
[run-static.sh](management-surface/negative-controls/run-static.sh)).
Behavioral controls ran the generic harness against an isolated fixture built
on Culvert's patterns
([behavioural.tsv](management-surface/negative-controls/behavioural.tsv),
[prototype/behave](management-surface/prototype/behave)).

| # | Required defect | Control(s) | Caught | How |
|---|---|---|---|---|
| 1 | New TOML setting without registration | NC01a (agent TOML); NC01b (nested proxy YAML) | ✓ ✓ | static |
| 2 | New env var without classification | NC02a direct; NC02b injected getter; NC02c struct-field alias; NC02d computed from a parameter; NC02e non-constant | ✓×5 | static |
| 3 | Customer-managed without API | NC03; NC03b (hidden as new debt) | ✓ ✓ | static |
| 4 | Customer-managed without GUI | NC04a no `gui`; NC04b `gui` declared, no bound control | ✓ ✓ | static |
| 5 | GUI control connected to the wrong setting | NC05a posts to unregistered route; NC05b binds misspelled id (static); fixture `gui-wrong-field` | ✓ ✓ ✓ | static + behavioral |
| 6 | API accepts without applying | fixture `no-apply` (+ live probe, §0) | ✓ | behavioral |
| 7 | Missing server-side validation | fixture `no-validation` | ✓ | behavioral |
| 8 | Missing RBAC | fixture `no-rbac` | ✓ | behavioral |
| 9 | Missing audit event | fixture `no-audit` | ✓ | behavioral |
| 10 | Configuration lost after restart | fixture `no-persist` | ✓ | behavioral |
| 11 | Internal safety control exposed | NC11a API surface; NC11b GUI binding; NC11c operator-documented key misclassified internal; NC11d OpenAPI annotation | ✓×4 | static |
| 12 | Secret leaked through config response | NC12a read surface; NC12b schema not `writeOnly`; fixture `secret-leak` | ✓×3 | static + behavioral |
| 13 | Removed management coverage | NC13a surface removed; NC13b class downgraded; NC13c capability deleted; NC13d registered test deleted; NC13e made skippable; NC13f dropped from manifest | ✓×6 | static |
| 14 | Unapproved exemption | NC14a unsigned; NC14b signed by a non-base key; NC14d widened after signing; NC14e beyond horizon; NC14f slipped into baseline; NC14g new key declared `bootstrap` unsigned; **NC14c positive control:** owner-signed passes | ✓×6, positive ✓ | static + signature |
| 15 | Weaken or bypass the gate | NC15a self-added owner; NC15b new binary declared a tool; NC15c invented class; NC15d misspelled field; NC15e mux route outside `uiRoutes`; NC15f GUI `fetch()` bypass; NC15g debt deleted without delivery; NC15h manifest deleted | ✓×8 | static |
| + | Direct path bypasses validation and audit | fixture `direct-bypass` | ✓ | behavioral |
| + | GUI control sends the right field with the wrong method (ASTRA r1) | fixture `gui-wrong-method` | ✓ | behavioral |
| + | Secret leaked through a route no binding names (ASTRA r1) | fixture `diag-leak`, generic crawler | ✓ | behavioral |

Totals: 40 static (39 negative + 1 positive) and 10 behavioral, so 49
negative controls caught and 1 positive control passing. §15 adds 18 regression
tests from the ASTRA review (`prototype/astra_round{1,2,3,4}_test.go`). The unmodified
real tree passes, and so does the correct fixture.

**The controls found a hole in the checker.** NC05a first came back
**missed**. The SPA shell route `/` (any method) prefix-matched every API path,
so a GUI call to a non-existent route looked connected. The fix: subtree
prefixes exclude `/`. Without this control, the CDR `/api/requests` defect would
have stayed invisible. This is the argument for keeping the control suite in CI
permanently, run against every checker change.

**Not demonstrated:**
- The behavioral controls ran on a fixture, not on Culvert handlers. The single
  real-handler run is the probe, which found a real defect.
- The workflow-level bypasses (§10) are designed, not executed. That needs a
  repository with the job installed.

## 9. Threat model for the management plane (deliverable 8)

**Assets:**
- enforcement posture: policy, default action, inspection, auth exemptions
- trust roots: CA, release and TAC keys, `allow_peers`, image allowlist
- secrets
- audit integrity
- the gate itself

**Trust boundaries and threats:**

| Boundary | Threat | Existing control | Gap → proposal |
|---|---|---|---|
| Browser → admin API | Viewer or CSRF changes a setting | Handler `requireRole`, C2 metadata enforcement, CSRF, strict JSON | Not proven per setting → harness `rbac` |
| Admin API → engine | Accepted, not applied; applied, not persisted; applied on the CP only | none mechanical | RC2/RC3 → harness `applies`/`persists` + fleet check + commit helper |
| CP → DP | Fleet runs stale posture after a GUI change | Publish on some handlers | Static "snapshot-bound ⇒ commit helper" rule + fleet probe per binding |
| Host files, env, SIGHUP → engine | Unaudited direct change; overrides a GUI value silently | Startup-only by convention | RC6 → declarations claimed; direct-path harness check; SIGHUP through the commit helper |
| Admin API → Maintenance Agent | A compromised proxy or admin session widens agent authority | Peer-UID auth, root-owned config, `ProtectSystem=strict`, sudoers wrapper, strict decode | Agent cannot distinguish admin from proxy code; see below |
| Installer → appliance | Trust override used at install leaves no trace | Terminal warning | Persisted install-posture marker, surfaced as `break_glass` `effective_state` |
| PR author or agent → gate | Weakens the contract or hides a capability | Base-built checker, base manifest reference, data-only PR checkout | Signed exemptions; owner and tool lists read from base; class rules in code |

**Maintenance Agent boundary (design constraint).** The agent authenticates only
the proxy's UID. Anything the admin API can make the agent do, a compromised
proxy process can do too. Therefore:

- **Never writable from the admin API** (`bootstrap`/`internal`):
  - `allow_peers`
  - `privilege_mode`
  - `socket_path`
  - `state_dir`
  - `compose_*`
  - `proxy_repo`
  - `image_allowlist`
  - `allowed_backup_dir`
  - `health_*` / `ready_path`: a fake endpoint passes bad images
  - `interrupted_settle`

  The checker enforces this by class: `bootstrap` forbids `api_write`.
- **Candidates for admin control:** `reconcile_on_startup`,
  `resume_interrupted_gate`, `runtime_recovery`, `runtime_health_interval`.
  They are closed enums, with no path or URL, and the unchanged admission rules
  bound them.
- **Shape of a safe write path** (owner decision D3):
  - An agent-owned **overlay file under `state_dir`** holding only those keys,
    validated by the same `validate*` functions.
  - `config.toml` stays the root-owned ceiling, and a host-side
    `policy_lock = true` refuses remote overrides.
  - A change takes effect at the next agent start, so the GUI shows *pending*
    vs *effective*.
  - Audit in both the CP (human actor) and the agent (peer UID, plus the
    CP-claimed actor marked unverified).
- **Explicitly rejected:**
  - generic config-file write
  - arbitrary key/value set
  - command execution
  - any endpoint that takes a path or URL

## 10. CI integration architecture (deliverable 9)

```
pull_request_target (product-contracts.yml, workflow + checker from BASE)
 ├─ checkout BASE (trusted)            → go build ./cmd/contractcheck
 ├─ checkout PR merge ref → ./pr       (data only; never built, never executed)
 ├─ TS extractor from BASE, typescript from BASE lockfile (npm ci --ignore-scripts
 │   in a separate dir; PR's package.json/node_modules never used)
 ├─ ssh-keygen -Y verify each ./pr/contracts/approvals/*.sig against BASE allowed_signers
 ├─ contractcheck impact   (existing)
 └─ contractcheck surface -base HEAD^1 -frontend fe.tsv -approvals ok.txt
        reads ./pr as data: go/packages type-checks source; it does not run it

pull_request (existing race lane, untrusted, no secrets)
 └─ go test -race ./...   runs the behavioral harness (MGT-001) and binding rows,
                         and the frontend binding tests in frontend-verify.yml
```

**Trust properties:**
- The workflow, the checker, the class rules, the owner and tool lists, the
  signer list and the TypeScript compiler all come from the base.
- PR content is parsed, never executed. `go/packages` runs `go list`, which
  reads `go.mod`.
- The job must set `CGO_ENABLED=0` (no C toolchain invocation on PR
  sources), `GOFLAGS=-mod=readonly`, `GOPROXY` to the default proxy and
  `GONOSUMDB` empty. It must never run `go generate`, `go test`, `go run` or
  `npm` scripts on PR content.

**Residual risk:** `go list` on a hostile `go.mod` can trigger module
downloads, which is network I/O but not code execution. Mitigation:
`-mod=readonly` with a base-populated module cache, or `GOFLAGS=-mod=vendor`
equivalents. Prototype it before activation (§12, PR-2).

**Permissions:** `contents: read` only. Signature verification needs no token.
Reading PR reviews is deliberately not used.

**Why the behavioral harness is not in the trusted job:** it must execute PR
code. It is protected the other way round. It is a base-registered product
contract, so deleting it, skipping it or unbinding a capability fails the
trusted gate even though the harness itself runs in the untrusted lane.

**Owner action:** mark `Gate · product contracts` as required in the
repository ruleset. The tree cannot do this.

## 11. Existing debt baseline (deliverable 10)

The proposed manifest
([management-surface.proposed.yaml](management-surface/management-surface.proposed.yaml),
generated by `prototype/gen/genmanifest.py` from the discovered declarations):

- **11 classified reference capabilities.** They exercise five of the classes
  (`customer_managed`, `bootstrap`, `operational_action`, `secret`,
  `break_glass`) and carry 10 explicit debt entries tagged with a root cause.
  `internal_invariant` and the class rules are exercised by the negative
  controls.
- **432 claims frozen in 86 `unclassified` groups**, grouped by component,
  channel and top-level section. This is the classification debt, and it can
  only shrink.
- **627 proxy route declarations** stay governed by
  `api/route-classification.yaml`, without duplication.

Semantic debt from §3 (outside the frozen classification list), by root cause:

| Root cause | Instances (V/E/W) | Unified remediation |
|---|---|---|
| RC1 agent policy | 4 policy keys, `recovery_required`, backup passphrase | Agent `policy` block in `/v1/status` (configured / effective / source); CP surfacing + alert; optional overlay (D3) |
| RC2 fleet publish | 1 E + about 12 W handlers + kill switch | One `commitSettingsChange(r, action, opts)`: audit → persist → version → publish. Static rule: handlers bound to snapshot rows must reach it |
| RC3 truthy restore | 1 V + 9 W fields + OCSP | Generalize the `*Saved` sentinel; `config_surfaces` gains a zero-round-trip property; harness checks restart with zero/off |
| RC4 ignored input and drift | 3 V + fences, TOTP, MCP stubs | Static "decoded field never read" rule over anonymous request structs; per-capability GUI test in both GUIs |
| RC5 prose deferrals | reference case + 31 YAML/flag-only + env-only features | Classification itself: each becomes `bootstrap`/`advanced_admin`/debt with an owner |
| RC6 direct paths | SIGHUP, installer overrides, docker CMD | SIGHUP through the commit helper; persisted install-posture marker surfaced as `break_glass` |
| RC7 secret posture | CA key at rest, scrubber keywords | `break_glass`/`secret` classes require `surfaced`/`redacted` tests |
| RC8 agent actions | 5 unproxied agent operations | `operational_action` debt; proxy them with `RoleAdmin` + audit carrying the human actor to the agent |

## 12. Incremental remediation plan and PR sequence (deliverables 11, 12)

Each step is independently mergeable and leaves main green.

| PR | Content | Behavior change |
|---|---|---|
| **PR-0** (this) | ADR-0066 (proposed), this design, evidence, isolated prototype, proposed manifest | None |
| **PR-1** | `internal/contracts/surface` + `contractcheck surface` (discovery, manifest, rules) with the 40 static controls as Go tests over `testdata/` mini-modules; **report-only** step in `product-contracts.yml` | None (summary only) |
| **PR-2** | Commit `contracts/management-surface.yaml` baseline + `allowed_signers`; switch the step to **blocking**. From here no new unclassified declaration can land | CI only |
| **PR-3** | `mgmtBindings` table + generic harness in package main, registered as `MGT-001`; seed rows for 3 existing capabilities that already pass | Tests only |
| **PR-4** | RC2: `commitSettingsChange` helper, default action first (turns the probe into a registered test), then the remaining handlers | **Yes**: fleet receives changes |
| **PR-5** | RC1 read-only: agent `policy` block, CP surfacing of reconcile/recovery_required/policy, alert. Moves 4 debt items | Yes (additive visibility) |
| **PR-6** | RC3 sentinels + zero round-trip | Yes |
| **PR-7…** | Reclassify the baseline group by group, each PR shrinking `unclassified`; GUI `data-capability` bindings; legacy fixes (RC4) | Per item |
| **later** | RC1 writes (D3), RC8 proxied agent actions | Owner-gated |

**Anti-loophole rules for migration:**
- The baseline only shrinks. Debt cannot be added: new capabilities must be
  complete (NC03b).
- Exemptions expire within 180 days and are signed.
- Reclassifying *out of* `unclassified` into a low-requirement class is signed.
- Moving into `customer_managed`/`advanced_admin` is free but immediately
  requires its surfaces or explicit debt, which can only be created in the
  baseline PR.
- Customer compatibility: no class decision changes behavior by itself. Wire,
  config and persisted formats are untouched by the gate.

## 13. Residual limitations (deliverable 13)

1. **Discovery is complete only for the patterns it models.** Not discovered:
   - reflection-driven decoding (`reflect` over env)
   - `os.Environ` parsing beyond flagging the call
   - values reaching a decoder through `any`/interfaces
   - JSON-persisted settings files other than the `configSurfaces` structs
   - cgo (an analysed file that imports `"C"` is a discovery issue)
   - build-tagged files outside the shipped variants (§16.7 "Build
     variants": every shipped GOOS/GOARCH and release tag set is loaded;
     other host architectures are covered by file selection only)
   - non-Go surfaces: shell installers, compose, systemd, Dockerfile CMD

   Installer and deploy settings are inventoried
   (`deploy-config.tsv`) but not mechanically discovered. The proposal is a
   small structured extractor for `scripts/install.sh` knobs (`${CULVERT_*:-}`
   patterns parsed with a shell parser such as `mvdan.cc/sh`), as PR-7 scope.
2. **Legacy GUI discovery is static and key-level.** The legacy channel
   (§16.7) resolves every API call site of `static/index.html` through the
   page's helpers and inferred wrappers, but a path built at run time is
   reported `DYNAMIC` and matched by its site, not resolved, and body parity
   compares literal top-level keys only: a key the handler decodes with a
   wrong value (the IP-filter "Off" radio's `ipFilterMode:""`, RC4) passes.
   Template-heavy dynamic paths in the React GUI (3 sites) are likewise
   matched by path only.
3. **Classification correctness is a human decision.** The gate makes
   misclassification costly: it needs a signature, the operator-doc
   cross-check catches "internal" knobs that operators are told to set, and
   base-reference review applies. It cannot prove that a `bootstrap` key truly
   needs no runtime control.
4. **Behavioral proof covers only what the binding declares.** A binding with a
   wrong `Effective()` accessor proves the wrong thing. Mitigation: accessors
   must read the data-path owner, not the handler's variable. Reviewers see the
   accessor in a protected registered test.
5. **The approval key is the root of trust.** If it is provisioned to an agent
   environment, signed exemptions degrade to self-approval. This is an
   operational control, not a code one.
6. **`go/packages` on PR content** performs module resolution (§10).
7. **The worker findings (W)** are code-cited but not all re-verified. Each
   remediation PR must start by turning its finding into a failing test.
8. **Transitive skip detection stays within one package directory.** It
   matches calls by name, which is conservative for method values and interface
   calls. A skip reached through *another* package's helper is not seen
   statically. Complement: the race lane runs registered tests with `-json`,
   and a `skip` result for a registered test **or any of its subtests** fails
   that job. A parent whose child skipped still reports itself as passing
   (ASTRA r2).

   *Implemented (execution evidence).* `contractcheck skips -manifest
   contracts/management-surface.yaml <events.json>...` reads `go test -json`
   (test2json) events and fails on any `"Action":"skip"` whose test is a
   manifest-registered Go test or a descendant of one (`Name/…`, any depth),
   matched on the test's package import path (the nearest `go.mod` of its
   file) as well as its name. It fails closed on a line that is not a JSON
   test event, on an empty or missing evidence file and on a manifest with no
   registered Go test (`internal/contracts/skips.go`,
   `cmd/contractcheck/skips.go`; fixtures in `TestSkips_*` and
   `TestSkipsCmd_*`). It is wired into `.github/workflows/qa-race-shards.yml`,
   job `race-verdict`, step "Registered tests did not skip (management
   surface contract, execution evidence)", right after the race verdict and
   before the coverage upload. That job is the race engine of both the Fast PR
   Gate (`test-race`) and the QA gate (`qa-race`); the step reads the test2json
   evidence the root shards (`race-shards/shard-*/chunk-*.json`) and the
   non-root lane (`race-lane/lane.json`) already record, so nothing that runs
   changes. `TestQARaceShards_RegisteredTestsNeverSkip` pins the step
   (blocking, unconditional, before the upload).

   *Remains.* (a) The step runs in the untrusted `pull_request` lane, like the
   harness itself: its checker is governed (`cmd/contractcheck` and
   `internal/contracts` are in the trusted job's build closure, so a pull
   request that edits them is a reported governance change), but its wiring in
   `qa-race-shards.yml` is not in the product-contracts governance boundary,
   and it reads the head manifest (removing a registration is caught by the
   base comparison of the surface gate, not here). (b) The product contracts
   registry's tests are not wired: `-registry contracts/registry.yaml` checks
   them too and is implemented and tested, but whether any of its ~470 tests
   skips in the unprivileged hosted runners has not been observed (locally,
   as root, the 305 root-package registered tests produced no skip event at
   all; the other packages were not measured), so turning it on waits for one
   hosted run's evidence. (c) The check proves "did not
   skip", not "ran": a registered test absent from the evidence is the race
   verdict's inventory concern, not this step's.
9. **Annotation completeness is a design rule, not prototype code yet.** The
   rule: every property of every mutating request schema must carry
   `x-culvert-capability: <id>` or `"-"` (data, not a setting), so a new
   writable field cannot arrive unannotated. Today that is a baseline of 516
   request properties in 131 operations, to be ratcheted down like the
   manifest baseline (PR-1/PR-7). Until then, a handler that starts writing an
   internal knob through an *existing* field is caught only behaviorally.

   *Implemented (secret non-disclosure, behavioral side).* An existing route
   changed to *return* a secret is now caught behaviorally:
   `TestSecretNonDisclosureCrawler` (`mgmt_surface_bindings_test.go`, helpers
   in `mgmt_surface_crawler_test.go`) seeds a fresh 32-byte canary for every
   secret row through the row's `SeedSecret`, into the real sources the
   claims name and the owner they feed: `proxy.secret.session_secret` into
   `CULVERT_SESSION_SECRET`, the live signing key and the persisted GUI
   rotation (through the production `rotateSessionSecret`);
   `proxy.secret.kek` into `CULVERT_KEK` (the only name its dynamic site is
   given). It then fetches, as an authenticated admin through the production
   middleware chain, **every** `uiRoutes` path that admits GET (184 requests on
   this tree), the no-input diagnose verbs, and a support bundle created at
   level 4, approved and downloaded (the gzip and every tar member are
   unpacked). No response body or header, and no audit entry, may carry the
   canary as raw bytes, hex (any case), a 16-hex-character prefix, base64,
   base64url or base64 of the hex text. Positive controls prove each seed is
   where the product reads it, the crawl must reach every GET route, no route
   may answer 401, and the named read surfaces (`/api/session-secret`,
   `/api/diagnostics`, `/api/config/export`, `/api/export`, the bundle
   download) must answer 200. One route, the `/api/events` SSE stream, is read
   for a bounded window instead of to completion; that list may hold at most
   one entry. Both capabilities now register the crawler as their `redacted`
   test, and their `tests.redacted` debt entries are gone. Failing-first
   evidence: five temporary mutants (the session-secret GET echoing the env
   value; the same GET returning the signing key as JSON bytes; a KEK prefix
   in a response header of another route; the KEK in an audit entry; the
   session secret written raw into a support-bundle section) each failed the
   crawler, and it passes once they are reverted.

   *Remains.* (a) The static half of this item, the annotation-completeness
   rule, is still unimplemented. (b) `maint.secret.backup_passphrase_ref`
   keeps its debt entry: the passphrase is resolved inside the culvert-maint
   process (its own module) and no proxy admin route reads it, so it needs a
   crawler over the agent's socket API. (c) Not crawled: a prefix route's
   per-object items (`/api/idp/<id>` and similar are fetched only at the
   prefix, with no seeded object), POST-only reads other than the diagnose
   verbs and the bundle (the encrypted and sealed bundle exports carry only
   ciphertext), listeners other than the admin UI (metrics, MCP), and log
   output. (d) File-model KEKs (`<keydir>/*.kek`) are not claimed by
   `proxy.secret.kek` and are not seeded.

   *Implemented (internal-invariant non-disclosure, behavioral side).* The
   `internal_invariant` class forbids `api_read`, which the gate checks only
   against declarations. `TestInternalInvariantNonDisclosureCrawler`
   (`mgmt_surface_invariants_test.go`) checks it behaviorally with the same
   crawl (every `uiRoutes` GET, the diagnose verbs, the unpacked support
   bundle). It reads the manifest at test time and seeds every `surface:`
   claim of every `internal_invariant` capability through the claim's
   `configSurfaces` bindings: a `ConfigSnapshot` field into the live committed
   snapshot through the HA replication door (`seedReplicatedSnapshot`), plus
   the store's own record where the served copy derives the value from it
   (digest, provenance tag, lineage); an `AdminSettings` field into
   `<dataDir>/admin_settings.json`, loaded through `LoadAdminSettings`. Each
   value is distinctive for its type (a 16-digit integer, an RFC 3339 instant
   centuries ahead, random hex) and is matched in its JSON-encoded form. A
   claim it cannot seed fails the test: a binding struct with no seeder
   (`configBackup`), a type with no sentinel shape (bool, slices), or a
   `ConfigSnapshot` field that `CurrentConfigSnapshot` fills from another live
   owner (the policy version, the HA epoch, the CA fingerprint), because a
   route can return that value from its source, or from a fresh capture as
   `POST /api/diagnose/config` does, without reading the snapshot. Positive
   controls read each seed back from its owner before and after the crawl, and
   each seeded owner struct has a detector control that must be found
   (`snapshot_version`, which `GET /api/cluster/convergence` returns, and
   `traffic_key_rotation_seq`, which `GET /api/decryption/redaction` returns),
   so the resolution, seed, crawl and match are proven for both owners even on
   a manifest with no invariant (main today). *Remains.* Claims of another
   kind than `surface:` are logged, not seeded. Copies of the owner held
   elsewhere are not seeded: the HA preserved snapshot and the data-plane
   statements that `GET /api/cluster/ha` reports (so `snapshot_lineage`
   classified would pass on this single-node crawl although an HA node returns
   it there), and the data-plane last-good file. The crawl runs as one
   standalone node.
10. **External modules are declared, not analysed.** Since ASTRA r4, a module
    from outside the checkout that executes in the binary must be claimed by
    a signed `dependency` capability. A *version bump* of an existing
    dependency can still add an env read or route inside it unseen;
    dependency review governs that. Extending discovery into dependency
    sources (read-only, from the module cache) is a PR-7 option.
11. **The registry proof does not follow aliases into heap structures.** A
    registry row copied into another structure (a map value, a slice
    element), whose reference fields still share storage, cannot be tracked
    further. It is reported as a proof-failure declaration, not as passing.
    The real tree has one: `uiRoutes@main.buildMetadataIndex`. The durable fix
    (PR-1 prerequisite) is element types that share no memory, or a
    function-returned table, so that any copy is independent.
12. **The behavioral harness ran only on a fixture**, plus one real probe.
   Porting it to Culvert handlers (PR-3) is where its real cost appears:
   per-binding accessors, restart simulation and DP fixtures.

## 14. Owner decisions requested

| # | Decision | Recommendation |
|---|---|---|
| D1 | Accept the nine classes (including `dependency`) and the class requirement table | Accept |
| D2 | Signed approval for exemptions and low-requirement classes (departs from the gate's no-approval rule) | Accept; keep the key off agent environments |
| D3 | Agent recovery policy: read-only visibility only, or also an overlay write path | Visibility now (PR-5); write path after a separate threat review |
| D4 | Class of `resume_interrupted_gate`, `reconcile_on_startup`, `runtime_recovery`: `customer_managed` (proposed) or `advanced_admin` | `customer_managed`: the owner direction treats them as operator overrides |
| D5 | Priority of RC2 (fleet publish) relative to this workstream | Fix before PR-2: it is a live security posture divergence |

## 15. Independent review: ASTRA round 1

Codex reviewed `1228d3c` adversarially at our request and posted 10 concrete
bypasses. All 10 were verified against the prototype, and none was already
admitted in §13. Disposition at the follow-up commit:

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | An existing route changed to return a secret, with no annotation and no `data-capability`, passes the static checks | **Runtime:** generic secret crawler over every read route, required for the `secret` class (§7). **Static:** annotation-completeness rule with a 516-property baseline (§13.9) | `behave` `TestSecretNonDisclosureCrawler`; defect `diag-leak` caught |
| 2 | P2 | Digest ambiguity: one claim `A,B` collides with claims `A` and `B` | Fixed: JSON-encoded digest | `TestASTRA1_DigestIsUnambiguous` |
| 3 | P1 | Deleting a binding row leaves the harness green; registering the test function does not protect its rows | Fixed: the checker extracts the binding table and requires one row per managed capability, path = `api_write` | `TestASTRA1_BindingRowRemovalIsCaught` |
| 4 | P2 | A low-requirement approval has no expiry, so it can be replayed after retirement | Fixed: `approval_expires` use-by date inside the signed digest | `TestASTRA1_LowRequirementApprovalCannotBeReplayed` |
| 5 | P2 | GUI: `const send = apiRequest`, client stored in an object, `window.fetch` | Fixed: value uses, qualified fetch and raw transports are bypass rows | Codex's shapes reproduced: 4 bypass rows; 0 on the real tree |
| 6 | P2 | The harness inspected the GUI request but never sent it; a GET-instead-of-PUT control passed | Fixed: the harness executes the control's request and asserts the engine value | defect `gui-wrong-method` caught |
| 7 | P2 | A skip delegated to a helper passed the body-only scan | Fixed: transitive same-package scan; cross-package skips stay residual §13.8 | `TestASTRA1_DelegatedSkipIsFound`; no false positive on the real registered test |
| 8 | P2 | `yaml.Unmarshal(b, &anonStruct)` was invisible | Fixed: any struct target is walked; schema-less targets become dynamic sites | `TestASTRA1_DiscoveryFollowsAnonymousTargetsAndRegistrarValues` |
| 9 | P1 | `register := mux.HandleFunc` / `define := flag.String` were invisible | Fixed: registrars used as values are declarations | same test |
| 10 | P1 | `readonly_state`/`operational_action` accepted an env setting: an unsigned way around the gated classes | Fixed: both classes are route-only. This forced one real reclassification: the agent's passphrase env read is now a `secret` capability | `TestASTRA1_StatusAndActionClassesAreRouteOnly` |

After the fixes:
- the real tree is still sound: 1,053 declarations at the time, 94 capabilities, 10 debt
  entries
- all 40 static controls give the same result
- all 10 behavioral controls are caught
- `go test -race ./...` passes in the prototype module

**What round 1 says about the design.** Three of the four P1s were *evidence
the PR author could omit*: an annotation, a binding row, a declaration kind.
The durable rule is that **every requirement must be checked against something
the gate extracts itself, never against something the PR supplies.** Where that
is impossible statically, the requirement needs a generic behavioral check that
does not depend on per-capability declarations (the crawler). A second round is
requested on the follow-up commit.

### Round 2 (on `4644621`)

ASTRA attacked the round-1 fixes and found 7 more bypasses. Each was verified:
all 5 new regression tests **fail on `4644621` and pass after the fix**.

| # | Sev | Bypass of a round-1 fix | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | Delete a secret's binding row: the crawler has no sentinel for it, and `checkBindings` only required rows for managed classes | Fixed: every `secret` capability needs a binding row unless `tests.redacted` is recorded debt | `TestASTRA2_EverySecretIsSeeded` |
| 2 | P1 | `func init() { bindings = nil }`: the gate read the initialiser, but the runtime table was empty | Fixed: the table must be `func mgmtBindings() []binding { return []binding{...} }`, a single literal return that cannot be reassigned. Variable tables are refused, and both registered harness tests must call it | `TestASTRA2_BindingTableCannotBeReassigned` |
| 3 | P2 | `var skipSurface = func(t){ t.SkipNow() }` reached through `t.Run` | Fixed: package-level function literals are indexed. Execution evidence must reject a skipped **descendant**, not only a skipped parent (§13.8) | `TestASTRA2_ClosureSkipIsFound` |
| 4 | P2 | A response `$ref` through an array segment (`allOf/0`) | Fixed: numeric JSON-pointer segments are resolved; an unresolvable response reference fails closed | `TestASTRA2_RefThroughArraysAndUnresolvedRefs` |
| 5 | P2 | `new window.XMLHttpRequest()` / `new window.EventSource(...)` | Fixed: the constructor is matched by its last name, and a raw-transport constructor used as a value is a bypass row | Codex's shapes plus `globalThis.WebSocket` and `const Ctor = EventSource`: 4 rows. Real frontend: 0 |
| 6 | P2 | `decode := yaml.Unmarshal; decode(b, &cfg)` | Fixed by the closed-world rule below: decoder functions join env readers and registrars | `TestASTRA2_DecoderAliasesAndTypeAliases` |
| 7 | P2 | `type Config = struct{...}` (a `types.Alias`) decoded directly | Fixed: aliases are unwrapped, and a walk that yields no key leaves the site dynamic (fail closed). **This was hiding 10 real keys** in `rewrite[]` and `upstream` | same test; inventory 1,053 → 1,063 |

**Design principles adopted after two rounds.** Round 2 shows that fixing one
syntactic shape at a time does not converge. Two rules close whole classes,
and they become requirements for PR-1:

1. **Closed-world references.** For every *declaration API* (env readers,
   flag definers, route registrars, config decoders, the GUI client and
   transports), enumerate **every** reference in product code from the
   type-checker's `Uses` map:
   - A direct call with constant arguments is resolved.
   - Any other reference is a dynamic declaration that must be claimed: a
     value, an argument, a field, a non-constant argument, or a walk that
     yields nothing.

   An unseen shape then fails the gate instead of passing it.
2. **Runtime-consumed artifacts are immutable by construction.** Anything the
   gate reads statically and the runtime then consumes must be impossible to
   change after the read. Examples are the binding table and the manifest
   copy the harness loads. In Go, that means a function returning a literal,
   not a variable.

Round 2 also confirms the round-1 lesson: two of its findings (#1 and #2) are
again cases where the gate checked something other than what the runtime
uses. A third round is requested on the follow-up commit.

### Round 3 (on `479df45`)

ASTRA attacked the two principles directly and found 3 places where they were
not yet applied. Each new check fails on `479df45` and passes after the fix.

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P2 | `os.ExpandEnv("${CULVERT_NEW_SETTING}")`. The closed-world rule is only as complete as its *list* of declaration APIs, and the list was hand-written | Fixed. `os.ExpandEnv` names are parsed from constant arguments; a non-constant argument is a dynamic site. Passing an env reader to a function **outside** the analysed product packages (`os.Expand(s, os.Getenv)`) is now an alias: discovery never sees inside that function. The standard library's generic accessors are **computed** from std source by the same parameter-forwarding fixed point plus value-use detection, and pinned. A Go upgrade that adds one fails the build | `TestASTRA3_ExpandEnvAndExpandAreDeclarations`, `TestASTRA3_StdEnvAccessorsArePinned` (computes exactly `os.Getenv`, `os.LookupEnv`, `os.ExpandEnv`; non-vacuity asserted) |
| 2 | P1 | `func init() { configSurfaces = append(configSurfaces, ...) }`. Immutability was applied to the binding table but not to the other registries the gate reads | Fixed with a **read-only proof** for every registry discovery reads (`uiRoutes`, `configSurfaces`). Every use must be a read; aliases (`s := reg`, `r := &reg[i]`) and the parameters of product functions it is passed to are tracked under the same rule. A value that shares no memory with the registry (a copied string field) is a read. Anything else counts as a write: assignment, append or copy, a pointer-receiver method, returning it, storing it in a composite, or passing it to a non-product function. The real tree **passes the proof** | `TestASTRA3_RegistryMustBeReadOnly`: 7 write shapes caught, read-only shapes accepted |
| 3 | P2 | Emptying a binding's `Invalid` list made the validation proof vacuous, and with it the direct-path proof | Fixed. Probe vectors are contract: each managed binding needs at least 2 `Valid` and at least 1 `Invalid` literal. Against the base, a value may not be removed and `Direct` may not be switched off without a new amended record. The direct-path proof is keyed to the declared `Direct` property, not to the vectors | `TestASTRA3_ProbeVectorsAreContract` |

**Writing the drift test exposed a gap in the test itself.** Its first version
only looked for qualified references (`os.Getenv`). Inside package `os`,
`ExpandEnv` refers to `Getenv` unqualified, so the test passed while finding
nothing new. The non-vacuity assertion added for exactly this reason caught it.
Every checker test that can pass by finding nothing now asserts that it found
what is known to exist.

**Trend:** 10 → 7 → 3 findings, falling severity, and each round's findings
are narrower than the last. Round 3 found no new *class*: each finding was a
place where the round-2 principles had not been applied yet. A fourth round is
requested to test convergence.

**Two more general rules for PR-1:**
- The declaration-API set is **computed and pinned**, never only
  hand-maintained.
- Any registry, table or manifest the gate reads is either a function
  returning a literal, or passes the read-only proof.

### Round 4 (on `37ba429`)

A convergence check: ASTRA was asked for a new **class**, not another
instance. It found one new class and one instance. Both new tests fail on
`37ba429` and pass after the fix.

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | **New class: inspection-scope laundering.** A reader moved into a checkout-local module behind `replace example.com/knobs => ./knobs` was invisible, because discovery scoped itself by module path, which the PR controls | Fixed. The inspection boundary is the **checkout**, not the module: every reachable package whose source lives in the repository is analysed. Every module from outside it is a `module:` declaration that must be claimed by the new `dependency` class (signed, like the other low-requirement classes). **This was real:** `third_party/saml` is pulled in by exactly such a `replace` and had never been analysed. It registers a route with a non-constant pattern, now a baselined declaration. 26 external modules are now declared | `TestASTRA4_LocalModulesAreAnalysedAndExternalModulesDeclared` |
| 2 | P1 | `for _, r := range uiRoutes { r.Methods[0].Method = "PUT" }`: an iteration copy shares its slice storage | Fixed. Range variables whose type shares memory are tracked aliases. Proof failures are now **declarations** (`proof:<component>:<registry>@<func>`), so existing ones are baselined, new ones fail and fixed ones shrink the debt. **This was real too:** `buildMetadataIndex` copies `uiRoutes` rows into the enforcement index, so the route metadata the gate reads is not provably what is enforced (§13.11) | `TestASTRA4_RangeValueAliasIsTracked` |

**Convergence assessment after four rounds.** Findings went 10 → 7 → 3 → 2,
and severity fell, apart from round 4's two P1s. Rounds 2 to 4 each produced
at most one new class, and each new class was closed by a rule that covers the
whole class, not a pattern:
- PR-supplied evidence → extract the evidence yourself
- syntactic shapes → closed-world references over a computed API set
- mutable tables → immutability or a read-only proof
- scope → the checkout, not the module

Two round-4 fixes turned up real gaps on the actual tree (`third_party/saml`,
`buildMetadataIndex`). That is the strongest argument for running the gate:
the defect class it targets also hides inside the gate's own assumptions.

**Recommendation.** The design is ready for PR-1, with three conditions:
- Make `uiRoutes` provably read-only first (§13.11).
- Keep the ASTRA regression tests as permanent gate tests.
- Run one more adversarial round against the production implementation
  (PR-1), not the prototype.

The prototype cannot show that the class is closed. The trend shows it is
being closed by rules rather than by patterns.

### Round 5 (production, on `9f00bbb`)

The first round against the production implementation (PR-1, #2184). Each
`TestASTRA5_*` regression was written first and failed on `9f00bbb`, then
passed after the fix.

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | The signer list was unauthenticated: PR A adds an agent key to `allowed_signers` unsigned; once merged, PR B's exemption signed by it verifies | Fixed. Any change to the **governance surface** (the signer list, `contracts/standing-policies/**`, `internal/contracts/**`, `cmd/contractcheck/**`, the gate workflow, and the manifest's `owners`/`tools`/`products`) needs an approval by a BASE key over a governance digest (§16.2). The change installing the first key is reported as `SIGNER BOOTSTRAP (trust on first use)` | `TestASTRA5_SignerListChangeNeedsBaseSignature`, `TestASTRA5_SignerBootstrapIsReported` (cmd/contractcheck), `TestASTRA5_GovernanceDigestBindsTheChange` |
| 2 | P1 | An unsigned `amended`/`retired` record excused any weakening: a class downgrade, surface or test removal, probe-vector removal | Fixed. A record excuses a weakening only when its digest (`{record id, reason, head capability or null}`) is approved by a base signer; an unsigned record excuses nothing and the report names the digest to sign. The same rule governs probe vectors | `TestASTRA5_UnsignedRecordExcusesNothing`, `TestASTRA5_UnsignedRecordDoesNotExcuseProbeVectorRemoval` |
| 3 | P2 | `expand := os.ExpandEnv`, `all := os.Environ` (and `syscall.Environ`, `(*exec.Cmd).Environ`) used as values were invisible | Fixed by applying the closed-world rule to every declaration API: a non-call reference to a special env reader is an alias declaration, and no initialiser is followed for an API the fixed point does not model | `TestASTRA5_SpecialEnvReadersAsValuesAreDeclarations` |
| 4 | P2 | Route registration through an interface receiver (`var r reg = mux; r.HandleFunc("/x", h)`) | Fixed both ways: a call or method value of an interface method named `Handle`/`HandleFunc` with a string first parameter is a route declaration (constant pattern, dynamic site or alias); converting a value whose method set holds net/http's registrar methods to such an interface is a `conversion@` route declaration wherever the target type is static (assignment, typed var, argument, explicit conversion, return, composite element, send). Bound: a concrete router type from another library is not recognised by name; its module is a `dependency` declaration | `TestASTRA5_RouteRegistrationThroughAnInterface` |
| 5 | P2 | PR-controlled strings were written verbatim into the fenced job summary, so a newline and a fence forged content | Fixed. Every interpolated value is escaped onto one line (CR, LF, other controls, U+2028/U+2029, bidi overrides and isolates rendered as escapes) and capped at 2,000 runes; `-summary` emits the report inside a fence longer than any backtick run in it, and errors go to the job log only | `TestASTRA5_ReportEscapesUntrustedText`, `TestASTRA5_SummaryModeIsFenced` |

All earlier `TestASTRA1-4_*` regressions are kept. The real tree's inventory
is unchanged by the round-5 discovery rules (1,091 declarations, same ids).

### Round 6 (production, on `5e83c0c`)

All four findings were in the governance layer added by round 5. Each
`TestASTRA6_*` regression failed on `5e83c0c` and passes after the fix.

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | The governance digest bound only head content, so an approval of signer transition K→K+A also authorized K+B→K+A (silently removing B), or reinstated a revoked key | Fixed. The digest binds the resolved base commit and, per changed governed path, the base entry (git mode, blob id or absent) and the head entry (git mode, SHA-256 or deleted), plus before/after projections and owners/tools/products: one transition from one base | `TestASTRA6_ApprovalBindsOneTransitionFromOneBase` (cmd/contractcheck) |
| 2 | P1 | A record's digest did not bind the binding row, so one signed probe-vector removal excused any further removal | Fixed. The record digest binds the full transition the comparisons read: base and head capability, base and head binding rows (path, `Valid`, `Invalid`, `Direct`) | `TestASTRA6_RecordApprovalBindsTheBindingRow` |
| 3 | P1 | The trusted job runs `.github/actions/setup-go-cache` before verifying signatures; it was not governed, so a merged change to it could rewrite the signer list at run time | Fixed as a class: the governance surface is the job's executable closure, derived mechanically from the base and head workflow (local actions recursively, every path a step names, the checker's `go/packages` build closure and its `go.mod`/`go.sum` projection, the TypeScript lockfile entry). A self-test fails if the workflow names a repository path the surface does not cover | `TestASTRA6_LocalActionOfTheTrustedJobIsGoverned` (cmd/contractcheck), `TestASTRA6_GovernanceSurfaceCoversEveryWorkflowReference`, `TestASTRA6_CheckerBuildClosureGovernsOnlyItsModules` |
| 4 | P1 | A governed file replaced by a symlink to an ungoverned file with identical bytes kept its digest; later edits to the target added authority | Fixed. A governed path that is or passes through a symlink, or is not a regular file, is refused outright; the git mode is in the digest; `verify-approvals.sh` refuses a symlinked or non-regular signer list | `TestASTRA6_GovernedSymlinkIsRefused` (cmd/contractcheck), `TestASTRA6_VerifyApprovalsRefusesASymlinkedSignerList` |

The derivation is bounded by what it can read: a step that computes a path at
run time (`$VAR/file`) is not resolved, so workflow paths stay literal (a
comment in the workflow says so) and the self-test checks every literal. The
real tree's surface run is unchanged: sound against `e4e8435` (no base
manifest) and against `HEAD`.

### Round 7 (production, on `cf763a0`)

All three findings were in the checker's **build inputs**, the part of the
governance surface round 6 derived from go.mod/go.sum text. Each `TestASTRA7_*`
regression failed on `cf763a0` and passes after the fix. The class closed:
**govern the effective build, not its textual inputs.**

| # | Sev | Bypass | Disposition | Evidence |
|---|---|---|---|---|
| 1 | P1 | A checker dependency replaced by an in-repository module was left out of the go.mod projection, so staging an unused module in one unsigned PR and activating it through go.mod in another was ungoverned | Fixed. The projection is now the **effective build list**: `./cmd/contractcheck`'s closure loaded with go/packages from the base (materialized from git) and the head under the hardened environment, binding every module's path, version, replacement (module path and version; for a directory inside the checkout, its path and the mode and SHA-256 of every file the build reads there, whose package directories are also governed) and go.sum lines, plus go.mod's `go`, `toolchain` and `godebug`. A go.mod change that leaves it unchanged stays free | `TestASTRA7_InRepoReplacementOfACheckerDependencyIsGoverned` (cmd/contractcheck), reworked `TestASTRA6_CheckerBuildClosureGovernsOnlyItsModules` |
| 2 | P1 | Projected files skipped the regular-file and ancestor-symlink checks, so a symlink to an ungoverned file with identical bytes passed | Fixed. Every governed path, full or projected (go.mod, go.sum, `frontend/package-lock.json`, files read through a directory replacement), is checked before it is read, and projected entries carry the mode | `TestASTRA7_ProjectedPathSymlinkIsRefused` (cmd/contractcheck) |
| 3 | P1 | A PR-added `go.work` substituting a checker dependency was ungoverned, and the trusted `go build` ran without `GOWORK=off`, so after merge it would build the substitute | Fixed both ways. Every go invocation of the trusted job runs with `GOWORK=off`, `GOENV=off`, an explicit `GOFLAGS` (`-mod=readonly`; only the PR-data step uses `-mod=mod`), `CGO_ENABLED=0` and an asserted `GOTOOLCHAIN=local`; the checker's own `go list` calls append the same except the toolchain, which they inherit from that asserted environment. `go.work`, `go.work.sum` and `vendor/` are governed in full. Discovery failure no longer skips the governance rule | `TestASTRA7_GoWorkIsGoverned` (cmd/contractcheck), `TestASTRA7_TrustedGoInvocationsAreHardened` (also asserted by the round-6 boundary self-test) |

### Round 8 (production, on `1e749da`)

No findings. The request aimed ASTRA at the round-7 mechanism:
- gaps in the effective-build projection: build constraints, `//go:embed`, cgo/assembly, `go:linkname`, pruned modules, GODEBUG and toolchain lines;
- disagreement between the base materialization and head loads;
- remaining unhardened go, node or shell invocations in the trusted job;
- fail-open load paths.

The first attempt ended with an internal Codex error and the retry returned no
findings. Across the production rounds, findings went 5 → 4 → 3 → 0.

"No findings" is not proof of completeness. The §13 residuals still hold, as do
the round-7 residuals (the checker's `go list` inherits the asserted
toolchain; out-of-checkout replacements are bound by path; run-time-built paths
are not resolved). Blocking activation still waits on real-product behavioral
verification (§16.3).

## 16. Owner decisions and implementation plan (2026-11-30)

### 16.1 Decisions

| # | Decision | Consequence in this design |
|---|---|---|
| D1 | Classification model accepted | Nine classes (§5.1, including `dependency` from ASTRA r4) |
| D2 | Signed owner authorization for weakening, security exceptions and exposure-boundary changes; no recurring bottleneck for ordinary work | Standing policies, §16.2 |
| D3 | Recovery visibility now; secure write path designed as the target | Workstream W-D3: read-only `policy` block (built on #2116), then the overlay write path |
| D4 | Legitimate recovery decisions are customer-managed; unqualified runtime recovery and safety invariants are not exposed | `reconcile_on_startup`, `resume_interrupted_gate`, `runtime_health_interval`: `customer_managed`. `runtime_recovery`: `customer_managed` for its **qualified values only**; unqualified modes stay off the write surface. `interrupted_settle` and the host trust keys: `bootstrap` (§9) |
| D5 | RC2 is security-relevant; separate workstream; failing test first; prove consistency properties | Workstream W-RC2, §16.5 |

### 16.2 Standing policies (D2): no bottleneck, no self-authorization

**Problem.** A signature on every low-requirement classification would make
the owner a bottleneck for routine work: a new secret env var, a well-known
transitive dependency.

**Mechanism.** A standing policy is a YAML document in
`contracts/standing-policies/`, signed by the owner over its own content
digest. The signature is verified against the **base** allowed-signers file
in every run that uses the policy, like an approval. It pre-authorizes one
narrow, mechanically checkable kind of classification:

```yaml
id: SP-001
issued: 2026-06-01             # see "Standing-policy defaults" below
expires: 2027-05-31            # at most 12 months, then it must be re-signed
authorizes:
  class: secret                 # the only field the policy grants
  claim_template: 'env:proxy:CULVERT_*_TOKEN'
  requires: [doc, tests.redacted]   # evidence the gate extracts itself
```

**Rules the checker enforces:**
1. **Restrictive direction only.** A standing policy may pre-authorize
   `secret` (adds prohibitions) and `dependency` for a module path matching a
   pinned allowlist, when the module is already in the **base** `go.sum`
   (a transitive dependency becoming direct).

   It can **never** pre-authorize any of these; each still needs a per-entry
   signature:
   - `internal_invariant`, `bootstrap` or `break_glass` (they *remove* surface
     requirements)
   - an exemption
   - a class change of an existing capability
   - debt growth
   - any change to owners, tools, signers, standing policies, the checker or
     the workflow
2. **Agents cannot widen authority.** Policies, owners and signers are read
   from the base. A policy added or changed in the same PR authorizes nothing.
   A base policy authorizes only while an owner signature over its own digest
   verifies against the base signers, checked when it is used.
3. **Visible use.** Every use is listed in the job summary with the policy ID,
   and every valid policy's exact scope is listed in every run, so routine
   pre-authorization is auditable, not silent.
4. **Bounded.** Policies expire within 12 months. An expired policy
   authorizes nothing (it is reported as a `NOTE`; see the defaults below).

**Standing-policy defaults (owner-reviewable, W-PR2b).** The mechanism is in
`internal/contracts/surface/standing.go` and `standing_template.go`. The
details below were open in this section. They are engineering defaults,
chosen to fail closed and to add no new authority; the owner may revise any of
them. The W-PR2b security hardening (stale base clock, malformed duplicates,
pattern scope, report-only laundering, rule B) is pinned by
`TestPolicySec_*` (cmd/contractcheck) and `TestStandingPolicySec_*`.

- **Per-entry signature over a policy: intrinsic, verified at use.** Merging
  a policy is not authority. While the gate is report-only
  (`MSC_ENFORCE=false`) nothing blocks a merge, so a policy can reach the base
  without any signature; it must stay powerless after enforcement is switched
  on. So a base policy authorizes only when **all** of these hold in the run
  that uses it:
  - its digest is `StandingPolicyDigest`: the same 32-lowercase-hex digest
    convention as approvals, over the policy file's exact bytes,
    domain-separated by its kind (`standing-policy`). Any byte change voids
    the signature;
  - an OpenSSH signature over that digest, made in the namespace
    `culvert-standing-policy` (never `culvert-mgmt-approval`, so an approval
    signature can never stand in for it, nor the reverse), is filed in the
    base as `contracts/standing-policies/<digest>.sig`;
  - the trusted workflow's step `Verify standing-policy signatures against the
    base signers` runs `verify-approvals.sh` from the base checkout, with the
    base `contracts/approvals/allowed_signers`, over the base checkout's
    `contracts/standing-policies` in that namespace, and the digest is in its
    output. Nothing is read from `./pr`. The output is passed to the checker
    as `-policy-signatures`, which `-enforce` requires (fail closed). The
    signer's allowed-signers line must admit the namespace
    (`namespaces="culvert-mgmt-approval,culvert-standing-policy"`).

  An unsigned or badly signed base policy is invalid: a `NOTE` that prints
  the digest to sign, and it authorizes nothing
  (`TestPolicySec_ReportOnlyLaunderedPolicyHasNoAuthority`,
  `TestPolicySec_ReportOnlyThenEnforcementWithRealSignatures`, and the
  workflow cases `guard off/unsigned policy merges (report only)` then
  `guard on/policy merged unsigned has no authority`).

  `contracts/standing-policies/**` is also governance surface, so adding or
  changing a policy or its signature is a governance change, reported as
  one. The command reads policies only from the base commit's git objects
  and their signatures only from the base checkout, never from the pull
  request. So a policy or signature the pull request adds or edits
  authorizes nothing in that pull request's run
  (`TestPolicy_AddedInTheSamePullRequestAuthorizesNothing`,
  `TestPolicyBypass_*`).

  The policies come from the merge ref's base parent (`HEAD^1`) and the
  signatures from the base branch checkout at the workspace root. Both are
  trusted base content; when the base branch has moved since the merge ref
  was computed, a policy authorizes only if it is in `HEAD^1` **and** its
  signature is still in the current base, so removing a signature takes
  effect at once.
- **Strict documents.** Each policy is one YAML document in a regular `.yaml`
  file with these fields only: `id`, `issued`, `expires`, and `authorizes`
  (`class`, `claim_template`, `requires`, `modules`). Unknown fields are
  rejected (including the retired free-RE2 `claims_match`).

  An exemption, debt or governance grant therefore cannot even be written
  down. Any defect makes the whole policy invalid: it authorizes nothing. A
  policy is never partially applied.
- **Unique ids, read independently of strict decoding.** Two policies with one
  `id` are both invalid. Every id a regular `.yaml`/`.yml` file under the
  directory asserts takes part in duplicate detection, before and
  independently of any other check: the strictly decoded `id` plus, from a
  separate lenient pass over the YAML syntax tree (nothing decoded into Go
  values; tags and anchors stripped; duplicate keys allowed), the top-level
  `id` scalar of **every** document in the file. So a twin with an unknown
  field, a wrong type, a duplicate key or its id in a second document still
  disables the id.

  A file whose asserted id cannot be read (it is not YAML, or a top-level
  `id` key or value is not a plain scalar, or it uses a merge key `<<`)
  makes **every** policy invalid: no id is then provably unique. Each is a
  `NOTE`, so nothing unrelated is blocked; the owner fixes or removes the
  file. A malformed file that asserts another id, or no `id` at all,
  disables nothing else (`TestStandingPolicySec_MalformedTwinStillDisablesItsID`,
  `TestStandingPolicySec_UnreadableIDDisablesEveryPolicy`).
- **Expired or invalid base policy (owner decision).** It authorizes nothing,
  so the gate still fails closed, but it must not block unrelated pull
  requests:
  - The run reports a `NOTE` that names the policy and the reason, for
    example `NOTE standing policy contracts/standing-policies/SP-001.yaml
    (SP-001) authorizes nothing: expired ...`. It is not a `PROBLEM`, so a
    pull request that classifies nothing it would have covered passes.
  - A classification in the same pull request that only that policy would
    have covered still needs a per-entry signature, so it is a `PROBLEM`.
    When the policy's grant can still be read (class plus a well-formed
    `claim_template`, or `modules`), that `PROBLEM` line names the policy and
    why it authorizes nothing, so the cause is obvious.
  - Two base policies with one `id` are both reported as `NOTE`s and both
    authorize nothing.
  - A policy the pull request adds or edits is unchanged: the edit is a
    governance change and is reported as one, and malformed head content is
    a `PROBLEM` as before.

  Tests: `TestPolicy_InvalidPoliciesAuthorizeNothingAndAreReported`,
  `TestPolicy_DuplicateIDsAreInvalid`, and the guard-on workflow case
  `expired base policy, unrelated change`.
- **Classes.** Only `secret` and `dependency`. A policy naming
  `internal_invariant`, `bootstrap`, `break_glass` or any other class is
  invalid. A class change of an existing capability is never covered.

  Moving a claim off the `unclassified` baseline into a *new* capability is a
  new classification, and is covered. Reclassifying an entry in place
  (`b.class` differs from `h.class`) is a class change, and is not.
- **`claim_template`** (`secret` only). Not a pattern language: a free
  regular expression's scope is not decidable from heuristics (any finite
  set of match-all probes is missed by `env:proxy:.{2,}`, `.+_.*`,
  alternations or case folding), so a template's authorized set is decided
  from its text alone. A template is `<kind>:<component>:<name>`:
  - `kind` is a literal from a closed set: `env`, `flag` or `file` (the
    setting kinds a secret can claim);
  - `component` is a literal naming a base product;
  - `name` is literal characters of the kind's key alphabet (`env`:
    `[A-Z0-9_]`; `flag`, `file`: `[A-Za-z0-9_.:-]`) with at most one `*`.
    Without `*` the template authorizes exactly one claim. With it, the `*`
    matches one or more characters of the kind's wildcard alphabet only
    (`env`: `[A-Z0-9_]`; `flag`, `file`: `[A-Za-z0-9_]`, so never `:`, `.`,
    `@` or `/`: it cannot span a path segment or reach a dynamic or alias
    site), and it must be anchored by at least 4 literal characters on
    **each** side. A template names a family within a namespace by its
    trailing word (`CULVERT_*_TOKEN`); a namespace alone (`CULVERT_*`) or a
    word alone (`*_TOKEN`) is refused;
  - matching is exact byte comparison (no case folding), and the template is
    at most 128 bytes.

  Because the set is exactly characterizable, every valid policy is printed
  in every run as `POLICY-SCOPE <id> (<class>, expires <date>): <set>;
  discovered declarations in scope: <claims>`, for example
  `env:proxy:CULVERT_*_TOKEN where * is one or more of [A-Z0-9_]`
  (`TestPolicySec_BroadPatternsAuthorizeNothing`,
  `TestStandingPolicySec_ClaimTemplateScopeIsBounded`, and a differential
  test against the anchored regular expression of the documented set).
- **`requires`.** A closed vocabulary of evidence the gate extracts itself;
  any other term invalidates the policy.
  - `doc`: the capability's `doc` names a file that exists.
  - `tests.redacted` (`secret` only): the `redacted` test is registered, not
    recorded as debt, and resolves to a test that runs.
- **Expiry and clock.**
  - A policy carries `issued` and `expires`, with `expires - issued` at most
    12 months. A policy has expired *on* its `expires` date, the same
    convention as `approval_expires`.
  - A policy is valid only when `issued <= d < expires` holds for **both**
    dates below.
  - **The live clock authorizes.** It is the checker's `-today`, the same
    date exemption expiries and approval windows use. The base-built checker
    defaults it to the runner's wall clock (UTC), and the trusted workflow
    never passes `-today`
    (`TestPolicySec_WorkflowLeavesTheLiveClockToTheRunner`), so no pull
    request data can set it. A policy that has expired *now* authorizes
    nothing, however old the base.
  - **The base commit's committer date can only refuse more.** It is
    author-controlled, and a re-run reuses an old event's merge ref, so it
    never makes a policy valid. A policy issued after the commit that carries
    it, or already expired when that commit was made, is invalid too
    (`TestPolicySec_StaleBaseClock`).
  - **Historical re-verification is deterministic** by passing the original
    run's date as `-today` explicitly: the same base commit then yields the
    same verdict. A plain re-run is a *live* authorization and may differ
    once a policy has expired.
- **`dependency` allowlist.** It is pinned inside the signed policy itself as
  `authorizes: {class: dependency, modules: [exact module paths]}`.
  `claim_template` and patterns are refused.
  - A module is covered only when its discovered version has a content line
    in the base `go.sum` of its product (a transitive dependency becoming
    direct).
  - A module replaced by a directory or another module is never covered,
    because the code that runs is not the module `go.sum` names.
- **Use.** A covered classification needs no capability-digest approval.
  Every use is listed in the report as
  `POLICY <id> authorizes <capability> (<class>): <claims>`.

  It skips its own `approval_expires` **only** when the policy provides an
  effective, enforceable expiration boundary (owner rule B,
  `StandingPolicy.EnforceableExpiry`): the policy's dates were validated
  against this run's live clock, today is before its `expires`, and its span
  is at most 12 months. Otherwise the classification needs its own live
  `approval_expires`, and the `PROBLEM` names the policy
  (`TestStandingPolicySec_ApprovalExpiresSkipNeedsALiveEnforceableExpiry`).
  Through the command every valid policy meets this, because the loader and
  the check share one clock; the condition is the check's own boundary, not
  an assumption about how a policy was loaded.

  A policy authorizes a classification only in the pull request that enters
  it. A merged classification is never re-authorized against the policy,
  because later pull requests compare base to head: once the entry is in the
  base it is no longer entering its class. So a policy's later expiry or
  removal does not invalidate what it authorized while it was valid, and
  revoking a classification it authorized takes its own change. A later pull
  request that grows the entry (adds claims) is checked again as entering,
  against the base policies of that pull request; one that changes its class
  needs a per-entry signature.

No policy file ships with the mechanism, so it grants nothing until the owner
merges one.

**Governance surface and signer bootstrap (ASTRA rounds 5 and 6).**

Principle: **the governance boundary is the trusted job's executable closure,
derived mechanically, and an approval authorizes exactly one transition from
one base.**

- **The surface is derived, not listed** (`governance_surface.go`), from both
  the base and the head copies of `.github/workflows/product-contracts.yml`:
  - the workflow file itself;
  - every local action it uses (`uses: ./...`), recursively, as a whole
    directory (today `.github/actions/setup-go-cache`);
  - every repository path a step names: in `run:` scripts executed from the
    workspace root or prefixed with `$GITHUB_WORKSPACE`, in `with:`/`env:`
    values and in local actions' input defaults (the signer list,
    `verify-approvals.sh`, `frontend/extract.js`, `./cmd/contractcheck`);
  - the checker's **effective build** (round 7): its import closure loaded
    with go/packages from the base and the head under the hardened
    environment. In-repository packages are governed as directories (all
    non-test files directly inside); every module is bound with its path,
    version, replacement (for a directory inside the checkout: the mode and
    SHA-256 of every file the build reads there) and go.sum lines, plus
    go.mod's `go`, `toolchain` and `godebug`;
  - `go.work`, `go.work.sum` and `vendor/` in full;
  - the files the checker and the signature steps read from the base itself:
    the signer list, `contracts/standing-policies/` (policies and their
    signatures) and the inventory-expansion file
    `contracts/management-surface-expansions.yaml` (§16.7);
  - `go.mod` and `go.sum` only through the effective build (a bump of a
    module the checker does not import needs no signature), and
    `frontend/package-lock.json` by projection (the `typescript` entry the job
    installs);
  - and the manifest's `owners`, `tools` and `products`.

  `TestASTRA6_GovernanceSurfaceCoversEveryWorkflowReference` tokenizes every
  string of the real workflow and its local actions with an independent rule
  and fails if one names a repository path the derived surface does not cover,
  so the boundary cannot drift when the workflow is edited.
- **The governance digest binds one transition from one base**: the resolved
  base commit; for every changed governed path (from
  `git diff --name-only --no-renames -z <base>`, the impact command's hardened
  listing), sorted, its base entry (git mode and blob id, or absent) and head
  entry (git mode and SHA-256 of its content, or deleted); for each changed
  projection, the SHA-256 of the base and head projections; and the base and
  head `owners`, `tools` and `products`. An approval of signer transition
  K→K+A therefore does not authorize K+B→K+A, nor the reinstatement of a
  revoked key from another base.
- **Regular files only.** A governed path, full or projected, that is, or
  passes through, a symlink, or is any other non-regular file, is refused
  outright, signed or not, before it is read; the git mode is part of the
  digest. `verify-approvals.sh` refuses a
  non-regular or symlinked signer list.
- **Bootstrap.** While the base signer list is empty nobody can sign. The
  change that installs the first key(s) is reported as `SIGNER BOOTSTRAP
  (trust on first use)` on a dedicated line, never accepted silently: the
  owner installs their key in a pull request they author and merge
  themselves. Every later signer change needs a base-key signature, so key
  rotation is a new key added in a change signed by an old key. Any other
  governance change made while the base list is empty is reported as not
  approvable until the owner's key is installed.
- **Records.** An `amended`/`retired` record excuses a weakening only when a
  base signer approved its digest: the record id and reason plus the exact
  transition the comparison reads for that capability (base and head manifest
  entries, base and head binding rows with path, `Valid`, `Invalid` and
  `Direct`). Unsigned records excuse nothing, and a signature excuses exactly
  the weakening it describes.
- The rule applies once the base has a manifest; the change introducing the
  manifest has nothing to compare. In report-only mode these are `PROBLEM`
  lines; `-enforce` fails on them.

**Escalation matrix (requirement 5).** Everything else stays fully autonomous.

| Change | Gate outcome |
|---|---|
| New capability with full surfaces and tests; new route; new customer setting with its surfaces | Passes, no human |
| Reclassifying out of `unclassified` into a full-requirement class; shrinking debt | Passes, no human |
| A classification inside a standing policy's scope | Passes, listed |
| Exemption; entry into `internal_invariant`/`bootstrap`/`break_glass`, or into `secret` outside a standing policy's scope; weakening (class downgrade, surface/test removal, probe-vector removal); exposure-boundary change; new external dependency outside policy scope; any gate/signer/policy change | Owner signature |

### 16.3 Activation criteria (requirement 1)

Static declaration coverage alone never proves management integrity. The gate
becomes **blocking** only when all of these hold:
- the real-product harness (PR-3) binds at least one real capability per
  managed class
- it proves at least one data-plane convergence path against a real DP apply
- the harness self-test (§16.6) is green

Until then PR-1 runs **report-only**. Its summary states "declaration coverage
only; no behavioral proof" in so many words.

**Activation (W-PR2).** PR-3 met these criteria. The trusted step now always
runs `contractcheck surface -enforce`, and an activation guard decides whether
its verdict fails the job:

- **The guard** is the job-level constant `MSC_ENFORCE` in
  `.github/workflows/product-contracts.yml`. Every Management Surface Contract
  step has `continue-on-error: ${{ env.MSC_ENFORCE != 'true' }}`.
- **It cannot be flipped by a pull request.** `pull_request_target` always runs
  the base copy of the workflow, and the workflow is in the governance surface,
  so editing it is a signed transition. A pull request cannot flip the guard,
  drop `-enforce` or change the checker for its own run.
  `TestGateBypass_EditsTheWorkflow` and `TestGateBypass_EditsTheChecker` pin
  this.
- **It ships `"false"`.** Every summary states the guard state and the verdict
  the blocking gate would reach. The owner sets it to `"true"` once the gate
  has run green in hosted CI.
- **Blocking.** With the guard on, every `PROBLEM` fails the gate. That
  includes:
  - a new customer-managed capability without its surfaces;
  - an internal, secret or break-glass control on an API or GUI surface;
  - a removed binding row or probe value;
  - any weakening without an owner-approved record;
  - a new unclassified declaration;
  - a governance change without a base-key signature.

  Everything in the "Passes, no human" rows of the §16.2 matrix still passes
  without a human. `cmd/contractcheck/gate_rules_test.go` holds a negative and
  a positive fixture per rule.
- **Fail closed on inputs.** With `-enforce`, the checker refuses to run
  without `-base`, `-frontend`, `-approvals` or `-openapi`. It reports each of
  these as a `PROBLEM`, not a `NOTE`:
  - a base with no manifest;
  - a missing binding table, frontend extract or OpenAPI spec;
  - an empty frontend extract.

  With the guard on, a failure of any step that produces an input fails the
  job.
- **Binding table.** The checker reads it at the fixed path
  `surface.BindingsPath` (`mgmt_surface_bindings_test.go`), from the base
  build. The workflow does not name it: a path literal in the workflow would
  become part of the governed closure (§16.2), so every binding-row change
  would need a signature. Renaming, moving or stubbing the table fails the
  gate (`TestGateBypass_RenamesOrMovesTheBindingTable`).
- **The behavioral harness (MGT-001)** runs in the untrusted `pull_request`
  lane, in the root package of the Fast PR Gate's sharded race job. It is
  never run by the trusted job. The secret crawler (§13.9) runs there too, and
  the same race engine's verdict job refuses a skip of any registered test or
  subtest (`contractcheck skips`, §13.8).
- **Local reproduction.** `TestGateWorkflowE2E` (opt-in with
  `CULVERT_MSC_WORKFLOW_E2E=1`) runs the workflow's own `run:` steps verbatim
  against synthetic merge trees, with the guard off and on.
- **Standing policies** (§16.2) are implemented in W-PR2b with the
  owner-reviewable defaults recorded there. No policy file is shipped, so
  until the owner merges one, every low-requirement classification needs a
  per-entry signature. That is stricter, not weaker. A policy's authority is
  its own owner signature, verified in every run that uses it, so a policy
  merged while the guard is off gains nothing when it is switched on.

### 16.4 Trusted analyzer environment (requirement 2)

The trusted `pull_request_target` job:
- **Toolchain:** builds the checker and loads PR sources with the toolchain
  pinned by the **base** `go.mod`, with `GOTOOLCHAIN=local`. A PR `go.mod`
  `toolchain` or `go` line cannot select or download a toolchain; a newer `go`
  line makes loading fail closed.
- **Go environment:**
  - `GOWORK=off`, so a PR `go.work` cannot redirect resolution
  - `GOENV=off`
  - `GOFLAGS=-mod=mod`
  - `CGO_ENABLED=0`, so no C toolchain runs on PR sources
  - `GOPROXY=https://proxy.golang.org` and `GOSUMDB=sum.golang.org`, so module
    downloads are checksum-verified data
  - `GOPRIVATE`, `GONOSUMDB` and `GOINSECURE` empty
- **Never executed:** `go generate`, `go test`, `go run`, npm scripts or any
  PR-supplied binary. TypeScript comes from the base lockfile, installed with
  scripts disabled, outside the PR tree.
- **Permissions:** `contents: read`, `persist-credentials: false`, no secrets.
- **Trusted build: govern the effective build, not its textual inputs.**
  Every go invocation of the job (the checker build, the module-cache lookup,
  the surface run) sets `GOWORK=off`, `GOENV=off`, `CGO_ENABLED=0` and an
  explicit `GOFLAGS` (`-mod=readonly`, except `-mod=mod` for the step that
  loads `./pr` as data) and asserts `GOTOOLCHAIN=local`;
  `TestASTRA7_TrustedGoInvocationsAreHardened` fails if one does not. The
  governance digest binds the checker's effective build list (§16.2), so any
  route to a different dependency (a require or replace edit, an in-repository
  replacement, a go.sum change, a workspace) is a governed transition.
- **Governed closure:** everything this job executes or reads from the base
  (the workflow, its local actions, the scripts and files its steps name, the
  checker's build closure and its build inputs in `go.mod`/`go.sum`, the
  TypeScript lockfile entry) is the governance surface of §16.2, derived
  mechanically from the workflow; a change to it needs a base-key signature
  over that exact transition.

**Residual.** Module downloads are network I/O on the trusted runner, but they
are not code execution. Isolating them further, for example in a separate job
with a base-populated module cache and no network for the analysis, is a PR-2
hardening option.

### 16.5 RC2 remediation workstream (D5)

Separate branch and PR, sequenced so the proof comes first:
1. A **failing test per suspected handler** (§3 RC2 list). A suspicion that does
   not reproduce is reported as such and kept as a regression guard.
2. Property tests:
   - durable consistency: persisted = enforced = published, including after a
     CP restart
   - publication failure: refusal is deterministic and surfaced, never a
     silent split
   - crash recovery: a crash between local apply and publish converges on
     restart
   - concurrency: concurrent writes publish the last persisted state
   - ordering: monotonic versions, and a DP never applies an older snapshot
     over a newer one
   - fleet convergence: a real DP apply path
3. Then the remediation at the handler/mutation layer on the existing publish
   entry point. It does **not** touch the publication gate of #2146
   (ADR-0064), so the two compose. The invariant is registered as an enforced
   product contract.

### 16.6 Behavioral evidence protection (requirement 4)

| Threat | Protection |
|---|---|
| Vacuous test (no assertion, empty probes) | Probe-vector minimums and base comparison (ASTRA r3). Each harness phase counts its assertions, and a capability with zero executed assertions fails. Non-vacuity assertions in every checker test that can pass by finding nothing |
| Incorrect effective-state accessor | `Effective` must be a **reference to a function owned by the data-path package** (static check: the accessor's body may only call functions from the owner listed in the manifest's `owner_accessor`). For cluster-synced capabilities, the harness also reads the value back from the **published snapshot and a DP apply**, not only the CP |
| Removed assertions or modified harness | The harness files are product-contract code paths. Their AST fingerprint (assertion call sites per phase) is compared with the base, and removing an assertion needs an amended record. Mutation self-test (next row) |
| Harness proves nothing at all | **Harness self-test:** for each bound capability, a fault-injection seam (build-tagged test hook in the handler's commit path) drops the apply, the persist, the audit or the publish in turn. The harness must fail for each fault. Run in the race lane |
| Data-path effect | Where a capability changes traffic handling (default action, blocklist, IP filter), the binding includes a data-path probe: a request through the real proxy handler before and after |

**Implemented (2026-12-12): the accessor check and the fingerprint base comparison.** The table above is the plan as decided and is unchanged. This note records what was built. The cluster-synced read-back (snapshot publish and data-plane apply) was already built as the harness's `converges` phase. It is unchanged here and is now covered by the fingerprint.

- *Accessor check* (`internal/contracts/surface/harness_accessor.go`, `harness_taint.go`). Every managed capability with a binding row must declare `owner_accessor` in the manifest. This is a list of package-level variables of the product root whose type or initialiser comes from a module-internal package; `dpi_patterns: [dpiScanner]`, `default_proxy_endpoint: [pacArtifactCache, pacStore]`. The row's engine must have the shape `Engine: ctor()`, where `ctor` has no parameters and returns a `mgmtEngine{...}` literal. Its `Effective`, `State` and `Fingerprint` must be function literals, top-level harness functions, or owner method values. Inside them, a non-local identifier may only be:
  - a declared owner;
  - a constant or a builtin;
  - a pure standard-library function. `bytes`, `cmp`, `errors`, `fmt` (except its scan and write functions), `path`, `strconv`, `strings` and `unicode` are allowed whole. `maps`, `slices` and `sort` are allowed per function, because some of their functions mutate an argument in place (`maps.DeleteFunc`, `slices.Delete`, …). An unlisted function, including one a later Go release adds, is refused, and the in-place mutators count as writes to their first argument everywhere in the harness (hosted review on #2326);
  - a pure harness helper, which may not read an owner.

  Each returned value must be owner-derived; only a zero value is excepted. Any other shape is refused, so the check fails closed.

  The check proves that the accessors read the declared owner and nothing else. It cannot prove:
  - that the declared owner is the one the data path enforces with. Changing `owner_accessor` once it is in the base is a manifest weakening (`base.go`) that needs an owner-approved record, and the self-test's drop-apply fault covers the rest;
  - that an owner method is a pure read;
  - anything done through reflection, `unsafe`, interfaces or method values held in variables;
  - a new row's first `owner_accessor`. Declaring one is not signed, but it must still name an existing internal-typed product variable.

- *Fingerprint* (`harness_fingerprint.go`, `harness_spec.go`, `harness_trace.go`, `harness_effect.go`, `harness_compare.go`, `harness_rules.go`, `harness_keyer.go`, `harness_norm.go`). Hardened the same day against an adversarial review that found eight bypasses and one false positive; each is a permanent regression in `internal/contracts/surface/evidence_bypass_test.go`. The roots are only the tests `contracts/registry.yaml` registers for MGT-001, each in its registered file (a hollowed-out registered test is compared like any other function); the base side is reached from the union of both registries' roots. From the roots, every reachable harness function is fingerprinted twice:
  - *Atoms*, as before: each assertion-record call site with its phase, its checked arguments, every definition of its locals (followed up to three levels) and every earlier statement that can leave the block without failing, found recursively (a `return` in a `switch`, `select`, loop or nested block; a `t.Skip*`, `runtime.Goexit`, `os.Exit` or `recover` anywhere in the statement); each testing failure; each evidence call; phase-naming literals; binding-row scalars and true engine flags. Every base atom must remain, as many times as in the base.
  - *A statement trace*: every statement of every reachable function, each engine constructor's included, normalised (locals renamed consistently, constants by value, message text dropped). Phases are found through parameters as well as constants: a function that takes the phase as a parameter is traced once per phase it is called with.

  The head must keep every base statement, in order and with a consistent renaming of locals. An added statement is classified by its effects (`harness_effect.go`):
  - *Free*: an inert statement (it reads, asserts, logs, fails, or writes only locals the base does not use); a phase-list element; an engine-constructor field; a new case constant; and a statement with effects at the tail of the record producer (`runMgmtHarness`, after its last base statement, outside any loop or function literal, writing no base local). Every base check of the run has recorded by then, and the absolute rules below stop it rewriting the record or the binding. A new phase is added this way.
  - *Refused*: an exit; a write to a base local; a statement with effects anywhere else, because base evidence runs after it and could observe what it did (the review's fault-conditional fixup); a new method of the assertion record; a phased call switched to another phase.

  Churn that needs a record: editing, removing, reordering or re-guarding a statement of a reachable function; renaming a reachable function; inlining or extracting a helper; an added statement with effects outside the producer's tail; a new record method. Free: comments, formatting, assertion and log message text, consistent local renames, added inert statements, new phases (a constant, phase-list elements, fault-table cases, a phased function called for the new phase at the producer's tail), new engine fields, functions reached only from free statements, and a new registered test. The stacked restarts-phase change (#2306) was replayed against this rule as a widening and needs no record.

  A refused change needs a new MGT-001 record (`amended` or `retired`) in `contracts/registry.yaml`, detected with the `impact` gate's `contracts.NewRecords`, and an owner signature over `HarnessRecordDigest`, which covers the record and the base and head fingerprints (atoms and traces). §16.2/D2 requires an owner signature for every weakening, and an unsigned registry record is authored by the same pull request. No signer exists yet (`allowed_signers` is empty), so today such a change cannot be excused, and while `MSC_ENFORCE` is false nothing here blocks a merge.

  Absolute rules, at head regardless of the base:
  - exactly one `requireSound`, each assertion-helper name declared once, `TestManagementSurfaceConformance` calls `requireSound`, at least one phased site;
  - nothing reachable calls `t.Skip*`, `runtime.Goexit`, `os.Exit` or `recover`;
  - a registered test that ranges over the binding table leaves no statement early, at any depth, except the secret-row skip or right after a testing failure;
  - only the record's methods and constructor write its fields; nothing writes a field of a binding row or its engine, or assigns through a dereferenced pointer;
  - no harness file has a build constraint or a GOOS/GOARCH file-name element, or imports `reflect` or `unsafe`;
  - a row's `Secret` flag is the literal `true` exactly when the manifest classes the capability `secret` (the conformance test skips secret rows).

  The fingerprint cannot see:
  - product code, and a harness method that shares its name with a product method (methods are matched by name);
  - the effect of a free tail statement on a LATER row's run (the session isolates each run);
  - semantics through reflection, `unsafe` or goroutines, which no syntactic rule follows;
  - files outside the glob. An assertion moved there has left the fingerprint, so it is reported.

  The behavioural self-test and the race lane's skip refusal remain the backstop.

- *Reader rule* (`harness_reader.go`). `Reload`, `ReloadState` and `Audited` decide the persists and audit phases, so they are held to the accessor rule's read and write rules, with no owner: a reload sees only the fresh owner it builds from a module-internal package, and `Audited` only its entry and probe. A harness variable (a fault-aware reader) or the live owner is refused. The accessor rule also refuses the review's taint bypasses (a function-literal call, `&local`, element and pointer writes, `defer`, writing standard-library calls, and a helper whose result ignores its argument), and an `owner_accessor` declared only in a build-constrained product file or also declared by the harness.

- *Rollout.* Both checks run where `-bindings` resolves (always when enforcing). The base checker parses the manifest with unknown fields refused, so while `MSC_ENFORCE` is false the base build of this change reports the head manifest's new `owner_accessor` key as a parse problem. Once merged, the field is known. A capability or engine field added later can join `accessorFields`. A phase or engine flag added later is picked up generically. The CI race lane's `contractcheck skips` still reads only manifest-registered tests; running it with `-registry` as well (review finding 3) is a workflow change left for a separate pull request.

### 16.7 Coverage roadmap and explicitly bounded channels (requirement 3)

| Channel | Status | Plan / bound |
|---|---|---|
| Go env, flags, YAML/TOML, routes, registries, modules | Prototype → PR-1 | Bounded: reflection, `any`-typed decode targets (reported as dynamic sites), cgo |
| Build variants | Discovery implemented (`internal/contracts/surface/variants.go`, `variants_evidence.go`): every product is loaded once per shipped variant (`releaseVariants`: proxy linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64; maint linux/amd64, linux/arm64; default tags) and the union is claimed | Each declaration carries the variants that declare it, and the report lists those the first variant (linux/amd64) does not declare. The registry is a checker constant; every run checks it against the release builds in the tree (the release matrix legs that build through `.github/actions/build-release-binaries`, `docker/build-push-action` platforms in every workflow, and the `go build` lines of that action, the root `Dockerfile` and `scripts/install.sh`): a shipped platform or `-tags` set the registry does not load, `GOFLAGS` in a release build, a `GOFLAGS`/`GOOS`/`GOARCH`/`CGO_ENABLED`/`GOEXPERIMENT` the release action inherits from the workflow, job or step `env:`, any `$GITHUB_ENV` write in a release job (or a local action it uses), an expression it cannot read, or a missing release build is a discovery issue. Deployment artifacts (Compose, Dockerfiles, systemd units) run the Linux build, so their flags resolve only against flags every loaded Linux variant defines and their env vars against reads some Linux variant has; the union still drives classification. A tag counts as shipped only if a release build passes it, so test-only tags (`benchgate`, `uie2e`, `lifecycle_conformance`, ...) are in no product; every load passes an explicit `-tags`. A variant `go list` cannot load fails discovery (never a linux/amd64 fallback); a load or type error is an issue in every package under the first variant, as before, and in the product's own packages under the others (a Linux-only tool outside the product need not build for windows). Host builds (Compose `build:` and the installer's culvert-maint fallback, any Linux architecture, the installer with cgo on) are covered by a check that every Linux `GOARCH`, cgo on and off, selects exactly the in-checkout files a loaded Linux variant selects; an analysed file importing `"C"` is an issue. Bounded: platforms and tags are checked separately; builds outside those files (the developer `Makefile`, test images) are not release builds; a host architecture is covered by file selection, not loaded, so a key computed from an architecture-dependent constant of the standard library on such a host is not seen |
| JSON configuration (AdminSettings, persisted stores) | Discovery implemented (`internal/contracts/surface/discover_jsonstore.go`) | Every `encoding/json` (`Unmarshal`, `Decoder.Decode`) and `protojson.Unmarshal` site in an analysed package, and every static call of a function that forwards its target through an interface parameter, is classified by tracing its source backwards (assignments, parameters through every static caller, analysed functions' returns, struct fields through every write and every decode that fills them, a fixed standard-library table): **persisted** when any origin is a file read, an archive member or a badger/etcd value; **not persisted** with a reason when every origin is an API request body, an outbound HTTP response, subprocess output, an embedded or constant document, an in-process `json.Marshal` round trip, a wire/protobuf message, stdin, an environment variable, a custom `UnmarshalJSON` input, or a parameter of a function nothing in the product calls (`no_caller_in_product`); otherwise **unresolved**, which is a discovery issue. Function values are followed through the variables and parameters they are stored in, passed on or copied to (at most 6 hops), and interface calls into analysed implementations. Every write is followed (`discover_jsonstore_flow.go`): a parameter's own assignments as well as its callers' values; every assignment to a package variable or field, including tuple results, range assignments, decodes and fills through its address or a method; later writes to a local struct's fields (and every write to them once its address or a map/pointer part escapes); `copy` and `Read(p)`. A local slice copied to another name is followed through every name (fills, `copy`, `io.ReadFull`, index writes, reslices) (`discover_jsonstore_alias.go`); a slice stored into a struct field carries every fill, element write and callee write through that field (`discover_jsonstore_fieldfill.go`); a slice, map, pointer or address passed to an analysed function or literal (directly, through every function value a variable, field or parameter holds, or as an interface method of the analysed packages) is written as each analysed body writes the parameter (no analysed implementation: unresolved); a standard fill (`copy`, `Read`/`ReadAt`, `io.ReadFull`/`ReadAtLeast`/`Copy`, `hex.Decode`, base64/base32 `Decode`, `json.Indent`/`Compact`) gives its destination its source's origin; a listed read-only standard function (`jsonReadOnly` in `discover_jsonstore_args.go`) or a JSON function writes nothing; any other call that receives it is unresolved (`discover_jsonstore_args.go`). A local whose address is stored anywhere but a call argument, a local map copied to another name, a slice stored into a map or slice element, and a field's address passed to an external function other than the modelled decoders and readers, are unresolved. A persisted site's keys become `file:<component>:json:<store>:<path>` declarations, the store being the symbolically resolved path (`{dataDir}/admin_settings.json`) or `dynamic@<function>`; a schema-less target is `json:<store>:dynamic@<function>`. A field of a struct a `configSurfaces` row binds is governed by that row's `surface:` declaration; every other key is claimed or listed as an inventory expansion. A leaf key whose name carries secret material (not a reference such as `token_endpoint` or `keyId`), and every key under a `Sensitive` row, is marked secret: only a `secret` capability may claim it. The channel runs in every build variant's load: a site every variant classifies alike is counted once, a key read in several variants is secret if any marks it and governed only if every variant binds it to the same row, and an unread binding of any variant is listed. The report prints the counts, stores and the `configSurfaces` bindings no persisted decode reads. Bounded: other JSON decoders, keys below a type with its own `UnmarshalJSON`/`UnmarshalText` (one leaf), JSON carried inside another format, reflection-only callers |
| Installers (`scripts/install.sh`, agent `install.sh`) | Discovery implemented (`internal/contracts/surface/discover_installer.go`, `installer_shell.go`, `installer_invoke.go`; parser `mvdan.cc/sh/v3`, linked only into `contractcheck`, not into any product binary). Targets by rule: every `install*.sh` at the root and under `scripts/`, `packaging/` and `deploy/` (today `scripts/install.sh` → `proxy`, `packaging/culvert-maint/install.sh` → `maint`). `scripts/install-runner.sh` matches the rule but installs a GitHub Actions CI runner, not a product: it is excluded in `installerExclusions` with that reason, and the exclusion is re-verified every run (it must parse and name no product binary, product image or `CULVERT_*` variable) | `installer:<component>:env:<NAME>` for an environment knob the installer reads that no product reads: every `CULVERT_*` name it reads, any name it defaults from the environment (`X="${X:-…}"`, `: "${X:=…}"`), and any name it reads but never sets other than the shell's and host's own (`standardEnv`, and `/etc/os-release` fields when sourced); a non-`CULVERT_*` name the script sets without that idiom is internal (bound: a read before its first assignment on some path is not detected for it). `prompt:<VAR>` for an interactive `read`; `writes_env:<NAME>` for a variable written into the stack's `.env` through `env_put` (`installerEnvWriters`); `passes_env:<NAME>` for a variable set on a product start that the product does not read. A variable a product reads adds the installer position to `env:<component>:<NAME>` instead. Product starts (a product binary, also behind `sudo`/`env`/`timeout`/…; `docker run` of a product image; `docker (compose) exec` of a product binary; an array built as a product argv; a variable-named command before a product subcommand, i.e. a `flag.NewFlagSet` name) resolve each flag to the product's (or subcommand's) claimed flag, as declared by every `linux` build variant of the product (the installers refuse any other OS; the deployment channel's host view, `installerView`); a run of another installer target must pass only variables it reads. Arrays are followed in bash scope (an array a function declares `local`, `declare` or `typeset` is that function's; any other assignment, inside a function or not, is the global one) and every value an array can hold is checked: `NAME=(…)` adds a value (an earlier one may survive a branch), `NAME+=(…)` extends every value, and a rebuild `NAME=(prefix… "${NAME[@]}" suffix…)` keeps its suffix as product arguments and, for an array run as a command, accepts only a prefix `unwrapCommand` models (`timeout 120`, `sudo`, `env X=1` …). Issues (fail closed): a script that does not parse or has no sh/bash/dash interpreter line, a symlinked target, `eval`, a `source` of anything but `/etc/os-release`, `${!prefix*}`, a nameref, a computed name given to `read`/`getopts`/`printf -v`/`mapfile`/`declare`, a computed `sh -c` script, an indirect `${!v}` or env-writer name not traceable to literal call-site arguments, an undefined flag, a computed word at a flag position, an unmodelled `docker run` option or a computed image, an array rebuilt with an unmodelled prefix, from part of its own value, from its own value more than once or before it is assigned, an array also assigned by an element assignment, `read -a` or `mapfile`, an array one function declares local and another uses or assigns without `local` (bash scopes dynamically), and an array expansion past `maxArrayValues` argument lists. Bounded: other scripts are not read; files generated by heredoc, `sed` or `cp` are not read (the unit the agent installer copies is a deploy-channel artifact); a command named by a variable that is neither a product argv array nor followed by a product subcommand is not analysed as a product start |
| Compose, systemd, Dockerfiles | Discovery implemented (`internal/contracts/surface/discover_deploy.go`): root Compose files and Dockerfiles, and Compose files, Dockerfiles and `.service`/`.socket` units under `packaging/` and `deploy/`; plus any Dockerfile (or Containerfile) a scanned Compose service builds, wherever it is | Each `command:`/`entrypoint:`/`CMD`/`ExecStart` flag and `environment:`/`ENV`/`Environment=` variable resolves to the product declaration it sets (artifact position added as evidence; a `CMD` flag must be a claimed flag). For a Dockerfile: the final stage, and every stage a Compose `build:` service runs (its `build.target`, or the final stage), each with its `FROM` chain in the file; a chain that starts `FROM` a product image or a build-argument image is refused. Flags are read as Go's `flag` package reads them: a boolean flag (`Bool`, `BoolVar`, `BoolFunc`, a `Var` whose value has `IsBoolFlag`) never takes the next token, any other flag always does, and parsing stops at an undefined flag. Also resolved: Compose and Dockerfile health probes (a probe that starts a product is resolved; a probe script, or any other command, that names a product binary is refused), every unit `Exec*=` line including `env NAME=VALUE <product>`, and a `.socket` unit's `Exec*=` lines. A flag the product does not define, or an artifact outside the modelled subset, is a discovery issue. An env var or env file no declaration covers is a new `deploy:` declaration, which the owner classifies or (for an env var) lists as an inventory expansion (below). Refused: an unknown Dockerfile instruction, `SHELL`, `ONBUILD`, Compose `post_start`/`pre_stop`, an override file's `entrypoint` over a base service's `command`, an entrypoint-script variable that can still hold its environment value where it reaches the product's argv, `$'…'`/`$"…"` quoting, any symlink or unreadable directory under `packaging/` or `deploy/`, and drop-in directories. Bounded (not issues, documented limits): Compose files outside the scanned roots (for example `examples/`) are not read; an image-only Compose service is a product only if its image is in `productImages` or its repository name contains `culvert`; a `.timer`/`.path` unit carries no command line and a loose unit fragment that is not in a drop-in directory is not read; an environment variable used as a flag value is read as one word; Compose interpolation variables are not analysed (installer scripts are the installer channel's). The channel is "anything it reads and cannot read with certainty is an issue", not "anything it cannot read is an issue": the bounds above are outside what it reads |
| Legacy GUI (`static/index.html`) | Discovery implemented (`internal/contracts/surface/frontend/legacy.js`, appended to the frontend extract; checked by `legacy.go`) | The base extractor parses the head's page (the base-pinned TypeScript in JavaScript mode, `noResolve`, one virtual file per inline script with exact HTML line mapping; the rows are bound to the page by its SHA-256). Every call through the page's helpers (`api`, `apiFetch`) or a wrapper inferred over them yields method, path and literal top-level body keys; a computed path is a `DYNAMIC` row (reported, matched by site, never guessed), and so is a template whose literal head names no route (`'/api/' + name`). Every raw `fetch`/`XMLHttpRequest`/`EventSource`/`WebSocket`/`sendBeacon` outside the helpers is a bypass row; navigation to `/api/` (links, `window.open`, `location`) is a GET row; `data-capability` attributes (and literal `setAttribute`/`dataset` writes) are bindings. A call to an unregistered route, a body key the handler does not decode (route body discovery, `discover_routebody.go`; a handler that decodes into `any`, a form or a custom `UnmarshalJSON` is not compared; the body is read in every build variant, and a body that differs between variants is a discovery issue) and each function with a raw transport are findings, fixed or listed as `legacy-gui:` inventory expansions, never classified. Refused (a legacy issue, the checker fails): an unparseable script, an unknown script type or external script, `<!--<script` in a script, a missing, symlinked, non-regular or empty page, a helper not declared exactly once, and obfuscation that hides a call (a helper or `fetch` used as a value, aliased or reached by bracket access on a global, `eval`/`Function`/string timers, dynamic `import`, `document.write`, script elements built at run time). Bounded: inline `on*` handlers and `javascript:` URLs are parsed, other HTML injection is not followed; values that flow through the DOM or storage are `DYNAMIC` |
| React GUI | Prototype → PR-1 | Done in prototype |
| External module internals | Declared, not analysed (§13.10) | Optional read-only analysis of module-cache sources |

Any channel not listed is **unsupported**. The report states the supported
channel list on every run, so silence cannot be read as coverage
(`internal/contracts/surface/channels.go`, `channelRegistry`, one entry per
channel): every report prints one `channel:` line per registry entry with
its bound, `NOT COVERED` for a known surface no channel reads yet (Go discovery for
every shipped build variant, `CGO_ENABLED=0` and the release tag sets; JSON
stores through their decode sites (`encoding/json` and `protojson` only); the
legacy GUI through the legacy extract;
external module internals not analysed; the deployment and installer scopes), a `channel coverage:` line per
installer target read or excluded in that run with its counts, and the closing
line that any other channel is unsupported. There is no JSON report.

**Inventory expansions** (`contracts/management-surface-expansions.yaml`,
`internal/contracts/surface/expansions.go`). A new channel can find
declarations nobody has classified. Claiming them in the manifest would grow
the debt or the unclassified baseline, which only shrink; leaving them out
fails the channel's first pull request. An inventory expansion is the third
state: a declaration the inventory now sees and the owner has not classified.
It is listed in its own file, which the base checker of the introducing pull
request does not read, and the report prints it as `inventory expansion (not
debt)`, never in the debt or baseline totals. The rules:

1. The file is on the governance surface (§16.2): every change needs an owner approval
   bound to the governance digest and signed by a base key.
2. Only kinds in the checker's `expansionKinds` (today `deploy`,
   `legacy-gui`, `installer`, and `json_store` for the JSON store channel's
   `file:…:json:` keys), and only declarations or findings discovery
   reports; an entry for anything else is a stale claim. A key a
   `configSurfaces` row governs cannot also be listed.
3. Each entry has an owner from the base manifest, a reason and an expiry
   inside the 180-day horizon, checked against the trusted live clock (the
   `-today` default, as for exemptions); an expired entry is a problem.
4. Shrink-only and permanent: a changed entry is a problem even when
   signed, and so is an added one unless rule 5 allows it, and so is
   deleting the file (it may shrink to `expansions: []` and stays).
   Deleting it in one signed pull request and re-creating it in the next
   would otherwise reopen it.
5. Added only with its channel: an entry the base does not list (to a file
   the base lacks, or to the base's file) is accepted only while the base
   revision does not yet have that kind's discovery channel
   (`expansionChannels`: for `deploy`,
   `internal/contracts/surface/discover_deploy.go`; for `legacy-gui`,
   `internal/contracts/surface/frontend/legacy.js`; for `installer`,
   `internal/contracts/surface/discover_installer.go`; for `json_store`,
   `internal/contracts/surface/discover_jsonstore.go`). So only the pull
   request that adds a channel can record its first findings, in a new or
   the existing file, and a later channel can record its own in the
   existing file; a declaration that appears later is classified in the
   manifest, and a legacy GUI finding that appears later is fixed. With the
   base's file present and its channels unknown, nothing is added. A test
   keeps every `expansionChannels` path present in the tree, so "the base
   lacks it" can only mean the channel is new. The base checker of that
   pull request predates the kind and reports its entries (report-only
   while `MSC_ENFORCE` is false); landing the checker change first avoids
   that.
6. A declaration a capability or an exemption claims cannot also be listed.
7. An `env_file` declaration is never an expansion: it names a file whose
   contents the checker cannot see.

An expansion covers its declaration ID wherever discovery finds it. A
`deploy:<component>:env:<NAME>` entry therefore also covers every later
artifact that sets the same variable for the same component (a new Compose
service setting `TZ` is absorbed by the `TZ` entry, with its position added
as evidence). It does not cover a different variable or component.

The first entry is `deploy:proxy:env:TZ` (`TZ=UTC` in both Compose files).
The legacy GUI channel added 22 `legacy-gui:` entries: the CDR Audit tab's
`GET /api/requests`, which no route serves (RC4; the tab swallows the 404),
and 21 functions that call a raw transport outside the helpers (downloads,
uploads, the event stream, the MCP panels' own JSON helpers). Each is a
finding to fix; the entry only records it as seen, with an expiry.

The installer channel records 30 entries: 25 environment knobs (15 of
`scripts/install.sh`, 10 of `packaging/culvert-maint/install.sh`, among them
the RC6 trust overrides such as `CULVERT_MAINT_SKIP_VERIFY`,
`CULVERT_MAINT_CERT_IDENTITY`, `CULVERT_MAINT_RELEASE_BASE` and
`CULVERT_BOOTSTRAP_SKIP_VERIFY`), the three passphrase prompts, and two
`.env` writes no product reads. Pending the owner's signature with the rest of
the governed change. Until a base checker includes the installer channel, the
base checker of the introducing pull request reports these entries as an
unknown kind added to an existing file (report-only).
Open owner question: whether a `bootstrap` or `break_glass` capability may
claim `deploy:` declarations (`classes.go` is unchanged; neither class lists
the kind today).

### 16.8 Coordination (requirement 6)

- **#2116** (interrupted operations on the Support panel) is the base of W-D3.
  The policy block extends the same relay (`agentStatusDoc`) and card; no
  second status path.
- **#2146 / ADR-0064** (publication safety gate) owns publication authority.
  W-RC2 changes only the handler layer and uses the existing publish entry
  point.
- **The ADR-0062 Recovery GAP workstream** owns agent recovery semantics.
  W-D3 reads the resolved config; it never re-derives defaults or adds
  recovery behavior.

There is one management architecture: settings flow through the admin API,
the existing persistence, and versioning and publication. The agent overlay
(W-D3 milestone 2) is reached only through a typed admin API endpoint, never
directly.

### 16.9 Workstreams and order

| ID | Scope | Behavior change |
|---|---|---|
| W-PR1 | `internal/contracts/surface` + `contractcheck surface` + report-only trusted step + all ASTRA regressions + committed baseline | CI report only |
| W-RC2 | Failing tests → fleet-publish remediation + product contract | Yes (security fix) |
| W-D3 | Policy visibility on #2116 + recovery alert; write-path design | Yes (additive visibility) |
| W-PR3 | Real-product harness, harness self-test, DP convergence fixture | Tests |
| W-PR2 | Blocking activation (after §16.3 criteria) + standing policies. Enforcing step behind the `MSC_ENFORCE` guard, shipped off (§16.3 "Activation (W-PR2)"). W-PR2b: the standing-policy mechanism with owner-reviewable defaults (§16.2), no policy shipped | CI |

**ASTRA (requirement 7)** reviews each production PR adversarially. All 18
prototype regressions move into the production test suite permanently.
