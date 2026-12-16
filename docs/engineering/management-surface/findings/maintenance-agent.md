# Maintenance Agent: settings management surface — findings

Revision inspected: `8bc65ddf4f67481a16a837fb3513e0a01c583788` (clean worktree). Read-only; no code was run.
Companion tables: `maint_settings.tsv` (27 settings/flags/env rows), `maint_api.tsv` (18 agent operations).

## Summary

The agent has 21 TOML keys, 2 CLI flags and 1 runtime env var. Each one is changed by hand-editing the
root-owned `/etc/culvert-maint/config.toml` and restarting the systemd unit. For the sudoers-bound keys
the operator also re-runs `packaging/culvert-maint/install.sh`. The agent has no config read or write
endpoint, no reload, and no command that prints the effective config. No change to the file is audited.
The Control Plane (CP) reaches 5 of the agent's 13 HTTP operations. It reads only a fixed subset of
`/v1/status`, and that subset leaves out every startup-recovery signal (`recovery_required`,
`reconcile`, `interrupted_operations`). `resume_interrupted_gate` is the clearest example: no surface
anywhere (agent, CP, GUI or log) reports it.

## Findings

### F1 — `resume_interrupted_gate`: configured and effective values cannot be seen anywhere (reference case) — High (supportability/safety)
- Declared: `cmd/culvert-maint/internal/config/config.go:227` (raw `*bool`), resolved `:138`.
  Its default depends on the mode (`resolveResumeInterrupted` `:608-616`): absent ⇒ `mode == converge`.
  An explicit `true` together with `off` makes Load fail (`:612-614`).
- Consumed only by `server/startup_reconcile.go:527,537` (grep: no other non-test reader outside config).
- Not in `server.Status` (`server/server.go:54-109`), not filled in by `status/status.go:193-200`, and
  not logged at startup (`main.go:180` logs only `privilege_mode`; `main.go:537,542` log the runtime
  features). The only indirect trace is a `resume_gate/*` decision inside `reconcile.records`, which
  appears only after a resume has run, and only on the agent socket.
- Change path: hand-edit plus restart only (`docs/operator/release-management-agent.md:282-290`,
  `packaging/culvert-maint/config.example.toml:189-221`: "Startup-only; there is no API to change it").
  No installer prompt or rewrite (grep of `scripts/install.sh` and `packaging/culvert-maint/install.sh`
  finds no reference to it), no API, no GUI, no audit.
- The default was flipped for installs that never set the key (`CHANGELOG.md:13-26`; ADR-0062 limitation 1,
  `docs/adr/0062-...md:914-919`). After an agent binary upgrade, an operator cannot tell from any customer
  surface that the agent now runs a previously off resume step.
- Impact: an operator or support engineer cannot answer "will this agent resume an interrupted health
  gate on the next start?" without root shell access, reading the file, and knowing the mode-dependent
  default. The documented override (`false`) has no way to be verified.

### F2 — The stated condition for the "GUI-parity deferral" is not met at the customer surface — High
- The deferral text (`config.go:122-125`) says the setting "has no runtime mutation endpoint on purpose; its
  effect is surfaced read-only in GET /v1/status `reconcile`". That holds on the agent socket only.
- The CP reader `agentStatusDoc` (`maint_agent_status_api.go:37-55`) decodes only version, privilege,
  compose up/error, last operation, `runtime_health` and `runtime_recovery`. It drops `reconcile`,
  `recovery_required`, `interrupted_operations`, `pinned_tag` and `compose_override_configured`
  (payload builder `:252-293`; GUI renderer `static/index.html:16593-16649`). No non-test Go file outside
  `cmd/` mentions `recovery_required` or `interrupted_operations`.
- This was already flagged and left open: ADR-0061 open item 4 (`docs/adr/0061-...md:208-210`, "Showing
  `interrupted_operations` there is a follow-up"), the RISK-022 design §8
  (`roadmap/RISK-022-PR-E-reconcile-onstartup-design.md:399-407`, a deferral "like the HA fencing-lease
  status card" that promises the CP/GUI shows what the agent did at boot "without log-diving"), and
  `server/server.go:64-66` ("CP-side surfacing is a follow-up slice").
- The deferral is not in any central registry (`config_surfaces.go` and
  `roadmap/CONFIG-VERSIONING-TRIAGE.md` have no maint-agent entry). It exists only as code comments.
- Impact: when the agent sets `recovery_required` (for example `target_live_ungated`, an image serving
  traffic that never passed a gate), the GUI shows nothing and no alert fires. Only the two runtime
  events exist (`maint_agent_runtime_alerts.go:5-22`).

### F3 — The documented remediation for `recovery_required` can only be done on the host — High (operability)
- The operator guide tells you to roll back with `POST /v1/rollbacks` (`docs/operator/release-management-agent.md:327-345`).
  The CP never calls `/v1/rollbacks`. Its agent calls are only `/v1/backups` (GET/POST),
  `/v1/operations/{id}`, `/v1/status` and `/v1/upgrades/apply` (grep of `"/v1/` in root `*.go`).
  This is already registered as GAP-UPD-02 (`docs/enterprise/OPERATIONS-RUNBOOK.md:117`,
  `docs/engineering/ENTERPRISE-IMPLEMENTATION-GAP-REGISTER.md:558-559`).
- There is no acknowledge path for a record verified by hand (ADR-0061 open item 3, `:203-207`).
- The agent audit log (`GET /v1/audit`), which carries `upgrades.apply:resumed`, `reconcile.startup` and
  `runtime.recover`, cannot be reached from the CP.

### F4 — None of the recovery/maintenance policy keys has a supported change path beyond a hand edit, and changes are never audited — Medium
| key | (a) documented change path | (b) configured vs effective visible | (c) change audit | (d) GUI/API |
|---|---|---|---|---|
| `reconcile_on_startup` | hand-edit + restart (`release-management-agent.md:198-201`) | agent: inferred from whether `reconcile` is present (`status.go:158-178`); CP: no | none | none |
| `resume_interrupted_gate` | hand-edit + restart | nowhere | none | none |
| `runtime_health_interval` | hand-edit + restart (`:374-415`) | agent+CP: `interval_seconds` (API only; the GUI table does not render it, `index.html:16609-16624`) | none | read-only |
| `runtime_recovery` | hand-edit + restart (`:417-445`) | agent+CP: `policy` (absent ⇒ off) (`maint_agent_status_api.go:93-111`) | none | read-only |
| `interrupted_settle` | hand-edit ("there is no API or GUI", `config.example.toml:105`) | nowhere | none | none |
| `compose_override_file` | edit + installer re-render | agent bool only; CP drops it | none | none |
- The agent writes no audit entry for its own effective configuration and has no `--print-config` (flags
  `main.go:43-44`). A config edit leaves only the file mtime and the restart in journald.
- The installers manage only `compose_project_dir`, `allow_peers`, `proxy_repo`/`image_allowlist` and
  `socket_path` (`scripts/install.sh:2390,2439-2530,2555-2610`; `packaging/culvert-maint/install.sh:470-477`).
  They never touch policy keys.

### F5 — Other members of the same defect class
- `CULVERT_BACKUP_PASSPHRASE` on the agent: read with `os.Getenv` (`server/handlers_d16b.go:122-134`) and
  needed for encrypted backups and a pre-upgrade backup. The unit sets no `Environment`/`EnvironmentFile`
  (`packaging/systemd/culvert-maint.service`), and no operator doc says how to provide it to the agent.
  The GUI only hints "must already be set on the maintenance-agent host" (`static/index.html:5310`).
- `compose_override_file`: the CP-side warning was promised but never built (`server/server.go:64-66`).
- `log_retention_days` is described as covering `audit.jsonl` (`config.go:86`, example toml). `internal/audit/audit.go`
  has no retention or rotation. This prose conflicts with the source. It may be deliberate, since
  `FindTerminal` scans the audit log as evidence, but it is not documented as such.
- `SUPPORT-BUNDLE-SPEC.md:196` names a `POST /v1/collect` agent endpoint that does not exist
  (`server.go:600-625`). So the support bundles cannot carry the agent's effective config either.
- Downgrades: an older agent refuses to start when the newer keys are present (strict decode,
  `config.go:280-286`; the example toml asks you to "remove it before downgrading"). Neither installer
  strips or warns about these keys. This was only checked by grep, not exercised.

### F6 — Identity reaches the agent audit only as the proxy UID — Low/Medium (forensics)
- Agent actor = `peer.String()` (`handlers_d16b.go:241-323`), i.e. `uid=N`. `UpgradeApplyRequest`
  (`release_dispatch.go:219-225`) has no actor field. The human admin appears only in the CP audit
  (`auditAdd` / `auditEvent`). Correlation goes through `op_id` (CP audit detail) only.

## Inventory highlights (see TSVs)
- Agent API (`server/server.go:600-625`): 13 routes, all behind one SO_PEERCRED check against
  `allow_peers` (`withAuth :631-653`). There is no per-operation authorization: any allowlisted UID can
  call restore commit, rollbacks and cleanups. No config, reload or ack routes. Signals: SIGINT/SIGTERM only.
- CP→agent mapping (`ui_routes_meta.go:808-846`): `/api/maintenance-agent` GET viewer → `/v1/status` (subset);
  `/api/backups` GET viewer → `/v1/backups`, POST admin + auditEvent → `POST /v1/backups`;
  `/api/backups/operations/{id}` GET viewer → `/v1/operations/{id}` (filtered to backup ops);
  `/api/releases/dispatch` POST admin (DispatchService audit) → `/v1/upgrades/apply` + polling;
  `/api/releases/dispatch/resume` POST admin → polling only; `/api/releases/current` GET viewer → `/v1/status`
  `running_image.repo_digests` only. Not reachable: `/v1/rollbacks`, `/v1/restores/*`, `/v1/cleanups`,
  `/v1/upgrades/check`, `/v1/audit`, `/v1/operations/{id}/logs`, `/v1/health`.
- Some policy is set per operation from the admin API: `pre_backup`, `no_rollback`, `passphrase_ref`
  (`release_api.go:658-666`). So "admin selects how the agent behaves" already exists for each operation,
  but not for persistent recovery policy.

## Trust-boundary assessment (Admin API ↔ Maintenance Agent)

**Existing guardrails**
1. Authentication is the peer UID only. The authorized peer is the proxy container's UID
   (`docs/operator/release-management-agent.md:25-27,85-94`), so the agent cannot tell an admin session
   from any code running in the proxy. CP RBAC (`requireRole`) is the only per-human authorization, and it
   runs in the same process a proxy compromise would control.
2. The config file is root-owned with mode 0640 in `/etc`, and the unit's `ProtectSystem=strict` keeps `/etc`
   read-only for the agent (`packaging/systemd/culvert-maint.service`; only `ReadWritePaths=/var/lib/culvert-maint`).
   The agent cannot change its own authority.
3. The root boundary is sudoers plus the root-owned `compose-cli` wrapper. Both are rendered by the root
   installer with the compose path and `proxy_repo` built in (`packaging/culvert-maint/install.sh:34-41,605-661`).
   Editing those keys in config.toml without re-running the installer only makes sudo calls fail.
4. Fail-closed strict decoding: unknown keys and invalid enums stop startup (`config.go:270-288`).
5. Autonomous actions are already bounded by admission conditions that the settings do not loosen
   (resume: `server/reconcile_resume.go`; runtime recovery: only agent-installed, previously gated,
   allowlisted images with at most 2 attempts, AGT-010).

**Must never be writable from the Admin API.** Each of these lets a compromised admin session or proxy
widen authority, break gate integrity or redirect writes:
`allow_peers` (authentication), `privilege_mode` (`docker_group_lab` is root-equivalent), `socket_path`,
`state_dir` (arbitrary write location; also moves away the crash-journal evidence), `compose_project_dir`,
`compose_file`, `compose_override_file` (sudoers literals; a different compose file is root code execution
through compose), `proxy_repo`, `image_allowlist` (supply-chain trust), `allowed_backup_dir` (path policy),
`health_base_url`/`health_path`/`ready_path` (pointing the gate at a fake endpoint makes bad images pass and
disables auto-rollback), and `interrupted_settle` (`0s` is lab-only and unsafe). Timeouts are low-risk but
can be abused to cause denial of service.

**Candidates that could be exposed safely** (closed enums, no path or URL, bounded by unchanged admission
rules): `reconcile_on_startup`, `resume_interrupted_gate`, `runtime_health_interval`, `runtime_recovery`,
and possibly `log_retention_days`. The worst case is a lost availability/safety guarantee (turning off
converge or resume) or enabling bounded autonomous recovery. It is not command execution or an arbitrary
file write.

**What safe exposure would take** (design sketch, not implemented):
1. **Read-only first, no new authority.** Add a closed-set `policy` block to `/v1/status`. For each policy
   key it gives configured / effective / source (`default|config`) plus a config digest and the agent
   version. The CP decodes closed sets only (map anything unknown to `unknown`, as
   `closedOrUnknown`, `maint_agent_status_api.go:86-91`, already does). Also surface `recovery_required`,
   a `reconcile` summary and `interrupted_operations`, plus an alert event for `recovery_required`.
   This alone fixes the visibility half of F1, F2 and F4 and changes nothing at the trust boundary.
2. **Writes, if the owner wants them:** keep `config.toml` as the root-owned ceiling. Add an
   agent-owned overlay under `state_dir` that holds only the closed-enum policy keys and is validated by the
   same `validate*` functions. A host-pinned switch in config.toml (for example a policy lock) forbids remote
   overrides, so the root operator keeps final authority. Changes take effect at the next agent start (the CP
   cannot restart the agent), so pending and effective values must both be shown. Audit in both places: CP
   `auditEvent` with the human actor, then an agent audit entry with the peer UID and the CP-claimed actor
   labelled as unverified. Require `RoleAdmin` at the handler and a confirmation step. The overlay also
   avoids the strict-decode downgrade trap in config.toml.
3. **Alternative with no new trust surface:** a supported host path. That would be installer flags or
   prompts, or a `culvert-maint --print-effective-config` / `--check-config` command, plus a documented
   procedure, with the GUI showing effective values from step 1.

## Discovery limitations
- Nothing was executed (no build, tests, or live agent). All behaviour claims come from reading the code.
- Only parts of `scripts/install.sh` (3210 lines) were read. Absence of policy-key handling is based on grep.
- The sudoers template and `compose-cli` were read only through references and comments.
- The React frontend was only grepped (no maintenance or recovery view found besides `AppShell.tsx` release
  mentions and `types.gen.ts`). The legacy `static/index.html` panel was read.
- Multi-agent and remote-agent dispatch (`rm.resolve`, http(s) `CULVERT_MAINT_AGENT_URL`) was not traced
  beyond the local agent.
- CHANGELOG, ADR and contract wording was taken as written. Contract `owner_approved` states were not
  re-verified.
