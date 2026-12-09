# Maintenance agent recovery policy: secure management write path (design)

Status: **implemented** (owner decision D3, milestone 2; ADR-0066 W-D3),
contract AGT-020. Section 10 maps each part of this design to the code and
records where the implementation differs from the text. Owner questions Q1-Q5
are decided (section 9).

Milestone 1, read-only visibility, is built: the agent's `GET /v1/status`
`policy` block (`cmd/culvert-maint/internal/server/status_policy.go`,
`internal/status/policy.go`), its closed-set relay in `GET
/api/maintenance-agent` (`maint_agent_policy.go`), the Support panel's
"Recovery policy (read-only)" table, and the `maint_agent_recovery_required`
alert. Evidence for the problem: findings F1-F6 and the trust-boundary
assessment in `docs/engineering/management-surface/findings/maintenance-agent.md`
and section 9 of `docs/engineering/MANAGEMENT-SURFACE-CONTRACT.md` (both on
the management-surface branch).

## 1. Goal and non-goals

Goal: an administrator can change, from the admin console, the four recovery
policy keys that represent legitimate customer operational decisions (D4), with
the same guarantees every other customer-managed setting has: role check,
confirmation, audit, persistence, effective-state visibility, invalid-input
refusal. The root-owned host configuration stays the authority over whether
that is allowed at all.

| Key | Closed set on the write surface | Why it is customer-managed (D4) |
|---|---|---|
| `reconcile_on_startup` | `off`, `converge` | Whether the agent recovers by itself after a crash or only reports. Both qualified (AGT-900, AGT-004). |
| `resume_interrupted_gate` | `true`, `false` (`true` only with `converge`) | Whether an interrupted health gate is completed. Both qualified (ADR-0062 slice 7). |
| `runtime_health_interval` | `off`, `1m`, `5m`, `15m`, `1h`, `6h`, `24h` | Sampling cost against detection latency. A preset menu, not a free duration, keeps it a closed enum. |
| `runtime_recovery` | `off`, `restore_last_gated` (the latter only with the observer on) | `restore_last_gated` is the only qualified mode (AGT-010, owner approval of 2026-11-28, real-Docker qualification 24/24). |

Non-goals, explicitly rejected (section 9 of the contract):

- any other `config.toml` key. The host-trust keys (`allow_peers`,
  `privilege_mode`, `socket_path`, `state_dir`, `compose_*`, `proxy_repo`,
  `image_allowlist`, `allowed_backup_dir`, `health_*`, `ready_path`) and
  `interrupted_settle` are `bootstrap`;
- any internal safety constant: the recovery threshold (3), the attempt cap
  (2), `resumeMaxGateRuns`, the stale-after factor, the settle window. They are
  `internal_invariant` and are not named on the write surface or in its docs;
- an unqualified value of any key (a future `runtime_recovery` mode, an
  adopt-anything reconcile). A value joins the write surface only after its own
  qualification and owner approval, by a change to the agent's qualified list;
- a generic file write, an arbitrary key/value set, command execution, or any
  request field that carries a path, URL or file content;
- applying a change immediately or restarting the agent from the console.

## 2. Architecture

```
admin (RoleAdmin, confirm) ──PUT /api/maintenance-agent/policy──► main app (CP)
   │  CP audit: human actor, before→after, agent revision            │
   │                                                                  ▼
   │                                    PUT /v1/policy (UDS, peer UID = proxy)
   │                                                                  │
   │                     agent: lock/pin check → validate (same validate*)
   │                     → agent audit (peer uid, claimed actor UNVERIFIED)
   │                     → atomic write <state_dir>/policy/overlay.json
   ▼                                                                  │
GET /v1/status policy: effective (in force) + pending (overlay, next start)
```

### 2.1 The overlay

- Path: `<state_dir>/policy/overlay.json`, a fixed name the agent builds
  itself. `state_dir` is already agent-owned and writable
  (`ReadWritePaths=/var/lib/culvert-maint`); `/etc` stays read-only for the
  agent (`ProtectSystem=strict`), so the agent still cannot change its own
  authority.
- Content: `{"schema":1, "revision":N, "keys":{<subset of the four keys>},
  "written_at":..., "request_id":...}`. The agent serialises it from the
  validated typed values; request bytes are never written.
- Write: temp file, fsync, rename, fsync of the directory, mode 0600, under a
  process mutex. A crash leaves the old or the new file, never a torn one
  (the journal's existing pattern).
- Read: once at start, strictly (unknown field, unknown key, value outside the
  closed set, schema newer than the agent: the overlay is invalid).

### 2.2 Precedence and the ceiling

At start the agent builds the raw configuration from `config.toml`, then for
each overlay key **not pinned** copies the overlay value in, then runs the
existing `validate` once over the merged raw configuration. The same
`validateReconcileMode`, `resolveResumeInterrupted`,
`parseRuntimeHealthInterval` and `parseRuntimeRecovery` decide the effective
values and the cross-key rules (`resume = true` needs `converge`; recovery
needs the observer). No second validator exists.

The host keeps the ceiling in two ways, both in the root-owned file:

1. **A key set explicitly in `config.toml` is pinned by the host.** The
   overlay cannot override it and a write to it is refused (`409
   key_pinned_by_host`). The shipped example configuration has all four keys
   commented out, so a default install is customer-managed for all four, and
   an operator who wants one key under host control sets it.
2. **`policy_lock = true`** pins all four (absent keys keep this build's
   defaults) and refuses every write (`409 policy_locked`). The lock is
   itself `bootstrap`: never writable through any API, reported read-only.

`source` gains a third value: `default`, `config` (pinned), `overlay`.

### 2.3 Effect at the next agent start

All four keys are read at start by the reconcile, the observer and the
recovery; changing them in a running process would need re-qualification of
each consumer. A write therefore changes nothing in the running agent. Status
reports, per key, `effective` (in force, from the in-memory configuration as
today) and `pending` (the overlay's value when it differs and will apply at the
next start), plus `overlay: {state: none|pending|applied|invalid|locked,
revision, written_at}`. The console shows "pending: takes effect when the
agent restarts (host restart, agent upgrade or `systemctl restart
culvert-maint`)". The console offers no restart; adding one is a separate
decision (it would let the proxy trigger a reconcile at will).

### 2.4 Invalid overlay

An overlay that fails strict decoding or validation is ignored as a whole:
the agent starts with the `config.toml` values and defaults, reports
`overlay.state = invalid` with a fixed reason code (never file content), and
the console alerts (`maint_agent_policy_invalid`). Rationale: the root-owned
file is the authoritative baseline and every value it can produce is
qualified; refusing to start would take the whole agent API (status, backups,
rollbacks) down for a non-security file. Owner question Q2 covers the
alternative.

## 3. API

### 3.1 Agent: `PUT /v1/policy`

Request (at most 4 KiB, `DisallowUnknownFields`):

```json
{"expected_revision": 3,
 "set": {"runtime_recovery": "restore_last_gated", "runtime_health_interval": "5m"},
 "unset": ["resume_interrupted_gate"],
 "request_id": "<ULID>",
 "claimed_actor": {"user": "alice", "source": "culvert-admin"}}
```

- `set` keys and values: only the closed sets of section 1, checked against
  the agent's own qualified list (not just "what `validate` accepts").
- `unset` removes a key from the overlay (back to `config.toml` / default).
- Refusals: `400` unknown key/value/field, `409 revision_conflict`,
  `409 key_pinned_by_host`, `409 policy_locked`, `422` merged configuration
  fails `validate` (message is the validator's, which names keys and enum
  values only), `429` more than one write per 10 s, `503` audit append failed.
- Order: lock/pin check → merge and `validate` → agent audit entry (fail ⇒
  `503`, nothing written) → overlay write → `200 {revision, pending}`.
- Idempotent on `request_id` (the agent's existing idempotency store).
- `GET /v1/policy` is not added: status already carries everything.

### 3.2 Main app: `PUT /api/maintenance-agent/policy`

- `requireRole(w, r, RoleAdmin)` in the handler, plus the `uiRoutes` entry
  (`MinRole: RoleAdmin, Mutating: true, AuditExpected: true`), CSRF and
  same-origin as every mutating admin route; OpenAPI entry with closed enums.
- Body: `{"expected_revision", "set", "unset", "confirm": true}`. Without
  `confirm: true` it answers `400 confirmation_required`. The GUI's
  confirmation dialog shows each key's effective → new value and the "takes
  effect at next agent start" sentence; enabling `runtime_recovery` or turning
  `reconcile_on_startup` off uses typed confirmation (the key name), the
  existing pattern for consequential changes.
- The main app re-validates the closed sets (defence in depth), forwards with
  `claimed_actor` = the session's user and a fresh `request_id`, and writes
  `auditEvent(actor, "maint_agent.policy.update", ...)` with before, after,
  agent revision and outcome (also on refusal or agent error).
- Configuration versioning: **excluded**, recorded like the existing
  exclusions. The state lives on the agent host, not in the main app's
  configuration store; restoring a main-app configuration version must never
  rewrite agent policy. The exclusion goes into `config_surfaces.go` and
  `roadmap/CONFIG-VERSIONING-TRIAGE.md` with this reason and a no-versioning
  regression test, as for the password and CDR hygiene paths.
- GUI parity: the read-only table of milestone 1 gains an "Edit" action for
  admins (hidden for viewer/operator, `data-min-role="admin"`), pinned keys
  shown as "set on the host" and not editable.

## 4. Audit

| Where | Actor | Content |
|---|---|---|
| Main app audit | the authenticated human (session) | action `maint_agent.policy.update`, before/after per key, agent revision, request_id, outcome |
| Agent audit (`audit.jsonl`) | `uid=N` (SO_PEERCRED, verified) | kind `policy.update`, before/after, revision, request_id, `claimed_actor` with `"claimed_actor_verified": false`, config digest |
| Agent audit at start | `agent` | kind `policy.applied` when an overlay revision becomes effective (or `policy.overlay_invalid`) |

The agent entry is the tamper-resistant one: a compromised main app can skip
its own audit, but cannot write to the agent's state directory and cannot
change policy without the agent recording the peer UID. Correlation is by
`request_id`. `claimed_actor` is never shown on a viewer surface.

## 5. Threat model: a compromised proxy

The agent authenticates the proxy's UID only, so everything the console can
make the agent do, code running in the proxy can do without the console.

| Threat | Analysis / control |
|---|---|
| Widen authority (peers, paths, compose, allowlist, health endpoint) | Not representable: four keys, closed enums, fixed overlay path, agent-serialised content. Strict decoding on read. |
| Weaken availability (reconcile off, resume off, observer off) | Possible, bounded to what an operator may legitimately choose. Visible as `pending` before it takes effect, audited by the agent with the peer UID, alertable (`maint_agent_policy_changed`). A host that does not accept this sets `policy_lock` or pins the key. |
| Trigger autonomous change (enable `restore_last_gated`) | Bounded by AGT-010's unchanged admission rules (agent-installed, previously gated, allowlisted image; at most 2 attempts). It adds no authority: the same UID can already call `POST /v1/rollbacks`. |
| Immediate effect | None: effective at the next start, which the proxy cannot cause (no restart endpoint). |
| Forge the human actor | Possible; recorded as unverified. The verified identity is the UID. |
| Write arbitrary file / exhaust disk | One fixed file, at most 4 KiB, one write per 10 s, revision counter only. |
| Tamper with the overlay directly | The proxy runs as another UID with no access to `state_dir`; the agent validates on every read anyway. |
| Use the lock against the host | The lock is root-owned config only. |
| Escalate inside the console (viewer/operator) | Handler `requireRole(RoleAdmin)`, route metadata, CSRF, confirmation. |

Residual: a compromised proxy can still degrade availability within the
qualified set until the next start reveals it, exactly as it can today by
calling the agent's existing operations. Hosts that need more set the lock.

## 6. Compatibility, upgrade and downgrade

- **Agent upgrade** to the write-path build: no overlay exists; behaviour is
  identical. `policy_lock` absent means unlocked (owner question Q1).
- **Agent downgrade** below the write-path build: the older agent does not read
  the overlay and runs on `config.toml` and its own defaults, silently
  dropping remote changes. Because the overlay is outside `config.toml`, it
  does not trip the strict-decode refusal. The main app detects the mismatch
  (it recorded revision N; the agent reports no `overlay`) and shows
  "remote policy changes are not applied by this agent version". A
  `config.toml` that sets `policy_lock` must have it removed before such a
  downgrade (unknown keys fail to load), the same documented rule as the other
  newer keys.
- **Overlay schema newer than the agent**: invalid (section 2.4); never
  rewritten by the older agent.
- **Main app older than the agent**: shows the policy read-only (the closed
  decoder maps `overlay` values it does not know to `unknown`).
- **Backup and restore**: the overlay is agent host state, not part of the main
  app's backup; a main-app restore does not change it. Reinstalling the agent
  with `state_dir` wiped returns to `config.toml` values; documented.
- **Fleet**: one agent per host; the write applies to the CP-local agent only,
  as `/api/maintenance-agent` reads only that one today.

## 7. Management Surface Contract mapping

| Key / item | Class | Now (milestone 1) | Debt until milestone 2 ships |
|---|---|---|---|
| `reconcile_on_startup`, `resume_interrupted_gate`, `runtime_health_interval` | `customer_managed` | `api_read`, `gui` (read), `effective_state` | `api_write`, GUI edit, tests `applies`, `rbac`, `audit`, `persists`, `invalid`, `gui` |
| `runtime_recovery` | `customer_managed` for `off` and `restore_last_gated` only | same | same; any other value stays off the write surface |
| `policy_lock` | `bootstrap` | (not built) | `effective_state` read-only, operator doc |
| `interrupted_settle`, host-trust keys | `bootstrap` | not reported (deliberately) | `effective_state` belongs in a separate host-diagnostics view, never here |
| threshold, attempt cap, gate-run cap, stale factor | `internal_invariant` | not reported | none |

The manifest entries should be recorded as `customer_managed` with an explicit
debt record (missing `api_write` and write tests, owner, expiry) rather than a
weaker class, so the checker keeps requiring the write path.

## 8. Test plan

Agent (`cmd/culvert-maint`):

1. Overlay decode: strict; unknown field, unknown key, value outside the set,
   newer schema each make it invalid; a fuzz test over the decoder.
2. Merge and validate: table over every combination of the closed sets ×
   pinned/unpinned × lock, against the same `validate` (no second validator);
   `resume = true` with `off`, recovery without the observer refused (`422`).
3. Refusals: pinned key, lock, revision conflict, rate limit, oversize body,
   non-allowlisted peer (`403`), a body naming any other `config.toml` key.
4. Ordering: audit append failure writes nothing; kill between audit and
   rename leaves the old overlay (crash rig, as the journal's kill points);
   torn writes impossible.
5. Effect: write, then the running agent's effective values are unchanged and
   `pending` is set; restart the real binary and the reconcile, observer and
   recovery act on the new values (extend `policy_status_test.go`'s
   crash-rig case: the reconcile outcome changes with the overlay, as it does
   today with `config.toml`).
6. Invalid overlay at start: agent serves, values from `config.toml`,
   `overlay.state = invalid`, `policy.overlay_invalid` audited once.
7. Negative controls (mutants that must fail tests): overlay overrides a pinned
   key; lock ignored; request bytes written verbatim; an unqualified
   `runtime_recovery` value accepted; audit after write.

Main app:

8. RBAC through the full middleware: viewer and operator `403`, admin passes;
   `confirm` required.
9. Audit: one entry per attempt with the human actor, including refusals;
   no configuration version created (no-versioning regression test).
10. Closed decode of `pending`/`overlay`, agent down (`200 available:false`
    on read; write answers a clear error), agent without the write path.
11. GUI: edit only for admins, pinned keys not editable, confirmation text,
    textContent rendering (extend `maint_agent_policy_test.go`).
12. Alerts: `maint_agent_policy_changed` / `_invalid` subscribable in the
    Alerts panel (`alerts_gui_parity_chaos_test.go`).
13. Contracts: a new registry entry for the overlay (invariant: "only the four
    keys, only qualified values, never over a host pin or lock, effective at
    the next start, audited by the agent before it is written") with the tests
    above registered.

## 9. Owner questions (decided, reversible)

Each was decided as recommended, with the rationale below. Each decision is
reversible in a later release without a data migration: the overlay format
and the config.toml keys do not depend on any of them.

- **Q1** Default of `policy_lock` for new installs: **unlocked** (absent means
  false; the shipped example has `#policy_lock = false` commented out).
  Rationale: the blast radius is within the proxy UID's existing authority,
  which can already call the agent's rollbacks and upgrades; a host that does
  not accept remote policy changes sets the lock or pins the key. Reversal:
  an installer prompt or a locked default.
- **Q2** Invalid overlay: **fall back to `config.toml` and the defaults,
  report `overlay.state = invalid` with a fixed reason, audit
  `policy.overlay_invalid` once per distinct overlay, and alert
  (`maint_agent_policy_invalid`); never refuse to start.** Rationale: the
  root-owned file is the authoritative baseline and every value it can produce
  is qualified; refusing to start would take the whole agent API down for a
  non-security file.
- **Q3** **An explicit `config.toml` key pins it**; no separate per-key
  allowlist. Rationale: one place states host intent, the shipped example
  leaves all four unpinned, and a pin is visible as `source: config`.
- **Q4** `runtime_health_interval` presets: **the proposed menu** (`off`,
  `1m`, `5m`, `15m`, `1h`, `6h`, `24h`). config.toml keeps accepting any
  duration in range; only the remote surface is a preset menu.
- **Q5** Console-triggered agent restart: **no.** A change takes effect at the
  next start the host causes (host restart, agent upgrade, or `systemctl
  restart culvert-maint`). Rationale: a restart endpoint would let the proxy
  trigger a startup reconcile at will.

## 10. Implementation map and deviations

| Design | Implementation |
|---|---|
| Overlay format, strict decode, fixed reason codes (2.1, 2.4) | `cmd/culvert-maint/internal/config/overlay.go` (`DecodeOverlay`, `EncodeOverlay`, `ApplyPolicyOverlay`) |
| Precedence and the one `validate` (2.2) | `Config.ResolvePolicy`: the overlay's unpinned values are copied into a copy of config.toml's raw configuration and the existing `validate` resolves it; `config.go` keeps `policyBase` and gains `policy_lock` |
| Effect at the next start, `pending`, `overlay` (2.3) | `main.go` applies the overlay once after `config.Load`; `internal/server/policy_state.go` reports pending and the overlay block on `GET /v1/status`; `policy_start_audit.go` audits `policy.applied` / `policy.overlay_invalid` once |
| Agent `PUT /v1/policy` (3.1) | `internal/server/policy_write.go` |
| Main app `PUT /api/maintenance-agent/policy` (3.2) | `maint_agent_policy_write.go`; closed decoding of the new status fields in `maint_agent_policy.go`; `maint_agent_policy_invalid` in `maint_agent_runtime_alerts.go`; GUI in `static/index.html` (`renderMaintAgentPolicyEditor`, `submitMaintAgentPolicy`) |
| Versioning exclusion | `config_surfaces.go` `maint_agent_recovery_policy`, `roadmap/CONFIG-VERSIONING-TRIAGE.md` 4.12, `maint_agent_policy_no_versioning_test.go` |

Deviations from the text above, each deliberate:

- **Idempotency** is keyed on the overlay's own `request_id` (stored in the
  file, so it survives a restart), not on the operations manager's
  idempotency store: a retry of the write that produced the overlay on file
  answers `200 deduped: true` and writes nothing. A policy write is not an
  operation and holds no maintenance lock.
- **Two agent audit entries per write**: `policy.update` with outcome
  `started` before the rename (the write-ahead entry; its failure means `503
  audit_unavailable` and nothing is written) and `succeeded` (or `failed`,
  `overlay_write_failed`) after it.
- **Directory fsync failure after the rename**: the new overlay is already
  the file the next start applies, so the agent's record, the advertised
  revision and the revision fence move to it (a write fenced on the previous
  revision is a `409 revision_conflict`), while the write is still answered
  `500 overlay_write_failed` carrying the new `revision` and audited `failed`
  with `overlay_dir_sync_failed`: its durability is not confirmed. A retry
  with the same `request_id` re-attempts the fsync and is answered `200
  deduped: true` only once it succeeds.
- **Oversize** body: `413 body_too_large` rather than a generic `400`.
- **Unset of a pinned key** is accepted (it only removes the overlay's stale
  value for a key the host pinned since); a `set` of a pinned key is refused.
  Under `policy_lock` every write, unset included, is refused.
- **Validation at start runs twice**: once over config.toml alone (it yields
  `state_dir` and the Q2 fallback) and once over the merge. It is the same
  `validate`; there is still no second validator.
- **`maint_agent_policy_changed`** is fired by the console's write handler,
  not by a status poller: every remote write passes through it, and a
  compromised proxy is the main app itself, so a poller in the same process
  would add no detection. The agent's own audit entry (verified peer UID) is
  the tamper-resistant record.
- **Agent-side refusals relayed by the console** map onto the closed set
  above; an agent `503 audit_unavailable` or `500 overlay_write_failed` is a
  `502` to the admin, and an unknown code is `502 unknown`. The answer
  carries only the console's fixed message for the code: the agent's
  `invalid_policy` validator text is not relayed to the admin API or GUI.
- **Downgrade detection (6)**: the console does not remember the last
  revision it wrote. An agent that reports a `policy` block without
  `overlay` is answered `409 agent_without_write_path`, and the editor says
  the agent version cannot apply console changes.

Consequences the confirmation states (from the Recovery GAP workstream,
ADR-0063): a start with `reconcile_on_startup` not `converge` or
`resume_interrupted_gate` off permanently ends the resume chain of every open
(interrupted) record (P3b), so the API answers a `resume_chain_break` warning
and the GUI confirmation warns when the change turns either key off while the
agent reports interrupted operations (or cannot read its journal); and
`runtime_health_interval` off turns the health store off, so the P3a
provenance transfer records nothing (`provenance_off` warning, confirmation
text). `interrupted_settle`, a future `recovery_abort` (ADR-0067, host-only)
and the per-record ack/retry/abort actions stay off the overlay.
