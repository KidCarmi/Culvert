# Culvert management plane: GUI ⇄ API ⇄ engine map

Revision: `8bc65dd` (clean worktree, main). This was a read-only investigation. Generated
artifacts are in this directory, and the extractors are in `tools/`.

## 1. Method and discovery limits

| Input | Method | Result |
|---|---|---|
| Live routes | `go/ast` over non-test root `*.go` (`tools/goext`): the `uiRoutes` composite literal plus every `mux.HandleFunc/Handle("literal", h)` call | 374 route+method rows across 250 paths (`routes_meta.tsv`). The registered mux has the same 250 paths plus 3 scan-service paths (`/scan`, `/health`, `/status`, scan_svc.go:105-107) that belong to a separate listener (`routes_reg.tsv`). |
| Classification | `api/route-classification.yaml` | 374 rows, a 1:1 match with uiRoutes (0 missing, 0 stale, 0 role/mutating/audit drift). 12 rows are exempt (undocumented); all are non-REST surfaces such as the SPA shell, `/auth/*`, `/api/events`, `/api/idp/` and `/api/cluster/bootstrap/`. Every documented operation exists in `openapi.yaml`. |
| React GUI | **TypeScript compiler API** (`typescript@5.6.3` installed into the scratchpad, because `frontend/node_modules` is absent; the repo pins TS 6.0.3, and the parser is sufficient). The extractor (`tools/tsp/extract.js`) walks every `apiRequest`/`apiDownloadRequest` call in non-test `frontend/src`. It resolves string, template and `+` paths, const initializers, and the `fenced*`/`profilePath` helpers, and reads `method`/`body` from the options object or the object it was initialized from. | 159 call sites → 167 records (`/api/diagnose/{verb}` expanded to the 9 `DIAGNOSE_VERBS`). `fetch` appears only in `api/client.ts`. |
| Legacy GUI | TS compiler in **JS mode** over the inline `<script>` blocks of `static/index.html`, with line numbers preserved (`tools/tsp/extract_legacy.js`). It takes every string or template expression that starts with `/api/`, climbs to the root `+`/ternary/`polV()` expression, and classifies the sink: direct call to `api`/`apiFetch`/`fetch`/`upstreamCall`/`mcpx*Fetch*`/`mcpxRfPost`/`EventSource`, a variable passed later, `a.href` download, a `request:{url}` danger dialog (POST), or an MCP frame URL (GET). Ternary methods (`isNew ? 'POST' : 'PUT'`) are paired with ternary paths. 5 sites were resolved by hand (lines 16952, 20976, 21327, 22361, 21718). | 367 sites → 374 records (`legacy_calls_raw.tsv`). 0 parse diagnostics. 0 `api(...)` calls with a computed argument were left unresolved (checked by grep). |
| Join | `tools/tsp/join.py`: strip the query string; match an exact path, then a Go 1.22 `{id}` pattern, then the longest trailing-slash prefix; check that the method exists for the route | `gui_calls.tsv` (every call with file:line, resolved route, method check and body keys) and **`gui_api_map.tsv`** (the requested table) |
| Request bodies | `go/packages` + `go/types` (`tools/godec`, x/tools v0.53.0 from the module cache, toolchain go1.27.4). From each uiRoutes handler it does a BFS through package-level callees (depth ≤ 4) and finds `decodeJSON`, `decodeStrict*`, `strictDecode*`, `json.Decoder.Decode` and `json.Unmarshal` targets. The method context comes from the enclosing `case http.MethodX` / `if r.Method ==`. It lists json-tag fields and flags `!unread` when no selector read of the field exists anywhere in package main. | `handler_decodes.tsv`, `field_parity.tsv` (`sent_fields.json` holds the GUI keys, including keys assigned after construction such as `body.x = …` / `body["x"] = …` and outputs of the React serializers, which were read by hand) |

**Limitations.**
- Body comparison is shallow. It checks top-level keys only, not nested objects such as `auth.*` or `subjectMatch.*`.
- The method context is heuristic. The per-route union includes conditional keys (for example, the PAC `collectionEtag` vs `etag` false positives at static/index.html:15519 and 15654).
- `!unread` does not mean "unapplied" when the decoded type is a persisted struct (`PolicyRule`, `AlertWebhook`, …), because those are applied by being stored and re-marshalled. Only anonymous request structs are meaningful.
- Persistence decodes reached through the call graph are filtered out as noise (`*AdminSettings`, `*configBackup`, …).
- "Engine reach" is not proven statically. It is evidenced only where a test or code read shows it.
- `frontend/dist` is **checked in**: 6 files, embedded via `//go:embed all:frontend/dist` (ui_frontend_v2.go:36). The bundle's `/api/` literals match the source for every wired call. The only two literals missing from dist are the two tree-shaken unwired clients (§3.2), which is consistent with an up-to-date build. A rebuild was not attempted.
- The React GUI is default-OFF behind `CULVERT_EXPERIMENTAL_UI` (ui_frontend_v2.go:8).
- C2 metadata enforcement is **ON by default** (`readC2EnforceMode`, ui_metadata_enforcement.go:89-95). The header of ui_routes_meta.go:9-18 still says "PHASE C1 SHADOW MODE … nothing in the request lifecycle reads these fields", which is stale prose.

## 2. Counts

| Metric | Value |
|---|---|
| API route+method rows (`/api/*`) | 362 (197 mutating; 359 documented) |
| Rows with both GUIs / legacy only / React only / neither | 132 / 179 / 21 / 30 |
| Neither GUI, mutating | 15 (§3.3) |
| GUI calls to a non-existent route or method | **1** (§3.1) |
| React API client functions never called by the UI | 5 (§3.2) |
| GUI controls whose route exists but which can never succeed (stub) | 2 GUI-wired (MCP transition and rollback) + 1 GUI-less (scope PUT) |
| Mutating GUI calls with literal body keys that were compared to the decoder | 172 call records; **0 confirmed sent-but-not-decoded** keys. The remaining false positives are explained in §3.4. |
| Decoded-but-never-read request fields | 3 (`ipList`, `base_revision`, retired `confirmDirect`) |

## 3. Findings

### 3.1 Disconnected control: CDR "Audit" tab calls a route that does not exist (Medium)
- static/index.html:12373, in `cdrLoadAudit`, calls `api('/api/requests?limit=200').catch(() => ({entries: []}))`. The tab is dispatched at 11970 and rendered in `#cdr-audit-tbody` (4411-4415).
- No `/api/requests` exists in `uiRoutes` or the mux. The request falls into `/` → `serveUIShell` → `staticServer` (ui_static.go), which returns 404. `api()` throws, and `.catch` swallows the error into an empty list.
- **Impact:** the CDR audit view always shows "No events yet". An operator relying on it for CDR evidence (`CDR_*` statuses) sees a silent false negative. The live feed was migrated to `/api/logs`; FRONTEND-CURRENT-STATE.md:137 still describes `/api/requests`.

### 3.2 React client code that is never wired into the UI (Low)
These are dead client paths. They are not shipped because they are tree-shaken out of dist.
- frontend/src/api/cdr.ts:661 `getCDREnrollReceipts` and :672 `deleteCDREnrollReceipt`. As a result, `/api/cdr/instances/enroll/receipts` GET/DELETE has **no reachable GUI in either frontend**, so CDR enrolment-receipt cleanup is API-only.
- pac.ts:1223 `updatePacProfile` (PUT `/api/pac/profiles/{id}`). The React flow edits through the lifecycle draft/publish path instead. Legacy still uses the direct PUT at static/index.html:15526.
- urlcat.ts:260 and :277 `addUrlCategoryHost` / `removeUrlCategoryHost`. React replaces the whole host list through `PUT /api/urlcat`.

### 3.3 Mutating routes with no GUI (15 rows)
| Route | Role | Classification |
|---|---|---|
| `POST /api/content-scan`, `DELETE /api/content-scan` | operator | Deprecated alias of `/api/dpi` (same handler, `apiContentScan`). The GUI uses `/api/dpi`. Automation compatibility only. |
| `PUT`/`DELETE /api/security-scan/yara/rules` (collection path) | admin | Both GUIs use the item path `/rules/{name}` with the same handler. Automation only. |
| `PUT /api/settings/unauth-mode` | admin | Legacy alias of `/api/settings/default-auth-outcome`. Automation only. |
| `POST /api/upstream` | admin | Whole-document upstream write. Both GUIs use the 2F-D `/api/upstream/entries` API. Automation/IaC. |
| `POST /api/pac/analyze` | viewer | Read-only analysis that is "mutating" only because it uses POST. Automation. |
| `POST /api/syslog/test` | admin | **Customer-relevant.** The Settings panel configures syslog (static/index.html:11400, 11431) but has no test-fire button, although the alerts webhook test has one (11721). Handler at ui_config.go:2186. |
| `POST /api/mcp/servers/refresh` | admin | **Customer-relevant for MCP operators** (re-ingests peer tools; it can change catalog state). |
| `POST /api/mcp/tool-approvals`, `POST /api/mcp/tool-approval-decision` | operator / admin | **Customer-relevant.** This is the ADR-0034 four-eyes tool-trust workflow. Approve materializes `catalog.Usable` (metadata note), and there is no GUI, so it is API-only. |
| `PUT /api/mcp/rollout/scope` | admin | Stub: always 409 `distribution_not_configured` after auditing (ui_mcp_rollout.go:148-153). |
| `POST /api/mcp/rollout/rehearse-rollback-authoritative`, `POST`/`DELETE /api/mcp/canary/shadow-exit-review` | admin | Canary-gate evidence and attestation. Support/qualification automation. |

Read-only surfaces with no GUI include `/api/country-traffic`, `/api/ca/key-provider`, `/api/upstream/settings`, `/api/cluster/nodes`, `/api/cluster/node-groups/membership`, `/api/mcp/executions`, `/api/mcp/upstream-health`, `/api/mcp/tool-approvals` GET and the PAC prefix GETs.

### 3.4 Request body: GUI-sent fields vs handler decoders
- **No GUI sends a top-level key the handler does not decode.** 172 literal-key call records were checked, plus keys added by `body.x =` and the outputs of the React serializers. This matters because `decodeJSON` is strict (`DisallowUnknownFields`, ui_helpers.go:536-540). An extra key would be a hard 400, not a silent drop.
- Residual mismatches are artifacts:
  - PAC `etag`/`collectionEtag` are conditional on `isNew` (static/index.html:15519, 15654).
  - `RAW` is the MCP publication string body (23293); it carries `capability`/`tenant`/`candidate`/`expected_base`, which match `mcpPublishReq`.
- **Fields decoded but never read (accepted, then silently ignored):**
  - `/api/security` `ipList` (ui_security.go:263). Declared "full replace", never applied, and documented in openapi.yaml:452 and 2094. It was previously recorded as R3 in docs/engineering/security-reviews/2026-10-17-…md:924 and is still present. **Impact:** an IaC or API client sending `{"ipList":[…]}` gets 200 and no change.
  - `/api/mcp/rollout/transition` `base_revision` (ui_mcp_rollout.go:76). The optimistic-concurrency token is ignored. That is moot today because the handler is a stub (§3.5).
  - `/api/pac/profiles/{id}/lifecycle` `confirmDirect` (pac_lifecycle_api.go:188). Retired by design and accepted for compatibility.
- **Fields the handler applies that no GUI exposes** (excluding server-managed fields such as id, timestamps and hitCount):
  - `/api/security` `rateLimitExemptAdd`/`rateLimitExemptDel` (ui_security.go:264-265, applied at 308). Neither GUI can manage rate-limit exemptions (no `rateLimitExempt` in static/index.html or frontend/src outside `types.gen.ts`). **Customer-relevant** (NAT/egress gateways).
  - `/api/releases/dispatch` `idempotency_key`; `/api/releases/dispatch/resume` `resume_context`. Automation.
  - `/api/config/versions` POST `dry_run`. The rollback preview is API-only.
  - `/api/idp` POST `priority`, `sessionsNotBefore`.
  - `/api/cdr/policies` POST `authSource`, `destCategoryGroup`, `destCountry`, `enabled`, `schedule`. Legacy sends 8 fields (static/index.html:12302). The React `CDRPolicyInput` (cdr.ts:802-812) adds only `destCategory`.
  - `/api/setup/complete` `unauth` (open-mode bootstrap is API-only).
  - `/api/dpi`, `/api/ssl-bypass` and `/api/fileblock` bulk `patterns`/`extensions` vs the singular forms the GUIs send. Automation convenience.
  - `/api/saas-feed/settings` `protocol` (read-only in the GUI, static/index.html:3576).
- **Legacy writes bypass the optimistic fences that React uses (Medium, lost-update risk).** React sends `?ifVersion=`/`?ifRevision=` or a body `ifRevision`. Legacy sends none for:
  - category groups (6997)
  - decryption profiles (7140)
  - fileblock profiles
  - URL categories and hosts
  - rewrite
  - DPI/content-scan bypass (10329)
  - domain allowlist (10367, 10376)
  - scan exclusions (10310)
  - YARA rules and settings (10270, 10095)
  - SaaS feed settings (7883)
  - auth policy (16278)

  Servers treat the fence as optional, for example `parseIfRevision` (urlcat_state_api.go:150-153) and `if req.IfRevision != ""` (ui_security.go:1266, 1435, 1505). With both GUIs live, a legacy save silently overwrites a concurrent fenced React edit.
- **Legacy login cannot complete TOTP.** static/index.html:20520-20530 posts `{user, pass}` and treats any 2xx as success. The server answers `{"totp_required":true}` with no session (ui_auth.go:40-41), so the legacy UI calls `applySession(user,'')` and then hits 401s. React handles it (auth.ts:145-152). The defect is latent: `SetTOTPSecret` has **no non-test caller**, so there is no enrollment API or GUI. TOTP is reachable only through a hand-seeded users file.

### 3.5 GUI controls wired to stub handlers (Medium; truthful but operator-confusing)
- Legacy MCP danger dialogs POST `/api/mcp/rollout/transition` (static/index.html:21682) and `/api/mcp/rollback` (21718). The handlers always end in `http.Error(..., "distribution_not_configured", 409)` (ui_mcp_rollout.go:117; ui_mcp.go:338) after emitting `mcp.rollout.transition.request` / `mcp.rollback.request` audit events (ui_mcp_rollout.go:94; ui_mcp.go:337). Production transitions are hard-refused with 403 (:91).
- **Impact:** the audit log records "requests" that never had an effect, and the GUI offers actions that cannot succeed in this build. The behavior is documented as a disabled-default posture in code comments; it is not a defect in honesty, but it is a GUI→engine disconnect.

### 3.6 Routes that return secrets or sensitive material
| Route | Role | Returns |
|---|---|---|
| `POST /api/cluster/tokens` | admin | **Plaintext join token** (ui_cluster.go:284), returned once. Metadata says audit_expected=false ("audit delegated"). |
| `POST /api/ca/rotate` (step 1) | admin | A short-lived `confirmation_token` (ui_security.go:1784). Low sensitivity. |
| `POST /api/support/bundles/{id}/download-encrypted` and `download-sealed` | operator | Diagnostic bundle (passphrase- or recipient-encrypted). `GET /api/support/bundles/{id}` (operator) is audited on read. |
| `GET /api/export`, `GET /api/audit` | viewer | Request and audit logs (PII: client IPs, URLs, identities). Not credentials. |
| `GET /api/config/export` | admin | Config with secrets stripped: webhook HMAC removed by `AlertStore.List()`, upstream credentials replaced by the constant "omitted" (ui_policy.go:1570-1604). |

Verified **not** to leak:
- `GET /api/cluster/tokens` returns only `token_hash` (enrollment.go:86-96).
- `GET /api/session-secret` returns only flags.
- `GET /api/metrics-config` returns `tokenSet`.
- `GET /api/idp` returns `publicIdPProfiles` (ui_auth.go).
- `GET /api/cluster/ca` returns cert metadata only (enrollment.go:1846).
- `/api/ca/download` and `/api/ca-cert` return the public PEM (ui_security.go:1710).
- The support upload/telemetry configs return `credential_set` only.

In OpenAPI, no 2xx response schema declares a `format: password` or `writeOnly` property.

## 4. Operational actions and status surfaces
The full table is `ops_inventory.tsv` (route, method, role, mutating, audit, legacy/React presence). Summary:

| Action | Route(s) | Role | Audit | GUI |
|---|---|---|---|---|
| Restart / reboot | **none in the API** | – | – | – |
| Upgrade | `POST /api/releases/dispatch`, `/dispatch/resume`, `/catalog-refresh`; GET `/api/releases*`, `/api/maintenance-agent` | admin / viewer | dispatch audited by DispatchService `auditAdd` (metadata audit=false); catalog-refresh audited | legacy only |
| Rollback | `POST /api/config/versions` (config rollback; "audit delegated"); `POST /api/mcp/rollback` (stub) | admin | delegated / yes | legacy only |
| Backup / restore | `POST /api/backups` (create), `GET /api/backups/operations/{id}`; restore only through `POST /api/config/import` | admin | yes | legacy only |
| Cache flush | `POST /api/ca/cache-clear`; `DELETE /api/security-scan/cache`; `DELETE /api/decryption-exclusions` | admin / admin / operator | yes | legacy / React / both |
| Feed refresh | `POST /api/blocklist/feed/sync` (operator); `/api/security-scan/feeds/sync`, `/api/saas-feed/refresh`, `/api/security-scan/yara/reload`, `/api/mcp/servers/refresh` (admin) | – | yes | blocklist legacy only; mcp none; others both |
| CA rotation | `POST /api/ca/rotate` (two-step token); `POST /api/cluster/ca` | admin | yes | legacy only |
| Support bundle | `/api/support/bundles*`, recipients, retention, upload, telemetry | viewer to admin | yes | legacy only |
| Diagnostics | `POST /api/diagnose/{storage,upstream,dns,tls,cluster,etcd,config,support,all}` | operator | yes | both |
| Break-glass | `PUT /api/authpolicy/killswitch` (state read through `GET /api/authpolicy` `killSwitch`); `POST /api/auth/lockouts` (unlock); `POST /api/session-secret`; `POST /api/support/debug-level` | admin | yes | legacy only |
| Cluster / HA | `/api/cluster/{mode,ha,ha/promote,drain,revoke,tokens}` | admin | mode/ha via `auditAdd`; others yes | legacy only |
| Log purge | `POST /api/logs/purge` | admin | yes | both |
| Status (read-only) | `/healthz` (public, no GUI), `/api/dashboard/health`, `/api/diagnostics`, `/api/health/explain`, `/api/support/status`, `/api/cluster/status`, `/api/ca/status`, `/api/decryption/health`, `/api/cdr/health`, `/api/security-scan/status`, `/api/saas-feed/status`, `/api/urlcat/feed-status`, `/api/mcp/health`, `/api/governance/control-plane` | viewer | n/a | mostly both |

The React frontend covers no cluster, release, backup, config import/export/versions, CA, support or break-glass surface. These remain legacy-only.

## 5. Existing test infrastructure: what it proves and what it does not
| Test(s) | Proves | Does not prove |
|---|---|---|
| `apicontract_live_test.go` (Gate 3) + `internal/apicontract` | Every uiRoutes route+method has a classification row, there are no stale rows or phantom spec operations, documented rows exist in the spec, exemptions have not expired, and role/mutating/audit match uiRoutes. | That any GUI calls a route; that the handler body matches the spec. |
| `apicontract_conformance*_test.go`, `apicontract_request_*`, `apicontract_mutating_response_test.go` | Real handlers driven through httptest accept or reject request bodies and produce responses that match the schemas, for a representative subset of side-effect-free operations; RBAC conformance. | Whole-surface coverage; that accepted fields reach the engine (`ipList` passes a schema yet is ignored). |
| `apicontract_drift_test.go`, `apicontract_secrets_test.go` | The committed openapi.json/html bundles are current; no secret-like literals appear in the docs; secret-bearing properties are declared. | Runtime responses do not leak (handler output is not checked). |
| `ui_metadata_enforcement_test.go`, `ui_metadata_wildcard_route_test.go`, C1 lock tests | Metadata ⇄ mux parity and C2 enforcement semantics (role gate, unmatched paths). | GUI paths resolve to metadata (/api/requests was not caught). |
| `ui_e2e_smoke_test.go` (C5a), `d0_mutation_safety_test.go` | The full middleware chain over real HTTP: auth lifecycle, RBAC, an admin mutation plus audit, CSRF, body limit and rate limit on mutating methods. | Per-setting engine effect; GUI code. |
| `config_surfaces_test.go` | Every config struct field is claimed by the registry, the snapshot has caps, secret rows never enter rollback, and diff/apply/rollback round-trip. | That a GUI or API sets a given field. |
| `*_gui_test.go` (decexcl_tunables, release, saas_feed, support_upload), `*uicontract_test.go` (pac_exceptions, change_password), `cdr_ui_test.go`, `objects_enum_lockstep_test.go`, `decryptprofile_cert_contract_test.go`, `alerts_gui_parity_chaos_test.go` | String or AST scans of static/index.html or frontend sources pin specific panel IDs, endpoint strings and enum vocabularies against runtime constants. Some also drive the endpoint with real roles (e.g. tunables: viewer/operator PUT rejected, admin applies). Alerts: every fired alert event is subscribable in the GUI. | That the scanned JS actually executes the call; that the body is complete; anything outside the specific pinned panels. |
| `ui_mcp_ux*_e2e_test.go` (build tag `uie2e`) | Real legacy MCP rendering code in headless Chromium, with **synthetic intercepted** `/api/mcp/*` responses. | Backend behavior (responses are mocked). |
| `frontend/e2e/*.spec.ts` (Playwright, 34 files; `scripts/e2e-smoke.sh` builds and runs a real `culvert` binary; CI `frontend-verify.yml:151`) | React UI → real API → real server for the covered flows (auth, policy 2A-2D, PAC, upstream, CDR, decryption, URL categories, history/retention). 14 specs also use `page.route` for fault injection (e.g. history-2am.spec.ts:187). | The legacy GUI; flows where routes are mocked; data-plane effect (proxying behavior) beyond what the server's API reflects. |
| `frontend` vitest (71 `*.test.ts(x)`) | Decoders, client target gating, state machines and components with fixtures. | Any real route. |
| `types.gen.ts` + `frontend/scripts/check-generated-drift.sh` | React types are generated from openapi.yaml and checked for drift. | Path or method correctness of calls: only `objects.ts` imports `types.gen` (`components`), so request paths are untyped strings. |
| `policy_unknown_field_test.go` | Unknown rule keys are refused at every door. | Other settings handlers. |

**Gap:** no test asserts "every GUI call resolves to a live route+method", and none asserts "every decoded request field is read". The extractors in `tools/` show both checks are mechanically feasible.

## 6. Artifacts
- `gui_api_map.tsv`: the requested table. `react_gui_callsites` marks `(unwired)`.
- `gui_calls.tsv` / `gui_calls.json`: every call with file:line, method, path, resolved route, body keys.
- `legacy_calls_raw.tsv`, `react_calls_raw.tsv`: raw extractor output.
- `routes_meta.tsv`, `routes_reg.tsv`: uiRoutes rows and mux registrations.
- `handler_decodes.tsv`: per-handler decode sites, types and fields (`!unread` = never selector-read).
- `field_parity.tsv`: decoded vs GUI-sent per mutating route+method.
- `ops_inventory.tsv`: operational and status inventory.
- `body_mismatch.tsv`, `sent_fields.json`, `dist_api_lits.txt`: intermediates.
- `tools/{goext,godec,tsp}`: extractors (Go AST, go/packages, TypeScript compiler).
