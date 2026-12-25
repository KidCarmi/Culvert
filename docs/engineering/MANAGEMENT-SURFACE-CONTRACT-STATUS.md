# ADR-0066 Management Surface Contract: implementation status

The single authoritative status record for [ADR-0066](../adr/0066-management-surface-contract.md).
The design and its rationale stay in [MANAGEMENT-SURFACE-CONTRACT.md](MANAGEMENT-SURFACE-CONTRACT.md)
(cited below as §N). This file records what is **true on the tree and in hosted CI**, with evidence, and what
remains.

- **As of:** 2026-12-12, `main` at `f08d88eff468ea88301310d790a309d66d61133d` (merge of #2238).
- **Maintain it:** every ADR-0066 pull request updates the affected rows in the same change. Statuses:
  COMPLETE, PARTIAL, OPEN, BLOCKED, SUPERSEDED.
- **Evidence rule:** a status counts only executable evidence: a test name, `file:line`, or a hosted run on an
  exact SHA. A closed PR, a document, a manifest row or a green static checker alone is not completion.

## 1. Where things stand

| Area | Status | One line |
|---|---|---|
| Checker, manifest, baseline (W-PR1) | COMPLETE | `contractcheck surface -enforce -base HEAD` with the real frontend extract: sound, 0 problems, 1106 declarations |
| Real-product harness MGT-001 (W-PR3) | COMPLETE for its scope | 2 write rows, 2 secret rows, real CP→DP convergence, 11 self-test faults |
| Enforcing step behind `MSC_ENFORCE` (W-PR2) | PARTIAL | Built and shipped `"false"`. **Never ran in hosted CI** (§3) |
| Standing policies (W-PR2b) | PARTIAL | Mechanism complete; no signer key, no policy |
| Fleet consistency, RC2 / CLU-010 (W-RC2) | COMPLETE for the §3 handler list | 112 registered tests |
| Recovery policy visibility and write path (W-D3, AGT-020) | COMPLETE in code | Manifest debt for `maint.recovery.*` is stale (§7) |
| Hosted Product Contracts gate | **BLOCKED (owner)** | Every `pull_request_target` run since 2026-12-04 is `startup_failure` |
| Release from `main` | UNBLOCKED at source | #2299 merged as `6a2b9bf` (2026-12); the Security Release Gate advisories are fixed on main. A hosted gate run on main after the merge is still to be recorded |
| RC3, RC4, RC6, RC7 remediation | PARTIAL | RC3 ON MAIN (#2309, `7d6648f`); RC7 scrubber + CA-at-rest half ON MAIN (#2307, `6fddea2`); RC4 `ipList` + validate-before-apply ON MAIN (#2351, `aecdd01`), IP filter "Off" ON MAIN (#2379, `ab5cdd4`), CDR Audit tab ON MAIN (#2376, `8c3ed86`); RC6 SIGHUP half ON MAIN (#2382, `090ac43`); RC6 installer half in #2384 (unmerged; its `bootstrap` row awaits owner approval, digest `d11b5807988c984a7ba03b29a93e6ad0`) |

**Critical path to a blocking gate:** O1 → O2 → O3 → O4 → a green hosted run → O6 → O7 (§2). Engineering work
continues in parallel (§9).

## 2. Owner action package (owner-exclusive, in order)

Each item needs the repository owner's authority: the `main` ruleset "Culvert main — human merge only", repository
Actions settings, or the owner's private signing key. No agent may perform any of them, and no agent may hold or use
the key.

| # | Action | Why only the owner | Evidence |
|---|---|---|---|
| O1 | DONE: #2299 merged (`6a2b9bf`). Was: review and merge #2299 (head `791389b`) | `main` merges are owner-only (ruleset `update` rule) | Hosted CI on `791389b`: 51 pass, 0 fail. The 2 "cancelled" API checks belong to a superseded duplicate run (`48768897276`); the same jobs passed in `48768916307`. The Security Release Gate passed on the PR. Codex: no findings |
| O2 | Allow `pull_request_target` for **one** workflow (below) | Repository Actions policy | Run page annotation: "GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy." Last success 2026-12-01; first failure 2026-12-04 |
| O3 | Signer bootstrap PR, owner-authored (below) | Trust on first use: the checker reports it as `SIGNER BOOTSTRAP` (`internal/contracts/surface/governance.go:244-250`) | `contracts/approvals/allowed_signers` holds comments only |
| O4 | One signing round: the standing-policy digests, plus the governance digest of the PR that adds the `.sig` files | Owner key | §5 |
| O5 | Confirm one green hosted Product Contracts run whose surface verdict is `sound` | Observation (any PR after O2) | §6 |
| O6 | Merge the `MSC_ENFORCE: "true"` change, signing its governance digest | The workflow is governed: after O3, editing it needs a base-key signature | Prepared diff in §6 |
| O7 | Make "Gate · product contracts" a required status check | Ruleset settings | `main` has no required checks today (rules: deletion, non_fast_forward, update) |
| O8 | Optional: confirm the wording of CLU-010, MGT-001 and AGT-020 (`owner_approved`) | Wording ratification | All three are `owner_approved: false` |

### O2: the Actions event policy (narrowest allowance)

GitHub documents the event rule as the set of events it *permits*. A rule that names only `pull_request_target`
could therefore block other events in its target. Scope it to the one workflow, and observe it before enforcing:

1. Repository **Settings → Actions → Policies → New policy**.
2. Enforcement: **Evaluate** first.
3. Target: workflow path `.github/workflows/product-contracts.yml` only.
4. Restrict events: allow `pull_request_target`.
5. Open **Policy insights** and confirm that no other workflow's `push`, `pull_request` or `schedule` run is flagged.
   Then switch enforcement to **Active**.

**Do not** switch the workflow to `pull_request` or `workflow_run` to avoid this step. Under `pull_request` a PR runs
its own copy of the workflow, so it could edit the gate that judges it. Under `workflow_run` the gate needs
`statuses: write`. `PRODUCT-CONTRACTS.md` §8 (added by #2299) records the same reasoning. Fork PRs fail closed under
`actions/checkout` v7; do not add `allow-unsafe-pr-checkout`.

### O3: signer bootstrap

On a machine no agent environment can reach, preferably with a hardware-backed key:

```bash
ssh-keygen -t ed25519-sk -C "owner@culvert" -f ~/.ssh/culvert_owner_signing
```

(`-t ed25519` works when no security key is available.) Then, in a PR the owner authors **and** merges, append exactly
one line to `contracts/approvals/allowed_signers`, holding the **public** key:

```text
owner@culvert namespaces="culvert-mgmt-approval,culvert-standing-policy" ssh-ed25519-sk AAAA... owner@culvert
```

The same PR may add the two standing-policy files of §5, unsigned. An unsigned policy authorizes nothing; its digest
then appears as a `NOTE` in every run. While `MSC_ENFORCE` is `"false"`, the bootstrap `PROBLEM` does not block the
merge. Every later signer change, rotation included, needs a signature by a key that is already in the base list.

### O4: how to sign and verify

The checker prints the digest it needs: in the job summary, or locally with
`go run ./cmd/contractcheck surface -base origin/main`.

```bash
printf %s "$DIGEST" | ssh-keygen -Y sign -n culvert-mgmt-approval -f ~/.ssh/culvert_owner_signing > "contracts/approvals/$DIGEST.sig"
```

```bash
printf %s "$POLICY_DIGEST" | ssh-keygen -Y sign -n culvert-standing-policy -f ~/.ssh/culvert_owner_signing > "contracts/standing-policies/$POLICY_DIGEST.sig"
```

```bash
sh internal/contracts/surface/verify-approvals.sh contracts/approvals/allowed_signers contracts/approvals
```

```bash
sh internal/contracts/surface/verify-approvals.sh contracts/approvals/allowed_signers contracts/standing-policies culvert-standing-policy
```

Each verify command prints every digest whose signature verifies against the listed key. A digest binds one
transition from one base, so after a rebase the PR must be signed again.

## 3. Hosted CI and release health

| Item | State on 2026-12-12 | Evidence |
|---|---|---|
| Product Contracts (`impact` and `surface`) | **No hosted verdict since 2026-12-04**: every run is `startup_failure`, zero jobs | Workflow 418765055; latest run `48902299397` on `11db0bc`; cause quoted in O2 |
| Security Release Gate on `main` | FAIL on `f08d88e`: `CVE · trivy (source)` | Run `48650572162`. Auto-Tag Release and Release · Promote correctly refuse the SHA (run `48650572950`) |
| #2299 (fixes the gate at the source) | MERGED (`6a2b9bf`) | §2 O1. Also: `x/net` 0.65, `goxmldsig` 1.6.1 (reachable via SAML), toolchain `go1.27.5` (6 reachable stdlib advisories), `go-jose/v3` removed |
| Registered-test skip evidence (`contractcheck skips`) | Wired and green on #2238's head `317aecd` | `qa-race-shards.yml` `race-verdict`; `TestQARaceShards_RegisteredTestsNeverSkip` |
| Shuffled determinism budget (Deep PR gate, QA push gate) | **MERGED** (#2355 → `b850c94`, 2026-12-16) | The root package took 1150–1193s of the 1200s `-timeout` in passing runs (main push run `49262994856`: 1151.4s), so runs on #2331 (`49863858496`, 1200.255s) and #2335 (`49863809311`) timed out with no stuck test and no `--- FAIL`. #2355 raises `-timeout` to 35m and job `timeout-minutes` to 40 in both gates, with the tests, `-count`, `-shuffle` and seed unchanged. On #2355's own run (`08ac5ad`), the root package took 1089.8s under `-timeout=35m`, and CI was green (40 pass, 0 fail) |
| Frontend `npm audit --audit-level=high` | **MERGED** (#2356 → `386d1b4`, 2026-12-16); open PR heads pick it up by merging main | GHSA-p4f5-76q4-ffq7 (critical, Vite dev-server remote code execution) covers `vite` 8.3.0–8.3.6, and main pins 8.3.5. #2356 moves it to 8.3.8, the newest release in the 8.3 line; the lockfile moves only what Vite requires (rolldown 1.2.19 and its bindings, postcss, source-map-js), and `dist` is regenerated. With the pinned node 24.19.0 / npm 11.17.0: `npm run verify` passed all 9 gates (792 tests), audit exit 0 (was 1), and two determinism builds were byte-identical. Seen on #2354 (`c2d0878`) and #2357 (`5976be9`). Remaining Dependabot alerts on main (glob #60/#92, minimatch #51/#79/#93; low/medium, frontend dev tooling) are not fixable by update: `license-checker-rseidelsohn@5.0.1` pins them (Dependabot job: `security_update_not_possible`). Below the `high` audit bar; out of ADR-0066 scope |

## 4. PR dependency map

```text
ADR-0066:   #2182 → #2184 → #2203 → #2222 → #2235 → #2245 ┐
CLU-010:    #2187 → #2192 → #2216 → #2243                  ├→ #2238 (merged 2026-12-10, f08d88e)
W-D3:       #2116, #2183 → #2244                           ┘
Merged:     #2299 (release gate)          ── O1 done
            #2331 (discovery channels, 94a47b2), #2332 (kind guard, 8d7e822), #2326 (evidence protection, b395866)
Merged:     #2291 (SSL-bypass/DPI default-boot persistence), through #2454 (`57e46d0`)
Merged:     #2306 (MGT-001 restarts phase, `aaf091e`)
Merged:     #2327 (backup paths) with #2330 (data-path probes), `6f9f7dc`
            #2472 (checker: a bound struct reached through an alias), `a130307`; #2310 through #2469
            #2333 (admin-settings schema owner), `cc6c4da`
            #2336 (admission restore decision; IP-filter mode and rate-limit rows), `2447f02`
            #2338 (3a, default-action owner), `952c76b`
            #2497 (3b, the default-action row), `92047b4`
            #2335 (invariant crawler), `38a4385`
Open:       #2329 (T3 internal invariants, draft: needs the owner's signature)
Merge order: #2306 (done)
             → #2330 with #2327 (done) → #2472 (done) → #2333 (done) → #2336 (done) → #2338 (3a, done)
             → #2497 (3b, default-action row, done)
             #2326 merged FIRST on the owner's instruction (2026-12-18), not last as planned. It freezes base harness
             statements, so a change that edits them needs a new MGT-001 record approved by an owner signature over the
             harness digest. #2336 and 3b therefore keep their engines in files of their own and edit no harness
             statement, so neither asks for a signature. Owner signing is still not set up (O3).
             3b was rebuilt on main; `claude/adr0066-default-action-row` (28ab23e) is superseded and must not merge.
             #2327 retargets to main after #2306. #2308, #2309, #2310, #2329, #2334, #2335 are independent of
             the chain. #2335 merged main after #2326 (`9d43424`, and again 2026-12-25; registry `forbids` and threat row, both sides kept).
             RC4 IP filter: #2351 → #2309 → #2379 (all three change `apiSecurity`; see the RC4 row).
             #2339 (test-only HA determinism fix) is independent and unblocks this PR's Deep gate once on main.
Related:    #2191 ADR-0067 (operator recovery workflow), ADR-0063 PRs (#2186, #2188, #2189, #2190, #2193, #2201, #2253)
```

### Workstreams in flight (evidence on these branches is NOT evidence on main)

| Workstream | Branch | Base | Scope | State |
|---|---|---|---|---|
| MGT-001 restarts phase | `claude/busy-clarke-4zq51h` (#2306) | main | Tests, contracts, docs; no runtime change | **MERGED 2026-12-23 as `aaf091e`** (owner instruction; head `9532f8b`) |
| RC7 redaction reachability | `claude/adr0066-rc7-redaction` (#2307) | main | Scrubber gaps, CA at-rest warning | **MERGED 2026-12-25 as `6fddea2`** (owner instruction; head `054d338`). Both assumptions rechecked on main: every CA bundle write and read still goes through `SaveCA`/`LoadCA`, and no secret env name added since escapes the scrubber. One correction: the `root_ca` advice told every operator to force a rotation, which replaces a CA their own PKI issued; it now offers uploading the same pair again (test fails on the old text). Not covered: the store field `threat_feed_urlhaus_auth_key` (#2481), because a new keyword is a new DLP block class, the owner's decision |
| Leaked IdP watchdog in the root test package | `claude/adr0066-idp-watchdog-leak` (#2308) | main | Test infrastructure (§10 race run) | MERGED (`6f2aff12b`) |
| RC3 saved sentinels | `claude/adr0066-rc3-saved-sentinels` (#2309) | main | Runtime fix, failing-first; per-setting model (owner decision) | **MERGED 2026-12-22 as `7d6648f`** (owner instruction; head `dd2bc20`). Independent review of the rework (no Critical/High) fixed: reload now agrees with restart, a standby stamps adopted markers only at promotion, `ui_sans_saved` split out, claim ordering, mutation gaps. A claim is dropped when the control plane owns the setting (CFG-001; failing-first). The `internal_invariant` row was moved out of #2309 on 2026-12-21 to `claude/adr0066-rc3-classification`, to merge only once signed (digest `bbbcfacc3f4570ba213348b675bd283e`) |
| Surface gate: `Authority` field and ownership readers | `claude/msc-authority-field` (#2439) | main | The gate refused every invariant claim on a registry row after #2409 added a field it did not know; three ownership readers were not provably read-only. Field classified, schema test added (failing-first), readers return values | **MERGED 2026-12-23 as `73e7dd7`, unsigned by explicit owner choice** (head `d2e6e7d`; no signer key exists yet, so the merge is the approval and the gate will not ask again). Was: PR open; governance digest `d0c46c2ec169456f8e7a87aa78ab793d` from base `b94abb4`. The digest binds the base commit, so it changes with every commit on main; no signer key is installed, so today nobody can sign it |
| W-D3 stale debt | `claude/adr0066-wd3-debt` (#2310) | main | Manifest and tests; debt 8 → 7 | PR open, CI green, Codex clean |
| Data-path probes (DPI, SSL bypass) | `claude/adr0066-mgt001-datapath-v2` (#2330) | main | Tests through the real proxy listener; needs two owner approvals (harness record and checker change; digests in the PR body, they change with main) | **Merged** `6f9f7dc` (2026-12-23) with #2327. Owner chose an unsigned merge and `advanced_admin` for `proxy.security.ssl_bypass` (2026-12-23). Codex clean at its first head. The default-action row is deferred: see "Reader wall" below |
| Backup/restore of configured state paths | `claude/adr0066-backup-paths` (#2327) | main | Example config, diagnostics row (10 settings), upgrade steps, round-trip tests | **Merged** `6f9f7dc` (2026-12-23). Reworked on `82d56dc`: main now keeps cluster state and URL categories under the data dir by default (#2303, #2284), so the row has no exemptions and names an upgraded node's cluster state still in its working directory. Roster-wall fix pushed (`5305da2`): the roster entry is shown to admins only; below admin the row omits it, or is dropped when it was the only entry (verdict recomputed). Failing-first wall test, 4 mutations killed, `buildOperatorContract` funlen unchanged (52). Fast PR Gate re-dispatched |
| §16.6 owner-accessor and assertion-fingerprint checks | `claude/adr0066-evidence-protection` (#2326, **merged to main** `b395866`, 2026-12-18) | main | Checker (governed) | PR open. Every adversarial-review finding and the Codex finding (`maps`/`slices` mutators treated as pure) fixed fail-closed with failing-first tests. After #2331 landed: main merged in (`747553d`; `gateBase()` keeps both sides' fixture entries), then `df17214` splits `surfaceInput`: each parent sat at cyclop 15 and the merge made 16, which the gate's `--new-from-rev` cannot see. Contracts tests pass, lint 0 (gate and full). Merges after #2330. Must merge before `MSC_ENFORCE` |
| T3 internal invariants | `claude/adr0066-t3-internal-invariants` (#2329, draft) | main | Manifest only: 4 of 17 candidates moved (`snapshot_digest`, `snapshot_provenance_tag`, `snapshot_updated_at`, `admin_settings_schema`; baseline 432 → 428); 13 excluded on evidence (an admin route reads or writes them, or operator docs name them) | Draft until the owner signs `ec0b32f41493692a120fe551c2a113c9` (`proxy.internal.config_snapshot_commit_stamp`) and `0935921adbf101b2a9ee06a4d74a0d10` (`proxy.internal.admin_settings_schema_marker`); the earlier `a0cfdb91…` and `aeb4b40c…` are void. Refreshed 2026-12-25: `saas_store_schema_version` dropped, because `GET /api/saas-feed/settings` quotes it when the stored schema is newer than the binary supports (found by #2335); both rationales re-verified against current source and written with function names instead of line numbers |
| `internal_invariant` kind guard | `claude/adr0066-invariant-kind-guard` (#2332, **merged to main** `8d7e822`, 2026-12-18) | main | Checker (governed): refuse `internal_invariant` for a `kindConfig` row or one with export/import/rollback/cluster bindings (the gap #2329's NC2 showed); exact field sets, a rename fails closed | PR open; main merged in after #2331 (`50abc6b`: `Decl` keeps `Doors` and main's `Variants`/`Store`/`Governor`/`Secret`, dedupe merges both); contracts tests pass, lint 0. Needs a signature on the digest recomputed at the merged head. Residual gap (an invariant exposed by another GET field) closed behaviourally by the crawler row below |
| Deployment-artifact discovery (§16.7 channel 1) | `claude/adr0066-discovery-deploy` (#2331) | main | Checker (governed): Compose, Dockerfile, systemd; occurrences resolve onto existing flag and env declarations | **Merged to main** (`94a47b2`, 2026-12-18, owner's instruction), with all four channels folded in via #2366. 103 occurrences, 0 unknown flags. New: `TZ` (to the expansion file for owner classification) and in-container `HA_TOKEN` (removed: the guard reads `CULVERT_HA_TOKEN`, same value). PR open, CI green. Expansion file `contracts/management-surface-expansions.yaml` (governed, shrink-only, owner/reason/expiry, never debt). Fix round done (`0906ef5`): 3 Codex and 8 independent-review findings (no High) fixed failing-first; once on base the expansion file can only be emptied, never deleted, and cannot be re-introduced once the channel exists. CI green, threads resolved. Needs a signature, digest `8269ecbef5c8e1a96b7214f987d594dd` |
| Reader wall stage 1: `internal/adminsettings` decode | `claude/adr0066-adminsettings-decode` | main | Runtime refactor, behaviour-preserving: pure Decode/Load, root aliases, golden wire test | **MERGED 2026-12-23 as `cc6c4da`** (#2333). Its move hides the struct from the JSON store channel, which landed later (#2366): 11 → 491 problems on `6f9f7dc`, so the alias-binding checker change went first (#2472, unsigned on the owner's instruction). On `a130307` it shows main's 11. Fixture now 80 keys, differential 581 inputs. At its first head: 72-key golden fixture, 525-input differential (identical accept/refuse), 7 mutations killed, #2326's reader rule accepts an `adminsettings.Load` reader (0 problems) |
| Reader wall stage 2: admission apply decision | `claude/adr0066-reader-wall-admission` (#2336) | main | Runtime refactor (behaviour-preserving): `IPFilter.ApplySaved`/`RateLimiter.ApplySaved` own the whole restore decision, RC3 saved markers included; used by start-up and the MGT-001 reader. Rows `ip_filter_mode` and `rate_limit_rpm`, both `Traffic` with a probe through the real proxy | **MERGED 2026-12-23 as `2447f02`** (owner instruction, which approved `advanced_admin` for both rows). 19,200-case differential, 0 differences; every self-test fault caught; both rows fail when the proxy's IP-filter and rate-limit checks are compiled out. Hosted CI caught the probes leaving client ports in TIME_WAIT (a SOCKS5 listener test then failed on the same host, 15 of 40 runs locally); probe connections now reset on close, with a test that fails without it. Surface gate: main's own problems, none added, so no signature. `ip_list`/`rate_limit_exempt` unbound (the audit detail cannot identify the added value) |
| Reader wall stage 3a: default-action owner type | `claude/adr0066-default-action-owner` (#2338) | main | Runtime refactor (behaviour-preserving): `internal/defaultaction.Word` (lock-free, same packed word) and pure `Decide`; POL-002/003/007 code paths widened with `amended` records | **MERGED 2026-12-23 as `952c76b`** (owner instruction). 111,724-input differential (0 differences); 122 read sites compile to the same `MOVQ; BTL $0`; benchmarks noise only; 14/14 mutations killed |
| Reader wall stage 3b: default-action MGT-001 row | `claude/busy-clarke-4zq51h` (replaces `claude/adr0066-default-action-row`, 28ab23e) | main | Tests, manifest and API annotation only: row `proxy.policy.default_action`, `Traffic`, probed by a CONNECT no rule matches through the real proxy; empty stored value with and without rules through the proxy (POL-002) | **MERGED 2026-12-25 as `92047b4`** (#2497; owner instruction, which approved `advanced_admin`). Every self-test fault caught; 5 product mutants fail the row (proxy branch always allow, always deny, no save, no audit entry, no handler role check). The no-write and divergence guards the first version added to the harness for every row are a test of this row's readers instead (`TestManagementSurfaceDefaultAction_ReadersFollowTheFile`, 3 defective readers as controls), so no harness statement changes and no signature is asked. Surface gate: main's own problems, none added |
| Internal invariants never returned by a GET | `claude/adr0066-invariant-crawler` (#2335; main merged in `9d43424` after #2326: registry gate records the amended MGT-001 invariant, #2326's harness guard does not flag the new test file, tests pass, lint 0) | main | Test (MGT-001 amended): seeds every manifest `internal_invariant` field through its real owner door, crawls every GET; unseedable fields fail closed; a detector control per seeded owner (`snapshot_version`, `traffic_key_rotation_seq`) proves the chain on main | **MERGED 2026-12-25 as `38a4385`** (owner instruction; full CI green at `ebecfbf`). Failing-first: classifying `snapshot_version` fails naming `GET /api/cluster/convergence`; `traffic_key_rotation_seq` is really disclosed (confirms #2329's exclusion). Known gap: `snapshot_lineage` (HA-only copy) |
| HA join-token material in the audit log (RC7) | `claude/adr0066-ha-token-audit` (#2334) | main | Runtime fix: `cluster.ha-enable` named the token by its first 8 hex chars (viewer-readable audit); now `token_sha256=<16 hex>` | **MERGED 2026-12-23 on main through the owner's batch PR #2454 (`57e46d0`)** |
| Test infrastructure: HA promise test order dependence | `claude/ha-promise-alert-isolation` (#2339) | main | Test-only: `go alerts.Fire` reads the global sink at delivery time, so an earlier test's page was counted (Deep determinism red on #2306 `7253b57`); the test now counts only pages for its own leader address, plus an attribution guard and a deterministic straggler harness | PR open. Harness: 50/50 failures on main, 0/50 fixed; mutation (standby pages while promised) caught `paged=7`; 1340/1340 focused `-race -shuffle` |
| Test infrastructure: Chaos87 held-fetch wait race | `claude/chaos87-held-fetch-race` (#2380) | main | Test-only: `chaos87WaitForHeldFetch` read its `hits` baseline after the caller started the fetching goroutine, so a fetch already on the wire was in the baseline and the helper waited for a second one the hold never releases (Deep determinism red on #2306 `89a9d8f`, seed `1797594667055657647`). The server now counts requests blocked on the current hold; the helper waits for that count. All four callers had the same ordering | MERGED (on main). Failing first: a 500ms delay before the wait fails on main with the CI message; passes with the fix, with and without the delay; Chaos87 family `-race -shuffle=on -count=3` pass |
| RC6: SIGHUP reload audit, version and fleet publish | `claude/adr0066-rc6-sighup-audit` (#2382) | main | Observed before/after posture around `applyHotReload`; audit always, version + publish on a distributed change; composes with #2309's reload skips (no overlapping lines). Codex P2s fixed in `de69c96`: an inline YAML upstream password change (held in `yamlSecret`, never `Credential`) is named through `upstream.SameInlineSecret`, a constant-time in-memory comparison (no hash: an unsalted digest of a short password is brute-forceable offline); a blocklist-mode change is audited and versioned, not published (as `apiBlocklistMode`) | MERGED (`090ac43`, owner instruction). Failing first on `b395866` (3/3), and on `41c336d` for both P2s; 7 tests pass; 9 mutations killed; `-race -shuffle` over reload/publish/version/upstream/HA/start-up tests pass; gate lint 0; full complexity pass shows nothing in the changed functions |
| Blocklist reload never reverts the mode | `claude/blocklist-mode-reload-revert` (#2383) | main | Found while fixing #2382's blocklist-mode P2. `blocklist.Store.Load` could only switch TO allow, so reverting the `.mode` sidecar and sending SIGHUP kept the allowlist (fails closed, over-blocking) until a restart. A reload now applies the sidecar as a cold start does; an unreadable sidecar keeps the running mode; `Load` writes mode and path under the lock (a data race against `IsBlocked`) | **MERGED** (#2383 → `a02d338`, 2026-12-19, on the owner's instruction). Failing first on `090ac43`: reload runs "allow" where a restart runs "block"; DATA RACE; the extended RC6 test. Package `-race -shuffle` pass; lint 0; no contract code path |
| RC6: installer trust overrides leave a trace | `claude/adr0066-rc6-install-posture` (#2384) | main | `scripts/install.sh` records the NAMES of the 10 trust overrides each run set (never values; an empty list proves none), before its first trust decision, in `$INSTALL_DIR/.install-posture.jsonl`, and copies it to `/data/install_posture.jsonl`. `GET /api/diagnostics` shows `install_trust_override` (warn; "a re-run does not undo it") or `install_posture_unreadable`. Acknowledged on the host only, never from the admin API. New row `proxy.bootstrap.install_posture` (`bootstrap`) | PR open (head `2b9cab7` = `2a1be74` + main with #2385 and #2391; CHANGELOG conflict resolved keeping both entries; installer tests pass on the merged tree). **Owner:** approve the `bootstrap` row, digest `d11b5807988c984a7ba03b29a93e6ad0` (not self-authorized). Independent review: 2 material findings (a planted link written through as root; a remediation that erased the trace while the artifacts stayed) plus 5 minor, all fixed failing-first. Owner decisions surfaced: tag `CULVERT_GO_IMAGE` in the expansions file; whether `break_glass` should admit installer claims; the standalone maint installer's own overrides; its `:latest` default (F4) |
| SEC-INSTALL-VOLLINK-1: installer root I/O through links in the proxy-data volume | `claude/install-volume-link-hardening` (#2385) | main | Pre-existing, found while hardening #2384. The volume is written by the proxy container (`USER proxy`). `persist_bootstrap_decision` (root `cp` into it) wrote through a planted link onto the host and chmod-ed the target 0644. `stage_rollback_floor` (root `cp` out of it, then chown) copied a host file the link named into a directory the invoking user owns. Fix: stage privately with `cp -P`, publish with `cp -P -T --remove-destination --preserve=mode` (no path-based chmod); a tampered floor fails the resolution closed instead of reading as "no floor"; the floor read is bounded by `timeout` | **MERGED** (#2385 → `97e5b62`, 2026-12-19, on the owner's instruction; `cdf173c` all checks green). Failing first on main (write-through, chmod, host-file copy, no fail-closed). Independent review proved two more cases on the first fix (a raceable chmod, won 40 out of 40 times; a link to a directory written into), both fixed failing-first; the same two were then fixed in #2384 (`ca068fe`). The `.floor.*` staging-dir leak the review found (assigned inside `$(...)`, so never cleaned up) is fixed failing-first in `cdf173c` |
| T1 YARA: fail-closed posture applied per string inverts under `not` | `claude/yara-fail-closed-negation` (#2395) | main | Security. A regex string that timed out, was skipped at the in-flight cap, or panicked was resolved to "hit"/"miss" before the condition: for `$a and not $re`, `fail_closed` admitted the body. Now each posture assumes its own side's worst case for the RULE (exhaustive over ≤8 undetermined strings, sound Kleene fallback); conditions without `not` unchanged. `fail_open_with_alert` timeout/panic now alerts. | **MERGED 2026-12-23 on main through the owner's batch PR #2458 (`5f3ca95`)**. Was: PR open. Failing first on main (6 behavioural tests). Independent review demonstrated 3 defects in the first cut (mixed postures, Kleene incompleteness, flaky alert tests: 3039/6000), all fixed (`fd11d81`); head `c279558` = `fd11d81` + main with #2391 (CHANGELOG conflict resolved keeping both). Follow-up: the quantifier parse defect, #2396 below |
| T1 YARA: `any of them` / `all of them` swallowed the rest of the condition | `claude/yara-quantifier-in-expression` (#2396, stacked on #2395) | main | Pre-existing. A condition merely CONTAINING a quantifier took the quantifier fast path: `any of them and not $benign` fired on excluded content, `all of them or $critical` never fired on `$critical` alone, `not any of them` inverted. A quantifier is now an operand; only the bare form (parentheses allowed) is fast-pathed. Conditions with operands the engine does not support (`filesize`, `uint16`, `#a`, modules) keep their old behaviour and are now logged at load | **MERGED 2026-12-23 on main through the owner's batch PR #2458 (`5f3ca95`)**. Was: PR open (head `866683f`). Failing first on main (8 cases). Independent review found a regression in the first cut (unsupported-operand quantifier rules stopped firing), a lost fast path for `( any of them )` and a test that pinned nothing; all three fixed and failing first on the reviewed commit. Package lint 0 (main 1: `parseYARARule` gocognit) |
| T1 YARA: unvalidated load; partial PUT disables the engine | `claude/yara-settings-load-validation` (#2394) | main | Persisted `yara_*` values now held to the PUT's bounds (refused individually, logged, surfaced on `yara_engine_posture`); PUT decodes pointer fields, omitted = keep, merged result validated under the fence. OpenAPI description only (an enum trips the blocking oasdiff gate). | **MERGED 2026-12-23 on main through the owner's batch PR #2458 (`5f3ca95`)**. Was: PR open. Failing first on main (`max_inflight=1000000`, `timeout_secs=3600`, `"FAIL_OPEN"` installed; partial PUT set `enabled=false`) |
| Legacy-LDAP cutover save snapshots defaults before appliers run | `claude/admin-settings-cutover-save-race` (#2393) | main | Found by the T1 audit. `applyLegacyLDAPRetirement` persisted (omnibus save of LIVE globals) before 8 later appliers ran: network/trusted proxies/upstream pool, YARA, decompression ratio, auto-exclude, support retention, policy learning, redact hosts, rewrite identities; the next restart reverted them. Moved last. | **MERGED** (#2393 → `a14cc55`, 2026-12-19, on the owner's instruction; `99ce341` all checks green). Failing first deterministically via a test-only save seam (10/10); negative control: no save when the file records the cutover |
| Test infrastructure: config-generations control vs leftover admin save | `claude/config-gens-control-inflight-save` (#2392) | main | Test-only. `TestConfigStoreGenerations_UnarmedIsTheOldBehaviour` failed #2306's Deep determinism (seed `1797667107350358335`): an earlier test's detached admin-settings save was outstanding, and `configStoresDurableNow` is false while one is. Setup now drains them. | **MERGED** (#2392 → `8ba36b4`, 2026-12-19, on the owner's instruction; `f140dc4` all checks green). Failing first deterministically on main (one held real save) |
| T1 SaaS feed: one authority and one meaning per writer; unhonourable config fails closed | `claude/saas-feed-rollback-import-integrity` (#2401) | main | Rollback on a managed DP overwrote and persisted the CP's feed settings and category overrides (feed then waited for authority); rollback/import did not wake the scheduler; a huge refresh wrapped to the 1h minimum; a newer feed-store schema enabled the feed and the next save erased its URL, the scheduler bypassed the first fix, a newer-schema node could not be reconfigured, a non-resolving CP published `enabled=true`; a legacy-mirror node's export was refused by its own import. CFG-001 amended (ownership-boundary correction, owner direction) | MERGED 2026-12-21 as `e50d74a` (owner instruction; head `baac759`, full CI green against main `6da9cd3`). Earlier head `b24dde4`: a second independent review proved 2 more defects, both failing first and fixed: an adopted CP feed config stayed off on a newer-schema DP, and rollback to a version captured while the feed config was unresolvable enabled the feed; capture and export now fail closed). 5 audit + 4 independent-review defects, each failing first on main; `TestConfigSurfaces_RollbackRoundTripOnManagedDataPlane` fails on main for 4 CP-owned rows, every node-owned row round-trips. Lint 0; full-tree complexity identical to main (47/47); registered tests of the 7 touched contracts pass; `contractcheck validate` sound |
| T0 admin plane A5: rate-limit exemptions lost on restart while the limit is off | `claude/rate-limit-exemptions-restore` (#2402) | main | Exemptions saved with rate limiting off were dropped at start, erased by the next save and wiped fleet-wide (the field is wire-wipe-capable). `applyAdminRateLimit` now restores them whatever the saved limit. CLU-010's recorded exception narrowed with an `amended:` record (not owner-approved wording) | **MERGED 2026-12-23 as `66f11f1`** (owner instruction; head `dcae6b4`). Was: PR open (`568cf93`). Fails first on #2309's head; 158 related tests `-race` ok; CLU-010 registered tests ok; lint 0 |
| T0 admin plane A2+A3 (F11): UI allow-list self-lockout; failed save answered 200 | `claude/ui-allow-ips-durable-lockout` (#2404) | main | A list excluding the caller's own guard-visible IP is refused 409 (shared predicate with the guard, so they cannot disagree); the save is synchronous, a failure answers 500 and audits `.unpersisted`. Legacy dialog text corrected. A cleared list survives restart only with #2309's `UIAllowIPsSaved` (independent review; documented, not duplicated) | **MERGED 2026-12-22 as `8b05324`** (owner instruction; head `60ef32c`). Was: PR open (`1889b0e`). 6 tests fail on main, 2 controls pass; independent review: no blocking defect; lint 0; full-tree complexity 47 = main |
| T0 traffic D1 (F13): CP in blocklist allow mode inverts every DP | `claude/blocklist-mode-snapshot` (#2407) | main | The snapshot carried the blocklist but not its mode. New optional `blocklist_mode` field, list and mode installed in one critical section, mode-changing delta declined to the full path, mode door publishes on a CP and is refused 409 on a managed DP. CLU-010 amended (strengthening; one registered test edited on purpose). Older DPs ignore the field and stay inverted until upgraded | **MERGED 2026-12-20 as `3f7202f`** (owner instruction). Post-merge main run: the race shards were cancelled by the next push to main (verdict red from cancellation, not a test failure); re-check on the current main head.  PR open. Security-invariant fix `59d82c9`: list, mode and exceptions (`blocklist_always_allowed`, a CLU-010 owner list) installed together; local writers bounded on a managed DP; exception doors 409 on a DP. Independent review: F2/F3/F4/B1/B2 fixed, F1 (local removals) left to #2409's gate, F5 accepted. Hosted race shards then found two defects of that fix, both fixed in `b13f6c2`: the exceptions door's role guard was not terminating (C1.6 wall), and the golden snapshot needed regenerating for the deliberate no-omitempty field (precedent `5e7fd77`). Merge order: #2407 to main first; #2409 then reconciles `manualSynced` with `ApplyControlPlane` and gives `blocklist_mode`/`blocklist_exceptions` CP authority |
| T0 traffic D2: SIGHUP overrides admin-owned rewrite rules | `claude/sighup-rewrite-admin-owned` (#2405) | main | A reload replaced rewrite rules an admin owns (saved-authoritative), and the next save persisted the YAML set. Reload now applies YAML rules only when the admin does not own them, with the same predicate as start-up | **MERGED 2026-12-23 as `b94abb4`** (owner instruction; head `0d4780a`). Was: PR open, head `47b8a7c`, all checks green; 4 tests fail first, control passes; lint 0 |
| CFG-001 (systemic): one configuration-ownership model on every managed-DP mutation path; folds in T0 A4 + D3 | `claude/cfg001-dp-ownership` (#2409; was stacked on #2401, retargeted to main after its merge; includes the former `claude/managed-dp-refuses-local-writes`) | main | Owner direction 2026-12-19 supersedes #2401's feed-only exception. The config-surface registry gains an `Authority` column (node / control plane / split), distinct from runtime store ownership; a synced row without one is treated as governed. One view (`localAuthority.mayChange`) drives: a route-table middleware (completeness derived from `haRouteClasses`) refusing whole-route governed writes 409; handler backstops for mixed doors (blocklist, PAC exclusions, OTLP endpoint, IdP); import, which refuses an unauthorized change before any decode, persistence or audit with an operator message, and drops equal governed sections; rollback, which keeps governed rows, fully restores node-owned rows, and reports both in preview and result (`held_by_control_plane`); SIGHUP, which holds the distributed part. CFG-001 amended (second record) | MERGED 2026-12-21 as `933559e` (owner instruction; head `ff5a491`, full CI green on main `e50d74a`: 41 success, 49 skipped by path, 0 failed; Fast, Deep, QA and Security gates APPROVED; Admin-UI RBAC green on re-run after a browser-install 403). Main had since gained only #2438 (`roadmap/CI-REDESIGN.md`, no code). `b598d2b` merged main `e50d74a` (tree identical to `acbf528`); `ff5a491` removed `backupCarriesSaaSFeed`, dead once CFG-001's central check replaced #2401's feed-only import refusal (Deep staticcheck U1000, first seen when qualified against main; full-tree staticcheck 2026.2.2 exit 0). Earlier head `81625b3` (merge `59adf76` of #2401 with main and #2407, then the five-decision CFG-001 `amended:` record, decision-2 route notes and the allow-mode `manualSynced` regression tests, each failing first against the naive merge).  PR open, head `026d8de`, CI running. Failing first: 8 behaviour tests on the pre-change tree, 5 review regressions on `4a1e874`. 20 mutants killed. Independent review: 10 findings, 9 fixed failing-first, 1 escalated (§5). Lint 0; full-tree complexity 61 vs main 62 (none worse); 156 registered root tests of 14 touched contracts pass; `contractcheck validate` 63 sound; `apibundle -check` up to date |
| CFG-001 decision 2: local intelligence provenance (blocklist local feeds, threat feed) | `claude/local-intel-provenance` (#2411, was stacked on #2407) | main | A local feed that also listed a CP host took its attribution, so purging the feed unblocked the CP's host (real route, failing first: 3 purged where 1 was the feed's). On a governed store CP-supplied entries are the CP's; local merges never stamp an unattributed listed entry; unattributed cleanup removes nothing (no invented provenance, decision 3); block-mode installs/deltas keep attributed local restrictions; allow mode enforces none; last-good excludes local entries. Threat feed: a local refresh never takes a `cluster-sync` entry. CLU-010 amended (strengthening), 11 tests | **MERGED 2026-12-20 as `aa79997`** (owner instruction; main with #2414 merged in at `ca6f6af`, full CI 36/0).  Retargeted to main; head `a64372a`. Hosted race shard 2+3 found a test-only data race (detached admin-settings save outliving the test cleanup), reproduced 1/30 under `-race`, fixed by draining `adminSettingsSaveWG`, 0/60 after.  PR open. Independent review: no correctness/security defect; should-fix (O(N) work under the write lock, 1.49 s request stall at 1M+1M) fixed: planned under the read lock with a mutation generation, 13 ms measured; nits fixed |
| CFG-001 decision 4: MCP stays with the signed cpdp contract | `claude/cfg001-mcp-conformance` (#2412; MERGED 2026-12-21 as `4b8682c`, owner instruction; head `71cf458`, full CI green against main `933559e`) | main | Tests and a CFG-001 `amended:` record only: 7 cross-contract conformance tests derived from `uiRoutes`, the `*cpdp.Envelope` snapshot fields, the registry, `dpRouteGates` and the whole-value call graph; every MCP writer is deferred to cpdp, no CFG-001 path reaches MCP state, the node-local kill switch only narrows. Node-local MCP stores overlapping the signed payload recorded for the MCP owner | PR open; lint 0 |
| CFG-001 decision 5: snapshot presence (absent / explicit empty / unsupported / disabled) | `claude/snapshot-presence-explicit` (#2414) | main | `proxy_base_url`, `trust_forwarded_headers`, `otlp_endpoint` and the threat-feed map pair conflated absent with disabled (`omitempty`). A `presence_explicit` capability marker a current CP always sets; with it nil keeps last-known and an explicit value (incl. `""`/`false`/`{}`) applies; without it (older CP, "unsupported") the legacy meaning stands, because an older CP's omission encoded "disabled" (OTLP stop included). A threat feed holding nothing is sent as absent, never as a fleet clear. Current fleets see no behaviour change. `blocked_hosts`, `ip_filter_mode`, `ip_list`, `rate_limit_rpm` have no `omitempty`: absent is latent (malformed input only), recorded not changed | **MERGED 2026-12-20 as `8d016a7`** (owner instruction).  Head `a42111f` (main with #2407 merged in; golden regenerated, both CLU-010 records kept). Full CI green on `d6f09ef`.  PR open, head `9d982dd`. 27 subtests fail first on main, legacy controls pass; mutations killed; independent review: nothing material, 2 wording nits fixed. Conflicts with #2407/#2413 on the golden and CLU-010: whichever merges second reconciles |
| CFG-001 decision 1 (part): DPI bypass hosts CP-owned | `claude/dpi-bypass-cp-owned` (#2413, was stacked on #2407) | main | A DP's own bypass host skipped the CP's distributed DPI. `dpi_bypass_hosts` (CLU-010 owner list) installed atomically with the patterns; the governed scanner refuses every local addition and, once the CP asserted, every change (door, alias, import, rollback reach the same store refusal); GET carries `editable`, GUI read-only on a managed DP. CLU-010 amended, 20 tests | **MERGED 2026-12-20 as `6da9cd3`** (owner instruction; main with #2414 and #2411 merged in at `eb948ad`, golden re-pinned `0e700027…7274`, full CI 39/0).  Retargeted to main; head `7e986f2`. Hosted frontend gate: committed `frontend/dist` not rebuilt after the DpiTab change; rebuilt (the same toolchain reproduces main's dist with no drift).  PR open, head `8011aaa`. 12 failures first; 18 mutants killed. Independent review: 2 should-fix fixed failing first (an unrelated pattern edit published an unrestored empty bypass list as a fleet clear; GUI ownership signal). Left to #2409: DPI pattern import/rollback on a managed DP, uniform refusal presentation |
| RC4: `POST /api/security` `ipList` ignored; rejected body partially applied | `claude/adr0066-rc4-security-iplist` (#2351) | main | Validate whole body before applying; `ipList` full replace through one admission owner call (no intermediate empty allowlist); audit detail records the replacement | **MERGED 2026-12-22 as `aecdd01`** (owner instruction; head `316e060`). Failing-first on main 6a2b9bf4c (7 root cases + admission build failure); 9 mutations killed; gate lint 0 issues; `contractcheck surface` identical to main. Conflicts with #2309 (logic: claim) and #2336 (mechanical) |
| Discovery channel: legacy GUI (`static/index.html`) | `claude/adr0066-discovery-legacy-gui` (#2352; head `3c858f3` = `6aa907a` + main via #2331; Codex fix for global-qualified hidden calls `24b5ad2`; unused-parameter lint fix `6aa907a`) | #2331 | Base-run parse-only extractor (pinned TS, noResolve) for `api`/`apiFetch`/wrapper calls, raw transport, navigation and `data-capability`; checker binds by SHA-256, resolves against `uiRoutes`, compares body keys with handler decodes; per-kind expansion rule; 22 `legacy-gui:` expansions; inert `data-capability` on the 3 `maint.recovery.*` selects | PR open (report-only). 370 calls: 362 resolved, 7 DYNAMIC, 1 unregistered (`/api/requests`, RC4), 25 raw-transport sites; 0 undecoded keys of 173. Lead spot-check: injected unregistered/relative/swapped/raw calls all reported, control 0. Activation note: every channel must land before enforcement (base checker cannot accept an unknown kind) |
| Discovery channel: build variants | `claude/adr0066-discovery-build-variants` (#2353; head `6a0b15a`) | #2331 | One load per shipped variant (proxy 5 platforms, maint 2), union with `Decl.Variants`; explicit `-tags`; release-build evidence re-read each run; host builds covered by file selection | PR open (report-only). 0 declarations off linux/amd64 today, so no expansions. Lead spot-check: a `_windows.go` env read is reported as unclassified. Checker time is about 2x. Codex fixes in `8b66eaf`/`2a4ce29`:<br>(1) deploy artifacts resolve against the Linux variants only, not the union;<br>(2) `GOFLAGS`/`GOOS`/`GOARCH`/`CGO_ENABLED`/`GOEXPERIMENT` inherited from the workflow, job or step `env:`, and `$GITHUB_ENV` writes, are discovery issues.<br>11 failing-first results on `f7ec84d`. Lead probe: job-level `GOFLAGS` on the real `ci.yml` `release` job is reported |
| Discovery channel: installers + supported-channel list | `claude/adr0066-discovery-installers` (#2354; head `7ba6a3e`) | #2331 | `install*.sh` parsed with `mvdan.cc/sh` (new dependency, owner decision; not linked into either product binary); env knobs, prompts, product flags, env writes; fail-closed on unmodelled shell; `channels.go` registry prints every channel with its bound | PR open (report-only). 30 installer expansions, including 11 trust overrides. Lead spot-check: a new `CULVERT_*` knob is reported as unclassified. Codex fixes in `c2d0878`:<br>(1) words around an array's self-reference are kept, and an unmodelled wrapper before it is an issue;<br>(2) function-local arrays expand in their own scope, and a dynamic-scope mix is an issue.<br>23 failing-first results on `0545c07`; the real-installer inventory is byte-identical. Lead probes (6, including `sudo -E`, `exec`, `typeset -g` and a nested rebuild): all reported. Frontend check red only on the Vite advisory (#2356) |
| Discovery channel: JSON persisted stores (`file:<comp>:json:<store>:<key>`) | `claude/adr0066-discovery-json-stores` (#2357) | #2331 | Every `encoding/json` and `protojson` decode in analysed packages is traced back to its source: persisted, not persisted (with a reason), or unresolved (an issue). Keys recurse through the target type; schemaless targets get `dynamic@<func>`. A configSurfaces cross-check, and secret-key claims are allowed only as class `secret` | PR open (report-only), head `c526e46` (`6a9af2d` + main via #2331). 404 sites: 158 persisted, 234 not persisted, 12 forwarded, **0 unresolved**; 5068 JSON declarations. 2338 `json_store` expansions expiring 2027-06-01, with **owners assigned by a path heuristic that needs owner review**. After Codex review, three follow-up commits closed silent not-persisted paths: parameter, package-variable, field, tuple and copy/Read writes (`adc99aa`); slice aliases and field-stored slices, which also found the MCP spool store (`7301302`); and slices passed by value to calls the tracer does not model, now unresolved unless analysed code, a modelled standard fill (`hex.Decode`, base64/base32 `Decode`, …) or a documented read-only standard function (12 entries) explains them (`21046cf`). Read-only interface methods (`io.Writer.Write`) still follow analysed implementations first (`6a9af2d`). Each fix has failing-first tests and killed mutations. Known remaining bound: a traced value used as the receiver of an unmodelled external method is not checked. Governance digest at `6a9af2d`: `da277d4e…`. Fast gate at `6a9af2d`: all jobs pass except frontend (runner could not pull the node image; would otherwise hit the Vite advisory, #2356). Lead probe: a new `os.ReadFile`+`json.Unmarshal` store is reported unclassified, and its `password` key is flagged secret-bearing. Must merge into #2331 before #2331 merges (the expansion file is shrink-only once on main); folded by the integration PR #2366 (next row) |
| Discovery channel integration (all four into #2331) | `claude/adr0066-discovery-integration` (#2366, **merged into #2331's branch** `30757f8` on the owner's instruction, 2026-12-18; #2352/#2353/#2354/#2357 closed as merged) | #2331 | One `--no-ff` merge per channel, with the conflict reasoning in each merge commit. Single expansion rule structure (`addable()`; the lead traced it to be equivalent to #2354's `introducible()`+`expansionShrinks()` in every base/channel case). Semantic fixes that exist in no single channel: route bodies and JSON stores run once per build variant (sites deduplicated; a route body or JSON key governance that differs across variants fails closed); installer flags resolve against the linux variants only. 4 new tests, mutation-killed | Merged into #2331 (report-only). After Codex review, four fix commits: installer conditional array assignments (`60f23ae`, 11 cases), JSON pointer-alias checks (`8c1b340`, 10), legacy reassigned wrapper parameters (`4a923b0`, 16), JSON by-value struct copies sharing reference parts (`99d4246`, 11 + negative control). All failing-first, and the lead reverted each fix to confirm the new tests fail. Real-repo counts unchanged. #2331 at `30757f8`: tree identical to the verified `99d4246`; hosted 51 pass, 0 fail. Lead verification at `e31e2a0`: every channel head and main is an ancestor; expansions YAML is the exact union (2390 entries, 0 missing/extra/changed); contracts tests pass; real-repo checker matches each channel alone (5098 declarations = 5068 + 30 installer; 404 JSON sites with the same breakdown; 1107 / 0 off-variant; installer coverage identical; non-legacy problems identical). Lint 0 (new-from-rev and full), `-race` pass (agent run). Governance digest at `30757f8` (base `386d1b4`): `94605fa2267e702b12fb43feb4216343`. Owner questions: the two cross-variant fail-closed rules; whether the masked second `default_action` reader of `dp_last_config_snapshot.json` (`internal/mcp/policy/parse.go:96`, first-reading-stands, unchanged from #2357) is acceptable |
| CI: determinism budget; Vite advisory | `claude/ci-determinism-timeout-budget` (#2355); `claude/frontend-vite-ghsa-p4f5` (#2356) | main | See §3 | **Both merged to main** (#2355 → `b850c94`, #2356 → `386d1b4`, on the owner's instruction). Main was then merged into #2331 (`ca46473`: hosted 45 pass, 0 fail) and into each stacked channel (heads below); the fast gate passed on all four channel heads, frontend included |

**Reader wall (design decision, 2026-12-14).** #2326's reader rule lets Reload and ReloadState build a fresh owner only
through module-internal packages. That works for settings with their own state file and an internal owner (DPI, SSL
bypass, PAC; also blocklist, threat, category, file-block and decryption stores). It blocks every setting persisted in
`admin_settings.json`, which only root `LoadAdminSettings` decodes, with global side effects: default action, IP
filter, rate and conn limits, rewrite, trust and UI settings.

Options were compared in a source-cited memo:
- **(A) A declared root loader: rejected.** It widens what readers may call, using rules that need transitive
  analysis the checker does not have.
- **"Restarts proves persistence": rejected.** It has a fault-aware cheat the restarts phase does not catch.
- **(B) Chosen: move decoding into `internal/adminsettings`.**
  - Stage 1: a pure decode with root aliases (one call site).
  - Stage 2: per-owner apply decisions (admission, connlimit, rewrite), each landing with its row.
  - Stage 3: default action, after its atomic word gets an internal owner type with a pure `Decide`, with POL-007
    effects staying in root.

B needs no checker change, so the evidence rules stay as they are.

#2182, #2187, #2116 and #2183 merged directly. The other chain PRs show "closed, not merged" because their commits
landed through #2238. Do not reopen or re-merge them.

## 5. Owner decisions and requirements

| Item | Status | Evidence | Remaining | Owner? |
|---|---|---|---|---|
| D1 nine classes | COMPLETE | `internal/contracts/surface/classes.go`; `cmd/contractcheck/gate_rules_test.go`, `negative_controls_test.go` | — | No |
| D2 signed authorization, standing policies | PARTIAL (inoperative) | `approval.go`, `governance*.go`, `standing*.go`; `TestASTRA5_*`, `TestASTRA6_*`, `TestStandingPolicySec_*`, `TestPolicySec_*` | No key (O3), no policy (O4) | **Yes** |
| D3 visibility now, write path as target | COMPLETE in code | `maint_agent_policy.go`, `maint_agent_policy_write.go`; `TestAPIMaintAgentStatus_RelaysPolicy`, AGT-020 (25 tests), `TestMaintAgentAlerts_RecoveryRequired*` | Manifest debt not shrunk; no MGT-001 row (§7) | No |
| D4 customer-managed recovery decisions; nothing unqualified exposed | COMPLETE | Manifest `maint.recovery.*` (customer_managed); closed sets at `maint_agent_policy_write.go:63-64`; `TestMaintAgentPolicyPut_ClosedSetsBeforeTheAgent` | `policy_lock` entered `bootstrap` before the manifest existed; signing it after O3 is optional hygiene, not a gate requirement | Optional |
| D5 RC2 workstream, failing tests first | COMPLETE for the §3 list | CLU-010 (112 tests) incl. `TestClusterSettingPublish_EveryDoorPublishes`, `_DurableAcrossRestartAndCrash`, `_ParallelEditsConverge`, `_DataPlaneConvergesInOrder` | — | No |
| Req 1 activation criteria | PARTIAL | §6 | Hosted green run, O6 | **Yes** |
| Req 2 trusted analyzer env | COMPLETE (residual) | `TestASTRA7_TrustedGoInvocationsAreHardened`, `TestGateBypass_EditsTheWorkflow`, `_EditsTheChecker` | Module downloads are not isolated in a no-network job; `GOPROXY` is `file://<base cache>,https://proxy.golang.org` (§16.4 says proxy.golang.org only) | No |
| Req 3 coverage roadmap | PARTIAL | §8 | Five channels not discovered; the report does not print the supported-channel list §16.7 promises | No |
| Req 4 evidence protection | PARTIAL | `requireSound` vacuity check; `CompareBindingVectors` (`bindings.go`); `TestManagementSurfaceHarness_SelfTest` | **Not built:** the `owner_accessor` static check; the base comparison of the harness's assertion fingerprint; a data-path probe through the real proxy handler | No |
| Req 5 escalation matrix | COMPLETE in code | `gate_rules_test.go`, `gate_enforce_test.go`, `gate_policy*_test.go` | Signature rows cannot be satisfied until O3 | Yes (O3) |
| Req 6 coordination (ADR-0062/0063/0064/0067) | COMPLETE | W-RC2 uses `publishCurrentConfigSnapshot`; W-D3 extends `agentStatusDoc` | Keep W-D3 follow-ups off ADR-0063 recovery evidence and ADR-0067 ack/retry | No |
| Req 7 ASTRA regressions | COMPLETE rounds 1–8 | 18 prototype regressions ported (`astra_round1..4_test.go`); rounds 5–7 in surface and `cmd/contractcheck` | No ASTRA round recorded for the CLU-010 or W-D3 chains | No |
| CFG-001 ownership decisions (owner, 2026-12-19) | DECIDED: centralized security governance with bounded local operational autonomy | owner instruction of 2026-12-19; to be recorded in a CFG-001 `amended:` record (#2409) and CLU-010 (#2407) | (1) Blocklist mode, blocklist exceptions and DPI bypass hosts are **CP-owned** on a managed DP; local configuration must not neutralize central policy. Mode and exceptions: #2407 (exceptions distributed as `blocklist_always_allowed`, a CLU-010 owner list); DPI bypass hosts: separate PR. (2) Local feeds/threat-feed sync only through independently attributed, explicitly authorized sources that cannot weaken CP policy; a local refresh never overwrites or removes CP intelligence; in **allow** mode an added entry expands access, so under the CP's allow mode a DP enforces no local entry (#2407). Provenance of CP vs local feed/threat entries: separate PR. (3) Manual blocks: explicit provenance is the target (node-owned restrictions versioned, imported and rolled back without touching CP entries); until attribution is unambiguous the whole-list protection stays; legacy backups never get invented provenance. (4) MCP: the signed `internal/mcp/cpdp` contract stays the sole authority; consistency with CFG-001 proven by cross-contract conformance tests, no duplicate enforcement. (5) Absent snapshot field = no authoritative update, permanently: keep last-known state, no authority transfer; absent, explicit empty, unsupported and disabled must be distinguishable (audit found the `omitempty` fields `proxy_base_url`, `trust_forwarded_headers`, `otlp_endpoint` and the threat-feed map pair conflate them: follow-up PR) | **Yes**: (1) #2407 (mode, exceptions; DPI bypass PR in progress); (2) #2411; (3) whole-list protection retained, no invented provenance (#2411 test); (4) #2412; (5) #2414. Recorded in the CFG-001 `amended:` record on #2409 (`81625b3`), which also reclassifies `blocklist_mode`/`blocklist_exceptions` to CP authority |

### Standing-policy candidates (for O3/O4)

Both were parsed by the checker's own `LoadPolicies` and claim-template matcher on this tree. Negative controls were
refused with the reasons shown.

```yaml
# contracts/standing-policies/sp-001-passphrase-secrets.yaml
id: SP-001
issued: 2026-12-12
expires: 2027-12-12
authorizes:
  class: secret
  claim_template: 'env:proxy:CULVERT_*_PASSPHRASE'
  requires: [doc, tests.redacted]
```

```yaml
# contracts/standing-policies/sp-002-go-foundation-modules.yaml
id: SP-002
issued: 2026-12-12
expires: 2027-12-12
authorizes:
  class: dependency
  modules: [golang.org/x/crypto, golang.org/x/net, golang.org/x/sys, golang.org/x/text, google.golang.org/grpc, google.golang.org/protobuf]
  requires: [doc]
```

| Control | Result |
|---|---|
| SP-001 on the manifest's claims | Matches exactly `CULVERT_BACKUP_PASSPHRASE`, `CULVERT_CA_PASSPHRASE`, `CULVERT_LOG_PASSPHRASE` (all unclassified today) |
| SP-001 negative probes | No match: `CULVERT_KEK`, `CULVERT_TAC_TRUST_KEYS` (public keys), `CULVERT_DP_NODE_KEY_ENCRYPT` (a toggle), `CULVERT_HA_TOKEN`, `CULVERT_PASSPHRASE`, `CULVERT__PASSPHRASE`, `CULVERT_X_PASSPHRASE_OLD`, the `maint` component, the `flag` kind, lowercase, `/` |
| SP-001 positive probe | Matches a future `CULVERT_NEW_THING_PASSPHRASE`. It still needs `doc` and a registered, running `tests.redacted`, so it is only usable once a crawler row seeds it |
| SP-002 | All six modules are in the base `go.sum`. A version not in the base `go.sum`, or a `replace`, is never covered |
| `env:proxy:CULVERT_*` | Refused: too broad |
| `expires` 13 months after `issued` | Refused: more than 12 months |
| `class: break_glass` | Refused: never pre-authorizable |

Why these two: they cover real unclassified declarations (3 secrets and 6 of the 26 modules), so baseline reduction
can proceed without a signature per entry. Neither can authorize a weakening, an exemption, a class change, debt
growth or any change to the gate.

## 6. Activation readiness (§16.3)

| Criterion | Met? | Evidence |
|---|---|---|
| Real-product binding per managed class | Yes | `proxy.security.dpi_patterns` (customer_managed), `proxy.pac.default_proxy_endpoint` (advanced_admin) |
| Real data-plane convergence | Yes | `converges` phase: real `GetConfig` + `fetchAndApply`; `drop-publish` faults |
| Harness self-test green | Yes | Hosted `Race · verdict` on `317aecd`; locally on this change's head (§10) |
| Registered tests cannot skip | Yes (MGT-001 scope) | `contractcheck skips` in `race-verdict`; `-registry contracts/registry.yaml` not wired yet (§13.8) |
| Secret non-disclosure | Yes for 2 of 3 secrets | `TestSecretNonDisclosureCrawler`; `maint.secret.backup_passphrase_ref` keeps debt |
| Trusted workflow executes | **No** | O2 |
| Positive and negative controls | Yes | `gate_rules_test.go` (one negative and one positive fixture per rule); `TestGateWorkflowE2E` (§10) |
| No unsigned low-requirement entry on main | Yes, by rule | The gate asks for the signature only when an entry enters the manifest (`lowRequirementApprovals`), so an unsigned merge while report-only skips it for good. Such entries stay out of runtime PRs: #2309's is moved out; **#2384's `bootstrap` row (digest `d11b5807988c984a7ba03b29a93e6ad0`) must be moved out or signed before #2384 merges** |
| Gate verdict clean on main | **No** | Unclassified on main since #2407, #2414 and #2409: `blocklist_exceptions` (needs a behavioural binding row), `presence_explicit` (class is an owner decision), and three ownership readers (fixed: #2439 merged as `73e7dd7`). Since #2309, also its eight `*_saved` sentinels, whose classification waits for a signature. Main lists 10 problems today. The report-only gate listed them on each of those PRs; the merge reports of 2026-12-20 and 2026-12-21 called the PRs green without saying so |
| Green hosted run, then guard flip | **No** | O5, O6 |

**The activation change, prepared but not to be opened before O5.** One line in
`.github/workflows/product-contracts.yml`:

```diff
-      MSC_ENFORCE: "false"
+      MSC_ENFORCE: "true"
```

The governance digest that PR's run prints must be signed by the owner (O6). Afterwards every `PROBLEM` fails the
job, including a new unclassified declaration and any governance change without a base-key signature.

**Exact-SHA activation receipt:** to be filled for the SHA the owner activates on. Record the hosted run ID, the
surface verdict line, the `MSC_ENFORCE` value and the MGT-001 race verdict.

## 7. Behavioral coverage (MGT-001)

| Row | Class | Phases | Self-test faults |
|---|---|---|---|
| `proxy.security.dpi_patterns` | customer_managed, cluster-synced | rbac (C2 enforcing and shadow), invalid, applies, persists, restarts (incl. post-restart convergence), audit, converges, **datapath** (MITM'd GET, 403 `DPI_BLOCKED`) | 14 |
| `proxy.security.ssl_bypass` | advanced_admin (owner decision, 2026-12-23), cluster-synced | as above, **datapath** (CONNECT: origin certificate vs proxy CA) | 14 |
| `proxy.pac.default_proxy_endpoint` | advanced_admin, node-local | rbac, invalid, applies, persists, restarts, audit | 7 |
| `proxy.secret.session_secret`, `proxy.secret.kek` | secret | crawler: every `uiRoutes` GET, diagnose verbs, support bundle, audit; six encodings | five mutants (§13.9, not in-tree) |

Not proven by any row: GUI wiring beyond the DPI frontend test, concurrency, direct paths (`Direct` is false
everywhere), API/YAML validation parity, and configured-vs-effective divergence. Bound: 1 of 4 customer_managed, 2 of
2 advanced_admin, 2 of 3 secrets.

**The datapath phase (#2330, §16.6 last row).** A row marked `Traffic` must declare a `Probe` that sends a real request through the
production proxy handler (`buildAndStartProxyServer`) before each write, after it, after the restart and on the
converged data plane. A `Traffic` row without a `Probe` fails the harness
(`TestManagementSurfaceHarness_TrafficRequiresProbe`), and so does a row whose engine binds a `Probe` without
declaring `Traffic`. Two self-test faults apply to every `Traffic` row, and for each only `datapath` may fail.
`stale-datapath` replaces the owner with its seed during each probe while it holds every value otherwise.
`unwired-proxy` sends the probe to a stand-in forward proxy that relays without policy, bypass, interception or
DPI, while the owner keeps every value. Only `unwired-proxy` can tell a real probe from one that reads the owner:
with a `Probe` replaced by an owner read, `stale-datapath` still fails `datapath` and `unwired-proxy` does not, so
the self-test fails. Production mutations (DPI stage disabled, bypass matcher unwired) fail only the probe lines. The
harness before #2330 passes the DPI mutation.

The SSL-bypass classification is advanced_admin, not
customer_managed, because it has no React GUI binding with a test. The surface gate reports it `sound` without an
owner signature. The `proxy.policy.default_action` row is deferred to a separate change: its owner is a
product-root word with no module-internal owner type or loader, so the evidence-protection gate (#2326) cannot
check its engine against a declared owner until that change gives it one. The fault counts exclude the `no-fault` control. The gate also refuses `Traffic` switched off
against the base (`internal/contracts/surface/bindings.go`).

**Why MGT-001 did not catch #2291, and the generic fix.** The `persists` phase reloaded the owner from a state file
**the test chose** (`Install` at `mgmt_surface_harness_test.go`). It proved that an owner with a file keeps a write,
never that the product gives the owner a file. On the shipped deployment (no `-config` in `docker-compose.yml` or in
the image `CMD`), `resolveInspectionRulesConfig` gave the DPI and SSL-bypass lists no file. Every edit was answered
200, audited and versioned, and lost at the next restart. The harness file name (`content_scan.json`) was not even the
backup artifact name (`dpi_patterns.json`).

The new required **restarts** phase does four things:
- boots each owner through main's production startup shim (`initSSLBypassAndDPI`, `initPAC`) on that deployment;
- requires its state files to be exactly the capability's **own** backup artifacts of the data dir;
- writes through the admin API;
- restarts with only the data dir carried over (and an empty working directory), and requires the same state, enforced;
- for a cluster-synced row, publishes as start-up does and requires a real data-plane apply to enforce it.

Failing first on `f08d88e`: `dpi_patterns` fails `restarts` (no state file; `[]` after the restart), while
`default_proxy_endpoint` passes. With #2291 both pass. The self-test fault `ephemeral-restart` must fail the phase
for every row. `state-outside-backup` must fail it for rows with an operator-chosen file. That proves `Boot` reads the
deployment's configuration through the production resolver. `TestManagementSurfaceHarness_DefaultDeploymentPremise`
pins "no `-config`" to the image `CMD` and `docker-compose.yml`. It does not pin `docker-compose.ha.yml`,
`entrypoint:` strings or `CULVERT_DATA_DIR`.

An independent adversarial review found that the first version only checked *membership* in the backup list.
Pointing the DPI default at `ssl_bypass.json` passed it, which in production loads DPI regexes as SSL-bypass
patterns. The exact-artifact check now fails that mutation.

## 8. Findings RC1–RC8 and discovery channels

| Finding | Status | Evidence / next step |
|---|---|---|
| RC1 agent policy without a management plane | COMPLETE for `resume_interrupted_gate`, `reconcile_on_startup`, `runtime_recovery` (visible, writable, audited); `compose_override_file` is tracked debt; the `recovery_required` acknowledge path is still missing (RC8) | AGT-020; `CULVERT_BACKUP_PASSPHRASE` absence from the agent unit: not verified |
| RC2 mutations that do not reach the fleet | COMPLETE for every §3 handler | `TestClusterSettingPublish_EveryDoorPublishes`; the auth-exempt kill switch is deliberately node-local (`_NodeLocalSettingsDoNotPublish`) |
| RC3 restore applies only truthy values | FIX ON BRANCH (#2309, ready for review; needs the owner's signed approval of its row) | `admin_settings.go:445` (IP filter only when the mode is non-empty), `:451` (rate limit only when `> 0`), others at `:457,542,573,577,741-751`; OCSP not persisted. Failing-first restart tests and per-setting `*Saved` sentinels on #2309; syslog and OCSP not covered |
| RC4 accepted-but-ignored input, GUI/API drift | PARTIAL (#2351, #2379, #2376 merged, see below) | Before #2351: `ipList` decoded and unread (`ui_security.go:263`), and a 400 on `ipAdd`/`rateLimitExemptAdd` left an already-applied mode/rpm live but unaudited and unpersisted. #2351 (merged as `aecdd01`): failing-first for both; whole-body validation before apply; `ipList` as one-publish `IPFilter.ReplaceEntries`/`Replace` (null = unchanged, `[]` clears, mixed with add/remove = 400); one shared parse rule; nine mutations killed. Must integrate with #2309 (a sent `ipList` must claim the list saved-authoritative). Legacy drift, split into two PRs (2026-12-18):
- **#2376** (`claude/adr0066-rc4-cdr-audit`, **merged** `8c3ed86`): the CDR Audit tab read the unrouted `/api/requests` and turned the 404 into an empty table. It now reads `GET /api/logs?status=<CDR status>`; a failed load shows as an error; a load-generation guard drops responses from superseded filter selections (a Codex finding: the late Blocked response overwrote the Errors view). The `legacy-gui:proxy:route:GET /api/requests` expansion is removed (shrink only). Each part was written failing first, and the lead re-ran the checks.
- **#2379** (`claude/adr0066-rc4-ipfilter-off`, **MERGED 2026-12-23 as `ab5cdd4`**, owner instruction): `ipFilterMode: ""` (the legacy Off radio) returned 200, audited and versioned, and changed nothing. `""` now turns the filter off; an omitted field leaves it unchanged. This matches `SetMode`, the GET value and the OpenAPI enum. Owner decision (2026-12-18): wait for #2309. **Done 2026-12-22 (`5f8e045`):** with #2351 and #2309 on main, the `*string` field sits in #2351's validated body and an explicit `""` is claimed saved, which closes the confirmed Codex finding that "Off" did not survive a restart over a YAML or flag mode. The restart test (YAML mode + saved Off → off) was written failing first. Marked ready for review.

Verification note: the `uie2e` browser tests SKIP, and still report `ok`, unless `PLAYWRIGHT_NODEJS_PATH` points at a Node binary (the pinned driver ships none). The lead's first local run of the new race test "passed" by skipping. Run them as CI does: `PLAYWRIGHT_NODEJS_PATH=$(command -v node) go test -tags uie2e -run TestUIE2E_ -v .`. Also new: an SSL-bypass/DPI list seeded from `config.yaml` with no file still answers 200 to edits it keeps in memory only (documented in-memory mode, #2291). The shipped `config.example.yaml` paths are fixed on #2327 (unmerged): archived names, a backup→restore→boot round trip guard, and a report-only `state_file_outside_backup` warn row for ten configurable artifact paths (the working-directory defaults `categories.json` and `cluster.json` are exempt). |
| RC5 deferrals in prose only | Tracked as `unclassified` baseline | 87 capabilities / 436 claims |
| RC6 direct paths | PARTIAL (SIGHUP fix on main, #2382 `090ac43`) | On main a SIGHUP reload writes no audit entry and no version, and publishes only when a policy file is re-read: failing first, "data planes are served rate limit 60 / IP filter mode \"\", the control plane runs 120 / \"block\"". #2382 reads the effective state before and after the reload and treats the observed difference as an admin door: one `system:sighup` / `config.reload` audit entry (always; counts only, never hosts, rules or upstream URLs), a version and one `publishClusterSettingChange` when distributed state changed; nothing persisted (RC3 owns admin-vs-YAML). Wraps `applyHotReload` only; trial-merged with #2309 cleanly, and an owned rate limit reloads as "no effective change". It also names an inline upstream password rotation and versions a blocklist-mode change (`de69c96`). The blocklist reload revert defect it surfaced is #2383. Installer half: #2384 (unmerged), below |
| RC7 secrets / security-weakening state | PARTIAL | Crawler proves non-disclosure for 2 secrets. #2334 (merged through #2454): the `cluster.ha-enable` audit entry carried the HA join token's first 8 hex chars to viewers; now a fingerprint. The redaction scrubber's `credential_assignment` (`internal/redaction/scrubber.go:112`) matched none of `CULVERT_KEK=`, `*_PASSPHRASE=`, `*_HA_TOKEN=`. #2307 (merged `6fddea2`) showed reachability through the MCP inspection env-pair path, widened the pattern, and added a diagnostics warning when the root CA key is plaintext at rest |
| RC8 agent operations not proxied | OPEN | Rollback, restores, cleanups, upgrade check and agent audit are not relayed |

| Discovery channel (§16.7) | Implemented |
|---|---|
| Go env, flags, YAML/TOML, routes, registries, modules | Yes |
| React GUI (TypeScript compiler) | Yes |
| Build variants (all GOOS/GOARCH, tags) | **On main** (`94a47b2`, via #2331/#2366, 2026-12-18): proxy 5 platforms, maint 2 |
| JSON config as `file:json:` | **On main** (`94a47b2`): 404 decode sites, 0 unresolved |
| Installers (`mvdan.cc/sh`) | **On main** (`94a47b2`); the `mvdan.cc/sh` dependency landed with the owner's merge of #2331 |
| Compose, systemd, Dockerfile | **On main** (`94a47b2`) |
| Legacy GUI (`static/index.html`) | **On main** (`94a47b2`): base-run `legacy.js` |
| External module internals | No (declared only) |
| Report lists supported channels on every run | **On main** (`94a47b2`) |

All channels run report-only (`MSC_ENFORCE: "false"`). The expansion file is on main, so it is now shrink-only:
entries can be removed, never added or changed.

## 9. Remaining debt and next engineering actions (no owner needed)

Manifest: 101 capabilities (customer_managed 4, advanced_admin 1, bootstrap 2, operational_action 3, secret 3,
break_glass 1, dependency 0, unclassified 87). There are 8 debt entries with 37 missing items, and 436 unclassified
baseline claims.

In priority order:
1. **RC3, failing first:** an admin "off/zero/empty" that a restart must keep over YAML/flag values (IP filter, rate
   limit, then the other truthy restores). The model fix is the existing saved-sentinel pattern (`TrustedProxyCIDRsSaved`).
2. **Backup coverage of operator-chosen files: done, report-only (#2327, unmerged).** Decision: backup does not follow a
   configured path (it runs before configuration loads, and restore writes only inside the data dir, BKP-001..004). A
   node on such a path reports `state_file_outside_backup`. Remaining, owner decision: the working-directory defaults
   `categories.json` and `cluster.json` sit outside `/data` on every default deployment, and fixing that needs a migration.
3. **MGT-001 rows** for SSL bypass (new customer_managed capability; the other half of #2291) and one RC2 setting
   (default action), each with restarts and converges.
4. **RC7:** show reachability of the scrubber gap (support bundle content), then fix it with a failing test.
5. **Stale W-D3 debt:** shrink `maint.recovery.*` debt to what is really missing (the GUI is legacy, so `gui`
   stays until the legacy extractor exists).
6. **§16.6 protections:** the `owner_accessor` check and the assertion-fingerprint base comparison.
7. **§16.7:** print the supported-channel list in every report; then the legacy-GUI and installer extractors.
   Done on main (`94a47b2`).
8. **Gate gap (CI policy, not changed here):** the root fast gate lints only with `--new-from-rev`. `cyclop`,
   `funlen` and `gocognit` report on a function's declaration line, so a merge that combines two in-limit additions
   to one function goes unseen (2026-12-18: `surfaceInput` reached 16 when #2326 merged main; caught by the local
   full-tree pass and fixed in `df17214`). Until the gate gets a full-tree complexity pass on the merge ref, every
   main merge into an ADR-0066 branch gets a local full contracts lint.

Outside ADR-0066, found while verifying it: the leaked IdP metadata watchdog goroutine in the root test package (§10,
full race run). It fails long `-race` runs non-deterministically. Fix it in its own change: the test bounds the
watchdog's lifecycle context and cancels it in `t.Cleanup`, with a failing-first reproduction that does not depend on
the ticker interval.

## 10. Evidence log

| Date | SHA | What | Result |
|---|---|---|---|
| 2026-12-12 | `f08d88e` | `go test -run 'TestManagementSurfaceConformance\|…DefaultDeploymentPremise' .` with the restarts phase | dpi_patterns **FAIL** (restarts: no state file; `[]` after restart); pac PASS; premise PASS |
| 2026-12-12 | this change's head | `go test -race` MGT-001 (conformance, self-test, crawler, premise), `TestInspectionRules_*`, `TestResolveInspectionRulesConfig*`, `TestStartupSliceContract*`, `TestBackup_*` | PASS; `ephemeral-restart` and `state-outside-backup` caught |
| 2026-12-12 | this change's head, mutated | DPI default pointed at `ssl_bypass.json` | restarts **FAIL** (not its own artifact); reverted |
| 2026-12-12 | this change's head | `CULVERT_MSC_WORKFLOW_E2E=1 go test -run TestGateWorkflowE2E ./cmd/contractcheck` | PASS, 10 cases (guard on and off: positive, binding row deleted, frontend deleted, standing-policy authority) |
| 2026-12-12 | this change's head | pinned `golangci-lint` v2.15.0, `--new-from-rev origin/main` | 0 issues |
| 2026-12-12 | this change's head | `contractcheck validate` / `impact -base origin/main`; `go test -race ./internal/contracts/...` | 63 sound / 0 weakened, MGT-001 amendment recorded / ok |
| 2026-12-12 | `f08d88e` export | `contractcheck surface -enforce -base HEAD` with the real frontend extract | sound, 0 problems |
| 2026-12-12 | `791389b` (#2299) | hosted CI | 51 pass, 0 fail |
| 2026-12-12 | this change's head | pinned `golangci-lint` v2.15.0, full tree, root package | 160 findings, none in a file this change touches (all pre-existing) |
| 2026-12-12 | this change's head | `go test -race -count=1 -shuffle=on .` (full root package, 35 min) | **FAIL**, 9 data races, none involving this change. One pre-existing cause: `TestLoadUIAccessPolicy_MergesCLIAndFileAllowList` calls `loadUIAccessPolicy`, which starts `runIdPMetadataDegradationWatchdog` on `context.Background()` (`ui_access_policy_startup.go:116`, `lifecycle.go:9`). That goroutine outlives the test; minutes later its round reads `idpRegistry` through `idpAnyProfileDark` while later tests swap it. Out of ADR-0066 scope; tracked in §9 |
| 2026-12-16 | `08ac5ad` (#2355) | hosted Deep determinism with `-timeout=35m` | PASS; root package 1089.8s (previous runs: 1150–1193s of 1200s; #2331 timed out at 1200.255s) |
| 2026-12-16 | `afe10cb` (#2356) | `npm audit --audit-level=high`; `npm run verify`; `verify-determinism.sh 2` (node 24.19.0, npm 11.17.0) | audit exit 1 → 0; 9/9 gates, 792 tests; 2 builds byte-identical |
| 2026-12-16 | `c2d0878` (#2354), `2a4ce29` (#2353) | new tests run against the old implementation files | 23 and 11 failing results respectively; all pass on the new heads |
| 2026-12-16 | `5976be9` (#2357) | head checker with a probe `{env_ZZ_DIR}/zz_probe.json` store | 2 keys `PROBLEM unclassified`, 1 flagged secret-bearing; probe removed |
| 2026-12-16 | `6aa907a` (#2352) | gate golangci-lint `--new-from-rev origin/main`, before and after the fix | 1 issue (unparam `expansionValid` base) → 0 |
| 2026-12-16 | `adc99aa`, `7301302` (#2357) | new flow tests against the previous tracer; lead probes (slice alias, `bytes.Buffer`) | 10 fail before / pass after; slice-alias probe was a silent not-persisted at `adc99aa`, persisted at `7301302` |
| 2026-12-16 | `730130260` → `21046cf` (#2357) | probes: fill through a function variable; `hex.Decode` fill | not_persisted with no issue → persisted; 34 sites unresolved with an empty read-only list, 0 with the 12 documented read-only standard functions; real-repo inventory unchanged |
| 2026-12-16 | `21046cf` → `6a9af2d` (#2357) | probe: analysed `io.Writer` implementation that writes its argument; forwarding writer | not_persisted with no issue → persisted; forwarding writer does not hit the trace bound; inventory unchanged, digest `fcc431e1…` → `da277d4e…` |
| 2026-12-17 | `ca46473` (#2331) | main (`386d1b4`) merged in; surface checker before/after; contracts tests | output identical except digests; tests pass; hosted 45 pass, 0 fail |
| 2026-12-17 | `3c858f3`, `6a0b15a`, `7ba6a3e`, `c526e46` (#2352/#2353/#2354/#2357) | #2331 merged in; contracts tests; dispatched fast gate | all pass, frontend included (Vite fix now on base) |
| 2026-12-17 | `e31e2a0` (#2366) | lead: ancestry; YAML union script; `addable()` case trace; `go test` contracts; `contractcheck surface -base origin/main` on the integrated head and on the json-stores, installers and build-variants heads | all heads ancestors; 2390 = union, 0 diff; rules equivalent; tests pass; counts identical per channel (5098 = 5068 + 30; 404 sites; 1107) |
| 2026-12-18 | `99d4246` (#2366) | four Codex fixes: each fix reverted to the old code (lead); contracts tests; gate lint `--new-from-rev origin/main` plus contracts full tree; real-repo checker | 11/10/16/11 new cases fail on the old code, pass on the fix; tests pass; lint 0; counts unchanged (5098; 404 sites) |
| 2026-12-18 | `30757f8` (#2331) | #2366 merged; hosted CI | tree = `99d4246`; 51 pass, 0 fail |
| 2026-12-18 | `94a47b2` (main) | #2331 merged on the owner's instruction | discovery channels on main, report-only |
| 2026-12-18 | `50abc6b` (#2332), `747553d` (#2326) | main merged in (conflicts in `decl.go`, `gate_fixture_test.go`, both sides kept); contracts tests; gate lint and contracts full lint; surface checker | tests pass; #2332 lint 0; #2326 full lint found cyclop 16 in `surfaceInput` (merge-made); surface problems = governance digest + 3 dpi (no frontend extract) |
| 2026-12-18 | `df17214` (#2326) | `surfaceInput` split; `contractcheck` tests; both lints | pass; lint 0 |
| 2026-12-18 | `f280f0e` (#2306) | Lint job failed with HTTP 502 (infra); one re-run | pass; 38 pass, 0 fail |
| 2026-12-18 | `8d7e822`, `b395866` (main) | #2332 then #2326 merged (owner's instruction); before merging #2326, main with #2332 trial-merged into `df17214` locally, then lint and contracts tests | lint 0, tests pass; hosted CI at each head 37 pass, 0 fail |
| 2026-12-18 | `912335d`, `17c66a0` (#2376) | CDR audit: contract test against main's page; race fix e2e with and without the guard (`PLAYWRIGHT_NODEJS_PATH` set) | 3 assertions fail on main, pass on the fix; without the guard the race test fails ("No events match the filter yet"), with it passes; hosted 39 pass at `912335d` |
| 2026-12-18 | `1192618` (#2379) | unit and e2e against main's `ui_security.go` | "DEFECT: … still in \"allow\"/\"block\" mode" on main; pass on the fix; lint 0; hosted 39 pass, 0 fail |
| 2026-12-18 | `9d43424` (#2335) | main merged after #2326; registry gate, surface checker, crawler and conformance tests, contracts tests, gate lint | pass; surface problems = the known no-extract set; lint 0 |
| 2026-12-18 | `89a9d8f` → `a7e72ab` (#2306) | Deep determinism red: on the merge ref with main, #2326's evidence tests could not find harness anchors this branch changed ("the mutation would do nothing"); reproduced after merging main. Anchors re-pointed; the widening test re-proved on a new widening (audit helper parameterised; hypothetical `rereads` phase), each with its negative control. Gate lint, contracts full lint, contracts tests, `surface -bindings` | lint 0 / 0; tests pass; both negative controls refuse; surface = the known 25, no harness problem |
| 2026-12-18 | `5adb9a6` (#2380, base `b395866`) | same red run, second failure `TestChaos87_QueuedSnapshotCandidateStillCachesAfterAnUnrelatedDelete`: 4×`-race`, 4 shuffles of the Chaos87 family on main pass in isolation; a 500ms delay before the wait reproduces it deterministically on main | fails on main with the CI message; passes with the fix (with and without the delay); `-race -shuffle=on -count=3` pass |
| 2026-12-18 | `41c336d` (#2382, base `b395866`) | RC6 failing first with only the two constants added; fix; mutations; trial merge with #2309 plus an owned-rate-limit reload; impact (CLU-005/006, `main.go` path only) | fail 3/3 on main → 5/5 pass; 9/9 mutants killed; trial merge clean, owned rate limit = "no effective change", no version, no publish; lint 0 |
| 2026-12-18 | `de69c96` (#2382) | Codex P2s: inline upstream password, blocklist mode; failing first on `41c336d` for both; a mode-publish mutant | both fail on `41c336d` ("no effective change", 0 versions) → 7/7 pass; mutant killed; `internal/upstream` `-race` pass; broad `-race -shuffle` pass; lint 0; hosted CI 37 pass, 0 fail; merged `090ac43` |
| 2026-12-18 | `aa49d0d` (#2383, base `090ac43`) | blocklist reload mode revert + `Load` race | 3 tests fail on main (mode, DATA RACE, RC6 e2e) → pass; `internal/blocklist` `-race -shuffle` pass; lint 0 (gate + complexity); impact: none |
| 2026-12-18 | `fd4c349` (#2384, base `6f2aff12b`) | RC6 installer half; 6 tests failing first with stub symbols; then 7 review-driven tests failing first on the pre-review tree (link written through; host file copied into the volume; link in the volume written through; trim erased the override run; case-variant key, trailing data and duplicate keys accepted; FIFO blocked the diagnostics check for the full 10s) | all pass, `-race -shuffle` over Install/Diagnostic/OperatorContract/Bootstrap/ReleaseVerify/DataDirWriter; `internal/contracts/...` pass; surface = 25 known + 2 owner-approval items (new store classified); impact: none; gate lint: one gocritic `unnamedResult`, fixed; `buildOperatorContract` funlen 51, unchanged from main |
| 2026-12-18 | `3ffb06e` (#2327) | #2306 `d9e7a57` merged in; evidence tests; MGT-001 harness, self-test, premise, backup tests | pass (no skips) |
| 2026-12-18 | `22bbc50` → `6dcb560` (#2330) | #2306 `d9e7a57` merged in. #2326's evidence tests re-anchored on the data-path harness (subagent, then lead review; 9 no-op probes each fail). Two findings: (1) `CompareHarness` listed atom removals before trace problems, so on this harness the problem that names a hollowed registered test fell into the capped "N more" line; trace problems now come first and the original assertion holds unchanged. (2) main's owner-accessor rule needs `owner_accessor: [sslBypass]` on the new SSL-bypass row. Strengthened: the soundness test now also requires sites in `restarts` and `datapath`. Contracts tests; MGT-001 tests; gate lint and contracts full lint; `surface -bindings` | pass; lint 0 / 0; surface: the harness rewrite (three-field self-test cases) needs a signed MGT-001 record, digests `f648039b…`/`fb0580e2…`, and governance digest `0c86d3a6…` (owner action) |
| 2026-12-18 | `ca068fe`, `2a1be74` (#2384) | review F1/F2 ported from #2385 (no chmod of a volume path, `cp -T`); gocognit split of the persist test | F1/F2 tests fail on `fd4c349` → pass; installer `-race` pass; hosted CI 39 pass, 0 fail |
| 2026-12-19 | `6f1cf04` (#2385) | review F1–F4 fixed failing-first; G301/G703 test-fixture lint | installer `-race` pass; contracts pass; surface 25 known; impact: none; hosted CI 36 pass, 0 fail |
| 2026-12-19 | `a02d338` (main) | #2383 merged on the owner's instruction | blocklist reload mode revert on main |
| 2026-12-19 | `cdf173c` (#2385) | F5: rollback-floor staging dir never removed | new test fails on `6f1cf04` (`.floor.*` left in `INSTALL_DIR`) → pass; installer `-race` pass |
| 2026-12-19 | `97e5b62` (main) | #2385 merged on the owner's instruction | all checks green on `cdf173c` (API Governance re-run after a description edit) |
| 2026-12-19 | `8131f9e` (#2384) | main with #2385 merged in | installer, diagnostics and posture tests `-race` pass |
| 2026-12-19 | #2392–#2395 | T1 YARA audit and a main flake | each failing first on main as recorded in §4; #2395 also: reviewer counterexamples now match main; stress `-count=3000 -cpu 1,2` 0 failures |
| 2026-12-19 | `9961d2d`, `866683f` (#2396) | YARA quantifier inside an expression | 8 cases fail on main; review regression tests fail on `9961d2d`; fail-open posture case fails on `c279558`; `-race -shuffle -count=2` yara + secscan ok; root `-run YARA|SecScan|Scanning` ok; impact: none |
| 2026-12-19 | `12f0e48` (#2401, base `d650237`) | SaaS feed writer integrity + CFG-001 amendment | 11 tests fail on main; `-race -shuffle` feed/rollback/import/snapshot/surfaces suites ok; registered tests of CFG-001, CLU-002/003/010, POL-007/900/902 ok; `internal/contracts/...` ok; lint new-from-rev 0; cyclop/funlen/gocognit full tree 47 = main |
| 2026-12-19 | #2394 + main `d650237` (merged tree) | after #2393 landed | auto-merge of `admin_settings.go` clean; YARA settings, operator contract, cutover, admin-settings tests `-race` ok |
| 2026-12-19 | `b24dde4` (#2401) | second independent review | 2 proven defects fail first (`AdoptedSnapshotConfigRunsOnNewerSchemaNode`, `RollbackToVersionCapturedWhileUnresolvableStaysOff`), pass after; wide `-race` feed/rollback/snapshot suites ok; lint 0; complexity 47 = main |
| 2026-12-19 | `49fe5d1` (#2309), `eadc799` (#2351) | main `d650237` merged in (CHANGELOG conflicts, both entries kept) | RC3/rollback/HA/reload/trusted-proxy `-race` ok; `contractcheck validate` sound; surface problems differ from main only by the expected digest; CI green |
| 2026-12-19 | `2117fde` (#2376) | comment correction | legacy surface comment names the CDR Audit tab's former `GET /api/requests`; CI green |
| 2026-12-19 | T0 audit on `d650237` | 8 defects | each audit test re-run by the lead and failing on main; fixes per §11 T0 rows |
| 2026-12-19 | `568cf93` (#2402) | A5 exemptions restore | fails first on `49fe5d1`; 158 related tests `-race`; CLU-010 registered tests; lint 0 |
| 2026-12-19 | `1889b0e` (#2404) | A2+A3 ui-allow-ips | 6 tests fail on main, 2 controls pass; door, conformance, OpenAPI gates `-race`; `apibundle -check` up to date; lint 0; complexity 47 = main |
| 2026-12-19 | `81adaaf` (#2407) | frontend types regenerated after the OpenAPI change | all checks green |
| 2026-12-19 | `026d8de` (#2409, base `b24dde4`) | CFG-001 systemic ownership | 8 behaviour tests fail on `d7dac76`, 5 review regressions fail on `4a1e874`, all pass after; 20 mutants killed; broad regex suite and `-race` focused, `internal/blocklist`, apicontract ok; 156 registered root tests ok; `contractcheck validate` 63 sound; `apibundle -check` up to date; lint new-from-rev 0 (after import grouping); full-tree cyclop/gocognit/funlen/nestif 61 vs main 62 |
| 2026-12-19 | `59d82c9` → `b13f6c2` (#2407) | security-invariant fix; hosted race shards | `59d82c9`: lint 0, complexity 62 = main, 208 registered root tests + 14 internal packages ok, 16 mutants killed. Hosted race shards 0 and 2 then failed (`TestC16_DelegatedHandlersEnforceDeclaredRole`, `TestDigest_GoldenAcrossBuilds`), missed locally because neither matched the run patterns; fixed in `b13f6c2`, and the local sweep now includes wall/golden/route/meta patterns |
| 2026-12-19 | `707da76` / merge `856a6c0` (#2411) | local intelligence provenance | 7 of 10 store tests, the threat-feed test and the real-route test fail first (3 controls pass); all pass after; `-race` ok; CLU-010 registered root tests and the wide sweep ok; stale-plan generation mutant killed; reader stall 1.49 s → 13 ms |
| 2026-12-19 | `a5e11ab` (#2412) | MCP conformance | 7 tests ok; lint `--new-from-rev 026d8de` 0 issues after naming two results |
| 2026-12-19 | `8011aaa` (#2413) | DPI bypass CP-owned | scanner pkg ok; 12 behaviour failures first; should-fix 1 reproduced for Add/Set/Remove (memory and restart), GUI test fails without the DpiTab change; wide root sweep incl. wall/golden patterns ok; registered tests of 9 impacted contracts ok; `contractcheck validate` 63 sound; `apibundle -check` up to date; `types.gen.ts` regenerated; frontend typecheck/lint/format and 29 vitest ok |
| 2026-12-19 | `9d982dd` (#2414) | snapshot presence | 27 subtests fail on main; `internal/threatfeed` and the wide root sweep ok; registered contract tests ok; independent review reproduced the old-DP decode of the new wire |
| 2026-12-20 | `81625b3` (#2409) | five-decision CFG-001 record; allow-mode `manualSynced` | lint `--new-from-rev` base: 0 issues; 2 new tests fail first (naive merge drops the CP allow grant; a delta keeping manual marks in allow mode makes a mark a grant); `internal/blocklist` ok; 1202 registered root tests ok; `contractcheck` 63 sound (change RECORDED) |
| 2026-12-20 | `a64372a` (#2411), `7e986f2` (#2413) | hosted-CI fixes; #2412 merge `acc8d5c` (CFG-001 invariant: decision-2 wording plus #2412's MCP sentence, both records kept; 1209 root tests + cpdp ok) | #2411: test race 1/30 → 0/60 under `-race`; #2413: dist rebuilt, local build reproduces main's dist exactly |
| 2026-12-20 | `ca6f6af` (#2411), `eb948ad` (#2413) | merges of main before the owner-instructed merges | #2411: threatfeed duplicate constant dropped (main's kept), CLU-010 records kept; 4762 related root tests + threatfeed/blocklist/contracts ok; full CI 36/0. #2413: trial merge with main + #2411 resolved first (registry union, invariant = DPI text + presence tail, golden regenerated), 5030 related root tests + scanner/threatfeed/blocklist/contracts ok; the real merge tree was byte-identical to the trial; full CI 39/0 |
| 2026-12-20 | `baac759` (#2401), `acbf528` (#2409), `d1c36c3` (#2412) | stack brought onto main with #2414/#2411/#2413 | #2401: CHANGELOG only, 4208 related root tests ok. #2409: delta.go keeps manualSynced + #2411 attribution; registry keeps #2414 presence + CP authority; `content_scan_bypass_hosts` reclassified CP (decision 1), `/api/dpi/bypass` + alias handler-refused; a host re-injected for a local feed is no longer a CP overlap (invented-provenance defect from combining #2409 with #2411, `TestManualSynced_LocalFeedOverlapIsNotTheControlPlanes` fails first on the merged tree); two #2409 tests that encoded node-owned bypass hosts updated to decision 1 (the product already refused); 5215 related root tests + blocklist/scanner/threatfeed/contracts ok; lint `--new-from-rev` 0; full-tree complexity 60 vs old main 62, none worse. #2412: registry merge only; conformance tests ok |
| 2026-12-21 | `e50d74a` (#2401 merged), `b598d2b` (#2409) | #2401 merged; #2409 retargeted to main | #2401 merged at `baac759` with every check green against main `6da9cd3` (37 success, 48 skipped by path). #2409 retargeted to main and main merged in: `git diff acbf528 b598d2b` is empty, so the 2026-12-20 local evidence applies unchanged; full hosted CI against main started at `b598d2b` |
| 2026-12-21 | `ff5a491` (#2409) | staticcheck U1000 fix; full CI against main | Deep staticcheck failed at `b598d2b` (`backupCarriesSaaSFeed` unused); function removed, full-tree staticcheck 2026.2.2 exit 0, build + vet ok. Full hosted CI at `ff5a491`: 41 success, 49 skipped, 0 failed; all four gate verdicts APPROVED. Superseded `b598d2b` reds were cancellation (race shards) and its staticcheck verdict |
| 2026-12-21 | `933559e` (#2409 merged), `71cf458` (#2412) | #2409 merged; #2412 retargeted to main | #2412 against main is 2 test files plus the CFG-001 record. Before push: build, vet, full-tree staticcheck 2026.2.2 exit 0; `contractcheck validate` 63 sound, impact RECORDED; CFG-001 / authority / ownership-gate / surface root tests, `internal/contracts/...` and `internal/blocklist` ok. Full hosted CI against main started at `71cf458` |
| 2026-12-21 | `4b8682c` (#2412 merged) | last PR of the CFG-001 stack | Full hosted CI at `71cf458` against main `933559e`: 31 success, 50 skipped by path, 0 failed; Fast, Deep, QA and Security gates APPROVED. Main had not moved between CI and merge. The five CFG-001 owner decisions are on main (#2407, #2409, #2411, #2412, #2413, #2414); decision 3 as the retained whole-list protection, with per-entry manual provenance still future work |
| 2026-12-21 | `4b8682c`, `v1.0.609` | main Docker job re-run (owner authorized) | First attempt failed: the read-back of the just-written registry tag was empty (most likely registry lag). Attempt 2 passed; tag run 50898843121 succeeded and v1.0.609 was published |
| 2026-12-21 | `4a223f6`, `f395689` (#2309); `59d5fd5` (#2404); `228b01d` (#2405) | refreshed onto main `4b8682c` | #2309 at `4a223f6`: 37 success, 48 skipped by path, 0 failed, four gates APPROVED; the report-only surface gate listed 14 problems. `f395689` only removes the unsigned classification; its full CI is pending. #2404 and #2405: CI was still finishing when recorded |
| 2026-12-22 | `7d6648f` (#2309 merged) | RC3 saved sentinels on main | Full hosted CI at `dd2bc20` against main `7cd09ac`: 37 success, 48 skipped by path, 0 failed, four gates APPROVED. Main then gained only #2445 (`roadmap/CI-REDESIGN.md`) before the merge. The eight sentinels are unclassified on main until the signed entry lands |
| 2026-12-22 | `f0652d7` (#2404) | refreshed onto `7d6648f` | The allow-list door claims the setting after applying it; dropping the claim fails five RC3 restart tests. New test: a refused list claims nothing. Lint 0 issues. Full CI pending |
| 2026-12-22 | `316e060` (#2351) | refreshed onto `7d6648f` | Combining it with #2309 left a cleared `ipList` unclaimed, so it came back from YAML at restart: a new row fails in four RC3 tests, passes with the claim. Full CI pending. #2379 follows this one |
| 2026-12-22 | `0c18272` (#2402) | retargeted from #2309's branch to main | The restart test still fails on main's code; CLU-010 keeps main's text plus this PR's exemption wording. Full CI pending |
| 2026-12-22 | `aecdd01` (#2351 merged) | RC4 `ipList` full replace and validate-before-apply on main | Owner instruction. Full hosted CI at `316e060` against main `7d6648f`: 40 success, 0 failed, four gates APPROVED. The report-only surface gate listed 13 problems, all already on main |
| 2026-12-22 | `60ef32c` (#2404), `b5b518e` (#2402) | refreshed onto `aecdd01` | Both were fully green against `7d6648f` (`f0652d7`, `0c18272`). CHANGELOG union only, plus regenerated types on #2404. Focused tests, vet, staticcheck clean. Full CI pending |
| 2026-12-22 | `5f8e045` (#2379) | unblocked; ported onto #2351 and #2309 | An explicit `ipFilterMode ""` turns the filter off and claims it as saved. The new restart row fails in four RC3 tests on main's handler, and still fails with the port but no claim. Full CI pending |
| 2026-12-22 | `8b05324` (#2404 merged) | F11 UI allow-list lockout and false "saved" on main | Owner instruction. Full hosted CI at `60ef32c` against main `aecdd01`: 39 success, 0 failed, four gates APPROVED. Main then gained only #2447 (`0f63dcf`: Deep-gate workflow, its test, `roadmap/CI-REDESIGN.md`; no product code, no shared file). That exact merge result was checked locally (vet, focused tests, #2447's own test: ok); hosted PR CI was not repeated for it |
| 2026-12-22 | `ac66cde` (#2379), `5e3a3ea` (#2402) | refreshed onto `8b05324` | Both were fully green against `aecdd01` (`5f8e045`: 40 success, Codex no findings; `b5b518e`: 31 success). CHANGELOG union only. Focused tests, vet, staticcheck clean. Full CI pending. v1.0.614 carries #2351 |
| 2026-12-23 | `ab5cdd4` (#2379 merged) | RC4 IP filter "Off" on main | Owner instruction. Full hosted CI at `ac66cde` against main `8b05324` (unmoved at the merge): 38 success, 0 failed, four gates APPROVED. The report-only surface gate listed 13 problems, all already on main. v1.0.615 carries #2404 |
| 2026-12-23 | `dcae6b4` (#2402) | refreshed onto `ab5cdd4` | Was fully green against `8b05324` (`5e3a3ea`: 32 success). CHANGELOG union only. Focused tests, vet, staticcheck clean. Full CI pending |
| 2026-12-23 | `66f11f1` (#2402 merged) | rate-limit exemptions restored whatever the saved limit, on main | Owner instruction. Full hosted CI at `dcae6b4` against main `ab5cdd4` (unmoved at the merge): 32 success, 0 failed, four gates APPROVED. The report-only surface gate listed 13 problems, all already on main. v1.0.616 carries #2379 |
| 2026-12-23 | `0d4780a` (#2405) | refreshed onto `66f11f1` | Real conflict in `admin_settings.go`: main's RC3 restore functions and `ownsRewriteRules` both kept. Four ownership tests still fail on main's code and pass here. Vet, staticcheck, contractcheck clean. Lint and full CI pending |
| 2026-12-23 | `b94abb4` (#2405 merged) | reload keeps saved rewrite rules, on main | Owner instruction. Full hosted CI at `0d4780a` against main `66f11f1`: 36 success, 0 failed, four gates APPROVED; the report-only surface gate listed 13 problems, all already on main. Main had gained only #2452 (`roadmap/CI-REDESIGN.md`) at the merge |
| 2026-12-23 | `66f11f1` (v1.0.617), `ad85d11` | release status | **v1.0.617 has a tag but no release**: its tag run (51263570722) failed when the login to ghcr.io timed out. `ad85d11` (docs only) was not released: its QA run was cancelled by the next merge, and the evidence check refused it, as designed. `b94abb4` contains both; its build is running |
| 2026-12-23 | `d2e6e7d` (#2439) | refreshed onto `b94abb4` | Clean merge. Surface gate run as CI runs it: 11 problems against 13 on main (3 ownership-reader problems gone, 1 owner signature asked). Contracts, checker and focused root tests, vet, staticcheck, contractcheck clean. Lint and full CI pending |
| 2026-12-23 | `73e7dd7` (#2439 merged) | checker knows `Authority`; ownership readers read-only, on main | Owner chose to merge unsigned. Full hosted CI at `d2e6e7d` against `b94abb4`: 38 success, 0 failed, four gates APPROVED. Main then gained only #2453 (three docs files); the exact merge result was tested locally before merging (contracts, checker, focused root tests, vet, docs guidance; 11 problems, the governance approval included). v1.0.618 (`b94abb4`) is published with #2402 and #2405 |
| 2026-12-23 | `b2213d5` (#2376) | refreshed onto `73e7dd7` | Clean merge; CHANGELOG entry added; the legacy channel's Off-radio comment updated. Contract test still fails on main's page (3 assertions) and passes here; 6 CDR Audit and Security browser tests pass. 11 surface problems: main's 10 plus the owner approval for its shrink-only expansion change. Staticcheck, lint and full CI pending |
| 2026-12-23 | `57e46d0` (#2454 merged by the owner) | 19 reviewed fixes, #2334 and #2291 among them | Full CI at its head: 52 success, 0 failed. Its base was one merge behind main (#2439). It touches the SIGHUP reload that #2309 and #2405 changed (#2443: command-line flags win); the reload, RC3, rewrite, CFG-001 and CLU-010 tests pass on the combination |
| 2026-12-23 | `c866054` (#2376) | refreshed onto `57e46d0` | CHANGELOG union only. Focused root tests, contracts, checker, 6 browser tests, both vets clean; 11 surface problems (main's 10 plus the owner approval). `b2213d5` was still in CI, with no failure, when main moved. Staticcheck, lint and full CI pending |
| 2026-12-23 | `c866054`, `c8028cb`, `a975dc9` (#2376) | three refreshes overtaken by main | Each passed full hosted CI (38 success, four gates APPROVED), and each time main had moved with product code first: #2455 (`87e249f`), #2456 (`c64a867`), #2457 (`a39d65f`). None was merged on an outdated run. The CHANGELOG entry moved away from the line every change inserts at, the only recurring conflict |
| 2026-12-23 | `8c3ed86` (#2376 merged) | CDR Audit tab lists CDR events again, on main | Owner chose to merge unsigned. Full hosted CI at `b34710b` against main `a39d65f` (unmoved at the merge): 38 success, 0 failed, four gates APPROVED; staticcheck and lint 0. The report-only surface gate listed 11 problems: main's 10 plus the owner approval for its shrink-only expansion change |
| 2026-12-23 | v1.0.619, v1.0.620, v1.0.621 | releases published | v1.0.619 carries #2454 and #2439, v1.0.620 carries #2455, v1.0.621 carries #2456 |
| 2026-12-23 | #2306 refresh | main `8c3ed86` merged in | No conflict; the diff is tests, contracts and docs only. Focused root tests (harness, self-test, crawler, startup, backup, PAC, DPI, SSL bypass, CLU-010, CFG-001), contracts and checker tests, vet pass; 63 contracts sound; 10 surface problems, all already on main |
| 2026-12-23 | v1.0.622, v1.0.623 | releases published | v1.0.622 carries #2457, v1.0.623 carries #2376 |
| 2026-12-23 | `28bddfe` (#2306) | full hosted CI | 37 success, 0 failed, four gates APPROVED on base `8c3ed86`, but #2458 (`5f3ca95`: eight product fixes, #2394, #2395 and #2396 among them) reached main before the merge, so it was not merged on that run |
| 2026-12-23 | #2306 second refresh | main `5f3ca95` merged in | No conflict. Vet, focused root tests, contracts, checker and docs guidance pass on the combination; 10 surface problems, all already on main. One local crawler failure was a full disk (support bundle answered 507), not code: it passes on main and on the combination with space free |
| 2026-12-23 | `aaf091e` (#2306 merged) | MGT-001 restarts phase on main | Owner instruction. Full hosted CI at `9532f8b` against main `5f3ca95` (unmoved at the merge): 37 success, 0 failed, four gates APPROVED; staticcheck and lint 0. The report-only surface gate listed 10 problems, all already on main |
| 2026-12-23 | `7efe0d2` (#2330) | the same product mutation against both harnesses | proxy ignores the SSL-bypass list: `aaf091e` harness passes, #2330's fails (restarts, converges, datapath). Proxy's DPI scan never matches: passes, then fails. No product code changes in #2330 |
| 2026-12-23 | `7efe0d2` (#2330) | hosted CI | No failure, but #2460 (`82d56dc`: ten product fixes, some in TLS inspection) reached main before the last check finished, so it was not merged on that run |
| 2026-12-23 | #2327 rework | backup round trip | Failing first on main's `config.example.yaml`: both inspection lists come back empty after a restore. With the archived names both survive. Focused `-race`, vet, staticcheck pass |
| 2026-12-23 | `cc3ab67` (#2327 with #2330) | hosted CI, then the exact merge result on `0b2d5b9` | Full CI pass, four gates. Main moved once more with no shared files; the owner allowed a local test of the exact result, which passed. Merged as `6f9f7dc`, same tree |
| 2026-12-23 | alias binding | JSON store channel, old and new checker | Failing first: a bound struct moved to an internal owner behind an alias lost its rows. Main's report is identical with both checkers (11 problems). #2333 merged with `6f9f7dc`: 491 with the old, 11 with the new. An alias of a generic instance and a same-named type elsewhere stay unbound |
| 2026-12-23 | `615dedb` (#2472) | hosted CI, then the exact merge result on `46359c6` | Full CI pass, four gates; main moved without shared files; contracts, compliance and checker tests pass on the exact result. Merged as `a130307`, same tree |
| 2026-12-23 | `476842b` (#2333) | hosted CI, then the exact merge result on `ce09ce7` | Full CI pass, four gates; main moved without shared files; focused root tests with `-race`, contracts, compliance and checker tests pass on the exact result. Merged as `cc6c4da`, same tree. Main's own verdict rose 11 → 12 before the merge: #2483 added the unclassified env `CULVERT_PUBLIC_IP_DISCOVERY` |
| 2026-12-23 | `4c160d9` (#2336), `0e5f0ba` (#2338) | hosted CI, then the exact merge results on the moved main | Owner instruction for both. Full CI pass and four gates at each head; focused root tests with `-race`, contracts and checker tests pass on each exact result. Merged as `2447f02` and `952c76b`, same trees. The surface gate lists main's 20 problems: 8 of them are new from #2481 (threat-feed settings and store fields, unclassified) |
| 2026-12-25 | `1f17f9e` (#2497) | hosted CI, then the exact merge result on `95affc4` | Owner instruction. Full CI pass, four gates; main moved without shared files; focused root tests with `-race`, contracts and checker tests pass on the exact result. Merged as `92047b4`, same tree. The surface gate lists main's 22 problems; two are new from #2494 (request-log field `inspection`, unclassified) |
| 2026-12-25 | #2335 merged with main (`e4051ed`) | classification table and mutants re-run on current main, one field at a time | The refresh found half of the test dead: `AdminSettings` became an alias of `adminsettings.Settings` in #2333 and the test could not resolve it, which a green run hid because main classifies no invariant. Fixed by following the alias, and each owner now has its own detector control. 21 fields classified; 6 test mutants and 2 planted product leaks all fail, and disabling the capture rule lets `policy_version` pass, which shows the rule is needed |
| 2026-12-25 | #2329 refreshed on `3c38391` | crawler and surface gate with the proposed classes, compiler-listed users of the four fields | Crawler passes with the four fields classified; adding `saas_store_schema_version` fails naming `GET /api/saas-feed/settings`, `snapshot_version` fails naming `GET /api/cluster/convergence`, and the gate refuses `require_commit` as an operator setting. Surface problems = main's 23 plus the two missing signatures. No admin handler reads any of the four fields |

## 11. Management-debt remediation program

**Inventory on `main` (`f08d88e`):** 101 capabilities. 87 are `unclassified`, holding 436 claims:

| Claim kind | Count |
|---|---|
| `file:proxy` (YAML) | 149 |
| `surface:proxy` (persisted store fields) | 110 |
| `flag:proxy` | 100 |
| `env:proxy` | 30 |
| `module:proxy` | 24 |
| `route:maint` | 11 |
| `route:proxy` | 4 |
| other | 8 |

There are 8 debt entries with 37 missing items, and no exemptions.

**Rules for the program:**
- A claim moves out of `unclassified` only with evidence for its class: an owner, surfaces, and tests where the class
  requires them. Classifying to raise a coverage number is not allowed.
- Every classification is a governed manifest change: once a signer exists, the owner signs it (§2 O3/O4). Engineering
  prepares each batch as a proposal with its evidence. It never self-authorizes.
- Internal invariants stay internal. Snapshot lineage, schema versions and similar fields are classified
  `internal_invariant` or `readonly_state`, never given a GUI to reach parity.
- Priority order:
  1. traffic-security effect
  2. a secret
  3. restart, backup and fleet behavior
  4. operator convenience

**Tiers** (`surface:proxy:` claims named without their prefix; YAML, flag and env twins move with their capability):

| Tier | Claims | Why first | Required evidence | Status |
|---|---|---|---|---|
| T0 traffic security | `default_action`, `default_auth_outcome`, `policy_rules`, `ip_filter_mode`, `ip_list`, `blocklist*`, `threat_*`, `ssl_bypass`, `decryption_profiles`, `decryption_redact_hosts`, `content_scan_bypass_hosts`, `file_block_extensions`, `file_profiles`, `url_categories`, `category_*`, `rewrite_rules`, `upstream_proxies*` | A wrong value silently changes what traffic is allowed, inspected or redirected | MGT-001 row with all phases including `restarts`, a data-path probe (§16.6), convergence when cluster-synced | `ssl_bypass` and `default_action` in progress (§4); the rest OPEN |
| T0 admin-plane access | `trust_forwarded_headers`, `trusted_proxy_cidrs*`, `ui_allow_ips`, `ui_sans`, `auth_enabled`, `idp_profiles`, `rate_limit_*`, `conn_limit_*` | Controls who reaches and authenticates to the admin plane, and the limiter | Same as above, plus RC3 explicit-off semantics | Audited 2026-12-19 (with T0 traffic): 8 defects, each reproduced failing on main `d650237`. A1 rejected `POST /api/security` partially applied → #2351; A2/A3 ui-allow-ips → #2404; A4/D3 managed-DP local writes, D1 blocklist mode, D2 SIGHUP rewrite → branches in §4; A5 exemptions → #2402. RC3 (#2309) in progress; rows OPEN |
| T1 secrets | `session_hmac`, `metrics_token`, `otlp_headers`, `traffic_pseudonym_key*`, the `CULVERT_*_PASSPHRASE` env (SP-001) and the other key env vars | Disclosure risk | `secret` class + crawler row + redaction (RC7) | RC7 in progress; SP-001 awaits O5 |
| T1 scanning | `yara_*`, `scan_decompress_ratio_limit`, `saas_feed_*` | Fail-open or fail-closed posture under load | Row + data-path probe where it gates traffic | `yara_*`: audited 2026-12-19, 5 defects reproduced and fixed in #2393/#2394/#2395 (merged). Classification proposal (owner signs): `yara_enabled`, `yara_on_timeout`, `yara_on_saturation`, `yara_alert_degraded` customer_managed (node-local by design, `haLocal`); `yara_timeout_secs`, `yara_max_inflight` advanced_admin; `yara_settings_saved` sentinel; `-yara-rules-dir` bootstrap (needs a recorded GUI deferral). `scan_decompress_ratio_limit`: audited 2026-12-19, no defect found. Range enforced in the owner (`secscan.ValidateDecompressRatioLimit`, 16–256) on PUT and load; zero/absent means default by design and a PUT of 0 is a 400, not a silent reset; a refused persisted value is surfaced on `scan_decompress_ratio`; GET viewer / PUT admin; audited, deliberately unversioned; the inspect-path verdict is covered by `TestScanDecompressSetting_ChangesTheInspectPathVerdict`. Classification proposal (owner signs): customer_managed, node-local (`haLocal`). `saas_feed_*` (with category overrides): audited 2026-12-19, 9 defects reproduced failing first and fixed in #2401 (unmerged), with the owner-directed CFG-001 amendment (managed data plane: SaaS feed settings and category overrides are control-plane-owned; every other rollback surface keeps the full round trip). Verified correct: SSRF pinning on every install path, signature verification not disable-able by stored values, role checks, explicit-disable survival across restart/rollback/import/CP→DP. Classification proposal (owner signs): customer_managed, control-plane-authoritative on a managed DP |
| T2 operations | `log_*`, `syslog_*`, `otlp_endpoint`, `alert_webhooks`, `support_retention_*`, `base_url`, `pac_*`, `node_groups`, `cp_addresses`, `bandwidth_policies`, `block_page_html`, `autoexclude_*`, `policy_learning_*` | Correctness and convenience; some touch egress (SSRF-guarded) | Row; egress values reuse the SSRF tests | OPEN |
| T3 internal | `snapshot_*`, `exported_at`, `backup_format_version`, `admin_settings_schema`, `saas_store_schema_version`, `legacy_ldap_retired`, `proxy_auth_established`, `require_commit`, `traffic_key_rotation_*`, `ca_fingerprint`, `policy_version` | Not operator settings | `internal_invariant`/`readonly_state` with a rationale; a read-only surface only where support needs one | OPEN (cheap batch, needs the owner's signature) |
| Flags, YAML, env | 100 flags, 149 YAML keys, 30 env vars | Mostly twins of the rows above | Folded into their capability, or a recorded `bootstrap` decision (startup-only, trust boundary) | Follows T0–T3 |
| Modules | 24 + 2 | Dependency surface | `dependency` class via standing policy SP-002 (O5) | Awaits O5 |

**Discovery channels still to bring into scope (§16.7)**, in order of deployment-integrity risk:
1. Compose, Dockerfile, systemd: `CMD` flags must be claimed flags. #2291 showed deployment defaults decide
   persistence.
2. Installers: trust overrides, RC6.
3. JSON persisted-store decode sites.
4. Build variants.
5. All four, plus Compose/Dockerfile/systemd, are **on main** since #2331 merged (`94a47b2`, 2026-12-18, owner's
   instruction). The activation precondition "every channel lands before enforcement" is met for these channels;
   external module internals remain declared only.

A channel's newly visible declarations are recorded as an inventory expansion, counted separately from debt created by
new code, so the ratchet stays honest.
