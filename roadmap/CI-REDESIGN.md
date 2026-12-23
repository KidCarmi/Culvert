# CI/CD Redesign — Lane Architecture & Retirement Checklist

## 0. Current status (authoritative)

**2026-12-23: the program is COMPLETE and in maintenance.** See the
[closeout](#34-program-closeout-2026-12-23) and
[CI-OPERATIONS](../docs/engineering/CI-OPERATIONS.md). Where this section or a
later one disagrees with the closeout, the closeout wins. The rest of this
section is the status as of 2026-09-25.

As of 2026-09-25, main `fb0e92c` (#1498, the lane start order, §18.5.1)
plus the second determinism slice (§19.1); before it, main `b59c054` (#1497: per-platform qualification pulls,
§21.7.1; the first build-once release, `v1.0.244`, §21.7.2) plus the lane
start-order change measured in §18.5.1; before it, main `0cf1245` (#1488,
toolchain consistency, §20) plus build-once image promotion (§21); before it, main `6ec745d` (#1487); before that, main `75dbb8b` (#1486: targeted report dispatches skip the
trend) plus the first natural-run measurements (§18.3–§18.5) and the
conformance-fixture change (§19). This table
is the one place that says where the plan stands. The sections below it are
the record of how each stage was built and measured; where their present
tense disagrees with this table, this table wins.

| Stage | Implemented | Operationally verified | Awaiting natural samples | Remaining backlog |
|---|---|---|---|---|
| Lane architecture, retirement steps 2–7 (§1–§3) | Yes | Yes: Fast/Deep gates carry every PR; QA/Security are pass-through on PRs | — | Step 1 (branch protection names Fast/Deep only; admin) and step 8 (traffic-smoke promotion, then retire `proxy-pr-gate.yml`) |
| Release publication gating (§5a) | Yes: one predicate over `.github/release-evidence.txt` via `require-release-evidence.sh`; `docker` pushes candidate tags only; `promote-image` moves `latest`/`main`/semver onto the tested digest; every asset is staged as a draft | Yes: on `3febe59` main QA failed, so `Auto-Tag Release` and `Promote moving channels (main)` both refused at their evidence step and nothing was promoted (CI run 35905503220) | — | — (build-once promotion: §21) |
| Build-once image promotion (§21) | Yes: the main push builds + qualifies one signed candidate; the tag run reuses it by digest (binding → published alias → main candidate → owner-authorized rebuild), re-qualifies it and signs it in the tag context; auto-tag consumes the candidate's version | Locally: 56 mocked state-transition cases, a real-Docker qualification test (§21.7.1) and workflow walls, each defect gate mutation-proven. Live: the first main push (36111817278) failed qualification on a #1496 defect, fixed by #1497 with nothing public moved (§21.7.1); the fixed chain then released `v1.0.244` end to end — candidate qualified on both architectures, the tag run reused it without rebuilding (record + qualification verified), signed it in the tag context, and the catalog digest matched (§21.7.2) | Retry reuse (a main re-run reusing its own candidate) has not occurred naturally; latency has one sample (tag run 701 s against a 861 s median) (§21.7.2) | Security/QA workflows still build their own scan images from source (§21.8) |
| Stage 1: QA scheduling (§8) | Yes | Yes | — | — |
| Stages 2A/2B: coverage from the race run, race ownership by event (§9–§10) | Yes | Yes | — | — |
| Stage 3: native cross-compilation in the production image (§11) | Yes: `FROM --platform=$BUILDPLATFORM`, `-trimpath -buildvcs=false` | Yes (byte-identical binaries, measured) | — | — |
| Toolchain consistency (§20) | Yes: the root `go.mod` `toolchain go1.26.8` line drives CI, release binaries and every builder image (`golang:1.26.8-alpine` pinned by digest); walled with negative controls | Yes: CI-qualified on #1488 (both arches reproducible, every builder and binary records `go1.26.8`); the Dockerfile binary checks now compare against the pin (§21.2) | Performance samples before this change ran Go 1.26.6 (§20) | Moving to Go 1.27 needs a lint-tool upgrade first (§20); the installer's operator-side source-build fallback stays unpinned |
| Stage 4: E2E image dependency discipline and recipe parity (§12) | Yes | Yes | — | — |
| Stages 5A–5C: sharded race + coverage in QA and in the Fast PR Gate (§13–§15) | Yes: 4 root shards + a non-root lane on one engine | Yes | — | Lane start order adopted (§18.5.1): `internal/mcp/execution` is handed to `go test` first — Fast runner time −7 %, Fast −118 s median, PR completion unchanged (Deep bounds it); root-state/package isolation remains |
| Stage 6A: small restore fixtures by default (§16) | Yes | Yes | — | — |
| Stage 6B: reporting + weekly equivalence audit (§17, §18) | Yes | Schema v2 verified live: 28 on-demand PR reports read their evidence from artifacts and named a verified cohort; a metadata-only report stays `unknown`/unverified. The first automatic v2 report on main failed closed (HTTP 403, rate limit suspected) and its re-run verified it (§18.3.1) | Scheduler: the first audit (Sunday 2026-09-27 06:23 UTC) and its 09:43 backstop have not fired — **pending**. Verified cohorts: **1**. Successful executions: Fast `race` 16, Fast `race+frontend+mcp` 8, main QA 1. The PR samples all come from one 12-hour window, so every baseline stays provisional (§18.4) | — (the dispatch fix is confirmed live: a targeted dispatch skipped the trend, an empty one ran it; §18.3.1) |

Remaining backlog, in the order the measurements support (§18.5):

1. ~~**The non-root lane**~~ — measured (§18.5.1): starting
   `internal/mcp/execution` first cut the lane in every trial (median 769 →
   418 s) and Fast runner time by 7 %; a separate job cut Fast more but saved
   no runner time. Neither moved PR completion: Deep finished last in 8 of 9
   trials. Start order adopted; the separate job rejected.
2. **Determinism** — the longest job on both QA (≈860 s) and the Deep PR
   gate (median 897 s). First slice done: repeated OpenAPI fixture
   preparation in the conformance tests (§19). Second slice (§19.1): a
   whole-package profile found the HA resume wait in `TestChaos55` was
   234 s of the root double run's 936 s, almost all of it waiting; shortened
   for the tests that only use the resume as setup, the root double run
   falls from a median 910.9 s to 735.7 s locally. Post-merge CI
   (§19.1.1, 2026-10-03): the determinism step on main QA fell from a
   median 863 s (8 runs) to 705 s (4 runs). In PR Deep it landed below the
   pre-change range in 14 of 15 completed attempts. This is a step-level
   reduction only, not a gate-latency or runner-time claim. Next
   candidate: the MCP event spool's per-spool PBKDF2 (≈221 s of CPU).
3. **Root-state/package isolation** — packages whose tests share process or
   on-disk state cannot be split or reordered safely; this bounds items 1–2.
4. **Repeated static-contract work** — many walls re-read and re-parse the
   same workflow and source files independently.
5. ~~**Main-to-tag build-once promotion**~~ — implemented (§21) and
   released end to end as `v1.0.244` (§21.7.2); retry reuse not yet
   observed.
6. ~~**Toolchain consistency**~~ — done (§20): one pinned compiler, Go
   1.26.8. Follow-up: adopting Go 1.27 needs the pinned golangci-lint
   upgraded first.

None is implemented by the closeout. Unrelated test investigations stay
outside this plan.

**2026-12-16 (§22):** the account's 40 hosted runners are saturated by PR
traffic. Main QA's 68 min were 52 min of queue; PRs reached both-green at p50
121 min against a 19.5 min uncontended minimum. Under saturation, runner
minutes and dependency levels are latency (§22.3). The advisory second
golangci-lint run is retired in favour of annotations from the gate's own
analysis (§22.6); the next candidate is removing a level from the required
path (§22.7).

Historical status (2026-07-03; superseded by the table above): **retirement steps 2–4, §3.9 docker-skip, AND steps 5–7 in
PASS-THROUGH MODE applied** (2026-07-03). The heavy installer/maint e2e
workflows are nightly + path-filtered on PRs; catalog-e2e and CodeQL are
PR-path-scoped; the QEMU image build no longer runs on PRs. Steps 5–7 were
executed **required-check-safe**: `qa-gate.yml` and
`security-release-gate.yml` keep their `pull_request` triggers and aggregate
check names (`✅ QA Gate — APPROVED`, `✅ Security Gate — APPROVED`), but on
PRs every heavy job skips and the aggregates (now `if: always()` +
skipped-as-pass) report success with a "superseded by Fast/Deep PR Gate"
summary — full behavior is unchanged on main pushes, tags, and the new
weekly scan cron. `code-review.yml`'s coverage-delta and build jobs are
deleted (tidy check moved into the Fast Gate's hygiene job).

REMAINING (repo-admin only): **step 1** — in Settings → Branches, require
`✅ Fast PR Gate — APPROVED` and `✅ Deep PR Gate — APPROVED`; once no rule
requires the QA/Security aggregate names, the two pass-through workflows'
`pull_request` triggers (and eventually the files' PR paths) can be dropped
in a trivial follow-up. **Step 8** — promote traffic-smoke after its
two-week flake-free window, then retire `proxy-pr-gate.yml`. This document
is the authority for what supersedes what. **CI-review fix pass applied (2026-07-03,
five-perspective agent review)**: P0s — qa-logic pipefail (main/tag QA gate
could green on failing tests), docs-only classifier carve-out for the
load-bearing SAML reference doc, auto-tag now waits for BOTH gate approvals
on the SHA before tagging (mechanical release gating; tag-echo re-runs
dropped from qa-gate/catalog/installer/maint workflows). Supply chain —
top-level permissions on all workflows, Dependency-Obituary SHA-pinned,
ref_name env-indirection, installer-script tag-pinned, dependabot covers
cmd/culvert-maint + docker. Filters — admin-plane (ui_*.go), upstream*.go,
update/backup/restore/geoip/events, .trivyignore, trust material
(trusted_root.json, release_identity.env), deep-gate self-validation.
Cost — ci.yml test/smoke PR-skip, proxy-pr-gate.yml deleted (triple
duplicate), buildx cache main-scope fallback, fuzz Mon/Wed/Fri, conditional
cancel-in-progress on ci.yml, nightly concurrency groups isolated.
Reliability — deep-gate trivy DB mirror, TEST_SEED everywhere, determinism
failure DX (seed + artifact), timeout-minutes on every job. **Hygiene batch applied
(2026-07-03)**: `.github/actions/needs-verdict` is now THE skipped-as-pass
aggregate (all four gate aggregates use it); `.github/scripts/
coverage-floor.sh` is THE coverage contract (Fast Gate + qa-gate share one
floors table); every job uses the `setup-go-cache` composite (31 direct
call sites migrated, GO_VERSION envs removed); playwright browsers cached.
STILL DEFERRED: classify-diff consolidation (the fast/deep filter sets are
intentionally different — reciprocal sync comments added instead, incl.
deep-gate↔codeql), release-matrix consolidation (release machinery, ~10
min/release payoff only).

## 1. Lane architecture

| Lane | Workflow | Trigger | Role |
|------|----------|---------|------|
| A — Fast PR Gate | `pr-fast-gate.yml` | every PR | **The** required merge check: fmt/vet/build (+arm64 compile, static-binary assert), golangci-lint, ONE full `-race` run owning both coverage contracts (global 55% + per-file floors), benchgate (allocs/op), govulncheck+gosec (pinned), gitleaks (runs even on docs-only PRs), maint-agent module (path-gated), traffic smoke (advisory) |
| B — Deep PR Gate | `pr-deep-gate.yml` | every PR, jobs path-gated | Required-if-run supplementary depth: build-image-once → trivy image + compose validation, hadolint, staticcheck, determinism (`-count=2 -shuffle`, triggered by any `*_test.go`; root and the other packages on separate runners, §33), go-licenses on `go.mod/go.sum`, packaging (shellcheck/visudo/systemd) |
| C — Nightly/weekly | `proxy-nightly-e2e.yml`, `proxy-weekly-stress.yml`, `fuzz-nightly.yml`, `proxy-ui-e2e.yml`, `auth-idp-interop.yml` | schedule | Load, stress, leak, restart-under-traffic, benchmarks, coverage-guided fuzzing, UI e2e, IdP interop |
| D — Security assurance | Lane A fast trio + `codeql.yml` + `security-release-gate.yml` (until retired) | PR + schedule | SAST/deps/secrets/SBOM/SARIF |
| E — Release | `ci.yml` docker/catalog-pipeline/release/provenance path + `security-release-gate.yml` on tags | tags `v*`, main push | Multi-arch build, SBOM, cosign, SLSA, catalog gate, evidence |
| F — Installer/OVA | `install-lifecycle-e2e.yml`, `maint-agent-*-e2e.yml` + Lane B packaging job | PR (to be path-filtered), release | install/migrate/upgrade/rollback, agent lifecycle, appliance assertions |

Docs-only PR handling: neither PR gate uses workflow-level `paths:` filters —
a required check whose workflow never runs sits at "Expected" and blocks merge
forever. Instead a `changes` job classifies the diff (dependency-free
`git diff HEAD^1 HEAD` on the merge ref), jobs self-gate with `if:`, and the
always-running `*-approved` aggregates treat skipped as passing.

## 2. Duplication being removed (why the parallel phase exists)

Pre-redesign, every PR ran: **3×** the full `-race` suite (qa-logic ran it
twice internally + security-gate tests-race), 2 more full non-race runs
(determinism ×2 counts), 2 `-short` runs (coverage-delta), **~13** docker
image builds, four 35-minute installer/maint e2e jobs, multi-arch
arm64-via-QEMU builds that were never pushed, and CodeQL — with no path
filters anywhere except proxy-ui-e2e.

## 3. Retirement checklist (follow-up PR, after ≥1 green parallel cycle)

Time-box the parallel phase to **one week** — it costs roughly +50% CI spend.
Execute in this order; each ✂ step pairs a workflow change with a
branch-protection edit **in the same sitting**:

1. **Add `Fast PR Gate / ✅ Fast PR Gate — APPROVED` and
   `Deep PR Gate / ✅ Deep PR Gate — APPROVED` to required checks** once each
   has one green cycle. Do NOT remove any existing required check yet.
2. **Move the heavy e2e off the PR path first** (they dominate cost):
   - `install-lifecycle-e2e.yml` → `schedule` (nightly) + `push: tags v*` +
     PR `paths: [scripts/**, packaging/**, docker-compose*.yml, Dockerfile*]`
   - `maint-agent-backup-upgrade-e2e.yml` → same treatment
   - `maint-agent-update-e2e.yml` stays as the PR representative but gains
     the same `paths:` filter (it is advisory-by-paths, not required, so a
     workflow-level filter is safe here).
3. **Path-filter `catalog-e2e.yml`** (do not delete — it is the behavioral
   coverage for the release trust chain):
   `paths: [release_*.go, internal/**, test/e2e/**, Dockerfile, go.mod, go.sum, .github/workflows/catalog-e2e.yml]`
4. **Move `codeql.yml` off every-PR**: keep the weekly schedule + main push;
   add PR `paths:` for the security surface (same globs as Lane B's
   `security` filter) if PR-time CodeQL is still wanted.
5. ✂ **Retire `qa-gate.yml`** — superseded map:
   qa-logic/qa-coverage → Lane A `test-race`; qa-determinism → Lane B
   `determinism`; qa-infra-compose → Lane B `compose-validate`; qa-os →
   Lane A `hygiene` (static assert); qa-contract → covered by `./...` in
   Lane A; qa-agent → Lane A `agent` + Lane B `packaging`; qa-bench →
   Lane A `benchgate`. **Remove `qa-gate-approved` from required checks in
   the same change** — a deleted workflow's required check hard-blocks all
   merges at "Expected".
6. ✂ **Slim `security-release-gate.yml`** to tags/main-push/schedule only
   (it remains the release-time evidence gate): PR-time gosec/govulncheck/
   gitleaks now live in Lane A; trivy-image/hadolint/go-licenses in Lane B.
   Keep trivy-fs, SBOM, SARIF uploads, and the aggregate on the
   non-PR triggers. Update required checks if `release-approved` was required
   on PRs.
7. ✂ **Slim `code-review.yml`**: `lint` is superseded by Lane A (keep the
   reviewdog inline-comment variant only if the team wants inline comments);
   `coverage-delta` (two extra test runs) is superseded by Lane A's floors —
   delete or keep as advisory; `build` superseded by Lane A `hygiene`.
8. **`proxy-pr-gate.yml`** retires once Lane A's `traffic-smoke` is promoted
   (see §4).
9. **`ci.yml` constraints — do not violate:**
   - The workflow **name `CI` must not change** and the workflow must not be
     split in a way that changes its name: `publish-catalog-r2.yml`
     triggers on `workflow_run: workflows: ["CI"]`. Renaming it silently
     kills signed-catalog publication to the R2 origin (the
     `CULVERT_RELEASE_CATALOG_URL` auto-seed origin, and since the Pages
     retirement the ONLY one). If it is ever renamed, update
     `publish-catalog-r2.yml` in the same PR.
   - The `docker` job on main-push/tags is **release machinery** (next-version
     compute, push/retag, cosign, `proxy_digest`/`version_bare` outputs
     consumed by `catalog-pipeline`, transitively gating `release`). The
     PR-only `_build-image.yml` reusable must never replace it.
   - Optional PR-cost win that IS safe: make the `docker` job build
     amd64-only (`push: false` already) on `pull_request` events, or skip it
     on PRs entirely now that Lane B builds+scans the image; verify
     `catalog-pipeline`'s `needs: [docker]` if-chain first.
   - Before restructuring the tag path at all, verify how tag-triggered runs
     fire today: `auto-tag` pushes tags with `GITHUB_TOKEN`, which does
     **not** trigger workflows — confirm the actual release trigger chain
     (manual tags / PAT) before assuming `tags: v*` reproduces it.

## 4. Traffic-smoke promotion criterion

`pr-fast-gate.yml`'s `traffic-smoke` job is `continue-on-error: true` and
excluded from the aggregate's `needs`. Promote it (drop `continue-on-error`,
add to `needs`) after **two weeks of flake-free runs** across the nightly
proxy lane and the advisory PR runs — the workflow file itself says the
traffic-plane suite must prove stability first. Then retire
`proxy-pr-gate.yml` (step 8).

## 5. Required branch-protection checks (end state)

- `Fast PR Gate / ✅ Fast PR Gate — APPROVED`
- `Deep PR Gate / ✅ Deep PR Gate — APPROVED`
- (optional) `CodeQL / analyze` if PR-time CodeQL is retained on security paths

Everything else — nightly stress/load/fuzz, weekly IdP interop, UI e2e,
benchmarks, heavy installer e2e — is scheduled/advisory, and release-blocking
only via the tag-path gates.

### 5a. Release-gate integrity (PANW audit item 1 — REQUIRED admin step)

Every release-publishing job gates on ONE predicate over ONE manifest:
`.github/scripts/require-release-evidence.sh` reads
`.github/release-evidence.txt` and resolves each row through
`.github/scripts/require-gate.sh`, which binds the verdict to the workflow
**file** path and to a main-push run of the exact commit (a spoofed check-run
*name* or a tag-triggered re-run of the same SHA cannot self-approve). A
`mandatory` row refuses on failed, cancelled, pending, skipped, neutral or
absent. This is the in-repo backstop.

It is a BACKSTOP, not the primary control. On the tag path `require-gate.sh`
is checked out from the **tagged tree**, so anyone able to push an arbitrary
`v*` tag can also strip the guard. The primary control is a **repo ruleset
that restricts `v*` tag creation to the `github-actions[bot]`** (i.e. only
`auto-tag` may mint release tags; humans cannot push `v*` at all):

> Settings → Rules → Rulesets → New tag ruleset → Target `v*` →
> Restrict creations → Bypass list: `github-actions[bot]` only.

Until that ruleset exists, a maintainer with push access can still hand-push a
tag on a *reviewed, green* commit (the in-repo guard allows exactly that and
refuses a non-green commit). Set the ruleset to close the arbitrary-tree class.

**Closed (was deferred, Phase 2).** A *main* push used to publish and
cosign-sign `ghcr:latest` in parallel with the gate, so a commit that later
failed the gate had already shipped a signed `latest` (run 35507615339
published 29 minutes before the QA/Security verdict existed). Now `docker`
pushes only non-channel candidate tags (`candidate-<run_id>`, `sha-<short>`),
and the evidence-gated `promote-image` job moves `latest`/`main`/semver onto
that exact tested digest; every release asset is staged as a draft and only
`publish-release` turns it public. Runbook:
`docs/operator/release-publication-gating.md`.

### 5b. Egress control on the signing jobs (PANW audit item 2)

The OIDC-token-bearing jobs (`docker`, `catalog-pipeline`, `release`, plus the
`_build-image` reusable, and `pr-fast-gate/test-race`)
run `go build`/`go test`/`docker build` over the full dependency graph while
holding the cosign signing identity. A compromised transitive dep could
exfiltrate that token. **Phase 2a (applied):** `step-security/harden-runner`
runs in `egress-policy: audit` as the first step of each — non-breaking egress
monitoring + a baseline for the block flip. golangci-lint is now installed via
checksum-verified `go install` (was `curl | sh` off a mutable tag ref).

### 5d. SBOM + reproducibility (PANW audit item 4)

The Dockerfile no longer runs `go mod tidy` at image-build time — the image
builds from the exact reviewed `go.mod`/`go.sum` (tidiness is enforced in CI by
the Fast Gate's `go mod tidy -diff`, not re-resolved in the image layer). All
Go builds (image, `test`, and the `release` matrix) now pass `-trimpath` as
reproducibility groundwork. **Caveat:** `-trimpath` is a build-input change, so
the first tagged release carrying it produces different binary hashes (and
therefore different SLSA subject digests) than prior releases — expected, not
tampering; note it in that release's changelog.

**Reproducible-build determinism (verifiable-provenance groundwork).** The two
release builds (`ci.yml`, proxy + `culvert-maint`) now also pass `-buildvcs=false`.
This was **required, not cosmetic**: `culvert-maint` is a separate module with no
own `.git`, it reads the ROOT repo status, and the proxy binary written by the
earlier matrix step is an untracked, non-gitignored sibling — so the default
`auto` stamped `vcs.modified=true` and made the maint SLSA subject
**order-dependent** (a clean-tree rebuild would hash-mismatch). With `false`, both
binaries are byte-reproducible independent of tree state (the commit is already
carried by the tag + provenance, so the VCS stamp is redundant); the first release
after this again changes the hashes (expected). A Deep-gate **build-determinism**
step (two identical-flag builds must be byte-identical, to `RUNNER_TEMP`) now
guards this on every Go-touching PR — for **both** release modules (proxy AND
`culvert-maint`, the module that carried the bug), so a future maint-specific
non-determinism regression is caught too.

**F1 — verifiable provenance (DONE).** A tag-path `verify-reproducible` matrix
job (`ci.yml`, `needs: [aggregate-subjects]`) independently rebuilds every
released binary at the tag (fresh checkout, fresh runner) and asserts each
rebuilt `sha256` EQUALS the signed SLSA subject decoded from
`aggregate-subjects.outputs.hashes` — the exact bytes `provenance` signs. Any
mismatch (or a missing subject / drifted filename) fails the leg **closed**, and
`provenance` is gated on it (`needs: [aggregate-subjects, verify-reproducible]`),
so a reproducibility break on ANY leg withholds the SLSA attestation and reds the
release. The build is a **shared composite** (`.github/actions/build-release-binaries`)
that BOTH the `release` job and `verify-reproducible` call, so the independent
rebuild can never drift from the real build (a two-copy build command would make
the check tautological or falsely-red). Honest scope: this is **same-image,
same-pinned-toolchain** reproduction (`setup-go-cache` reads `go-version-file:
go.mod` for both; Go 1.26.6 today),
not an independent-environment rebuild — SLSA's trusted builder covers build
integrity; F1 verifies *determinism* (catches dep/toolchain-drift/tampering
nondeterrminism between hashing and signing). The verify job is `contents: read`
only (signs nothing — deliberately no `id-token`). **Guardrail:** never add
`always()`/`success()`/a status function to `provenance`'s `if:`, or the gate
silently opens. **Image binary (closed).** The production `Dockerfile` used to
build with the default `-buildvcs=auto`; its `.dockerignore` strips tracked
files while keeping `.git`, so the image binary shipped `vcs.modified=true`.
Both Go stages now build with `-trimpath -buildvcs=false` (§11), so the image
binary is tree-state reproducible too.

**F2 — runtime version stamp (DONE).** Prompted by the first LIVE
authoritative MCP Observe Acceptance (v1.0.202), which failed its required
`artifact.version` criterion: `main.version` was stamped correctly by the
release build (`-X main.version=${REF_NAME}`), but the live `/healthz`
handler omitted the `version` field entirely, so the release's runtime
version stamp was unverifiable. Two fail-closed gates now guard this, both
wired from `.github/scripts/` (deliberately called a "version stamp", not a
"release identity" — that term is reserved for the cosign/Sigstore
signer-trust identity verified separately in this same pipeline):
- **`assert-release-ref.sh`** runs on the `release` job (before
  `Build release binaries`) AND on `verify-reproducible` (before
  `Rebuild release binaries`) — it refuses to build/sign when `REF_NAME` is
  empty or not a `vX.Y.Z` tag, so an official signed binary can never be
  stamped with an empty/dev/latest/SHA version.
- **`assert-runtime-version.sh`** runs only on the native `linux/amd64` leg
  of `release` (a foreign-platform binary can't execute on the runner): it
  boots the exact just-built bytes-under-signature with `-ui-no-tls`, polls
  `GET /healthz` on the admin listener, and asserts the reported `version`
  field equals the release tag. This is the check that would have caught
  v1.0.202 — it proves the signed binary surfaces its version stamp at
  runtime, not just that the linker flag was set.

`api/openapi/openapi.yaml`'s `HealthStatus.version` documents the field
these gates enforce. See `TestHealthz_ReportsRuntimeVersion` (handler) and
the `release_version_identity` test family (guard behavior) for the pinned
contract.

Every GitHub Release now carries **per-module CycloneDX SBOMs** for its binaries
(`culvert.sbom.cdx.json` + `culvert-maint.sbom.cdx.json`), generated once on the
linux/amd64 leg (syft reads the embedded Go build-info, identical across
GOOS/GOARCH). This replaces the prior state where the source-tree SBOM was a
90-day artifact falsely documented as "attached to every release" and the 7
released binaries had no SBOM at all. The SBOMs are Release *assets*, a channel
disjoint from the SLSA subjects, so the `aggregate-subjects` `==7` invariant is
untouched. The image already ships a BuildKit CycloneDX SBOM attestation
(`sbom: true`), so it is out of scope here.

**cosign 2.x→3.x bundle migration (DONE).** The pinned `cosign-installer@v4.1.2`
installs cosign **3.0.6**, which removed `sign-blob`/`attest-blob`'s detached
`--output-certificate`/`--output-signature` — so the binary/SBOM signing steps
were latently broken on the next tag (corroborated: release v1.0.0 shipped zero
binary/SBOM assets). Migrated to the cosign-3.x **new-format Sigstore bundle**
(`--bundle *.sigstore.json`, matching the catalog step) on all three paths:
- **Binaries** now ship a single `<binary>.sigstore.json` bundle instead of
  `.sig`/`.pem`.
- **SBOMs** are signed **standalone** with `cosign sign-blob --bundle`
  (`<sbom>.sigstore.json`, new-format Sigstore bundle). Deliberately NOT
  `attest-blob` with a binary subject: the SBOMs are per-**module** and shared by
  every arch binary, so binding one to a single binary's digest (e.g.
  linux/amd64) would make `verify-blob-attestation` fail the subject check for
  the arm64/darwin/windows binaries. A standalone signed SBOM verifies for
  consumers of any released binary.
- The cosign binary is explicitly pinned (`cosign-release: 'v3.0.6'`) on all
  Install-cosign steps so a future installer bump can't silently reintroduce the
  flag drift.
- **Operator impact:** `packaging/culvert-maint/install.sh` now verifies with
  `cosign verify-blob --bundle`, the verifier container default is bumped to
  `ghcr.io/sigstore/cosign/cosign:v3.0.6` (the correct GHCR path — the prior
  `ghcr.io/sigstore/cosign:*` reference was never a pullable image), and the
  local-binary override is `CULVERT_MAINT_BUNDLE` (was `CULVERT_MAINT_SIG`/`_PEM`).
  **Operators who pinned a cosign v2.x digest via `CULVERT_MAINT_COSIGN_IMAGE`
  MUST re-pin to v3.0.6** — a v2.x verifier cannot parse a v3 new-format bundle.
- No CI lane runs a real keyless verify (needs OIDC), so
  `cosign_bundle_migration_test.go` string-pins the bundle wiring on both the
  producer (`ci.yml`) and consumer (`install.sh`) as the regression guard.

**Follow-ups:** a single consolidated evidence-bundle tarball (SBOMs + provenance
+ scan reports + gate summaries per tag) is optional (those artifacts already
exist individually).

### 5c. DAST — attack the running product (PANW audit item 3)

`dast-nightly.yml` (scheduled) boots the real proxy and points scanners at it:
`testssl.sh` against the admin UI TLS (**gated** on legacy protocols / weak
cipher families — not on severity, since a self-signed cert is a legitimate
HIGH PKI finding), an **authenticated** OWASP ZAP baseline (see below), and a
gosec run with **G401 (weak crypto) + G402 (InsecureSkipVerify) re-included**
(report-only discovery of the surface the blocking gates' blanket exclusion
hides).

**Authenticated ZAP (DONE).** The ZAP job scans the **configured** proxy so the
auth/session/CSRF/RBAC stack is live — not a first-run open server where it is
inert. It provisions an admin via `POST /api/setup/complete`, proves auth now
bites (a protected route returns **401** unauthenticated), logs in, and injects
the `ps_ui_session` cookie on **every** ZAP request via the Replacer add-on
(`matchtype=REQ_HEADER` adds the header when absent), with a positive
authenticated-**200** reach-check bracketing the anon-401 smoke so a cookie-name
regression can't silently un-authenticate the scan. The admin UI is a **SPA**
whose protected `/api/*` routes are fetched from JavaScript, so the job also runs
the **AJAX (JS-aware) spider** (`-j`, duration-capped) — a headless browser that
executes the SPA's JS so ZAP actually reaches the post-login API surface, not
just the static shell. `/api/auth/logout` is globally excluded so a stray hit
can't drop the session mid-scan. The
provision/gate checks are a deterministic (non-advisory) guard; ZAP findings
stay advisory (`-I` + `|| true`).

The forged-leaf TLS posture of the **inspected path** — the product's core
function — is asserted deterministically + hermetically by
`TestMITM_ForgedLeafTLSPosture` (Go, default suite): TLS ≥ 1.2, AEAD cipher,
ECDSA P-256 leaf, and a TLS 1.1 client refused. An external scanner through the
CONNECT path is infeasible in CI (the shipped binary has no runtime
loopback-SSRF relax — that is test-only). `proxy.go`'s client-facing
`tls.Config` now pins `MinVersion: tls.VersionTLS12` explicitly (was relying on
the Go default) so the floor is contractual.

**G401/G402 now ENFORCED (DONE).** The blocking gosec (Fast Gate root +
cmd/culvert-maint, the release/QA gates, and `.golangci.yml`) no longer
blanket-excludes G401 (weak crypto) / G402 (InsecureSkipVerify). The discovery
delta was exactly three G402 sites, all already config-gated operator opt-ins
(`auth_oidc.go`, `auth_oidc_flow.go`, `auth_ldap.go` — `cfg.TLSSkipVerify`); each
now carries an at-site `// #nosec G402 -- <reason>` (the form standalone gosec
honors, vs the prior `//nolint:gosec` which it ignored — that mismatch was the
sole reason for the blanket exclude). Zero G401 findings. Net: no product
behavior change; any NEW ungated `InsecureSkipVerify` or weak hash now fails CI.
The nightly DAST J4 lane is retained as a report-only view of the *remaining*
excluded classes (G703/G704, SSRF/forward-proxy-by-design).

**HSTS — evaluated and dropped.** Admin-UI HSTS was implemented and reviewed but
**cancelled**: HSTS is host-scoped (not port-scoped, RFC 6797 §8.3), so a header
from the HTTPS UI (:9090) would force-upgrade the same host's **always-HTTP**
proxy/PAC/health port (:8080) to HTTPS in an admin's browser, breaking PAC
auto-config in Culvert's default same-host topology. Only revisit as an **opt-in**
(default off) for operators who run the UI on a dedicated host.

**Follow-ups:** a client-side cipher **allowlist** on the inspect `tls.Config`
(MinVersion is pinned; the suite set still inherits Go defaults); optionally
promote the ZAP/testssl findings from advisory to blocking after a stable
baseline.

**Phase 2b (TODO — flip to block after one real tagged release):** harden-runner
`block` is NOT applied yet because the Actions runtime/OIDC/cache use
per-region FQDNs under `*.actions.githubusercontent.com` that block can't
reliably match without an empirical baseline, and a wrong allowlist mid-pipeline
yields a *partial* release (images already signed to ghcr, release aborted).
Procedure: run one real `v*` release with audit on, read harden-runner's
reported endpoints, then set `egress-policy: block` + `allowed-endpoints` pinned
to those exact FQDNs. Known-required hosts (starting list, confirm against the
report): `github.com:443`, `api.github.com:443`, `uploads.github.com:443`,
`release-assets.githubusercontent.com:443`, `objects.githubusercontent.com:443`,
`codeload.github.com:443`, the reported `*.actions.githubusercontent.com` +
`*.blob.core.windows.net` FQDNs (Actions/OIDC/artifacts/gha-cache),
`ghcr.io:443`, `pkg-containers.githubusercontent.com:443`,
`proxy.golang.org:443`, `sum.golang.org:443`, `storage.googleapis.com:443`,
`fulcio.sigstore.dev:443`, `rekor.sigstore.dev:443`,
`tuf-repo-cdn.sigstore.dev:443`, `registry-1.docker.io:443`,
`auth.docker.io:443`, `production.cloudflare.docker.com:443`. Note: the
`docker` job's in-container build egress (apk, `go mod download` inside
buildkit) bypasses harden-runner — block there protects only the host-side
cosign step. The `provenance` job is an SLSA reusable workflow (`@v2.1.0`,
tag-pinned by design) — harden-runner cannot be injected into it; accepted gap.

## 6. Pinning policy

GitHub Actions: full commit SHA + version comment (enforced convention).
Go-installed tools: exact versions (gosec v2.27.1, govulncheck v1.5.0,
go-licenses v1.6.0, staticcheck 2025.1, golangci-lint v2.5.0). Exception:
`benchstat@latest` — `golang.org/x/perf` publishes no tagged releases and it
only feeds the informational weekly diff. Known remaining unpinned ref:
`KidCarmi/Dependency-Obituary@main` (first-party, advisory,
continue-on-error).

## 7. Expected PR wall-time

| Scenario | Before | After retirement |
|----------|--------|------------------|
| Docs-only PR | ~40–60 min of jobs | gitleaks + aggregates (~2 min) |
| Typical Go PR | ~40–60 min | ~10–15 min (bounded by the single `-race` run) |
| Proxy/security/deps PR | ~40–60 min | ~20–30 min (Lane A ∥ Lane B, image built once) |
| Release tag | ~60+ min | unchanged by design (full evidence) |

## 8. Stage 1 — QA scheduling (shipped)

Six QA Gate jobs — `qa-determinism`, `qa-coverage`, `qa-infra-compose`,
`qa-os`, `qa-contract`, `qa-bench` — carried `needs: qa-logic` while consuming
no output and no artifact from it. The edge bought nothing and serialised the
longest job in the workflow (a full `-race` suite, ~25 min observed) in front of
every one of them on main pushes and manual dispatches. Stage 1 removes the six
edges, leaving all eight substantive jobs independent and joined only by the
`✅ QA Gate — APPROVED` aggregate.

The PR-time skip those jobs used to inherit by CASCADE from `qa-logic`'s own
`if:` is now stated on each job explicitly
(`if: github.event_name != 'pull_request'`). Dropping the edge without restoring
the condition would have started running the whole QA suite on every pull
request — the opposite of retirement step 5. `always()` is deliberately NOT used:
it would also run the jobs on PRs and after a cancellation.

Unchanged by design: workflow name, job ids, required-check names, the trigger
matrix (push→main, pull_request→main, workflow_dispatch; no schedule, no tag
push), every command, flag, seed, coverage floor, timeout, permission,
concurrency group, artifact and cleanup step, the aggregate's `always()`, the
shared `needs-verdict` action, and `qa-gate.yml`'s `mandatory` row in
`.github/release-evidence.txt`.

Behaviour change, intended: a `qa-logic` failure no longer suppresses its former
dependents — they run and report their own verdict. The aggregate still refuses,
because it still needs all eight.

Wall: `qa_gate_scheduling_test.go` (5 tests / 22 sub-cases). It parses the real
workflow and drives the REAL `needs-verdict` composite action's shell rather
than a re-implementation of its jq. Every assertion was verified failing against
the pre-change tree or against an injected defect (re-added edge, dropped `if:`,
`always()` substitution, a job dropped from the aggregate, a restored tag
trigger, and a `needs-verdict` that stops refusing `cancelled`).

### Follow-up (NOT in stage 1): `needs-verdict` accepts `skipped` on every event

`.github/actions/needs-verdict` treats a `skipped` need as a pass unless the
caller passes `require-success`. The event is not part of its input, so it
cannot distinguish a legitimate PR skip from an all-skipped main push. No gate
aggregate in this repository passes `require-success` today, so an all-skipped
main-push QA run would report APPROVED. This is PRE-EXISTING and shared by the
Fast/Deep PR and Security aggregates; it is not made better or worse by stage 1,
and tightening it is a policy change to a shared action that belongs in its own
reviewed diff (the likely shape: pass `require-success` with the substantive job
ids on non-PR events).

Two consequences to carry until it is closed:

* Validating a QA scheduling change on a non-PR event means confirming that all
  eight substantive jobs **executed** successfully, not merely that the
  aggregate went green.
* `TestQAGateVerdict_RealActionBehaviour` pins the behaviour as it IS, including
  this gap, so closing it is a visible diff rather than a silent one.

## 9. Stage 2A — QA coverage from the race run (shipped)

QA executed the whole `./...` suite TWICE on every main push. `qa-logic` ran it
under `-race`; `qa-coverage` ran it again under `-coverprofile`, with the same
`TEST_SEED` and the same package scope, purely to instrument what the first run
had already executed.

Stage 2A adds `-coverprofile=coverage.out` to the race invocation and turns
`qa-coverage` into a VERIFIER: it downloads the profile `qa-logic` publishes and
runs the existing `.github/scripts/coverage-floor.sh` on it. One execution, same
evidence.

`qa-coverage` therefore gets a `needs: qa-logic` edge back — the one stage 1
removed from it. That is not a reversal: stage 1 removed six edges that carried
**no data**, and this one carries an artifact, so the job genuinely cannot start
earlier. The invariant the wall pins is that distinction (`qaAllowedJobEdges`),
not a blanket "no edges" rule.

Unchanged: the eight substantive jobs and the aggregate; the other five jobs stay
independent; the global 55% floor, every per-file floor and the script's
arithmetic; the `qa-coverage` artifact name, its `coverage.out` path and its
30-day retention; the shuffled determinism suite, the maintenance-agent module
checks and the benchgate tests; the PR pass-through.

### The shape is not new here — Security already runs it

`security-release-gate.yml`'s `tests-race` job has been running
`go test -v -race -count=1 -timeout=40m -coverprofile=coverage.out ./...` —
the same combined command, on the same suite, under the same 50m/40m budgets —
on every non-PR event. Stage 2A makes QA match a shape this repository already
relies on, rather than introducing one.

It also supplies a CONTROLLED measurement of the instrumentation cost, on the
same commit `35169ba` and the same runner class:

| Job | Command | Duration |
|---|---|---|
| `qa-gate` / `qa-logic` | `-race`, no coverage | **1969 s** |
| `security-release-gate` / `tests-race` | `-race` **+ `-coverprofile`** | **1950 s** |

Race+coverage measured 19 s FASTER than race-only — i.e. the overhead is below
this suite's run-to-run variance, not that instrumentation is free. Do not quote
that as a speedup; quote it as "no measurable cost".

So a main push ran the full suite **three** times before 2A (QA race, QA
coverage, Security race+coverage), runs it **twice** after, and would run it
**once** after 2B.

### Why the coverage numbers do not move

`-race` forces `-covermode=atomic`, so the profile's `mode:` line changes and its
counters carry real counts instead of 0/1. `go tool cover` treats any count > 0
as covered, so the PERCENTAGES the floors are computed from are unaffected.
Measured on the packages hosting four of the nine floor files, `go tool cover
-func` output is **byte-identical** between the two arms — same statement-block
set (348 blocks), same total, same per-file floor arithmetic. Only the `mode:`
line differs.

### The failure modes the edge introduces, and where each is refused

Moving evidence across a job boundary adds ways to be green without it. A floor
enforced against nothing is indistinguishable from a floor that passed, so each
is refused explicitly:

| Failure | Refused by |
|---|---|
| Profile missing/empty/malformed at the producer | `qa-logic`'s guard step, before upload |
| Profile never published | `if-no-files-found: error` on the upload |
| Producer failed or was cancelled | `needs: qa-logic` — `qa-coverage` never runs, and qa-logic's own result fails the aggregate |
| Download empty or truncated | `qa-coverage`'s guard step, before the floor script |
| Floor genuinely breached | `coverage-floor.sh`, unchanged |
| A profile from some OTHER run | `download-artifact` is passed no `run-id`/`github-token`, so it is scoped to this run |

Note the third row: a failed `qa-logic` SKIPS `qa-coverage`, and `needs-verdict`
reads a skip as a pass. The gate is still correct **only** because qa-logic's own
`failure` is in the same `needs` set. Never drop qa-logic from the aggregate.
Pinned by `TestQAGateCoverage_VerdictRefusesMissingCoverageEvidence`.

Wall: `qa_gate_coverage_test.go`, which drives the REAL shipped shell — both
guard steps and `coverage-floor.sh` itself — rather than re-implementing them,
and builds a genuinely valid profile by compiling a throwaway module instead of
hand-writing profile lines that `go tool cover` cannot resolve.

### Not done here — stage 2B

The duplicate main-push race execution ACROSS workflows is untouched:
`qa-gate.yml`'s `qa-logic` and `security-release-gate.yml` both run the full
`-race` suite on a main push. Consolidating them is stage 2B and is not a
scheduling change — see §10.

## 10. Stage 2B — cross-workflow race ownership (shipped)

On a main push the full `-race ./...` suite ran TWICE, in two workflows:
`qa-gate.yml`'s `qa-logic` (which since stage 2A also produces the authoritative
coverage profile) and `security-release-gate.yml`'s `tests-race`, with the same
`TEST_SEED` and the same package scope, for one verdict.

It could not be fixed by deleting a job, because **the two workflows do not run
on the same events**:

| Event | qa-gate.yml | security-release-gate.yml |
|---|---|---|
| push → main | yes | yes |
| pull_request → main | jobs skip (pass-through) | pass-through |
| tag `v*` | **no trigger at all** | yes |
| schedule (weekly) | no | yes |
| workflow_dispatch | yes (any ref) | yes |

Deleting `tests-race` would have left version tags, the weekly cron and
Security-only dispatches with **no race evidence at all**.

### What shipped: ownership by event

`tests-race` is now scoped by EVENT and REF together:

```
pull_request           → skip  (pass-through, unchanged)
push → refs/heads/main → SKIP  — owned by qa-gate.yml's qa-logic
push → refs/tags/v*    → RUN   — qa-gate.yml has no tag trigger
schedule (weekly)      → RUN   — ref is main, but QA has no schedule
workflow_dispatch      → RUN   — including on main
```

**Keying on the branch alone is the trap.** The scheduled and manual runs also
have `refs/heads/main` as their ref, so a `github.ref != 'refs/heads/main'`
condition would silently suppress exactly the events on which nothing else runs
the suite. The condition must test the event too.

### One skip is intentional; every other one is a hole

`needs-verdict` reads a skipped need as a pass — which is what makes the
intentional main-push skip acceptable, and would equally swallow a `tests-race`
that failed to start on a tag. So on every event where Security still OWNS the
suite, the aggregate passes `require-success: tests-race`, which demands
exactly `success` and refuses a skip. On a main push (and on PRs) the input is
empty and the skip is accepted.

That predicate is written TWICE — the job's `if:` and the aggregate's
`require-success` — because a job-level `if:` cannot read `env`, so it cannot be
factored out in YAML. `TestSecurityRace_OwnershipPredicateIsSingleSourced` pins
the two copies equal. Drift is silent in one direction (a suite that runs
unrequired) and wedging in the other (a gate demanding a job that never starts).

### The release verdict did not change, and that is the point

`.github/release-evidence.txt` already required BOTH workflows as `mandatory`,
and `require-release-evidence.sh` binds each row to the workflow FILE PATH, the
exact head SHA, `event=push` and `head_branch == main`. Stage 2B moves the
main-push race run from one side of that conjunction to the other; it does not
move it out. Nothing was added to the predicate, no cross-workflow polling job
was introduced, and no reusable workflow was called twice (which would not have
removed an execution anyway).

Consequently a green Security run on main means **this workflow's required scans
passed** — not that QA passed. The banner and step summary say so explicitly,
and the summary renders the race row as "owned by qa-gate.yml — not evaluated
here" on a main push rather than a tick it did not earn.

### Artifact ownership

| Artifact | Producer | Scope |
|---|---|---|
| `qa-coverage` | `qa-gate.yml` / `qa-logic` | **Authoritative** main-push profile; the floors are enforced against it |
| `coverage-report` | `security-release-gate.yml` / `tests-race` | This workflow's standalone runs only — tags, schedule, dispatch |

`coverage-report` is therefore absent on main pushes from 2B onward. That is
safe because **nothing consumes it**: it has no reader in any workflow, script or
test (audited, and pinned by `TestSecurityRace_CoverageArtifactOwnership`). No
stand-in was fabricated for it; on main, read `qa-coverage`.

### Expected saving, and what is not yet measured

A main push ran the suite three times before 2A, twice after 2A, and **once**
after 2B — removing roughly one `qa-logic`-equivalent (~2000 s, ~33
runner-minutes) per main push. **Actual main-push behaviour and savings require
post-merge observation**: a branch `workflow_dispatch` deliberately RUNS
`tests-race` (dispatch is an event Security owns), so the dispatch used to
validate this change cannot demonstrate the main-push skip. Report
runner-minutes and wall-clock separately when it lands.

Walls: `security_race_ownership_test.go` (7 tests) plus the STAGE 2B section of
`.github/scripts/test/release-gating-cases.sh`, which drives the REAL predicate
with Security green and QA absent / failed / cancelled / timed-out / stale /
skipped / neutral / pending / wrong-SHA / tag-ref / dispatch-event, each
refusing, with a both-green control that approves.

### Rollback

Revert the commit. `tests-race` returns to `if: github.event_name != 'pull_request'`
and the aggregate stops passing `require-success`; the main push simply runs the
suite twice again. Nothing else depends on the change: the release predicate,
the evidence manifest, every publication barrier and both check identities are
untouched, and `coverage-report` reappears on main pushes.

## 11. Stage 3 — native cross-compilation in the production image (shipped)

The production multi-platform build (`ci.yml` `docker` job, `linux/amd64,linux/arm64`)
ran the **whole Go compiler under QEMU** for arm64. Neither Go stage pinned a
platform, so each pulled the TARGET-arch `golang` image, and on an amd64 runner
the arm64 compile of both the proxy and the bundled maintenance agent was
emulated instruction by instruction.

### What shipped

Both Go stages — `builder` (proxy) and `maintbuilder` (the separately
versioned agent) — now run `FROM --platform=$BUILDPLATFORM` and cross-compile
with `GOOS=${TARGETOS} GOARCH=${TARGETARCH}`. `CGO_ENABLED=0` is unchanged, so
the output is the static pure-Go binary a native build produces. Everything
else in the recipe is untouched: version resolution and normalization, the
proxy `buildCommit`, the agent's `server.Version` symbol, `-trimpath` and
`-buildvcs=false`, every binary path, the `/app/deploy` bundle, the runtime
user, permissions, entrypoint, HEALTHCHECK and `/data` volume.

The **runtime stage stays on the TARGET platform** — an arm64 image must carry
an arm64 userland — so QEMU is still required for its Alpine package and user
setup, and `setup-qemu-action` stays in `ci.yml`. Only the compilation moved.

`ARG TARGETOS`/`ARG TARGETARCH` are declared inside each stage **after**
`go mod download` and `COPY`. A build ARG joins the cache key of every later
RUN, so declaring it late keeps the architecture-independent layers (git,
module download, source copy) shared: BuildKit runs them ONCE for both targets
and forks only the final `go build`, visible in its own step labels as
`[linux/amd64 builder 7/7]` and `[linux/amd64->arm64 builder 7/7]`.

The CI cache configuration (`cache-from: type=gha`, `cache-to: mode=max`) was
deliberately NOT changed, so this change's effect is measurable on its own.
Adding a Go build-cache mount is a separate step that must first prove correct
invalidation across source, module graph, toolchain and target architecture.

### The defect this makes possible, and the wall against it

On the build platform, a `go build` that does not take GOARCH from the target
compiles for the **host**. The image still builds, the manifest still says
arm64, every amd64 check stays green — and the binary is amd64. It fails only
when an arm64 host executes it, and for the agent that host is the operator's:
`scripts/install.sh` extracts `/app/deploy/bin/culvert-maint` from the image and
checks only that it is executable (`[[ -x ]]`) before installing it as the
host-root agent.

The sharp case is `GOARCH=${TARGETARCH}` with no `ARG TARGETARCH` in the same
stage. The automatic platform ARGs exist in global scope but must be
re-declared per stage, so the expansion is EMPTY — and an empty GOARCH means
host. A grep for the assignment passes that defect.

`dockerfile_crossbuild_test.go` therefore models the Dockerfile rather than
matching text: it splits stages, tracks the ARGs in scope at each RUN, reads the
GOOS/GOARCH each `go build` actually receives, and requires them to come from
in-scope TARGETOS/TARGETARCH. It also requires every Go-compiling stage to be on
`$BUILDPLATFORM` (otherwise compilation is emulated again), keeps the final
stage OFF it, and fails when either expected build stops being visible. It
derives 11 defects from the REAL Dockerfile — each anchor must match exactly
once, so a stale mutation cannot silently test the unmodified file — and
requires every one to be rejected, plus a global-scope-ARG control and an
equivalent-spelling control. It was verified failing on both stages of the
pre-change Dockerfile.

### Evidence (local; see the PR for logs)

Existing PR checks cannot show this: the Deep PR gate builds an amd64 image
only, and the Fast gate's arm64 compile covers the proxy but not the bundled
agent. So real final images were built for both platforms and inspected.

* **Architecture.** Both binaries were extracted from each final image and read
  with `readelf`/`file`/`go version -m`. In the arm64 image, `/app/culvert` and
  `/app/deploy/bin/culvert-maint` are both `AArch64`, statically linked (no
  program interpreter, no dynamic section), `GOARCH=arm64`, `CGO_ENABLED=0`; the
  amd64 image carries `x86-64` equivalents.
* **Byte identity.** All four binaries (proxy + agent × amd64 + arm64) are
  **byte-identical** to the ones the pre-change, QEMU-emulated build produced
  (same sha256, same size). The change alters how the binaries are produced,
  not what ships.
* **Runtime.** The same built images (not rebuilt) were run for each platform
  with an isolated data volume: `/health` 200, `/ready` 200 reporting version
  `1.0.235`, Docker HEALTHCHECK `healthy`, and the bundled
  `culvert-maint --version` printing `v1.0.235` — the arm64 image under an
  `aarch64` userland as user `proxy`.
* **Single-platform builds.** Plain `docker build` (QA's path) and
  `docker compose -f docker-compose.yml -f docker-compose.ci.yml build proxy`
  (the smoke job's path, also with `--no-cache`) both build, produce host-arch
  static binaries, and the compose stack comes up `healthy`.

### Measurement

Same machine for every run (4 vCPU / 15 GB — the shape of a GitHub
`ubuntu-latest` runner), same source tree, same Go 1.27.1 toolchain, same
base-image digests, one BuildKit `docker-container` builder, multi-platform
`linux/amd64,linux/arm64`, pushed to a local registry. **Cold** = builder cache
pruned and `--no-cache`. **Warm** = cache primed by the cold run, then a
one-line source change in BOTH modules, so module layers are cached and both
compilers re-run (the shape of an ordinary main push).

Compiler-stage durations (BuildKit `DONE` times). Stages run concurrently, so
these are NOT additive:

| Stage | Baseline cold | Candidate cold | Baseline warm | Candidate warm |
|---|---|---|---|---|
| proxy `go build`, arm64 | 871.6s (QEMU) | **78.6s** (amd64→arm64) | 598.3s | **82.5s** |
| agent `go build`, arm64 | 500.2s (QEMU) | **32.9s** | 289.6s | **38.2s** |
| proxy `go build`, amd64 | 120.0s | 79.3s | 106.9s | 80.7s |
| agent `go build`, amd64 | 44.3s | 35.7s | 41.6s | 39.0s |
| arm64 `go mod download` | 56.8s (QEMU) | shared with amd64 (7.0s) | cached | cached |

The amd64 stages got faster only because they no longer share 4 cores with an
emulated compiler — amd64 compilation itself is unchanged.

Whole multi-platform build (wall-clock; a build runs on one runner, so its
runner-time equals its wall time):

| | Baseline | Candidate | Change |
|---|---|---|---|
| Cold | 938.6s (15.6 min) | 90.8s / 91.2s (n=2) | ~10x |
| Warm | 601.3s (10.0 min) | 85.3s / 85.7s (n=2) | ~7x |

Baseline is n=1 per cell (each baseline cold run costs ~16 minutes); the
effect is an order of magnitude larger than run-to-run variance.

**Scope of these numbers.** They are the image BUILD step on local hardware of
the same shape as a CI runner. They are not a claim about the `docker` job's
total duration or about main-push wall-clock: the job also logs in, pushes
through the GHA cache and signs, and its position on the release critical path
is not measured here. Like stage 2B, the real effect requires **post-merge
observation** of the `docker` job on main. A branch `workflow_dispatch` is not a
substitute: it pushes and signs a candidate image in the public registry.

**Validation environment, disclosed.** This sandbox's egress policy denies the
Alpine package CDN (`dl-cdn.alpinelinux.org`, 403) and re-terminates TLS. So
every build — baseline AND candidate — used a validation copy of the Dockerfile
that differs from the real one in exactly three `apk` lines, made non-fatal,
plus base images carrying the sandbox's CA. It was verified that
`diff(baseline, candidate)` of the two measured files equals the PR's diff
exactly. Consequences: no `git` in the builder (so `buildCommit` is empty in
BOTH), and the runtime stage's `apk` setup is near-instant here, where in CI it
runs under QEMU. Neither touches the compiler stages this change moves; CI
exercises the real `apk` lines.

### Behavior change: the legacy builder is no longer supported

`FROM --platform=$BUILDPLATFORM` requires BuildKit. The deprecated legacy
builder (`DOCKER_BUILDKIT=0`) never sets `$BUILDPLATFORM` and now stops at the
first FROM with `failed to parse platform : ""` — verified: the pre-change
Dockerfile builds under it, the new one does not. No default preserves it: the
legacy builder does not expose the host platform at all, so any hardcoded value
breaks the other architecture. Every supported path already uses BuildKit — it
is Docker's default since Engine 23.0, Compose v2 uses nothing else, every CI
path uses buildx, and `scripts/install.sh` installs current Docker + Compose v2
— and the Dockerfile now says so at the line the error points to. An owner who
still needs the legacy builder should revert this stage.

### Supply chain: what changes and what does not

`ci.yml` is not modified. Cosign signing, the SBOM attestation (scans the final
image, whose binaries are byte-identical), catalog digest binding
(`list_digest` == pushed digest), `promote-image`'s own-run digest check, the
`org.opencontainers.image.revision` binding and every publication barrier are
untouched. SLSA release subjects and `verify-reproducible` are built by the
`build-release-binaries` composite, not this Dockerfile.

One recorded, intended difference: the arm64 image's BuildKit **provenance**
now lists `golang@1.27-alpine?platform=linux/amd64` as a material (previously
`linux/arm64`), because that is the toolchain that compiled it. The runtime
`alpine` material stays `linux/arm64`. Nothing in the repository reads
provenance materials; an external policy that pins the toolchain material to the
image's platform would need updating.

### Next original-plan follow-up (done in stage 4, §12)

At the time of this stage, `test/e2e/maint-agent/Dockerfile.e2e` — used by the
maint-agent update, backup-upgrade, install-lifecycle and
appliance-catalog-update E2E workflows — had drifted from production: `golang:1.26-alpine` (production 1.27),
`alpine:3.22` (production 3.24), a build-time `go mod tidy` (the divergent-recipe
step production removed), and no `-trimpath`/`-buildvcs=false`. Stage 4
aligned it (§12).

### Rollback

Revert the commit. Both Go stages go back to the target platform, compilation
under QEMU resumes, and the regression wall is removed with it. Nothing else
depends on the change: the produced binaries are byte-identical, `ci.yml`, the
cache configuration and every release/publication gate are untouched. A revert
also restores legacy-builder support.

## 12. Stage 4 — E2E image dependency discipline and recipe parity (shipped)

`test/e2e/maint-agent/Dockerfile.e2e` is the proxy image four workflows use to
drive real installs, upgrades, backups and rollbacks: `install-lifecycle-e2e`
(three jobs), `maint-agent-update-e2e`, `maint-agent-backup-upgrade-e2e` and
`appliance-catalog-update-e2e`. It had drifted from production in two ways.

### 1. It repaired the module graph it was supposed to test

The build ran `go mod tidy` inside the image. A committed `go.mod`/`go.sum` that
could not build was silently fixed in the layer, and the E2E went green on a
module graph nobody committed. Reproduced locally against a real worktree:

| Committed-graph defect | Old recipe (`go mod tidy`) | New recipe |
|---|---|---|
| `go.sum` missing the hash of a compiled module (`goccy/go-yaml`) | tidy restores it, build **passes** | build **fails**: `missing go.sum entry for module providing package github.com/goccy/go-yaml` |
| `go.mod` missing a requirement | tidy restores it, build **passes** | build **fails**: `cannot find module providing package … import lookup disabled by -mod=readonly` |

The image now builds only from the committed graph:

* no `go mod tidy` (or any other module-graph mutator) at build time;
* `go build -mod=readonly` — already Go's default without a vendor directory,
  now explicit so a future `GOFLAGS` or vendor tree cannot change it silently;
* `go.mod` and `go.sum` are proven unchanged across **both** the download and
  the compile by `test/e2e/maint-agent/depfiles-guard.sh`, which prints a unified
  diff and the fix (`go mod tidy` in the repo, commit both files) on failure.

**The download check has to be in the SAME `RUN` as `go mod download`.** The
next instruction, `COPY . .`, overwrites both files with the committed copies,
so a download-induced change checked any later is already gone. A test
(`TestE2EImage_LateCheckIsConcealedByCopy`) demonstrates exactly that, and the
wall requires the ordering structurally. Tidiness itself stays enforced where it
belongs, in the Fast Gate's `go mod tidy -diff`, which this stage does not touch.

### 2. It had drifted from production's recipe

It used `golang:1.26-alpine` and `alpine:3.22` against production's
`golang:1.27-alpine` and `alpine:3.24`, and compiled without `-trimpath` and
`-buildvcs=false`. The builder now uses production's image and production's
compile: `$BUILDPLATFORM` with `GOOS/GOARCH` from in-stage `TARGETOS/TARGETARCH`
(§11), `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-ldflags="-s -w …"`,
and the runtime uses production's alpine. It prints `go version` so every CI log
records the compiler that built the image. The companion rollback image
`test/e2e/catalog-update/Dockerfile.badhealth` moved to the same alpine.

The root `go.mod` (`go 1.26.6`) and `cmd/culvert-maint/go.mod` (`go 1.25`) are
unchanged; a 1.27 toolchain satisfies both. The host-side agent toolchain is
unchanged too, including `scripts/install.sh`'s `CULVERT_GO_IMAGE` default of
`golang:1.25` for building the agent from source — recorded, deliberately out
of scope.

### Intentional differences from production — kept, and pinned

* **No GeoIP stage** (db-ip.com is often blocked on runners; irrelevant here).
* **`BUILD_VARIANT`** reaches the binary (`-X main.version=e2e-<v>`),
  `/app/VERSION` and a final `LABEL`, so v1 and v2 are genuinely different
  images with different registry digests — the agent compares REAL digests.
* **No `/app/deploy` bundle and no `maintbuilder` stage.** Without the bundled
  agent, `scripts/install.sh` takes its source/release fallback, which the
  installer-lifecycle job exists to exercise. Adding the bundle to make this
  image "look like production" would silently stop testing it.

### The wall: `e2e_image_recipe_test.go`

Every parity expectation is **derived from the production Dockerfile at test
time** — builder image, runtime image, builder platform, compile flags,
non-symbol `-ldflags`, `CGO_ENABLED`/`GOOS`/`GOARCH` — so the test holds no
third copy of the version list. A production bump that is not mirrored fails
the build; a deliberate bump needs no test edit. It also checks the dependency
discipline (no mutators, `-mod=readonly`, both guards in the same `RUN` as the
step they guard, guard before `COPY . .`), reuses §11's in-scope-`TARGETARCH`
checker, and pins the intentional differences. It derives 14 regressions from
the real files — image anchors taken from production, never literals — and
requires each to be rejected. It executes the REAL `depfiles-guard.sh` against
real `go.mod`/`go.sum` mutations. Against the pre-change files it reports every
problem this section lists.

### Reproducibility: what is and is not pinned

Matching tags do not make the image reproducible. Still mutable: the
`golang:1.27-alpine` and `alpine:3.24` tags (each resolves to whatever digest
is current), the runtime `apk upgrade`/`apk add` against the live Alpine
repositories, and the module proxy (bounded by `go.sum`, which now cannot
change during the build). CI logs record the digests and `go version` each run
actually resolved. Pinning base images by digest is a production-wide decision
and is not taken here. *(Superseded for the Go builder image by §20: it is now
pinned by digest. `alpine:3.24` and the runtime `apk` steps remain mutable.)*

### Measurement

Local, same machine, both recipes built as the workflows build them (plain
`docker build`, v1 with a pruned cache, then v2): old cold 52.9s / warm 46.1s;
new cold 53.4s / warm 38.7s. The compile step is 41.1s cold / 35.8s warm
against the old tidy+build step's 43.1s / 43.2s. This stage is about
correctness; it is roughly time-neutral. The sandbox blocks the Alpine package
CDN, so both local recipes had their `apk` lines made non-fatal and used base
images carrying the sandbox CA — that is NOT qualification. Qualification is
the six E2E jobs running the unchanged recipe on GitHub runners (see the PR).

### Rollback

Revert the commit. The E2E image returns to the old base images, build-time
`go mod tidy` and the previous flags; the four workflows are unchanged, so
nothing else needs to move.

## 13. Stage 5A — root-suite sharding pilot (evidence only)

> Superseded in operation by §14 (stage 5B): the pilot workflow is now
> `qa-race-shards.yml`, it runs on every QA execution, and the `verdict`/
> `compare` commands take the additional flags shown in §14's "Reproduce".
> This section is kept as the record of the 5A evidence.

The root package's race+coverage suite is ONE process inside `qa-logic`: ~6,300
top-level entries in ~25–33 minutes, the longest item on every main push. Stage
5A asks one question — can it run as several isolated processes **without
silently losing a test, a coverage block or a failure** — and answers it with a
working, opt-in pilot and measured evidence. Adopting it in a required gate is
stage 5B; nothing here changes what any gate requires.

### Shape

`cmd/rootshard` + `.github/workflows/qa-root-shard-pilot.yml` (reusable, no
trigger of its own), called from `qa-gate.yml` only when a manual dispatch sets
`root_shard_pilot: true` (default false):

| Job | What it does |
|---|---|
| `pilot-build` | `go test -c -race -cover .` **once**; inventory from the binary's own `-test.list .*` (source-regex counts are not authoritative: the root has 6,421 `func Test…` in source, many behind build tags such as `benchgate`, against 6,325 runnable Test/Fuzz/Example entries + 136 benchmarks in the default-tag CI binary); times an empty run (process start + TestMain + coverage write); partitions by measured duration |
| `pilot-shard` ×4 | runs its selections against THAT binary from the same checkout path; refuses another binary, commit, toolchain or working directory; first proves the binary's own `-test.list` selects exactly the planned entries; then runs with the reference's per-binary flags (`-test.paniconexit0 -test.gocoverdir -test.timeout=40m -test.count=1 -test.coverprofile`), test2json events streamed to evidence |
| `pilot-lane` | every package `go list ./...` returns EXCEPT the exact root import path, as whole packages, `-race -count=1 -timeout=40m -coverprofile -json` |
| `pilot-verdict` | `if: always()`; rejects failed/cancelled/missing shards, identity mismatches, inventory mismatches (every planned entry exactly one result; nothing unselected ran), unusable or incompatible profiles; merges all profiles by block; runs the UNCHANGED `coverage-floor.sh` |
| `qa-root-shard-pilot-compare` (in `qa-gate.yml`) | compares with the SAME run's unsharded `qa-logic` (no extra full-suite run): discovered vs executed inventory, pass/skip per entry, subtest inventory, package set, block universe, covered-block union, per-file coverage, and the floors verdict of both profiles |

### Why each choice

* **Build once, run the binary.** Compiling per shard would give four binaries
  whose equality is assumed, not checked; one binary with a sha256 in the
  manifest makes "every shard ran the same code" a verified fact.
* **Same checkout path, no `-trimpath`.** `pkgSourceDir()` uses
  `runtime.Caller`; tests read source, docs, frontend assets and fixtures and
  invoke Go. Each shard checks out the same commit at the path the binary was
  compiled in and has the same toolchain; the tool refuses otherwise.
* **Evidence outside the checkout.** Several tests walk the repository, so the
  binary and evidence live in `RUNNER_TEMP` — the shards test exactly the tree
  the reference tests.
* **Partition = longest-processing-time-first over measured durations**, total
  order (estimate desc, name asc; ties to the lowest shard), so the same inputs
  give the same plan. Estimates are floored at the 10 ms resolution of `go test
  -v` (most root tests print `0.00s`; zero weights piled 5,053 of 6,319 entries
  onto one shard in the first seeded plan) and a new test takes the MEAN
  measured cost (the median is 0). New tests therefore enter the partition
  automatically.
* **Selections are anchored, escaped and verified twice.**
  `^(?:QuoteMeta(a)|QuoteMeta(b)…)$` — the group keeps testing's splitter from
  seeing a top-level `|`/`/`; every chunk regex is evaluated against the whole
  inventory with the same regexp engine `testing` uses (it must select exactly
  its names, nothing else, no benchmark), an empty selection is refused
  (`-test.run ''` runs everything), and on the runner the binary's own
  `-test.list <regex>` must return exactly the planned names.
* **Argument size.** Linux caps one argv string at 128 KiB; the inventory is
  ~268 KB of names. Selections are chunked at 96 KiB (one process each); four
  shards need one chunk each today, and the tool handles more.
* **Merge by block.** Key = source path + block coordinates; statement counts
  must agree (else: different builds, refused); counters sum (atomic), a
  zero-covered block is counted once. Root profiles must share an identical
  block universe (same binary); the lane profile must contain no root block.
  Percentages are never averaged and duplicate root blocks never concatenated.
* **Coverage differences are reported, not fatal.** The block universe must be
  identical; covered-block differences are listed by location, and the floors
  decide pass/fail exactly as today — race/timing-dependent branches differ
  between any two runs.
* **Failures are never retried.** `fail-fast: false`, every shard runs to
  completion, evidence uploads `if: always()`.

### Reproduce

The pilot is opt-in and runs only on a manual dispatch of the QA gate from the
branch under test (PR/main behaviour, required job names and the aggregate's
`needs` are unchanged — pinned by `qa_root_shard_pilot_test.go`,
`qa_gate_scheduling_test.go` and `security_race_ownership_test.go`):

```bash
gh workflow run qa-gate.yml --ref <branch> -f root_shard_pilot=true
```

Locally, the same steps the jobs run (any writable directory outside the
checkout for `$OUT`):

```bash
C=$(git rev-parse HEAD); go build -o "$OUT/rootshard" ./cmd/rootshard
"$OUT/rootshard" build -out-dir "$OUT/build" -commit "$C"     # compile once, list, time an empty run
"$OUT/rootshard" plan -list "$OUT/build/list.txt" -timings .github/qa-root-shard-timings.json \
  -pkg "$(go list .)" -shards 4 -out "$OUT/build/plan.json"
for i in 0 1 2 3; do
  "$OUT/rootshard" run-shard -plan "$OUT/build/plan.json" -manifest "$OUT/build/manifest.json" \
    -binary "$OUT/build/root.test" -shard $i -out-dir "$OUT/shards/shard-$i" -commit "$C" -timeout 40m
done
"$OUT/rootshard" run-lane -out-dir "$OUT/lane" -commit "$C" -timeout 40m
"$OUT/rootshard" verdict -build-dir "$OUT/build" -shards-dir "$OUT/shards" -lane-dir "$OUT/lane" -out-dir "$OUT/verdict"
.github/scripts/coverage-floor.sh "$OUT/verdict/merged.cover.out"
# against an unsharded `go test -race -coverprofile=coverage.out -v ./... > logic.log` of the same commit:
"$OUT/rootshard" compare -ref-log logic.log -ref-profile coverage.out \
  -pilot-results "$OUT/verdict/results.json" -pilot-profile "$OUT/verdict/merged.cover.out" \
  -list "$OUT/build/list.txt" -pkg "$(go list .)" -out "$OUT/comparison.json"
```

`go test ./cmd/rootshard` runs the tool's own gates, including an end-to-end
test that builds a fixture module (TestMain, subtests, a skip, a Fuzz seed, an
Example, a benchmark, a helper that re-execs the test binary and `os.Exit`s,
a second package) and requires ZERO lost coverage blocks against a real
unsharded `go test -race -coverprofile -v ./...` of it, plus the failure paths:
a failing test, a crashing test (panic mid-chunk), a missing shard, a shard
from another binary, and an unusable profile — each must turn the verdict red
and name the cause.

### Measurements (GitHub-hosted `ubuntu-latest`, 4 vCPU, warm module cache)

Three dispatches on the branch; each run's reference is the SAME run's
unsharded `qa-logic`, so both sides share runner class, cache state and time
of day.

| | Run 1 `35786256715` | Run 2 `35789916458` | Run 3 `35793263705` |
|---|---|---|---|
| Plan | bootstrap (local timings, fallback-heavy) | local measured timings, 5 ms floor | **CI-measured timings** (run 2's reference) |
| Build job (compile+list+empty run) | — | 108 s (81 s) | 95 s (72 s) |
| Empty run = process start + TestMain + coverage write | — | 1.95 s | ≈2 s |
| Binary / artifact | — | 112 MB / 55 MB, ~4 s up, 2–4 s down | same |
| Shard test time (s) | 414 / 324 / 504 / 296 | 424 / 440 / 405 / 434 | **379 / 421 / 420 / 411** (plan 392 each) |
| Shard job (s) | — | 452 / 466 / 435 / 468 | 415 / 456 / 453 / 436 |
| Non-root lane job (s) | 719 | 468 | 668 |
| … of which `internal/mcp/execution` | 521 s | 311 s | 465 s |
| **Pilot critical path** (first queued → verdict) | 769 s | **614 s** | **723 s** |
| build+shards done / lane done | — | +583 s / +471 s | +578 s / +691 s |
| **Reference critical path** (`qa-logic` job) | 1987 s | 1710 s | 1929 s |
| Speed-up | 2.6× | 2.8× | 2.7× |
| Pilot runner time (build+4 shards+lane+verdict) | 42.2 min | 40.4 min | 42.5 min |
| Reference runner time (`qa-logic` + `qa-coverage`) | 33.1 min | 28.8 min | 32.7 min |
| Verdict | **red, correctly** (5 problems) | green | green |

Costs the spec asked to separate: queue delay 2–23 s per job (the lane and
build queue longest because they start with the rest of the gate); setup-go
10–19 s per job; artifact transfer ≤ 5 s per job; repeated TestMain ≈ 2 s per
shard (8 s total — negligible against ~410 s shards). Compilation is paid ONCE
(72–81 s) instead of once per shard. The extra runner time (~+10 min, +30–40%)
is five extra setups, one extra compile, and the lane re-running what
`qa-logic` already runs in the reference; it buys a ~2.7× shorter critical
path.

**The critical path is now bounded by two things, not by the root suite.**
Build + the slowest shard finish at ~+580 s in both measured runs; the lane
finishes anywhere from +471 s to +691 s, driven almost entirely by
`internal/mcp/execution` (311–521 s across three runs; 428–505 s in the
reference). In run 3 the lane, not the shards, was the critical path.

### Equivalence (run 3 — the fix-complete run)

| Check | Reference | Pilot |
|---|---|---|
| Root entries discovered (binary `-test.list`) | 6,325 | 6,325 |
| Root entries executed, each exactly once | 6,325 | 6,325 |
| Skipped (all environmental: `/data` not writable, opt-in CI-only gates, no root for a bind mount, interop env unset) | 51 | the same 51, each with its skip reason |
| Subtests | 3,819 | 3,819 (0 missing, 0 extra) |
| Packages | 112 | 112 |
| Block universe (root + all other packages) | 46,223 | 46,223 — identical |
| Covered blocks | 35,043 | 35,038 |
| Statement coverage | 78.8% (56,029/71,092) | 78.8% (56,021/71,092) |
| `coverage-floor.sh` | exit 0 | exit 0, byte-identical per-file table |

**Failure path, demonstrated for real (run 1).** Run 1 carried a deliberately
unmeasured timing seed that one of the pilot's own wall tests rejects. The
shard containing that test exited 1, its evidence still uploaded, the other
shards ran to completion, and the verdict listed the failure by name alongside
the other problems — nothing was retried or masked. The same run's lane
`-race` found a real data race in the tool itself (two writers on one
buffer), fixed in the next commit.

**Lost coverage — found, fixed, and the remainder explained.**

* *Found and fixed:* run 2 lost 14 blocks in `main.go`/`upstream_downgrade.go`.
  Those are reached by helper tests that re-exec the test binary and leave via
  `os.Exit`; the child's counters are written to `GOCOVERDIR` and merged by the
  parent. `go test` sets `GOCOVERDIR` in the environment AND passes
  `-test.gocoverdir`; the pilot passed only the flag, so every child's
  coverage was silently dropped. Now reproduced by the fixture's re-exec test
  (which fails without the fix) and gone in run 3.
* *Remaining (run 3): 14 blocks covered only by the reference, 9 only by the
  pilot*, all in the root package. 11 of the 14 recur in run 2 under a
  different plan, so they are NOT noise. They are **test-order coupling**:
  branches reached only when an EARLIER test in the same process left global
  state behind (a loaded root/cluster CA, a recorded CA-load failure or GeoIP
  load error, a populated request log, a once-resolved value). Proven for
  `ui_frontend_v2.go:110` (`ensureFrontendV2`'s cached return, a
  process-lifetime `atomic.Pointer` no test resets):
  `TestNewAdminUIServer_ReturnsConfiguredServer` alone → 0,
  `TestAdminUIServer_ShutdownReturnsBeforeDeadline` alone → 0, both in one
  process → 1. The unsharded reference covers it only because file order puts
  both in one process; the pilot's plan puts them on different shards. The 9
  gained blocks are the same mechanism in the other direction. No TEST is
  lost — each still runs once and passes — only an incidental path through
  shared state. Net effect 8 statements (0.01 pp), inside every floor.

### Recommendation for stage 5B

1. **Adopt 4 shards; do not go to 6.** The shards land within −3%/+8% of
   the plan (379–421 s against 392 s), and build + slowest shard already finish at ~580 s — below the
   lane in run 3. Six shards would cut ~140 s of shard time only while the
   lane is not the bound, at two more setups (~2 runner-minutes) per run.
2. **Split the lane, and put `internal/mcp/execution` on its own job.** It is
   the single biggest variance on the critical path (311–521 s); alone it
   bounds the pilot at roughly build-time + 470 s either way. With it split
   out, the expected critical path is max(build + shard, mcp/execution) ≈
   580 s, i.e. ~3× today.
3. **Refresh timings from CI, not by hand.** The compare job prints a fresh
   `qa-root-shard-timings.json` derived from the same run's reference;
   committing it periodically (or deriving it in the gate from the last main
   run) keeps the balance. New tests already enter automatically at the mean.
4. **Keep the equivalence check as the adoption gate**, not a one-off: the
   compare job (inventory, per-entry results, block universe) should stay red
   on any missing execution when 5B moves the race+coverage contract onto the
   shards; coverage differences stay reported, floors stay the judge.
5. **Cost.** Expect ~+30–40% runner-minutes for ~2.7× critical path. If that
   is too much, run the shards only where the critical path matters (the PR
   Fast Gate) and keep the single process on main.
6. **Test-order coupling is now visible**, which it never was in one process.
   The 11 recurring blocks are candidates for making those tests set up their
   own state; that is test hygiene for a separate change, not a blocker.

Rollback: delete the `root_shard_pilot` input and its two jobs from
`qa-gate.yml`, `qa-root-shard-pilot.yml`, `cmd/rootshard` and the timing file.
Nothing else depends on them.

## 14. Stage 5B — sharded race + coverage adopted in QA

Stage 5A showed the root suite can run as isolated processes without losing a
test. It left three gaps. 5B closes them, then moves QA's race + coverage
execution onto the shards. The Fast PR Gate is **not** migrated here; that is
the next reviewed step (§14.7).

### 14.1 What changed in QA

| Before (5A) | After (5B) |
|---|---|
| `qa-logic` = build + vet + the whole unsharded `go test -race -coverprofile ./...` (~25–33 min) | `qa-logic` = whole-module build + `go vet` only |
| `qa-coverage` needs `qa-logic`, reads its `qa-coverage` artifact | `qa-coverage` needs `qa-race`; `qa-race`'s verdict publishes the same `qa-coverage` artifact (same name, same `coverage.out`, same retention); the floors are unchanged |
| the pilot ran only on `root_shard_pilot: true` and never counted | `qa-race` (`qa-race-shards.yml`, 4 shards) runs on **every** QA execution and is in the aggregate's `needs` |
| — | `unsharded_audit: true` (manual dispatch, default false) also runs the pre-5B unsharded command and compares the two on the same SHA |

These stay the same:
- the aggregate check name (`✅ QA Gate — APPROVED`);
- the determinism lane (whole suite, shuffled, `-count=2`);
- bench, OS, compose, contracts and maintenance-agent;
- PR pass-through behaviour;
- the Security gate's use of QA's race run. `security_race_ownership_test.go` now pins `qa-race` as the only main-push race owner.

### 14.2 Coverage equivalence: losses now fail

In 5A, `compare` *reported* a block the reference covered and the shards did
not, but did not fail on it. Unchanged rounded coverage and passing floors do
not establish equivalence, so 5B makes such a loss **fail** the comparison.
There is one way out: an exact entry in
`.github/qa-root-shard-coverage-exceptions.json`. Each entry must have:
- one block key;
- a reason and evidence;
- a block that is still in the universe (stale entries fail, and so do duplicates).

The file is **pinned empty** by `qa_race_shards_test.go`. A future exception
therefore needs a reviewed test change, not only a JSON edit. Blocks gained by
the shards are still reported and never fail.

Each block that runs 2–4 of 5A lost (40 blocks across the three runs) was
investigated individually rather than blamed on the single `ui_frontend_v2`
reproducer:

| Group | Blocks | Cause | Resolution |
|---|---|---|---|
| `main.go`, `upstream_downgrade.go` | 14 | Re-exec'd child coverage dropped (no `GOCOVERDIR` in env) | Fixed in 5A. The fixture's re-exec test fails without it |
| CA / security / TLS / frontend state (`ui_frontend_v2.go`, root and cluster CA, GeoIP load error, rate-limit restore, server TLS pool) | see `coverage_isolation_security_test.go` | Global state left behind by an earlier test in the same process | Isolated `TestCovIsoSec_*` fixtures that set up their own state |
| Policy / config / store (stale-version and in-lock 409s, log ring, import arms, top-hosts raced insert, catalog comparator arg order, `WaitOp` cancel, crash collector) | 27 (25 + the `connLimiter.Enable` import arm found by qualification round 1 + the `otlpRuleMetrics` rule loop found by round 3, §14.7) | Earlier test state, or a race / map-order interleaving | `TestCovIsoPolicy_*` (`coverage_isolation_policy_test.go`). Interleavings are forced deterministically, e.g. the existing `policyWriteStateDecisionHook` seam, a lock held while a named frame is parked, or a context cancelled inside the round trip, rather than hoped for |
| Non-root packages (`internal/authcost`, `mcp/catalog`, `mcp/upstreamclient`, `policylearn`, `saasfeed`, `scanner`, `urlcat`) | see files | Timing and ordering of the package's own tests, or Go's randomized map iteration (`scanner` `BypassHosts`) | `TestIsolation_*` in each package's `coverage_isolation_test.go` |

Every fixture was verified by running it **alone** (its own covered binary,
`-test.run '^Name$'`, its own profile) with a non-zero hit count on its
block(s), and under `-race` and `-shuffle=on`. No production code changed.

### 14.3 The verdict is complete on its own

An ordinary QA run has no unsharded reference; not having one is the point of
sharding. So every expectation the verdict judges against now comes from a
source other than the evidence being judged:

| Evidence | Expected from | Refused when |
|---|---|---|
| Root tests | The binary's own `-test.list` (5A) | An entry is missing, reported twice, or unplanned |
| Root blocks | `build` keeps the binary's **empty-run profile** (`root-universe.cover.out`, sha256 in the manifest) | The merged root profile's block set or statement counts differ from it, e.g. every shard truncated identically |
| Lane packages | `go list ./...` minus the root (5A) | The set differs, or the evidence comes from another commit, toolchain or OS/arch |
| Lane tests | `inventory.go`: a source enumerator that mirrors cmd/go's rules (`isTest`/`isTestFunc`, TestMain excluded, examples only with an `Output:` comment, test and x_test files under the lane's `-race` build config). On every verdict it is **cross-checked against the root binary's `-test.list`**; if it cannot reproduce that list exactly, its lane expectations are rejected | A declared test has no result (never ran, or its events were lost); a result has no declaration (foreign); an entry reports twice; any failure |
| Lane blocks | The `race-universe` job runs the lane's exact command with `-run=^$` (a different job from the lane) | The lane profile's block set differs, it is empty, or it is truncated |

Legitimate edge packages are **listed** in the verdict rather than tolerated:
- `packagesWithoutTests`;
- `packagesWithoutStatements`;
- `emptyPackages` (neither).

`go test -cover` reports an empty package as *skipped*. That skip is accepted
for exactly those packages and for no other.

Retained from 5A:
- exact root partitioning;
- Test/Example/Fuzz coverage;
- child-process coverage via `GOCOVERDIR`;
- zero-covered blocks counted once;
- identity checks;
- a failing, cancelled or missing producer fails the verdict. The job also has an explicit "every producer succeeded" step.

The negative tests in `cmd/rootshard/completeness_test.go` each cause a real
verdict to fail **with no reference run present**:
- a lane profile with no blocks, or truncated;
- lost events for one test;
- an event stream cut mid-line;
- a ghost entry;
- a missing universe;
- lane evidence passed off as the universe;
- a universe from another commit;
- every root profile truncated identically;
- a test added to the source after the build;
- a replaced root universe.

### 14.4 Determinism failure: `TestBenchGate_IPFilterBulkLoadIsLinear` (8.28× vs 8×)

This was **measurement instability, not a regression**, and the fix was kept
separately reviewable as PR #1472 (merged; this branch carries it via main). It was diagnosed by measurement, not by
replaying a seed, and the numbers are in that PR:
- **Idle:** median 4.25×, 0/60 runs over 8×.
- **Under CPU contention:** median 4.44×, 16/60 over 8×, worst 13.66×. A GC cycle triggered by the preceding allocation-heavy phase lands inside one of the two timed windows.
- **With a `runtime.GC()` settle before each timed window** (what `testing.B` does): worst 4.98× under the same load, 0/60. The sibling rate-limit-exempt gate goes from 7/30 failures (worst 11.84×) to 0/30.

The negative control still catches the defect it was written for: reintroducing a per-entry publish in `AddAll` gives 18×. The threshold, inputs and retry policy are unchanged. Enlarging the inputs was measured and rejected, because it moved the idle median to 6.3×.

### 14.5 Operating model

- **New tests and packages enter automatically.**
  - Root entries come from the compiled binary's `-test.list`.
  - Lane packages come from `go list ./...`.
  - Lane tests come from the source enumerator, which is itself verified against the binary.
  - Block sets come from the build.
  - No list is maintained by hand. A new root test with no timing is placed at the mean measured cost.
- **Timing data only balances.** `.github/qa-root-shard-timings.json` decides which shard runs an entry, never whether it runs.
  - Refresh it from an audit run: the audit-compare job prints a timings file derived from the same run's unsharded reference. Commit it as-is.
  - A stale file costs balance (a longer slowest shard), never correctness.
- **Ownership of comparison failures.**
  - A red verdict on an ordinary run is owned by the author of the change that turned it red. It names the missing test, block or producer. Read the producer job first.
  - A red audit comparison is owned by the author of the coupled test or code. Pin the block with an isolated test. An exception requires a reviewed change to the pinned-empty exceptions file and its wall test.
  - "Flake" is not an accepted classification, per the repo's CI rules.
- **Reverting without weakening checks.** Revert the 5B commit.
  - `qa-logic` gets its whole-suite race + coverage run back.
  - `qa-coverage` reads the same artifact name from it.
  - The walls revert with it.
  - Do **not** revert by dropping `qa-race` from the aggregate's `needs`, or by pointing `qa-coverage` at a partial profile. Either would leave QA with no race run or incomplete coverage evidence.

### 14.6 Reproduce

```bash
C=$(git rev-parse HEAD); go build -o "$OUT/rootshard" ./cmd/rootshard
"$OUT/rootshard" build -out-dir "$OUT/build" -commit "$C"
"$OUT/rootshard" plan -list "$OUT/build/list.txt" -timings .github/qa-root-shard-timings.json \
  -pkg "$(go list .)" -shards 4 -out "$OUT/build/plan.json"
for i in 0 1 2 3; do
  "$OUT/rootshard" run-shard -plan "$OUT/build/plan.json" -manifest "$OUT/build/manifest.json" \
    -binary "$OUT/build/root.test" -shard $i -out-dir "$OUT/shards/shard-$i" -commit "$C" -timeout 40m
done
"$OUT/rootshard" run-lane -out-dir "$OUT/lane" -commit "$C" -timeout 40m
"$OUT/rootshard" universe -out-dir "$OUT/universe" -commit "$C" -timeout 40m
"$OUT/rootshard" verdict -build-dir "$OUT/build" -shards-dir "$OUT/shards" -lane-dir "$OUT/lane" \
  -universe-dir "$OUT/universe" -commit "$C" -out-dir "$OUT/verdict"
.github/scripts/coverage-floor.sh "$OUT/verdict/merged.cover.out"
# audit mode, against `go test -race -count=1 -timeout=40m -coverprofile=coverage.out -v ./... > logic.log`:
"$OUT/rootshard" compare -ref-log logic.log -ref-profile coverage.out \
  -pilot-results "$OUT/verdict/results.json" -pilot-profile "$OUT/verdict/merged.cover.out" \
  -list "$OUT/build/list.txt" -pkg "$(go list .)" \
  -coverage-exceptions .github/qa-root-shard-coverage-exceptions.json -out "$OUT/comparison.json"
```

In CI: `gh workflow run qa-gate.yml --ref <branch> -f unsharded_audit=true`.

### 14.7 Qualification (actual CI evidence)

Every number below comes from a GitHub-hosted `ubuntu-latest` run. The before
figures are the two most recent main-push QA runs under the pre-5B layout.

**Rounds.**

| Round | Run | Commit | Mode | Outcome |
|---|---|---|---|---|
| 1 | `35834009198` | `21bfd7d` | audit (sharded + unsharded, same commit) | Inventory identical; **1** reference-only covered block, so the comparison failed, as designed. Pinned by `TestCovIsoPolicy_ImportEnablesConnLimit` |
| 2 | `35837869936` | `59a555e` | ordinary (no reference) | Race path fully green. The determinism lane failed on `internal/yara` `TestRegexRunner_ConcurrentScans` (see below) |
| 3 | `35839915521` | `d78d942` | audit | Inventory identical (6,361). **2 lost, 2 gained**, all new. Lost: `internal/scanner` `BypassHosts` sort swap (map-order coin flip) and `otlpRuleMetrics`' loop (needed an earlier test's registered rule). Pinned by `TestIsolation_BypassHostsSortsAnUnorderedMap` and `TestCovIsoPolicy_OTLPRuleMetricsReportsRegisteredRules`. Gained: two empty-state branches |
| 4 | `35844201068` | `76f8cb5` | audit | Inventory identical (6,362 / 3,847 / 112 / 50). Round 3's blocks are gone. **2 lost, 1 gained**, all new. Both lost blocks are in `internal/policylearn`, i.e. in the **lane, which runs the reference's exact command**: the captured-window admission path, reached only when one of 200 racing goroutines beats a `StopSession`. Pinned by `TestIsolation_CapturedCurrentWindowIsAdmitted`. Gained: `AdminSettingsOverriddenSurfaces`' non-nil branch |
| 5 | `35846673968` | `b0078ec` | audit | Inventory identical (6,362 / 3,847 / 112 / 50); covered blocks equal (35,234 each). Round 4's blocks are gone. **1 lost, 1 gained**. Lost: `internal/mcp/catalog` `DisableServer`'s skip `continue`, again in the lane, reached only when `TestConcurrentIngestAndDisable`'s two goroutines line up two disables back to back. Pinned by `TestIsolation_DisableServerSkipsOtherAndAlreadyDisabled`. Gained: the same `AdminSettingsOverriddenSurfaces` branch as round 4 |
| 6 | `35849484523` | `12e3b9c` | audit | **Comparison passed.** Inventory identical (6,362 / 3,847 / 112 / 50). **0 lost, 1 gained**: the shards cover 35,235 blocks, a superset of the reference's 35,234 (the gain is round 4-5's `AdminSettingsOverriddenSurfaces` branch). Floors exit 0 on both. The run's only red job was `QA · Determinism` on `TestShadowExitC7_LatencyBudget` (shadow/observe p99 7.20x vs a 5.0x ceiling), the timing test under separate investigation, which this change does not touch |

**Inventory completeness.** Round 1 compares the sharded run with the reference. Round 2 is the verdict alone, with no reference.

| | Unsharded reference (r1) | Sharded (r1) | Sharded verdict alone (r2) |
|---|---|---|---|
| Root entries discovered / executed, each exactly once | 6,360 / 6,360 | 6,360 / 6,360 | 6,361 (+1 fixture) |
| Skips | 50 | the same 50 | — |
| Subtests | 3,847 | 3,847 (0 missing, 0 extra) | — |
| Packages | 112 | 112 | 111 lane + root |
| Lane top-level entries | — | — | 3,045 reported / 3,045 source-declared |
| Source enumerator vs binary `-test.list` | — | agrees | agrees |
| Block universe (root / lane) | 46,447 | 46,447 | 25,137 / 21,310, each matched exactly |
| Covered blocks | 35,233 | 35,232 (1 lost, 0 gained) | 35,233 |
| Statement coverage / floors | 78.8%, exit 0 | 78.8%, exit 0 | 78.8%, exit 0 |

**Coverage differences, stage by stage.**

| Stage | Reference-only blocks | Sharded-only blocks |
|---|---|---|
| 5A run 3 | 14 | 9 |
| 5B round 1 | 1 | 0 |
| 5B round 3 | 2 | 2 |
| 5B round 4 | 2 | 1 |
| 5B round 5 | 1 | 1 |
| 5B round 6 | **0** | 1 |

Every block a round lost is pinned, and none recurs in a later round. Round 6, on the final code (`12e3b9c`), is the first with no loss at all. No exception was needed, and the exceptions file stays empty.

**What the rounds show about the residue.** Each audit round has found one or
two NEW reference-only blocks, never a repeat. Round 4's two and round 5's one are in
non-root packages, which the lane runs with the reference's exact command, so sharding
cannot have caused them. They are paths that the suite reaches only on some
schedules or map orders, whether sharded or not; two unsharded runs of the
same commit would differ the same way. That is why a loss fails the audit
instead of being tolerated: each audit samples that tail, and each finding
becomes a deterministic fixture, so the tail only shrinks. A run the reference
happens to win does not mean the shards lost a test. The inventory is
identical in every round, and the verdict's completeness checks do not depend
on it.

**Negative tests for incomplete evidence.** These are `cmd/rootshard`'s
`completeness_test.go` cases. They ran in CI as part of the lane (the
`cmd/rootshard` package passed in both rounds) and in the shuffled
determinism lane. Each case produces a real verdict that fails with no
reference run present:
- a lane profile with no blocks, or truncated;
- one test's events lost, or the event stream cut mid-line;
- a ghost entry;
- a missing universe, or lane evidence passed off as the universe;
- a universe from another commit;
- every root profile truncated identically;
- a test added to the source after the build;
- a replaced root universe.

A failed or cancelled producer is refused twice: the verdict marks its
evidence as missing, and the "every producer succeeded" step checks each
`needs.*.result`. 5A run 1 exercised the red path on the real pipeline.

**Wall-clock and runner time.**

| | Before 5B: main push `35829097344` | Before 5B: main push `35782882080` | 5B ordinary, round 2 |
|---|---|---|---|
| QA wall-clock (first job queued to aggregate) | 33.8 min | 27.4 min | **14.8 min** |
| Longest job | race job, 1,986 s | race job, 1,602 s | determinism, 877 s (unchanged job) |
| Race + coverage evidence published (coverage floor done) | +2,016 s | +1,630 s | **+827 s** |
| Runner-minutes (sum of job durations) | 54.7 | 50.3 | **73.0** |

What the round-2 figures show:
- **Measured:**
  - The QA wall-clock fell by 12.6–19.0 min (2.3×) against the two baselines.
  - Runner time rose by about 18–23 minutes (about 35%).
  - The critical path is now the pre-existing shuffled determinism lane (877 s).
  - Next on the critical path: the verdict path (827 s), bounded by the non-root lane (727.7 s of tests, of which `internal/mcp/execution` alone takes 523 s).
  - The four root shards ran 363–477 s of tests against an estimate of 454.5 s each.
- **Estimate, not measured:** splitting `internal/mcp/execution` out of the lane would take about 200 s off the verdict path. It would not shorten QA until determinism is also faster. It is deliberately not done here.
- **Not claimed:** no full-CI speed-up. Only the QA gate changed, and the Fast PR Gate still runs its own unsharded race suite.

**The one red job in round 2 is outside this change.**
- `QA · Determinism` failed on `internal/yara` `TestRegexRunner_ConcurrentScans` (`inflight delta = -1 after all concurrent scans finished`, seed `1790152692675770089`).
- That package is untouched by this branch, and its tests run in their own process.
- The failure is the same timing/ordering class that is being investigated separately. It is recorded here, not fixed.

### 14.8 Remaining work

1. **Fast PR Gate migration.** Done in stage 5C (§15).
2. **`internal/mcp/execution` split.** Unmeasured, and optional. It becomes worthwhile only once the verdict path, not determinism, bounds QA.
3. **Timing refresh cadence.** Replace `.github/qa-root-shard-timings.json` with the file an audit run prints (§14.5) whenever the slowest shard drifts well above the estimate. In round 2 the shards landed at 0.80–1.05× their estimates.
4. **The determinism failures** listed above belong to the separate flaky-test investigation, not to this stage.

## 15. Stage 5C — the Fast PR Gate on the shared sharded engine

Stage 5B made the four-shard race + coverage execution authoritative in QA.
The Fast PR Gate still ran the single-process
`go test -race -count=1 -timeout=40m -coverprofile=coverage.out ./...`, and that
one job was the whole critical path of every code PR (§15.4 baseline:
1,610–2,018 s of a 1,660–2,073 s aggregate). Stage 5C moves Fast onto the SAME
engine. There is still exactly one implementation.

### 15.1 What changed

| | Before 5C (`test-race`, one job) | After 5C |
|---|---|---|
| Race + coverage | one `go test -race ./...` process | `test-race` **calls** `qa-race-shards.yml` (4 root shards + lane + universe + verdict) |
| Coverage floors | a step in the same job | `coverage-floors` job on the verdict's merged profile |
| `fast-gate-coverage` | uploaded `if: always()` by the race job | uploaded by the verdict, only after it proved the evidence complete (same name, `coverage.out`, 30-day retention) |
| Runner hardening | harden-runner (egress `audit`) on the race job | the same step first in **every** engine job, the floors job and the audit jobs |
| Mount-point regression | `sudo go test -run TestRestoreCommit_DataDirIsMountPoint_CommitsInPlace .` | `race-privileged`: the SAME prebuilt binary as root; must print PASS (a SKIP fails) |
| Aggregate | skipped = pass for every need | + the race path (`test-race`, `coverage-floors`) must be exactly `success` when the diff classified as code |
| Unsharded run | every code PR | dispatch-only audit (`unsharded_audit: true`) |

Unchanged: the classifier (and so the docs-only skips), the required check name
`✅ Fast PR Gate — APPROVED`, hygiene, lint, benchgate, govulncheck + gosec,
gitleaks, the agent/MCP/frontend jobs, the advisory traffic smoke, the
concurrency group (a new push cancels the superseded run), and the
`pull_request` trigger with read-only permissions and no secrets.

**The engine's caller-specific inputs.** Every default reproduces the QA gate,
which still passes only `shards: 4` (pinned by
`TestQARaceShards_QAKeepsEveryEngineDefault`):

| Input | QA (default) | Fast |
|---|---|---|
| `coverage-artifact` | `qa-coverage` | `fast-gate-coverage` |
| `harden-runner` | `false` | `true` |
| `privileged-test` | *(none: `race-privileged` skipped, and the verdict requires `skipped`)* | `TestRestoreCommit_DataDirIsMountPoint_CommitsInPlace` (the verdict requires `success`) |
| `fault` | `none` | forwarded from `workflow_dispatch` (qualification only) |

The engine's evidence artifacts keep their `qa-race-` names in a Fast run: the
prefix names the engine, and artifact names are scoped to the run.

### 15.2 Identity and permissions

- **One checkout.** Every engine job checks out the caller's `$GITHUB_SHA` —
  for a pull request, the PR merge commit — and the build manifest records it.
  The shards, the privileged job and the verdict refuse a binary from another
  commit.
- **No foreign evidence.** Every download is scoped to the current run: none
  passes `run-id` or a token (`TestFastGateRace_CoverageFloorsOnThisRunsMergedProfile`).
  Timing data only balances the shards and never decides inclusion (§14.5).
- **Fork-safe.** The engine asks for `contents: read` only, no secrets are
  passed, and the trigger stays `pull_request`: no `pull_request_target`, no
  `workflow_run`.

### 15.3 Why the aggregate changed

`needs-verdict` treats `skipped` as passing so a docs-only PR can satisfy the
required check. That is right for a job the classifier switched off, and wrong
for the race path when the classifier said *code*: a race path skipped for any
other reason would read as green. `require-success` is therefore computed:

```
format('changes{0}{1}',
  needs.changes.outputs.code == 'true' && ',test-race,coverage-floors' || '',
  inputs.unsharded_audit && ',race-unsharded-audit,race-unsharded-audit-compare' || '')
```

`test-race` is the whole reusable call, so it is `success` only when every
engine job succeeded — including the verdict, which judges each producer's
result itself. A qualification dispatch (`fault` set) fails the aggregate in a
final step, after the verdict has been computed and logged.

### 15.4 Operating instructions

- **A red `test-race` on a PR.**
  - Open `Race · verdict + coverage evidence` first. It names the missing test,
    block, package or producer.
  - Then open the producer it names.
- **A red `Race · privileged test (root)`.**
  - The mount-point regression failed, skipped or did not print PASS as root.
  - A SKIP here means the runner lost `sudo` or bind-mount capability. That is
    an infrastructure change, not a test to skip.
- **A red `coverage-floors`.**
  - Same script, same floors as before 5C, applied to the complete merged
    profile.
- **Qualification on demand.**
  - `gh workflow run pr-fast-gate.yml --ref <branch> -f unsharded_audit=true`
    runs the same-SHA comparison. The comparison is the QA audit's command, pinned
    by `TestFastGateRace_AuditMatchesTheQAAudit`.
  - `-f fault=<value>` exercises one failure path.
  - Both are dispatch-only. A pull request cannot set either.
- **Timings, new tests, new packages.** As in §14.5; the Fast gate reads the same
  `.github/qa-root-shard-timings.json`.

### 15.5 Rollback

Revert the 5C commit(s).

- `test-race` becomes the single hardened job again, with the floors and the
  privileged step inside it.
- The engine loses its four inputs, and QA is untouched because it only ever
  used the defaults.
- The walls revert with it.

Do **not** roll back by removing `test-race` or `coverage-floors` from the
aggregate's `needs`, or by weakening `require-success`. Either leaves a PR
approvable with no race run.

### 15.6 Qualification (actual CI evidence)

Every run is a GitHub-hosted `ubuntu-latest` run on commit `b0a20d9` (PR #1475).
Fault runs are `workflow_dispatch` runs of `pr-fast-gate.yml` with the `fault`
input; all dispatches share one concurrency group, so they ran one at a time.

| Case | Run | Observed |
|---|---|---|
| Code-changing PR, real `pull_request` event, PR merge commit | [35859739941](https://github.com/KidCarmi/Culvert/actions/runs/35859739941) | All 21 jobs green: 4 shards, lane, universe, privileged, verdict, `coverage-floors`, aggregate |
| Privileged mount-point regression | same run; also [35859947671](https://github.com/KidCarmi/Culvert/actions/runs/35859947671) | `sudo env TEST_SEED=… root.test -test.run ^TestRestoreCommit_DataDirIsMountPoint_FailsInsteadOfCommitting$` on this run's prebuilt binary: `--- PASS … (0.03s)`, then "executed as root and passed" |
| Docs-only classification (`fault=docs-only`, a docs-only file list through the real classifier) | [35859812047](https://github.com/KidCarmi/Culvert/actions/runs/35859812047) | `code=false`; `test-race`, `coverage-floors` and every other code job skipped; gitleaks ran; `needs-verdict` **passed**; "Qualification runs never approve" then refused, by design |
| Classifier failure (`fault=classifier-fails`) | [35859745755](https://github.com/KidCarmi/Culvert/actions/runs/35859745755) | Everything downstream skipped; aggregate: `required job 'changes' result=failure — cannot trust the gate` |
| Cancellation (run superseded by a newer dispatch) | [35859947671](https://github.com/KidCarmi/Culvert/actions/runs/35859947671) | Run `cancelled`; shards and lane cancelled; the verdict still ran and **failed**; aggregate **failed** — no green check left behind |
| Missing shard evidence (`fault=shard-evidence-missing`) | [35860261722](https://github.com/KidCarmi/Culvert/actions/runs/35860261722) | Every producer `success`; the verdict alone refused: `shard 0: no usable evidence … failed, cancelled or never uploaded`; floors skipped; aggregate failed |
| Truncated shard profile (`fault=shard-profile-truncated`) | [35861640418](https://github.com/KidCarmi/Culvert/actions/runs/35861640418) | Shard 0's job `success`; the verdict refused: three shards' block universes differ from shard 0's (`admin_settings.go:286.59,288.3` missing) and the merged root coverage is incomplete against the build's expected block set; floors skipped; aggregate failed |
| QA unchanged by the parameterized engine | [35859748488](https://github.com/KidCarmi/Culvert/actions/runs/35859748488) | QA green; `race-privileged` skipped and the verdict required exactly that (`race-privileged=skipped (want skipped)`); `qa-coverage` published (46,447 blocks) and consumed by `QA · Gate-critical coverage floor`; no harden step |

**An unrelated failure the truncated-profile run also exposed.** In
35861640418, shard 3, which the fault never touched, failed
`TestReportCatFeedDBUnavailable_DoesNotClaimRecovery` with a data race:

- `TestLoadCommunityFeedDB_CorruptStoreSelfHealsAndKeepsServing` starts the
  category-feed syncer with `t.Context()`.
- `feedsync.Syncer.Start` gives callers no way to wait for its goroutine, so a
  sync round still running after the test ends logs through the package
  `logger`.
- A later test's `captureLogger` is swapping that same variable at the time.

The failure depends on order and timing, and it is independent of sharding.
It belongs to the flaky-test investigation and is recorded here only as evidence.

**Not run before #1475 merged**, and still open:

- the `producer-fails` fault;
- the `coverage-floor-fails` fault;
- the same-SHA `unsharded_audit` comparison.

The mechanisms these cover are the same verdict producer check that the
cancellation and missing-evidence runs exercised, and the unchanged floor
script. The same-SHA comparison is carried out on the stage-6A branch; see §16.

### 15.7 Measurements

Before is the eight most recent green code-PR Fast runs before 5C. After is
every green code-PR Fast run observed since 5C merged. These are observed
values, not a completion target.

| | Before (8 runs) | After (2 runs) |
|---|---|---|
| Fast aggregate, run start → aggregate done | 1,660–2,073 s (27.7–34.6 min) | 711 s and 732 s (11.9, 12.2 min) |
| Race path, run start → floors done | 1,651–2,062 s | 703 s and 721 s |
| Slowest single job | the race job, 1,610–2,018 s | a root shard, 471 s and 486 s |
| Queue time per job | median 3 s, max 3–39 s | median 3 s, max 4–7 s |
| Runner-minutes | 47.5–51.0 | 67.6 and 67.0 |

Runner-minutes are **not** like for like. Both "after" runs changed workflow
files, so the frontend and MCP jobs ran as well (about 5.7 min in 35859739941).
Without them the cost is about 62 runner-minutes. Sharding therefore spends
roughly 11–14 extra runner-minutes per code PR to save 16–22 minutes of wait.
The critical path is now build (≈138 s) → slowest shard (≈470 s) → verdict
(≈44 s) → floors (≈27 s).

## 16. Stage 6A — restore-archive fixtures: small by default, production size where it belongs

### 16.1 The finding

`restore_decompression_bomb_test.go` guarded `readTarball`'s two
decompression-bomb bounds (256 MiB per entry, 512 MiB in aggregate, `restore.go`)
with two very expensive fixtures:

| Test (pre-6A) | Fixture | Committed CI timing |
|---|---|---|
| `TestReadTarball_RejectsOversizedEntry` | one 300 MiB entry | 29.01 s |
| `TestReadTarball_RejectsOversizedAggregate` | four 200 MiB entries (800 MiB) | 81.56 s — the largest entry in `.github/qa-root-shard-timings.json` |

Both accepted **any** error as a pass: a malformed archive, a truncated body or
an unrelated guard would have satisfied them just as well as the bound.

**Where the time went.** Same machine, same toolchain (go1.26.6, 4 vCPU),
instrumented separately for fixture generation and parsing:

| | Fixture, `-race` | Parse, `-race` | Fixture, no race | Parse, no race |
|---|---|---|---|---|
| per-entry (300 MiB) | 26.83 s | 0.00 s (refused on the header) | 0.70 s | 0.00 s |
| aggregate (4 × 200 MiB) | 71.34 s | 28.59 s (reads 600 MiB before the 4th header) | 1.88 s | 1.74 s |

The files on disk are 0.3 MB and 0.8 MB. The cost is producing and gzipping
hundreds of MiB of zeros under the race detector: the fixture's `zeroReader`
zero-filled byte by byte, and every byte was instrumented.

### 16.2 The change

- **A minimal seam, no new configuration.** `readTarball(path, pass)` now calls
  `readTarballLimited(path, pass, tarballLimits{entry: maxRestoreEntryBytes, total: maxRestoreTotalBytes})`.
  - The limits are built from the unchanged constants on every call. There is
    no mutable global and no flag, env var or setting.
  - The refusal is a typed `*tarballLimitError` whose text is byte-identical to
    the previous messages.
  - The parsing loop and the order of the checks are unchanged: both bounds are
    checked on the header, before `io.ReadAll` touches the body.
- **The same parser, kilobyte fixtures** (4 KiB per entry, 8 KiB aggregate):
  - a valid archive, with its bodies and order;
  - per-entry below, exactly at and above the limit;
  - aggregate below, exactly at and above the limit;
  - aggregate overflow with every entry below its own cap;
  - both refusals happen **before the body is read**: each fixture ends right
    after the offending header, so a parser that read the body would report
    `io.ErrUnexpectedEOF`. A control case proves that it does.
- **Only the intended failure passes.** Each limit test requires
  `*tarballLimitError` with the right scope, entry name, declared figure and
  limit. A separate test proves a non-gzip file, a malformed tar, a
  namespace-guard failure and a truncated body are **not** limit refusals.
- **The production bounds, still proved:**
  - `TestReadTarball_ProductionLimitsAreFixed` checks the constants: 256 MiB,
    512 MiB, and a 2× ratio.
  - `TestReadTarball_ProductionEntryBoundRejectsOnTheHeader` goes through
    `readTarball` at production size (256 MiB + 1, 300 MiB and 1 TiB) for
    nothing: the refusal needs a header, never a body. It runs in the ordinary
    suite on every Fast and QA run.
  - `TestReadTarball_ProductionAggregateBound_Integration` also goes through
    `readTarball` with the production constants. A 256 MiB entry (exactly at the
    cap) is accepted and read, a 1-byte entry follows, and a third header
    declaring 256 MiB takes the total to 512 MiB + 1 and is refused before its
    unwritten body is read. This is the smallest production-size aggregate case
    that exists: every earlier entry must be read in full, and each is capped at
    256 MiB. It costs 1.40 s without race and 43.40 s under race, so it runs in
    **`QA · On-disk contract` (qa-gate.yml), without `-race`**, with
    `CULVERT_RESTORE_PRODUCTION_SIZE=1`. The step fails unless the log carries
    the test's PASS line. That job is in the QA aggregate's `needs`, and
    `qa-gate.yml` is a mandatory row of `.github/release-evidence.txt`, so a
    failure refuses the QA gate and release promotion.
    `restore_limits_lane_test.go` pins every link of that chain. The ordinary
    suite skips the test with a message naming where it runs.

### 16.3 Mutation proof

Each mutation below was applied to `restore.go` and the package's
`TestReadTarball*` tests re-run with `CULVERT_RESTORE_PRODUCTION_SIZE=1`. Every
mutation failed at least one test:

| Mutation | Failing tests |
|---|---|
| per-entry check removed | EntryBoundary, RejectsBeforeReadingTheBody, ProductionEntryBoundRejectsOnTheHeader |
| aggregate check removed | AggregateBoundary, AggregateOverflowWithEveryEntryUnderItsCap, RejectsBeforeReadingTheBody, ProductionAggregateBound_Integration |
| per-entry `>` → `>=` | EntryBoundary, AggregateBoundary, RejectsBeforeReadingTheBody, ProductionAggregateBound_Integration |
| aggregate `>` → `>=` | AggregateBoundary, RejectsBeforeReadingTheBody |
| per-entry check moved after a body read | EntryBoundary, RejectsBeforeReadingTheBody, ValidArchive, AcceptsEntryUnderTheBound, ProductionAggregateBound_Integration, ProductionEntryBoundRejectsOnTheHeader |
| production path handed other limits | ProductionEntryBoundRejectsOnTheHeader, ProductionAggregateBound_Integration |

The lane wall was mutated the same way, and each mutation failed
`TestRestoreLimitsLane_ProductionSizeCaseRunsInQAContract`:

- env var dropped;
- PASS check dropped;
- job no longer running on push.

### 16.4 CI evidence

All runs are GitHub-hosted `ubuntu-latest`.

| What | Run | Commit | Observed |
|---|---|---|---|
| Production-size aggregate case in `QA · On-disk contract` (no `-race`) | [35866546559](https://github.com/KidCarmi/Culvert/actions/runs/35866546559), job 107199502354 | `a606f82` | `CULVERT_RESTORE_PRODUCTION_SIZE: 1`; `--- PASS: TestReadTarball_ProductionAggregateBound_Integration (0.79s)`; job green |
| Same-SHA QA audit (sharded vs unsharded) | same run, `Audit · sharded vs unsharded` | `a606f82` | **Passed.** Root entries 6,381 discovered / 6,381 reference / 6,381 sharded; skips 51 = 51; subtests 3,873 = 3,873 (0 missing, 0 extra); packages 112 = 112. Blocks: **0 lost**, 4 gained (35,243 vs 35,239 of 46,451). `coverage-floor.sh` exit 0 on both |
| Fast PR run, real `pull_request` event | [35867970387](https://github.com/KidCarmi/Culvert/actions/runs/35867970387) | `9fb5e7c` | All 18 jobs green, including the privileged mount-point test, the verdict, both coverage floors and the aggregate |
| Same-SHA Fast audit (the item §15.6 left open) | [35866549240](https://github.com/KidCarmi/Culvert/actions/runs/35866549240), `Audit · sharded vs unsharded` | `a606f82` | **Failed on one block, not a sharding loss.** Inventory identical: root entries 6,381 / 6,381 / 6,381; skips 51 = 51; subtests 3,873 = 3,873; packages 112 = 112. Blocks: 1 lost (`internal/yara/regexrunner.go:184.25,186.4`), 5 gained; `coverage-floor.sh` exit 0 on both. See below |

**The one lost block is scheduling, not sharding.** It is the worker's
`if r.abandoned.Load() { return }` in `internal/yara`'s regex runner, reached
only when the parent abandons a scan while a job is still queued. That package
runs in the non-root lane with the same `go test` invocation as the reference,
so sharding cannot change what reaches it. Running `go test -race -coverprofile`
on `./internal/yara/` alone, six times on the same commit, covered it in five
runs and missed it in one. The QA audit on the same SHA lost no blocks.

The 5B rule for a reference-only block is an isolated deterministic test, not an
exception entry (the exceptions file stays pinned empty).
`TestRegexRunner_AbandonedWorkerSkipsAQueuedJob` arranges the state and drives
`run` synchronously: covered in 6 of 6 runs afterwards, and it fails when the
early return is removed. The Fast audit's lint job was also red on `a606f82`;
that is the `unnamedResult` finding fixed in `9fb5e7c`, so its aggregate was red
regardless.

`9fb5e7c` differs from `a606f82` only by naming `readTarballLimited`'s results,
a gocritic finding from the Fast gate's diff-scoped lint, so the audits on
`a606f82` qualify the parser change.

The superseded PR run on `a606f82` (35866550469) failed root shard 2 with the
§15.6 `feedsync` data race, this time surfacing in
`TestReportCatFeedDBOpened_WordsTheOutcome`. This change does not touch that
path, and the re-run on `9fb5e7c` passed.

It fired again on `7fbc5ae` (run 35870770341, root shard 1, in
`TestReportCatFeedDBUnavailable_DoesNotClaimRecovery`): the third root-shard
failure on this PR. A re-run was only a gamble, so it is fixed here.
- **Cause.** `feedsync.Syncer.Start` launched a goroutine nothing could join.
  The trace reports the reading goroutine as *finished*: it is a missing
  happens-before edge between a sync round's log call and the next test's
  `captureLogger` write, not two goroutines overlapping in time.
- **Fix.** `Syncer.Wait` joins the loop (a `WaitGroup` around the goroutine).
  The three in-process `loadCommunityFeedDB` tests go through
  `loadCommunityFeedDBForTest`, which registers `t.Cleanup(syncer.Wait)`.
  `t.Context()` is cancelled before cleanups run, so the loop exits after its
  round in flight. `TestSyncer_WaitJoinsTheLoop` pins the join.
- **Evidence limit.** Local runs did not reproduce the race with or without the
  join (40 runs, then 25 runs at `-cpu=1,2,4` under CPU load). The fix is
  correct by construction, not shown by a local repro.

### 16.5 Measurements

**Test cost.** "Before" is the same toolchain on the same machine, taken just
before the change (§16.1). "After" is the new tests on the same machine.

| | Before, `-race` | After, `-race` |
|---|---|---|
| The two expensive tests: fixture + parse | 26.83 s + 0.00 s, 71.34 s + 28.59 s = **126.8 s** | none remain |
| Every `TestReadTarball*` test in the file, one run | 126.8 s + 0.14 s control | **≈0.2 s** (the largest is the 1 MiB control, 0.14 s) |
| Production-size aggregate proof | inside the ordinary suite, under `-race` | QA On-disk contract, no race: 1.40 s locally, **0.79 s on CI** |

Per-test CI timings come from the committed timing file and the unsharded
reference in QA audit 35866546559. The two removed tests had 29.01 s and
81.56 s. The new restore tests measure between 0 and 0.06 s each.

**Why summed test time is not the CI saving.** The 110.57 s sat in whichever
root shard the plan gave it, and a shard's time counts only while that shard
is the slowest process. In the QA audit's sharded run, still on the
pre-refresh timing file, the four root shards ran 348–406 s of tests against
estimates of 428 s. The non-root lane ran 722 s. The lane, not a root shard,
now bounds the verdict. It is dominated by `internal/mcp/execution` and is
untouched by 6A.

**Fast and QA, observed.**

| | Post-5C Fast (2 runs) | 6A Fast PR run 35867970387 |
|---|---|---|
| Aggregate | 711 s, 732 s | 779 s |
| Root shards | 439–486 s | 408–443 s |
| Non-root lane | 588 s (35859739941) | **600 s: the critical path** |
| Runner-minutes | 67.6, 67.0, including the frontend and MCP jobs; about 62 without | 60.9 (no frontend or MCP jobs this time) |
| Queue per job | 2–7 s | 3–5 s |

- The root shards got shorter by roughly 30–40 s at the slowest.
- The Fast aggregate did **not** get shorter in this sample: the non-root lane
  was the longest job at 600 s, and the verdict waits for it. The aggregate
  moves with run-to-run variance in the lane (588–722 s across the runs above).
- No wall-clock saving is claimed for 6A.
- The runner-minute saving is the removed fixture work, about 1.8 min per
  race-suite execution: 110 s of CI test time, **estimated** from the
  committed timings. The shuffled determinism lane runs the suite twice
  (`-count=2`), so it saves about twice that. That estimate has not been
  measured separately.

### 16.6 Shard timing refresh

`.github/qa-root-shard-timings.json` is replaced with the file the QA audit's
comparison job derived from its own unsharded reference (run 35866546559 at
`a606f82`), committed as-is per §14.5.

- The two deleted tests (81.56 s and 29.01 s) are gone.
- 23 entries were added: the new restore tests and the stage-5C walls. The new
  restore tests measure 0–0.06 s.
- The rest of the file also moved: summed entries went from 1,794.5 s to
  1,128.7 s. Several unrelated slow tests measured 30–60 % faster in this
  reference, for example `TestConformance_Response_Slice3f` 28.52 → 9.16 s and
  `TestCredWall_EveryClaimedSurfaceIsScanned` 35.69 → 20.85 s. That is
  run-to-run drift since the previous file (commit `21bfd7d`), not a 6A effect.
- The timing file only balances; it never decides what runs (§14.5).
- Because the partition changes with it, the refreshed file was qualified by a
  further same-SHA audit on the final commit (§16.7).

### 16.7 Qualification of the refreshed partition

Both same-SHA audits ran on the final code commit `fef1fd0`, the first commit
carrying the refreshed timing file, the yara test and the feedsync fix.

| Audit | Run | Inventory | Blocks | Floors |
|---|---|---|---|---|
| QA | [35874102885](https://github.com/KidCarmi/Culvert/actions/runs/35874102885) | root 6,381 / 6,381 / 6,381; skips 51 = 51; subtests 3,873 = 3,873; packages 112 = 112 | **0 lost**, 1 gained (35,243 vs 35,242 of 46,453) | exit 0 / 0 |
| Fast | [35874107185](https://github.com/KidCarmi/Culvert/actions/runs/35874107185) | identical to QA | **0 lost**, 1 gained | exit 0 / 0 |

The yara block that failed the `a606f82` Fast audit is covered by both runs.
The gained block (`controlplane_delta.go:207`) is on the sharded side, so it
cannot fail the audit.

On the same commit, the Fast PR run
([35874104460](https://github.com/KidCarmi/Culvert/actions/runs/35874104460)),
Deep ([35874104508](https://github.com/KidCarmi/Culvert/actions/runs/35874104508),
including `Deep · determinism`) and QA's `Determinism` job were all green.

**What the refresh did and did not change.**

| | Estimate per shard | Actual root shards (test s) |
|---|---|---|
| Before, QA `a606f82` | 428 s | 348–406 |
| After, QA `fef1fd0` | 288 s | 323–414 |
| After, Fast `fef1fd0` | 288 s | 267–423 |

- The estimates now match the partition the new file produces.
- The shard spread did not narrow: two runs of the same commit spread 91 s and
  156 s. Runner variance dominates, and no timing file can balance it away.
- The non-root lane (610 s in QA, 724 s in the Fast audit, 761 s in the Fast PR
  run) is still the critical path.
- No wall-clock gain is claimed for the refresh. It removes stale entries and
  keeps the estimates honest.

**Fast PR run on `fef1fd0`:**
- 872 s from run start to aggregate;
- ≈60.1 runner-minutes summed over job durations (no frontend or MCP jobs);
- root shards 360–462 s job time; non-root lane 761 s.

**Open item: one determinism failure on `7fbc5ae`.** `Deep · determinism`
failed once (run 35870770250, root package, no `-race`).
- Rerunning the same seed locally on `7fbc5ae` (`-test.shuffle 1790172022257462916`,
  `-count=2`) passed in 718 s.
- The failing test's name is only in the `deep-determinism-log` artifact, which
  the session environment could not download.
- Both determinism jobs on `fef1fd0` passed.

It is recorded here unresolved, not dismissed as a flake. Anyone with that
artifact can name the test.

### 16.8 Rollback

Revert the 6A commits.

- The tests go back to generating 300 MiB and 800 MiB under `-race`.
- `readTarballLimited` and `tarballLimitError` disappear. `readTarball`'s
  behaviour and text are identical either way.
- The QA contract step and its wall go too.
- The timing file reverts with them.
- `TestRegexRunner_AbandonedWorkerSkipsAQueuedJob` can stay: it only makes an
  existing block's coverage deterministic.

Do **not** remove the QA contract step on its own. That would leave the
production aggregate bound proved nowhere at production size.

## 17. Stage 6B — performance reporting and the weekly equivalence audit

Goal: see CI performance drift and evidence drift early, from evidence that
already exists. No test is re-run to produce a number.

### 17.1 What was added

| Piece | Where | What it does |
|---|---|---|
| Collector | `cmd/cireport` (stdlib only) | `run` → one versioned report (`culvert.ci-run-report/v2` since §18) + step summary per run attempt. `trend` → equivalence groups, provisional statistics, advisory regressions, audit freshness (`culvert.ci-trend-report/v2`). |
| Reporter workflow | `.github/workflows/ci-perf-report.yml` | Runs the collector after gate runs complete, weekly, or on dispatch. |
| Weekly audit | `qa-gate.yml` `schedule: "23 6 * * 0"` | The existing unsharded reference and `rootshard compare`, on the default branch, every Sunday. |
| Baseline | `.github/ci-perf-baseline.json` | Reviewed performance targets. Ships `provisional` and empty. |
| Walls | `ci_perf_report_test.go`, `cmd/cireport/*_test.go` | See §17.9. |

### 17.2 What a report measures, and how

- **Elapsed** = the required aggregate's `completed_at` minus the attempt's
  `run_started_at`, and the same for the race verdict job. It is wall clock.
  Parallel jobs are never added together to produce it.
- **Busy** = the union of job intervals. It is always ≤ the wall span.
- **Runner-minutes** = the sum of executed job durations. Every report says
  this is **not a bill**: GitHub rounds per job, and public-repo minutes are free.
- **Attempt scoping.** A re-run attempt lists the earlier attempt's jobs.
  A job that started before this attempt did is *carried over*: it is listed
  but never timed. Skipped jobs never count.
- **Attempt queue** (§18.2) = the attempt's enqueue time → the first start
  among this attempt's own jobs. It is `null` (unknown), never zero, when the
  attempt's enqueue time was not observed.
- **Phases.** Queue is job `created_at` → `started_at`. Setup, work and
  teardown come from step names. Anything else is recorded under `unknowns`.
  Cache state is **not inferred**.
- **Race evidence.** Read from `qa-race-verdict` (`verdict.json`,
  `results.json`) and `qa-race-shard-N/meta.json`: shard imbalance, slowest
  lane packages, slowest root tests, inventory size, coverage and verdict
  problems. Pre-5C Fast runs used a single race job with no verdict. Their
  job set is `race-unsharded`, so they never share a group with the
  sharded engine.
- **Audit evidence.** Read from `qa-audit-compare` / `fast-audit-compare`
  (`comparison.json`). The audit state is one of:
  - `not-requested`
  - `passed`
  - `failed`
  - `missing` — requested, but the jobs did not execute
  - `unknown` — executed, but the comparison could not be read

  Only `passed` is healthy.
- **Identity.** The verdict's commit must equal `head_sha` on every event
  except `pull_request`, which tests the merge commit. Every shard meta must
  agree on commit and toolchain. A timing candidate's `source` must name this
  run and SHA. Any disagreement is recorded as a **problem**, and the run is
  kept out of the statistics.
- **Classes**, which are never mixed:
  - `pr-code`
  - `pr-docs-only` — the race engine was not *scheduled*
  - `pr-pass-through`
  - `main-qa`
  - `scheduled-audit`
  - `manual-audit`
  - `manual-qualification`
  - `fault-injection`
  - `other`

  Groups are keyed `workflow|class|job set|cohort` (the cohort was added in
  §18.1). The job set comes from what actually executed: `race`,
  `race-unsharded`, `audit`, `qa-layers`, `frontend`, `mcp`, `maint`. So a PR
  that ran the frontend and MCP lanes is never compared with one that did
  not, and a run on another runner image, shard count or Go release line is
  never compared with this one.
- **Run-names.** A dispatch publishes its inputs in its title, which the runs
  API returns:
  - Fast PR Gate: `… · dispatch · audit=<bool> · fault=<choice>`
  - QA Gate: `… · dispatch · audit=<bool>`

  The collector trusts these facts **only on `workflow_dispatch`**. On a pull
  request `display_title` is the PR's own title, so a PR named "fault=x"
  cannot reclassify its run (pinned by test).

**Missing evidence is `unknown`, never healthy.** Expired artifacts, a
refused download or an undecodable document are listed under `unknowns`. The
report still completes.

### 17.3 The weekly same-SHA equivalence audit

A scheduled QA run executes the **full main graph plus** `qa-unsharded-audit`
and `qa-unsharded-audit-compare`. That is the job set an `unsharded_audit: true`
dispatch has run since 5B, with the same comparison engine, inventory checks,
coverage floors, the empty exceptions file and the "both sides must have
succeeded" step. Nothing in the comparison changed.

- **One predicate:**
  `github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && inputs.unsharded_audit)`.
  It is written in five places, all pinned equal: the concurrency group, its
  cancel flag, both audit jobs' `if:`, and the aggregate's `require-success`.
- **An unexpectedly skipped audit cannot pass.** On an audit run the aggregate
  requires `qa-race`, `qa-coverage`, `qa-unsharded-audit` and
  `qa-unsharded-audit-compare` to be exactly `success`. The test drives the real
  `needs-verdict` shell: `skipped`, `failure`, `cancelled` or an absent entry
  for any of the four refuses. Ordinary runs pass `''` and are unchanged.
- **Separate concurrency.** Audits use the `qa-audit-<ref>` group with
  `cancel-in-progress: false`. Ordinary runs keep `qa-gate-<ref>`, which
  cancels superseded runs. A main push cannot cancel a running audit, and an
  audit cannot cancel the main-push run that is release evidence.
- **Never release evidence.** `require-gate.sh` reads only `event=push` runs of
  `main`. The release manifest does not name the reporter (pinned).
- **Sunday 06:23 UTC.** Monday 02:00–06:00 already starts 14 scheduled runs. Sunday 06:23 is after every daily cron has started and shares a slot with no other schedule.
- **Fast's manual audit is kept** (`pr-fast-gate.yml` `unsharded_audit`) for
  changes to Fast's caller-specific inputs. Only its run-name changed.

### 17.4 Isolation of the reporter

- **Off the PR critical path.** It runs on `workflow_run`, after the gate has
  finished, on the default branch, and posts no check to the PR. Nothing
  requires it, and no workflow chains from it (pinned).
- **Trusted code only.** `actions/checkout` pins `ref:` to the repository's
  default branch, with `persist-credentials: false`, so a dispatch on another
  branch still runs the reviewed collector.
- **Least privilege.** The token has `actions: read` and `contents: read`, and
  no secret is used. `setup-go` runs with `cache: false`, because a cache here
  could have been written by a PR run.
- **Nothing fetched or executed.** `go run` builds with `GOPROXY=off`; the
  collector imports only the standard library (pinned).
- **Artifacts are data.** ZIPs are read into memory, capped in size, and only
  allowlisted JSON members are decoded. Duplicate member names are refused.
  `qa-race-build`, which carries the prebuilt test binary, is **never
  downloaded** (pinned by test). A presigned storage URL's query is stripped
  from errors before anything is written.
- **No shell injection.** Event data reaches shell through `env`, and every
  run id is checked to be numeric. No `run:` body interpolates `${{ }}`
  (pinned).
- **A retained report is authenticated before the trend trusts it.**
  Artifact names are not access-controlled: any run in the repository,
  including a pull request that edits or adds a workflow, can upload an
  artifact named `ci-run-report-<id>-<attempt>`. Without a check, such a
  report could make a failed scheduled audit read as passed. The trend
  therefore accepts a report only when both of these hold:
  1. **Trusted producer.** It was made by a run of `ci-perf-report.yml` on
     the default branch of this repository (not a fork), from an event that
     runs default-branch code: `workflow_run`, `schedule`, or a
     default-branch dispatch.
  2. **Matching identity.** Its run identity matches the API field for
     field: workflow, event, commit, branch, status, conclusion, creation
     time, run id and attempt.

  Anything else is rejected and noted, and the run is measured from
  metadata alone (Codex review, PR #1477). Removing either check alone
  fails a test.

### 17.5 Operation and retention

| Output | Produced | Kept |
|---|---|---|
| `ci-run-report-<run>-<attempt>` (`report.json`, `summary.md`) | After every **non-PR, non-cancelled** Fast/QA run: main pushes, dispatches, the schedule | 90 days |
| `timing-refresh-candidate-<run>-<attempt>` | Only for a **passed** audit: the refreshed timing file + `diff.json` against the committed one | 90 days |
| `ci-trend-report-<collector run>` (`trend.json`, `summary.md`) | Sundays 09:43 UTC, after a scheduled audit completes, or on dispatch | 90 days |
| Raw evidence the reports are built from | Race shard/build/lane/universe artifacts | 7 days |
| | `qa-race-verdict`, audit reference/compare artifacts | 14 days |
| | `qa-coverage` | 30 days |

The 90-day reports outlive the evidence they were built from. The retention
periods are the ones observed on run 35874102885 (`expires_at`). A run can
therefore be enriched on demand (dispatch with `run_id`) only within **7
days**: after that its shard `meta.json` — the only source of the toolchain
— is gone, and the report can no longer verify its cohort. Job logs, the
source of the runner image, are kept longer (90 days by default).

- **Report on any run, including a PR run:** dispatch *CI Performance Report*
  with `run_id`. The trend already lists PR runs from metadata.
- **The trend** reads the newest 25 runs **per workflow and event**. A
  workflow-wide window would let ~240 PR runs a week push every main push
  out. It uses the retained per-run report when one exists, else metadata
  only, and says which.

### 17.6 Expected additional runner usage

These figures are from the last 7 days of gate runs and the measured audit
runs.

| Item | Estimate |
|---|---|
| Weekly audit: one QA run with the audit jobs | **~92–99 runner-min/week**, measured in runs 35866546559 (92.6) and 35874102885 (99.4). An ordinary main QA run is 72 runner-min; the audit jobs are ~24–27 of the total. |
| Per-run reports | ~47 jobs/week (19 main pushes, 27 dispatches, 1 schedule) × ~1–2 min ≈ **50–95 runner-min/week**. This is an estimate: the workflow cannot run before it is on `main`. |
| Trend | 1–2 runs/week × ~4 min, of which 2.5 min is collection measured locally over 102 executions |
| **Total** | **≈ 150–200 runner-min/week** |

None of it is on a required check's path.

Reporting a job per PR run was rejected. About 240 PR runs a week, roughly
half of them cancelled by a newer push, would cost more than the audit
itself.

### 17.7 Baseline policy, ownership, investigation

- **Provisional until reviewed.** A group's statistics count only executions
  that are completed, first attempt, `success` and free of identity problems.
  The window is the newest 20, and the statistics stay *provisional* below 10
  samples.
- **Reviewing a group.** After a group has 10–20 samples, a maintainer copies
  its reviewed medians into `groups` and sets `status: reviewed`,
  `reviewedBy` and `reviewedAt` in a PR. The loader refuses a `reviewed`
  file without a reviewer or date, and sample bounds outside 10..20.
  Extra full-suite runs must **not** be generated to fill a sample.
- **Sustained regression (advisory).** It triggers when the 3 newest counted
  samples of a group all exceed the reviewed median × 1.25. It is emitted as a
  `::warning::` and never fails anything. Performance signals stay advisory.
- **Audit freshness (a correctness signal, not advice).** States:
  `pending-first`, `passed`, `failed`, `stale` (> 8 days since the last pass)
  and `missing`.
  `failed`, `stale` and `missing` make the trend job exit 1 with an `::error::`.
  **Set `audit.introduced` to the merge date when this lands.**
  - **One audit per weekly slot.** The baseline carries the audit schedule
    (`audit.cron`, pinned equal to `qa-gate.yml`'s cron) and `slotGraceHours`
    (3). The latest slot whose grace has passed must have its own completed
    scheduled audit, or the state is `missing`. An age limit alone cannot
    say this: the Sunday backstop runs about three hours after the slot, so
    last week's audit is only ~7.1 days old and would pass a week in which
    no audit ran (Codex review, PR #1477). A wall pins the backstop to the
    same day, at or after slot + grace.
  - **Unknown evidence never passes.** A scheduled run whose jobs cannot be
    read is kept in the report as `unreadable` and judged `failed`. It is
    never dropped: dropping it would let an older passing audit stand in
    for it (Codex review, PR #1477).
- **Owner.** The CI-REDESIGN owner reviews baselines and investigates every
  red trend.
- **Investigating a red audit:**
  1. Open the audit run's `Audit · sharded vs unsharded` summary and
     `comparison.json`. Lost tests or blocks are named there.
  2. Follow §14.2. Every lost block needs an isolated fixture or a reviewed
     exception.
  3. Never re-run a red audit to get a green one. The trend enforces this:
     the runs API reports only a run's latest attempt, so a re-run attempt
     (attempt > 1) never counts as a passing audit. The next scheduled audit
     must pass on its first attempt (Codex review, PR #1477).
- **Investigating a regression warning:**
  1. Compare the group's recent `report.json`s. Look at the job queue, the
     setup phase, shard imbalance and the slowest tests.
  2. A timing-driven imbalance is fixed by reviewing a timing candidate
     (§17.8), not by editing the partition by hand.

### 17.8 Timing-refresh candidates

A **passed** audit's `qa-root-shard-timings.json` is published as a candidate,
with a diff against the committed file listing added, removed and changed
entries. It is **never committed automatically**.

To adopt one, open a PR that replaces `.github/qa-root-shard-timings.json` and
follow §16.6–16.7. Coverage exceptions are never generated.

### 17.9 Validation

- **`cmd/cireport` tests** use 14 real run fixtures and real audit evidence
  from run 35874102885. They cover:
  - every class, including a genuine docs-only run, a cancelled run, a failed
    run and two re-run attempts;
  - that parallel jobs do not inflate elapsed time (4 × 400 s shards → 545 s
    elapsed; runner-minutes = the sum);
  - that carried-over jobs are excluded;
  - mismatched verdict, shard and candidate identities;
  - that an audit that is missing, unreadable or failed never reads as passed;
  - that only allowlisted artifact members are read, and `qa-race-build`
    never;
  - end-to-end collection through a fake API, including a report with no
    artifacts;
  - grouping, windowing, advisory regressions and all audit-freshness states;
  - per-event listing surviving a flood of 30 PR runs.
- **`ci_perf_report_test.go`** covers:
  - predicate single-sourcing and its event matrix;
  - the real `needs-verdict` shell refusing a skipped, failed, cancelled or
    absent audit job on an audit run;
  - separate concurrency;
  - reporter isolation and cost bounds;
  - the collector's standard-library-only imports;
  - release evidence staying `event=push` of `main`;
  - run-name ↔ parser agreement.

  The existing walls were updated rather than bypassed:
  - the trigger matrix now pins exactly one **weekly** schedule;
  - the audit opt-in wall now also proves the audit runs on the schedule and
    on `unsharded_audit=true`;
  - the race-ownership rationale is corrected.
- **Mutation proof.** Each of these 13 defects was injected and failed a test:
  1. an audit job dropped from `require-success`;
  2. `require-success` removed;
  3. the compare job not scheduled;
  4. audits cancellable;
  5. a shared concurrency group;
  6. a daily audit;
  7. a write-scoped reporter;
  8. a reporter cache;
  9. a network `GOPROXY`;
  10. the reporter no longer following QA;
  11. the reporter checking out the PR head;
  12. shell interpolation in the reporter;
  13. a PR title trusted as a run-name.
- **Live API.** `cireport run` on QA audit run 35874102885 produced:
  - class `manual-audit`, job set `race+audit+qa-layers`;
  - elapsed 1939 s to the aggregate and 751 s to the race verdict;
  - wall 1939 s, busy 1870 s;
  - runner-minutes 99.4 over 19 jobs.

  `cireport trend` read 102 executions into 13 groups, with every failed and
  cancelled run listed. Artifact downloads from the authoring session were
  refused by blob storage (403, session egress policy). They were correctly
  reported as `unknown` with verdict `missing`, and no signature leaked into
  the output. Artifact parsing is proven through the fake API. The
  `workflow_run` path runs for the first time after merge.

### 17.10 Rollback

- **Reporting only.** Delete `.github/workflows/ci-perf-report.yml` (and
  optionally `cmd/cireport`, `.github/ci-perf-baseline.json` and
  `ci_perf_report_test.go`). No gate, check or release depends on them.
- **The weekly audit.** In `qa-gate.yml`:
  1. remove the `schedule:` block, the `run-name` and the audit concurrency
     split;
  2. restore the two audit `if:`s to
     `github.event_name == 'workflow_dispatch' && inputs.unsharded_audit`;
  3. drop `require-success`.

  Then revert the matching wall changes in `qa_gate_scheduling_test.go`,
  `qa_race_shards_test.go` and `ci_perf_report_test.go`.

  Do **not** remove only `require-success`: a scheduled audit would then pass
  with its audit jobs skipped.
- Fast's `run-name` can stay or go independently.

## 18. Stage 6B closeout — operational acceptance

Stage 6B merged as PR #1477 (`3febe59`). This closeout corrects two
measurement defects found in review of the merged code, verifies the
reporting on GitHub, and starts the observation period. It changes reporting
only. No required check, gate, release step, permission or race-engine
output changes.

### 18.1 Cohort identity

**Finding.** The trend grouped executions by workflow, class and job set
only. Runs on a different runner platform, shard count or Go toolchain could
therefore enter the same reviewed baseline.

**Change.** Each report derives a **cohort** from what was observed, and the
trend groups by `workflow|class|job set|cohort`:

| Component | Source | Value when not observed |
|---|---|---|
| `platform` | the executed jobs' runner labels + runner group (job metadata), separators percent-escaped so distinct label sets never share a string | `unknown` |
| `image` | the runner image **every measured job** reported in its own log (the "Runner Image" group the runner writes first, e.g. `ubuntu-24.04`) | `unknown` when any measured job was not observed; `mixed:…` when jobs ran on different images |
| `shards` | the root-shard jobs GitHub scheduled | `none` when no race engine ran |
| `toolchain` | Go release line + GOOS/GOARCH from the shards' `meta.json` | `unknown`; `n/a` when no race engine ran |

- **Why the image is keyed.** GitHub annotates every `ubuntu-latest` job on
  this repository: *"The ubuntu-latest label will migrate to Ubuntu 26
  beginning October 19, 2026."* A label is not a platform identity, and the
  job metadata exposes no image.
- **Why every measured job, not just the shards.** A rollout can move one
  job and not another. Elapsed time, runner-minutes and the lane's time come
  from jobs outside the root shards, so an image read only from the shards
  would pool a run whose lane ran on 26.04 under 24.04 (Codex review, PR
  #1478; the first version of this closeout read the image from the shards'
  `meta.json` and was reverted for exactly this). The collector reads the
  first 16 KB of each measured job's log with a byte-range request and
  parses only the `Image:` and `Version:` lines of the "Runner Image" group,
  as data, in a safe character set. It reads nothing else and executes
  nothing. Every hosted job prints the group, so runs without a race engine
  (docs-only, pass-through) get an observed image too.
- **What stays comparable.** Source commits, durations, Go patch releases
  and the weekly runner image build do not split a cohort. The exact Go and
  image versions (including the weekly image build, the value that tells two
  samples of one cohort apart) stay in each report and trend sample row,
  stated only when every shard (or job) reported the same one.
- **Complete evidence only.** The toolchain counts as observed only when the
  `meta.json` of **every** scheduled shard was read — matched shard for
  shard, not by count (documents for shards `{0,1,2,4}` do not cover
  scheduled `{0,1,2,3}`), and each document must name the shard whose
  artifact carried it; the image only when
  **every** measured job's log was. An unread one may have run elsewhere,
  and the others do not speak for it. Shards that disagree on the Go release
  line or GOOS/GOARCH make the toolchain `mixed:…`, like the image, and
  never verified (Codex review, PR #1478).
- **Unknown stays separate.** A component that was not observed reads
  `unknown` (never a guessed value), forms its own unverified cohort, and the
  baseline loader refuses a reviewed median unless the key parses as exactly
  `platform=…;image=…;shards=…;toolchain=…`, every field is non-empty and
  observed, and no field is `mixed:` (Codex review, PR #1478).
- **The image build is stated only when all jobs agree.** During a rollout
  jobs can share an image but not a build; the report then leaves the build
  unstated and says so, and the cohort (keyed on the image) is unaffected
  (Codex review, PR #1478).
- **Metadata-only PR reporting is unchanged.** PR runs are still measured
  from metadata in the trend. A selected natural run is enriched with the
  existing on-demand report (dispatch *CI Performance Report* with `run_id`),
  within the 7-day shard-artifact retention (§17.5). The workflow's
  `actions: read` already covers job logs; no permission changes.

### 18.2 Attempt queue

**Finding.** `runQueueSeconds` was `run_started_at − created_at`. On attempt
1 GitHub stamps both at enqueue, so it was always 0. On a re-run,
`created_at` is attempt 1's, so it measured the gap between attempts.
Observed on run 35034671115: the runs endpoint reports `created_at`
23:13:20, while `/attempts/2` reports 23:47:37 — 34 minutes that are not
queueing.

**Change.** The collector reads through the attempt endpoint, whose
`created_at` is that attempt's enqueue time, keeps the run's own `created_at`
as identity (what the trend compares), and reports
`attemptQueueSeconds` = attempt enqueue → the first start among this
attempt's own jobs — every job that has started, completed or still running
(a run reported in progress), excluding skipped jobs and jobs carried over
from an earlier attempt (Codex review, PR #1478). When the enqueue time was not observed (a re-run read
through the runs list) it is `null` with an `unknowns` entry, never zero.
Elapsed time and runner-minutes are unchanged. Report schemas move to `v2`;
the trend refuses `v1` reports and measures those runs from metadata.

### 18.3 Live verification on GitHub

| Check | Evidence | Result |
|---|---|---|
| First automatic report on main | *CI Performance Report* 35907140269 (`workflow_run`), triggered by *QA Gate* push 35905503217 on `3febe59` | Checked out main `3febe59` (trusted code). Collected in 14 s and published `ci-run-report-35905503217-1` (3,607 bytes, `report.json` + `summary.md`). The `-1` suffix is read from the report's own `run.attempt`, so the report names attempt 1. The trend job was skipped, as designed for a push. |
| It ran on a failed run | The QA run concluded `failure` | Reported, as designed: only cancelled runs are skipped. |
| Evidence it could read | The QA run published `qa-race-verdict` and `qa-race-shard-0…3`, plus `qa-race-build` (56 MB), which the allowlist never reads | Present and unexpired. |
| Report contents | — | **Not verified from the authoring session**: artifact storage (`*.blob.core.windows.net`) is refused by the session's egress policy, and GitHub exposes no API for step summaries. The collector now also prints one sanitized line to its job log (`cireport run: … evidence=… read=… tested=…`), so from the first run after this merges the report's evidence and tested SHA are checkable through the logs API. |
| Pre-merge `workflow_run` triggers | 35905794603, 35906657765 | `skipped`: pull-request runs, as designed. |
| Manual reporting path, known successful audit | Dispatch 35907858252 on main, `run_id` 35874102885 (same-SHA audit at `fef1fd0`) | Published `ci-run-report-35874102885-1` (3,959 bytes) **and `timing-refresh-candidate-35874102885-1` (81,945 bytes)**. The candidate is uploaded only when the collector downloaded and decoded the verdict (ok) and the comparison (passed) and the candidate's provenance names this run — so this is artifact verification, not the metadata fallback. The trend job on the same dispatch succeeded. |
| Audit scheduling | `qa-gate.yml` and `ci-perf-report.yml` are `active`; each has **0** scheduled runs | The first audit is due Sunday 2026-09-27 06:23 UTC and the backstop trend 09:43. Neither has fired yet; nothing here claims it has. |
| Separate concurrency | `qa-gate.yml` on main, lines 120–122 | Audit runs use `qa-audit-<ref>` with `cancel-in-progress: false`; ordinary runs keep `qa-gate-<ref>`. Failure semantics (a skipped, failed, cancelled or absent audit job refuses) are pinned by the walls that drive the real `needs-verdict` shell. |
| `audit.introduced` | `2026-09-23`, the merge date | Left unchanged. The trend reads `pending-first`: the only past due slot, 2026-09-20, predates it. |
| Release safeguards | CI 35905503220 on `3febe59` | Main QA failed, so `Auto-Tag Release` and `Promote moving channels (main)` both refused at their evidence step. Nothing was tagged or promoted. |

The main QA failure is `TestUpgradeApply_RejectsInvalidRef` in
`cmd/culvert-maint` (a separate module untouched since #1300): `connection
refused` on the agent socket in the shuffled double run. The seven previous
main QA runs were green. It is outside this plan, it was not re-run, and it
is left to the separate flaky-test investigation.

### 18.3.1 Schema v2 on natural runs (2026-09-24)

Collector revision for every report below: `ci-perf-report.yml` checks out
the default branch, main `9450d33` (#1478). Each report prints one
`cireport run:` line to its job log, which is how its contents were read
(artifact storage is still refused by the authoring session's egress).

| Check | Evidence | Result |
|---|---|---|
| First automatic v2 report | *CI Performance Report* 35990426653, job 107602944435, for *QA Gate* push 35989051459 on `9450d33` (QA succeeded) | Attempt 1 **failed closed**: `GET …/actions/runs/35989051459: HTTP 403` at 11:00 UTC. No report was published and nothing claimed success. **Cause suspected, not established:** it came minutes after the enrichment burst below, but the collector logs only the status code. The response body and `x-ratelimit-*` headers were not recorded, so the log cannot prove a rate limit. Attempt 2 (re-run of the failed job, 12:06 UTC, job 107624053905) **succeeded**: `attempt=1 event=push tested=9450d33 class=main-qa evidence=artifacts` (same six documents), `image-logs=17/17 verdict=ok verified=true`, same cohort as the PR samples. It published `ci-run-report-35989051459-1` (4,021 bytes). Attempt 1 remains in the run's history. |
| On-demand v2 reports, Fast PR runs | 28 dispatches with `run_id`, e.g. 35990137756 / job 107602002719 for Fast run 35937792762 | All 28 report jobs succeeded. Every line reads `attempt=1 evidence=artifacts image-logs=18/18 verified=true` and names six documents (`qa-race-shard-0…3/meta.json`, `qa-race-verdict/{results,verdict}.json`). Example: `head=c96f0b60 tested=3a99c2be` — the tested SHA is the merge commit, not the PR head, and the report keeps both. |
| Missing evidence stays unknown | The same collector run locally against Fast run 35937792762 without artifact access | `evidence=metadata-only image-logs=0/18`, image and toolchain `unknown`, `verified=false`. It lands in its own cohort and is never pooled. |
| Targeted dispatch after #1486 | *CI Performance Report* 36017569814 on main `75dbb8b`, `run_id` 35989051459 (a run already reported, so nothing new was enriched) | `Report · one run` succeeded and published `ci-run-report-35989051459-1` (4,053 bytes); `Report · trend + audit freshness` was **skipped**. |
| Empty dispatch after #1486 | *CI Performance Report* 36018809544 on main `75dbb8b`, empty `run_id` | `Report · one run` was **skipped** and the trend **ran and succeeded** (2 min 50 s) despite it, publishing `ci-trend-report-36018809544` (6,653 bytes). This is the one deliberate trend over the verified samples. Its verdict is in the artifact and step summary, which the authoring session's egress cannot read; the trend prints no summary line to its log. |
| Trend on those dispatches | The 28 trend jobs of the same dispatches | **All failed** on `HTTP 403` (`list pr-fast-gate.yml push runs`). A dispatch with `run_id` also runs the full trend (the trend job's `if:` accepts any `workflow_dispatch`), so 28 dispatches were 28 trends reading the same history. |

**Finding — enrichment was not bounded.** Enriching N runs cost N full
trends against the shared budget of about 1,000 API requests per hour, and
the likely casualty was an unrelated automatic report. **Fixed:** a dispatch
with a `run_id` now reports that run and skips the trend; an empty dispatch
is the trend. The weekly schedule, the scheduled-audit trigger, `needs:
run-report`, `always()`, the default-branch checkout and the read-only token
are unchanged. `ci_perf_report_dispatch_test.go` evaluates both jobs' real
`if:` conditions, including GitHub's rule that an `if:` without a status
function skips when a `needs` job was skipped or failed. The matrix covers:

- a targeted dispatch;
- an empty dispatch with run-report skipped;
- a scheduled-audit completion whose report failed;
- a cancelled scheduled audit;
- main push completions: success, failure and cancelled;
- pull-request runs.

It rejects the pre-fix condition and the fixed condition without `always()`.

**Enrichment rule until the fix is live on main:** no bulk enrichment.
After it, enrich in small sequential batches (at most five dispatches, each
waiting for the previous one), then dispatch once with an empty `run_id` for
the trend. The 28 reports above are reused and not re-collected.

**Follow-up, not in this change:** have the collector log the status,
`x-ratelimit-remaining`/`-reset` and a bounded API message on failure, so
a 403 can be attributed from its own evidence.

### 18.4 Observation period

Baselines stay `provisional` until a **verified** cohort has 10–20
comparable natural executions. No suite is re-run to produce samples.

Samples available now (trend over 102 executions, newest 25 per workflow and
event; counted = completed, first attempt, success, consistent evidence):

| Workflow | Class | Job set | Executions | Counted | Elapsed to aggregate, median / p90 |
|---|---|---|---|---|---|
| Fast | `pr-code` | `race+frontend+mcp` | 10 | 8 | 754 / 927 s |
| Fast | `pr-code` | `race` | 9 | 6 | 856 / 869 s |
| QA | `main-qa` | `race+qa-layers` | 4 | 3 | 877 / 922 s |
| QA | `manual-audit` | `race+audit+qa-layers` | 9 | 2 | 1,614 / 1,939 s |
| QA | `pr-pass-through` | `minimal` | 25 | 20 | 12 / 14 s |

The rest are pre-5C engine runs (`race-unsharded`), pre-5B QA runs
(`qa-layers` only), fault injections and qualification dispatches, which are
listed and never pooled with the current engine.

**Verified cohorts, 2026-09-24: 1.** Cohort
`platform=ubuntu-latest@GitHub Actions; image=ubuntu-24.04; shards=4;
toolchain=go1.26 linux/amd64`. It holds 28 enriched Fast PR runs
(2026-09-23 12:19 to 2026-09-24 00:18 UTC, 10 branches, all first attempts)
and the first main QA run after #1478 (§18.3.1). Durations are job
metadata; runner-minutes sum every job in the run. Statistics cover
successful executions only.

| Workflow · class · job set | Successful | Failed | Cancelled | Elapsed median / p90 | Race path median / p90 | Runner-min median | Queue median / p90 |
|---|---|---|---|---|---|---|---|
| Fast · `pr-code` · `race` | 16 | 4 (3 with `verdict=failed`, 1 in another job) | 14 | 856 / 951 s | 815 / 908 s | 62.3 | 4 / 99 s |
| Fast · `pr-code` · `race+frontend+mcp` | 8 | 0 | 0 | 754 / 856 s | 712 / 810 s | 67.3 | 4 / 77 s |
| QA · `main-qa` | 1 | 0 | 0 | one sample, not a statistic | — | — | — |

- `race` and `race+frontend+mcp` stay separate groups and are never pooled.
- Cancelled executions are counted from run metadata only; the collector
  does not report them, so they are not verified samples. Another 2
  cancelled code-PR runs in the window stopped before their job set was
  known and belong to neither group.
- Every group stays **provisional**. `race` reaches 10 successes, but they
  all come from one 12-hour window. "Counted" also requires no
  contradictory evidence, which only the trend checks, and no trend has run
  over these samples yet.
- The 101 older-engine and docs-only runs in the same window are
  metadata-only and stay out of every verified cohort.
- PR artifacts expire after 7 days, the first on 2026-09-30. Main QA
  reports are produced automatically.

**Missing evidence:**
- main QA samples beyond the first; they accrue with each main push;
- the first scheduled audit and backstop (due 2026-09-27, **pending** until
  they actually execute);
- the verdict of the one deliberate trend over the verified samples
  (36018809544, §18.3.1): it ran and succeeded, but its artifact has not
  been read from the authoring session.

### 18.5 Observed bottlenecks and the next optimization

Critical path of the counted current-engine runs (job metadata, medians):

| Run kind | Build | Root shards (4) | Non-root lane | Verdict | Aggregate done |
|---|---|---|---|---|---|
| Fast `pr-code`, `race` (6) | 138 s, done at 150 s | 449 s, done at 605 s | **758 s, done at 770 s** | 42 s | 855 s |
| Fast `pr-code`, `race+frontend+mcp` (8) | 141 s | 456 s, done at 611 s | 590 s, done at 605 s | 37 s | 720 s |
| QA `main-qa` (3) | 122 s | 469 s, done at 590 s | 753 s, done at 756 s | 41 s, done at 800 s | 874 s; **Determinism 859 s** |

- **The non-root lane is the Fast gate's critical path.** Across the 14
  counted code-PR runs, the lane finished after the root shards in 10. Those
  runs took a median **854 s** to the aggregate, against **702 s** when the
  shards finished last. The lane added a median 154 s (max 191 s). Its
  duration varies from 476 to 763 s between runs of similar code, while the
  shards stay at 433–499 s.
- **One package dominates the lane.** In audit run 35874102885,
  `internal/mcp/execution` took **436 s of the lane's 610 s**; the other 110
  packages run beside it. §14.8 recorded this split as unmeasured and
  optional; it is now measured.
- **Queueing is not a bottleneck.** The median job queue is 3 s.
- **On main QA the determinism job is last** (≈860 s), after the race
  verdict (≈800 s).

**Next optimization — a hypothesis, re-assessed 2026-09-24.** The original
proposal was to take `internal/mcp/execution` off the non-root lane's
critical path by giving it its own lane job or sharding its tests. The 28
verified runs (§18.4) confirm the lane is the Fast race path's bound, but
not the size of the saving:

- The lane bounds 23 of 24 successful runs: median 752 s against 454 s for
  the slowest root shard in `race` runs.
- In three inspected lane logs, `internal/mcp/execution` was the last
  package to finish (312, 407 and 528 s). It started 160–235 s into the
  lane and ran alone for the final 227–393 s. Its neighbours in
  `internal/mcp` slowed in step, so part of the variance is runner speed or
  contention, not the package alone.
- `go test` already runs packages concurrently. Moving the same package to
  another job removes its contention with the rest of the lane but not its
  own run time; the ≈150 s estimate from §18.5 is unproven.
- **A faster Fast gate does not by itself make PRs green sooner.** Deep
  finished after Fast in 25 of 28 PR runs (median 928 s against 853 s), and
  its determinism job is Deep's longest (median 897 s, p90 913 s, 27
  runs). Main QA ends
  on determinism too (≈860 s). Until determinism shrinks, a lane saving
  moves runner-minutes and Fast's own check, not time to both-green.

**The end-to-end critical path.** A code PR is mergeable when both
required gates are green, so its completion time is the later of Fast and
Deep:

| Path | Median | Bound by |
|---|---|---|
| Fast · `race` race path | 815 s | the non-root lane (median 752 s) |
| Deep | 928 s | determinism (median 897 s) |
| Main QA | ≈870–920 s | determinism (≈860 s), then the lane (≈750 s) |

Any experiment must therefore report three results separately and never
substitute one for another:

1. the **Fast-only** change (lane end and Fast elapsed);
2. the change in **PR completion time**, the later of Fast and Deep;
3. the **runner-minute** cost.

A Fast-only gain with PR completion unchanged is a runner-time result, not
a latency result.

**A bounded comparison comes before any implementation, outside the change
that records this evidence.** Pair same-SHA runs of the arms in one time
window, without re-running failed work:

| Arm | Change |
|---|---|
| A | Current lane (control) |
| B | `internal/mcp/execution` in its own job |
| C | Same lane, with `internal/mcp/execution` started first |

Arm C needs proof from the lane log that the package actually started
first. Package order and `-p` do not establish it, because `go test`
decides when packages start.

A handful of pairs can show whether the median moves. It cannot show that
p90 does not regress; that claim waits for the provisional baselines to
mature. A determinism comparison of the same shape is the candidate that
can move PR completion time. Neither is implemented here; the lane
comparison has since run (§18.5.1).

#### 18.5.1 Lane experiment result (2026-09-25): arm C adopted, B rejected

**Setup.** All three arms ran on one experiment branch that was never
merged, `claude/culvert-ci-stage-1-z2xzzo-lane-exp`: `30ccddcc` →
`9fd7fb31` → **`0442f390`**, based on main `87acf31`. The branch added a
`lane_layout` dispatch input and the lane code for each arm; the
application and test source was identical across arms. Every counted trial
ran at `0442f390` on the pinned toolchain (go1.26.8) and on the same
`ubuntu-latest` runner class. Every job restored main's setup-go cache by
exact key, and the branch saved no cache. The budget was fixed at 9 counted
trials, 3 per arm, in the rotating order A B C / B C A / C A B. Each trial
was one Fast + Deep dispatch pair, one pair at a time, and nothing was
re-run. Deep is the same workflow in every arm; only Fast's lane layout
varies. Trial 0 (A at `9fd7fb31`) failed lint on the experiment's own code
(cyclop 16), which is unrelated to timing. It is kept below and excluded
from the medians, and the budget restarted at `0442f390`.

| Arm | Lane layout |
|---|---|
| A | current lane (control) |
| B | `internal/mcp/execution` in its own job (`-only`), the rest in the lane (`-exclude`); the verdict judges the union as one lane |
| C | same lane, `internal/mcp/execution` passed to `go test` first (`-first`) |

**Start-order proof for C.** Argument order proves nothing about start
order, so the lane recorded the first test output of every package as
check-run annotations. In C, `internal/mcp/execution` produced the lane's
first test output at 18.3, 28.4 and 18.5 s. In A it started at 201.8–203.0
s and ran alone for its last ~400 s. `go test -json` emits package "start"
events in argument order by construction (`runTestActor`), so only a test's
own output shows when its binary ran.

Per trial (s from run creation; runner-s = the sum of job durations):

| # | Arm | Fast | Deep | Both done | Lane end | Root shards end | Fast runner-s | Total runner-s | Fast / Deep run |
|---|---|---|---|---|---|---|---|---|---|
| 0 | A (invalid: lint) | 818 ✗ | 902 | 903 | 756 | 593 | 3942 | 5233 | [36124817301](https://github.com/KidCarmi/Culvert/actions/runs/36124817301) / [36124819629](https://github.com/KidCarmi/Culvert/actions/runs/36124819629) |
| 1 | A | 882 | 902 | 904 | 803 | 619 | 4126 | 5399 | [36126623223](https://github.com/KidCarmi/Culvert/actions/runs/36126623223) / [36126626357](https://github.com/KidCarmi/Culvert/actions/runs/36126626357) |
| 2 | B | 637 | 902 | 904 | 519 | 557 | 4073 | 5321 | [36128063488](https://github.com/KidCarmi/Culvert/actions/runs/36128063488) / [36128066104](https://github.com/KidCarmi/Culvert/actions/runs/36128066104) |
| 3 | C | 655 | 913 | 915 | 404 | 578 | 3681 | 4896 | [36129507269](https://github.com/KidCarmi/Culvert/actions/runs/36129507269) / [36129510096](https://github.com/KidCarmi/Culvert/actions/runs/36129510096) |
| 4 | B | 640 | 820 | 821 | 530 | 552 | 3975 | 5131 | [36130960090](https://github.com/KidCarmi/Culvert/actions/runs/36130960090) / [36130962582](https://github.com/KidCarmi/Culvert/actions/runs/36130962582) |
| 5 | C | 749 | 896 | 898 | 679 | 569 | 3852 | 5080 | [36132258464](https://github.com/KidCarmi/Culvert/actions/runs/36132258464) / [36132262223](https://github.com/KidCarmi/Culvert/actions/runs/36132262223) |
| 6 | A | 835 | 913 | 914 | 757 | 563 | 4076 | 5314 | [36133733069](https://github.com/KidCarmi/Culvert/actions/runs/36133733069) / [36133735768](https://github.com/KidCarmi/Culvert/actions/runs/36133735768) |
| 7 | C | 844 | 1037 | 1039 | 418 | **753** | 3776 | 5148 | [36135225156](https://github.com/KidCarmi/Culvert/actions/runs/36135225156) / [36135228189](https://github.com/KidCarmi/Culvert/actions/runs/36135228189) |
| 8 | A | 867 | 846 | 867 | 769 | 586 | 3971 | 5187 | [36136969321](https://github.com/KidCarmi/Culvert/actions/runs/36136969321) / [36136972239](https://github.com/KidCarmi/Culvert/actions/runs/36136972239) |
| 9 | B | 673 | 915 | 917 | 537 | 586 | 4002 | 5286 | [36138475229](https://github.com/KidCarmi/Culvert/actions/runs/36138475229) / [36138478826](https://github.com/KidCarmi/Culvert/actions/runs/36138478826) |

For B, "lane end" is the later of the lane and the `execution` job. In
trial 7 root shard 1 took 601 s (usually ~400–450 s), so the shards, not
the lane, bounded that Fast run.

Medians over the counted trials (n = 3 per arm; ranges in brackets):

| | A (control) | B (own job) | C (execution first) |
|---|---|---|---|
| **1. Lane end** | 769 [757–803] | 530 [519–537] | 418 [404–679] |
| **1. Fast elapsed** | 867 [835–882] | **640** [637–673] | 749 [655–844] |
| **2. Both Fast and Deep done** | 904 [867–914] | 904 [821–917] | 915 [898–1039] |
| **3. Fast runner-s** | 4076 [3971–4126] | 4002 [3975–4073] | **3776** [3681–3852] |
| **3. Fast + Deep runner-s** | 5314 [5187–5399] | 5286 [5131–5321] | **5080** [4896–5148] |
| Fast jobs | 22 | 23 | 22 |
| Fast setup-step s (sum over jobs) | 253 [248–259] | 268 [258–271] | 267 [253–274] |
| Fast queue s (sum over jobs; median job 3 s) | 98 [63–127] | 62 [62–68] | 71 [59–160] |

`internal/mcp/execution` itself took 520–522 s in A, where it runs alone
at the end; 457–473 s in its own job (B); and 343, 618 and 359 s in C,
where it runs beside everything else from the start.

**What the numbers say.**

* **PR completion does not move, in any arm.** Deep finished after Fast in
  8 of 9 trials, and "both done" is 904 / 904 / 915 s. Every Fast saving
  below is a Fast-check and runner-time result, not a latency result. The
  bound is still Deep's determinism job (§18.5).
* **B** shortens Fast the most (−227 s median) and most consistently, but
  adds a job. Its runner time is roughly unchanged (−74 s Fast, −28 s
  total), because the extra job pays its own setup and checkout. It also
  needs a multi-part lane verdict, which is more code on the path that
  proves completeness. It buys a faster Fast check and nothing else.
* **C** keeps the job graph, inventory and verdict unchanged, and changes
  only which package `go test` starts first. Against A:
  * The lane ended earlier in 3 of 3 trials: the worst C, 679 s, beat the
    best A, 757 s.
  * Fast runner time was lower in 3 of 3: −300 s median, about 5
    runner-minutes (7 %) per Fast run; −234 s including Deep.
  * Fast elapsed fell to a median 749 s (−118 s). The gain varies: once
    the lane shrinks, the root shards are the next bound (trial 7).

**Decision: adopt C, reject B.** C is kept for its runner time: in every
trial it cost less runner time without adding a job or verdict code. The
Fast latency gain comes with it but varies. It is not a PR-latency change
and is not reported as one. B's larger Fast gain does not justify a new
job and a split verdict while Deep bounds PR completion.

**What C changes.** `rootshard run-lane` takes `-first <pkg>[,<pkg>…]`
(lane only; the universe refuses it). The named packages lead the
`go test` argument list and the rest keep `go list` order. A name that is
not a lane package, or appears twice, fails the job rather than silently
reordering nothing, so a rename of `internal/mcp/execution` breaks the
lane loudly. The lane logs one line, `run-lane: first test output from
<pkg> at <s>`, so start order stays checkable from the job log. The shared
`qa-race-shards.yml` lane step passes
`-first github.com/KidCarmi/Culvert/internal/mcp/execution`, so the Fast
gate and QA both get it. QA was not measured separately; main QA ends on
determinism anyway.

**Equivalence.** In all 9 counted trials the standalone verdict passed its
completeness checks (package set, test inventory, block universe), coverage
floors passed, and the aggregate approved. The coverage percentages
themselves are artifact data this environment could not read. The
reordered lane is judged by the same verdict, which compares the lane's
package set as a set. Locally, `TestPilot_EndToEnd`'s
`lane package handed first` case runs a `-first` lane and requires the
same merged coverage, package count and completeness as the plain lane.
It also refuses an unknown package, a duplicate, and `-first` on the
universe. `TestOrderFirst` pins the ordering and the refusals. Both
mutations (no reordering; no name validation) fail these tests. Race
detection, the failure path (`go test`'s exit code into the lane's
`meta.json` and exit status) and the weekly audit are untouched.

**Not claimed.** Nothing about p90 or stability: three samples per arm
cannot show it, and the §18.4 baselines stay provisional. The PR's own
runs and the first natural runs after merge are the next samples.

**Rollback.** Remove the `-first …` argument from the lane step in
`.github/workflows/qa-race-shards.yml`. The flag is inert when unused, so
nothing else needs to change.

The experiment branch is deleted after this lands; its SHAs, run IDs and
measurements are this section.

### 18.6 Validation

- `cmd/cireport` tests:
  - **Separation:** another runner label, a self-hosted group, another shard
    count, another Go release line, another GOARCH, another runner image
    under the same label.
  - **Unverified, never reviewed:** a non-shard job (the lane) on another
    image, one measured job's log not read, one shard's metadata not read,
    four documents for four shards that are not the scheduled four, a
    shard's `meta.json` naming another shard, nothing read, platform not
    observed.
  - **Verified without an engine:** a real docs-only run whose jobs were
    all observed (toolchain `n/a`).
  - **Log parsing:** the real log head of job 107340167293 parses to
    `ubuntu-24.04` / `20260907.300.1`; the provisioner's `Version:` line
    before the group is ignored; an unclosed group, a missing group and a
    hostile value are refused. Through the fake API the collector follows
    the storage redirect, cuts a 1 MB log that ignores the byte range, and
    reads a missing log as unknown with a note.
  - **Still grouped:** another commit, slower jobs, a Go patch release and
    next week's image build.
  - **Trend and baseline:** the trend keeps verified and unknown cohorts
    apart; the baseline refuses an unverified, mixed, incomplete,
    reordered or empty-field reviewed key, and the old key shape.
  - **Re-run queue:** the real 34-minute re-run reads 33 s through the
    attempt endpoint, unknown through the runs list, with elapsed (222 s)
    and runner-minutes (3.1) unchanged. The collector reads the attempt
    endpoint and still matches the runs list's identity.
  - **Evidence source:** the report says `artifacts` or `metadata-only` and
    names every document decoded. The log line cannot carry a workflow
    command (tested with an injection payload).
- `cmd/rootshard` is unchanged from main.
- **Mutation proof.** Each of these was injected and failed a test:
  1. the cohort dropped from the group key;
  2. the full Go version keyed;
  3. a re-run falling back to attempt 1's `created_at`;
  4. a reviewed unknown cohort accepted;
  5. the collector ignoring the attempt endpoint;
  6. the attempt's `created_at` replacing identity;
  7. the runner group ignored;
  8. the image dropped from the key;
  9. jobs on different images not detected;
  10. a cohort verified from a subset of the shards' metadata;
  11. an image accepted from a subset of the measured jobs;
  12. a reviewed `mixed:` cohort accepted;
  13. cohort field names and emptiness unchecked;
  14. one job's image build presented as the run's;
  15. the attempt queue read only from completed jobs;
  16. a skipped job's stamp counted as a start;
  17. shards on different toolchain lines verified, or accepted by a
      reviewed baseline;
  18. the image read from the root shards only;
  19. the parser matching the provisioner group;
  20. an unsafe image value accepted;
  21. shard metadata matched to the scheduled shards by count, not index;
  22. a `meta.json` accepted for a shard it does not name;
  23. one shard's exact Go version presented as the run's when shards
      differ by patch release;
  24. runner labels joined without escaping their separators (including
      the trend's `|`);
  25. the observed image build dropped from the trend sample row;
  26. a toolchain value carrying a key separator accepted as observed;
  27. the run's exact toolchain stated from a partial shard-metadata read.
- `golangci-lint` reports 0 issues; the root CI walls pass.

### 18.7 Rollback

Revert the closeout commits. The trend returns to `workflow|class|job set`
groups and the old queue field, and job logs are no longer read.
No gate, check, release step or permission depends on any of it. A `v2`
report left in retention is refused by a reverted `v1` trend, which then
measures that run from metadata.

## 19. Conformance fixture reuse (first determinism slice)

The determinism job runs the whole module unsharded, shuffled, twice in one
package process (`go test -count=2 -shuffle=on ./...`). It is the longest job
of the Deep PR gate and of main QA (§18.5), and the root package dominates it.

**Evidence (Deep run 35999698583).** The determinism job took 14 min 51 s, of
which the shuffled double run took 13 min 49 s. The root package took
750.2 s; `internal/mcp/execution` 98.7 s.

**What cost the time.** `assertResponseConforms`,
`assertResponseConformsAdmin` and `mutatingResponseCase` each called
`loadContract` for every subtest. `loadContract` calls
`apicontract.LoadSpec`, which loads, parses and validates the entire OpenAPI
document every time. Measured before any edit (4-core box, Go 1.26.6, one
prebuilt test binary per side, fixed shuffle seeds):

| Measure | Value |
|---|---|
| One `LoadSpec` | ≈183 ms (5×20 iterations, 174–190 ms) |
| `loadContract` calls, root package, one pass | 129, of which 99 from per-subtest helpers |
| Share of the `TestConformance_` family's CPU in `LoadSpec` | 72 % (CPU profile). Handlers and response/request validation do not show up among the top entries. |

**Change (test helpers only).**

- Each top-level test loads the spec once and passes it explicitly to its
  subtests. `-count=2` runs each top-level test twice, so every invocation
  still gets a freshly loaded fixture.
- There is no global cache, no `sync.Once` and no `t.Parallel`, and no
  production code changes.
- The response check moved into `checkResponseConforms`, which returns the
  violation instead of failing the test. The helpers call it and fail as
  before.
- Tests that load or modify their own specification are untouched: the
  request-conformance tests, the drift and live gates, and `internal/apicontract`.

**Sharing is safe, and pinned.**

- `kin-openapi`'s `VisitJSON` only fills a package-level regex cache (a
  `sync.Map` keyed by pattern); the schema setters that assign fields are
  builders, not on the validation path.
- `apicontract_shared_spec_test.go` validates every documented JSON response
  status and request body against seven good and bad bodies (8,813
  validations). It then requires the loaded document to marshal
  byte-identically.
- The same file interleaves conforming and malformed responses on one shared
  spec, for both roles. The malformed cases are a wrong status, a wrong
  content type, a wrong field type, a missing required field, an
  undocumented field and a non-JSON body.
- Three injected defects each fail those tests: schema validation off,
  content-type check off, and a spec mutated during validation.
- Every test and subtest name of the root package is unchanged; the full
  `-v` result lists differ only by the two new tests.

**Measured result** (same machine, toolchain and binaries; runs
interleaved base/candidate).

| Level | Baseline | Candidate | Change |
|---|---|---|---|
| Fixture: `loadContract` calls per `-count=2` run of the contract tests | 258 | 92 | −166 (≈30 s of loading at 183 ms) |
| Family: `TestConformance_`, `-count=2`, 5 recorded seeds (101…505), median wall | 41.75 s | 14.31 s | −27.4 s (−66 %) |
| Suite: root package, `-count=2 -shuffle=20260421`, one run each (test-binary time) | 906.2 s (917.3 s in an earlier run) | 889.5 s | ≈−17 s; two baseline runs differ by 11 s, so this single sample does not separate the saving from noise |
| Gate: Deep determinism job on CI (job / shuffled double-run step / root package inside it) | 891 s / 829 s / 750.2 s (35999698583) | 884 s / 820 s / 744.6 s (36035947389, #1487) | −7 s / −9 s / −5.6 s; one sample each, within runner variation |

**Reading the result.** The saving is real and large where it lives: 166
fewer contract loads and −66 % on the conformance family. It is small at
the package and gate level. The root package's double run gained ≈17 s
locally and 5.6 s on CI, one sample each, both within run-to-run variation
(≈11 s between two local baseline runs). So this change removes a named,
repeated cost, but it is **not** a measurable determinism-gate speedup. It
does not move PR completion time or p90, and Deep determinism stays the
PR's longest job (§18.5).

The gap between the family (−27 s) and the package (−6 to −17 s) is
unexplained. Profile the whole root package before the next determinism
slice rather than assume the next family behaves like this one.

**Validation.**

- Targeted race run of the contract tests, `-count=2 -shuffle=303`: passed.
- Complete unsharded shuffled double run, `go test -count=2
  -shuffle=20260421 ./...` with `TEST_SEED=20260421` (the CI seed): **passed**, all
  110 packages, 1,000 s wall, the root package 941.6 s.
- `-count=2` stays in one package process; nothing is split or sharded, so
  state-leak detection across repetitions is unchanged.

**Unrelated test race found, not fixed here.** The root-package-only
candidate run failed once, in `TestChaos64_StaleServesDoNotStackRefreshes`:
`used 1 resolver calls, want 2`. The failure is in the test, not in this
change:

- The test reads the resolver call counter right after its 100 stale serves
  return. It never waits for the asynchronous refresh they started
  (`refreshAsync`) to reach the resolver.
- The log shows the refresh did call the resolver afterwards: its
  `i/o timeout` line comes just before the failure.
- Alone, the test passes 10/10 on both sides, and it passed in the full
  run with the same seed and order.
- The fix is to wait for the second call with the existing
  `waitForResolverCalls` helper. It is recorded for the flaky-test
  investigation and deliberately not bundled here.

The first attempt at these runs also failed 16 support-bundle tests with
`insufficient disk headroom`: the session's disk was full. Those runs were
discarded and repeated after freeing space.

**Side note.** `TestCredWall_LedgerStatesTheRealScanCount` counts source
files on disk, so every new test file changes the MCP ledger's
`SCANNED (N files)` claim. That is its design. This change moves it to
2,605.

### 19.1 Whole-package profile, and the HA resume wait (second determinism slice)

§19 ended by asking for a profile of the whole root package before the
next determinism slice. This is that profile, and the change it justified.

**How it was measured.**
- The configuration is the determinism job's own: no `-race`, no coverage,
  `-count=2`, shuffled, `TEST_SEED=20260421`.
- One prebuilt root test binary (Go 1.26.8, 4-core box) ran the complete
  root package, with test binaries, profiles and logs outside the checkout.
- Three sources were combined:
  * the `test2json` timeline, per top-level test instance, with time shared
    evenly when tests overlap so nothing is counted twice (no subtest times
    are summed);
  * a `-test.cpuprofile`;
  * a sampler reading the process's CPU, child-process CPU, machine-wide CPU
    and I/O every 0.25 s.
- Wall time with little CPU behind it is waiting.

**Baseline profile** (main `fb0e92c`, shuffle seed 1001): 936 s wall and
516 s process CPU; the process was idle for 461 s of wall time.

| Family (both repetitions) | Wall | CPU | What it is doing |
|---|---|---|---|
| `TestChaos55` (HA fencing-lease recovery, 20 tests) | **234 s** | 2.3 s | waiting: ~6 s per resume against a simulated-down etcd |
| `TestChaos58` (LDAP stalls) | 26 s | 1.1 s | waiting on bounds the tests assert |
| `TestChaos56` (shutdown bounds) | 25 s | 2.3 s | waiting on bounds the tests assert |
| `TestLiveProd`, `TestHTTPSE2E`, `TestCoordinatorRehearsal`, … | 10–22 s each | ≈ wall | CPU-bound; see the PBKDF2 finding below |

The CPU side, separately: **PBKDF2 is 291 s of the 508 s of CPU samples
(57 %)**. 221 s of that is `spool.New` → `openCryptor` → `secret.Seal` →
`ca.EncryptBundle`: the MCP event spool seals a fresh data key with
600,000-iteration PBKDF2 every time a test builds one (`liveTestEvents`
117 s, `buildMCPTelemetry` 88 s). bcrypt is another 51 s.

**Why the HA wait, not PBKDF2.**
- The HA wait is one mechanism, entirely setup, removable inside tests
  without touching what they assert.
- `acquireLeaseForResume` retries an unreachable backend every 2 s until
  `haResumeUnreachableWait` (5 s) passes, so each resume blocks 6.0 s.
  `TestChaos55_StopIsPromptDuringRecoveryBackoff` resumes 8 times per
  repetition, 48.4 s each. Seven other tests resume once per repetition, and
  none of them asserts anything about the resume's duration or attempt
  count. That is ≈180 s of setup.
- PBKDF2 cost is per spool. Removing it means sharing spools across tests
  (loses isolation) or changing how production seals the key (a security
  change). It is the next candidate, not this change.

**Change.**
- `HAState` gains two unexported per-instance fields,
  `testResumeUnreachableWait` and `testResumeRetryBackoff`.
  `acquireLeaseForResume` reads its budget through
  `resumeUnreachableTiming()`, which returns the production constants when
  they are zero. Nothing global changes, and production never sets them.
- `shortResumeBudget(h)` sets 50 ms / 10 ms for the eight tests whose
  subject comes after the resume hands off: the recovery loop, its metrics,
  the fence decisions and `Stop`. Their resume takes the same path —
  failed acquires, then the read-only leader role with recovery armed —
  and stops retrying sooner.
- The two tests that pin the budget itself keep the production values:
  `ResumeAbsorbsAShortBackendOutage` (a 3 s outage must be absorbed) and
  `ResumeDoesNotBlockBootOnALongOutage` (the resume must return within
  budget + one retry + slack).
- The ghost-lease tests use a different budget and are untouched.

**Correctness.**
- **The inventory is unchanged** except for the new wall: 6,544 → 6,545
  tests (`-test.list`); every other name is identical.
- **The new wall**, `TestChaos55_ResumeBudgetTestsKeepProductionTiming`:
  * an `HAState` nobody shortened resumes with 5 s / 2 s;
  * neither budget test references the override (AST walk);
  * no non-test file assigns it.
- **Mutations, each run against the affected tests:**

| Mutation | Baseline | Candidate |
|---|---|---|
| Resume never arms recovery | 7 tests fail | the same 7 fail |
| Resume gives up on the first transport error (the pre-CHAOS-55 shape) | — | `ResumeAbsorbsAShortBackendOutage` fails (production timing, so unchanged) |
| Production code sets the override | — | the wall fails |
| A budget test uses `shortResumeBudget` | — | the wall fails |
| Recovery backoff ignores `Stop` | **not caught** | **not caught** |

  The last row is pre-existing and identical on both sides: the first
  recovery backoff is ≈1 s, inside `StopIsPrompt…`'s 2 s bound. It is
  recorded here, not fixed in this change.
- `go test -count=2 -shuffle=20260925 -timeout=20m ./...` with
  `TEST_SEED=20260421` on the candidate: **passed**, all 110 packages, 780 s wall, the root package 775.2 s (alongside the other packages, as in CI).
- golangci-lint (`--new-from-rev`) reports 0 issues.

**Local result.** Unprofiled root double runs, run as interleaved pairs
(base/cand, cand/base, base/cand), with the same prebuilt binaries, box and
environment. Each pair shares a shuffle seed; `TEST_SEED` is 20260421 in
every run and is not Go's shuffle seed. All 6 runs passed.

| Pair (shuffle seed) | Baseline | Candidate | Δ |
|---|---|---|---|
| 1 (1101) | 917.4 s | 735.7 s | −181.7 s |
| 2 (1202) | 903.2 s | 737.5 s | −165.7 s |
| 3 (1303) | 910.9 s | 722.2 s | −188.7 s |
| **Median** | **910.9 s** | **735.7 s** | **−175 s (−19 %)** |

| Level | Baseline | Candidate |
|---|---|---|
| Family: `TestChaos55`, both repetitions (per run) | 233.3–233.9 s | 55.2–56.1 s |
| Everything else in the root package (per run) | 669–684 s | 666–682 s |

- **The saving is the family's saving.** The family falls by ≈178 s, the
  rest of the package does not move, and the package falls by the same
  amount.
- The spread within each side is ≈15 s. The difference is ≈12 times
  larger, so it is not runner noise. This is the attribution §19 could not
  make for its own change.

**CI result (PR #1501, head `eeeba4c`, one sample).**

| Measure | This PR | Reference |
|---|---|---|
| Deep determinism job ([36163090082](https://github.com/KidCarmi/Culvert/actions/runs/36163090082)) | 734 s | median ≈880 s; 794–1,008 s over 10 identical-source dispatches (§18.5.1) |
| Shuffled double-run step | 691 s | 752–965 s over the same 10 |
| Root package inside it | 611.6 s | 750.2 s and 744.6 s (§19) |
| Deep runner-seconds | 888 | 1,156–1,372 in the §18.5.1 trials |
| Time until both PR gates finish | not comparable | see below |

- **Gate completion time is not comparable on this sample.** Runners
  queued jobs for up to 683 s (Fast) and 352 s (Deep) that day, against a
  median job queue of 3 s in §18.5.1.
- **Fast needed one re-run for an unrelated failure.** The first attempt
  failed in root shard 0 on `TestChaos64_StaleServesDoNotStackRefreshes`:
  the DNS-resolver test race recorded in §19, in a test this change does
  not touch. The re-run of the failed jobs was green.
- The shuffled step landed below the whole identical-source range,
  consistent with the local −175 s. One sample still cannot establish a
  gate speedup, so none is claimed. Natural runs after merge are the
  evidence.

**Rollback.** Revert this change. The production resume path is
byte-for-byte the same when the override is unset, so nothing but test
time moves.

**Next candidate: the event-spool key derivation** (≈221 s of CPU, above).
It needs a decision about spool isolation or production sealing, not a
test-side edit.

#### 19.1.1 Post-merge CI evidence (recorded 2026-10-03)

The single-sample assessment above stands as written. This appends the
natural runs it asked for. **What it shows is a shorter determinism test
step** (`Determinism — shuffled double-run`), consistent with the local
−175 s. It says nothing about time until a gate finishes, total CI time or
runner minutes; none of those was measured here.

**Sampling window and rules.**
- #1501 merged as `81d60cd` at 2026-09-26T13:07:09Z, 25 s after #1508
  (`103bf8b`). #1508 only adds a `-race` skip to one `internal/threatfeed`
  gate; the determinism job runs without `-race`, so it does not change
  what this step runs.
- **The window ends at 2026-09-30T15:04Z**, the first CI run on a tree
  carrying the package-isolation pilot (#1522). That change moves tests out
  of the root package, so later runs measure a different suite.
- **Main QA and PR Deep are separate cohorts and are never pooled.** Main
  QA runs one commit per run on `main`; PR Deep runs PR merge refs whose
  code differs from run to run.
- **Every tested revision was checked, not inferred from its date.** Main
  QA: the checked-out SHA from the job log, with `git merge-base
  --is-ancestor 81d60cd <sha>`. PR Deep: the merge commit from the
  checkout log (`HEAD is now at <merge> Merge <head> into <base>`); every
  base is `f13479b` or `1f7f42c`, both descendants of `81d60cd`, and every
  merge tree still contains #1501's `resumeUnreachableTiming()` and its nine
  `shortResumeBudget(` lines (`git grep` on the merge commit). No
  baseline SHA contains `81d60cd` or #1501's own commits.
- **Excluded:** attempts whose test step was cancelled (prematurely
  terminated, so not a full suite) and runs where the determinism job was
  skipped. Each exclusion is listed below.
- Durations are the step's own `started_at`/`completed_at`. "Root" is the
  root package's time inside the step, from the `ok`/`FAIL` line.

**Main QA cohort** (`qa-gate.yml`, `QA · Determinism (shuffle + count=2)`,
all attempt 1, all `success`).

| | Run | Event | Tested SHA | Step | Root |
|---|---|---|---|---|---|
| Baseline | [36201604938](https://github.com/KidCarmi/Culvert/actions/runs/36201604938) | push | `87d4378113c2c38eb046460fb59b4d7fe7a884eb` | 852 s | 798.6 s |
| Baseline | [36205752601](https://github.com/KidCarmi/Culvert/actions/runs/36205752601) | push | `83328fdd7eef532024ece051e6a083e2a9bc4d33` | 722 s | 686.3 s |
| Baseline | [36213377875](https://github.com/KidCarmi/Culvert/actions/runs/36213377875) | push | `75436973c6ad67ce97a0ec228f5bbfe481451b3b` | 873 s | 818.1 s |
| Baseline | [36218056971](https://github.com/KidCarmi/Culvert/actions/runs/36218056971) | push | `c0c6ff713d9c887d94bf9b81dab89003e24e1b52` | 853 s | 800.2 s |
| Baseline | [36220947387](https://github.com/KidCarmi/Culvert/actions/runs/36220947387) | push | `45eaf07c170f207a7ca6d2c289fb88b45c468f43` | 810 s | 768.4 s |
| Baseline | [36224156514](https://github.com/KidCarmi/Culvert/actions/runs/36224156514) | push | `bcc0265a856c58f5a39c612c6b39e7c19a0dc330` | 886 s | 832.9 s |
| Baseline | [36230412469](https://github.com/KidCarmi/Culvert/actions/runs/36230412469) | push | `4c71369fc3ebdb08c4da3c0c5e55ed2a336bd618` | 876 s | 821.1 s |
| Baseline | [36241008216](https://github.com/KidCarmi/Culvert/actions/runs/36241008216) | push | `5deefff319f18ebd0c80594d49c3269ea9d35fca` | 873 s | 817.7 s |
| Post-merge | [36244094875](https://github.com/KidCarmi/Culvert/actions/runs/36244094875) | push | `81d60cd418c4c178893c1295d6d8164a3649138c` | 692 s | 635.7 s |
| Post-merge | [36252572406](https://github.com/KidCarmi/Culvert/actions/runs/36252572406) | push | `f13479b4cc73afd9f6a4834d7ea8b0bb92c42bce` | 703 s | 646.3 s |
| Post-merge | [36274637440](https://github.com/KidCarmi/Culvert/actions/runs/36274637440) | push | `1f7f42c6937847c26f29387dcaae6685e356a9b0` | 707 s | 651.8 s |
| Post-merge | [36301073995](https://github.com/KidCarmi/Culvert/actions/runs/36301073995) | schedule | `1f7f42c6937847c26f29387dcaae6685e356a9b0` | 713 s | 657.5 s |

| Main QA | n | Step: range | Step: median | Root: median |
|---|---|---|---|---|
| Baseline (2026-09-25T23:35Z – 2026-09-26T12:23Z) | 8 | 722–886 s | 863 s | 809.0 s |
| Post-merge (2026-09-26T13:08Z – 2026-09-27T06:58Z) | 4 | 692–713 s | 705 s | 649.1 s |

- **The baseline is the eight main QA runs immediately before the merge
  whose determinism step completed.** QA runs the concurrency group
  cancelled are excluded: their step never started or was cut short, so
  none is a full suite. The QA run on `103bf8b` (#1508, [36244072882](https://github.com/KidCarmi/Culvert/actions/runs/36244072882)) is
  one of them.
- **The four post-merge executions are all the main QA runs in the
  window.** Three are pushes; the fourth is the weekly scheduled run on the
  same commit as the third, kept and labelled rather than dropped.
- **Every post-merge step is below every baseline step** (713 s against a
  722 s minimum). The medians differ by 158 s (−18 %), the root package by
  160 s: the same direction and size as the local −175 s.
- **The closest pair is `5deefff` → `81d60cd`: 873 → 692 s (−181 s).** The
  two trees differ only by #1508 and #1501.
- Four post-merge runs is still a small sample. It is not combined with
  the Deep cohort to make it larger.

**PR Deep cohort** (`pr-deep-gate.yml`, `Deep · determinism (shuffle +
count=2)`): every PR Deep run created in the window whose determinism step
ran to completion. That is 15 attempts on 13 runs, on 13 different merge
trees. Two runs were re-run, and both attempts of each are listed; an
attempt is a full suite on the same tree.

| Run (attempt) | PR head | Tested merge SHA | Conclusion | Step | Root |
|---|---|---|---|---|---|
| [36259310914 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36259310914/attempts/1) | `1601498` | `9694884b1657a6d86050ae38defa630d510d6f2e` | **failure** | 725 s | 665.6 s |
| [36259310914 (2)](https://github.com/KidCarmi/Culvert/actions/runs/36259310914/attempts/2) | `1601498` | `9694884b1657a6d86050ae38defa630d510d6f2e` | success | 711 s | 666.8 s |
| [36261390975 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36261390975) | `bbd9130` | `09232f560078b891055a499438b73eeee0e9f1c2` | success | 715 s | 658.3 s |
| [36261680087 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36261680087) | `7887480` | `1948c52a44138aa8ebca2c09e68d29b2407f74be` | success | 611 s | 575.0 s |
| [36264359560 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36264359560/attempts/1) | `349ecf6` | `6d359699423c7a9d669f397cae85cf1b11f8ad43` | **failure** | 646 s | 598.3 s |
| [36264359560 (2)](https://github.com/KidCarmi/Culvert/actions/runs/36264359560/attempts/2) | `349ecf6` | `6d359699423c7a9d669f397cae85cf1b11f8ad43` | success | 735 s | 679.5 s |
| [36265791392 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36265791392) | `6c9c3c2` | `6db549ed55f2a7b39699006cfa80e724babdde1d` | success | 701 s | 646.8 s |
| [36266516994 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36266516994) | `49ed820` | `05cc8ae1b783dcc483a8fd3eef73c1c4eddfdc77` | success | 608 s | 569.1 s |
| [36268232557 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36268232557) | `1f982e2` | `2a435e9c91e43a4a12fce19c3a36a41392390b1c` | success | 679 s | 636.2 s |
| [36272455944 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36272455944) | `0ab2360` | `8a16604d56072c772f515e52a524cb75fb88c6ff` | success | 738 s | 680.9 s |
| [36273104470 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36273104470) | `0758610` | `22fda1a4ca738da558db9605c186ed114f63c938` | **failure** | 721 s | 660.7 s |
| [36273951828 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36273951828) | `7faae52` | `8e9144d2ea19e3e9cdeb697ccd88d2deae28e3b7` | success | 709 s | 653.3 s |
| [36274191914 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36274191914) | `2f7bb2c` | `2ea6d2c0ac8536ad2baa2a8ca5d4eefca9ea5425` | success | 738 s | 682.4 s |
| [36399192397 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36399192397) | `29f23ee` | `ec1a71f328592897e9d5ec49f1a5bb7540891d4e` | success | 927 s | 880.4 s |
| [36399386334 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36399386334) | `19e1b57` | `7b16e69ee30e1c2809bd42e2c96ff1dcb1836742` | success | 746 s | 687.4 s |

| PR Deep | n | Step: range | Step: median | Root: median |
|---|---|---|---|---|
| Post-merge, all completed attempts (2026-09-26T17:31Z – 2026-09-28T09:18Z) | 15 | 608–927 s | 715 s | 660.7 s |
| Post-merge, successful attempts only | 12 | 608–927 s | 713 s | — |
| Reference: 10 identical-source dispatches before the change (§18.5.1) | 10 | 752–965 s | — | — |

- **14 of the 15 steps are below the reference minimum (752 s).** The
  exception is the dependabot run [36399192397](https://github.com/KidCarmi/Culvert/actions/runs/36399192397) at 927 s,
  inside the reference range; no cause has been identified.
- **The failed attempts are kept in the timings because they ran the whole
  suite**: the root package reported `FAIL` after 598–666 s, with the step
  running to its normal end. Removing them moves the median by 2 s.
- **Excluded as prematurely terminated:**
  [36260903040](https://github.com/KidCarmi/Culvert/actions/runs/36260903040) (step cancelled after 484 s) and
  [36268050473](https://github.com/KidCarmi/Culvert/actions/runs/36268050473) (cancelled after 177 s). Both were
  superseded by a newer push to the same PR.
- **Excluded as not run:** in-window Deep runs whose determinism job was
  skipped by the change classifier ([36264610072](https://github.com/KidCarmi/Culvert/actions/runs/36264610072),
  [36271635867](https://github.com/KidCarmi/Culvert/actions/runs/36271635867) and eleven dependabot runs created
  2026-09-28T08:45–08:46Z).
- **The cohort is not an identical-source comparison.** Each tree carries
  a different PR, so this shows where the step now lands across ordinary
  changes. It does not measure the change in isolation; the Main QA pair
  and the local runs do that.

**The failing attempts.**

| Attempt | Failing test | What the log shows |
|---|---|---|
| [36259310914 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36259310914/attempts/1) | `TestBenchGate_IPFilterBulkLoadIsLinear` | ratio 9.90x against an 8.0x bound; attempt 2 on the same merge SHA passed |
| [36264359560 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36264359560/attempts/1) | `TestBenchGate_RateLimitExemptBulkLoadIsLinear` | ratio 10.57x against an 8.0x bound; attempt 2 on the same merge SHA passed |
| [36273104470 (1)](https://github.com/KidCarmi/Culvert/actions/runs/36273104470) | `TestTestFileReadsAreCWDIndependent` | the wall flagged `os.ReadDir(".")` in `session_logout_revocation_test.go`, a line that PR added (absent on `main`) |

- **The two timing-gate failures:** no evidence currently links these
  failures to #1501/#1508. That is not the same as showing they are
  independent of it. They ran on branches other than #1501's and name tests
  that neither change touches, but neither fact establishes independence:
  a change that reorders or shortens the root package's work can still
  move a same-run timing ratio.
- **Their cause is undetermined.** The step logs and the uploaded
  `deep-determinism-log` artifacts are non-verbose: they have no per-test
  timeline and no goroutine state. Nothing in them identifies what inflated
  the measured ratio.
- **The third failure is attributed, with evidence.** The branch's next
  push (`7faae52`) anchors that read to the package directory. Its run,
  [36273951828](https://github.com/KidCarmi/Culvert/actions/runs/36273951828), passed.
- **Tracking.** The two bulk-load gates have had stabilisation work since:
  `dac3dde` ("stabilize relocated bulk-load timing samples", #1524) and
  `6a83a2b` ("pair IP filter scaling gate samples under load", #1525).
  `TestBenchGate_RateLimitExemptBulkLoadIsLinear` still failed after both,
  in `internal/admission` ([36924714497](https://github.com/KidCarmi/Culvert/actions/runs/36924714497/attempts/1),
  [37124197333](https://github.com/KidCarmi/Culvert/actions/runs/37124197333/attempts/1)).
  **Tracked in #1539**, which lists every observed failure of that gate.
  Reproduction and remediation belong there, outside this change.

**What this does not establish.**
- Time until a PR gate or the QA gate finishes, total CI time or runner
  minutes. Those depend on queueing and on other jobs, and were not
  measured.
- Anything after 2026-09-30T15:04Z, where the root package changes shape.

## 20. Toolchain consistency: one pinned Go compiler

**Before (main `6ec745d`).** Nothing tied the compiler that CI qualifies to
the compiler that ships:

| Path | How it chose Go | What it actually used |
|---|---|---|
| CI jobs (`setup-go-cache`, `go-version-file: go.mod`) | the `go 1.26.6` line | Go 1.26.6 (`Setup go version spec 1.26.6`) |
| Release binaries (`build-release-binaries`) | same setup | Go 1.26.6 |
| Production `builder` + `maintbuilder` | floating `golang:1.27-alpine` | Go 1.27.1: digest `8a5910f3…` resolved in main's publish (run 35880661983) and E2E (run 36041845052) logs, `go version go1.27.1` |
| Maintenance E2E builder | same floating tag | Go 1.27.1 |
| Agent module | `go 1.25` is its language minimum, not a compiler | built by whichever of the above ran it |

So every image binary came from an unqualified compiler, and govulncheck
scanned a different standard library from the one shipped.

**Choice: Go 1.26.8.** It is the latest patch of the 1.26 line, published
2026-08-28, the same day as 1.27.1 (Go module proxy
`golang.org/toolchain` metadata). Security fixes ship to both supported lines
together, and 1.26 stays supported until Go 1.28.

Go 1.27.1 was tried first, because production already used it. Both modules
`go vet` clean on it, and the agent's tests pass. But the Fast gate's pinned
`golangci-lint` v2.5.0, even rebuilt with 1.27.1, cannot type-check the 1.27
standard library:

> could not load export data … export data version 4 is greater than maximum
> supported version 2

Taking 1.27 therefore means a lint-tool upgrade first, a separate change.
Choosing 1.26.8 moves the shipped compiler back from 1.27.1 to the line CI
qualifies. That is deliberate, not a match of numbers: after this change
every shipped binary comes from the compiler the tests, race runs, lint and
govulncheck ran on. The module minimums (`go 1.26.6`, agent `go 1.25`) are
unchanged.

**What changed.**

- **One source.** The root `go.mod` has `toolchain go1.26.8`.
  `actions/setup-go` reads that line, but only while `GOTOOLCHAIN` is not yet
  `local`; it exports `GOTOOLCHAIN=local` itself afterwards. So no workflow
  may set `GOTOOLCHAIN` before it runs.
- **Pinned images.** `builder`, `maintbuilder` and the E2E builder use
  `golang:1.26.8-alpine@sha256:8ac98ca534ac3f51e1f420a1dd2c15e74c75cfa0f23f3ad27eb5d7236c349a0c`.
  Its index covers linux/amd64 and linux/arm64 (plus others), and the image
  config says `GOLANG_VERSION=1.26.8`, `GOTOOLCHAIN=local`.
- **Checks inside each builder stage.** Every stage:
  - states `ENV GOTOOLCHAIN=local`;
  - refuses to build unless `go env GOVERSION` equals the go.mod toolchain
    line (`maintbuilder` reads the root go.mod, copied to
    `/tmp/culvert-root.go.mod`);
  - checks the compiler recorded in the built binary.
- **CI checks.**
  - `setup-go-cache` prints and verifies the compiler in every job that uses
    it.
  - `build-release-binaries` verifies the compiler recorded in the proxy and
    agent binaries before they are hashed, attested or signed.
- **The agent module deliberately has no `toolchain` line.** With the default
  `GOTOOLCHAIN=auto`, one would send an older host Go to download 1.26.8, and
  the installer's offline source-build fallback would lose its fast host path.
  The agent's controlled builds are pinned through the root line and the
  checks above.

**The wall.** `toolchain_consistency_test.go` requires:

- go.mod has exactly one stable `toolchain` line, not older than the `go`
  line;
- the agent go.mod has no toolchain line, or the same one;
- every golang stage in every Dockerfile uses a digest-pinned
  `golang:<X.Y.Z>-alpine` matching that version, the same image everywhere,
  `ENV GOTOOLCHAIN=local`, the assertion before `go build`, and the
  recorded-compiler check;
- every `actions/setup-go` use reads `go-version-file: go.mod`, with no
  literal version;
- no workflow or action sets or assigns `GOTOOLCHAIN`;
- the last step of both composite actions is the verification.

It also fails if any Dockerfile that builds Go is not on its list. Sixteen
negative controls feed it conflicting declarations derived from the real
files, and each must be rejected:

- a different compiler in go.mod, a missing toolchain line, a release
  candidate;
- a floating tag, a tag without a digest, another version's tag, divergent
  digests between stages or between production and E2E;
- a dropped `GOTOOLCHAIN=local`, compiler assertion or binary check;
- an agent toolchain conflict;
- `GOTOOLCHAIN` set in a workflow `env`, a literal `go-version`;
- either composite action no longer verifying.

The cross-build wall (§11) now reads the builder `FROM` lines from the file
instead of restating the tag.

**Validation (local, Go 1.26.8).**

| Check | Result |
|---|---|
| Proxy + agent, linux/amd64 and linux/arm64, each built twice with the release flags | byte-identical per arch; `go version` reports `go1.26.8` for all four; arm64 binaries are static AArch64 ELF |
| In-build assertion, as in the Dockerfile | passes on go1.26.8; exits 1 on go1.27.1 |
| `go mod tidy -diff`, root and agent | clean |
| `golangci-lint` v2.5.0 `--new-from-rev origin/main` | 0 issues on go1.26.8; typecheck failure on go1.27.1 (above) |
| Agent module tests (`cd cmd/culvert-maint && go test ./...`) | pass on go1.26.8 and on go1.27.1 |
| Full suite, `go test -count=1 -shuffle=20260421 ./...`, `GOTOOLCHAIN=local` go1.26.8 | **passed**: all 110 packages, 517 s wall (root package 466 s), no failures |

**Validation (CI, PR #1488, head `c3d07f2`).** Docker image builds need
BuildKit, which the authoring session cannot run, so they were qualified on
the PR. Every compiler line in every job reads go1.26.8. The only other
version in the logs is go1.23.7, the runner's Docker Engine, not a Culvert
build.

| Job | Evidence from its log |
|---|---|
| Deep · build image (production `Dockerfile`, amd64) | `builder`: `compiler: go1.26.8 (go.mod toolchain: go1.26.8)`, then `culvert: go1.26.8`; `maintbuilder`: the same assertion, then `/culvert-maint: go1.26.8` |
| Fast · fmt + vet + build | `Setup go version spec 1.26.8`; `Go compiler: go1.26.8 (go.mod toolchain: go1.26.8, GOTOOLCHAIN=local)`; the `GOARCH=arm64` compile passed |
| Agent-driven container update (maintenance E2E, `Dockerfile.e2e`) | host: the same `Go compiler:` line; image: `compiler: go1.26.8 (go.mod toolchain: go1.26.8)`, `culvert: go1.26.8` in both the v1 and v2 builds |
| Deep · determinism (shuffle, count=2) | the same `Go compiler:` line; `build determinism OK (proxy)` and `(maint)`; root package passed in 636 s on the re-run |
| Fast · go test -race (sharded), coverage floors, lint, govulncheck + gosec; the other maintenance and catalog E2E jobs | passed |

The first determinism attempt failed in the root package after 752 s; every
other package passed. Which test failed is not known: its block lies outside
the retrievable log tail, and the log artifact's storage host is not
reachable from the authoring session. Replaying the same commit with the
same shuffle seed (`-count=2 -shuffle=1790277421444712900`, go1.26.8) passed
locally in 904 s. The one permitted re-run passed. The failure is recorded
here as unattributed and load-dependent; it was not fixed or suppressed.

**Performance comparisons.** Every sample in §18.4 and §19 ran Go 1.26.6.
The report's cohort key records the release line (`go1.26`) by design (§18.1),
so 1.26.6 and 1.26.8 runs share a cohort; the exact version stays in each
report's `toolchain` field. Any before/after comparison across this change
must state both exact versions. No timing benefit is claimed: this is a
consistency change.

**Upgrade procedure** (one reviewable change):

1. Pick the release from the Go module proxy (`golang.org/toolchain` list,
   or go.dev/dl). Confirm the CI analysis tools support it: build the pinned
   golangci-lint with the new compiler and run it. That is the step 1.27
   fails today.
2. Set `toolchain goX.Y.Z` in the root `go.mod`.
3. Resolve the digest of `golang:X.Y.Z-alpine` (the manifest-list digest,
   for example `docker buildx imagetools inspect golang:X.Y.Z-alpine`), check
   that the index has linux/amd64 and linux/arm64, and replace the three
   builder `FROM` lines with `golang:X.Y.Z-alpine@sha256:<digest>`.
4. Run `go test -run 'TestToolchain_|TestDockerfileCrossBuild' .`. It fails
   on any line left behind.
5. Let the PR's gates qualify it; the logs name the compiler at every step.

**Rollback.** Revert the PR. Images then build on the floating
`golang:1.27-alpine` (Go 1.27.1 today) and CI on the go.mod `go` line (Go
1.26.6), the unqualified split described above.

**Remaining, outside this change.**

- Adopting Go 1.27 needs the golangci-lint upgrade first.
- The installer's operator-side source-build fallback
  (`scripts/install.sh`, `CULVERT_GO_IMAGE` default `golang:1.25`, or host
  Go) builds an unsigned local agent with its own compiler. It is kept as is,
  so its air-gap behaviour is unchanged.
- The runtime `alpine:3.24` image and its `apk` steps remain mutable (a
  runtime-image refresh).
- `api-contract.yml` and `pr-api-governance.yml` call `actions/setup-go@v7`
  by tag. They read the same go.mod line, so their compiler agrees, but the
  action itself is not SHA-pinned.

## 21. Build-once image promotion: main candidate → tag release

Baseline: main `0cf1245a4b75054612df0f51471ed16ce608f475` (#1488). Operator
view: `docs/operator/release-publication-gating.md` §4a.

### 21.1 Before

| step | what it did |
| --- | --- |
| main `smoke` | built an amd64 image **from source** (compose), started it, discarded it |
| main `docker` | built the multi-platform candidate, computed a *speculative* version (highest `v*` + 1) and baked it in |
| main `auto-tag` | computed the version **again**, tagged it |
| tag `smoke` | built another amd64 image from source |
| tag `docker` | **rebuilt** the multi-platform image — non-reproducibly (floating `alpine:3.24`, `apk upgrade`, a monthly GeoIP URL) — and bound the version to *those* bytes |
| Security gate `vuln-trivy-image` | scanned yet another image, built from source |

So the digest a release published was never the digest that had been tested,
`latest` (main build) and `X.Y.Z` (tag build) named different images, and two
independent version computations could disagree.

### 21.2 What changed

**One candidate, one identity, one version.** The main push's `docker` job runs
`candidate-plan-main.sh`: reuse the commit's verified candidate (a re-run never
rebuilds), else build one. The version is decided there, once — the `v*` tag
already naming the commit, else highest + 1 — and baked in. A new candidate is
signed with a **candidate record** (in-toto, keyless, type
`…/attestations/release-candidate/v1`) binding the full SHA, repository,
`ci.yml`, `refs/heads/main`, `push`, producer run id + attempt, version,
index digest, each required platform digest (read back from the registry) and
the build inputs (toolchain pin, builder image digest, input hashes); then the
discovery pointer `candidate-commit-<sha>` is written **last**, so a present
pointer implies a signed record.

**Qualification of the candidate itself** (`qualify-candidate`, new, main and
tag): exactly `linux/amd64` + `linux/arm64`; source revision label; the compiler
both binaries record == the go.mod pin, per platform; GOOS/GOARCH; `/app/VERSION`;
the proxy's `/health` version and `culvert-maint -version` on **both** platforms
(arm64 under QEMU); the compose smoke on amd64 (`--no-build`); trivy on both
platforms with the Security gate's policy. On main a pass is signed as a
**qualification record**. The source-built `smoke` job is removed.

**The tag run reuses** (`candidate-plan-tag.sh`): version binding → published
exact alias → main candidate (record **and** qualification verified against the
producer identity at the tag's full SHA, version == tag, compiler == pin,
platforms == live index) → owner-authorized rebuild
(`RELEASE_REBUILD_AUTHORIZED_TAG` == this exact tag) → refuse with the recovery.
The tag run then re-qualifies the digest with a fresh vulnerability DB, and
`catalog-pipeline` signs it **in the tag context** before verifying the release
identity. `release_identity.env` is unchanged: it still accepts only `ci.yml` on
`v*` tags, and a wall fails if it ever accepts the main identity.

**auto-tag consumes the version** (`decide-release-version.sh`, in a cross-run
`release-version-decision` lock): re-reads the remote; no-op if the version
already names the commit; refuses if the commit already carries another
version, if the version names another commit, or if a higher version exists;
the tag push is the atomic step and a concurrent same-commit winner is success.

**Every public act needs qualification**: `auto-tag`, `promote-image`,
`catalog-pipeline`, `release`, `promote-release-channels` and `publish-release`
depend on `qualify-candidate` with no status-function escape. The graph stays a
DAG (walled).

**Compiler check against the pin** (the §20 gap): the Dockerfile's post-build
binary checks (proxy, agent, E2E) now compare the recorded compiler with the
go.mod `toolchain` line instead of `go env GOVERSION`, and the toolchain wall
rejects any GOTOOLCHAIN assignment in a builder stage other than the one
`ENV GOTOOLCHAIN=local` (ENV, ARG, or a `RUN GOTOOLCHAIN=…` prefix). The agent's
offline source-build exception is unchanged (its go.mod still has no toolchain
line; the image stage reads the root pin from a copy).

Unchanged: standalone release binaries and `verify-reproducible`, the evidence
predicate, write-once exact aliases (both on one digest), channel anti-rollback,
draft/final barriers, published-release protection, resign-only tag dispatch,
R2, and the Pages retirement.

### 21.3 Why this shape

* **Attestations, not names.** A registry tag can be moved by any job with
  `packages: write`, and an artifact or run output is not durable across runs.
  A keyless attestation's certificate is issued by Fulcio to the exact
  workflow, ref, event and commit, so cosign's certificate flags do the trust
  work; the pointer only finds the digest.
* **Two records.** The build is recorded before qualification; qualification is
  recorded only after it passes. A tag run needs both, so a failed or skipped
  qualification can never be released, even by a hand-pushed tag.
* **The main identity is not the release identity.** Accepting a main
  signature as a release signature would turn every main build into a
  potential release. The tag run signs the digest itself instead.
* **Reuse order.** A bound or published version is final: no attestation, and
  no authorization, may substitute other bytes under it.
* **Embedded version by execution.** `-trimpath` makes Go omit `-ldflags` from
  the build info (measured: a `-trimpath` binary lists GOOS/GOARCH but no
  `-ldflags` line), so the `-X main.version` value is not readable statically.
  Running the binaries is also the stronger claim.

### 21.4 Eliminated build executions (per release: one main push + its tag run)

Measured baseline (6 most recent successful tag runs v1.0.237–v1.0.242 and
3 successful main pushes; all attempt 1):

| build | before | after | baseline duration (median) |
| --- | --- | --- | --- |
| main compose smoke, amd64 from source | 1 | 0 (candidate pulled) | smoke job 81 s |
| main multi-platform candidate | 1 | 1 (0 on a re-run: reused) | build step 238 s |
| tag compose smoke, amd64 from source | 1 | 0 | smoke job 79 s |
| tag multi-platform rebuild | 1 | 0 (only an owner-authorized rebuild) | docker job 199.5 s, build step 151.5 s |

Image builds in `ci.yml` per release: **4 → 1**. Not touched: the Security
gate's source-built scan image (main and tag pushes) and QA's infra-compose
image (§21.8).

**Latency is not claimed.** The tag run's serial chain loses the compose job
and the image build (≈ 280 s of job time in the baseline) but gains
`qualify-candidate` (pulls, arm64 execution under QEMU, two trivy scans) and
candidate verification in `docker`. Neither has run on a runner yet; the net
effect is measured on the first normal release (§21.7), with the §18 caveat
that the Go 1.26.8 cohort still has few samples.

### 21.5 Validation (local, disposable, nothing published)

| check | result |
| --- | --- |
| `.github/scripts/test/candidate-promotion-cases.sh` (driven by `TestCandidatePromotion_Behaviour`) — mocked registry, Sigstore, git, go | **52/52** — handoff, retry reuse, partial publication (binding wins; published alias adopted), superseded and concurrent candidates, wrong identity / version / digest / subject, missing platform, unavailable evidence (registry and Sigstore), failed and absent qualification, manual and pre-rollout tags with and without authorization, the running candidate reporting a wrong version or an unhealthy status, auto-tag conflicts and races |
| every refusal case asserts its **reason** | added after the first run exposed a seam bug (`DOCKER_BIN` unset) that made unrelated refusals pass |
| mutation proof, scripts | 6 injected defects (binding checked after the candidate, qualification skipped, authorization not bound to the tag, subject digest unchecked, overtaken version not checked, unverifiable pointer rebuilds) — each fails ≥ 1 case |
| workflow walls (`release_build_once_promotion_test.go`) | pass; 3 injected defects (qualification dropped from the public jobs' needs, an unconditional build step, signing after verification) each fail |
| real BuildKit index (`ghcr.io/kidcarmi/culvert:latest`) through `index_platforms` | both platforms parsed, attestation manifests excluded, no violations |
| Dockerfile compiler snippet | passes a go1.26.8 binary, refuses a go1.25.0 one |
| toolchain wall | 20 negative controls pass, incl. the 4 new ones (active-compiler comparison, later `ENV`, `RUN` prefix, `ARG`) |
| existing release-gating walls + cases, actionlint | pass; actionlint shellcheck findings 10 → 9 |
| full suite, `go test -count=1 -shuffle=20260925 ./...`, go1.26.8 | **passed**: all 110 packages, 0 failures (root package 527 s) |
| golangci-lint v2.5.0 `--new-from-rev origin/main` | 0 issues |
| cosign flags | read from the pinned cosign v3.0.6 source: `verify-attestation` accepts the `--certificate-github-workflow-*` flags and prints the verified DSSE payloads; `attest` and `verify-attestation` both default to the new bundle format |

### 21.6 Migration and recovery

* **Nothing to do for normal releases.** The first main push after merge builds
  a candidate with a record; its auto-tag and tag run use it.
* **Tags created before this change** carry no candidate record. A re-run of
  one reuses its existing `candidate-vX.Y.Z` binding or published alias; one
  that never got that far refuses — set `RELEASE_REBUILD_AUTHORIZED_TAG=<tag>`,
  re-run, clear it.
* **Hand-pushed tags** whose commit's candidate carries another version refuse
  the same way (the image embeds the other version).
* **Rollback:** revert the PR. The tag run then rebuilds again; bindings written
  meanwhile are still honoured by `resolve-release-candidate.sh`.

### 21.7 Live acceptance

Not exercised by this change, because it would need real tags, public channels
or the live catalog: keyless `cosign attest` / `verify-attestation` against
GHCR from a runner; the arm64 execution under QEMU on a runner; the tag run
reusing a real main candidate and signing it in the tag context; the catalog
verify on that signature; the first main re-run reusing a candidate; and the
latency of the new chain. The first merge's main push and the next normal
release are that acceptance; failures there are fail-closed (nothing public
moves) and recoverable by the §21.6 paths.

#### 21.7.1 First main push: CI run 36111817278 (2026-09-25, `87acf31`)

[Run 36111817278](https://github.com/KidCarmi/Culvert/actions/runs/36111817278),
attempt 1, the push of #1496's merge commit.

| Check | Result | Evidence |
| --- | --- | --- |
| Candidate built once, version decided once | **passed** | `docker` job 08:16:00–08:20:18 (build step 192 s); plan `mode=build`, version `v1.0.244` (highest tag `v1.0.243` + 1) |
| Index and platform digests | **passed** | index `sha256:5094ab1f…6f057b9a`; `linux/amd64` `sha256:5bcc9d3a…d753dd65`, `linux/arm64` `sha256:901af903…ba12fc149` (read back from GHCR; the record carries the same) |
| Candidate record signed, pointer written last | **passed** | record step 08:19:55–08:20:04 logged the predicate (SHA, run 36111817278 attempt 1, version, index + platform digests, build inputs); `candidate-commit-87acf31c…` → the index, pushed after the attestation. Three Sigstore bundles hang off the index (two image signatures, one record) |
| Record verification | **not exercised**: this run built, it did not reuse | verified only by a re-run or a tag run |
| Qualification, amd64 contents | **passed** | proxy and agent record `go1.26.8`, `linux/amd64` |
| Qualification, arm64 and everything after | **FAILED: defect in #1496** | `cannot overwrite digest sha256:5094ab…` (job 107998632374) |
| Fail-closed | **passed** | `Auto-Tag Release`, `Release`, both promote jobs and the catalog gate skipped; no `v1.0.244` tag; `latest`/`main` still `sha256:1f1421aa…` |

**The defect.** Qualification pulled `<image>@<index digest>` once per
platform. The runners' Docker (29.x) uses the classic image store, which
keeps one image per digest reference, so the second platform's pull fails.
The same pattern was in `candidate-run-check.sh` and the compose-smoke step.
The mocked cases passed because the docker mock did not model the store.
Reproduced locally with the same error on Docker 29.3.1 (classic store)
against a local registry serving a two-platform index.

**The fix.** Every pull, create and run of one platform uses that platform's
own manifest digest, read from the verified index (`platform_digest` in
`lib/candidate.sh`, `candidate-platform-ref.sh` for the compose step). The
identity chain is unchanged: the index digest is still the bound, recorded
and signed value, and the platform digests come from it. Regression coverage, both
halves failing on the #1496 scripts with the main-run error:

* **Real Docker** (`candidate_qualification_docker_test.go`): an in-process,
  stdlib-only registry serves a two-platform candidate index (static
  binaries that answer `-version` and `/health`, the revision label, the
  version file). Against the real daemon, the test first asserts that the
  classic store still refuses a second platform under one index digest (the
  original failure, so a pass cannot mean "this daemon never had the
  problem"). It then runs the real scripts in `qualify-candidate`'s order:
  contents on both platforms, execution on amd64 and arm64 (under QEMU when
  a binfmt handler exists; otherwise the arm64 pull must still succeed),
  then the compose reference, pull and tag. It skips without a daemon; the
  CI runners have one. Verified locally on Docker 29.3.1 (classic store) with
  QEMU: passes fixed; fails with `cannot overwrite digest` when either
  pre-fix script is restored, with and without QEMU.
* **Mocked cases**: the docker mock now models the store, and a sequence case
  runs contents, both run checks and the compose reference against one
  store.
* A workflow wall forbids the compose step from pulling the index digest.

**Observed, harmless:** cosign v3.0.6 annotates every bundle it attaches
through a signing config as `dev.sigstore.bundle.predicateType:
https://sigstore.dev/cosign/sign/v1`, including `cosign attest` bundles
(`attest.go` passes `CosignSignPredicateType` to the new-bundle writer). The
signed statement inside keeps the real predicate type, and `verify-attestation`
reads every referrer and filters on the verified statement
(`AttestationToPayloadJSON`), not on the annotation.

**Recovery.** Do not re-run 36111817278: a re-run executes the workflow at
`87acf31` and fails the same way. The fix's own main push builds and
qualifies a new candidate for its merge commit, which gets the next version
(`v1.0.244` is not taken). The `87acf31` candidate stays unqualified and
unreleased.

**Still pending (natural runs only):** the fixed qualification on a runner
(both platforms, compose smoke, trivy, qualification record); record
verification on a reuse (a main re-run or a tag run); the tag run's reuse,
tag-context signing and catalog digest check; retry reuse; net latency.
All but retry reuse have since passed on the first release (§21.7.2).

#### 21.7.2 Fixed chain, first release: main 36122288997 → tag v1.0.244 (2026-09-25, `b59c054`)

The push of #1497's merge commit built and qualified a candidate, auto-tag
cut `v1.0.244` from it, and the tag run published that exact digest. Every
result below is from a natural run; nothing was re-run or dispatched to get
it.

| Check | Result | Evidence |
| --- | --- | --- |
| Candidate built once, version decided once | **passed** | [main run 36122288997](https://github.com/KidCarmi/Culvert/actions/runs/36122288997), `docker` job 10:09:48–10:14:24 (276 s); version `v1.0.244` |
| Index and platform digests | **passed** | index `sha256:df4ff54daea8e13aff733d0bec6c34d961849393da142cf65de3f85d0db360b0`; `linux/amd64` `sha256:a6c9d526…`, `linux/arm64` `sha256:fc500d10…` |
| Qualification on a runner, both architectures | **passed** | `Qualify candidate image` 81 s: both platforms pulled by their own manifest digest, `culvert` executed under `qemu-aarch64` (runner egress audit), two trivy scans, compose smoke `--no-build`; qualification record signed with 9 checks |
| Auto-tag consumes the candidate's version | **passed** | `Auto-Tag Release` created `v1.0.244` at `b59c054` (412 s, most of it waiting for the QA and Security verdicts) |
| Tag run reuses, does not rebuild | **passed** | [tag run 36123679563](https://github.com/KidCarmi/Culvert/actions/runs/36123679563), `docker` 47 s with Build, QEMU and signing skipped: "v1.0.244 → sha256:df4ff54d… (source: main-candidate, record + qualification verified, producer run 36122288997/1) — reused, not rebuilt." |
| Record verification on reuse | **passed** | the same notice: the candidate record and qualification record verified before reuse |
| Re-qualification with a fresh DB | **passed** | `Qualify candidate image` 58 s on the tag run |
| Tag-context signing before the release-identity verify | **passed** | catalog gate (135 s) ran "Sign the release digest in the tag context", then "Verify pushed image signature" |
| Catalog digest consistency | **passed** | the catalog gate's `list_digest` check matched the pushed digest; the published release `v1.0.244` carries `culvert-release-catalog-v1.0.244.tar.gz`; the tags `v1.0.244`, `1.0.244`, `latest`, `main`, `candidate-v1.0.244` and `candidate-commit-b59c054c…` all resolve to `df4ff54d…` |
| Reproducibility, SLSA, publication | **passed** | five reproducible-build jobs, SLSA provenance, `Publish (post-evidence)` at 10:34:41; R2 publisher [36124741514](https://github.com/KidCarmi/Culvert/actions/runs/36124741514) and [catalog verify 36124921450](https://github.com/KidCarmi/Culvert/actions/runs/36124921450) passed |
| Retry reuse (a main re-run reusing its own candidate) | **pending** | not observed on a natural run; not forced |

**Timing (one sample, not a baseline).**

| | Before (§21.4 baseline window) | This release |
| --- | --- | --- |
| Tag run, created → done | median 861 s (v1.0.237–v1.0.243, 7 runs, 840–887 s) | **701 s** |
| Tag `docker` job | median 199.5 s (build step 151.5 s) | **47 s** (no build) |
| Tag compose smoke | 79 s | 0 (folded into qualification, 58 s) |
| Main push, created → done | 850–927 s (4 recent successful pushes) | 928 s |

The main push's end is set by auto-tag waiting on the QA and Security
verdicts, not by the build, so it is unchanged within noise. The tag run lost
its rebuild and its compose job and gained the re-qualification. One sample
does not make a latency claim; §18's rule applies.

### 21.8 Not in this change

* `security-release-gate.yml` still scans an image it builds from source (as
  release evidence, on main and tag pushes), and QA's infra-compose job builds
  its own. Pointing them at the candidate needs cross-workflow digest handoff.
* The runtime base (`alpine:3.24`) and the GeoIP download stay unpinned, so a
  rebuild is still not reproducible — which is exactly why the version binds a
  digest rather than a build.

## 22. Runner saturation, the December baseline, and one analysis for lint

Measured 2026-12-16 on main `d2fc865`. Everything below is from GitHub job
metadata and job logs of that day, or from local runs on a 4-vCPU box with the
`go.mod` toolchain (go1.27.5); each figure says which. "Observed" means read
from a timestamp or a log; "modelled" means derived from observed numbers and
not yet measured as an outcome.

### 22.1 Data

* **Window:** every workflow run created 14:00–21:00 UTC (1,000 runs, the
  API's cap, so the first ~75 minutes are incomplete; 5,843 jobs, 2,464 of
  which held a runner). The busy period, 15:00–19:10, is complete.
* **Reference runs:** Fast `49885271902`, Deep `49885272042`, main QA
  `49861023071`, plus the main-push QA history from 2026-10-24 (every third
  run, 130 runs).

### 22.2 Main QA's 68 minutes are queue, not work (observed)

The repository is public under a personal account; the account runs at most
**40** hosted jobs at once. In the window, running jobs sat at 37–40 for
roughly four hours while 100–420 jobs waited. Median queue per job was 13–26
minutes in every PR workflow (Fast 26 min, Deep 22, Code Review 22, API
Governance 20, QA 17, Security 16).

Main QA `49861023071` took 68.6 min. Its critical path:

| Job | Queued | Ran |
|---|---|---|
| compile root once + partition | 816 s | 172 s |
| slowest root shard | 1,425 s | 714 s |
| verdict + coverage evidence | 553 s | 55 s |
| gate-critical coverage floor | 290 s | 18 s |
| aggregate | 58 s | 9 s |
| **Total** | **3,142 s (52.4 min)** | **968 s (16.1 min)** |

Determinism, the job §18.5 named as QA's bound, queued 1,283 s and ran
1,312 s; it finished before the shards did. Main-push QA queued a median 3 s
per job from October to 2026-12-09, then 718 s (12-10) and 1,283 s (12-16).
The saturation is new, and it comes from PR traffic: about 60 open agent PRs.
PR-event runs used 88.6 % of the window's runner time and dispatches on PR
branches another 8.2 %; pushes to main used 3.0 %.

### 22.3 Under saturation, runner time and DAG depth are latency (observed)

49 PR SHAs got both required gates green on their first attempt in the
window. Time from push to both green: **p50 121 min, p90 177 min**, minimum
19.5 min. Under contention Fast, not Deep, is the PR bound: each dependency
level re-enters the account-wide queue when its parents finish, and Fast's
required path is six levels deep. Successful Fast PR runs (n = 46):

| Level | Queue p50 | Queue p90 | Work p50 |
|---|---|---|---|
| L1 classify | 18.0 min | 52.7 min | 0.1 min |
| L2 compile root once | 32.9 min | 51.2 min | 2.7 min |
| L3 root shards (last to finish) | 28.2 min | 59.9 min | 10.6 min |
| L4 verdict | 10.3 min | 20.9 min | 0.8 min |
| L5 coverage floors | 7.5 min | 15.8 min | 0.4 min |
| L6 aggregate | 7.3 min | 17.9 min | 0.1 min |
| **Sum along the path** | **148 min** | **164 min** | ≈15 min |

Two consequences for how changes are judged:

1. §18.5's rule — a Fast-only gain with PR completion unchanged is "a
   runner-time result, not a latency result" — holds only when runners are
   free. Saturated, every runner-minute removed shortens every other PR's
   queue. Results still report the three numbers separately; runner time is
   now also a latency lever, by way of the queue.
2. A dependency level costs one full queue wait. Levels L4–L6 do 1.3 minutes
   of work and wait a median 25 minutes.

Runner time in the window (observed): Fast `pull_request` 4,812 min (59 %),
Deep 1,299 (16 %), Fast `workflow_dispatch` 671 (8 %; owner dispatches on agent
branches, none on a SHA that also had a PR run), Code Review 494 (6 %), CodeQL
158 (2 %). The median PR SHA with both gates green used 127 runner-minutes
across all PR workflows.

### 22.4 Determinism grew with the suite (observed)

The main-push determinism job ran ≈770–900 s in late October, 950–1,100 s in
November and 1,000–1,310 s in December. There is no step change: the root
package grows. #2355 records the root package at 1,150–1,200 s of its 1,200 s
`-timeout` and proposes headroom; this section changes nothing there.

Local profile of the exact contract on the root package (`go test -count=2
-shuffle=on -json .`, `TEST_SEED=20260421`): **936 s wall**, 9,226 top-level
test instances, and top-level test time summing to 925 s, so the package is
effectively serial. No single mechanism dominates as the HA resume wait did in
§19.1: the slowest test takes 32 s over both repetitions; 88 tests of 2 s or more
make up 55 % of the time, and most of those wait on a bound the test asserts
(for example `TestAssertionProbe_APeerSlowerThanFifteenSecondsIsJoinedOnALargeConfig`
must outlast the 15 s base deadline). A CPU profile (count = 1, indicative
only: it ran outside the package directory, so 431 file-reading tests failed
early) puts bcrypt at 27 % and PBKDF2 at 22 % of CPU samples. The bcrypt is
`SetAuth`/`SetUIUser`/`VerifyUIUser` in production auth code, reached by
about 100 tests, most of which test exactly that path.

### 22.5 Hypotheses rejected, with the evidence

| Hypothesis | Evidence | Verdict |
|---|---|---|
| Seed golangci-lint's analysis cache from main so PR lint starts warm | Local, v2.15.0: cold 340 s; warm and unchanged 2 s; warm after a three-line root edit **334 s**; warm after an `internal/admission` edit **295 s** (root imports it). 119 of the last 150 merged PRs changed Go | Rejected: the root package is re-analysed on almost every code PR, so the cache would help only PRs that skip lint |
| PR-scoped lint caches evict main's setup-go cache | 36 of 36 sampled Fast/Deep/Code Review jobs across the busy period hit the setup-go cache | Rejected |
| perf-regression's `-p 1` serialises compilation needlessly | Run `49885271902`: 91 s before the first test is one package (root's test binary; the compiler keeps full backend concurrency at `-p 1`); the root benches then run 215 s, serial on purpose (§14.4) | Rejected |
| Owner dispatches of the Fast gate duplicate PR runs | 0 of 8 dispatches in the window shared a SHA with a PR run | Rejected |
| Bypass bcrypt/PBKDF2 in root tests | The cost sits in production auth and sealing paths that those tests exercise; a lower cost needs a production seam in credential or sealing code | Deferred: needs an owner decision, not a CI change |

### 22.6 The change: one lint analysis per push

`code-review.yml` ran a second golangci-lint on every PR push, for inline
reviewdog comments. It was advisory (`fail_on_error: false`); the blocking
verdict is the Fast gate's `--new-from-rev` run of the same diff.

* **Cost (observed):** 66 jobs, 451 runner-minutes in the window (5.5 % of all
  runner time), median 408 s; one more job queueing per push. Its cache was
  scoped to each PR ref, so a PR's first run was cold.
* **Version skew:** reviewdog installs the latest golangci-lint (2.16.0 on the
  day) from GitHub releases. That is the install the Fast job's own comment
  rejects (an unpinned, not checksum-verified binary), here in a job holding
  `pull-requests: write` and `checks: write`. It disagreed with the gate's
  pinned 2.15.0 about what to report.

What changed:

* The Fast lint step asks for both outputs of its one analysis:
  `--output.text.path=stdout --output.json.path=$RUNNER_TEMP/golangci-lint.json`.
* A new `if: failure()` step, `.github/scripts/golangci-annotate.py`, turns
  the JSON into one `::error file=…,line=…,col=…` annotation per finding, so
  each finding shows on the diff at its line. The view now comes from the
  gate's own analysis.
* `code-review.yml` loses its `lint` job; `✅ Code Review — Complete` keeps
  its name and now needs only `pr-size`.

**Equivalence of the verdict (local, v2.15.0, go1.27.5).** With a planted
`unused` function the step exits 1 with and without the new flags, and the text
log is byte-identical. On the clean tree it exits 0, prints `0 issues.`, and
the converter prints nothing. The command, version, configuration, base ref
and exit code are otherwise unchanged.

**The converter is presentation only.** It runs after the verdict has already
failed; an unreadable, empty or malformed report produces one `::warning` and
exit 0. Messages and properties are escaped per the workflow-command spec, so a
finding's text cannot inject a second command. It caps at 50 annotations and
says so. Its tests (`.github/scripts/test/golangci-annotate-test.py`, run
unconditionally in the lint job) use a real v2.15.0 report; each of four
mutations — no newline escaping, no `:` escaping in properties, no cap, an
unusable report becoming an `::error` — fails them.

**Expected effect (modelled, not yet measured).** One fewer job and ≈7
runner-minutes per PR push, about 5 % of the window's runner time. Neither
gate's critical path changes, so the uncontended PR latency does not move. Under
saturation the minutes come off the shared queue.

**Rollback.** Revert the commit: the `lint` job and its summary line return.
The Fast job's extra JSON output is inert without the converter step.

### 22.7 Backlog, in the order the evidence supports

1. **Remove a level from the required path.** Folding the coverage-floor
   check into the race engine's verdict job would cut one queue wait from Fast
   (L5: 7.5 min p50, 15.8 p90 under saturation) and from main QA (290 s in the
   reference run), and save a job per run. The verdict is shared engine code
   with its own completeness contract (§14.3, §15.3), so this needs the same
   qualification as stage 5C.
2. **Demand from the agent fleet** — how many PRs push at once, and whether
   larger or self-hosted runners are worth paying for — are owner decisions.
   The model is in §22.3: latency is queue × levels while running jobs stay at
   40.
3. **Determinism**, now ≈1,150–1,310 s in CI and growing with the suite:
   per-test seams of the §19.1 kind are a long tail of asserted waits. The
   CPU side (bcrypt, PBKDF2) needs an owner decision about test seams in
   credential and sealing code.
4. Measure §22.6 on natural runs: Code Review runner time per push (expected
   ≈ 40 s, from ≈ 450 s) and, on failing lint runs, that annotations appear.

## 23. Coverage verdict fusion: the floors run where the profile is made

Status: implemented on `claude/ci-coverage-verdict-fusion` (base `d2fc865`).
§22, the December runner-saturation baseline these figures come from, is in
its own pull request; the two are independent.

### 23.1 Hypothesis

Both gates enforced the coverage floors in a job of their own: Fast
`coverage-floors` and QA `qa-coverage`. Each job needed the race verdict,
downloaded the profile the verdict had just uploaded, re-ran the producer's
usability guard, and ran `.github/scripts/coverage-floor.sh`. The script is
the only work in the job, and it takes **0.9 s** (QA run 49861023071, job
153692031348).

With 40 runners saturated, every dependency level re-enters the
account-wide queue (§22.3). So the job cost a full queue wait, a runner
start, a checkout, a Go setup and an artifact download, all to run less than
a second of work.

Running the same script on the same file in the verdict job removes one
dependency level from both gates. It changes nothing about what is
enforced.

### 23.2 Baseline (observed, 2026-12-16, 14:00–21:00 UTC)

| | Queue before the floor job | Work in the job |
|---|---|---|
| Fast `coverage-floors` (n = 46) | p50 7.5 min, p90 15.8 min | 0.4 min |
| QA `qa-coverage`, run 49861023071 | 290 s (verdict done 18:37:43, floors started 18:42:33) | 18 s: 4.5 s checkout, 9.3 s Go setup, 0.6 s download, 0.9 s floors |

### 23.3 The change

`qa-race-shards.yml` `race-verdict` now ends its coverage path with four
steps, in this order:

1. guard (unchanged)
2. upload of `${{ inputs.coverage-artifact }}` (unchanged: path
   `coverage.out`, 30-day retention, `if-no-files-found: error`)
3. qualification fault `coverage-floor-fails`, which only runs when
   `inputs.fault` names it
4. `.github/scripts/coverage-floor.sh coverage.out`, with no `if:` and no
   `continue-on-error`

A breach fails the verdict job, and so fails the caller's race job
(`test-race`, `qa-race`). Both aggregates already require that job to be
exactly `success`:
- Fast requires it on a code diff.
- QA requires it on a main push and on an audit.

The separate jobs are deleted, along with their entries in the aggregates'
`needs:` and `require-success`. QA's last justified substantive edge
(`qa-coverage → qa-race`) goes with them, so
`qaAllowedJobEdges` is now empty.

### 23.4 What is preserved, and the evidence

- **Thresholds.**
  - `coverage-floor.sh` is not modified.
  - `TestQAGateCoverage_FloorTableUnchanged` still pins global 55 and all
    13 per-file rows.
  - On the real `qa-coverage` profile of `d2fc865` (artifact 17035793036),
    the fused step's output is **byte-identical** to the retired
    `qa-coverage` job's log for that run: total 84.1 %, and every per-file
    line matches.
- **Universe, inventory, producers, skips.** The verdict, the "Registered
  tests did not skip" check and the "Every producer must have succeeded"
  check are untouched, and they run before the floors. Floors are reached
  only when all of them passed.
- **Required check names.** These are unchanged:
  - `✅ Fast PR Gate — APPROVED`
  - `✅ QA Gate — APPROVED`
  - the caller job names `Gate · go test -race (sharded)` and
    `QA · Race + coverage (sharded)`

  The two deleted jobs were never required checks.
- **Artifacts.**
  - Name, path, retention and the single producer are unchanged
    (`TestQAGateCoverage_ArtifactHasExactlyOneProducer`).
  - `security-release-gate.yml` still reads `qa-coverage` by name.
  - The fault runs **after** the upload. On a fault run, the published
    artifact is the verdict's real profile; the harness compares the bytes.
- **Audit compatibility.**
  - The fault mutates `coverage.out` only. It never touches
    `race-verdict/merged.cover.out`, which `qa-race-verdict` ships and both
    audit comparisons read (pinned).
  - The comparison jobs still run `coverage-floor.sh` on both profiles.
- **Fail-closed.** `TestQAGateCoverage_FusedTailFailsClosed` runs the
  **shipped** tail, from guard to floors, in step order and under
  `bash -eo pipefail`, against a real module that contains every file in the
  floor table. Each case fails the job:
  - the profile is missing
  - it is empty
  - it has only a mode line
  - it is not a profile
  - it has a malformed block line
  - it is incomplete (a gate-critical file is absent)
  - it is below every floor
  - the `coverage-floor-fails` fault is set

  A complete, covered profile passes the whole tail. That positive control
  is what the earlier single-file profile could not provide.

  For the last hop, the real `needs-verdict` action refuses in each of these
  cases:
  - `qa-race`: `failure` or `cancelled`
  - `qa-race`: `skipped` on the push arm
  - `test-race`: `failure`, `skipped` or `cancelled` on a code diff
- **Mutation controls.** Each of these mutations of the shipped engine fails
  the walls (number of failing tests in brackets):
  - fault moved before the upload (3)
  - `continue-on-error` on the floor step (1)
  - `|| true` on the floor step (6)
  - fault also mutating `merged.cover.out` (3)
  - floor step removed (12)
  - guard gutted (6)

### 23.5 Expected effect (inferred until the paired runs below)

- **DAG depth.** One level less on each gate:
  - Fast: classify → compile → shards → verdict(+floors) → aggregate, 5
    levels instead of 6.
  - QA's longest path loses its last level before the aggregate.
- **Runner consumption.** About 18–25 runner-s less per gate execution: one
  runner start, one checkout, one Go setup and one download. The floors'
  ~1 s moves into a job whose Go setup already exists.
- **Artifact transfers.** One download fewer per Fast code run and per QA
  non-PR run.
- **Latency.**
  - Saturated: about one queue wait, so p50 ≈ 7.5 min on Fast and ≈ 5 min
    on main QA, by the baseline.
  - Unsaturated: about 20–30 s, which is the job's own start and setup.

The paired runs on this branch are recorded in §23.6 as they complete.

### 23.6 Qualification runs (observed 2026-12-17)

| Run | Shape | What it shows |
|---|---|---|
| Fast PR [50012643475](https://github.com/KidCarmi/Culvert/actions/runs/50012643475) | fused | APPROVED. The floor step took 1 s inside the verdict job (49 s work). Post-shard queues: verdict 101 s, aggregate 110 s. End-to-end 18.9 min. |
| Fast PR [50014825755](https://github.com/KidCarmi/Culvert/actions/runs/50014825755) (#2364, main's shape) | control | The separate `coverage-floors` job cost 3 s queue + 22 s work on the critical path. End-to-end 22.0 min, set by a 1.5× slower runner on the non-root lane (1,048 s), not by the floors job. |
| Fast dispatch [50012650627](https://github.com/KidCarmi/Culvert/actions/runs/50012650627), `fault=coverage-floor-fails` | fused | The floor step failed in 1 s with 14 errors, and the aggregate refused (`test-race result=failure`). The coverage artifact uploaded first is byte-identical to `merged.cover.out` (51,796 of 63,375 blocks covered), so the fault never reached it. |
| Fast dispatch [50019403243](https://github.com/KidCarmi/Culvert/actions/runs/50019403243), `unsharded_audit=true` | fused | Same-SHA audit. Result sets are identical: 9,226 root entries, 7,497 subtests, 32/32 skipped, 147 packages. The floors verdict agrees with the reference. The comparison fails only on 9 lost / 6 gained coverage blocks (51,798 vs 51,795). |

The audit's block diff is the pre-existing class that has kept main's weekly
audit red for five weeks. Those blocks are ticker- and goroutine-timing paths
whose coverage depends on process lifetime. `idp_metadata_health.go:1018–1020`
recurs in this run too, and the rest vary run to run. The fusion cannot
produce it: the shards and the lane are unchanged, and the floor step only
reads the merged profile after the merge. Fixing that class is a separate
owner decision (isolated tests or recorded exceptions).

Both dispatches also fail the frontend job. A dispatch builds the raw branch,
which predates main's vite fix (#2356). The PR run, on the merge ref, passes.

**Measured effect.**

- **DAG depth:** one level less (observed: the floors job is gone from the graph).
- **Runner consumption:** about 25 runner-s less per code run (observed: the control's floors job, 3 s queue + 22 s work).
- **Artifact transfers:** one download less per run.
- **Unsaturated latency:** about 25 s saved on the critical path (observed).
- **Saturated latency:** one queue wait saved. Inferred, not paired. At this run's load each remaining post-shard level queued 101–110 s, and §22's baseline puts the saturated p50 per level at minutes.

**Decision: accept.**

## 24. Shard timing refresh from sharded evidence

Status: implemented on `claude/ci-shard-timing-refresh` (base `386d1b4`).
§22 (the saturation baseline) and §23 (coverage verdict fusion) are in their
own pull requests; this one is independent of both.

### 24.1 The drift (observed)

- **The file is stale.** `.github/qa-root-shard-timings.json` was derived on
  2026-09-23 (qa-gate run 35866546559). Main's plan at `d2fc865`
  (2026-12-16) put **2,987 of 9,226** root entries on the 0.181 s fallback.
  Measured, those entries took **983.5 s**; the plan assumed 541 s. One of
  them, `TestSetUIUser_ConcurrentWithTOTPMutators`, takes 68 s.
- **The plan says 422.6 s for every shard; the shards measured differently.**
  Run 49861023071 measured 508 / 670 / 423 / 471 test-seconds. The slowest
  shard was **29 % over the mean**.
- **The imbalance is systematic, not noise.** Across 80 Fast PR runs since
  2026-12-08:
  - the slowest root shard ran p50 **118 s** and p90 **210 s** above the mean
    of the four;
  - shard 1 was the slowest in 45 of 80 runs.

  The slowest shard is the critical path of the race job in both gates.

### 24.2 Why not the documented refresh (§17.8)

§17.8 adopts the timing candidate that a **passed** weekly audit publishes.
No audit has passed in the five scheduled runs:

| Date | Run |
|---|---|
| Nov 15 | 43685854422 |
| Nov 22 | 44994228107 |
| Nov 29 | 46234119470 |
| Dec 6 | 47618568925 |
| Dec 13 | 49077811692 |

So that refresh path has been blocked for at least five weeks (task 8 below).
The candidate also omits 1,445 entries the unsharded reference does not
execute (the `Fuzz*` targets).

`rootshard timings -evidence` derives the file from the shard evidence of
several **sharded** main runs: the test2json that every chunk already
records. Each entry gets its median across the runs. This is the execution
the plan balances, so no extra run is needed.

Timing data only balances shards. Inclusion still comes from the binary's
`-test.list` and the verdict's exact-partition check (§14.5). The source of
the timings therefore cannot change what runs.

### 24.3 Prediction (simulated, out of sample)

A replica of `buildPlan` (LPT, the 0.005 s floor, mean fallback) reproduces
the measured Dec 16 per-shard test-seconds exactly when given the current
file. Each candidate below was used to build a plan, and the plan was scored
on the **Dec 16** run's measured durations. The ideal is 518 s per shard.

| Timing source | Fallback entries | Shards (test-s) | Slowest |
|---|---|---|---|
| current file (Sep 23) | 2,987 | 508 / 670 / 423 / 471 | 670 |
| Dec 13 audit candidate (unsharded) | 1,445 | 490 / 498 / 554 / 530 | 554 |
| median of the Dec 13 + Dec 14 shard evidence | 0 | 515 / 523 / 517 / 518 | **523** |

The committed file is the median over three main runs: 49077811692 @
`f08d88e`, 49262994856 @ `6a2b9bf` and 49861023071 @ `d2fc865`.

- **Expected effect:** about **2.5 min off the slowest root shard** in both
  gates.
- **Runner-minutes:** unchanged; it is the same work, redistributed.
- **Fan-out:** unchanged; still 4 shards.

### 24.4 Tool change

`rootshard timings` takes exactly one of `-log` (unchanged) and `-evidence`
(comma-separated run directories). It refuses any of these:
- a run directory with no `shard-*/chunk-*.json`;
- a stream that is not test2json;
- a run with no result for the package;
- an entry reported twice in one run.

A missing entry is never silently thinned out of the file. The median takes
the mean of the middle two for an even count, is rounded to the
millisecond, and does not depend on argument order. All of this is pinned by
`cmd/rootshard/timings_test.go`.

### 24.5 Qualification (observed 2026-12-17)

**Balance.** Per-shard test-seconds:

| Run | Timing file | Shard test-seconds (0/1/2/3) | Estimate per shard | Max/mean |
|---|---|---|---|---|
| Fast PR [50014825755](https://github.com/KidCarmi/Culvert/actions/runs/50014825755) | new | 448.1 / 419.9 / 568.1 / 501.8 | 516.9 | 1.17 |
| Fast dispatch [50019403243](https://github.com/KidCarmi/Culvert/actions/runs/50019403243) (#2363) | old | 500.5 / 589.0 / 408.8 / 437.7 | 422.7 | 1.22 |
| Dec 16 sample (§24.1) | old | 508 / 670 / 423 / 471 | — | 1.29 |

The new file covers every test the shards ran, so no test fell back to the
mean estimate; the old file put 2,987 tests on it. Its remaining spread is
uniform within each shard. The median per-test actual/estimate ratio was
0.88 / 0.85 / 1.14 / 0.99, which tracks the shard totals. That spread is
runner hardware speed, which timing data cannot fix: the slowest shard landed
on a slower host.

**Equivalence.** Same-SHA audit dispatch
[50019406690](https://github.com/KidCarmi/Culvert/actions/runs/50019406690):

- **Sharded side:** all 9,226 root tests ran, with 0 failures.
- **Unsharded reference:** it did **not finish**. It hit its 40 min
  `-timeout` (root package 2,402.8 s) on a slow runner, so the automated
  comparison did not run. Nothing was hung: the test running at the timeout
  had been going for 2 s.
- **Partial comparison:** of the 7,436 root tests the reference completed,
  none differs in status from the sharded run. That includes
  `TestSSEAuthStillValid`, which passed on both sides.
- **Not compared:** the block-level coverage comparison is unverified for
  this branch.

**Finding: the unsharded reference has no headroom.** On normal runners its
root package takes 1,931–2,080 s, 80–87 % of its 2,400 s budget. It timed
out in two of the last five weekly audits (44994228107, 49077811692) and in
this dispatch. That is the "reference itself failed" mode of the red weekly
audit, separate from the timing-dependent coverage blocks. The owner approved
a 60 min reference budget with a 40 min warning (§25, #2368).

**Critical-path caveat.** Off-peak, the non-root lane, not the slowest root
shard, finishes last in 6 of the 10 runs where the two finished within
300 s of each other. Its floor is `internal/mcp/execution`. This PR shortens
the root path; end-to-end gains off-peak also need that lane shortened.
Under saturation the root path's extra queue level dominates, and the
balance gain applies.

**Decision: accept** as a balancing fix. Equivalence holds for what could be
compared. The coverage comparison stays open until a reference completes.

**Requalification with the 60 min reference budget (§25, #2368).** Dispatch
[50036815606](https://github.com/KidCarmi/Culvert/actions/runs/50036815606)
ran this branch merged with #2368 (`435ddba03`, branch `claude/qual-2364-ref60`,
not for merge). The reference **completed**: root package 2,329.7 s, under
the 40 min warning threshold (`over=0 hard-timeouts=0`). The automated
comparison ran and **failed**. Its three parts:

- **Inventory: equal.** Root tests 9,228 / 9,228 / 9,228 (reference,
  discovered, sharded), 147 / 147 packages, 7,514 / 7,514 subtests. None is
  missing from either side.
- **Outcomes: one difference.** `TestSSEAuthStillValid` passed in the
  reference and skipped in the sharded run. That is the leaked-auth skip fixed
  by #2365, which is not on this branch. `TestCAGeneration_LegacyShapePoisonedTheCache`
  agreed this time; its probabilistic skip is fixed by #2369.
- **Coverage blocks: 20 differ.** 11 blocks are covered only by the reference
  and 9 only by the sharded run; global coverage is 84 % on both. 11 of the 20
  are known flaky blocks from earlier complete audits, now pinned by
  deterministic tests on the block-pinning branches. 9 are new, in 6 places:
  `audit_persist_retry.go` 54–60 (4 blocks), `mcp_shadow_startup.go:112`,
  `ui_mcp.go:500`, `internal/authposture/ratchet.go:181`,
  `internal/policylearn/observe.go:259` and `internal/syslog/syslog.go:1292`.
  Their cause is not yet established. They are being investigated with the
  same method, and pinned if they turn out to be timing- or order-dependent.

The coverage floors passed on both sides. The only per-file difference is
`controlplane_delta.go`, 94.8 % in the reference against 95.9 % sharded, both
above its 80 % floor.

**Verdict (this run): not yet equivalent.** No test is missing or failed, and the one
outcome difference and the 11 known blocks have established causes outside
this change. The 9 new blocks are open, so equivalence is not claimed. It will be requalified with #2365, #2369 and
the block pins on one branch.

**Full same-SHA equivalence (observed 2026-12-17).** This branch was merged
with #2365, #2368, #2369 and the block pins of #2370 on
`claude/qual-full-equivalence` (not for merge) and audited repeatedly. Each
run with a complete reference was compared on inventory, outcomes, blocks and
floors:

| Dispatch | Head | Reference root | Inventory (ref/disc/sharded) | Outcomes | Blocks only in ref / only sharded | Floors |
|---|---|---|---|---|---|---|
| [50055397690](https://github.com/KidCarmi/Culvert/actions/runs/50055397690) | `d98a1fff5` | 2,386.2 s | 9,244 ×3 | identical (32/32 skips) | 2 / 0 | identical |
| [50068309980](https://github.com/KidCarmi/Culvert/actions/runs/50068309980) | `83a669f2e` | 1,999.6 s | 9,245 ×3 | identical | 0 / 1 | identical |
| [50081820109](https://github.com/KidCarmi/Culvert/actions/runs/50081820109) | `e7ed43e86` | 2,429.6 s | 9,245 ×3 | identical | 1 / 0 | identical |
| [50094844809](https://github.com/KidCarmi/Culvert/actions/runs/50094844809) | `30bb88366` | 1,866.1 s | 9,246 ×3 | identical | 1 / 5 | identical |
| [50104838708](https://github.com/KidCarmi/Culvert/actions/runs/50104838708) | `a41b06d0a` | **2,969.2 s** | **9,248 ×3** | **identical** | **0 / 0** | **identical** |
| [50125368335](https://github.com/KidCarmi/Culvert/actions/runs/50125368335) | `afd2fe0f2` | 2,046.3 s | 9,261 ×3 | identical | 0 / 0 | identical |
| [50133246193](https://github.com/KidCarmi/Culvert/actions/runs/50133246193) | `ab8daaed1` | 2,993.4 s | 9,265 ×3 | identical | 0 / 0 | identical |

Each differing block was traced to a test that reached it only by chance and
pinned in #2370 with a test that always reaches it and asserts its behaviour.
Two were leaks into the next test: a detached geo tracker and a CDR poller
whose bundle was deleted before it was joined. The others were lost races or
lock re-checks. Root inventory grows by one test per added root-package pin.

**Verdict for `a41b06d0a`: equivalent.** Run 50104838708 had:
- 9,248 root tests on all three counts, 7,522 / 7,522 subtests and 147 / 147 packages;
- identical skip sets (32), and no failures;
- zero blocks covered on only one side: 51,863 covered blocks on both, and no
  file with different coverage;
- identical floors.

Three consecutive audits (`a41b06d0a`, `afd2fe0f2`, `ab8daaed1`) were
equivalent on every dimension; the last two added 15 more pins between them.

**What equivalence does and does not mean.** It is a property of one SHA's
run. The audit compares the source-order reference against one fixed shard
plan, so the blocks that can differ are the order-dependent ones that plan
happens to expose, plus genuine timing races. Local shuffled runs sample far
more orders, so they find a superset of what CI can see:

| Round (3 shuffled non-race runs, all passing) | Seeds | Flipping blocks |
|---|---|---|
| on `a41b06d0a` | 11, 22, 33 | 16 (all pinned in #2370) |
| on `afd2fe0f2` | 11, 22, 33 | 4 new, 0 of the earlier 16 (pinned) |
| on `ab8daaed1` | 44, 55, 66 | 7 new (pinned) |

The tail does not reach zero: new seeds reach new orders. The cause is
structural. The root package holds roughly 9,000 tests over process-wide
state: `certMgr`, `statTotal`, the cluster CA, metric sinks and others that
tests set and never reset. Each pin fixes one real isolation defect and
asserts the behaviour. Adding tests changes the shard plan's neighbours, so
the weekly audit will occasionally surface a new chance-reached block. The
repeatable remedy is to run the same three-seed discovery
(`go test -shuffle=N -coverprofile`, diff covered blocks), not to relax the
comparison.

**Reference budget margin.** Two of the eight complete references took about
50 min (2,969 s and 2,993 s), leaving 607 s under the 60 min hard limit.
They are 3 % apart, and the inventory grew by 21 pins. Watch the warning
counts: if the reference approaches 55 min, the next lever is the
production-cost hashing in root tests (43 % of root CPU, an owner decision),
not a larger timeout.

**Reference budget in practice.** The reference root took 2,969.2 s (49.5 min)
in a 53.1 min job. Under the former 40 min `-timeout` and 50 min job limit,
this complete run would have failed. With §25 it completed, and the 40 min
warning fired (`over=1 hard-timeouts=0`). Reference roots across the six
complete runs: 1,866–2,969 s.

## 25. Unsharded audit reference budget (2026-12-17)

The equivalence audit compares the sharded race run with one unsharded run of
`go test -race -count=1 … -v ./...` on the same SHA, in qa-gate.yml (weekly
schedule and dispatch) and pr-fast-gate.yml (dispatch). The reference is the
baseline. If it does not finish, the audit has nothing to compare against and
fails without saying anything about sharding.

### 25.1 The defect (observed)

| Run | Reference root package | Result |
|---|---|---|
| Weekly 43685854422 | 1,985.7 s | ok |
| Weekly 44994228107 | 2,402.5 s | **timed out at 40m** |
| Weekly 46234119470 | 1,931.1 s | ok |
| Weekly 47618568925 | 2,079.5 s | ok |
| Weekly 49077811692 | 2,402.6 s | **timed out at 40m** |
| Fast dispatch 50019403243 | 2,039.8 s | ok |
| Fast dispatch 50019406690 | 2,402.8 s | **timed out at 40m** |

- **Headroom.** On normal runners the root package used 80–87 % of the 2,400 s
  per-binary budget.
- **Timeouts.** It exceeded the budget in 3 of 7 runs.
- **Not a hang.** In 50019406690 the test running at the timeout had been
  going for 2 s, and 7,436 of 9,226 root tests had completed.
- **Cause: runner speed.** The same dispatch's sharded jobs ran about 1.5×
  slower per test on one runner class (§24.5). The release gate's identical
  unsharded suite hit the same wall in November and went to a 60m test / 70m
  job budget (security-release-gate.yml, `tests-race`).

### 25.2 Change

Both reference jobs, Fast and QA, identically:

- **Per-binary `-timeout`:** 40m → **60m** (hard).
- **Job `timeout-minutes`:** 50 → **75**, which leaves room after a 60m binary
  for compile, the budget report and the upload.
- **40m kept as a performance threshold.** A new step,
  `.github/scripts/audit-reference-budget.sh <log> 2400`, runs with `if:
  always()`. It emits a `::warning::` for any package above 2,400 s and for a
  hard-timeout panic. It always exits 0.

### 25.3 What does not change

- **Sharded budgets.** The shards, the lane and the universe keep their 40m
  per-binary `-timeout`. That value is now pinned equal to the reference's
  performance threshold, and below its hard limit.
- **Every other reference flag.** `-race`, `-count=1`, `-v`, `./...`, the
  coverage profile, `TEST_SEED`, `pipefail` and `tee` are unchanged.
- **The comparison.** Inventory, outcomes, coverage blocks, the floors
  verdict and the exceptions file are unchanged.
- **Failure handling.** A failing or timed-out reference still fails its job,
  the comparison and the aggregate.
- **The warning step decides nothing.** It can neither fail a run nor rescue
  one.

### 25.4 Tests

`audit_reference_budget_test.go`:

- Pins in both workflows:
  - the 60m hard limit and the 75m job;
  - the warning step's position after the test step, its `always()` and its
    exact arguments (the log the test step tees, 2400);
  - no `continue-on-error` anywhere in the reference job;
  - the threshold below the hard limit.
- Runs the real script on `go test -v` log fixtures. Every case exits 0 and
  none emits `::error`. Warnings appear only above the threshold and on a
  timeout.

`qa_race_shards_test.go` now reads the threshold from the workflow. It
requires the shards, lane and universe to keep exactly that per-binary
`-timeout`.

Mutation controls, each of which fails a test:

- either reference back at 40m;
- the Fast and QA references drifting apart (90m);
- the QA job back at 50m;
- a shard at 60m;
- the warning step without `always()`;
- `continue-on-error` on the reference;
- the script exiting 1;
- the script emitting `::error`.

### 25.5 Qualification

Observed 2026-12-17. Dispatch
[50036815606](https://github.com/KidCarmi/Culvert/actions/runs/50036815606)
ran Fast with `unsharded_audit=true` on this change merged with the shard
timing refresh (#2364), at `435ddba03`.

- **The reference completed** under the new limit. The job took 41.7 min
  against the 75 min job limit. The root package took 2,329.7 s, which is 97 %
  of the 40 min warning threshold.
- **The advisory step** printed
  `audit-reference-budget: threshold=2400s over=0 hard-timeouts=0` and exited 0.
- **The comparison ran,** which the 40 min limit had prevented on this branch
  before (dispatch 50019406690). It failed on test-state and timing
  differences that this change does not touch (§24.5): one leaked-auth skip
  fixed by #2365, and 20 coverage blocks.

**Headroom.** This run needed no extra time, but only by 70 s. A runner of the
≈1.5× slower class would need about 3,500 s for the root package. That is over
the old 2,400 s limit and under the new 3,600 s one.

**Decision: accept.** The reference now finishes and the comparison reaches a
verdict. Full equivalence is a separate question; it is tracked in §24.5.

## 26. Phase II: integration, qualification and measured effect (2026-12-18/19)

Phase II merged the open CI portfolio into main, qualified the integrated
revision as one unit, and measured it against the §22 baseline. "Observed"
figures come from GitHub job metadata and job logs; "modelled" figures are
derived from observed numbers and have not been measured as an outcome.

### 26.1 What landed

Merged 2026-12-18 16:54–18:50 UTC, plus two follow-ups found by the
qualification. Each change was re-verified on the current main before its
merge, and each merge was pinned to the commit CI tested.

| PR | Change | Section |
|---|---|---|
| #2358 | One lint analysis per push; Fast findings annotated on the diff | §22.6 |
| #2363 | Coverage floors enforced in the race verdict job (one dependency level fewer) | §23 |
| #2364 | Root shard timings refreshed from sharded evidence | §24 |
| #2368 | Unsharded audit reference: 60 min hard budget, 40 min warning | §25 |
| #2375 | Root test binary hashes credentials at `bcrypt.MinCost`; production cost pinned | 26.2 |
| #2377 | MCP execution/events/broker tests seal at the PBKDF2 floor; production 600k pinned | 26.2 |
| #2381 | Contract discovery skips std table literals when type-checking dependencies | 26.2 |
| #2365, #2369, #2370, #2380 | Test-isolation and determinism fixes the equivalence audit needed (leaked roster admin, CA mid-flight harness, pinned coverage blocks, Chaos87 wait helper) | §24.5 |
| #2386 | Pins the feedsync coverage block that the integrated audit found | 26.3 |
| #2391 | Production fix: a graceful stop waits for the hit-counter saver's final save | 26.3 |

### 26.2 Security qualification of the cost seams

The two hashing seams lower a work factor in tests. The question each had to
answer is whether any production path can reach the lower cost.

**bcrypt (#2375).**
* The override is honoured only when `testing.Testing()` is true. A production
  binary always uses `productionBcryptCost`, whatever the override variable
  holds.
* A source wall rejects other ways to the cheap cost. Its negative control
  holds 9 violations, and the wall catches all 9: alias import, `Store`,
  `&x.Store`, method value, hard-coded cost, package-level hash, hash method
  value, cheap equaliser, equaliser value.
* Representative production cost is kept: the Security Release Gate runs the
  root package with `CULVERT_TEST_BCRYPT_COST=production`.
  * Run 50379342433 passed at production cost, with coverage at 84.4 %.
  * A local full root run at production cost took 512 s with 0 failures.

**PBKDF2 (#2377).**
* The same `testing.Testing()` gate applies, and `UseTestEncryptIterations`
  panics outside a test binary.
* A `//go:linkname` probe on a production build wrote the override.
  * Before the gate, sealing then ran at 100,000 iterations.
  * After the gate, it ran at 600,000, the production value.
* The wall also scans `.s` files.
* The one remaining bypass is building with
  `-ldflags -X testing.testBinary=1`. That requires control of the build
  itself.

**Contract discovery (#2381).**
* The discovered inventory is byte-identical before and after the change
  (5,099 rows), on both the old main and the merged main.
* A parenthesised `len`/`cap` fixture pins the guard, and a mutation of the
  guard is caught.

### 26.3 Combined qualification of the integrated revision

**`312344d8b`** (all portfolio PRs merged):

| Run | Result |
|---|---|
| QA + unsharded audit 50379334539 | Pass. 7,899/7,899 subtests; 0 missing, 0 extra; 0 blocks differ |
| Deep 50379338429 | Pass |
| Security Release Gate 50379342433 | Pass at production bcrypt cost; coverage 84.4 % |
| Fault `coverage-floor-fails` 50385644683 | Red, as required: race verdict and `✅ Fast PR Gate — APPROVED` failed |
| Fault `shard-profile-truncated` 50389332792 | Red, as required: the same two jobs failed |
| Local: whole module, shuffled | 143 packages ok |
| Local: root package | Seeds 20261218 and 777 ok |
| Local: `culvert-maint` | 12 packages ok |
| Fast + unsharded audit 50379330943 | **Fail.** Same 7,899 subtests in both runs, but one block (`internal/feedsync/feedsync.go:524.3,525.1`) was covered only by the reference |

The block is reached only when a start-up chaos test's background feed loop
calls `downloadAndParse` before the test's context is cancelled. Whether it
does so is timing, not code. #2386 pins the block with a direct test.

**`1327992c5`** (with #2386):

| Run | Result |
|---|---|
| Fast + unsharded audit 50396034104 | Pass. 9,286/9,286 root entries; 7,899 subtests; 0 missing, 0 extra; 0 blocks only in reference, 0 only in pilot, 0 lost under exception, 0 files differ; coverage 84.3 % in both; same 33 skips by name |
| QA 50396021328, Security Release Gate 50396021306, CodeQL, five E2E workflows | Pass |
| CI 50396021794, `Release · Qualify candidate image` | **Fail on arm64 only** |

**The image scan.**
* amd64 has 0 HIGH/CRITICAL findings; its build upgraded busybox to r35.
* arm64 carries busybox 1.37.0-r32, which has 6 HIGH CVEs. Alpine has not
  published the fix for aarch64. Its v3.24 `main/aarch64` index, on
  `dl-cdn`, `dl-master` and `dl-2`, still lists r32 and was last modified on
  2026-12-15. x86_64 already lists r35.
* The gate fails closed, and it stays red on `16c19bf3a` (run 50467996528).
* No finding was waived. The next main commit after Alpine publishes r35 for
  aarch64 rebuilds both architectures.

**A production defect found by the qualification (#2391).**
`TestBinaryStartup_DataPlane_RestartKeepsControlPlaneState` failed once in 60
Fast runs, with `{}` on disk. The cause:
* The hit-counter saver's final save runs in its own goroutine when shutdown
  begins.
* Nothing waited for it, so a fast stop could exit first. Up to one 5-minute
  interval of hits was lost.

A paired control confirmed the fix. With a 1 s delay injected before that
save, the real binary fails 6/6 on main and passes 6/6 with #2391.

**Not run.** The lifecycle mutation campaign was not dispatched on the final
SHA, because it would have competed for runners with the qualification itself.
It is item 6 in 26.6.

### 26.4 Measured effect against the §22 baseline

The two windows differ in load, and that difference dominates every
end-to-end number.

| Window | Fast PR runs | Mean job queue p50 | Load |
|---|---|---|---|
| Baseline, 2026-12-16 14:00–21:00 UTC | 83 in 7 h | 33.6 min | Saturated |
| Post, 2026-12-18 19:00 – 2026-12-19 09:30 UTC | 18 in 14.5 h | 0.1 min | Unsaturated |

There is no saturated post-integration sample.

**Fast PR gate** (successful first attempts of code PRs; n = 61 baseline, 13 post):

| Metric (observed) | Baseline p50 / p90 | Post p50 / p90 | Driven by |
|---|---|---|---|
| Push to green | 165.2 / 178.8 min | 20.8 / 22.9 min | Load |
| Queue along the required path | 149.3 / 164.4 min | 0.8 / 5.1 min | Load |
| Required dependency levels | 6 | 5 | #2363 |
| Work along the root path | 15.0 / 17.9 min | 12.0 / 12.5 min | #2364, #2375, #2363 |
| Slowest root shard | 11.7 / 13.3 min | 8.3 / 8.8 min | #2375, #2364 |
| Fastest root shard | 8.1 / 9.3 min | 5.8 / 6.3 min | #2375, #2364 |
| Runner time per run | 85.8 / 92.0 min | 78.0 / 80.9 min | #2363, #2375 |
| Lane the verdict waits for | root shard in 60/61 runs | non-root lane in 12/13 runs | see below |

**The binding lane moved, and the gain is hidden.** After integration the
root shards finish 11.8 min after the run is created (p50), and the non-root
lane at 18.2 min. Inside that lane:

| Package | Before | After | Cause |
|---|---|---|---|
| `internal/mcp/execution` | 616–1,065 s | 109–206 s | #2377, the PBKDF2 seam |
| `internal/contracts/surface` | 114–372 s (median ≈ 150 s) | 550–1,317 s (median ≈ 700 s) | #2331 (ADR-0066 discovery channels), merged 2026-12-18 08:35 UTC |
| `cmd/contractcheck` | 512–875 s | 541–947 s | Unchanged |

Samples of `internal/contracts/surface` before #2331 merged:
* 2026-12-16 (n = 8): 119–372 s.
* 2026-12-17/18 (n = 6): 114–186 s.
* #2331's own branch is the one exception, at 645 s.

After the merge, all 30 sampled runs, on every branch, show 550–1,317 s.

The regression is not a Phase II change, but it cancels the Phase II gain when
runners are free. The baseline's two unsaturated runs took 16.1 and 19.5 min;
post runs take 20.8 min at p50. Modelled, with that package at its pre-#2331
cost, the root path binds again and Fast finishes in about 13 min.

**Deep PR gate** (n = 49 baseline, 12 post):

| Metric (observed) | Baseline p50 / p90 | Post p50 / p90 | Driven by |
|---|---|---|---|
| Determinism (shuffle, count=2) | 21.2 / 22.7 min | 18.0 / 21.5 min | #2375 |
| Runner time per run | 26.9 min | 24.4 min | #2375 |
| Push to green | 114.1 min | 19.5 min | Load |

**Main-push QA.**
* The §22.2 reference took 68.6 min end to end, with 16.1 min of work.
* The six successful post runs took 18.1–22.0 min each.
* Determinism took 16.6–21.1 min, against 21.9 in the reference.
* The slowest root shard took 6.7–8.6 min, against 11.9.
* Runner time was 88–103 min, against 109.

**Code Review (§22.6 item 4).** Runner time is now 35 s per push at p50 (n = 23),
from about 450 s. That confirms the modelled ≈ 40 s.

**Under saturation (modelled).**
* Fusion removes one queue wait from the required Fast and QA paths. In the
  baseline, the L5 level waited 8.1 min p50 and 17.9 min p90.
* Fast also uses about 8 fewer runner-minutes per run (85.8 → 78.0), and Code
  Review about 7 fewer per push. Under saturation, those minutes come off
  every other PR's queue.
* This needs a saturated sample to confirm (26.6, item 7).

### 26.5 Not done

* **CI Admission Controller.** Neither the simulation nor the shadow mode was
  built. The design is item 3 in 26.6.
* **Lifecycle mutation campaign** on the final SHA (26.3).
* **Saturated re-measurement** (26.4).
* **#2391 got no automated review.** Codex reported its usage limit and
  CodeRabbit skips this repository. The merge rested on CI and the paired
  control.

### 26.6 Backlog, in the order the evidence supports

1. **`internal/contracts/surface` under `-race`**
   * *Cost:* about +9 min at the median since #2331 (≈ 150 s → ≈ 700 s). It now binds Fast when runners are free.
     Modelled effect of removing it: unsaturated Fast from ≈ 21 to ≈ 13 min.
   * *Next step:* profile `go test -race ./internal/contracts/surface` per
     test. #2331 added about 18,000 lines, including many fixture-driven
     `deployDiscover` tests. A repeated per-test load or type-check is the
     first hypothesis; it is not yet measured.
   * *Constraint:* this is a test-only change, and ADR-0066's discovery
     coverage and fail-closed tests must stay as they are.
   * `cmd/contractcheck`, about 10 min in the same lane, is next after it.
   * *Done 2026-12-19:* profiled and the lane order refreshed; see §27.
2. **arm64 release image.** Blocked on Alpine publishing busybox ≥ r35 for
   aarch64. If that wait drags on, the options are an amd64-only release or a
   runtime image without busybox. Both are owner decisions, and so is any CVE
   waiver.
3. **CI Admission Controller, simulation first.**
   * Replay the 2026-12-16 job metadata through a model of the 40-slot account
     queue.
   * Candidate policies:
     * a bound on concurrent Fast runs per PR author;
     * priority for main pushes and later dependency levels of runs already
       admitted;
     * deferral of advisory jobs while the queue is deep.
   * Report PR push-to-green and main QA latency for each policy.
   * Then run shadow mode: log each decision, act on none.
   * Enforcing any policy that delays a run is an owner decision.
4. **Determinism.** It still takes 18.0 min p50 in Deep and 16.6–21.1 min in
   QA. The root-package PBKDF2 opt-in, stacked on #2377 (branch
   `claude/test-root-pbkdf2-optin`), must be re-measured on the current main
   before a PR.
5. **`TestShadowExitC7_LatencyBudget`** failed on #2363 and on an unrelated
   branch on 12-10. Fix: interleave the Observe and Shadow measurements so both
   see the same machine state. Test-only.
6. **Lifecycle mutation campaign** (cap 350) on the current main, when runners
   are free.
7. **Saturated re-measurement.** The next time running jobs sit at 40, re-run
   the 26.4 level analysis on Fast and main QA, to measure the removed level
   under load.
8. **Demand from the agent fleet** (§22.7, item 2) remains an owner decision.

## 27. Non-root lane start order refresh (2026-12-19)

The non-root race lane binds the race gate. §18.5 started its longest package,
`internal/mcp/execution`, first. Since the PBKDF2 seam (§26.1) that package
takes about 2–3 min. The lane's two longest packages are now
`internal/contracts/surface` (10–14 min under `-race`, since #2331) and
`cmd/contractcheck` (10–14 min). `go test` started `surface` only when a slot
freed, 141–191 s into the lane, so `surface` ended the lane.

### 27.1 Profile (local, idle 4 vCPU, `-race -cover`)

| Package | `-race` | no `-race` | Top-level tests |
|---|---|---|---|
| `internal/contracts/surface`, before #2331 | 60 s | — | 55 |
| `internal/contracts/surface`, main 472e003b3 | 561 s | 144 s | 208 |
| `cmd/contractcheck`, main 472e003b3 | 344 s | 68 s | 66 |

* **Mechanism, both packages:** every `Discover` call runs `packages.Load`
  with `NeedDeps | NeedSyntax | NeedTypes`, so it parses and type-checks the
  fixture's whole dependency closure, standard library included, from source.
  * Under `-race`, a fixture importing `net/http` costs 1.9 s per call; one
    with no imports costs 0.07 s.
  * `surface` went from ~15 to ~105 `Discover` call sites. `contractcheck`
    has 98 gate-verdict call sites, each loading a base and a head.
  * In the CPU profile, parse plus type-check of loaded packages is the
    largest attributed cost. The rest is the race runtime's own overhead.
* **`surface` `Evidence*` tests (~140 s):** they re-fingerprint the real
  harness AST three times per mutation. That walk is 12–15× slower under
  `-race`.
* **Rejected, in-package parallelism:** four concurrent partitions of
  `surface` reach only 1.65× on an idle 4-vCPU box, because the package
  already keeps about 2 cores busy. `contractcheck` tests use `t.Setenv` and
  cannot be parallel.

### 27.2 Paired trial

* **Setup:** run 50476273048, the exact lane command on one SHA. Both arms
  started at the same moment on separate runners, 4 reps each.
  * Control: `-first internal/mcp/execution`.
  * Treatment: `-first internal/contracts/surface,cmd/contractcheck,internal/mcp/execution`.
* **Verdict, all 8 jobs (negative control):** 146 packages, 8,648 pass,
  68 skip. The (package, test, result) fingerprint is `af1065ec02e9a190` in
  every job. The "first test output" line confirms which order each arm ran.

**Observed**, lane `go test` end in s:

| Rep | Control lane end | Treatment lane end | Control ratio | Treatment ratio |
|---|---|---|---|---|
| 1 | 755.6 | 1114.4 | 1.297 | 1.115 |
| 2 | 1045.4 | 696.9 | 1.293 | 1.141 |
| 3 | 758.8 | 827.3 | 1.278 | 1.146 |
| 4 | 909.0 | 692.1 | 1.253 | 1.144 |
| Median | 834 | 762 | — | — |

The ratio columns are lane end ÷ the job's own `contractcheck` duration.
`contractcheck` starts at ~0 s in both arms, so the ratio normalizes away
runner speed.

* Runner speed dominates the raw lane end: treatment rep 1 ran on a slow
  runner, where `contractcheck` alone took 1,000 s.
* The normalized ratio separates the arms completely: control 1.253–1.297
  against treatment 1.115–1.146. A second normalizer,
  `internal/logstore`, separates them the same way.
* `surface` started at ~0 s in every treatment job, against 141–191 s in
  control.
* Started together with everything else, `surface` takes about 10 % longer
  (contention). It still outlasts `contractcheck` by 86–115 s, against
  155–227 s in control.

**Inferred:** about 11 % off the lane's `go test` time, ≈ 1.5 min at a
typical 650 s `contractcheck`. That is less than the 3.3 min the start delay
alone suggested, because of the contention above. Decision: **accept**.

### 27.3 What is left

Both long packages are CPU-bound on the dependency reload under `-race`.
Shortening the lane further needs one of these, each an owner decision:

* a process-wide cache of parsed out-of-checkout files in `surface`'s loader
  (production `discover.go`, ADR-0066);
* computing the harness base fingerprint once per comparison;
* running these two pure-analysis packages without `-race`. Their production
  code starts no goroutines, but the invariants forbid disabling race
  detection without explicit approval.

### 27.4 Prototype: process-wide parse cache (first option of 27.3)

* **Change:** `surface` parses and strips each file outside the checkout once
  per process.
  * The cache key is the file name plus a SHA-256 of the content.
  * All loads share one `token.FileSet`, so a cached tree's positions resolve
    in every load.
  * Files inside the checkout are never cached.
  * Code: `discover_parsecache.go`.
* **Measured,** local, idle 4 vCPU, `-race -cover`, main 472e003b3 against
  the prototype:

| Package | Wall | CPU (user) | Results |
|---|---|---|---|
| `internal/contracts/surface` | 561 → 346 s | 18 m 58 s → 8 m 56 s | 657/657 identical, 0 races |
| `cmd/contractcheck` | 344 → 205 s | 13 m 28 s → 5 m 19 s | 180/180 identical, 0 races |

* **Real tree:** `contractcheck surface` gives a byte-identical inventory
  (5,099 rows) and report. One run went from 30.1 s to 23.3 s.
* **Coverage:** unchanged, 86.7 % and 71.2 %.
* **Lane effect in CI:** measured after merge (#2400); see 27.5.
* **Governance:** `internal/contracts/**` is a protected path. This edit
  changes the gate's own code, so `contractcheck impact` records it.

### 27.5 Parse cache on main: paired trial (2026-12-19)

* **Setup:** run 50493444316, a trial-only workflow that was never merged.
  * Arms: main just before the cache (2631f5031, #2399's lane order already
    in place) against the merge that adds it (d6502370d).
  * Both arms ran the exact lane command with the same `-first` list, at the
    same moment, each on its own runner, 4 reps each.
* **Verdict:** "before" passed 8,648 tests and skipped 68, with fingerprint
  `af1065ec02e9a190`, the same as 27.2. "After" passed 8,652, the extra 4
  matching the cache tests #2400 added, and skipped the same 68. This
  compares counts, not test names.

**Observed** (`go test` time, s):

| | Before | After |
|---|---|---|
| Lane end, reps 1–4 | 979, 1,113, 823, 974 | 433, 589, 425, 676 |
| Lane end, median | 977 | 511 (−48 %) |
| `internal/contracts/surface` | 823–1,113 | 385–645 |
| `cmd/contractcheck` | 726–997 | 278–471 |
| Non-root lane job, wall | 14.4–19.5 min | 7.9–12.2 min |

* **Separation:** every "after" job finished before every "before" job. With
  4 reps per arm, the exact two-sided rank-test p is 2/70 = 0.029.
* **Why raw times:** 27.2 divided by an unaffected package's duration to
  cancel runner speed. That does not work here: the cache frees CPU, so every
  package sharing the runner gets faster (`internal/logstore` went from
  120–164 s to 72–111 s). The arms ran at the same moment on the same runner
  pool, so the raw comparison is the measure.
* **One main run** (QA Gate 50483434873 at d6502370d): lane job 12.7 min,
  `surface` 662 s, `contractcheck` 485 s. Against the pre-#2399 main run
  50471386681 (18.6 min, 864 s, 823 s) this is a single sample, not a
  comparison.

**Inferred:**

* The non-root lane now takes about 8–12 min, against 6.4–8.6 min for the
  root race shards in recent runs. On faster runners it no longer ends the
  race gate.
* The next race-gate reduction therefore lies in the root shards, not this
  lane.
* Together with #2399, the lane went from about 18.6 min to 8–12 min.

## 28. Root shards packed two per runner (Variant 1, 2026-12-19)

**Change.** The 4 root race shards now run on 2 runners instead of 4
(`shards-per-runner: 2`, the engine default, so the Fast and QA gates both
take it). The shards, their partition, the binary, the 40m per-process
`-timeout`, the 50 min job limit and the verdict are unchanged.

[run-root-shards.sh](../.github/scripts/run-root-shards.sh) starts each shard
of a pack as its own `rootshard run-shard` process. Each shard keeps:

* its own TMPDIR (`/tmp/r<N>`, kept short for socket paths);
* its own evidence directory (`race-shards-<N>/shard-<N>`);
* its own log (`run-shard-<N>.log`, also echoed with a `[shard N]` prefix);
* its own exit status;
* its own `qa-race-shard-<N>` artifact.

The pack's step fails if any shard fails, and only after every shard has
finished. A `RESOURCES` line records CPU, memory and pressure-stall figures;
it is diagnostic only.

**Why.** The priority is fleet throughput under the 40-runner limit. Root
tests run serially and use about 0.75 of a core each (§27 profile), so a
4-vCPU runner had spare capacity. Each extra job also costs about 2.5 min of
setup, checkout, module download and binary download, plus billing round-up.

**Rollback.** Set `shards-per-runner` to 1: one runner per shard, as before.

`cmd/cireport` reads `Race · root shard 0+1` as shards 0 and 1. A packed
shard's job time is its pack's.

### 28.1 Pilot: 5 paired runs on the same SHA

**Arms:**

* Control A: main's engine, pinned by SHA, 4 runners × 1 shard.
* Candidate B: the branch engine with `shards-per-runner: 2`.

Each pair was triggered by one push, so both arms ran the same SHA at the same
moment on the same runner pool. Each arm was a whole engine run: build, shards,
lane, universe, verdict and floors. Pairs ran one at a time so the trial never
saturated the pool.

**Runs:**

| Rep | Control A | Candidate B |
|---|---|---|
| 1 | 50499036036 | 50499035997 |
| 2 | 50500635197 | 50500635130 |
| 3 | 50502035763 | 50502035790 |
| 4 | 50503486471 | 50503486500 |
| 5 | 50504692497 | 50504692598 |

Rep 1 failed in both arms; see the qualification section below.

**Observed: verification.**

| Check | Result, every rep |
|---|---|
| Binary | Built separately in each arm, same SHA-256 (`483c5f25…` for rep 1, `eccfee71…` for reps 2–5) |
| Inventory | 13,322 (rep 1) / 13,326 tests and subtests, identical |
| Outcomes | 0 differences; pass 13,283, skip 43, fail 0 (rep 1: one failure, the same in both arms) |
| Skip sets | Identical |
| `verdict.json`, `results.json` (minus timings) | Identical, except rep 4's merged-coverage count (next line) |
| Merged coverage | 68,975 blocks in every run. Hit set identical in reps 2, 3, 5. Rep 4: one block covered in A only |
| Floors | Same verdict in every pair (all passed in reps 2–5) |

**Coverage noise in rep 4.** The block A covered and B did not is
`internal/reqlog/persist.go:197.3,198.1`. It is the window where persistence
stops between `enqueue`'s load and its lock. Control A runs disagree with each
other by 1–2 blocks across reps:

* that block was hit in 1 of 6 runs (A4 only);
* `syslog_health.go:1403.4,1404.1` was hit in A3 and B3 only.

The difference is within the control's own run-to-run variation, so it is not a
packing effect. Both blocks go to the backlog for deterministic pinning, as §12
did for earlier ones.

**Observed: cost and time** (from the jobs API).

| Rep | Billed root-shard min, A → B | Root path, min (A / B) | Gate wall, min (A / B) |
|---|---|---|---|
| 1 | 33 → 16 (−52 %) | 12.0 / 10.0 | 12.6 / 10.8 |
| 2 | 29 → 19 (−34 %) | 11.5 / 11.7 | 12.5 / 12.4 |
| 3 | 28 → 16 (−43 %) | 11.0 / 12.0 | 11.9 / 13.5 |
| 4 | 28 → 16 (−43 %) | 10.5 / 10.4 | 11.4 / 11.3 |
| 5 | 29 → 17 (−41 %) | 11.3 / 12.7 | 12.1 / 13.4 |
| **Sum / median** | **147 → 84 (−42.9 %)** | 11.3 / 11.7 (+0.6 % summed) | 12.1 / 12.4 (+1.4 % summed) |

* Root-shard runners per run: 4 → 2. Raw root-shard minutes: 139 → 79 (−42.9 %).
* Whole engine run, billed: 237 → 179 min (−24.5 %).
* Queue (job created → started): median 7 s (A) and 6.5 s (B). The pool was not
  saturated during the trial.
* Root path is run start to the last shard's end. Gate wall is run start to the
  last job's end.
* B's gate wall was longer where B's non-root lane was slower (reps 3 and 5:
  lane path 12.8 and 12.5 min vs A's 9.6 and 9.9). The lane is identical code in
  both arms, so that difference is runner speed.
* Billed time fell in every pair (5/5; one-sided sign test p = 1/32). Rep 2
  shows the spread: its B runners ran the same tests 1.22× slower overall,
  against 0.88× in rep 1.

**Observed: resources.** From the `RESOURCES` lines of B's pack jobs, reps 2–5,
on 4 vCPU / 16 GiB runners.

| Measure | Range |
|---|---|
| Mean CPU busy | 46–55 % |
| Peak CPU busy | 77–100 % |
| Peak memory used | 2.6–3.6 GiB |
| Peak combined `root.test` RSS | 1.7–2.1 GiB |
| CPU pressure stall ("some") | 21–61 s over 382–538 s (5–11 % of wall) |
| Memory pressure stall | 0 s |
| IO pressure stall | 7–11 s |

* Per-test slowdown, B over A, tests ≥ 1 s: median 0.88–1.22, p90 1.07–1.52.
  This range includes runner speed differences between arms.

**Inferred:**

* Under saturation, two fewer jobs per race run is two fewer queue waits, and
  frees about 12 runner-minutes for other jobs. Queue gains were not measured
  here.
* No material latency regression. The root path and the lane are now about
  equal, about 10–13 min each.

### 28.2 Qualification

**Timing-sensitive tests: `TestShadowExitC7_LatencyBudget`.** It sits in shard
1, packed with shard 0. Same binary, 40 runs per mode (stress run
50500882040).

| Mode | Fails | Observe p99, median (max) | Shadow/observe ratio, median (max) | Runs needing a 2nd attempt |
|---|---|---|---|---|
| Solo | 0 / 40 | 18.3 ms (74.6 ms) | 0.84× (1.67×) | 0 |
| Beside shard 0, looping | 0 / 40 | 29.1 ms (50.3 ms) | 0.82× (1.57×) | 0 |

* Contention inflates both measurements of the same run, so the ratio, the
  gated value, does not move. The 5.0× ceiling keeps a margin of more than 3×.
* Packing does not rely on the test's 3-attempt design.

**Amplified contention.** Both packs were run beside two extra CPU burners: 4
busy processes on 4 vCPU, CPU busy 91–95 %, CPU stall 153–327 s.

* Inventory and outcomes were identical to control A (13,326 tests, 0
  differences).
* Tests ran 1.38× slower (median; p90 2.5×, max 3.5×).
* The suite therefore keeps a wide margin over the 0.9–1.2× that real packing
  costs.

**Failure paths.**

| Case | Run | Result |
|---|---|---|
| A failing shard | Rep 1 | A trial-only pin without a revision comment failed shard 3 in both arms. In B, shard 2 exited 0, shard 3 exited 1 and was named, pack 2+3 failed, the verdict failed |
| A cancelled pack | 50506216227 | Cancelled mid-run. The verdict still ran (`always()`): no usable evidence for shards 0–3, `race-shard=cancelled`, failure |
| Script contract | Unit tests, `qa_race_shards_pack_test.go` | Independent TMPDIR, evidence and log; concurrent start; one failing shard fails the pack only after both finish; malformed invocations are refused. A mutation that always exits 0, and one that runs shards sequentially, are each caught |
| `cireport` names | Unit test, `TestShardJobIndices_PackedNames` | Packed names are read. Mutation to the old regex is caught |

**Fast-gate dispatches on the integration branch** (head 8b4eabb4b, the real
gate with `harden-runner` and the privileged job). Dispatches on one ref share a
cancel-in-progress group, so they ran one at a time; the first audit dispatch
was cancelled by the next dispatch and run again.

| Dispatch | Run | Aggregate | Caught by |
|---|---|---|---|
| `unsharded_audit=true` | 50509500884 | success | Audit · sharded vs unsharded, details below |
| `shard-evidence-missing` | 50507915903 | failure | Verdict: "shard 0: no usable evidence"; the 0+1 pack job stayed green, so only the evidence check could catch it |
| `shard-profile-truncated` | 50513024733 | failure | Verdict: root profile block universe differs from shard 0's |
| `producer-fails` | 50514436463 | failure | Verdict: universe has no usable evidence; producer check: `race-universe did not succeed` |
| `coverage-floor-fails` | 50515730887 | failure | Floors, after the real profile was uploaded |

The audit, against the unsharded reference on the same SHA:

* Root entries 9,306 = 9,306 = 9,306 (reference, discovered, packed run).
* Subtests 7,902 = 7,902; packages 147 = 147; skip sets identical.
* Blocks covered only in the reference: 0.
* One block covered only in the packed run (`release_api.go:774.4,775.1`).
* Floor verdicts equal.

### 28.3 Variant 2: 8 logical shards on 4 runners (2026-12-19)

**Trial.** 3 paired runs on the same SHA, after §28.4's timing refresh. Both
arms used main's engine; the only difference was `shards`.

* v1 is the current design: `shards: 4`, 2 per runner.
* v2 is `shards: 8`, 2 per runner (4 runners).

| Rep | v1 run | v2 run |
|---|---|---|
| 1 | 50523789037 | 50523789084 |
| 2 | 50525253131 | 50525253125 |
| 3 | 50526463623 | 50526463577 |

**Observed:**

| Measure (median of 3) | v1 | v2 |
|---|---|---|
| Root path (run start → last shard end) | 11.2 min | 7.4 min (−34 %) |
| Non-root lane path | 10.9 min | 8.9 min (identical work in both arms: runner speed) |
| Gate wall | 13.4 min | 9.6 min |
| Billed root-shard minutes, sum of 3 | 51 | 55 (+7.8 %) |
| Raw root-shard minutes, sum of 3 | 48.2 | 48.2 (±0) |
| Concurrent root-shard runners | 2 | 4 |
| Queue, median | 8 s | 11 s |

* Shard test-seconds: v2 shards ran 163–253 s, against 371–496 s for v1.
* Equivalence (reps 2–3, both green):
  * inventory identical (13,326), 0 outcome differences, skip sets identical;
  * 68,975 blocks in each run;
  * 2–5 blocks hit in one arm only (next section).
* `TestShadowExitC7_LatencyBudget` ratio: 0.87–1.21×.
* Rep 1 v1 failed in its verdict job, which could not fetch `qa-race-shard-0`
  (`GetSignedArtifactURL: ECONNRESET`). The artifact was uploaded intact
  (1.08 MB), and both pack jobs passed. The verdict failed closed, as it must.
  This is an artifact-service transport fault, independent of the design: the
  download count per run is the same.

**Coverage blocks that differ between arms:**

| Block | Covered in |
|---|---|
| `idp_metadata_health.go:338.4,338.79` and `339.5,340.1` | v1 only, both reps |
| `release_api.go:774.4,775.1` | v1 only, one rep |
| `geoip.go:141.3,144.1` | v2 only, one rep |
| `syslog_health.go:1449.4,1455.11` | v2 only, one rep |

The `idp_metadata_health.go` pair differed in both reps. It may depend on
which tests share a process, not just on timing. It must be pinned or
explained before an 8-shard partition is adopted.

**Inferred:**

* **Cost.** v2 costs the same raw runner time as v1. Its billed time is about
  8 % higher (round-up on twice as many jobs), and it needs twice the
  concurrent runners. v2 still beats the pre-§28 design on both axes: about
  18 billed root-shard minutes per run against about 29, and a shorter root
  path.
* **Latency.** The lane now bounds the gate. With v2, the lane ended last in
  all 3 reps, so v2's root path gain reaches the gate wall only down to the
  lane. With each pair's v1 lane held fixed, the wall gain is 1.7, 0 and
  0 min. With the v2 lanes, it is 3.7, 0.7 and 2.8 min. Expect 0–4 min,
  about 1 min typical.
* **Under saturation**, v2's two extra concurrent jobs each wait for a slot,
  which can erase that gain.

**Decision: keep Variant 1. Do not implement adaptive scheduling.**

* The strategic priority is fleet throughput. v1 holds half the concurrent
  runners for about the same runner minutes.
* The latency benefit v2 would add in a "latency mode" is bounded by the lane
  and is about 1 min typical. That is not a demonstrated benefit large enough
  to justify a scheduler.
* A capacity-aware switch has no reliable input. The 40-runner limit is
  account-wide, and a run's token sees only this repository's queue.
* A switch would also alternate between two partitions, whose coverage
  evidence is not yet block-identical (see the `idp_metadata_health.go`
  blocks).

**Revisit when** the lane drops below about 7 min. The root path then bounds
the gate again, and v2 (static, no adaptivity) becomes the latency option.

### 28.4 Timing refresh for the packed shards

**Change.** `.github/qa-root-shard-timings.json` is regenerated with the §24
tool:

```bash
rootshard timings -evidence <run>,<run>,<run>
```

The input is the shard evidence of the last three green main QA runs:

* 50496596936 @ 214d682;
* 50483434873 @ d650237;
* 50480807946 @ 2631f50.

The file had drifted after §27's lane changes and newer tests:

* It estimated 529 s per shard; shards measured about 360 s.
* The slowest shard ran 1.18× the mean (median of the 8 pilot runs).

**Prediction (out of sample).** The 8 pilot runs of §28.1 were not used to fit.
On them:

| Measure | Current file | Refreshed file |
|---|---|---|
| Slowest shard, median | 462 s | 398 s |
| Max/mean, median | 1.18 | 1.03 |

With two shards per runner, a pack ends with its slower shard, so about 1 min
comes off the root path at no runner cost.

**Qualification.** The new partition changes which tests share a process, so
same-SHA equivalence is the check, as in §24.5. It is recorded in the pull
request.

### 28.5 Backlog from §28 (ranked)

1. **Done (§29).** Pin the timing-dependent coverage blocks seen in §28.1, §28.2
   and §28.3, as §12 did for earlier ones. Every block below, plus the
   `listener.go`, `alerts` and schedule-skip sources the qualification found,
   was root-caused and corrected; same-SHA evidence is now block-identical
   across unsharded, 4-shard and 8-shard partitions:
   * `internal/reqlog/persist.go:197`;
   * `syslog_health.go:1403` and `syslog_health.go:1449`;
   * `release_api.go:774`;
   * `admin_settings.go:1256`;
   * `rewrite_identity.go:189`;
   * `internal/geoip/geoip.go:141`;
   * `idp_metadata_health.go:338–340`. Check this one first for a dependence
     on which tests share a process.
2. **Shorten the non-root lane.** Profiled in §30. Under Variant 1 the root path,
   not the lane, ends last in 3 of 4 runs, so a lane-only cut moves the gate by
   about 0–20 s. The measured cuts (under 10 % of one package) are recorded,
   not shipped. The lane matters again with Variant 2 or after a root-path cut.
3. **Artifact transport fault (owner decision).** One `ECONNRESET` from the
   artifact service fails the gate closed (§28.3, rep 1). A bounded retry of
   the download step alone would be checked by the artifact digest and by
   every verdict check, so it could not turn a failure into a pass. It is
   still a retry, which needs the owner's approval under the no-retries rule.
   Until then the gate stays fail-closed, and such a run gets its single
   allowed re-run.
4. **Variant 2. Adopted (§31).** Its evidence blocker, the
   partition-correlated `idp_metadata_health.go` block, was removed (§29); the
   owner accepted the cost trade (twice the concurrent root runners) after the
   paired trial in §31.1.

## 29. Coverage blocks pinned at their nondeterministic source (2026-12-19)

**Problem.** §28.1–§28.3 found nine coverage blocks that were hit in some
same-SHA runs and not in others (§28.5 item 1). The qualification below
found three more sources: two blocks and one time-dependent skip. A block like that makes two
correct runs disagree, so every equivalence check needs a tolerance or a human.
It also blocked Variant 2: one pair (`idp_metadata_health.go:338–340`)
differed in *every* 8-shard rep.

**Rule.** Each fix removes the source of the nondeterminism. No coverage
exclusions, sleeps, retries or relaxed assertions. Production behaviour is
unchanged. Three internals change shape with identical results:
`apiReleaseDispatch`'s wait (same replies), the syslog delivery row (a pure
function) and the alerts dedup eviction (same keys kept and charged). Each pin is checked by mutation: the
mutation must make the pin fail.

### 29.1 Root causes

| Block | Class | Root cause |
|---|---|---|
| `idp_metadata_health.go:338–340` (and the same-shaped `393–395`) | process state | Two once-per-5-min log limiters keep their stamp in a process-global atomic. The suppress arm runs only if two reaching tests share a process. |
| `admin_settings.go:1256`, `rewrite_identity.go:189` | process state | The arm needs an unreadable settings file *and* an empty, unproven live rewrite set. The rewriter's empty-set authority is sticky by design (CLU-010 R1), so any earlier test that added a rule closed the arm. |
| `release_api.go:774` | Go `select` | The handler waited on two channels that both became ready. Go picks among ready cases at random, so the branch was a coin flip. |
| `internal/reqlog/persist.go:197` | scheduling | The gate-open / nil-channel return was reached only in a narrow startup window. |
| `internal/geoip/geoip.go:141` | scheduling | The cache-hit return was reached only by a concurrent test, when one goroutine lost the race to load. |
| `syslog_health.go:1403`, `1449` | scheduling | Reached only by chaos tests racing a repoint against traffic (1449: 808 hits in one run, 0 in another); 1403 was unreached in default order. |
| `internal/alerts/store.go:1074` (found by §29.3, round 2) | Go map order | The dedup eviction skipped the key just inserted inside a `range` over the map. Go randomises map iteration, so at the cap the skip ran in about 1 call in 4,097; the tests make about 8,000 such calls, so about 14 % of runs never ran it. No test can force an iteration order. |
| `TestMatchSchedule_*` skip set (found by §29.3, round 2) | wall clock | Six schedule tests built their window from `time.Now()` and were judged by `matchSchedule`, which reads the clock again. `BoundaryEndExclusive` skipped at 00:xx–01:xx UTC (the 8-shard runs crossed midnight); `OvernightOutside` skipped outside about 02:00–21:00 UTC and so skipped in all 7 collected CI result sets; `OvernightInside` exercised a different half of the window by hour; two more raced a minute or midnight rollover; one asserted nothing. |
| `internal/mcp/runtime/listener.go:182` (found by §29.3, round 1) | scheduling | The only reacher stopped its listener in a cleanup with `t.Context()`, which is already cancelled when a cleanup runs. The drain had no budget, so `Shutdown` took the force-close arm only if the test's HTTP/2 connection had not yet gone idle. |

**IdP limiter evidence (the partition-correlated pair).** An instrumented
default-order run found 6 `TestChaos87_*` tests reaching
`noteIdPAuthzEndpointUnverified` and 5 reaching `noteIdPRecoverySuperseded`.
The first call in a process stamps the limiter; later calls within 5 min are
suppressed.

| Partition | Run | Reachers | Suppress arm (338) |
|---|---|---|---|
| 4 shards | 50525253131 | shard 0 held 2, shard 2 held 4 | hit |
| 8 shards | 50525253125 | each in its own shard | never hit |

That is a pigeonhole: 6 reachers in 4 processes always co-locate two. In 8
processes this plan happened to separate them. Timing played no part.

**Rewriter evidence.** Instrumented, both reachers
(`TestSettingsFence_PersistFailureNeverAppliesTarget`,
`TestDCRed_RWMutationPersistFailure`) used an ENOTDIR blocker path, and both
arrived with the live rewrite set already proven by an earlier test.

### 29.2 Corrections

| Block | Correction | Pin (regression test) | Mutations caught |
|---|---|---|---|
| IdP 338–340, 393–395 | `resetIdPMetadataHealthForTest` also clears both stamps, so a test's first line no longer depends on its neighbours. The counters are untouched (cumulative; tests read deltas). | `TestAuditPin_IdPLogLimitersSuppressOnlyInsideTheInterval`, `TestAuditPin_IdPMetadataResetClearsTheLogStamps`: first log, suppressed repeat (still counted), expiry, future-stamp re-arm (CHAOS-61), empty profile | always-log, negative-silences, no-reset, count-after-limit |
| admin_settings 1256, rewrite 189 | Test-only: the pin owns a fresh rewriter and an ENOTDIR path. Sticky authority stays (it is a security contract). | `TestAuditPin_UnprovenEmptyRewriteSaveMakesNoClaimOverUnreadableFile`, with readable-file and missing-file controls | keep-claim, error-as-absent |
| release 774 | `apiReleaseDispatch` waits on one wake channel closed by a `sync.Once`; after the wake, an atomic flag set before the signal decides 202 vs the pre-apply reply. The happens-before edge is the close. Same replies; cyclop 16 → ≤15. | `TestReleaseDispatch_ReplyWaitIsNotARandomSelect`: an AST wall that fails on any multi-case `select` in the handler | original code (fails at `release_api.go:769`) |
| reqlog 197 | Test drives the window directly: nil channel, open gate, 5 s watchdog. | `TestGate_OpenGateOverNilChannelReturnsUncharged` | remove the nil return |
| geoip 141 | Test drives the cache hit directly: lookup, drop the DB, repeat lookup still answers; uncached control returns empty. | `TestLookupByIP_RepeatIsServedFromTheCache` | remove the cache hit |
| listener 182 | The cleanup stops with `context.Background()`; `stop` still bounds the drain by the listener's own `ShutdownTimeout`. Instrumented: 0 reaches in 20 runs, test still 0.4 s. | `TestListener_SpentDrainBudgetForceClosesAndIsCounted` (request held in flight, spent budget: one counted force-close, phase Stopped, client fails); control `TestListener_IdleStopIsNotCountedAsACancel`. `ShutdownCancels` had no assertion before. | drop force-close, drop count, ignore caller deadline, count always |
| alerts 1074 | `evictOverCapLocked` computes the excess and calls `evictLocked`, which sets the key just inserted aside before the scan and restores it after. The scan has no branch for it. Same outcome: the key survives with its own timestamp, the same number of other keys go, only live keys are charged. | `TestDedupEviction_KeyJustInsertedIsNeverACandidate` (white-box, `over` equal to the map size, so the scan must reach every candidate; live, expired and mixed neighbours, `over=0` control); `TestDedupEviction_FloodAtTheCapKeepsEveryAdmittedKey` (64 inserts at a full cap) | keep as candidate, no restore, restore with a fresh stamp, charge dead keys, ignore `over` |
| schedule tests | Each is judged by `matchScheduleAt` at a fixed instant (`scheduleTestAt`, Wednesday 2026-12-16 UTC). No skip remains; names and assertions are kept, controls are added, `OvernightInside` covers both halves, `TimeRange_OutOfRange` now asserts. The CI skip set drops from 47 to 46 because `OvernightOutside` now runs. | Wall `TestScheduleTests_BoundsAreNotDerivedFromTheWallClock`: no root test may read `time.Now()` and call `matchSchedule`; on the previous tests it names all six | end inclusive, start exclusive, overnight AND, lost morning half (caught before only at some hours), days ignored |
| syslog 1403, 1449 | The row builder becomes a pure function `syslogFeedDeliveryRow(snapshot)`; `checkSyslogFeedDelivery` calls it. Behaviour is unchanged. | `TestAuditPin_SyslogDegradedRowSaysNeverDelivered`, `TestAuditPin_SyslogRowReportsAnEarlierTargetsLossAsHistory` | no-ever, drop-history-arm, blame-new-target |

**Local checks.**

* Each pin alone covers its block.
* Shuffled `-race` loops: geoip ×20, reqlog ×10, release ×5, IdP ×3, syslog ×3,
  rewrite ×3.
* Shuffled `-race`: listener pins ×30, `internal/alerts` ×20,
  `internal/session` ×5.
* Full root package, `internal/geoip`, `internal/reqlog`, `internal/alerts`
  and `internal/mcp/runtime`: pass.
* `golangci-lint --new-from-rev origin/main`: 0 issues. Full-tree complexity
  findings (uncapped): 52, against 53 on main; the only difference is
  `apiReleaseDispatch` leaving the list.
* `contractcheck impact`: no contract code path touched.

### 29.3 Qualification

Each audit run makes two profiles of the same SHA: an unsharded reference and
the sharded gate. The trial commit changes only `shards: 4` to `shards: 8`
(fast and QA gates, plus the shard-count test), so it runs the 8-shard
partition without deploying it; it was never merged.

**Round 1**, pins only (`b667228c1`; trial `317099290`):

| Run | Gate | Partition |
|---|---|---|
| 50545977775 | Fast | 4 shards |
| 50545979654 | QA | 4 shards |
| 50548998234 | Fast | 8 shards |
| 50546244919 | QA | 8 shards |

* Every audit: 0 blocks lost, 0 gained, 0 subtests missing or extra.
* 7 of 8 profiles hit the identical set: 56,659 of 68,977 blocks.
* One profile differed by one block: the QA 8-shard run's *unsharded*
  reference missed `internal/mcp/runtime/listener.go:182`. An unsharded run
  does not depend on the partition, so this was a new scheduling-dependent
  block, not a partition effect. It is root-caused and pinned above
  (`7c9cdf30b`), and round 2 was run on the corrected head.
* Inventory: 14,300 entries in every run, 0 outcome differences, identical
  47 skips.

**Round 2**, pins plus the listener fix (`7c9cdf30b`; trial `66d5df98a`). Two
further sources surfaced:

| Run | Gate | Partition |
|---|---|---|
| 50553664478 | Fast | 4 shards |
| 50553666105 | QA | 4 shards |
| 50556406246 | Fast | 8 shards |
| 50553708753 | QA | 8 shards |

* The listener block was identical in all 8 profiles.
* One block differed: the QA 8-shard run's sharded profile missed
  `internal/alerts/store.go:1074`, and its gate failed closed on it, as it
  must. The lane is the same in both partitions, so this was map order, not
  the partition. Fixed in `a699bf325` (§29.1).
* Both 8-shard runs reached `TestMatchSchedule_BoundaryEndExclusive` just
  after 00:00 UTC and skipped it; their references passed it. Fixed in
  `08801265e`.
* Inventory: 14,302 entries in every run (the two listener pins added), 0
  other outcome differences.

**Round 3**, all corrections (`08801265e`; trial `6d05de903`):

| Run | Gate | Partition | Root shard pairs (s) | Lane (s) |
|---|---|---|---|---|
| 50561133615 | Fast | 4 shards | 528, 555 | 584 |
| 50561135219 | QA | 4 shards | 366, 483 | 489 |
| 50563534504 | Fast | 8 shards | 237–283 | 473 |
| 50561248813 | QA | 8 shards | 208–301 | 746 |

* Every audit passed: 0 blocks lost, 0 gained, 0 subtests missing or extra.
* **All 8 profiles hit the identical set**: 56,660 of 68,978 blocks. The
  universe grew by one block, from the `evictLocked` split.
* Inventory: 14,305 entries in every run, 0 outcome differences, identical
  46 skips.
* All four ran after 00:00 UTC, the hour that had skipped
  `BoundaryEndExclusive`; none skipped it.
* The unsharded references took 1,479–2,148 s, within the §25 budget.

**Runtime.** No regression attributable to the change. The added tests take
under 0.1 s in total; `TestConnBudget_OneConnectionCannotFloodTheSharedQueue`
takes 0.49 s against 0.46 s on main. With 4 shards, root shard pairs ran
366–555 s in rounds 2–3, against 414–550 s on main. Lane wall varied 494–757 s across the compared runs
with `internal/contracts/surface` (unchanged) alone ranging 404–655 s, so
lane variance is runner speed.

**Race.** All audit and gate runs ran under `-race` and passed; the pins
passed 3–30 shuffled `-race` repetitions locally (§29.2).

**Effect.**

* Same-SHA coverage evidence is now exactly reproducible across unsharded,
  4-shard and 8-shard partitions.
* The partition-correlated block that blocked Variant 2 (§28.3) is gone, so
  the 8-shard partition is no longer excluded on evidence grounds. Variant 1
  stays the production configuration (§28.3 decision); Variant 2 is not
  deployed by this change.
* The weekly equivalence audit no longer needs a tolerance for these 12
  blocks or the schedule skip.

### 29.4 Residual watch items

* **Order-dependent block, not flipping in CI.** Three local shuffled lane
  runs (`-shuffle=on`) found one more: `internal/session/session.go:106`,
  `SigningKey`'s nil arm. Only a process's first `SigningKey` call, before any
  install, reaches it. CI's lane runs in a fixed order, so it is stable there
  (identical in every profile above), but it would move with any change to
  test order. **Pinned after the qualified merge:**
  `internal/session/signing_key_unset_pin_test.go` builds the never-installed
  state itself (no key, an engine for a nil key, as `init` leaves it) and
  restores the key and the published engine it found. Evidence, local
  `-shuffle=N` coverage of the session package: without the pin seeds 4 and 5
  miss the arm (2 of 8); with it seeds 1–6 cover it; removing the nil arm fails
  the pin; the package passes ×5 under shuffled race.
* **Environment-conditional skips.** Some tests skip on a measured condition:
  clock resolution, machine speed, a port that cannot be revived. Examples:
  `TestChaos69_DefectCostIsFlatInAuthorityLength`,
  `TestRegexRunner_BudgetIsPerString`,
  `TestRegexRunner_TimeoutRespectsFailOpenPosture`,
  `TestChaos_LegacyScanKeepsItsOwnBudget`,
  `TestChaos81_RecoveryRequiresADeliveredEvent`.
  None changed across the 11 result sets collected here. They are left as they
  are; the weekly audit's skip-set comparison detects a change.
* **Rare flips.** A block missed in about 1 run in 7, like `alerts` was, can
  pass several clean rounds. The weekly audit remains the detector. Each new
  one is root-caused and pinned as here, never tolerated.

## 30. Non-root lane profile under Variant 1 (2026-12-20)

**Question.** §28.5 item 2 said the non-root lane bounds the race gate, so
shortening it should shorten the gate. Profile the lane, find what dominates,
and measure the candidate cuts.

### 30.1 The lane is not the gate's bound under Variant 1

The race gate ends when its slower branch ends: the root path (compile, then
the two packed shard pairs) or the lane. Observed end times on main:

| Run | Lane end | Last root pair end | Ends last |
|---|---|---|---|
| 50525253131 | 18:53:26 | 18:53:09 | lane, by 17 s |
| 50528355785 | 19:24:54 | 19:25:21 | root, by 27 s |
| 50523708709 | 18:37:09 | 18:40:10 | root, by 3.0 min |
| 50519599634 | 18:00:00 | 18:00:11 | root, by 11 s |

* §28.3's "the lane now bounds the gate" was measured on Variant 2, whose
  root path is shorter. Under Variant 1, the production configuration, the
  root path ends last in 3 of 4 runs, and the lane by at most 17 s.
* **Inferred:** a lane-only cut moves the gate wall by about 0–20 s. It saves
  lane runner minutes (one per minute cut, per run), and it is the
  precondition §28.3 set for revisiting Variant 2 (lane under about 7 min).

### 30.2 Where the lane's time goes

`go test` runs about 146 packages on the lane's 4 cores; the lane step takes
about 575 s. In run 50525253131 the critical path was
`internal/contracts/surface`: started at +33 s (it is first in `-first`), ended
at +545 s (511 s), with the step ending 29 s later.

CPU profile of `surface` and `cmd/contractcheck` under `-race`, local
(4 cores, main `bb4fa6eaf`):

| Share of `surface` CPU (376 s sampled) | |
|---|---|
| `go/types` checking inside `go/packages` loads | 22 % |
| Race runtime (`__tsan_*`, `racecall`) | ≥ 23 % |
| Garbage collection | ≈ 10 % |
| Registry parse (`contracts.Parse`, YAML) | 3.2 % |

* The registry parse looked like 60 % of one test family's CPU, but over the
  whole package it is 3.2 %. Memoizing it is **rejected**: at most 3 %.
* `surface`'s 209 top-level tests run sequentially (2 call `t.Parallel`).
  The `TestLegacyExtract_*` family (43 s locally, Node subprocesses) skips in
  CI, so local per-test totals overstate CI by that much.

### 30.3 Measured cuts (local, same machine, `-race`, coverage on)

| Change to `surface` | Package time | Δ |
|---|---|---|
| Baseline | 308 s | — |
| `t.Parallel` on the 170 tests without subtests | 284 s | −8 % |
| `GOGC=400` (one sample) | 289 s | −6 % |

* Making the other 42 tests (those with subtests) parallel is not
  mechanical. `tparallel` then requires parallel subtests, which run only
  after the parent returns. `TestLegacy_FailsClosed` deletes its fixture page
  after its subtest loop, so its subtests would test a missing page and pass
  or fail for the wrong reason. Each parent needs its own review.
* Coverage hit sets were identical between serial and parallel runs (2 each).

**Decision: ship none of these now.** Each cuts one package by under 10 %,
which under Variant 1 does not move the gate (§30.1). They are recorded for
when the lane becomes the bound again.

### 30.4 What would move the gate

* **The root path.** It ends last under Variant 1. Variant 2 cut it by 34 %
  (§28.3). Its evidence blocker, the partition-correlated coverage block, is
  removed (§29). It was adopted in §31: twice the concurrent root runners
  for about +8 % raw runner time.
* **The lane, as a second step after the root path.** The structural lever is
  the 22 % `go/types` share: each discovery load type-checks the
  (body-stripped) standard library again. Loading out-of-checkout
  dependencies from export data would remove most of it, but it changes the
  contract checker's loader in a protected path (`internal/contracts/**`) and
  needs its own design and owner review.

## 31. Variant 2 proposal: paired trial on current main (2026-12-20)

**Question.** Should both gates run 8 logical root shards, 2 per runner
(4 runners), instead of Variant 1's 4 shards on 2 runners? §28.3 left this to
the owner. The trade is twice the concurrent runners for a shorter root path.

### 31.1 Paired trial

**Design.** 4 sequential reps on `897e068ba` (main after §29). Each push of
the trial branch started two race-stage-only workflows on the same commit:
`shards: 4` (v1, control) and `shards: 8` (v2). Both arms used main's engine.
The next rep started only after both arms of the previous one finished, so
the arms never competed with each other for runners.

**Observed:**

| Rep | v1 run | v2 run | Root path v1 → v2 (min) | Lane v1 / v2 | Wall v1 → v2 |
|---|---|---|---|---|---|
| 1 | 50643076151 | 50643076136 | 9.6 → 8.4 | 13.0 / 8.5 | 13.7 → 9.3 |
| 2 | 50644640751 | 50644640753 | 11.7 → 7.3 | 9.8 / 8.2 | 12.7 → 9.0 |
| 3 | 50646080053 | 50646080049 | 11.8 → 7.4 | 9.5 / 9.5 | 12.8 → 10.3 |
| 4 | 50647520248 | 50647520183 | 11.9 → 7.7 | 8.6 / 11.2 | 12.8 → 12.3 |

| Measure | v1 | v2 |
|---|---|---|
| Root path, median | 11.75 min | 7.55 min (−36 %) |
| Race-stage wall, median | 12.8 min | 9.8 min |
| Paired wall gain | | 4.4, 3.7, 2.5, 0.5 min (median 3.1) |
| Raw root-shard minutes, sum of 4 | 64.1 | 69.4 (+8 %) |
| Billed root-shard minutes, sum of 4 | 67 | 77 (+15 %) |
| Concurrent root-shard runners | 2 | 4 |
| Queue per root job | 8–14 s | 7–8 s |

* All 8 runs passed. The inventory (14,306 entries), outcomes and the 46 skips
  were identical in every run.
* Coverage: 68,978 blocks in every run. Every run's hit set was identical
  except for one block, `saas_feed_scheduler.go:155.4,156.1`. It was covered
  in one v1 run only and missed by 3 v1 and 4 v2 runs, so it does not depend
  on the partition. §31.2 pins it.

**Inferred:**

* The lane does the same work in both arms, so its spread (8.2–13.0 min) is
  runner speed. Holding each rep's v1 lane fixed, v2's gain is 0, 1.9, 2.3
  and 3.3 min (median 2.1), against the observed 3.1.
* **Fast gate.** In 27 recent green PR runs, the race stage set the gate's
  wall; lint and the other jobs ended earlier. Applying the measured root cut
  (−3.8 min) to those runs predicts a gain of 1.1 min median (0–3.8). There is
  no gain in 8 of 27 runs, because the lane already ended last there.
  Expect **about 1–3 min off a ~13 min Fast gate**, and nothing when the lane
  is slow.
* **QA gate.** No latency gain. Its wall is set by `QA · Determinism` (about
  20 min in main-push run 50571574075); the race stage ends at about 13 min.
  On the QA gate, v2 is cost only.
* **Cost.** Two more concurrent root runners per gate run. About +2.5 billed
  root-shard minutes per run (+15 %), or +8 % in raw runner time. Under the
  40-runner account limit, the extra jobs queue first, and the gain can
  disappear when the fleet is saturated.

**Why both gates, not the Fast gate alone.** Both gates are pinned to one
shard count (`qaRaceShardCount`, used by both gates' workflow tests), so a
pull request runs the partition main will run. A test that fails only when
certain tests share a process then shows up in the PR, not first on main.
The weekly equivalence audit also runs the QA partition. A Fast-only change
would break that pin and leave the PR partition unaudited. So the QA gate
pays the runner cost to keep one audited partition.

### 31.2 Coverage block pinned: `saas_feed_scheduler.go:155`

**Root cause.** This is the `run` loop's check, after the `select`, that the
context was cancelled while the loop chose a wake or a timer tick. Existing
scheduler tests end with `cancel()` while a wake or tick is still queued.
The `select` then has two ready cases, and Go picks one at random (the same
class as §29.1). The guard runs only when the random pick goes one way.

**Correction (test-only).**
`saas_feed_scheduler_cancel_pin_test.go` gives the loop a fake timer whose
`Stop` cancels the context. The wake arm calls `Stop`, so the context is
cancelled after the `select` chose the wake: exactly the
shutdown-during-wake order. The wake is the only ready case when the
`select` is entered, so the order is fixed and `run` is called synchronously:
no goroutine, sleep or timeout. The pin asserts that no refresh ran and that
the next attempt was noted only once. A control with a non-cancelling `Stop`
refreshes once.

**Evidence.**

* The pin alone covers `saas_feed_scheduler.go:155.4,156.1`.
* Removing the guard fails the pin (`refresh ran 1 time(s) after the context
  was cancelled`).
* The pin, its control and the existing `TestF3b4_Scheduler_*` tests pass
  ×20 under `-race`.
* `golangci-lint --new-from-rev origin/main`: 0 issues.

### 31.3 Decision: adopted (owner approval, 2026-12-20)

The owner approved Variant 2 on both gates after §31.1. This supersedes
§28.3's "keep Variant 1". The change itself is three lines: `shards: 8` in
`pr-fast-gate.yml` and `qa-gate.yml`, and `qaRaceShardCount = "8"`, which
both gates' workflow tests share, so a split count fails them. Same-SHA
qualification of the change (unsharded reference against the 8-shard
partition, Fast and QA) is recorded in its pull request.

* **For.** About 1–3 min (roughly 10–20 %) off the Fast PR gate in typical
  runs, with identical verification (§31.1, §29.3).
* **Against.** Twice the concurrent root runners on both gates, and +15 %
  billed root-shard minutes. The QA gate gains nothing. The gain is 0 when the
  lane is slow, and it erodes when the fleet is saturated.
* **Rollback.** Set `shards: 4` in both gates and `qaRaceShardCount = "4"`.

### 31.4 Production measurement (2026-12-21)

**Design.** Observational, not paired. Green runs created since
2026-12-19T00:00Z are grouped by their root-shard pack jobs: 2 packs means
Variant 1, 4 packs means Variant 2. Times are minutes from run start. "Lane
ends last" means the non-root lane ended at or after the last root pack.

**Observed, Fast PR gate (`pull_request`):**

| Group | n | Wall | Root path | Lane end | Lane run time | Worst pack queue | Lane ends last |
|---|---|---|---|---|---|---|---|
| v1 | 17 | 13.3 | 11.1 | 10.1 | 9.7 | 0.1 | 5/17 |
| v2, all | 20 | 14.0 | 8.7 | 12.3 | 9.6 | 0.3 | 15/20 |
| v2, outside the burst | 13 | 11.4 | 8.3 | 10.2 | — | 0.1 | 12/13 |
| v2, 2026-12-21 08:44 burst | 7 | 17.3 | 15.4 | 13.2 | — | 3.8 | 3/7 |

All values are medians. The burst is 7 Dependabot pull requests opened in the
same minute; 151 workflow runs of all kinds were created between 08:40 and
09:05.

* **Outside the burst, Variant 2 behaves as the trial predicted.** The Fast
  wall drops by 1.9 min (13.3 → 11.4), within §31.1's 0.5–4.4 min range.
* **The lane is now the bound**, in 12 of 13 runs. Its run time did not
  change (9.7 → 9.6 min), and it starts at the same point. The shorter root
  path simply exposes it. So the next cut is the lane, not the root path:
  [ADR-0067](../docs/adr/0067-contract-checker-test-loader.md) proposes one
  (owner decision pending).
* **In the burst, the root packs waited for runners** (worst pack queued 3.8
  min) and the wall rose to 17.3 min. Their run time was normal (4.8 min
  against 4.9 outside the burst).
  - **Inferred, not measured:** Variant 1, needing half the concurrent root
    runners, would have queued less in the same burst. The v1 sample contains
    no burst of this size, so the two cannot be compared directly.
  - This is the "erodes when the fleet is saturated" cost recorded in §31.3,
    now observed.
* **Billed root-shard minutes per Fast run:** 15 → 19 (median, +27 %), above
  the trial's +15 %. These runs are unpaired, so part of the difference may
  be the runs themselves.

**Observed, QA gate (`push`):**

| Group | n | Wall | Race stage | Root path | Lane end | Billed root min |
|---|---|---|---|---|---|---|
| v1 | 6 | 19.1 | 12.8 | 11.9 | 10.9 | 17 |
| v2 | 3 | 19.0 | 10.8 | 8.0 | 9.7 | 19 |

* The race stage is 2 min shorter, but the wall is unchanged, because QA is
  bounded by `QA · Determinism`. This is as §31.3 expected.

**Verdict integrity since adoption** (2026-12-20T17:32Z):

* Every completed QA push run passed. One was cancelled by the gate's
  concurrency group when the next push arrived, with no failed job.
* One Fast race verdict failed, on Dependabot's golang image bump
  (run 50762819136). `TestToolchain_OneCompilerEverywhere`, the E2E-image
  drift test and `TestToolchain_RejectsConflictingDeclarations` correctly
  rejected the image drifting from the `go.mod` toolchain. It is that pull
  request's own failure, not the partition's.

**Conclusion.** Keep Variant 2. Its gain is real when runners are free. Its
cost shows up under bursts of concurrent pull requests.

* **Candidate:** the burst is weekly and predictable, because every
  Dependabot ecosystem runs on Monday. Fewer, grouped pull requests would mean
  fewer concurrent gates.
  - Example: etcd's server, api and client modules arrived as 3 pull
    requests, because `go.etcd.io/*` has no group in `.github/dependabot.yml`.
  - This is a repository-configuration change for the owner, not part of this
    record.
* **The lane is the next lever** (ADR-0067).

## 32. The Determinism job bounds code PRs (2026-12-22)

### 32.1 What bounds what

**Observed.** In every sampled Deep PR gate run where Determinism ran (22 pull
request runs, 2026-12-21T10:35Z to 12-22T02:03Z), it was the last job to end, at
17–22 min. The next Deep job ended by about minute 5. The Fast gate's median is 11–14 min
(§31.4), so Determinism sets how long a code PR waits. On `main` it also ends
last in the QA gate, with the Maintenance Agent job 1.5–4 min behind it.

The root package is one process and accounts for almost all of the job. In a
local profile (`-count=2`, before §32.2) it took 1,075 s of wall time and 580 s of CPU, so it
waits for nearly half of its time, mostly on real production timeouts. Its
median was 661 s in the September Deep cohort and 1,002 s over 17 December
runs.

### 32.2 Adopted: CA bundles at the PBKDF2 floor in root's tests

[#2440](https://github.com/KidCarmi/Culvert/pull/2440). Four paired Deep dispatches, `main` against the change. Rule
set beforehand: adjusted time lower in at least 3 of 4, median at most −3 %.

* Adjusted for runner speed: −0.6, −12.9, −7.1, −9.7 % (median −8.4 %).
* Unadjusted: lower in 3 of 4, median −5.7 %.
* First QA run on `main` afterwards: root 835 s, against 926 s in the run
  before. One run each, so this is consistent with the trial, not proof.

### 32.3 Rejected by its rule, later adopted by the owner (§33): root in its own Determinism job

The contract would not change: each package is already its own process. The
gain would come from root no longer sharing its runner with other packages.

| Trial | Result | Status |
|---|---|---|
| [1](https://github.com/KidCarmi/Culvert/actions/runs/50943940245) | the trial workflow dropped a job that a root test reads; every job running root failed that test | invalid, discarded |
| [2](https://github.com/KidCarmi/Culvert/actions/runs/50947354530), separate runners | adjusted: 3 of 4, median 288 s; unadjusted: 2 of 4, median 45 s | not used, see below |
| [3](https://github.com/KidCarmi/Culvert/actions/runs/50950986069), same runner, order alternated | 104, 81, 91, 79 s saved; 4 of 4, **median 86 s** | decisive |

* Rule for trial 3, set beforehand and final: median saving of at least 90 s.
  **86 s misses it, so it is rejected.** The gain is real (about 9 % of the
  job) but was judged against the cost of one more runner on every
  Determinism run, which adds queueing in bursts (§31.4).
* **Trial 2 passed the letter of its rule and was not adopted.** It scaled
  times by a fixed compile job. That job varied 1.7× between runners while
  root varied about 10 %, because root mostly waits. The scaling created most
  of the "saving".
* **Method note:** do not scale a workload that waits by a CPU benchmark. Run
  both arms on one runner instead.

### 32.4 Rejected: `t.Parallel` on tests without shared state

A call-graph scan found root tests of 1 s or more that touch at most three
package variables: about 190 s per double run. The 14 best candidates were
measured alone, locally: 92 and 83 s sequentially, 31 and 31 s in parallel.

* **Saving: 56 s, against a bar of 60 s set beforehand.** It is also an upper
  bound for those tests.
* Root has no parallel tests, and some of its audit-ring assertions rely on
  that. The gain does not justify changing the convention.

### 32.5 What is left

* **Shorter waits in the slowest tests:** not pursued. They wait out real
  production limits, so shortening them means changing production code or
  weakening the test.
* **Sharding root's double run:** not pursued. Tests on different runners
  cannot expose interference with each other, which is what this job checks.
* **Moving tests out of root** (package isolation, below) is the remaining
  structural lever. Each package becomes its own process and runs beside the
  others, with the contract intact. Measured in §33.2: small.

## 33. Root on its own Determinism runner in the Deep gate (2026-12-22)

### 33.1 Decision

**The owner overruled §32.3's 90 s bar.** Trial 3 measured a median saving of
86 s (104, 81, 91, 79 s; same runner, order alternated). The bar priced one
more runner per run. The owner accepts that price for the wait on every code PR.

* **What changed.** `pr-deep-gate.yml`'s `determinism` job is a two-leg matrix:
  `root`, and `rest` (`go list ./...` minus root). The reproducible-build check
  runs once, on `rest`.
* **What did not.** Same tests, `-count=2`, `-shuffle=on`, timeout, trigger and
  aggregate entry. `go test` already ran each package as its own process, so
  the interference this job can detect is the same.
* **Fail closed.** The step refuses to run unless root is listed exactly once
  and `rest` holds every other package. `TestDeepDeterminismSplit_*` runs the
  shipped step and pins this.
* **One matrix job, not two jobs,** so trigger, command and gate wiring cannot
  drift apart.
* **Deep gate only.** It sets how long PRs wait (§32.1). `qa-determinism` on
  `main` is release evidence that nobody waits on per PR, so it is unchanged.
* **Reconsider** if Deep's queue wait grows by more than the saving.

### 33.2 Why not move tests out of root instead

A scratch prototype moved 413 root tests that reach no production function (116
files: CI, release, installer and source contracts) into two packages. All
remaining root tests kept their outcome.

* **Saving: 13 and 24 s per pass** in two local comparisons, so about 25–50 s
  per double run. That is less than this split, for a far larger change.
* **Upper bound for six production domains** (CDR, LDAP, DNS/GeoIP, admin
  listener, shutdown/drain, syslog): about 60 s per pass, from a static call
  graph. Each needs its own refactor.
* **About 90 s per pass** sits in HA and control-plane tests that reach more
  than 10,000 lines of production code. They are not practical to move.
* **Trap for any later move:** `api-contract.yml` selects root tests by name.
  19 of the 413 match, and would silently stop running there.

### 33.3 Measured on PR runs (2026-12-23)

**Observed.** Every completed `pull_request` Deep run in which Determinism ran,
from the merge of #2440 (2026-12-22T00:27Z) to 2026-12-23T06:24Z. All were first
attempts and all passed. The 10-run minimum was set before the results were
known.

| | Before (10 runs) | Split (11 runs) |
|---|---|---|
| Run start to Determinism done, median | 1,160 s | **1,011 s** |
| The same, range | 1,001–1,204 s | 882–1,087 s |
| Job time, median | 1,136 s | root 973 s, rest 326 s |
| Runner wait, median (worst) | 8 s (51 s) | root 15 s (75 s), rest 23 s (93 s) |

* **Median saving: 149 s;** 95 % bootstrap range 32–223 s. Runner wait is
  included in these times.
* **Same branch before and after:** three branches, median savings of 11, 38
  and 222 s. Their code may have changed between runs.
* **Determinism still ends last** in all 21 Deep runs, and after the Fast gate
  (512–723 s) in each. The root leg always ended last of the two.

**Inferred.**

* **The split saves time; 149 s is not its proven size.** The runs differ in
  code and runner, and the earlier ones fall into two groups (about 1,000–1,080
  and 1,160–1,200 s), so part of the gap can be which runner a job got. The
  controlled estimate stays trial 3's 86 s (§32.3), which lies inside the range.
* **§33.1's revert condition is not met.** Root's median wait grew by 7 s. The
  four longest waits of any split run (42–93 s) are not proof of a queueing
  cost, since one earlier run waited 51 s, but they are the figure to watch.

**Decision: keep the split.**

## 34. Program closeout (2026-12-23)

**Status: COMPLETE.** The program is in maintenance. Operating rules, baselines,
thresholds and reopening conditions are in
[CI-OPERATIONS](../docs/engineering/CI-OPERATIONS.md). This section is the
summary; each row links to the section that holds its evidence.

Labels used below:

* **Controlled:** paired runs on the same commit.
* **Observed:** read from Actions job times or logs of ordinary runs.
* **Estimate:** derived, not measured as an outcome.

### 34.1 Architecture: before and now

| | Before | Now |
|---|---|---|
| PR gates | Overlapping workflows, about 40–60 min of jobs (§7, estimate) | Two gates, Fast and Deep, chosen by what changed (§1) |
| Race suite | One process, run again for coverage | 8 root shards on 4 runners plus a non-root lane; coverage from the same run (§9, §13–15, §31) |
| Floors | Their own job after the verdict | Inside the verdict job, one queue wait fewer (§23) |
| Main evidence | Race ran in both QA and Security | One owner per event (§10) |
| Release | Image rebuilt on the tag; `latest` could move before the verdict (§5a) | One candidate, tested, then promoted by digest (§21) |
| Compiler | Several pins | One `go.mod` toolchain, enforced by tests (§20) |
| Drift detection | None | Weekly same-commit audit and trend report (§17) |

### 34.2 Adopted

| Change | Result | Evidence |
|---|---|---|
| Sharded race in Fast (§15) | Fast 27.7–34.6 → 11.9–12.2 min, for 11–14 more runner minutes | Observed, 8 and 2 runs |
| Lane start order (§18.5.1, §27.2) | About 7 % less Fast runner time; later about 11 % off the lane | Controlled |
| One lint analysis (§22.6) | Code Review 450 → 35 s per push | Observed (§26.4) |
| bcrypt and PBKDF2 test cost (§26.2, §32.2) | Root Determinism −8.4 % adjusted from the root PBKDF2 change | Controlled, 4 pairs |
| Contract parse cache (§27.5) | Lane −48 % | Controlled, 4 pairs |
| Two shards per runner (§28.1) | Billed root minutes −42.9 %, no material delay | Controlled, 5 pairs |
| Variant 2 (§31) | Race stage −3.1 min median; root minutes +15 % billed | Controlled, 4 pairs |
| Contract tests from export data (ADR-0067) | −75 % and −45 % for the two packages, warm cache | Controlled, local only |
| Determinism split (§33) | 86 s controlled; 149 s observed | Both |

### 34.3 Rejected

| Idea | Why |
|---|---|
| `mcp/execution` in its own job (§18.5.1) | No runner time saved, no earlier PR completion |
| Lint cache seeded from main (§22.5) | A small root edit still took 334 s of 340 s |
| Parallel contract tests, `GOGC` (§30.3) | Under 10 % of one package |
| `t.Parallel` in root (§32.4) | 56 s against a 60 s bar; weakens audit-ring assumptions |
| Moving tests out of root (§33.2) | 25–50 s for 116 files moved |
| Sharding Determinism (§32.5) | Would hide the interference it looks for |
| Adaptive scheduling (§28.3) | No reliable capacity input |
| Automatic artifact retry (§28.5) | One fault seen; failing closed is safer |

### 34.4 Performance and cost now

Observed on green first attempts. Load was low.

| Gate | n | Wall median (range), min | Runner min | Billed min | Peak jobs per run |
|---|---|---|---|---|---|
| Fast, code PR | 10 | 9.6 (8.5–11.9) | 51 | 62 | 12 |
| Deep, code PR | 10 | 17.2 (14.9–18.4) | 27 | 31 | 4 |
| Fast / Deep, docs PR | 2 | 1.1 / 0.7 | 1 / 0.3 | 3 / 2 | 1 |
| QA, main | 14 | 18.8 (16.2–22.0) | 75 | 83 | 10 |
| Security, main | 18 | 3.5 (2.5–4.3) | 10 | 15 | 9 |
| CI, main | 13 | 19.6 (16.9–22.6) | 25 | 29 | 2 |
| CI, tag release | 13 | 14.4 (12.6–15.3) | 23 | 37 | 5 |
| Security, tag | 13 | 36.9 (31.8–48.1) | 46 | 51 | 10 |

Windows: Fast and Deep from 2026-12-22T18:09Z (after the split); the others
from 2026-12-20T17:32Z (after Variant 2). Billed minutes are each job rounded
up; a public repository is not charged for them.

**Concurrency (observed).** In two busy windows (12-22 16:30–18:40Z, 728 jobs;
12-23 05:00–06:25Z, 282 jobs) running jobs touched the account limit of 40.
Queue per job was 8 s at the median, 22–26 s at p90 and 93 s at worst. On
2026-12-16 the median was 13–26 **minutes** (§22.2).

**Not measured:** the current design under sustained saturation. No such period
has occurred since. The closest is the seven-PR burst in §31.4.

### 34.5 Equivalence, race detection, determinism, contracts

* **Final audit, on main `b94abb49c`: green**
  ([51269452222](https://github.com/KidCarmi/Culvert/actions/runs/51269452222),
  dispatched for this closeout). Same commit, sharded against unsharded: 9,488
  root entries on both sides, 8,227 subtests with 0 missing and 0 extra, 32
  skips on both, and 57,371 of 69,645 blocks covered (84.5 %) with **0 blocks
  lost and 0 gained**.
* **Earlier audits of Variant 2:** 50652797147 and 50911160105, both green.
* **The scheduled audit has passed once in 13 runs:** 2026-12-20 (50591653099),
  on the 4-shard partition. The 12 before it failed, from causes since fixed
  (§24.5, §25, §29). The first scheduled audit of Variant 2 is due 2026-12-27.
  If it fails, that is a reopening condition only if the partition is the cause.
* **Race detector:** on for every shard, the lane and the reference.
* **Determinism:** every package twice, shuffled; root is still one process.
* **Contracts:** the trusted gate still runs base-branch code and never builds
  the pull request (ADR-0067). The fast loader is used only by tests.
* **Coverage exceptions:** none.

### 34.6 Fail-closed guarantees

| Guarantee | Seen working |
|---|---|
| Missing, truncated or failed shard evidence fails the gate | Fault dispatches (§26.3, §28.2) |
| A coverage breach fails the gate | Fault dispatches (§26.3, §28.2) |
| No tag or promotion without green QA **and** Security for that commit | `ad85d11ff` and `0f63dcfc3`: QA was cancelled by a newer merge, and both were refused |
| An infrastructure fault stops a release | `v1.0.617` (51263570722): the registry login timed out, so no release was made and no version tag moved |
| A re-run cannot turn a red audit green | §17.7 |
| Production binaries cannot use the cheap test hashing cost | §26.2 |

### 34.7 Limitations and accepted trade-offs

* **The production-cost hashing suite does not block a tag release.** It runs on
  the tag, next to publication. `v1.0.616` was published at 05:47Z and that
  suite went green at 06:11Z. Main's QA, which does block, uses the test cost.
  The suite detects a problem about 25 min after publication; it does not
  prevent one.
* **Open security action (owner): `v*` tag creation is not restricted.** The
  `v-tag-protection` ruleset blocks deleting and moving a tag, not creating one.
  Someone with push access can tag an arbitrary tree, and the release guard is
  read from that tree (§5a). Add the creation rule with only
  `github-actions[bot]` allowed to bypass it.
* **Installer, upgrade and catalog end-to-end runs are advisory** for a release
  (`release-evidence.txt`). Making them mandatory is an owner decision.
* **Main is guarded by a ruleset, not by required checks.** Only the owner
  account can update it, and GitHub itself does not require Fast or Deep to be
  green (§5, step 1).
* **Quick successive merges** cancel the earlier commit's QA run, so that commit
  gets no release.
* **Variant 2 doubles concurrent root runners** and loses its gain when the
  account is saturated (§31.4).
* **The trend report cannot warn yet:** its baseline has no named reviewer.

### 34.8 Backlog, classified

**Genuine blockers to closing the program: none.** The first row is the one item
with security weight; it is a repository setting, not pipeline work.

| Item | Class |
|---|---|
| Restrict `v*` tag creation (§34.7) | Maintenance (owner), do first |
| First scheduled audit of Variant 2 (2026-12-27) | Maintenance |
| Name a reviewer for `ci-perf-baseline.json` | Maintenance (owner) |
| Require Fast and Deep in the main ruleset | Maintenance (owner) |
| Group `go.etcd.io/*` in Dependabot (§31.4) | Maintenance (owner) |
| `TestShadowExitC7_LatencyBudget` | Closed: 0 failures in 80 runs (§28.2) |
| Re-measure under saturation | Deferred, until it happens |
| Lifecycle mutation campaign | Deferred |
| Admission controller, artifact retry, larger runners | Deferred; needs a [reopening condition](../docs/engineering/CI-OPERATIONS.md#7-reopening-the-program) |
| Installer end-to-end as a mandatory gate; production-cost suite before publish | Deferred, owner decision on release policy |

## Package-isolation follow-up (2026-09-30)

The new [package-isolation program](PACKAGE-ISOLATION.md) revisits current root
ownership with a fresh ADR-0037, beginning with the shutdown execution engine.
The earlier extraction and runtime phases remain complete; this is not a restart.
The pilot preserves phase/service ordering and the existing race, determinism,
coverage and release gates. Its local-test benefit is measured separately from
whole-gate/PR latency. The next focused PR owns distributed rate-limit state
before moving that engine; see the ordered acceptance criteria in the new roadmap.
