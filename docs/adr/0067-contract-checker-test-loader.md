# ADR-0067: Contract-checker test runs load dependencies from export data

- Status: **Accepted**, 2026-12-21: the owner chose the test-only
  export-data mode (owner decision 1). The trusted gate's "never built" rule
  stands unchanged (decision 2). The implementation is in the same pull
  request, in a protected path (`internal/contracts/**`). The owner authorized
  that change and its merge once qualified (decision 3).
- Proposed 2026-12-20.
- Numbering: ADR-0066 is the highest file on main at `aa79997f9`, and no open
  pull request adds an ADR above it.
- Builds on:
  - ADR-0066 and its trust model:
    [MANAGEMENT-SURFACE-CONTRACT.md §10](../engineering/MANAGEMENT-SURFACE-CONTRACT.md#10-ci-integration-architecture-deliverable-9)
    and the package doc in `internal/contracts/surface/doc.go`;
  - the lane profile and the Variant 2 trial,
    [CI-REDESIGN §30–§31](../../roadmap/CI-REDESIGN.md#30-non-root-lane-profile-under-variant-1-2026-12-20).

## Context

**The lane now bounds the gate.** Under Variant 2 (8 root shards on 4 runners,
adopted in CI-REDESIGN §31), the non-root race lane ended last in 3 of 4
paired trial reps. The lane's longest packages are `internal/contracts/surface`
(511 s in CI run 50525253131) and `cmd/contractcheck`.

**Where their time goes.** Every discovery load is `packages.Load` with
`NeedDeps`. That makes go/packages type-check every dependency from source,
the standard library included, on every load: per test fixture, per product,
per build variant. Bodies are already stripped and parsing is cached
(`discover_parsecache.go`). Type-checking is not cached: `go/types` is 22 % of
`surface` CPU under `-race` (CI-REDESIGN §30.2).

**The trust boundary.** The real gate, `.github/workflows/product-contracts.yml`,
is `pull_request_target`. It runs a checker built from the base branch on the
pull request's tree under `./pr`. Three documents say that tree is never built:

- the workflow header: "only ever READ (parsed, diffed); nothing from it is
  built or executed";
- `surface/doc.go`: "nothing from it is built, generated or run";
- MANAGEMENT-SURFACE-CONTRACT §10: "never built, never executed".

## The prototype, and what it showed

The prototype dropped `NeedDeps` everywhere. go/packages then loads the
analysed module from source and every other package from compiler export data
(`go list -export`).

Three additions keep it complete and fail-closed:

1. **Local replaces become roots.** Every `replace` in the module's `go.mod`
   that points to a directory inside the checkout becomes an extra
   `<module>/...` pattern. Without this, `third_party/saml` (the
   `github.com/crewjam/saml` replace) would arrive as export data and escape
   analysis. `modfile.Parse` must be used: `ParseLax` drops `replace`
   directives. The prototype's first version used `ParseLax`, and check 2
   stopped it.
2. **Fail-closed syntax check.** Any reached in-checkout package without syntax
   or type information is an error, never a silently skipped package.
3. **Main check scoped.** The "every `package main` is a declared product"
   check skips the extra roots, so they do not add their mains. (The
   implementation scopes it by module, not directory; see Decision 2.)

Observed (local, 4 cores, toolchain from `go.mod`):

| Measure | Today (`NeedDeps`) | Export data |
|---|---|---|
| Real-tree `contractcheck surface -inventory` | 5,104 lines | byte-identical, report identical |
| Real-tree run, warm cache | 26.9–27.4 s | 24.0–24.5 s |
| Real-tree run, empty cache | — | 166 s (compiles 7 variants) |
| `go test -race ./cmd/contractcheck`, warm | 210–213 s | 53–54 s (−75 %) |
| `go test -race ./cmd/contractcheck`, empty cache | 217 s | 99 s (−54 %) |
| `go test -race ./internal/contracts/surface`, warm | 278–292 s | 154–160 s (−45 %) |
| `go test -race ./internal/contracts/surface`, empty cache | 321 s | 215 s (−33 %) |

Both arms passed every test in every run. Runs were sequential on one
machine: 2 warm runs and 1 empty-cache run per arm, with prebuilt test
binaries and `GOTOOLCHAIN=local`, so fixture `go list` calls used the same
compiler. These are local figures; CI runners have about the same core count,
but they are not a CI measurement.

**The finding that rules the prototype out as written.** `go list -export`
compiles every package it lists, the analysed roots included. An empty-cache
`go list -export -deps ./internal/session` left 987 compile outputs, with an
export file for each in-checkout package. In `product-contracts.yml` that is
the pull request's code, built inside the trusted job. That crosses the
boundary above.

## Decision

Split by where the loader runs. The trusted gate is unchanged. The test suites
get the fast loader.

1. **Default: today's loader.** `NeedDeps`, everything type-checked from
   source. This is what the `contractcheck` binary does, including in the
   trusted job. Nothing in that job changes: no compilation of PR code, no new
   cache, same run time.
2. **Test mode: export data.** `surface.Options.DepsFromExport`, off by
   default, selects the prototype's loading (`discover_exportdeps.go`): no
   `NeedDeps`, local replaces as roots, and the fail-closed syntax check. All
   of it runs only in this mode; with it off, the code path is today's.
   - **An empty load is repeated by the default loader.** In this mode
     go/packages drops a `go list` failure, because a failed build must not
     stop a load. An unsupported platform therefore returned no packages and
     no error, and discovery failed one step later with a misleading reason.
     Comparing coverage between the CI arms exposed this; every test passed.
   - **The main check is scoped by module, not by directory.** A package
     counts only if go/packages marks its module as the main module.
   - The prototype's directory rule was wrong: `third_party/saml` lies *under*
     the repository root, so a `package main` inside a replaced module would
     have counted. The real tree hid this because saml has none. The
     differential fixture below has one, and it caught the bug.
3. **Only tests turn it on.**
   - `internal/contracts/surface` tests set it in `testOptions()`, beside
     `skipEvidence`.
   - `cmd/contractcheck` passes `surfaceDepsFromExport`, a package variable
     only its `TestMain` sets, like `surfaceVariants`.

   The field is exported because `cmd/contractcheck` is another package.
   `TestDepsFromExport_OnlyTestsSetIt` parses every non-test Go file in the
   repository. It fails on any assignment, literal, address-of, positional
   `Options` literal or reflection string that could turn the mode on. The
   only exception is the one pass-through of `surfaceDepsFromExport`. A
   detector control covers each pattern, and the test's non-vacuity check
   requires that pass-through to be found exactly once.
4. **The two loaders must agree** (`discover_exportdeps_test.go`).
   - **Code that compiles: identical inventories, every `Inventory` field.**
     Covered: the `ncrepo` fixture; an in-checkout `replace` whose only
     setting is read inside the replaced module, which has its own
     `package main`; an out-of-checkout `replace`; a broken import; build
     constraints over four variants (file suffixes, `!linux`, a tag, an arm64
     file inside the replace); a dependency that does not compile.
   - **Code that does not compile: the same declarations and at least the
     default loader's issues.** The export mode can add the compiler's own
     report of the same error.
   - **A `go list` failure: the default loader's own error, word for word.**
   - **A `vendor` directory: refused.** It is in-checkout source that has no
     root here. The default loader analyses it. Nothing in this repository
     vendors, and the trusted job resolves with an explicit `-mod`.
5. **Negative controls.**
   - With the replace roots removed, test mode refuses the load with the
     fail-closed error; it does not return fewer declarations.
   - The command's end-to-end test of the shipped registry
     (`TestSurface_ShippedVariantsEndToEnd`) runs the default loader, as the
     trusted workflow does.

**Why this and not the prototype as written:** the trusted job is not on the
PR's critical path. It takes about 1.3 min and runs in parallel with the Fast
gate. Changing a documented trust boundary to speed it up buys no latency.
It would also cost time there: the job's cache is deliberately isolated
(`GOCACHE` in `runner.temp`), so export data would always be built from
scratch. The local empty-cache figure, 166 s against 27 s, suggests about 1.3 →
3.6 min (inferred, not measured in CI).

## Alternatives

| Option | Why not chosen |
|---|---|
| Keep today | The lane is the gate's bound under Variant 2, and these two packages are its longest work. |
| Export data everywhere, the prototype as written | Builds PR code in the trusted `pull_request_target` job, and makes that job slower (see above). Only the owner can change that boundary, and nothing here needs it changed. |
| Export data for out-of-checkout packages only, in every run | go/packages cannot ask for export data on some packages and source on others, so this needs a custom loader in protected code. It still compiles PR-chosen third-party modules (the job resolves with `-mod=mod`) in the trusted job. |
| One process-wide cache of type-checked standard-library packages | Compiles nothing and keeps one loader. go/packages has no importer hook, though, so this means writing our own type-checking driver: the largest change in protected code. This is the fallback if the owner rejects a test-only mode. |
| Run the contract suites without `-race` | Forbidden: race detection is not reduced. |
| `t.Parallel`, `GOGC=400` | Measured in CI-REDESIGN §30.3: under 10 % each. |

## Consequences

- **Trusted gate:** no change in code path, trust model, cache or run time.
- **Test lanes:** `go list -export` compiles the fixtures and the standard
  library. Those lanes already build and run PR code under `go test`, so no
  boundary moves. On an empty cache the standard library is compiled once per
  job; the empty-cache figures above include that cost.
- **Two loaders in one protected package.** Production's loader is exercised by
  the trusted gate on every pull request, against the real tree, and by the
  differential test. Most fixture tests exercise test mode. The risk is that
  the two loaders drift; the differential test is the guard.
- **Stricter in test mode.** On the first variant, load errors are reported for
  every loaded package. That now includes the extra replace roots, so a broken
  replaced module fails instead of passing. This is the fail-closed direction.
- **Gate gain:** measured, see [CI results](#ci-results-2026-12-21).

## Owner decisions

1. **Taken, 2026-12-21:** the test-only export-data mode.
2. **Taken:** the trusted gate's "never built" rule stands as written.
3. **Taken, 2026-12-21:** implement in `internal/contracts/**` and merge when
   fully qualified.

## CI results (2026-12-21)

**Design.** The Fast PR gate was dispatched on `main` and on this branch at
the same time, one round after another. The arms share the same `main` commit
and differ only by this pull request's files. The acceptance rule was written
down before any timing was read: the lane shorter in at least 2/3 of valid
rounds, with a median saving of at least 30 s.

**Observed** (seconds, branch minus `main`; lane is the non-root lane's job
time, wall is the whole gate):

| Round | Runs (`main` / branch) | Lane | Gate wall | Untouched packages | Lane, speed-adjusted |
|---|---|---|---|---|---|
| 1 | 50888309950 / 50888313933 | 761 → 552 (−209) | 855 → 661 (−194) | −11 % | −19 % |
| 2 | 50891053334 / 50891057479 | 492 → 561 (+69) | 689 → 669 (−20) | +47 % | −23 % |
| 4 | 50902958014 / 50902961961 | 587 → 459 (−128) | 696 → 667 (−29) | +1 % | −23 % |
| 5 | 50905307327 / 50905311124 | 784 → 537 (−247) | 896 → 688 (−208) | −13 % | −21 % |
| 6 | 50908224927 / 50908229782 | 594 → 411 (−183) | 686 → 587 (−99) | −19 % | −14 % |
| **Median** | | **−183** | **−99** | | **−21 %** |

* **Runner speed is the main confounder.** "Untouched packages" is the median
  change of five lane packages this pull request does not affect. A negative
  value means the branch drew the faster runner. The branch did so in 3 of 5
  rounds, so the raw medians flatter it. The adjusted column divides that out;
  it is an estimate, because those packages also share cores with the contract
  suites.
* **Round 4 is the cleanest comparison:** equal runner speed, lane −128 s.
  The gate wall fell only 29 s there, because golangci-lint then ended last.
  When lint or the root path bounds the gate, a shorter lane does not show.
* **Round 3 is excluded:** `main` moved during it, so the arms differed by more
  than this pull request.
* **Rounds 4–6 ended red on both arms** for one unrelated reason: an npm
  advisory (parse5, GHSA-wp8c-jm64-5g84) began matching mid-trial and failed
  `main` too. Every race job was green on both arms.
* Rounds 1–2 ran the code before the `go list` fix in Decision 2, which only
  runs when a load returns nothing.

**Equivalence, every valid round:**

* The inventory differs only by the tests this pull request adds (8 in rounds
  1–2, 13 in rounds 4–6). Outcomes are identical, with the same 46 skips.
* No coverage was lost outside this pull request's files (69,216 blocks). One
  block, `discover_iface.go:172`, is newly covered by the added tests.

**Local, `-race`, prebuilt binaries, alternating arms:**

| Suite | `main` | Export data |
|---|---|---|
| `surface`, warm | 371–379 s | 211–220 s |
| `surface`, empty cache | 401 s | 287 s |
| `contractcheck`, warm | 260–274 s | 76–85 s |
| `contractcheck`, empty cache | 313 s | 108 s |

The QA gate's wall does not change: `QA · Determinism` bounds it, and the root
package alone takes 16–18 min of that job.
