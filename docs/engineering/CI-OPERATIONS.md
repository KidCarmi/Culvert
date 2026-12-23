# CI operations and maintenance

The CI Redesign program is closing ([closeout](../../roadmap/CI-REDESIGN.md#34-program-closeout-2026-12-23)).
This is the maintenance guide. The history and the evidence stay in
[CI-REDESIGN](../../roadmap/CI-REDESIGN.md); workflows and their tests win over
this page if they disagree.

**Owner:** the repository owner. **Default answer to a CI speed idea: no**, unless
a condition in [Reopening](#7-reopening-the-program) is met.

## 1. Keep as is

| Decision | Where | Why |
|---|---|---|
| Variant 2: 8 root race shards, 2 per runner, in both gates | §31 | Shorter Fast gate; the PR runs the partition main runs |
| ADR-0067: export-data loader in contract tests only | [ADR-0067](../adr/0067-contract-checker-test-loader.md) | The trusted gate still never builds pull request code |
| Deep Determinism split: `root` and `rest` | §33 | It sets how long a code PR waits |
| No automatic retries, no adaptive scheduling | §28.3, §28.5 | A retry can hide a flake; a scheduler has no reliable input |

## 2. Baselines and thresholds

Observed on successful first attempts, in minutes from run start to last job.
Load was low: these are not saturated figures. Billed is each job rounded up
to a minute. GitHub does not charge for it on a public repository.

| Gate | Window from | n | Wall median (range) | Runner min | Billed min | Investigate above |
|---|---|---|---|---|---|---|
| Fast, code PR | 12-22 18:09Z | 10 | 9.6 (8.5–11.9) | 51 | 62 | 12.0 |
| Deep, code PR | 12-22 18:09Z | 10 | 17.2 (14.9–18.4) | 27 | 31 | 21.5 |
| QA, main push | 12-20 17:32Z | 14 | 18.8 (16.2–22.0) | 75 | 83 | 23.5 |
| CI, main push | 12-20 17:32Z | 13 | 19.6 (16.9–22.6) | 25 | 29 | 24.5 |
| CI, tag release | 12-20 17:32Z | 13 | 14.4 (12.6–15.3) | 23 | 37 | 18.0 |
| Security, tag | 12-20 17:32Z | 13 | 36.9 (31.8–48.1) | 46 | 51 | 46.1 |

* **Threshold: median × 1.25, exceeded by the 3 newest comparable runs in a
  row.** One slow run is runner speed, which varies up to 1.7× (§32.3).
* It is advisory and never fails a gate.
* `.github/ci-perf-baseline.json` is still `provisional`, so the weekly trend
  reports numbers but cannot warn. It needs a named human reviewer (§17.7).
  Until then, compare by hand with this table.

**When a threshold is crossed:** check the queue first (section 5), then the
slowest shard, then the lane's slowest packages. Look for a new expensive test
before looking at the pipeline.

## 3. Weekly equivalence audit

`qa-gate.yml` runs it on Sundays at 06:23 UTC; `ci-perf-report.yml` judges it at
09:43 UTC. It runs the suite once unsharded and once sharded on the same commit.

* **Must hold:** the same tests, outcomes and skips; no covered block lost; the
  same floor verdicts; `.github/qa-root-shard-coverage-exceptions.json` empty.
* **Red trend job** (`failed`, `missing` or `stale` past 8 days): triage within
  one working day.
* **Never re-run a red audit to make it green.** The trend does not count
  re-runs. Fix the cause; the next first attempt must pass.
* **Also dispatch one** (`unsharded_audit=true`) for a change to the shard
  count, the race engine, the partition tool or the timing file.

## 4. Coverage nondeterminism

A block that is covered in one arm only has a cause: a `select` with two ready
cases, map order, wall-clock time, or state left by another test (§29.1).

1. Find the block in `comparison.json`.
2. Add a test that reaches it deterministically, and prove that removing the
   production line fails that test.
3. Do not add an exception, a tolerance or a retry.

## 5. Runner saturation

The account runs at most 40 hosted jobs at once, across all workflows. Reaching
40 briefly is normal; waiting is the problem.

| Signal | Normal (12-22/23) | Saturated (12-16) |
|---|---|---|
| Queue per job, median | 8 s | 13–26 min |
| Queue per job, p90 | 22–26 s | up to about 50 min |

* **Act when** the median queue stays above 2 minutes for an hour.
* **First action: reduce demand.** Open or update fewer pull requests at once,
  batch dependency updates. Do not change the pipeline.
* **Merging quickly has a cost.** A second push to main cancels the first
  one's QA run, so the first commit is refused a tag and its CI run shows red.
  That is the release gate working. The next commit's release contains both.
  Merge related work as one batch.

## 6. Shard timings and rollback

**Refresh `.github/qa-root-shard-timings.json` when** the slowest shard exceeds
1.25× the mean shard in 3 QA runs in a row. Use
`rootshard timings -evidence <run>,<run>,<run>` with the last three green main
runs, then dispatch one audit on the pull request. Never edit it by hand, and
do not refresh on a calendar.

| To undo | Do this |
|---|---|
| Variant 2 | `shards: 4` in `pr-fast-gate.yml` and `qa-gate.yml`, and `qaRaceShardCount = "4"` |
| Determinism split | Revert `f7932d887` |
| ADR-0067 loader | Revert `6ceb75c` (tests only) |
| Coverage floors in the verdict job | Revert per §23 |
| Build-once release | §21.6; a missing candidate already needs an owner-authorized rebuild |

A rollback of the first four is a normal pull request with one audit dispatch.

**Infrastructure faults** (artifact download, registry login) fail closed. Read
the log, confirm it is transport, and re-run the failed jobs once. A second
failure is a defect.

## 7. Reopening the program

Reopen only if one of these is shown with run links:

1. A gate passed when it should have failed, or a release published without its
   mandatory evidence.
2. The audit loses a test or a covered block because of the partition itself.
3. A median stays above its section 2 threshold for 2 weeks, and the cause is
   the pipeline, not a new test or the queue.
4. Median queue above 2 minutes on 5 working days in 2 weeks, after demand was
   reduced.
5. GitHub changes runner size, the concurrency limit or pricing.
6. Root determinism passes 80 % of its test timeout.

Anything else is maintenance.
