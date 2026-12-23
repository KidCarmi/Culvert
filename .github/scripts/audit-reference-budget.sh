#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# audit-reference-budget.sh — the unsharded audit reference's PERFORMANCE
# threshold, kept separate from its hard execution timeout.
#
# Usage: audit-reference-budget.sh <reference log> <warn-seconds>
#
# The reference (`go test -race -count=1 -timeout=60m … -v ./...`) has a 60m
# hard per-binary timeout so a correct run on a slow runner can complete. The
# root package used to run under 40m and the sharded jobs still hold that
# budget, so 40m stays the line at which the reference is reported as slow.
# This script reads the reference's own log and emits a ::warning:: for every
# package whose elapsed time exceeds <warn-seconds>, and for a hard-timeout
# panic.
#
# It is ADVISORY by construction: it always exits 0 and never changes the
# job's outcome. A failing or timed-out reference still fails its own `go test`
# step, and the comparison and aggregate still refuse it. Nothing here can turn
# a red reference green. (roadmap/CI-REDESIGN.md §25)
# ─────────────────────────────────────────────────────────────────────────────
set -uo pipefail

LOG="${1:-}"
WARN="${2:-}"

if [[ -z "$LOG" || ! "$WARN" =~ ^[0-9]+$ ]]; then
  echo "::warning title=Audit reference budget::usage: audit-reference-budget.sh <log> <warn-seconds>; no budget check ran"
  exit 0
fi
if [[ ! -s "$LOG" ]]; then
  echo "::warning title=Audit reference budget::reference log $LOG is missing or empty; no budget check ran"
  exit 0
fi

# go test's per-package summary lines: "ok  \t<pkg>\t<N>s…" or "FAIL\t<pkg>\t<N>s".
slow=$(awk -v warn="$WARN" '
  ($1 == "ok" || $1 == "FAIL") && $3 ~ /^[0-9.]+s$/ {
    s = $3; sub(/s$/, "", s)
    if (s + 0 > warn + 0) printf "%s %s %s\n", $1, $2, s
  }' "$LOG")

count=0
while read -r result pkg secs; do
  [[ -z "${pkg:-}" ]] && continue
  count=$((count + 1))
  echo "::warning title=Audit reference budget::${pkg} took ${secs} s (${result}), above the ${WARN} s performance threshold; the hard limit is the reference's -timeout"
done <<< "$slow"

timeouts=$(grep -c '^panic: test timed out after' "$LOG" || true)
if [[ "${timeouts:-0}" -gt 0 ]]; then
  echo "::warning title=Audit reference budget::${timeouts} test binary(ies) hit the hard -timeout; the reference failed and the audit cannot pass"
fi

summary="audit-reference-budget: threshold=${WARN}s over=${count} hard-timeouts=${timeouts:-0}"
echo "$summary"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  echo "$summary" >> "$GITHUB_STEP_SUMMARY" || true
fi
exit 0
