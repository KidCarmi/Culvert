#!/usr/bin/env bash
# Run one or more root race shards CONCURRENTLY on this runner, one
# independent `rootshard run-shard` process per shard (CI-REDESIGN §28).
#
#   run-root-shards.sh <build-dir> <evidence-root> <commit> -timeout <d> <shard>...
#
# Every shard keeps what it had alone on a runner: its own process, its own
# TMPDIR, its own evidence directory and its own exit status. The evidence for
# shard N goes to <evidence-root>/race-shards-N/shard-N — the same shard-N/
# layout the verdict reads — so each shard still uploads as its own artifact.
# A shard's full output is kept in <evidence-root>/race-shards-N/run-shard-N.log
# and echoed to the job log with a "[shard N] " prefix.
#
# The script fails when ANY shard exits non-zero; every shard still runs to
# completion first (a failure is never retried and never cancels a sibling,
# the same contract as `fail-fast: false` across runners).
#
# While the shards run, a sampler records memory, CPU and pressure-stall
# figures for the runner and prints one RESOURCES line at the end. It only
# reads /proc; it never decides the outcome.
#
# RS_TMP_ROOT (default /tmp) is where each shard's TMPDIR is created, as
# <RS_TMP_ROOT>/r<N>: short on purpose, so socket paths under t.TempDir()
# stay within the platform limit. RS_SAMPLE_SECONDS (default 5) is the
# sampling interval. Both exist for the script's own tests.
set -euo pipefail

# -timeout is spelled as run-shard's own flag, so the workflow line carries
# the per-binary budget visibly (qa_race_shards_test.go reads it there).
if [ "$#" -lt 6 ] || [ "$4" != -timeout ]; then
  echo "usage: $0 <build-dir> <evidence-root> <commit> -timeout <d> <shard>..." >&2
  exit 2
fi
build=$1 root=$2 commit=$3 timeout=$5
shift 5
tmproot=${RS_TMP_ROOT:-/tmp}
interval=${RS_SAMPLE_SECONDS:-5}

seen=" "
for s in "$@"; do
  case "$s" in ''|*[!0-9]*) echo "::error::shard index must be a non-negative integer, got '$s'" >&2; exit 2 ;; esac
  case "$seen" in *" $s "*) echo "::error::shard $s listed twice" >&2; exit 2 ;; esac
  seen="$seen$s "
done

# ── resource sampler ──────────────────────────────────────────────────────
psi_total() { # $1=cpu|memory|io, $2=some|full → cumulative stall µs (0 if unsupported)
  awk -v k="$2" '$1==k { for (i=2;i<=NF;i++) if ($i ~ /^total=/) { sub("total=","",$i); print $i; f=1 } } END { if (!f) print 0 }' \
    "/proc/pressure/$1" 2>/dev/null || echo 0
}
cpu_jiffies() { awk '/^cpu / { idle=$5+$6; t=0; for (i=2;i<=NF;i++) t+=$i; print t, idle; exit }' /proc/stat; }
sample() {
  local used rss
  used=$(awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} END {print t-a}' /proc/meminfo)
  rss=0
  for f in /proc/[0-9]*/status; do
    # Only the shards' test binaries: root.test is what the plan runs.
    awk '/^Name:/ {n=$2} /^VmRSS:/ {r=$2} END { if (n=="root.test") print r+0 }' "$f" 2>/dev/null
  done > "$sampledir/rss.tmp" || true
  rss=$(awk '{s+=$1} END {print s+0}' "$sampledir/rss.tmp")
  echo "$(date +%s) $used $rss $(cpu_jiffies)" >> "$sampledir/samples"
}
sampledir=$(mktemp -d)
read -r cpu0 idle0 < <(cpu_jiffies)
psi_cpu0=$(psi_total cpu some) psi_mem0=$(psi_total memory some) psi_io0=$(psi_total io some)
start=$(date +%s)

# ── launch every shard ────────────────────────────────────────────────────
pids=()
shards=()
for s in "$@"; do
  ev="$root/race-shards-$s"
  tmp="$tmproot/r$s"
  rm -rf "$tmp"
  mkdir -p "$ev" "$tmp"
  (
    set -o pipefail
    TMPDIR="$tmp" "$build/rootshard" run-shard \
      -plan "$build/plan.json" -manifest "$build/manifest.json" \
      -binary "$build/root.test" -shard "$s" \
      -out-dir "$ev/shard-$s" -commit "$commit" -timeout "$timeout" 2>&1 \
      | tee "$ev/run-shard-$s.log" | sed -u "s/^/[shard $s] /"
  ) &
  pids+=("$!")
  shards+=("$s")
done

alive() { local p; for p in "${pids[@]}"; do kill -0 "$p" 2>/dev/null && return 0; done; return 1; }
while alive; do sample; sleep "$interval"; done

# ── collect every exit status ─────────────────────────────────────────────
fail=0
status=""
for i in "${!pids[@]}"; do
  if wait "${pids[$i]}"; then rc=0; else rc=$?; fi
  status="$status shard${shards[$i]}=$rc"
  if [ "$rc" -ne 0 ]; then
    echo "::error::root shard ${shards[$i]} exited $rc (log: race-shards-${shards[$i]}/run-shard-${shards[$i]}.log)"
    fail=1
  else
    echo "root shard ${shards[$i]} exited 0"
  fi
done

# ── resource summary (diagnostic only) ────────────────────────────────────
read -r cpu1 idle1 < <(cpu_jiffies)
wall=$(( $(date +%s) - start ))
busy=$(awk -v t="$((cpu1 - cpu0))" -v i="$((idle1 - idle0))" 'BEGIN { if (t>0) printf "%.1f", 100*(t-i)/t; else print "0" }')
stall() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", (b-a)/1e6 }'; }
peak_used=$(awk 'BEGIN {m=0} $2>m {m=$2} END {printf "%.0f", m/1024}' "$sampledir/samples" 2>/dev/null || echo 0)
peak_rss=$(awk 'BEGIN {m=0} $3>m {m=$3} END {printf "%.0f", m/1024}' "$sampledir/samples" 2>/dev/null || echo 0)
peak_busy=$(awk 'NR>1 { dt=$4-pt; di=$5-pi; if (dt>0) { u=100*(dt-di)/dt; if (u>m) m=u } } { pt=$4; pi=$5 } END { printf "%.1f", m+0 }' "$sampledir/samples" 2>/dev/null || echo 0)
line="RESOURCES shards=$* processes=${#pids[@]} cpus=$(nproc) wall_s=$wall cpu_busy_pct=$busy cpu_busy_peak_pct=$peak_busy mem_used_peak_mib=$peak_used root_test_rss_peak_mib=$peak_rss psi_cpu_some_s=$(stall "$psi_cpu0" "$(psi_total cpu some)") psi_mem_some_s=$(stall "$psi_mem0" "$(psi_total memory some)") psi_io_some_s=$(stall "$psi_io0" "$(psi_total io some)") exit=[${status# }]"
echo "$line"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '\n`%s`\n' "$line" >> "$GITHUB_STEP_SUMMARY"
fi
rm -rf "$sampledir"
exit "$fail"
