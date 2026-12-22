package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Root shards packed onto one runner (CI-REDESIGN §28, Variant 1).
//
// qa-race-shards.yml can run consecutive root shards on ONE runner
// (`shards-per-runner`), each as its own `rootshard run-shard` process through
// .github/scripts/run-root-shards.sh. Packing may change which runner a shard
// uses; it must not change what a shard is. This file pins that each packed
// shard keeps its own process, TMPDIR, evidence directory, log and exit
// status, that one failing shard fails the job only after every shard
// finished, and that the workflow still publishes ONE artifact per shard —
// the unit the verdict and cireport read.
// ─────────────────────────────────────────────────────────────────────────────

const runRootShardsScript = ".github/scripts/run-root-shards.sh"

// stubRootshard stands in for `rootshard run-shard`: it records its shard,
// TMPDIR and start/end times in its evidence directory, prints one line, and
// fails when its shard index is listed in STUB_FAIL.
const stubRootshard = `#!/usr/bin/env bash
set -eu
while [ $# -gt 0 ]; do case $1 in -shard) s=$2; shift;; -out-dir) o=$2; shift;; esac; shift; done
mkdir -p "$o"
date +%s%N > "$o/start"
echo "$TMPDIR" > "$o/tmpdir"
touch "$TMPDIR/owned-by-$s"
sleep 1
echo "stub shard $s output"
date +%s%N > "$o/end"
case " ${STUB_FAIL:-} " in *" $s "*) echo "stub shard $s FAILED" >&2; exit 3;; esac
`

func runPackScript(t *testing.T, fail string, shards ...string) (root, out string, err error) {
	t.Helper()
	build := t.TempDir()
	if err := os.WriteFile(filepath.Join(build, "rootshard"), []byte(stubRootshard), 0o700); err != nil { //nolint:gosec // G306: test stub must be executable
		t.Fatal(err)
	}
	root = t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	args := append([]string{build, root, "0123abc", "-timeout", "40m"}, shards...)
	cmd := exec.CommandContext(ctx, runRootShardsScript, args...) //nolint:gosec // G204: fixed in-repo script, test-controlled args
	cmd.Env = append(os.Environ(), "RS_TMP_ROOT="+t.TempDir(), "RS_SAMPLE_SECONDS=1", "STUB_FAIL="+fail, "GITHUB_STEP_SUMMARY=")
	b, err := cmd.CombinedOutput()
	return root, string(b), err
}

func readTrim(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: path under t.TempDir
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func TestRunRootShards_PackedShardsAreIndependentProcesses(t *testing.T) {
	root, out, err := runPackScript(t, "", "2", "3")
	if err != nil {
		t.Fatalf("two passing shards must exit 0, got %v\n%s", err, out)
	}
	tmp := map[string]bool{}
	var starts, ends []int64
	for _, s := range []string{"2", "3"} {
		ev := filepath.Join(root, "race-shards-"+s, "shard-"+s)
		d := readTrim(t, filepath.Join(ev, "tmpdir"))
		if tmp[d] || filepath.Base(d) != "r"+s {
			t.Errorf("shard %s TMPDIR %q must be its own r%s directory", s, d, s)
		}
		tmp[d] = true
		if _, err := os.Stat(filepath.Join(d, "owned-by-"+s)); err != nil {
			t.Errorf("shard %s did not write into its own TMPDIR: %v", s, err)
		}
		log := readTrim(t, filepath.Join(root, "race-shards-"+s, "run-shard-"+s+".log"))
		if log != "stub shard "+s+" output" {
			t.Errorf("shard %s log must hold exactly its own output, got %q", s, log)
		}
		if !strings.Contains(out, "[shard "+s+"] stub shard "+s+" output") {
			t.Errorf("job log lacks shard %s's prefixed output:\n%s", s, out)
		}
		st, _ := strconv.ParseInt(readTrim(t, filepath.Join(ev, "start")), 10, 64)
		en, _ := strconv.ParseInt(readTrim(t, filepath.Join(ev, "end")), 10, 64)
		starts, ends = append(starts, st), append(ends, en)
	}
	// Concurrent, not sequential: each started before the other ended.
	if starts[0] >= ends[1] || starts[1] >= ends[0] {
		t.Errorf("shards ran sequentially (starts %v, ends %v); a pack runs them concurrently", starts, ends)
	}
	if !strings.Contains(out, "RESOURCES shards=2 3 processes=2 ") || !strings.Contains(out, "exit=[shard2=0 shard3=0]") {
		t.Errorf("missing or wrong RESOURCES summary:\n%s", out)
	}
}

func TestRunRootShards_OneFailingShardFailsThePackAfterBothFinish(t *testing.T) {
	for _, failing := range []string{"0", "1"} {
		root, out, err := runPackScript(t, failing, "0", "1")
		if err == nil {
			t.Fatalf("shard %s failed but the pack exited 0:\n%s", failing, out)
		}
		if !strings.Contains(out, "::error::root shard "+failing+" exited 3") {
			t.Errorf("the failing shard %s must be named with its own exit status:\n%s", failing, out)
		}
		for _, s := range []string{"0", "1"} {
			// Every shard ran to the end and kept its evidence: a failure is
			// never allowed to cancel or hide a sibling.
			if _, err := os.Stat(filepath.Join(root, "race-shards-"+s, "shard-"+s, "end")); err != nil {
				t.Errorf("with shard %s failing, shard %s did not run to completion: %v", failing, s, err)
			}
		}
	}
}

func TestRunRootShards_RejectsMalformedInvocations(t *testing.T) {
	for name, shards := range map[string][]string{
		"no shard":      {},
		"non-numeric":   {"x"},
		"negative":      {"-1"},
		"listed twice":  {"0", "0"},
		"empty element": {""},
	} {
		if _, out, err := runPackScript(t, "", shards...); err == nil {
			t.Errorf("%s: the script must refuse %q, exited 0:\n%s", name, shards, out)
		}
	}
}

// The workflow side of the contract: the pack's step runs the script with the
// matrix's shards and the per-binary budget, and every shard of a pack uploads
// its OWN qa-race-shard-<N> artifact from its own race-shards-<N> directory.
func TestQARaceShards_PackedShardsUploadPerShard(t *testing.T) {
	jobs := asMap(genericWorkflow(t, qaRaceShardsWorkflowPath)["jobs"])
	shard := asMap(jobs["race-shard"])
	body := stepBodies(shard)
	if !strings.Contains(body, runRootShardsScript+` "$b" "$RUNNER_TEMP" "$GITHUB_SHA" -timeout`) {
		t.Errorf("race-shard must run its pack through %s", runRootShardsScript)
	}
	if got := toStr(asMap(asMap(shard["strategy"])["matrix"])["pack"]); got != "${{ fromJSON(needs.race-build.outputs.packs) }}" {
		t.Errorf("race-shard matrix must range over the build's packs, got %q", got)
	}
	steps, _ := shard["steps"].([]interface{})
	uploads := map[string]string{}
	for _, st := range steps {
		s := asMap(st)
		if strings.HasPrefix(toStr(s["uses"]), "actions/upload-artifact@") {
			w := asMap(s["with"])
			uploads[toStr(w["name"])] = toStr(w["path"])
		}
	}
	for i, idx := range []string{"matrix.pack[0]", "matrix.pack[1]"} {
		name := "qa-race-shard-${{ " + idx + " }}"
		path, ok := uploads[name]
		if !ok {
			t.Errorf("no upload named %q (pack element %d) — got %v", name, i, uploads)
			continue
		}
		if !strings.Contains(path, "race-shards-${{ "+idx+" }}/") {
			t.Errorf("artifact %q must upload only its own shard's directory, path %q", name, path)
		}
	}
	if len(uploads) != 2 {
		t.Errorf("race-shard uploads %d artifacts, want one per pack element (2): %v", len(uploads), uploads)
	}
	plan := stepBodies(asMap(jobs["race-build"]))
	if !strings.Contains(plan, "case \"$per\" in 1|2)") {
		t.Errorf("race-build must refuse a shards-per-runner other than 1 or 2 (the uploads cover two pack elements)")
	}
}
