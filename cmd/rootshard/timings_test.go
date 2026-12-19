package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const timingPkg = "example.test/root"

// writeChunk writes one shard chunk's test2json stream: a terminal event per
// entry (name → seconds) and the package's terminal event.
func writeChunk(t *testing.T, run string, shard, chunk int, tests map[string]float64) {
	t.Helper()
	dir := filepath.Join(run, fmt.Sprintf("shard-%d", shard))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	var total float64
	for _, n := range sortedKeys(tests) {
		_ = enc.Encode(testEvent{Action: "run", Package: timingPkg, Test: n})
		_ = enc.Encode(testEvent{Action: "pass", Package: timingPkg, Test: n, Elapsed: tests[n]})
		total += tests[n]
	}
	_ = enc.Encode(testEvent{Action: "pass", Package: timingPkg, Elapsed: total})
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("chunk-%d.json", chunk)), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runTimings(t *testing.T, args ...string) (tm Timings, output string, code int) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "timings.json")
	var stdout, stderr bytes.Buffer
	code = run(append([]string{"timings", "-pkg", timingPkg, "-source", "test", "-out", out}, args...), &stdout, &stderr)
	if code == 0 {
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &tm); err != nil {
			t.Fatal(err)
		}
	}
	return tm, stdout.String() + stderr.String(), code
}

// TestTimings_EvidenceTakesTheMedianAcrossRuns pins the arithmetic the plan is
// balanced by: per-entry median across runs (mean of the middle two for an even
// count), an entry absent from one run estimated from the runs it ran in, and
// a byte-identical file for the same evidence in any argument order.
func TestTimings_EvidenceTakesTheMedianAcrossRuns(t *testing.T) {
	root := t.TempDir()
	r1, r2, r3 := filepath.Join(root, "r1"), filepath.Join(root, "r2"), filepath.Join(root, "r3")
	// Entries split across shards and chunks, as a real run is.
	writeChunk(t, r1, 0, 0, map[string]float64{"TestSlow": 10, "TestA": 1})
	writeChunk(t, r1, 1, 0, map[string]float64{"TestB": 2})
	writeChunk(t, r1, 1, 1, map[string]float64{"TestNewInR1Only": 7})
	writeChunk(t, r2, 0, 0, map[string]float64{"TestSlow": 30, "TestA": 3})
	writeChunk(t, r2, 1, 0, map[string]float64{"TestB": 2})
	writeChunk(t, r3, 0, 0, map[string]float64{"TestSlow": 11, "TestA": 2, "TestB": 4})

	tm, out, code := runTimings(t, "-evidence", strings.Join([]string{r1, r2, r3}, ","))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	want := map[string]float64{"TestSlow": 11, "TestA": 2, "TestB": 2, "TestNewInR1Only": 7}
	if len(tm.Tests) != len(want) {
		t.Fatalf("entries %v, want %v", tm.Tests, want)
	}
	for n, w := range want {
		if tm.Tests[n] != w {
			t.Errorf("%s = %v, want the median %v (a single outlier run must not move it)", n, tm.Tests[n], w)
		}
	}
	if tm.Package != timingPkg || tm.Source != "test" {
		t.Errorf("provenance not recorded: %+v", tm)
	}

	// Even count: mean of the middle two, rounded to the millisecond.
	two, out, code := runTimings(t, "-evidence", r1+","+r2)
	if code != 0 || two.Tests["TestSlow"] != 20 || two.Tests["TestA"] != 2 {
		t.Fatalf("two-run median wrong (exit %d): %v\n%s", code, two.Tests, out)
	}

	// Order of runs must not change the file.
	again, _, _ := runTimings(t, "-evidence", strings.Join([]string{r3, r1, r2}, ","))
	a, _ := json.Marshal(tm)
	b, _ := json.Marshal(again)
	if !bytes.Equal(a, b) {
		t.Errorf("the timing file depends on argument order:\n%s\n%s", a, b)
	}
}

// TestTimings_EvidenceRefusesUnusableRuns: evidence that is absent, corrupt,
// for another package, or double-reported is refused — never read as a
// shorter run whose missing entries quietly fall back.
func TestTimings_EvidenceRefusesUnusableRuns(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "good")
	writeChunk(t, good, 0, 0, map[string]float64{"TestA": 1})

	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o750); err != nil {
		t.Fatal(err)
	}

	corrupt := filepath.Join(root, "corrupt")
	writeChunk(t, corrupt, 0, 0, map[string]float64{"TestA": 1})
	if err := os.WriteFile(filepath.Join(corrupt, "shard-0", "chunk-1.json"), []byte("--- PASS: TestA (1.00s)\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	twice := filepath.Join(root, "twice")
	writeChunk(t, twice, 0, 0, map[string]float64{"TestA": 1})
	writeChunk(t, twice, 1, 0, map[string]float64{"TestA": 1})

	for name, dir := range map[string]string{"no chunk files": empty, "not test2json": corrupt, "entry run twice": twice,
		"missing directory": filepath.Join(root, "absent")} {
		t.Run(name, func(t *testing.T) {
			if _, out, code := runTimings(t, "-evidence", good+","+dir); code != 1 {
				t.Fatalf("exit %d, want 1 (refused)\n%s", code, out)
			}
		})
	}
	t.Run("another package", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		out := filepath.Join(t.TempDir(), "t.json")
		if code := run([]string{"timings", "-evidence", good, "-pkg", "example.test/other", "-source", "s", "-out", out}, &stdout, &stderr); code != 1 {
			t.Fatalf("exit %d, want 1\n%s", code, stderr.String())
		}
	})
	t.Run("control: the good run alone is accepted", func(t *testing.T) {
		if tm, out, code := runTimings(t, "-evidence", good); code != 0 || tm.Tests["TestA"] != 1 {
			t.Fatalf("exit %d, %v\n%s", code, tm.Tests, out)
		}
	})
}

// TestTimings_ExactlyOneSource: -log and -evidence are alternatives; neither
// or both is a usage error (exit 2), and the -log path is unchanged.
func TestTimings_ExactlyOneSource(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "r")
	writeChunk(t, ev, 0, 0, map[string]float64{"TestA": 1})
	log := filepath.Join(t.TempDir(), "logic.log")
	if err := os.WriteFile(log, []byte("=== RUN   TestA\n--- PASS: TestA (1.25s)\nPASS\nok  \t"+timingPkg+"\t2.000s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, code := runTimings(t); code != 2 {
		t.Errorf("no source: exit %d, want 2\n%s", code, out)
	}
	if _, out, code := runTimings(t, "-log", log, "-evidence", ev); code != 2 {
		t.Errorf("both sources: exit %d, want 2\n%s", code, out)
	}
	tm, out, code := runTimings(t, "-log", log)
	if code != 0 || tm.Tests["TestA"] != 1.25 {
		t.Fatalf("-log: exit %d, %v\n%s", code, tm.Tests, out)
	}
}
