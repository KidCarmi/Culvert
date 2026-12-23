package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/dataepoch"
)

func resetDataEpochFinding(t *testing.T) {
	t.Helper()
	orig := dataEpochBootFinding.Load()
	t.Cleanup(func() { dataEpochBootFinding.Store(orig) })
	dataEpochBootFinding.Store(nil)
}

func dataEpochRowInContract(code string) bool {
	for _, c := range buildOperatorContract().Checks {
		if c.Code == code {
			return true
		}
	}
	return false
}

// The boot finding of checkDataEpochAtBoot reaches the operator contract for
// an unreadable marker and for newer data, names no path, and clears at the
// next boot that reads a marker this build understands.
func TestCheckDataEpochPosture_ReportsTheBootFinding(t *testing.T) {
	resetDataEpochFinding(t)
	dir := t.TempDir()
	withDataDir(t, dir)
	marker := filepath.Join(dir, dataepoch.MarkerName)

	checkDataEpochAtBoot()
	if got := checkDataEpochPosture(); len(got) != 0 {
		t.Fatalf("an absent marker produced a row: %+v", got)
	}

	cases := []struct {
		body, code, want string
	}{
		{"not json", "data_epoch_unreadable", "will not restore an earlier image"},
		{`{"schema":1,"epoch":7}` + "\n", "data_epoch_newer", "data epoch 7"},
	}
	for _, tc := range cases {
		if err := os.WriteFile(marker, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		checkDataEpochAtBoot()
		got := checkDataEpochPosture()
		if len(got) != 1 || got[0].Code != tc.code || got[0].Status != diagWarn || got[0].OperatorAction == "" {
			t.Fatalf("%s: want one warn row with an action, got %+v", tc.code, got)
		}
		if !strings.Contains(got[0].Message, tc.want) {
			t.Errorf("%s: message %q lacks %q", tc.code, got[0].Message, tc.want)
		}
		if strings.Contains(got[0].Message+got[0].OperatorAction, dir) {
			t.Errorf("%s: row must not name the data directory: %+v", tc.code, got[0])
		}
		if !dataEpochRowInContract(tc.code) {
			t.Errorf("%s: row missing from the aggregated operator contract", tc.code)
		}
	}

	// Reporting never touched the marker (UPG-003: only a boot raise writes it).
	if b, _ := os.ReadFile(marker); string(b) != cases[1].body {
		t.Fatalf("the newer marker was rewritten: %q", b)
	}

	// A later boot on a marker this build reads clears the finding.
	if err := os.WriteFile(marker, []byte(`{"schema":1,"epoch":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkDataEpochAtBoot()
	if got := checkDataEpochPosture(); len(got) != 0 {
		t.Fatalf("finding must clear on a readable marker, got %+v", got)
	}
}
