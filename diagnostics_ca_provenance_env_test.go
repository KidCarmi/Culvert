package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func caProvenanceEnvRows() []OperatorContractCheck {
	var out []OperatorContractCheck
	for _, c := range buildOperatorContract().Checks {
		if c.Code == caProvenanceUnrecognisedCode {
			out = append(out, c)
		}
	}
	return out
}

func TestDiagnostics_CAProvenanceEnv_RejectedValueWarns(t *testing.T) {
	for _, tc := range []struct{ env, hint string }{
		{"culvert_managed", "culvert-managed"},
		{"Culvert-Managed", "culvert-managed"},
		{"IMPORTED", "imported"},
		{"yes-please", ""},
	} {
		t.Run(tc.env, func(t *testing.T) {
			swapInspectionCA(t)
			captureAppLog(t)
			initInspectionCAWithProvenance(rootCAStartupConfig{Path: writeRecordlessBundle(t), LegacyProvenance: tc.env})
			rows := caProvenanceEnvRows()
			if len(rows) != 1 {
				t.Fatalf("want one %s row, got %d", caProvenanceUnrecognisedCode, len(rows))
			}
			r := rows[0]
			if r.Status != diagWarn {
				t.Errorf("status = %q, want warn", r.Status)
			}
			for _, want := range []string{caProvenanceEnv, "not recognised", "NOT be renewed automatically"} {
				if !strings.Contains(r.Message, want) {
					t.Errorf("message lacks %q: %s", want, r.Message)
				}
			}
			if tc.hint != "" && !strings.Contains(r.Message, "misspelling of "+tc.hint) {
				t.Errorf("message lacks near-miss hint %q: %s", tc.hint, r.Message)
			}
			if tc.hint == "" && strings.Contains(r.Message, "misspelling") {
				t.Errorf("unexpected hint for an unrelated value: %s", r.Message)
			}
			if strings.Contains(r.Message, tc.env) || strings.Contains(r.OperatorAction, tc.env) {
				t.Errorf("row echoes the raw environment value %q", tc.env)
			}
			if !strings.Contains(r.OperatorAction, "culvert-managed") || !strings.Contains(r.OperatorAction, "restart") {
				t.Errorf("action is not actionable: %s", r.OperatorAction)
			}
		})
	}
}

// Negative controls: the value was accepted or empty, or it changed nothing.
func TestDiagnostics_CAProvenanceEnv_NoRow(t *testing.T) {
	for _, env := range []string{"", "culvert-managed", "imported"} {
		t.Run("value "+env, func(t *testing.T) {
			swapInspectionCA(t)
			captureAppLog(t)
			initInspectionCAWithProvenance(rootCAStartupConfig{Path: writeRecordlessBundle(t), LegacyProvenance: env})
			if rows := caProvenanceEnvRows(); len(rows) != 0 {
				t.Fatalf("unexpected row: %+v", rows)
			}
		})
	}
	t.Run("bundle carries its own record", func(t *testing.T) {
		swapInspectionCA(t)
		captureAppLog(t)
		path := filepath.Join(t.TempDir(), "ca.bundle")
		writeGoodBundle(t, path)
		initInspectionCAWithProvenance(rootCAStartupConfig{Path: path, LegacyProvenance: "culvert_managed"})
		if rows := caProvenanceEnvRows(); len(rows) != 0 {
			t.Fatalf("unexpected row for a recorded bundle: %+v", rows)
		}
	})
	t.Run("no CA loaded", func(t *testing.T) {
		swapInspectionCA(t)
		noteCAProvenanceEnv("culvert_managed", false)
		if rows := caProvenanceEnvRows(); len(rows) != 0 {
			t.Fatalf("unexpected row with no CA: %+v", rows)
		}
	})
}
