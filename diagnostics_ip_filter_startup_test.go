package main

import (
	"context"
	"strings"
	"testing"
)

func ipFilterStartupRows() []OperatorContractCheck {
	var out []OperatorContractCheck
	for _, c := range buildOperatorContract().Checks {
		if c.Code == ipFilterStartupRejectedCode {
			out = append(out, c)
		}
	}
	return out
}

// bootIPFilter runs the real startup loader against fresh globals and restores
// both the limiters and the recorded rejection afterwards.
func bootIPFilter(t *testing.T, mode string, list []string) {
	t.Helper()
	snapshotConnAndRateLimitGlobals(t)
	prev := ipFilterStartupRejected.Load()
	t.Cleanup(func() { ipFilterStartupRejected.Store(prev) })
	captureAppLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if c := loadConnAndRateLimit(connAndRateLimitStartupConfig{IPMode: mode, IPList: list}, ctx); c != nil {
		c()
	}
}

func TestDiagnostics_IPFilterStartupRejected_Warns(t *testing.T) {
	for _, tc := range []struct{ mode, impact string }{
		{"allow", "REFUSED"},
		{"block", "NOT blocked"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			bootIPFilter(t, tc.mode, []string{"10.0.0.0/8", "10.1.0.0/33", "192.0.2.1-192.0.2.9", "198.51.100.7"})
			if got := ipf.List(); len(got) != 2 {
				t.Fatalf("enforcement changed: list = %v, want the two valid entries", got)
			}
			rows := ipFilterStartupRows()
			if len(rows) != 1 {
				t.Fatalf("want one %s row, got %d", ipFilterStartupRejectedCode, len(rows))
			}
			r := rows[0]
			if r.Status != diagWarn {
				t.Errorf("status = %q, want warn", r.Status)
			}
			for _, want := range []string{"2 IP filter entries", "security.ip_list", tc.impact, `"10.1.0.0/33"`, `"192.0.2.1-192.0.2.9"`} {
				if !strings.Contains(r.Message, want) {
					t.Errorf("message lacks %q: %s", want, r.Message)
				}
			}
			if strings.Contains(r.Message, "more") {
				t.Errorf("unexpected overflow clause: %s", r.Message)
			}
			if !strings.Contains(r.OperatorAction, "CIDR") || !strings.Contains(r.OperatorAction, "restart") {
				t.Errorf("action is not actionable: %s", r.OperatorAction)
			}
		})
	}
}

func TestDiagnostics_IPFilterStartupRejected_BoundsSamples(t *testing.T) {
	bad := []string{strings.Repeat("x", 200) + "\nforged", "a", "b", "c", "d", "f", "g", "h"}
	bootIPFilter(t, "block", bad)
	rows := ipFilterStartupRows()
	if len(rows) != 1 {
		t.Fatalf("want one row, got %d", len(rows))
	}
	m := rows[0].Message
	if !strings.Contains(m, "8 IP filter entries") || !strings.Contains(m, "and 3 more") {
		t.Errorf("total/overflow not reported: %s", m)
	}
	if strings.Contains(m, `"f"`) || strings.Contains(m, "\n") || strings.Contains(m, strings.Repeat("x", 65)) {
		t.Errorf("row exceeds its sample bound or carries a raw newline: %s", m)
	}
}

func TestDiagnostics_IPFilterStartupRejected_SingleEntryGrammar(t *testing.T) {
	bootIPFilter(t, "allow", []string{"10.0.0.0/8", "office"})
	rows := ipFilterStartupRows()
	if len(rows) != 1 || !strings.Contains(rows[0].Message, "1 IP filter entry ") || !strings.Contains(rows[0].Message, "was skipped") {
		t.Fatalf("want a singular row, got %+v", rows)
	}
}

// Negative controls: every entry loaded, or the filter is off now.
func TestDiagnostics_IPFilterStartupRejected_NoRow(t *testing.T) {
	t.Run("all-valid", func(t *testing.T) {
		bootIPFilter(t, "allow", []string{"10.0.0.0/8", "192.0.2.1"})
		if rows := ipFilterStartupRows(); len(rows) != 0 {
			t.Fatalf("want no row, got %+v", rows)
		}
	})
	t.Run("filter-turned-off", func(t *testing.T) {
		bootIPFilter(t, "block", []string{"not-an-ip"})
		ipf.SetMode("")
		if rows := ipFilterStartupRows(); len(rows) != 0 {
			t.Fatalf("a missing entry changes nothing with the filter off; got %+v", rows)
		}
	})
}
