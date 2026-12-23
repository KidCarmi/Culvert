package main

// ui_convergence_restart_column_test.go — the Config Sync Convergence panel
// shows each data plane's restart durability.
//
// GET /api/cluster/convergence has carried durability_reported,
// last_good_version and stores_durable per node since #2218, but the panel
// rendered only version/behind/status, so an operator had to curl the API to
// learn whether restarting a data plane would bring it back on the version it
// enforces. These tests pin the panel's reading of those fields.

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func convRestartJS(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatalf("reading the admin UI: %v", err)
	}
	src := string(raw)
	var b strings.Builder
	for _, decl := range []string{
		"function escHtml(s)",
		"function convRestartState(n)",
		"function convRestartCellHTML(st)",
	} {
		b.WriteString(decl)
		b.WriteString(" ")
		b.WriteString(jsFunctionBody(t, src, decl))
		b.WriteString("\n")
	}
	// The panel must actually render the column from these helpers.
	body := jsFunctionBody(t, src, "async function loadClusterConvergence(show)")
	if !strings.Contains(body, "convRestartCellHTML(convRestartState(n))") {
		t.Error("loadClusterConvergence no longer renders the Restart column from convRestartState")
	}
	if !strings.Contains(body, ">Restart</th>") {
		t.Error("the convergence table lost its Restart header")
	}
	return b.String()
}

// TestUIConvergence_RestartColumnRendersDurability runs the panel's own
// classifier under node against the API's field shapes.
func TestUIConvergence_RestartColumnRendersDurability(t *testing.T) {
	js := convRestartJS(t)
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; the structural assertions above still ran")
	}

	cases := []struct {
		name     string
		node     map[string]any
		wantText string
		wantHint string
	}{
		{"older build: zero values are unknown, not lost",
			map[string]any{"reporting": true, "durability_reported": false, "config_version": 7, "last_good_version": 0, "stores_durable": false},
			"Unknown", "older build"},
		{"no telemetry",
			map[string]any{"reporting": false, "durability_reported": true, "stores_durable": true},
			"Unknown", "older build"},
		{"store write not landed",
			map[string]any{"reporting": true, "durability_reported": true, "config_version": 7, "last_good_version": 7, "stores_durable": false},
			"Not durable", "config_store_durability"},
		{"last-known-good lags the enforced version",
			map[string]any{"reporting": true, "durability_reported": true, "config_version": 9, "last_good_version": 7, "stores_durable": true},
			"Would revert to v7", "dp_last_known_good_config"},
		{"durable",
			map[string]any{"reporting": true, "durability_reported": true, "config_version": 9, "last_good_version": 9, "stores_durable": true},
			"Durable (v9)", "re-applies"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, _ := json.Marshal(tc.node)
			script := js + "\nconst st = convRestartState(" + string(in) + ");\n" +
				"process.stdout.write(JSON.stringify({st, html: convRestartCellHTML(st)}));\n"
			out, err := exec.CommandContext(t.Context(), nodeBin, "-e", script).CombinedOutput() //nolint:gosec // test-only: runs the checked-in admin UI's own JS
			if err != nil {
				t.Fatalf("node: %v\n%s", err, out)
			}
			var got struct {
				St   struct{ Text, Hint string }
				HTML string
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("decode %q: %v", out, err)
			}
			if got.St.Text != tc.wantText {
				t.Errorf("text = %q, want %q", got.St.Text, tc.wantText)
			}
			if !strings.Contains(got.St.Hint, tc.wantHint) {
				t.Errorf("hint %q lacks %q", got.St.Hint, tc.wantHint)
			}
			if !strings.HasPrefix(got.HTML, "<td ") || !strings.Contains(got.HTML, tc.wantText) {
				t.Errorf("cell HTML %q does not render the state", got.HTML)
			}
		})
	}
}
