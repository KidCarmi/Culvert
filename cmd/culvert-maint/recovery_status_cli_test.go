package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"culvert-maint/internal/server"
	"culvert-maint/internal/status"
)

// `culvert-maint --recovery-status` (ADR-0063 Phase 1, AGT-011): the exit code
// is the monitoring contract. 0 clear, 2 recovery required or pending (or
// records the summary does not cover), 1 unknown.
func TestPrintRecoveryStatus_ExitCodes(t *testing.T) {
	file := func(state string, n int) *status.RecoveryFile {
		f := &status.RecoveryFile{Schema: 1, WrittenAt: time.Now().UTC(), AgentVersion: "t",
			RecoverySummary: server.RecoverySummary{State: state, Mode: "converge", Count: n, Records: []server.RecoveryEntry{}}}
		for range n {
			f.Records = append(f.Records, server.RecoveryEntry{OpID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", Kind: "upgrades.apply",
				Outcome: "recovery_required", Decision: "recovery_required", Reason: "target_live_ungated"})
		}
		return f
	}
	missing := status.ErrRecoveryFileMissing
	for _, tc := range []struct {
		name    string
		f       *status.RecoveryFile
		ferr    error
		records int
		code    int
		says    string
	}{
		{"clear", file(server.RecoveryClear, 0), nil, 0, 0, "clear"},
		{"required", file(server.RecoveryRequiredState, 1), nil, 1, 2, "target_live_ungated"},
		{"pending", file(server.RecoveryPending, 1), nil, 1, 2, "pending"},
		{"unknown", file(server.RecoveryUnknown, 0), nil, 0, 1, "unknown"},
		{"never published, empty journal", nil, missing, 0, 0, "clear"},
		// no agent has published since the record appeared: never "clear"
		{"never published, records present", nil, missing, 1, 2, "no readable summary"},
		{"stale clear summary, records present", file(server.RecoveryClear, 0), nil, 2, 2, "does not list"},
		{"unreadable summary", nil, errors.New("parse"), 1, 2, "no readable summary"},
		{"journal unreadable", nil, missing, -1, 1, "unknown"},
	} {
		var out bytes.Buffer
		if code := printRecoveryStatus(&out, tc.f, tc.ferr, tc.records); code != tc.code {
			t.Errorf("%s: exit %d, want %d (%s)", tc.name, code, tc.code, out.String())
		}
		if !strings.Contains(out.String(), tc.says) {
			t.Errorf("%s: output %q lacks %q", tc.name, out.String(), tc.says)
		}
	}
}

// End to end through the config: no agent running, only state_dir.
func TestRecoveryStatusCLI_ReadsStateDirAlone(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeMinimalConfig(t, dir)
	var out bytes.Buffer
	if code := recoveryStatusCLI(cfgPath, &out); code != 0 {
		t.Fatalf("empty state_dir: exit %d: %s", code, out.String())
	}
	f := &status.RecoveryFile{Schema: 1, WrittenAt: time.Now().UTC(),
		RecoverySummary: server.RecoverySummary{State: server.RecoveryRequiredState, Mode: "off", Count: 0, Records: []server.RecoveryEntry{}}}
	if err := status.WriteRecoveryFile(filepath.Join(dir, status.RecoveryStatusFile), f); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := recoveryStatusCLI(cfgPath, &out); code != 2 {
		t.Fatalf("required: exit %d: %s", code, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "reconcile")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the CLI created the journal directory: it must only read")
	}
	out.Reset()
	if code := recoveryStatusCLI(filepath.Join(dir, "missing.toml"), &out); code != 1 {
		t.Errorf("bad config: exit %d", code)
	}
}

// writeMinimalConfig writes a valid agent config whose state_dir is dir.
func writeMinimalConfig(t *testing.T, dir string) string {
	t.Helper()
	compose := filepath.Join(dir, "compose")
	if err := os.MkdirAll(compose, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "agent.toml")
	cfg := fmt.Sprintf(`compose_project_dir = %q
compose_file = "docker-compose.yml"
socket_path = %q
state_dir = %q
privilege_mode = "docker_group_lab"
health_base_url = "http://127.0.0.1:1"
allowed_backup_dir = "/backup"
image_allowlist = '^registry\.test/proxy(:[A-Za-z0-9._-]+)$'
proxy_repo = "registry.test/proxy"
log_retention_days = 1
allow_peers = [%q]
`, compose, filepath.Join(dir, "agent.sock"), dir, strconv.Itoa(os.Geteuid()))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}
