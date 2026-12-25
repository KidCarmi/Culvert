package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"culvert-maint/internal/server"
	"culvert-maint/internal/status"
)

// `culvert-maint --recovery-status` (ADR-0068 Phase 1, AGT-011): the exit code
// is the monitoring contract: 0 clear, 1 pending, 2 recovery required, 3
// unknown. A journal record the summary does not cover is pending while the
// agent runs (an operation began since) and required when no agent does.
func TestPrintRecoveryStatus_ExitCodes(t *testing.T) {
	const a, b = "01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	file := func(state string, covered ...string) *status.RecoveryFile {
		f := &status.RecoveryFile{Schema: 1, WrittenAt: time.Now().UTC(), AgentVersion: "t", JournalIDs: covered,
			RecoverySummary: server.RecoverySummary{State: state, Mode: "converge", Records: []server.RecoveryEntry{}}}
		if state != server.RecoveryClear {
			f.Count = 1
			f.Records = append(f.Records, server.RecoveryEntry{OpID: a, Kind: "upgrades.apply",
				Outcome: "recovery_required", Decision: "recovery_required", Reason: "target_live_ungated"})
		}
		return f
	}
	up := func() bool { return true }
	down := func() bool { return false }
	missing := status.ErrRecoveryFileMissing
	stale := recoverySummaryMaxAge + time.Second
	aged := func(f *status.RecoveryFile, by time.Duration) *status.RecoveryFile {
		f.WrittenAt = f.WrittenAt.Add(-by)
		return f
	}
	for _, tc := range []struct {
		name  string
		f     *status.RecoveryFile
		ferr  error
		ids   []string
		jerr  error
		agent func() bool
		code  int
		says  string
	}{
		{"clear", file(server.RecoveryClear), nil, []string{}, nil, up, 0, "clear"},
		{"required", file(server.RecoveryRequiredState, a), nil, []string{a}, nil, up, 2, "target_live_ungated"},
		{"pending", file(server.RecoveryPending, a), nil, []string{a}, nil, up, 1, "pending"},
		{"unknown", file(server.RecoveryUnknown, a), nil, []string{a}, nil, up, 3, "unknown"},
		{"never published, empty journal", nil, missing, []string{}, nil, down, 0, "clear"},
		{"never published, records, agent down", nil, missing, []string{a}, nil, down, 2, "nobody will decide"},
		// A running agent publishes at start and every five minutes, so no
		// summary, or an old one, means it cannot write it (review of #2519).
		{"never published, records, agent up", nil, missing, []string{a}, nil, up, 3, "cannot write"},
		{"stale clear over a covered record, agent up", aged(file(server.RecoveryClear, b), stale), nil, []string{b}, nil, up, 3, "cannot write"},
		{"stale clear, uncovered record, agent up", aged(file(server.RecoveryClear), stale), nil, []string{b}, nil, up, 3, "cannot write"},
		{"stale pending, agent up", aged(file(server.RecoveryPending, a), stale), nil, []string{a}, nil, up, 3, "cannot write"},
		{"clear dated in the future, agent up", aged(file(server.RecoveryClear, b), -stale), nil, []string{b}, nil, up, 3, "cannot write"},
		{"stale required, agent up", aged(file(server.RecoveryRequiredState, a), stale), nil, []string{a}, nil, up, 2, "target_live_ungated"},
		{"stale clear, agent down", aged(file(server.RecoveryClear, b), stale), nil, []string{b}, nil, down, 2, "nobody will decide"},
		{"stale clear, empty journal", aged(file(server.RecoveryClear), stale), nil, []string{}, nil, up, 0, "clear"},
		{"clear one regular interval old, agent up", aged(file(server.RecoveryClear, b), status.RecoveryPublishInterval), nil, []string{b}, nil, up, 0, "clear"},
		// review of #2186, finding 6: an operation in flight is not an alarm
		{"clear summary, operation began since, agent up", file(server.RecoveryClear), nil, []string{b}, nil, up, 1, "does not cover"},
		{"clear summary, uncovered record, agent down", file(server.RecoveryClear), nil, []string{b}, nil, down, 2, "nobody will decide"},
		{"covered in-flight record, agent up", file(server.RecoveryClear, b), nil, []string{b}, nil, up, 0, "clear"},
		{"covered in-flight record, agent down", file(server.RecoveryClear, b), nil, []string{b}, nil, down, 2, "nobody will decide"},
		{"pending, agent down", file(server.RecoveryPending, a), nil, []string{a}, nil, down, 2, "nobody will decide"},
		{"records gone since a required summary", file(server.RecoveryRequiredState, a), nil, []string{}, nil, down, 0, "nothing is left"},
		{"journal unreadable", nil, missing, nil, errors.New("eperm"), up, 3, "unknown"},
	} {
		var out bytes.Buffer
		if code := printRecoveryStatus(&out, tc.f, tc.ferr, tc.ids, tc.jerr, tc.agent); code != tc.code {
			t.Errorf("%s: exit %d, want %d (%s)", tc.name, code, tc.code, out.String())
		}
		if !strings.Contains(out.String(), tc.says) {
			t.Errorf("%s: output %q lacks %q", tc.name, out.String(), tc.says)
		}
	}
	// A truncated covered list covers nothing for sure.
	f := file(server.RecoveryClear, a)
	f.JournalIDsTruncated = true
	var out bytes.Buffer
	if code := printRecoveryStatus(&out, f, nil, []string{a}, nil, down); code != 2 {
		t.Errorf("truncated coverage, agent down: exit %d, want 2", code)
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
	if code := recoveryStatusCLI(cfgPath, &out); code != 0 {
		t.Fatalf("a required summary over an empty journal: exit %d, want 0 (nothing left): %s", code, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "reconcile")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the CLI created the journal directory: it must only read")
	}
	out.Reset()
	if code := recoveryStatusCLI(filepath.Join(dir, "missing.toml"), &out); code != 3 {
		t.Errorf("bad config: exit %d", code)
	}
}

// The false clear end to end: the agent answers its socket but its summary, a
// clear that covers the record, is no longer rewritten.
func TestRecoveryStatusCLI_AgentThatStoppedPublishingIsUnknown(t *testing.T) {
	const op = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	dir, err := os.MkdirTemp("", "cmr-") // short: a Unix socket path is bounded
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfgPath := writeMinimalConfig(t, dir)
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.MkdirAll(filepath.Join(dir, "reconcile"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "reconcile", op+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{{0, 0}, {recoverySummaryMaxAge + time.Second, 3}} {
		f := &status.RecoveryFile{Schema: 1, WrittenAt: time.Now().Add(-tc.age).UTC(), JournalIDs: []string{op},
			RecoverySummary: server.RecoverySummary{State: server.RecoveryClear, Mode: "off", Records: []server.RecoveryEntry{}}}
		if err := status.WriteRecoveryFile(filepath.Join(dir, status.RecoveryStatusFile), f); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if code := recoveryStatusCLI(cfgPath, &out); code != tc.want {
			t.Errorf("summary %s old: exit %d, want %d: %s", tc.age, code, tc.want, out.String())
		}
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
