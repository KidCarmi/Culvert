package main

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"culvert-maint/internal/server"
	"culvert-maint/internal/status"
)

// recoveryStatus runs the real `culvert-maint --recovery-status`.
func (r *crashRig) recoveryStatus() (code int, output string) {
	r.t.Helper()
	cmd := exec.CommandContext(context.Background(), agentBinary(r.t), "--config", r.cfgPath, "--recovery-status") // #nosec G204 -- test-built binary, test-owned config
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	_ = cmd.Run()
	return cmd.ProcessState.ExitCode(), out.String()
}

// An agent killed inside an upgrade leaves a summary that says clear and names
// that upgrade's record as covered, because it was running when the summary was
// written. With the agent gone nobody will decide the record, so the host
// command must not answer clear.
func TestRecoveryStatus_AgentKilledInsideAnUpgradeItsSummaryCovered(t *testing.T) {
	t.Parallel()
	r := newCrashRig(t)
	r.start()
	if code, out := r.recoveryStatus(); code != 0 {
		t.Fatalf("control: idle agent: exit %d, want 0: %s", code, out)
	}
	r.put("block_on", "up_before:1")
	op := r.applyUpgrade()
	path := filepath.Join(r.state, status.RecoveryStatusFile)
	deadline := time.Now().Add(2*status.RecoveryPublishBusyInterval + 5*time.Second)
	for {
		f, err := status.ReadRecoveryFile(path)
		if err == nil && slices.Contains(f.JournalIDs, op) {
			if f.State != server.RecoveryClear {
				t.Fatalf("premise: state %q while the upgrade runs, want clear", f.State)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the summary did not cover a running upgrade within two busy intervals (err %v)", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if code, out := r.recoveryStatus(); code != 0 {
		t.Errorf("control: covered upgrade, agent running: exit %d, want 0: %s", code, out)
	}
	r.kill()
	if code, out := r.recoveryStatus(); code != 2 || !strings.Contains(out, "nobody will decide") {
		t.Errorf("agent killed inside the upgrade: exit %d, want 2: %s", code, out)
	}
}
