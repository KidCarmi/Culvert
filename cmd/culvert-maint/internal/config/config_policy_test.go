package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

// TestLoad_PolicyConfigured: Load records what config.toml said for the four
// recovery policy keys, and nothing else decides the effective values. An
// empty string is the same as absent, as validate treats it.
func TestLoad_PolicyConfigured(t *testing.T) {
	for _, tc := range []struct {
		extra string
		want  PolicyConfigured
	}{
		{"", PolicyConfigured{}},
		{"\nreconcile_on_startup = \"\"", PolicyConfigured{}},
		{"\nreconcile_on_startup = \"off\"", PolicyConfigured{ReconcileOnStartup: "off"}},
		{"\nresume_interrupted_gate = false", PolicyConfigured{ResumeInterruptedGate: "false"}},
		{"\nreconcile_on_startup = \"converge\"\nresume_interrupted_gate = true", PolicyConfigured{ReconcileOnStartup: "converge", ResumeInterruptedGate: "true"}},
		{"\nruntime_health_interval = \"0\"", PolicyConfigured{RuntimeHealthInterval: "0"}},
		{"\nruntime_health_interval = \"5m\"\nruntime_recovery = \"restore_last_gated\"", PolicyConfigured{RuntimeHealthInterval: "5m", RuntimeRecovery: "restore_last_gated"}},
		// Keys outside the policy are not recorded.
		{"\ninterrupted_settle = \"0s\"\nlog_retention_days = 7", PolicyConfigured{}},
	} {
		cfg, err := Load(writeConfig(t, minimalValid+tc.extra))
		if err != nil {
			t.Fatalf("%q: Load: %v", tc.extra, err)
		}
		if cfg.PolicyConfigured != tc.want {
			t.Errorf("%q: PolicyConfigured = %+v, want %+v", tc.extra, cfg.PolicyConfigured, tc.want)
		}
	}
}

// TestLoad_Digest: the digest is of exactly the bytes Load decoded.
func TestLoad_Digest(t *testing.T) {
	path := writeConfig(t, minimalValid+"\nresume_interrupted_gate = false\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- test-owned temp file
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if want := "sha256:" + hex.EncodeToString(sum[:]); cfg.Digest != want {
		t.Errorf("Digest = %q, want %q", cfg.Digest, want)
	}
	other, err := Load(writeConfig(t, minimalValid+"\nresume_interrupted_gate = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if other.Digest == cfg.Digest {
		t.Error("two different files have the same digest")
	}
}
