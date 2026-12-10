package config

import (
	"strings"
	"testing"
)

// reconcile_on_startup (AGT-900): default "converge" (owner direction of
// 2026-11-28, after the ADR-0062 closure qualification); "off" kept as the
// explicit override; anything else, including an adopt-anything mode this
// build does not implement, fails Load.
func TestLoad_ReconcileOnStartup(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalValid))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ReconcileOnStartup != ReconcileConverge {
		t.Errorf("default reconcile_on_startup = %q, want converge", cfg.ReconcileOnStartup)
	}
	for val, want := range map[string]ReconcileMode{"off": ReconcileOff, "converge": ReconcileConverge, "": ReconcileConverge} {
		cfg, err := Load(writeConfig(t, minimalValid+"\nreconcile_on_startup = \""+val+"\""))
		if err != nil || cfg.ReconcileOnStartup != want {
			t.Errorf("reconcile_on_startup %q: got %+v err=%v, want %q", val, cfg, err, want)
		}
	}
	for _, val := range []string{"converge_adopt", "on", "true", "Converge", " converge", "adopt"} {
		if _, err := Load(writeConfig(t, minimalValid+"\nreconcile_on_startup = \""+val+"\"")); err == nil {
			t.Errorf("reconcile_on_startup %q accepted, want rejection", val)
		}
	}
	if _, err := Load(writeConfig(t, minimalValid+"\nreconcile_on_startup = true")); err == nil {
		t.Error("a boolean reconcile_on_startup was accepted")
	}
}

// TestLoad_ResumeInterruptedGate (ADR-0062 slice 7; owner direction of
// 2026-11-29): default true with converge (set or by default), false with an
// explicit off; an explicit false is the override and is kept; an explicit
// true with off is refused, not ignored.
func TestLoad_ResumeInterruptedGate(t *testing.T) {
	for _, tc := range []struct {
		extra string
		want  bool
	}{
		{"", true},
		{"\nreconcile_on_startup = \"converge\"", true},
		{"\nresume_interrupted_gate = true", true},
		{"\nreconcile_on_startup = \"converge\"\nresume_interrupted_gate = true", true},
		{"\nresume_interrupted_gate = false", false},
		{"\nreconcile_on_startup = \"converge\"\nresume_interrupted_gate = false", false},
		{"\nreconcile_on_startup = \"off\"", false},
		{"\nreconcile_on_startup = \"off\"\nresume_interrupted_gate = false", false},
	} {
		cfg, err := Load(writeConfig(t, minimalValid+tc.extra))
		if err != nil || cfg.ResumeInterruptedGate != tc.want {
			t.Errorf("%q: resume=%v err=%v, want %v", tc.extra, cfg != nil && cfg.ResumeInterruptedGate, err, tc.want)
		}
	}
	extra := "\nreconcile_on_startup = \"off\"\nresume_interrupted_gate = true"
	if _, err := Load(writeConfig(t, minimalValid+extra)); err == nil || !strings.Contains(err.Error(), "requires reconcile_on_startup") {
		t.Errorf("%q: err=%v, want a refusal naming the requirement", extra, err)
	}
	if _, err := Load(writeConfig(t, minimalValid+"\nresume_interrupted_gate = \"yes\"")); err == nil {
		t.Error("a non-boolean resume_interrupted_gate was accepted")
	}
}
