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

// TestLoad_ResumeInterruptedGate (ADR-0062 slice 7): default false, also now
// that converge is the default (owner decision 4 is unchanged); accepted with
// converge, set or defaulted, refused (not ignored) with an explicit off.
func TestLoad_ResumeInterruptedGate(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalValid))
	if err != nil || cfg.ResumeInterruptedGate {
		t.Fatalf("default: resume=%v err=%v, want false", cfg != nil && cfg.ResumeInterruptedGate, err)
	}
	for _, extra := range []string{"\nreconcile_on_startup = \"converge\"\nresume_interrupted_gate = true", "\nresume_interrupted_gate = true"} {
		cfg, err = Load(writeConfig(t, minimalValid+extra))
		if err != nil || !cfg.ResumeInterruptedGate {
			t.Fatalf("%q: resume=%v err=%v, want true", extra, cfg != nil && cfg.ResumeInterruptedGate, err)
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
