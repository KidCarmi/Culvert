package main

// upstream_probe_target_test.go — compliance finding F-013, wiring.
//
// internal/upstream owns the probe target and its validation (tested there).
// These tests pin what main adds: the setting is read from config.yaml,
// applied at startup, a refused value is reported and leaves probing on the
// default, and the admin read model says which target is in use.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/KidCarmi/Culvert/internal/upstream"
)

// restoreProbeTarget puts the shared pool back on the built-in target.
func restoreProbeTarget(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if err := upstreamPool.SetProbeTarget(""); err != nil {
			t.Errorf("restoring the probe target: %v", err)
		}
	})
}

func TestUpstreamProbeTarget_IsReadFromConfigYAML(t *testing.T) {
	var fc FileConfig
	src := "upstream:\n  health_interval: \"30s\"\n  health_probe_url: \"http://health.corp.example/ok\"\n"
	if err := yaml.Unmarshal([]byte(src), &fc); err != nil {
		t.Fatal(err)
	}
	if got := resolveUpstreamPoolStartupConfig(&fc).HealthProbeURL; got != "http://health.corp.example/ok" {
		t.Errorf("resolved HealthProbeURL = %q", got)
	}
	if got := resolveUpstreamPoolStartupConfig(&FileConfig{}).HealthProbeURL; got != "" {
		t.Errorf("an absent key resolved to %q, want empty (the built-in default)", got)
	}
}

func TestUpstreamProbeTarget_StartupAppliesItAndTheReadModelShowsIt(t *testing.T) {
	upEnv(t)
	restoreProbeTarget(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	probe, _ := upGet(t)["probe"].(map[string]any)
	if probe["target"] != upstream.DefaultProbeTarget || probe["targetCustom"] != false {
		t.Fatalf("before any setting the read model must show the built-in target, got %v", probe)
	}

	loadUpstreamPool(upstreamPoolStartupConfig{
		CBThreshold: 5, CBTimeout: 60 * time.Second,
		HealthProbeURL: "http://health.corp.example/ok",
	}, ctx)
	probe, _ = upGet(t)["probe"].(map[string]any)
	if probe["target"] != "http://health.corp.example/ok" || probe["targetCustom"] != true {
		t.Errorf("read model probe = %v, want the operator's target marked custom", probe)
	}
}

func TestUpstreamProbeTarget_RefusedValueIsReportedAndProbingStaysOnTheDefault(t *testing.T) {
	upEnv(t)
	restoreProbeTarget(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	out := captureLogger(t, func() {
		loadUpstreamPool(upstreamPoolStartupConfig{
			CBThreshold: 5, CBTimeout: 60 * time.Second,
			HealthProbeURL: "https://user:hunter2@health.corp.example/ok\nforged line",
		}, ctx)
	})
	if !strings.Contains(out, "ERROR: upstream: health_probe_url") || !strings.Contains(out, "rejected") {
		t.Errorf("a refused probe target must be reported as an error, log was:\n%s", out)
	}
	if !strings.Contains(out, upstream.DefaultProbeTarget) {
		t.Errorf("the report must say which target is still probed, log was:\n%s", out)
	}
	if strings.Contains(out, "\nforged line") {
		t.Errorf("the refused value reached the log unsanitised:\n%s", out)
	}
	probe, _ := upGet(t)["probe"].(map[string]any)
	if probe["target"] != upstream.DefaultProbeTarget || probe["targetCustom"] != false {
		t.Errorf("after a refused value the read model must show the built-in target, got %v", probe)
	}
}
