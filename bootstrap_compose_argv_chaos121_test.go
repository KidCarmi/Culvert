package main

// bootstrap_compose_argv_chaos121_test.go — the CHAOS-121 Gate 1 contract
// applied to the compose document the Control Plane GENERATES for one-click
// Data Plane bootstrap (GET /api/cluster/bootstrap/{token}/compose).
//
// TestChaos121_ComposeCommandReachesTheBinaryAsFlags discovers compose files on
// disk, so it never sees this artifact: it exists only as a template in
// internal/bootstrap, and every DP node the bootstrap script provisions runs it
// with `docker compose up -d`. If its `command:` is handed to the image's
// exec-form ENTRYPOINT ["./culvert"], the container argv is
// `./culvert sh -c '…'`, which the CHAOS-122 argv guard refuses with exit 2 —
// so `restart: unless-stopped` crash-loops the node and it never enrolls.
//
// Gate 2 (stop_grace_period covers the shutdown envelope) has the same blind
// spot for the same reason, so it is applied to the rendered document here too.

import (
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/KidCarmi/Culvert/internal/bootstrap"
)

// renderedBootstrapCompose renders the DP compose document exactly as
// apiBootstrapCompose does and parses it into the gate's service shape.
func renderedBootstrapCompose(t *testing.T) []composeService {
	t.Helper()
	enrollURL := "culvert://enroll/cp.example.internal:50051/tok_EN-roll1?ca-fp=sha256:" + strings.Repeat("ab", 32)
	var sb strings.Builder
	if err := bootstrap.RenderCompose(&sb, bootstrap.DefaultImage+":1.2.3", enrollURL); err != nil {
		t.Fatalf("RenderCompose: %v", err)
	}
	var doc struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(sb.String()), &doc); err != nil {
		t.Fatalf("parse rendered compose: %v\n%s", err, sb.String())
	}
	var out []composeService
	for name, raw := range doc.Services {
		out = append(out, composeService{file: "bootstrap-rendered", name: name, raw: raw})
	}
	if len(out) == 0 {
		t.Fatalf("rendered compose declares no services:\n%s", sb.String())
	}
	return out
}

func TestChaos121_BootstrapRenderedComposeReachesTheBinaryAsFlags(t *testing.T) {
	entrypoint, cmd := dockerfileArgv(t)
	svcs := renderedBootstrapCompose(t)
	culvertSvcs := 0
	for _, s := range svcs {
		if s.runsCulvert() {
			culvertSvcs++
		}
	}
	if culvertSvcs == 0 {
		t.Fatal("no culvert service in the rendered bootstrap compose — the gate is looking at nothing")
	}
	for _, v := range checkCommandReachesBinary(svcs, entrypoint, cmd) {
		t.Error(v)
	}
}

// TestChaos121_BootstrapRenderedComposeStillEnrolls pins that the rendered
// script still hands --enroll the ENROLL_URL and execs the binary, so a fix to
// the argv shape cannot quietly drop the one flag a DP node exists to receive.
func TestChaos121_BootstrapRenderedComposeStillEnrolls(t *testing.T) {
	for _, s := range renderedBootstrapCompose(t) {
		if !s.runsCulvert() {
			continue
		}
		script, _ := s.tokens("command")
		joined := strings.Join(script, " ")
		for _, want := range []string{"--enroll $$ENROLL_URL", "exec ./culvert $$ARGS"} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: rendered command no longer contains %q:\n%s", s.id(), want, joined)
			}
		}
	}
}

// TestChaos121_BootstrapRenderedComposeStopGraceCoversTheShutdownEnvelope applies
// Gate 2 to the generated document. Without the key Docker's default 10s applies,
// so `docker compose down` or a re-run of the bootstrap script SIGKILLs a DP node
// that still has a tunnel open before it reaches its durable flushes.
func TestChaos121_BootstrapRenderedComposeStopGraceCoversTheShutdownEnvelope(t *testing.T) {
	worst := defaultShutdownBudget.Total + 2*shutdownHookGrace
	supervised := 0
	for _, s := range renderedBootstrapCompose(t) {
		if !s.runsCulvert() || !s.supervised() {
			continue
		}
		supervised++
		for _, v := range checkStopGrace([]composeService{s}, worst) {
			// The known-gap map describes files on disk, so every entry reads as
			// stale against this rendered document.
			if !strings.HasPrefix(v, "chaos121GraceKnownGaps names") {
				t.Error(v)
			}
		}
	}
	if supervised == 0 {
		t.Fatal("no supervised culvert service in the rendered bootstrap compose — the gate is looking at nothing")
	}
}
