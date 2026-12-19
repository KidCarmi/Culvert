package inspection

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/mcp/inspection/dlp"
	"github.com/KidCarmi/Culvert/internal/mcp/mcperr"
)

// ADR-0066 RC7 (ii): the MCP Gateway DLP uses the shared redaction scrubber as
// its credential detector, so free-form text in a tool-call argument or an
// upstream tool result reaches it verbatim (a shell command, the contents of an
// .env or compose file, a YAML document). Before the fix the scrubber knew
// password/secret/api_key/... but not passphrase, kek or the *_TOKEN env-pair
// shape, so the PRODUCTION Gateway profile (DefaultGatewayProfile, the one
// mcp_live_startup.go and mcp_shadow_startup.go install) passed a tool call
// that carried CULVERT_KEK=<key> while it blocked the identical call carrying
// PASSWORD=<value>. These cases drive the real request/response inspection
// pipeline and the real redaction transform; none of them stub the scrubber.

// Fixed, obviously synthetic values. The KEK has the real shape (32 bytes hex).
var (
	rc7KEK     = strings.Repeat("a1b2c3d4", 8)
	rc7Phrase  = "rc7-correct-horse-battery-staple"
	rc7HAToken = "rc7f00dfeedface0123456789abcdef0123" //nolint:gosec // G101 -- synthetic test fixture, not a credential
)

// rc7EnvPairCases are the reachable shapes: env assignment (docker run -e,
// .env, systemd EnvironmentFile), compose list item, YAML key and a JSON object
// embedded in a string leaf. Each carries exactly one secret value.
func rc7EnvPairCases() []struct{ name, text, secret string } {
	return []struct{ name, text, secret string }{
		{"env_kek", "export CULVERT_KEK=" + rc7KEK + " && ./culvert", rc7KEK},
		{"env_ca_passphrase", "CULVERT_CA_PASSPHRASE=" + rc7Phrase + "\nCULVERT_LOG_LEVEL=debug", rc7Phrase},
		{"env_log_passphrase", "docker run -e CULVERT_LOG_PASSPHRASE=" + rc7Phrase + " culvert", rc7Phrase},
		{"env_ha_token", "CULVERT_HA_TOKEN=" + rc7HAToken + " ./culvert --ha-join 10.0.0.1:9443", rc7HAToken},
		{"compose_ha_token", "environment:\n  - HA_TOKEN=" + rc7HAToken, rc7HAToken},
		{"yaml_passphrase", "backup:\n  passphrase: " + rc7Phrase + "\n", rc7Phrase},
		{"json_kek", `{"kek":"` + rc7KEK + `"}`, rc7KEK},
		{"mcp_credential_kek", "CULVERT_MCP_LIVE_CREDENTIAL_KEK=" + rc7KEK, rc7KEK},
	}
}

func rc7Args(t *testing.T, text string) RequestInput {
	t.Helper()
	return RequestInput{
		Tool:     ToolRef{Name: "t", ServerID: "s1"},
		Compiled: compileSchema(t, `{}`),
		Args:     nd(t, `{"command":`+strconv.Quote(text)+`}`),
	}
}

func rc7HasDetector(findings []dlp.Finding, id string) bool {
	for i := range findings {
		if findings[i].DetectorID == id {
			return true
		}
	}
	return false
}

// TestRC7_GatewayRequestBlocksEnvPairSecrets: a tools/call whose argument text
// carries a KEK, passphrase or HA token assignment is blocked by the production
// Gateway profile, exactly as a PASSWORD= assignment already is.
func TestRC7_GatewayRequestBlocksEnvPairSecrets(t *testing.T) {
	p := DefaultGatewayProfile(1)
	for _, c := range rc7EnvPairCases() {
		t.Run(c.name, func(t *testing.T) {
			res := InspectRequest(context.Background(), p, rc7Args(t, c.text), time.Unix(1, 0))
			if !res.HardFail || res.Summary.Disposition != DispBlock {
				t.Fatalf("tool call carrying %s was not blocked: hf=%v disp=%v reason=%s",
					c.name, res.HardFail, res.Summary.Disposition, res.HardReason.Code())
			}
			if !rc7HasDetector(res.Findings, "secret.credential_assignment") {
				t.Fatalf("no secret.credential_assignment finding for %s: %+v", c.name, res.Findings)
			}
		})
	}
}

// TestRC7_GatewayResponseBlocksEnvPairSecrets: an upstream tool result that
// echoes such a line (for example a file read of an env file) is refused, so it
// never reaches the agent.
func TestRC7_GatewayResponseBlocksEnvPairSecrets(t *testing.T) {
	p := DefaultGatewayProfile(1)
	for _, c := range rc7EnvPairCases() {
		t.Run(c.name, func(t *testing.T) {
			body := []byte(`{"stdout":` + strconv.Quote(c.text) + `}`)
			res := InspectResponse(context.Background(), p, ResponseInput{Body: body}, time.Unix(1, 0))
			if !res.HardFail || res.HardReason != mcperr.ReasonSecretDetected {
				t.Fatalf("tool result carrying %s was not refused: hf=%v reason=%s",
					c.name, res.HardFail, res.HardReason.Code())
			}
		})
	}
}

// TestRC7_RedactionRemovesEnvPairSecretBytes: with an ALLOW_WITH_REDACTION
// profile for the password/api-key class, the transformed request that would
// be forwarded upstream no longer contains the secret bytes, and the key name
// is kept so the transform stays readable.
func TestRC7_RedactionRemovesEnvPairSecretBytes(t *testing.T) {
	p := redactProfile(t, dlp.ClassPasswordOrAPIKey)
	for _, c := range rc7EnvPairCases() {
		t.Run(c.name, func(t *testing.T) {
			out, ev, err := ApplyRedaction(p, "r1", 0, rc7Args(t, c.text).Args, nil)
			if err != nil {
				t.Fatalf("redaction failed: %v", err)
			}
			got := out.Vals[0].Str
			if strings.Contains(got, c.secret) {
				t.Fatalf("secret bytes survived redaction for %s: %q", c.name, got)
			}
			if ev.Count == 0 || !strings.Contains(got, "[redacted:credential_assignment]") {
				t.Fatalf("no credential_assignment redaction for %s: count=%d out=%q", c.name, ev.Count, got)
			}
		})
	}
}

// TestRC7_GatewayPassesBenignEnvLines is the negative control: configuration
// lines that name a secret without carrying one, and ordinary token words, must
// not be blocked (a false block refuses a legitimate tool call).
func TestRC7_GatewayPassesBenignEnvLines(t *testing.T) {
	p := DefaultGatewayProfile(1)
	benign := []string{
		"CULVERT_LOG_LEVEL=debug",
		"passphrase_required: false",
		"passphrase_ref: backup-passphrase",
		"CULVERT_CA_PASSPHRASE_FILE=/run/secrets/ca_passphrase",
		"CULVERT_MAINT_PASSPHRASE_CMNDS=/usr/bin/age",
		"CULVERT_TAC_TRUST_KEYS=/etc/culvert/tac.pub",
		"key-at-rest encryption enabled for: cluster-ca; KEK source: env",
		"CULVERT_KEK is set to an invalid value",
		`{"nextPageToken":"CAESBggDEAEYAQ","max_tokens":4096}`,
		`{"next_page_token":"CAESBggDEAEYAQ"}`,
		"tokens: 512",
		"use_passphrase=true",
	}
	for _, s := range benign {
		res := InspectRequest(context.Background(), p, rc7Args(t, s), time.Unix(1, 0))
		if res.HardFail {
			t.Errorf("benign line %q was blocked: reason=%s findings=%+v", s, res.HardReason.Code(), res.Findings)
		}
	}
}

// TestRC7_HarnessDetectsKnownKeyword proves the harness is not vacuous: the
// keyword the scrubber already knew before the fix is blocked through the same
// argument shape.
func TestRC7_HarnessDetectsKnownKeyword(t *testing.T) {
	p := DefaultGatewayProfile(1)
	res := InspectRequest(context.Background(), p, rc7Args(t, "export DB_PASSWORD="+rc7Phrase), time.Unix(1, 0))
	if !res.HardFail || !rc7HasDetector(res.Findings, "secret.credential_assignment") {
		t.Fatalf("PASSWORD= control not blocked: hf=%v findings=%+v", res.HardFail, res.Findings)
	}
}
