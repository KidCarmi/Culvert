package main

// syslog_format_cli_validation_test.go — the -syslog-format CLI flag must be
// held to the same "rfc3164" | "rfc5424" contract as config.yaml's
// syslog_format and the admin API's POST /api/syslog.
//
// config.yaml rejects an unknown value at load (FileConfig.validateEnums) and
// the admin API answers 400, but the CLI flag reached InitSyslog unchecked
// (resolveObservabilityStartupConfig is a plain firstStr). internal/syslog
// frames RFC 5424 only for the exact string "rfc5424", so a case variant such
// as "-syslog-format RFC5424" booted, framed every line as RFC 3164, and still
// reported Format() == "RFC5424" — the value the admin-settings snapshot then
// persists. The SIEM receives a wire format the operator did not configure and
// nothing on any surface says so.

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const syslogFormatCLIChildEnv = "CULVERT_TEST_SYSLOG_FORMAT_CLI_CHILD"

// runSyslogFormatCLIStartup runs initObservability with the given
// -syslog-format value in a child process (a refused value exits the process)
// and returns its combined output and whether it exited zero.
func runSyslogFormatCLIStartup(t *testing.T, format string) (out string, exitedZero bool) {
	t.Helper()
	// #nosec G204,G702 -- re-exec of THIS test binary (os.Args[0]) with a fixed,
	// literal test selector; the format value travels in the environment.
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSyslogFormatCLIStartupChild$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), syslogFormatCLIChildEnv+"="+format)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("child did not run: %v\n%s", err, raw)
		}
	}
	return string(raw), err == nil
}

// TestSyslogFormatCLIStartupChild is the child half of
// runSyslogFormatCLIStartup; it does nothing in a normal run.
func TestSyslogFormatCLIStartupChild(t *testing.T) {
	format := os.Getenv(syslogFormatCLIChildEnv)
	if format == "" {
		t.Skip("child half of TestSyslogFormatCLI_*; runs only when re-executed")
	}
	addr, empty, zero := "udp://127.0.0.1:9", "", 0
	s := &startupState{
		fc:              &FileConfig{},
		syslogAddr:      &addr,
		syslogFormat:    &format,
		otlpEndpoint:    &empty,
		auditLog:        &empty,
		requestLogPath:  &empty,
		requestLogMaxMB: &zero,
	}
	initObservability(s)
	t.Cleanup(disableActiveSyslog)
	_, _, sw := syslogConfiguredSnapshot()
	if sw == nil {
		t.Fatalf("syslog writer not published")
	}
	t.Logf("BOOTED wire-format=%s", sw.Format())
}

func TestSyslogFormatCLI_InvalidValueRefusesToStart(t *testing.T) {
	for _, bad := range []string{"RFC5424", "5424", "rfc-5424"} {
		t.Run(bad, func(t *testing.T) {
			out, ok := runSyslogFormatCLIStartup(t, bad)
			if ok || strings.Contains(out, "BOOTED") {
				t.Fatalf("-syslog-format %q started instead of refusing (config.yaml and the admin API both reject it):\n%s", bad, out)
			}
			if !strings.Contains(out, "-syslog-format") {
				t.Fatalf("refusal does not name the -syslog-format flag:\n%s", out)
			}
		})
	}
}

func TestSyslogFormatCLI_ValidValueStarts(t *testing.T) {
	for _, good := range []string{"rfc3164", "rfc5424"} {
		t.Run(good, func(t *testing.T) {
			out, ok := runSyslogFormatCLIStartup(t, good)
			if !ok || !strings.Contains(out, "BOOTED wire-format="+good) {
				t.Fatalf("-syslog-format %q did not start with that format:\n%s", good, out)
			}
		})
	}
}

// TestValidSyslogFormat pins the shared predicate the YAML (validateEnums) and
// CLI (initObservability) paths both use.
func TestValidSyslogFormat(t *testing.T) {
	for _, tc := range []struct {
		f    string
		want bool
	}{
		{"", true}, {"rfc3164", true}, {"rfc5424", true},
		{"RFC5424", false}, {"RFC3164", false}, {"5424", false}, {"rfc-5424", false}, {" rfc5424", false},
	} {
		if got := validSyslogFormat(tc.f); got != tc.want {
			t.Errorf("validSyslogFormat(%q) = %v, want %v", tc.f, got, tc.want)
		}
	}
}
