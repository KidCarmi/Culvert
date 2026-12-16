package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSyslogTestProbeIsReachableFromTheGUI: every syslog_feed Diagnostics row
// and the syslog_feed_down alert tell the operator to confirm the collector
// with an active probe. That probe used to exist only as POST
// /api/syslog/test, so the remediation the product itself prescribed needed
// curl. This walls the GUI path: the button exists in the Syslog / SIEM panel,
// is dispatched, and its handler calls the probe and renders the server's
// outcome rather than inferring one.
func TestSyslogTestProbeIsReachableFromTheGUI(t *testing.T) {
	raw, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatalf("reading the admin UI: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		`data-click="testSyslog"`,
		`case 'testSyslog':`,
		`id="s-syslog-test"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("admin UI is missing %q: the syslog test probe is not reachable from Settings", want)
		}
	}
	body := jsFunctionBody(t, src, "async function testSyslog()")
	if !strings.Contains(body, "'/api/syslog/test'") || !strings.Contains(body, "method: 'POST'") {
		t.Error("testSyslog does not POST /api/syslog/test")
	}
	if !strings.Contains(body, "res.outcome") || !strings.Contains(body, "res.message") {
		t.Error("testSyslog must render the server's outcome and message, not its own verdict")
	}
}

// TestSyslogFeedRemediationNamesTheGUIProbe: the Diagnostics rows that ask
// the operator to confirm connectivity must name the GUI control, with the
// API kept for automation.
func TestSyslogFeedRemediationNamesTheGUIProbe(t *testing.T) {
	for _, file := range []string{"syslog_health.go", "diagnostics.go"} {
		raw, err := os.ReadFile(filepath.Join(pkgSourceDir(), file))
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "OperatorAction:") && strings.Contains(line, "/api/syslog/test") &&
				!strings.Contains(line, "Send test event") {
				t.Errorf("%s:%d: an OperatorAction sends the operator to POST /api/syslog/test without naming the Settings button", file, i+1)
			}
		}
	}
}
