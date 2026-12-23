package main

// diagnostics_remote_scan.go — operator-contract row for the remote scan
// service of a node that delegates body scanning (compliance finding F-017).
//
// With -scan-svc-url set this process runs no ClamAV, YARA or content-pattern
// engine of its own: every body goes to the scan service. The local ClamAV rows
// are deliberately silent in that mode (there is no local daemon to report),
// /health and /ready report ClamAV as not configured, and until this row
// existed nothing on the one-page diagnostics report said whether the service
// that does ALL the scanning was answering. When it is not, the node keeps
// serving: a connection that fails or an error reply forwards the body without
// scanning (fail-open, internal/secscan RemoteScanner.ScanBody), and a scan
// that runs out of time is blocked (fail-closed). The verdict read healthy
// through both.
//
// Report-only. No change to scanning, to either failure posture, to /health or
// /ready, and the local ClamAV rows stay suppressed in this mode. The row is
// present only while scanning is delegated.
//
// The row is viewer-readable, so it carries a bounded reason class and
// counters, never the service URL or the probe error text; both stay on the
// Security Scanning panel and in the log.
//
// Cost: one GET /health to the scan service per remoteScanHealthTTL, however
// many callers ask, and a caller waits at most remoteScanHealthWait for it
// before being answered from the previous observation. Never on the request
// path.

import (
	"fmt"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// remoteScanServiceCode is the diagnostics code of the row below.
const remoteScanServiceCode = "remote_scan_service"

const (
	// remoteScanHealthTTL is how long one observation answers every caller.
	remoteScanHealthTTL = 30 * time.Second
	// remoteScanHealthWait bounds how long a diagnostics read waits on a probe.
	// The probe itself is bounded at 5 s by RemoteScanner.Health.
	remoteScanHealthWait = 750 * time.Millisecond
)

// remoteScanObservation is one finished health probe. reason is "" when the
// service answered, otherwise a bounded secscan.ProbeReason* class.
type remoteScanObservation struct {
	scanner *RemoteScanner
	url     string
	at      time.Time
	reason  string
}

// remoteScanFlight is a probe in progress.
type remoteScanFlight struct {
	scanner *RemoteScanner
	url     string
	done    chan struct{}
}

// remoteScanHealth caches the latest observation and coalesces probes. Keyed
// by the scanner and its URL, so a reconfigured scanner is never answered with
// the previous one's state.
var remoteScanHealth struct {
	mu     sync.Mutex
	last   *remoteScanObservation
	flight *remoteScanFlight
}

// readRemoteScanHealth returns the reachability of the scan service rs points
// at. observed is false only when no probe of this scanner has finished yet.
func readRemoteScanHealth(rs *RemoteScanner) (reason string, observed bool) {
	url := rs.URL()
	h := &remoteScanHealth

	h.mu.Lock()
	if o := h.last; o != nil && o.scanner == rs && o.url == url && time.Since(o.at) < remoteScanHealthTTL {
		h.mu.Unlock()
		return o.reason, true
	}
	f := h.flight
	if f == nil || f.scanner != rs || f.url != url {
		f = &remoteScanFlight{scanner: rs, url: url, done: make(chan struct{})}
		h.flight = f
		go runRemoteScanProbe(f)
	}
	h.mu.Unlock()

	timer := time.NewTimer(remoteScanHealthWait)
	defer timer.Stop()
	select {
	case <-f.done:
	case <-timer.C:
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if o := h.last; o != nil && o.scanner == rs && o.url == url {
		return o.reason, true // fresh, or the previous observation of this scanner
	}
	return "", false
}

// runRemoteScanProbe performs one health probe and records it. It runs on its
// own goroutine so no caller waits on the network past its bound, and a caller
// that goes away cannot cancel the probe the others wait on.
func runRemoteScanProbe(f *remoteScanFlight) {
	defer recoverGoroutine("remote-scan-health-probe")
	defer func() {
		remoteScanHealth.mu.Lock()
		if remoteScanHealth.flight == f {
			remoteScanHealth.flight = nil
		}
		remoteScanHealth.mu.Unlock()
		close(f.done)
	}()
	reason := secscan.ProbeFailureReason(f.scanner.Health())
	remoteScanHealth.mu.Lock()
	remoteScanHealth.last = &remoteScanObservation{scanner: f.scanner, url: f.url, at: time.Now(), reason: reason}
	remoteScanHealth.mu.Unlock()
}

// checkRemoteScanService returns one row while body scanning is delegated to a
// remote scan service, and nothing otherwise.
func checkRemoteScanService() []OperatorContractCheck {
	rs := globalRemoteScanner
	if rs == nil || !rs.Enabled() {
		return nil
	}
	reason, observed := readRemoteScanHealth(rs)
	c := secscan.Counters()
	return []OperatorContractCheck{remoteScanServiceRow(reason, observed, c.RemoteScanFail, c.ScanTimeout)}
}

// remoteScanServiceRow builds the row from the probe outcome and the two
// counters that record what happened to content: forwarded counts bodies
// passed on without scanning (fail-open), blocked counts scans refused for
// running out of time or capacity (fail-closed).
func remoteScanServiceRow(reason string, observed bool, forwarded, blocked int64) OperatorContractCheck {
	const panel = "The Security Scanning panel shows the scan service address and its live status."
	switch {
	case !observed:
		return OperatorContractCheck{
			Code:           remoteScanServiceCode,
			Status:         diagWarn,
			Message:        "This node sends all content to a remote scan service for scanning, and that service has not answered a health check yet." + remoteScanCounts(forwarded, blocked),
			OperatorAction: "Reload this page in a few seconds. If this row stays, check that the scan service is running and reachable from this node. " + panel,
		}
	case reason == "":
		return OperatorContractCheck{
			Code:    remoteScanServiceCode,
			Status:  diagOK,
			Message: "This node sends all content to a remote scan service for scanning, and that service is answering." + remoteScanCounts(forwarded, blocked),
		}
	}
	consequence := "Content is being forwarded WITHOUT any malware or content scan (fail-open), because this node has no scan engine of its own."
	if reason == secscan.ProbeReasonTimeout {
		consequence = "Content that needs scanning is being blocked when its scan runs out of time (fail-closed). If the service starts refusing connections instead, content is forwarded WITHOUT any scan (fail-open). This node has no scan engine of its own."
	}
	return OperatorContractCheck{
		Code:    remoteScanServiceCode,
		Status:  diagWarn,
		Message: fmt.Sprintf("The remote scan service is not answering (reason: %s). %s%s", reason, consequence, remoteScanCounts(forwarded, blocked)),
		OperatorAction: "Restore the scan service: check that it is running, that its address is correct, and that this node can reach it over the network. " +
			panel + " This row clears within about 30 seconds of the service answering, with no restart. The failure behaviour itself is not changed by this row.",
	}
}

// remoteScanCounts renders the since-start outcome counters, or nothing when
// both are zero.
func remoteScanCounts(forwarded, blocked int64) string {
	switch {
	case forwarded > 0 && blocked > 0:
		return fmt.Sprintf(" Since this node started, %d body(ies) were forwarded without scanning and %d scan(s) were blocked for running out of time or capacity.", forwarded, blocked)
	case forwarded > 0:
		return fmt.Sprintf(" Since this node started, %d body(ies) were forwarded without scanning.", forwarded)
	case blocked > 0:
		return fmt.Sprintf(" Since this node started, %d scan(s) were blocked for running out of time or capacity.", blocked)
	}
	return ""
}
