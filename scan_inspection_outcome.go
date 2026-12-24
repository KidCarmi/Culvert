package main

// scan_inspection_outcome.go — the per-request content-inspection outcome on
// the traffic record (compliance finding F-018).
//
// The scan pipelines already know, branch by branch, what they did with a
// response body; they simply never wrote it down. A nil scan result means "do
// not block", so a body the engines found clean, one no engine was configured
// to read, and one forwarded because the scan service refused the connection
// all left the same trace in the request log: nothing. Node-level surfaces
// (the scan-skipped and scan-failure counters, the remote-scan and ClamAV
// diagnostics rows, the scan_skipped / scan_svc alerts) do separate them, but
// per NODE; this carries the answer on the ROW.
//
// Scope, stated plainly because it is the limit of this change: the outcome
// rides the rows that are written AFTER the body-scan stage — every
// scan-stage block row on both paths, and the inspected inner-request row
// (the per-rule "log full URL" entry). The allow row of a plain-HTTP request
// and the CONNECT row of an inspected tunnel are written at the POLICY
// decision, before the upstream is contacted, so no outcome exists when they
// are built; they stay byte-identical. Putting an outcome on those requires
// writing a row later than today, which is a log-timing decision this file
// deliberately does not take.
//
// Nothing here changes what is scanned, blocked or forwarded.

import (
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// inspectionTrack carries one inspected exchange's outcome from the scan stage
// to the row written after delivery. It lives inside inspectExchange, so it
// costs no allocation of its own.
type inspectionTrack struct {
	outcome secscan.Outcome
	// overflowed is set by the scan-window overflow signal, which fires while
	// the body is being relayed — on whichever goroutine the transport leg
	// copies it — hence atomic.
	overflowed atomic.Bool
}

// set records the scan stage's outcome. nil-safe so callers that only want the
// pipeline's verdict (tests, the legacy entry point) pass no tracker.
func (t *inspectionTrack) set(o secscan.Outcome) {
	if t != nil {
		t.outcome = o
	}
}

// noteOverflow records that bytes past the scan window were relayed.
func (t *inspectionTrack) noteOverflow() {
	if t != nil {
		t.overflowed.Store(true)
	}
}

// final is the outcome to record once the exchange has been delivered. A body
// that scanned clean inside the window and then ran past it was only partly
// inspected; every other outcome already says why the body was not (fully)
// scanned and is not softened by the overflow.
func (t *inspectionTrack) final() secscan.Outcome {
	if t.outcome == secscan.OutcomeScannedClean && t.overflowed.Load() {
		return secscan.OutcomeScannedPartial
	}
	return t.outcome
}

// unbufferedInspection names why the inspect path forwarded a body without
// buffering it: the host is on the admin scan exclusions list, or nothing that is
// enabled inspects this content type. bodyNeedsBuffering returned false for
// the second case, which leaves exactly two possibilities — the content-pattern
// engine is on but only reads text, or no engine is on at all.
func unbufferedInspection(hostExcluded bool) secscan.Outcome {
	switch {
	case hostExcluded:
		return secscan.OutcomeSkippedExcluded
	case dpiScanner.Enabled():
		return secscan.OutcomeSkippedType
	default:
		return secscan.OutcomeSkippedDisabled
	}
}

// deliveredInspection folds the local content-pattern (DPI) stage into the
// engine outcome for a body that was NOT blocked. Only one case needs it: the
// body-scan engines are off, so the body was buffered solely for the
// content-pattern engine. If that engine read it, the body was scanned; if it
// did not, the host is on the pattern-bypass list (the one way to be buffered
// for an engine that then declines), which is an administrator exclusion.
// Every other engine outcome stands: a clean pattern pass does not turn an
// antivirus leg that failed open into a clean scan.
func deliveredInspection(engine secscan.Outcome, patternScanned bool) secscan.Outcome {
	if engine != secscan.OutcomeSkippedDisabled {
		return engine
	}
	if patternScanned {
		return secscan.OutcomeScannedClean
	}
	return secscan.OutcomeSkippedExcluded
}

// safeScanBodyOutcome runs the body scan with panic recovery — the remote scan
// service when one is configured (contentType lets it apply its content-pattern
// checks too), the local scanner otherwise — and reports what the scan did. A
// scan-engine panic is recovered exactly as before — the body is forwarded —
// and is therefore reported as what it is: failed open.
func safeScanBodyOutcome(data []byte, contentType string) (result *SecurityScanResult, outcome secscan.Outcome) {
	defer func() {
		if r := recover(); r != nil {
			logErrorf("SecurityScan: panic in ScanBody recovered: %v", r)
			result = nil
			outcome = secscan.OutcomeFailedOpen
		}
	}()
	if globalRemoteScanner.Enabled() {
		return globalRemoteScanner.ScanBodyOutcome(data, contentType)
	}
	return globalSecScanner.ScanBodyOutcome(data)
}
