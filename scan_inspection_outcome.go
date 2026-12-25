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
// Where the outcome is written. It rides the rows that are written AFTER the
// body-scan stage — every scan-stage block row on both paths, and the
// inspected inner-request row (the per-rule "log full URL" entry). The allow
// row of a plain-HTTP request and the CONNECT row of an inspected tunnel are
// written at the POLICY decision, before the upstream is contacted, so no
// outcome exists when they are built; they stay where they are and stay
// byte-identical.
//
// For those requests the record is completed by EXCEPTION: when a response is
// forwarded without a completed inspection (failed_open, skipped_size,
// scanned_partial) and no later row carries that outcome, one follow-up row
// with status SCAN_INCOMPLETE is written (recordScanException). A clean scan
// writes nothing more, and neither does a response that was not scanned
// because of how the node is configured (skipped_disabled, skipped_type,
// skipped_excluded) — those are settings, visible in diagnostics, and a row
// per request would double the log for as long as the setting stands.
//
// Nothing here changes what is scanned, blocked or forwarded.

import (
	"io"
	"net/http"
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

// scanIncompleteStatus is the request-log status of the follow-up row written
// when a response was forwarded without a completed content inspection. It
// sits beside SCAN_BLOCKED: that row says inspection refused a body, this one
// says a body went out that inspection did not (fully) cover. The row's
// inspection field says which of the three reasons applied.
const scanIncompleteStatus = "SCAN_INCOMPLETE"

// scanExceptionOutcome reports whether a FORWARDED response's outcome is one
// the traffic record must state explicitly: an engine could not inspect the
// body (failed_open), the body was larger than a scan window (skipped_size),
// or only the scan window was inspected (scanned_partial).
//
// Everything else is deliberately not an exception. scanned_clean and
// not_applicable are the ordinary case, inferred from the absence of a
// follow-up row. skipped_disabled, skipped_type and skipped_excluded are
// configuration, not events. The zero value — no body-scan stage ran — is the
// first comparison to fail, so a request that was never scanned pays for
// three length compares and nothing else.
func scanExceptionOutcome(o secscan.Outcome) bool {
	switch o {
	case secscan.OutcomeFailedOpen, secscan.OutcomeSkippedSize, secscan.OutcomeScannedPartial:
		return true
	}
	return false
}

// recordScanException writes the SCAN_INCOMPLETE follow-up row for a response
// that was forwarded without a completed inspection.
//
// It repeats what the allow row said, so the two can be read together: the
// same client and identity, the method and host of the allow row, and the
// rule that allowed the request (name, stable ID and action), plus the URL
// when that rule logs full URLs. method, host and sslAction are passed by the
// caller because the two paths' allow rows differ there: a plain-HTTP row
// carries the request's own method and Host with no TLS action; inside an
// inspected tunnel the rows written after the CONNECT carry "CONNECT", the
// bare host and "inspect", like every block row of that tunnel.
//
// The row is LOG-ONLY (recordRequestLogOnly): the request was counted once, as
// allowed, when it was decided. Running the stats fan-out again would count a
// second request, and this is neither a block nor a threat verdict, so it
// moves no request, allow, block or top-host counter and fires no alert. The
// node-level scan counters and alerts already fired where the scan stage took
// the branch.
//
// Like a block row it is not subject to the rule's "log traffic" switch: that
// switch silences the routine allow row, and this row exists precisely
// because the request was not routine. It goes through persistLogEntry, so
// every sink and the destination-privacy posture apply unchanged.
func recordScanException(id ProxyIdentity, method, host, sslAction, path string, match *PolicyMatch, dec *DecryptionBlock, inspection secscan.Outcome) {
	ruleName, uri := "default-allow", ""
	auth := AuthLogFields{Dec: dec, AuthSource: id.AuthSource, Inspection: inspection}
	if match != nil && match.Rule != nil {
		ruleName = match.Rule.Name
		auth.RuleID = match.Rule.ID
		if match.Rule.LogFullURI {
			uri = policyLogURI(host, path)
		}
	}
	recordRequestLogOnly(id.ClientIP, method, host, scanIncompleteStatus, ruleName, string(ActionAllow), id.Identity, sslAction, uri, auth)
}

// httpScanTrack carries a plain-HTTP response's outcome from the scan stage to
// the point where the body has been relayed. It is a value in the caller's
// frame and is never captured by the overflow callback, so it costs no
// allocation; the one thing it must learn late — whether the body ran past the
// scan window — it reads from the reader that already records it.
type httpScanTrack struct {
	outcome secscan.Outcome
	// tail is the remainder reader when the scan window filled; its fired
	// flag is set on the goroutine that relays the body, which is the one
	// that reads it back.
	tail *overflowSignalReader
}

// set records an outcome decided without buffering the body. nil-safe so
// callers that only want the pipeline's verdict pass no tracker.
func (t *httpScanTrack) set(o secscan.Outcome) {
	if t != nil {
		t.outcome = o
	}
}

// scanned records the engines' outcome for a buffered body that was not
// refused, and keeps the remainder reader so final can tell whether bytes
// past the scan window were relayed.
func (t *httpScanTrack) scanned(o secscan.Outcome, rest io.Reader) {
	if t == nil {
		return
	}
	t.outcome = o
	t.tail, _ = rest.(*overflowSignalReader)
}

// final is the outcome once the body has been relayed; the same rule as
// inspectionTrack.final.
func (t *httpScanTrack) final() secscan.Outcome {
	if t.outcome == secscan.OutcomeScannedClean && t.tail != nil && t.tail.fired {
		return secscan.OutcomeScannedPartial
	}
	return t.outcome
}

// recordHTTPScanException writes the follow-up row for a plain-HTTP response
// whose relay has finished, if its outcome calls for one. The allow row of
// this request was written at the policy decision with the request's method,
// its Host and no TLS action, so the follow-up row repeats those.
func recordHTTPScanException(r *http.Request, match *PolicyMatch, id ProxyIdentity, t *httpScanTrack) {
	if o := t.final(); scanExceptionOutcome(o) {
		recordScanException(id, r.Method, r.Host, "", r.URL.Path, match, nil, o)
	}
}

// inspectedDeliveryLogsOutcome reports whether a delivered inner request of an
// inspected tunnel gets its own row — the per-rule "log full URL" entry, which
// carries the outcome itself. When it does not, the outcome has nowhere to go
// but a follow-up row.
func inspectedDeliveryLogsOutcome(match *PolicyMatch) bool {
	return match != nil && match.Rule != nil && match.Rule.LogFullURI && ruleLogsTraffic(match.Rule)
}

// logInspectedDelivery writes what the request log records for one DELIVERED
// inner request of an inspected tunnel, on either transport: the per-rule "log
// full URL" row carrying the outcome, or — when the rule writes no such row —
// the follow-up row, and only if the response was forwarded without a
// completed inspection. Never both: a delivered row already says it.
//
// clientIP is the delivered row's existing client field (the tunnel's peer
// address); the follow-up row takes the client from id, as the allow row and
// the tunnel's block rows do.
func logInspectedDelivery(clientIP, method, hostOnly, path string, match *PolicyMatch, id ProxyIdentity, dec *DecryptionBlock, inspection secscan.Outcome) {
	if inspectedDeliveryLogsOutcome(match) {
		recordRequestLogOnly(clientIP, method, hostOnly, "OK", match.Rule.Name, string(ActionAllow), id.Identity, "inspect", policyLogURI(hostOnly, path), AuthLogFields{RuleID: match.Rule.ID, Dec: dec, AuthSource: id.AuthSource, Inspection: inspection})
		return
	}
	if scanExceptionOutcome(inspection) {
		recordScanException(id, http.MethodConnect, hostOnly, "inspect", path, match, dec, inspection)
	}
}

// recordBrokenDeliveryScanException covers the inspected response whose
// delivery started and then failed. Neither transport driver writes a
// delivered row for it, so a body that was going out without a completed
// inspection is recorded here or nowhere — whatever the rule logs. A client or
// origin that drops the connection part-way must not be able to erase the
// record of what it was sent.
func recordBrokenDeliveryScanException(ex *inspectExchange) {
	if o := ex.inspection.final(); scanExceptionOutcome(o) {
		recordScanException(ex.id, http.MethodConnect, ex.host, "inspect", ex.req.URL.Path, ex.match, ex.dec, o)
	}
}
