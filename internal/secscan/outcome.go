package secscan

// Outcome is what content inspection did with ONE response body. It is the
// closed vocabulary the per-request traffic record carries in its
// "inspection" field (logstore.Entry.Inspection, compliance finding F-018).
//
// It exists because ScanBody's return value cannot carry it: nil means "do
// not block", and that is the answer for a body the engines scanned and found
// clean, for one the engines never saw (scanning off, hash allowlisted, empty)
// and for one forwarded because the engine was unreachable (fail-open). The
// counters and diagnostics already separate those per NODE; this separates
// them per BODY.
//
// The value is a string constant chosen on a branch the scan already takes,
// so reporting it costs no allocation, no lock and no clock read, and it
// carries no destination, client or identity data.
//
// Reporting an outcome never changes one: every posture below is decided
// exactly where it was decided before this type existed.
type Outcome string

const (
	// OutcomeNone is the zero value: no body reached content inspection, or
	// the record was written before the body was fetched. It serializes as an
	// absent field, which is also what every record written before this
	// vocabulary existed looks like.
	OutcomeNone Outcome = ""

	// OutcomeScannedClean means every engine configured for this body
	// answered and none matched (including a clean verdict replayed from the
	// hash cache, which is the earlier answer for byte-identical content). On
	// the remote back end it means the scan service answered with an
	// affirmative clean verdict; what its own engines did is not in the reply.
	OutcomeScannedClean Outcome = "scanned_clean"

	// OutcomeScannedPartial means the scan window was inspected and found
	// clean, and bytes beyond it were then relayed uninspected. Set by the
	// request path, the only place that learns the body ran past the window.
	OutcomeScannedPartial Outcome = "scanned_partial"

	// OutcomeBlocked means the content was refused because of what it IS — an
	// engine finding, a content pattern, a blocked archive or polyglot, or a
	// compressed body that expands past the ratio allowance.
	OutcomeBlocked Outcome = "blocked"

	// OutcomeFailedClosed means the scan did not finish — the scan budget ran
	// out or the scanner reported itself at capacity — and the body was
	// REFUSED. A verdict about the infrastructure, not about the content.
	OutcomeFailedClosed Outcome = "failed_closed"

	// OutcomeFailedOpen means an engine that should have inspected this body
	// could not (unreachable or erroring scan service, ClamAV fault, a scan
	// engine panic) and the body was FORWARDED without its verdict.
	OutcomeFailedOpen Outcome = "failed_open"

	// OutcomeSkippedSize means forwarded unscanned because the object is
	// larger than a scan window — the declared length exceeds this node's
	// window, or the scan service answered 413 for its own.
	OutcomeSkippedSize Outcome = "skipped_size"

	// OutcomeSkippedType means forwarded unscanned because the only engine
	// enabled does not inspect this content type. Set by the request path.
	OutcomeSkippedType Outcome = "skipped_type"

	// OutcomeSkippedDisabled means forwarded unscanned because no body-scanning
	// engine is enabled on this node.
	OutcomeSkippedDisabled Outcome = "skipped_disabled"

	// OutcomeSkippedExcluded means forwarded unscanned because an administrator
	// allowlisted the destination host or the content hash.
	OutcomeSkippedExcluded Outcome = "skipped_excluded"

	// OutcomeNotApplicable means the response carried no body bytes to inspect.
	OutcomeNotApplicable Outcome = "not_applicable"
)

// Outcomes lists every non-empty Outcome, in the order documentation and the
// API schema present them. Tests pin the schema and the UI labels against it.
func Outcomes() []Outcome {
	return []Outcome{
		OutcomeScannedClean, OutcomeScannedPartial, OutcomeBlocked,
		OutcomeFailedClosed, OutcomeFailedOpen, OutcomeSkippedSize,
		OutcomeSkippedType, OutcomeSkippedDisabled, OutcomeSkippedExcluded,
		OutcomeNotApplicable,
	}
}

// outcomeOfResult classifies a blocking Result. Source "timeout" is the one
// vocabulary both back ends use for "the scan did not finish" (noteScanTimeout,
// remoteScanRefused, and the cooldown memo of either), so it is the fail-closed
// marker; every other blocking Result names a finding.
func outcomeOfResult(r *Result) Outcome {
	if r.Source == "timeout" {
		return OutcomeFailedClosed
	}
	return OutcomeBlocked
}
