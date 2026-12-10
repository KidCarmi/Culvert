package main

import (
	"fmt"
	"sync/atomic"
	"time"
)

// cdrOversizeRecentCode is the operator-contract code of the row below.
const cdrOversizeRecentCode = "cdr_oversize_skipped_recent"

// cdrOversizeRecentWindow is how long after the most recent oversize skip the
// row keeps warning. Bounded like cdrFailOpenRecentWindow so the row clears on
// its own instead of staying amber until a restart.
const cdrOversizeRecentWindow = 24 * time.Hour

// cdrOversizeLastMono is the monoNanos stamp of the most recent document that
// skipped CDR because it was larger than the effective per-file cap (the
// Culvert-side gate in cdrGateOversize, or Sluice answering file_too_large).
// Such a document continues down the response pipeline unsanitized whatever
// fail_mode says; DPI and antivirus still run after it. 0 means "never".
// Monotonic (CHAOS-83), process-local, never persisted. Observability only:
// nothing on the request path reads it.
var cdrOversizeLastMono int64

// noteCDROversizeSkip records the time of an oversize skip.
func noteCDROversizeSkip() {
	atomic.StoreInt64(&cdrOversizeLastMono, monoNanos())
}

// checkCDROversizeSkipped makes realized oversize skips visible on the operator
// contract. An oversize document is NOT a fail-mode event, so neither the "cdr"
// availability row nor cdr_fail_open_recent reports it, and unlike CDR_ERROR it
// writes no request-log row: before this, the only signals were
// culvert_cdr_oversize_skipped_total on /metrics and a raw log line. An
// administrator who enabled CDR had no GUI way to learn that large documents
// are reaching users without sanitization. Report-only: reads the existing
// counter and the timestamp above, changes no cap and no outcome. Contributes
// NO row unless CDR is enabled and a skip happened within the window.
func checkCDROversizeSkipped() []OperatorContractCheck {
	last := atomic.LoadInt64(&cdrOversizeLastMono)
	if last == 0 {
		return nil
	}
	return cdrOversizeSkippedRows(cdrActiveConfig(), atomic.LoadInt64(&statCDROversizeSkipped), monoSince(last))
}

// cdrOversizeSkippedRows builds the row from the count and the running time
// elapsed since the latest skip.
func cdrOversizeSkippedRows(cfg CDRConfig, total int64, ago time.Duration) []OperatorContractCheck {
	if !cfg.Enabled || total <= 0 || ago > cdrOversizeRecentWindow {
		return nil
	}
	capMB := min(cfg.maxFileSizeBytes(), cdrMaxFileSize) >> 20
	return []OperatorContractCheck{{
		Code:   cdrOversizeRecentCode,
		Status: diagWarn,
		Message: fmt.Sprintf("%d document(s) skipped CDR UNSANITIZED since startup because they were larger than the "+
			"per-file size cap (%d MB here, or the Sluice profile's own lower cap); the most recent was %s ago. "+
			"This applies whatever fail_mode is set to. Each continued to DPI and antivirus scanning, which may still "+
			"have blocked it", total, capMB, ago.Truncate(time.Second)),
		OperatorAction: "Compare the cap under CDR → Overview (Max file size, and each profile's limit) with the documents " +
			"your users download; the log line \"CDR: skip oversize\" names each destination. A cap set below 50 MB " +
			"(cdr.max_file_size_mb or -cdr-max-file-size-mb, startup configuration, restart required) can be raised to " +
			"at most 50 MB, the most CDR will ever send to Sluice. If larger documents must not reach users unsanitized, " +
			"block large downloads of those file types by policy. This row clears 24h after the last skip.",
	}}
}
