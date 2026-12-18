package main

// diagnostics_scan_sidecar_window.go — operator-contract row for response
// bodies the scan SIDECAR refused as larger than its own scan window.
//
// Each process derives its scan window from its own configuration and nothing
// reconciles them (CHAOS-101). When the sidecar's window is the narrower one it
// answers 413, and this node forwards that body UNSCANNED (fail-open,
// internal/secscan remoteScanOversize). The event was counted only in the
// shared stat_scan_skipped figure, which also counts bodies larger than THIS
// node's window, an accepted cost. The two need opposite responses, and telling
// them apart meant querying the sidecar's /health by hand and comparing windows.
//
// Report-only: reads a counter and a timestamp the refusal path already
// passes through; no change to scanning, windows or the fail-open posture. The
// row is viewer-readable, so it carries counts and sizes only, never a
// destination or the sidecar URL.

import (
	"fmt"
	"time"

	"github.com/KidCarmi/Culvert/internal/secscan"
)

// scanSidecarWindowCode is the operator-contract code of the row below.
const scanSidecarWindowCode = "scan_sidecar_window_narrower"

// scanSidecarWindowRecent is how long after the latest refusal the row keeps
// warning, so it clears on its own once the sidecar is fixed instead of staying
// amber until this node restarts.
const scanSidecarWindowRecent = 24 * time.Hour

// checkScanSidecarWindow contributes the row only in sidecar mode and only when
// the sidecar refused a body within scanSidecarWindowRecent.
func checkScanSidecarWindow() []OperatorContractCheck {
	if globalRemoteScanner == nil || !globalRemoteScanner.Enabled() {
		return nil
	}
	total, ago, ok := secscan.RemoteScanOversize()
	if !ok {
		return nil
	}
	return scanSidecarWindowRows(total, ago, maxScanBufferBytes())
}

// scanSidecarWindowRows builds the row from the refusal count, the time since
// the latest refusal and the largest body this node sends to the sidecar.
func scanSidecarWindowRows(total int64, ago time.Duration, nodeWindow int64) []OperatorContractCheck {
	if total <= 0 || ago > scanSidecarWindowRecent {
		return nil
	}
	size := formatScanWindow(nodeWindow)
	return []OperatorContractCheck{{
		Code:   scanSidecarWindowCode,
		Status: diagWarn,
		Message: fmt.Sprintf("%d response body(ies) were forwarded UNSCANNED since startup because the scan sidecar refused them "+
			"as larger than ITS scan window (fail-open); the most recent was %s ago. This node sends bodies of up to %s to the "+
			"sidecar, so the sidecar's window is the narrower of the two. These refusals are also counted in the Security "+
			"Scanning panel's skipped figure, which on its own cannot tell them apart from bodies larger than this node's window",
			total, ago.Truncate(time.Second), size),
		OperatorAction: fmt.Sprintf("Set security.max_scan_mb on the scan sidecar to at least %s and restart the sidecar "+
			"(startup configuration of that process). Its GET /health reply reports scan_window_bytes and oversize_refused "+
			"to confirm. Mind its memory: the sidecar admits fewer concurrent scans as its window grows. "+
			"This row clears 24h after the last refusal.", size),
	}}
}

// formatScanWindow renders a window in whole MiB when it is one, else in bytes.
func formatScanWindow(b int64) string {
	if b > 0 && b%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", b>>20)
	}
	return fmt.Sprintf("%d bytes", b)
}
