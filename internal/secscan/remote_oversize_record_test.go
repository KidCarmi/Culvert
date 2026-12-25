package secscan

import (
	"net/http"
	"testing"
	"time"
)

// TestRemoteScanOversize_RecordsTheSidecarRefusal pins the record the
// operator-contract row reads: a 413 from the sidecar advances the dedicated
// count and stamps a recent time, and a fault (5xx) does not touch it.
func TestRemoteScanOversize_RecordsTheSidecarRefusal(t *testing.T) {
	resetRemoteLogGates(t)
	captureScanSkipped(t)

	fault := sidecar(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	before, _, _ := RemoteScanOversize()
	_ = newRemoteAt(t, fault.URL).ScanBody([]byte("payload"), "")
	if got, _, _ := RemoteScanOversize(); got != before {
		t.Fatalf("a sidecar fault moved the window-refusal count %d -> %d", before, got)
	}

	tooBig := sidecar(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
	})
	if res := newRemoteAt(t, tooBig.URL).ScanBody([]byte("payload"), ""); res != nil {
		t.Fatalf("fail-open posture changed: got %+v", res)
	}
	total, ago, ok := RemoteScanOversize()
	if !ok || total != before+1 {
		t.Fatalf("RemoteScanOversize() = (%d, %v, %v), want count %d and ok", total, ago, ok, before+1)
	}
	if ago < 0 || ago > time.Minute {
		t.Fatalf("latest refusal reported %v ago, want just now", ago)
	}
}
