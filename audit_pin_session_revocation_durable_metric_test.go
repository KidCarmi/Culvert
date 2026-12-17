package main

// audit_pin_session_revocation_durable_metric_test.go — pins metrics.go's
// culvert_session_revocation_durable = 1 branch. No test scraped /metrics on
// purpose while revocations were durable: the branch ran only when an earlier
// test (TestLoadSession_LoadsRevocationsFromFile, now isolated) had left the
// process-global revocation health record saying "configured", so the
// coverage-equivalence audit saw it flip with the shuffle order. The pin
// configures persistence under the revocation isolation primitive and scrapes.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/session"
)

// scrapeSessionRevocationDurable returns culvert_session_revocation_durable
// from /metrics, or -1 when the series is absent.
func scrapeSessionRevocationDurable(t *testing.T) int {
	t.Helper()
	prevTok := metricsToken
	metricsToken = ""
	defer func() { metricsToken = prevTok }()
	w := httptest.NewRecorder()
	handleMetrics(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "culvert_session_revocation_durable "); ok {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				t.Fatalf("unparseable durable value %q", v)
			}
			return n
		}
	}
	return -1
}

// TestAuditPin_SessionRevocationDurableGaugeReportsOne: with a revocations
// file configured in an existing directory and no load or write fault, the
// gauge reports 1; on the unconfigured default it reports 0.
func TestAuditPin_SessionRevocationDurableGaugeReportsOne(t *testing.T) {
	withChaos68Revocations(t)

	if got := scrapeSessionRevocationDurable(t); got != 0 {
		t.Fatalf("durable = %d on an unconfigured node, want 0 (-1: series missing)", got)
	}

	path := filepath.Join(t.TempDir(), "revocations.json")
	session.SetRevocationsPath(path)
	noteRevocationPersistenceConfigured(path)
	if !revocationsAreDurable() {
		t.Fatal("precondition: a configured revocations file in an existing directory must be durable")
	}
	if got := scrapeSessionRevocationDurable(t); got != 1 {
		t.Fatalf("durable = %d with persistence configured and healthy, want 1", got)
	}
}
