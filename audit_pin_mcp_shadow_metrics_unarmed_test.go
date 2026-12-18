package main

// Equivalence-audit pin: the "Shadow never armed" arms of
// mcpLiveExecutorMetrics (mcp_live_startup.go, `return nil`) and
// writeMCPShadowMetrics (mcp_shadow_metrics.go, `if m == nil { return }`).
// Both read globalMCPShadowMetrics, which newMCPShadowMetrics publishes once
// per process through a sync.Once and nothing clears. They ran only when a
// test read them (a /metrics scrape, a live-tier composition) before the first
// test that armed Shadow, so whether they were covered depended on the
// shuffle order. The pin owns the global (it does not touch the Once, so a
// later newMCPShadowMetrics still returns the instance the process published)
// and drives both the unarmed and the armed arm.

import (
	"strings"
	"testing"
)

// auditPinSetShadowMetrics replaces globalMCPShadowMetrics for the test and
// restores the previous value on cleanup.
func auditPinSetShadowMetrics(t *testing.T, m *mcpShadowMetrics) {
	t.Helper()
	prev := globalMCPShadowMetrics
	globalMCPShadowMetrics = m
	t.Cleanup(func() { globalMCPShadowMetrics = prev })
}

// TestAuditPin_MCPShadowMetricsUnarmedEmitsNothing: on a node that never
// armed Shadow the live executor gets an untyped nil execution.Metrics (so
// execution.New falls back to its no-op sink instead of a typed-nil pointer it
// would dereference), and /metrics carries no culvert_mcp_shadow_* series.
// Once a sink exists, the executor reuses exactly that sink and the series
// are emitted.
func TestAuditPin_MCPShadowMetricsUnarmedEmitsNothing(t *testing.T) {
	auditPinSetShadowMetrics(t, nil)

	if got := mcpLiveExecutorMetrics(); got != nil {
		t.Fatalf("unarmed mcpLiveExecutorMetrics() = %#v, want an untyped nil interface", got)
	}
	var b strings.Builder
	writeMCPShadowMetrics(&b)
	if b.Len() != 0 {
		t.Fatalf("unarmed writeMCPShadowMetrics emitted %q, want nothing", b.String())
	}

	// Control: an armed node hands its own sink to the live executor and
	// emits the series.
	sink := &mcpShadowMetrics{}
	auditPinSetShadowMetrics(t, sink)
	if got := mcpLiveExecutorMetrics(); got != sink {
		t.Fatalf("armed mcpLiveExecutorMetrics() = %#v, want the published sink %p", got, sink)
	}
	b.Reset()
	writeMCPShadowMetrics(&b)
	if !strings.Contains(b.String(), "culvert_mcp_shadow_") {
		t.Fatalf("armed writeMCPShadowMetrics emitted %q, want culvert_mcp_shadow_* series", b.String())
	}
}
