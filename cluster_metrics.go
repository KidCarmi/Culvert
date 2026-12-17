package main

// cluster_metrics.go — CL-9 cluster / HA / enrollment observability.
//
// PR1 surfaces enrollment token outcomes and node-count gauges. Operators
// previously relied on the audit ring and apiClusterStatus polling to tell
// whether enrollment was succeeding or how many nodes were connected.
//
// Labels are deliberately absent. Per the CL-9 contract, no node IDs, tokens,
// hashes, source IPs, hostnames, or other user-controlled strings appear in any
// metric — only aggregate counts.

import (
	"fmt"
	"strings"
	"sync/atomic"
)

// Enrollment token-outcome counters (CL-9 PR1). Incremented inside
// ClusterStore.ValidateAndConsumeToken via a deferred result check: every
// validation/persist error counts a failure, a successful consume counts one.
var (
	statEnrollTokensConsumed atomic.Int64
	statEnrollFailures       atomic.Int64
)

// Liveness + persistence counters (CL-9 PR2). statHeartbeatDisconnects counts
// connected→disconnected transitions in the heartbeat liveness check;
// statClusterStoreSaves counts successful ClusterStore persists, incremented in
// saveLocked() so every save path (Save() and all direct saveLocked() callers)
// is covered by one chokepoint.
var (
	statHeartbeatDisconnects atomic.Int64
	statClusterStoreSaves    atomic.Int64
)

// statClusterStateNilEntriesDropped counts unusable NULL records dropped while
// normalising a decoded ClusterState (CHAOS-117), at BOTH ingestion boundaries:
// ClusterStore.Load (a damaged cluster.json on this node) and ImportFullState
// (a damaged document replicated from the HA leader). Pre-fix each such record
// was a nil pointer dereference in the detached heartbeat ticker, which is
// process-fatal and recurs after every restart because the poison is on disk.
// A non-zero, non-decreasing value here means enrolled nodes or enrollment
// tokens silently vanished from this node's roster and must be re-created;
// unlabelled, per the CL-9 contract (node IDs and token hashes stay in the log
// line, never in a metric).
var statClusterStateNilEntriesDropped atomic.Int64

// HA failover counter (CL-9 PR3). Incremented only on a successful standby→
// leader promotion (HAState.promote); the initial EnableAsLeader and failed
// promotions are not counted.
var statHAFailovers atomic.Int64

// dpPollHist records DP→CP config-poll latency (CL-9 PR4). Observed only on a
// successful primary methodGetConfig call in fetchAndApply (DP-node-only); a
// CP/standalone node simply renders zero observations. Reuses the generalized
// histogram from CA-2 PR2. Buckets span the intra-cluster fast path AND the
// slow-WAN large-snapshot tail (P1 #4): a 2 M-host config on a thin link can
// take tens of seconds, so buckets extend to 120s to keep those polls out of
// +Inf and make WAN-starved DPs visible before they trip the failover path.
var dpPollHist = newHistogram(
	"culvert_dp_poll_duration_seconds",
	"Data-plane → control-plane config poll latency",
	[]float64{0.005, 0.025, 0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120},
)

// haRoleCode maps the HA role string to a fixed numeric gauge value, so the
// state is exposed without a role= label: 0=disabled, 1=leader, 2=standby.
func haRoleCode() int {
	switch globalHA.Status().Role {
	case "leader":
		return 1
	case "standby":
		return 2
	default:
		return 0
	}
}

// clusterWritePrometheus appends culvert_enrollment_* metric lines. Called from
// handleMetrics alongside the per-rule, latency, urlcat, CA, and CDR writers.
// Node counts are read live at scrape time via ClusterStore.NodeCounts().
func clusterWritePrometheus(w *strings.Builder) {
	var total, connected int
	if globalClusterStore != nil {
		total, connected = globalClusterStore.NodeCounts()
	}

	w.WriteString("\n# HELP culvert_enrollment_tokens_consumed_total Enrollment tokens successfully consumed\n")
	w.WriteString("# TYPE culvert_enrollment_tokens_consumed_total counter\n")
	fmt.Fprintf(w, "culvert_enrollment_tokens_consumed_total %d\n", statEnrollTokensConsumed.Load())

	w.WriteString("\n# HELP culvert_enrollment_failures_total Enrollment token validation failures (invalid/used/expired/prefix/CIDR/persist)\n")
	w.WriteString("# TYPE culvert_enrollment_failures_total counter\n")
	fmt.Fprintf(w, "culvert_enrollment_failures_total %d\n", statEnrollFailures.Load())

	w.WriteString("\n# HELP culvert_enrollment_nodes Current number of enrolled nodes\n")
	w.WriteString("# TYPE culvert_enrollment_nodes gauge\n")
	fmt.Fprintf(w, "culvert_enrollment_nodes %d\n", total)

	w.WriteString("\n# HELP culvert_enrollment_nodes_connected Enrolled nodes currently connected\n")
	w.WriteString("# TYPE culvert_enrollment_nodes_connected gauge\n")
	fmt.Fprintf(w, "culvert_enrollment_nodes_connected %d\n", connected)

	w.WriteString("\n# HELP culvert_heartbeat_disconnects_total Node connected→disconnected transitions detected by the heartbeat monitor\n")
	w.WriteString("# TYPE culvert_heartbeat_disconnects_total counter\n")
	fmt.Fprintf(w, "culvert_heartbeat_disconnects_total %d\n", statHeartbeatDisconnects.Load())

	w.WriteString("\n# HELP culvert_cluster_state_nil_entries_dropped_total Unusable null node/token records dropped while loading or importing cluster state\n")
	w.WriteString("# TYPE culvert_cluster_state_nil_entries_dropped_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_state_nil_entries_dropped_total %d\n", statClusterStateNilEntriesDropped.Load())

	w.WriteString("\n# HELP culvert_cluster_store_saves_total Successful ClusterStore persistence operations\n")
	w.WriteString("# TYPE culvert_cluster_store_saves_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_store_saves_total %d\n", statClusterStoreSaves.Load())

	w.WriteString("\n# HELP culvert_ha_role HA role of this control plane (0=disabled, 1=leader, 2=standby)\n")
	w.WriteString("# TYPE culvert_ha_role gauge\n")
	fmt.Fprintf(w, "culvert_ha_role %d\n", haRoleCode())

	w.WriteString("\n# HELP culvert_ha_failovers_total Standby→leader promotions (excludes the initial designated leader)\n")
	w.WriteString("# TYPE culvert_ha_failovers_total counter\n")
	fmt.Fprintf(w, "culvert_ha_failovers_total %d\n", statHAFailovers.Load())

	writeHALeaseMetrics(w)

	// P1 #4: last full config-snapshot size received by this DP. Paired with the
	// poll-duration histogram it lets an operator spot a WAN-starved node (large
	// bytes + long duration) before a timeout trips spurious failover.
	w.WriteString("\n# HELP culvert_dp_config_last_snapshot_bytes Size of the most recent full config snapshot received by this data-plane node\n")
	w.WriteString("# TYPE culvert_dp_config_last_snapshot_bytes gauge\n")
	fmt.Fprintf(w, "culvert_dp_config_last_snapshot_bytes %d\n", dpLastFullSnapshotBytes.Load())

	// CHAOS-144: the epoch fence as seen from the DATA PLANE. The counter is
	// the magnitude of the incident; the gauge is the part that matters for an
	// alert, because a cumulative counter cannot tell one refusal last week
	// from a node that is refusing every poll right now — and "refusing every
	// poll right now" is a node frozen on stale policy that will not fail over
	// by itself. Alert on the gauge, size the incident with the counter.
	fenced, _, refusals, _ := dpConfigFenceState()
	w.WriteString("\n# HELP culvert_dp_config_fence_refusals_total Config/heartbeat payloads this data-plane node refused because the control plane's fencing epoch says it lost leadership\n")
	w.WriteString("# TYPE culvert_dp_config_fence_refusals_total counter\n")
	fmt.Fprintf(w, "culvert_dp_config_fence_refusals_total %d\n", refusals)
	w.WriteString("\n# HELP culvert_dp_config_fenced Whether this data-plane node is currently refusing config from its control plane on the fencing epoch (1=refusing and not receiving policy/auth updates, 0=accepting)\n")
	w.WriteString("# TYPE culvert_dp_config_fenced gauge\n")
	fmt.Fprintf(w, "culvert_dp_config_fenced %d\n", haBoolMetric(fenced))

	writeConfigSnapshotSizeMetrics(w)
	writeConfigConvergenceMetrics(w)
	dpPollHist.WritePrometheus(w)
}

// writeConfigConvergenceMetrics exposes the T3 P1 delta-sync counters and the
// fleet convergence gauges (aggregate counts only — no node IDs, per the CL-9
// no-user-strings contract).
func writeConfigConvergenceMetrics(w *strings.Builder) {
	w.WriteString("\n# HELP culvert_cluster_config_delta_served_total Config deltas served to data-plane nodes (incremental catch-up)\n")
	w.WriteString("# TYPE culvert_cluster_config_delta_served_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_config_delta_served_total %d\n", statConfigDeltaServed.Load())

	w.WriteString("\n# HELP culvert_cluster_config_delta_unchanged_total Config-delta polls answered unchanged (DP already current)\n")
	w.WriteString("# TYPE culvert_cluster_config_delta_unchanged_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_config_delta_unchanged_total %d\n", statConfigDeltaUnchanged.Load())

	w.WriteString("\n# HELP culvert_cluster_config_delta_resync_total Config-delta polls that returned a full-resync directive (gap, drift, or oversized)\n")
	w.WriteString("# TYPE culvert_cluster_config_delta_resync_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_config_delta_resync_total %d\n", statConfigDeltaResync.Load())

	w.WriteString("\n# HELP culvert_cluster_config_delta_frame_skips_total Delta replies downgraded to resync because chain+remainder exceeded the frame\n")
	w.WriteString("# TYPE culvert_cluster_config_delta_frame_skips_total counter\n")
	fmt.Fprintf(w, "culvert_cluster_config_delta_frame_skips_total %d\n", statConfigDeltaFrameSkips.Load())

	fc := computeFleetConvergence()
	w.WriteString("\n# HELP culvert_cluster_config_version Current published config version on this control plane\n")
	w.WriteString("# TYPE culvert_cluster_config_version gauge\n")
	fmt.Fprintf(w, "culvert_cluster_config_version %d\n", fc.CPVersion)

	w.WriteString("\n# HELP culvert_cluster_config_converged_nodes Data-plane nodes converged to the current config version\n")
	w.WriteString("# TYPE culvert_cluster_config_converged_nodes gauge\n")
	fmt.Fprintf(w, "culvert_cluster_config_converged_nodes %d\n", fc.Converged)

	w.WriteString("\n# HELP culvert_cluster_config_straggler_nodes Data-plane nodes behind the current config version or drifted\n")
	w.WriteString("# TYPE culvert_cluster_config_straggler_nodes gauge\n")
	fmt.Fprintf(w, "culvert_cluster_config_straggler_nodes %d\n", fc.Stragglers)
}

// writeConfigSnapshotSizeMetrics emits size-vs-cap gauges for EVERY capped
// ConfigSnapshot slice plus the aggregate and url_category-hosts bounds, so an
// operator can alert before ANY sync cap overflows — not just blocked_hosts.
// Sourced from the sizes cached at publish (recordPublishedSnapshotSizes), so a
// /metrics scrape never rebuilds the full snapshot. Absent until the first
// publish (CP nodes); the always-available culvert_blocklist_size covers
// blocked_hosts on non-publishing nodes.
func writeConfigSnapshotSizeMetrics(w *strings.Builder) {
	ps, ok := lastPublishedSnapshotSizes.Load().(publishedSnapshotSizes)
	if !ok {
		return
	}
	w.WriteString("\n# HELP culvert_config_snapshot_slice_entries Current entry count of a capped ConfigSnapshot slice (last published)\n")
	w.WriteString("# TYPE culvert_config_snapshot_slice_entries gauge\n")
	for _, s := range ps.Slices {
		fmt.Fprintf(w, "culvert_config_snapshot_slice_entries{slice=%q} %d\n", s.Name, s.Size)
	}
	fmt.Fprintf(w, "culvert_config_snapshot_slice_entries{slice=\"url_category_hosts\"} %d\n", ps.URLCatHosts)
	fmt.Fprintf(w, "culvert_config_snapshot_slice_entries{slice=\"aggregate_host_scale\"} %d\n", ps.Aggregate)

	w.WriteString("\n# HELP culvert_config_snapshot_slice_cap Hard cap (CP↔DP sync) of a capped ConfigSnapshot slice\n")
	w.WriteString("# TYPE culvert_config_snapshot_slice_cap gauge\n")
	for _, s := range ps.Slices {
		fmt.Fprintf(w, "culvert_config_snapshot_slice_cap{slice=%q} %d\n", s.Name, s.Cap)
	}
	fmt.Fprintf(w, "culvert_config_snapshot_slice_cap{slice=\"url_category_hosts\"} %d\n", ps.URLCatHostsCap)
	fmt.Fprintf(w, "culvert_config_snapshot_slice_cap{slice=\"aggregate_host_scale\"} %d\n", ps.AggregateCap)
}

// writeHALeaseMetrics exposes the fencing-lease posture (CHAOS-55). Before
// this, an unfenced leader — role held, write authority OFF, unable to issue a
// certificate, accept a revocation, or publish a config snapshot — reported
// `culvert_ha_role 1` and nothing else, byte-identical to a fully healthy
// leader. lease_valid existed only on the /healthz and /api/cluster/ha JSON,
// which no Prometheus rule can alert on.
//
// Every series here is emitted ONLY when a fencing backend is armed. A
// `culvert_ha_write_authority 0` on a node that never had a lease is
// indistinguishable from a fenced-out one, and the documented paging rule is
// `== 0` — the CHAOS-54 rule about gauges that must not exist on nodes without
// the feature.
func writeHALeaseMetrics(w *strings.Builder) {
	if !haLeaseConfigured() {
		return
	}
	writeup := func(help, name, typ string, v int64) {
		fmt.Fprintf(w, "\n# HELP %s %s\n# TYPE %s %s\n%s %d\n", name, help, name, typ, name, v)
	}
	writeup("Whether this control plane currently holds confirmed fencing-lease write authority (1=yes)",
		"culvert_ha_write_authority", "gauge", haBoolMetric(globalHA.WriteAllowed()))
	writeup("Current fencing epoch held by this control plane (0=not held)",
		"culvert_ha_lease_epoch", "gauge", globalHA.CurrentEpoch())
	writeup("Whether this node holds the HA leader role WITHOUT fencing write authority — the state that must page (1=unfenced leader)",
		"culvert_ha_unfenced", "gauge", haBoolMetric(haUnfencedLeader()))
	writeup("Whether the background fencing-lease re-acquire loop is currently armed (1=recovering)",
		"culvert_ha_lease_recovering", "gauge", haBoolMetric(globalHA.leaseRecoveryActive()))
	writeup("Fencing-lease re-acquire rounds that did not restore write authority",
		"culvert_ha_lease_reacquire_attempts_total", "counter", statHALeaseReacquireAttempts.Load())
	writeup("Completed background fencing-lease recoveries (write authority restored with no operator action)",
		"culvert_ha_lease_reacquired_total", "counter", statHALeaseReacquired.Load())
}

// haUnfencedLeader is the paging condition: this node believes it is the leader
// and cannot write. It is deliberately NOT `!WriteAllowed()` — a standby has no
// write authority either, and that is the healthy steady state for a standby.
func haUnfencedLeader() bool {
	st := globalHA.Status()
	return st.Enabled && st.Role == "leader" && !globalHA.WriteAllowed()
}

// haBoolMetric renders a boolean posture as a Prometheus 0/1 gauge value.
func haBoolMetric(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
