package main

// cluster_ca_overlap_status.go — operator visibility for data-plane nodes that a
// cluster-CA rotation left behind.
//
// During a rotation the previous cluster CA stays trusted so nodes that have
// not renewed yet keep authenticating (the dual-CA overlap). When a restart
// cannot reinstate it (restoreSecondaryFromRotation), those nodes are refused
// at mTLS and cannot renew. The refusal is deliberate; its only trace was one
// startup log line, while the console kept showing the rotation as "In
// Progress" and the cluster CA as "Active".
//
// Report-only: derived on each read from the rotation record, the node roster
// and the trust the CA holds now. Nothing here changes what is trusted.

import (
	"fmt"
	"sort"
)

// clusterCAStrandedNodes returns the sorted IDs of the enrolled nodes that
// still hold a certificate from the previous cluster CA while this control
// plane no longer trusts that CA. It is empty while the overlap is active.
//
// A node enrolled after the rotation started already holds a certificate from
// the new CA, so it is not stranded although it is absent from RenewedNodes;
// that is also what clears a node once it has been re-enrolled.
//
// A standby does not serve nodes, and it receives the rotation record without
// the leader's overlap, so it reports nothing until it is promoted.
//
// The overlap is not the only trust: the operator's own client-CA file is in
// the pool too, and nodes stay connected when it holds the previous CA.
func clusterCAStrandedNodes() []string {
	stranded := []string{}
	rot := globalClusterStore.CARotationStatus()
	if rot == nil || globalClusterCA.SecondaryActive() || clusterInsecure || globalHA.Status().Role == "standby" ||
		cpBaseCATrusts(rot.OldFingerprint) {
		return stranded
	}
	nodes := globalClusterStore.ListNodes()
	for i := range nodes {
		n := &nodes[i]
		if n.Status == "revoked" || n.EnrolledAt.After(rot.StartedAt) {
			continue
		}
		if _, renewed := rot.RenewedNodes[n.NodeID]; !renewed {
			stranded = append(stranded, n.NodeID)
		}
	}
	sort.Strings(stranded)
	return stranded
}

// clusterCAStrandedRow is the cluster_ca diagnostics row for stranded nodes, or
// nil when there are none. It carries the count; the Cluster view names them.
func clusterCAStrandedRow() []OperatorContractCheck {
	n := len(clusterCAStrandedNodes())
	if n == 0 {
		return nil
	}
	return []OperatorContractCheck{{
		Code:   "cluster_ca",
		Status: diagFail,
		Message: fmt.Sprintf("%d data-plane node(s) did not renew before this control plane stopped trusting the previous cluster CA — "+
			"they are refused at mTLS, receive no configuration updates and cannot renew on their own", n),
		OperatorAction: "Open Cluster → CA Rotation Progress for the node names. Revoke each one, generate an enrollment token " +
			"and run its enrollment again (a new token is denied until the node is revoked).",
	}}
}
