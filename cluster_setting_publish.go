package main

// cluster_setting_publish.go — an admin-accepted change to a CLUSTER-SYNCED
// setting on a control plane is published to the fleet at commit (CLU-010).
//
// Data planes receive only the COMMITTED snapshot: GetConfig serves
// globalConfigStore, whose version moves only through a publish. The admin
// doors onto the settings ConfigSnapshot carries — default action, blocklist
// and its mode, SSL bypass, rewrite rules, URL categories, IP filter, rate
// limit and its exemptions, file-block extensions, the connection cap, the
// OTLP endpoint, the default-auth-outcome mirror, node groups and bandwidth
// policies —
// changed the control plane's live and persisted state and stopped there, so
// the control plane enforced the new value while every data plane kept the
// old one until some unrelated mutation published.
//
// Every such door ends in publishClusterSettingChange, so the rules hold in
// one place. They are the policy doors' rules (policy_publish.go), which this
// reuses rather than re-deriving:
//
//   - only on a node that distributes configuration
//     (policyPublishesFromThisNode: a control plane, or one whose activation
//     is under way); a standalone gateway or a data plane publishes nothing;
//   - only AFTER the handler's own audit, persistence and configuration
//     version — each caller sits last on its success path, so the recorded
//     versioning exclusions (conventions.md) are untouched;
//   - through the one publish entry point (publishCurrentConfigSnapshot),
//     whose capture runs inside the commit (ConfigStore.UpdateFrom), so a
//     concurrent publish can never be overwritten by this one's older view;
//   - once per request.
//
// A refused publish (over a cluster-sync cap, no leadership, the stores not
// yet loaded) is NOT a refused change: the local change was already durable
// when the publish ran, exactly as for every other publisher. The fleet stays
// on the last valid snapshot; the refusal is logged here, latched in
// LastPublishError and alerted by ConfigStore.rejectPublish (the start-up
// ordering refusal is not latched — nothing serves before the stores load),
// and returned to the caller inline as the established
// cluster_publish_rejected fact (writeClusterSettingResult). The next
// successful publish of any kind carries the change.

import (
	"encoding/json"
	"net/http"
)

// publishClusterSettingChange publishes the current configuration after door
// committed a change to a cluster-synced setting. Returns the refusal, already
// logged (and latched/alerted where the store does so); nil when nothing needed
// publishing because this node does not distribute configuration.
func publishClusterSettingChange(door string) error {
	if !policyPublishesFromThisNode() {
		return nil
	}
	err := publishCurrentConfigSnapshot()
	if err != nil {
		logger.Printf("Cluster: setting change %q is committed on this node but was NOT published to the fleet: %q",
			sanitizeLog(door), sanitizeLog(err.Error()))
	}
	return err
}

// writeClusterSettingResult answers a door whose success response is the JSON
// object v. When the publish was refused, the established
// cluster_publish_rejected fact is added to that object; otherwise v is
// written unchanged.
func writeClusterSettingResult(w http.ResponseWriter, v any, pubErr error) {
	if pubErr == nil {
		jsonOK(w, v)
		return
	}
	jsonOK(w, withPublishRejectionField(v, pubErr))
}

// writeClusterSettingNoContent answers a door whose success response is 204.
// A 204 cannot carry the refusal, so that case alone answers 200 with fields
// plus the cluster_publish_rejected fact (the DPI-removal precedent,
// ui_security.go).
func writeClusterSettingNoContent(w http.ResponseWriter, fields map[string]any, pubErr error) {
	if pubErr == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	jsonOK(w, withClusterPublishRejection(fields, pubErr))
}

// withPublishRejectionField returns v's JSON object with the
// cluster_publish_rejected fact added. v that does not encode as a JSON object
// is wrapped as {"result": v, ...} so the fact is never dropped.
func withPublishRejectionField(v any, pubErr error) map[string]any {
	out := map[string]any{}
	if b, err := json.Marshal(v); err == nil && json.Unmarshal(b, &out) == nil && out != nil {
		return withClusterPublishRejection(out, pubErr)
	}
	return withClusterPublishRejection(map[string]any{"result": v}, pubErr)
}
