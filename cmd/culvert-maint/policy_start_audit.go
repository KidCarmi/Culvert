package main

// policy_start_audit.go — what this start did with the remote recovery-policy
// overlay, in the agent's audit log (owner decision D3, milestone 2;
// docs/engineering/MAINT-RECOVERY-POLICY-WRITE-PATH.md §2.3, owner question
// Q2 decided: an invalid overlay falls back to config.toml, is audited once,
// and never stops the agent).
//
// Each overlay is audited once, however many starts read it: an applied one
// under its own request id (policy.applied), an invalid one under the digest
// of the bytes found (policy.overlay_invalid). Nothing from the file's
// content reaches the log or the audit entry beyond the fixed reason code,
// the decoded closed-set keys of an applied overlay, and the digest.

import (
	"log"
	"path/filepath"
	"sort"
	"time"

	"culvert-maint/internal/audit"
	"culvert-maint/internal/config"
	"culvert-maint/internal/server"
)

// loadConfig loads config.toml and applies the remote recovery-policy
// overlay once, below it. The overlay never fails the start.
func loadConfig(path string) (*config.Config, error) {
	loaded, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return loaded.ApplyPolicyOverlay(), nil
}

// openAuditLog opens <state_dir>/audit.jsonl and records what this start did
// with the overlay.
func openAuditLog(cfg *config.Config) (al *audit.Logger, auditPath string, err error) {
	auditPath = filepath.Join(cfg.StateDir, "audit.jsonl")
	if al, err = audit.New(auditPath); err != nil {
		return nil, "", err
	}
	auditPolicyOverlayAtStart(cfg, al, auditPath)
	return al, auditPath, nil
}

// policyStartActor is the audit actor of the start-time entries: the agent
// itself, not a peer.
const policyStartActor = "agent"

func auditPolicyOverlayAtStart(cfg *config.Config, al *audit.Logger, auditPath string) {
	st := cfg.PolicyOverlay
	var ev audit.Event
	switch st.State {
	case config.OverlayStateApplied:
		applied := make([]string, 0, len(st.Applied))
		for k := range st.Applied {
			applied = append(applied, k)
		}
		sort.Strings(applied)
		ev = audit.Event{OpID: st.RequestID, Kind: server.AuditKindPolicyApplied, Outcome: audit.OutcomeSucceeded,
			Params: map[string]interface{}{"revision": st.Revision, "keys": st.Keys, "applied": applied, "overlay_digest": st.Digest, "config_digest": cfg.Digest}}
		log.Printf("culvert-maint: recovery policy overlay revision %d applied (keys: %v)", st.Revision, applied)
	case config.OverlayStateInvalid:
		ev = audit.Event{OpID: "overlay:" + st.Digest, Kind: server.AuditKindPolicyOverlayInvalid, Outcome: audit.OutcomeFailed, FailureReason: st.Reason,
			Params: map[string]interface{}{"overlay_digest": st.Digest, "config_digest": cfg.Digest}}
		log.Printf("culvert-maint: WARN: the recovery policy overlay was ignored (%s); config.toml and the defaults are in effect", st.Reason)
	case config.OverlayStateLocked:
		log.Printf("culvert-maint: policy_lock is set; the recovery policy overlay (revision %d) is not applied", st.Revision)
		return
	default:
		return
	}
	if prior, err := audit.FindTerminal(auditPath, ev.OpID, ev.Kind); err == nil && prior != nil {
		return
	}
	ev.Actor, ev.TS = policyStartActor, time.Now().UTC()
	if err := al.Write(ev); err != nil {
		log.Printf("culvert-maint: WARN: could not audit the recovery policy overlay at start: %q", err.Error())
	}
}
