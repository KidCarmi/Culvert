package main

// sighup_reload_audit.go — ADR-0066 RC6: a SIGHUP reload is a configuration
// change made through a host path, and it leaves the trace an admin write
// leaves.
//
// The reload reads its effective state before and after it runs and records
// the difference: what the reload DID, not what the file asked for. A value
// the reload skipped (a refused policy file, the HA write hold, a setting the
// admin settings own) is not reported as changed, so the entry cannot claim a
// change that did not happen. Then, as an admin door:
//
//   - one audit entry, attributed to the host action (system:sighup), always:
//     a reload that changed nothing is still an operator action, and the
//     entry says so;
//   - a configuration version when versioned state changed. The blocklist
//     mode is versioned but node-local, so it is versioned and not published,
//     as its admin door does. The upstream pool is node-local and not in a
//     version: named in the entry, not versioned;
//   - one publish (publishClusterSettingChange) when distributed state
//     changed, so data planes run what the control plane runs. Before this,
//     only a re-read policy file published, and a reload that changed the
//     rate limit, the IP filter mode, the blocklist or the rewrite rules
//     left every data plane on the old value until an unrelated publish.
//
// The reload persists nothing: config.yaml stays its source, and whether an
// admin-saved value wins over it is the RC3 ownership model's decision.
//
// Bound: the two reads are not one transaction with the admin doors. An admin
// write that lands while a reload runs is in both reads' difference and is
// also named by the reload's entry (it is audited by its own door too).

import (
	"fmt"
	"strings"
	"time"

	"github.com/KidCarmi/Culvert/internal/upstream"
)

// hotReloadAuditActor attributes a SIGHUP reload: a host action, not an admin
// session (the system:<door> convention of system:cdr-enroll).
const hotReloadAuditActor = "system:sighup"

// hotReloadAuditAction is the audit and configuration-version action of a
// SIGHUP reload.
const hotReloadAuditAction = "config.reload"

// hotReloadPosture is the effective state a reload can change. List contents
// are kept as fingerprints and counts: the entry names counts, never hosts,
// rules or upstream URLs (an upstream URL may carry credentials).
//
// upstream keeps the YAML entries themselves: their inline passwords are
// compared in memory through upstream.SameInlineSecret, never copied out,
// hashed or printed.
type hotReloadPosture struct {
	blocklistN, policyN         int
	blocklistFP, policyFP       string
	blocklistMode               string
	upstreamFP                  string
	upstream                    []upstream.ManagedEntry
	defaultAction, ipFilterMode string
	rateLimit                   string
	rewrite                     []RewriteRule
}

func captureHotReloadPosture() hotReloadPosture {
	hosts := bl.List()
	rules := policyStore.List()
	up := upstreamPool.YAMLEntries()
	rate := "off"
	if rl.Enabled() {
		rate = fmt.Sprintf("%d req/min", rl.Limit())
	}
	return hotReloadPosture{
		blocklistN: len(hosts), blocklistFP: blocklistSyncedFingerprint(hosts), blocklistMode: bl.Mode(),
		policyN: len(rules), policyFP: policyRulesFingerprint(rules),
		upstreamFP: upstreamReloadFingerprint(up), upstream: up,
		defaultAction: defaultPolicyAction(), ipFilterMode: ipf.Mode(),
		rateLimit: rate, rewrite: rewriter.List(),
	}
}

// upstreamReloadFingerprint is the configured identity of the YAML upstream
// entries: scheme, user, host, port and whether a sealed credential is set.
// Not the sealed credential or the revision, which a load re-mints, so
// reloading the same section is no change. The inline password is compared
// separately (upstreamChanged), never through this string.
func upstreamReloadFingerprint(entries []upstream.ManagedEntry) string {
	var b strings.Builder
	for i := range entries {
		e := &entries[i]
		fmt.Fprintf(&b, "%s://%s@%s:%d cred=%t\n", e.Scheme, e.Username, e.Host, e.Port, e.Credential != nil)
	}
	return b.String()
}

// upstreamChanged reports whether the configured YAML upstream pool differs:
// its identity, or any entry's inline password (rotated, added or removed).
func (b hotReloadPosture) upstreamChanged(a hotReloadPosture) bool {
	if b.upstreamFP != a.upstreamFP {
		return true
	}
	for i := range b.upstream {
		if !b.upstream[i].SameInlineSecret(&a.upstream[i]) {
			return true
		}
	}
	return false
}

// versionedLocalChanges names what changed in versioned state that is not
// distributed: the blocklist mode. Its admin door (apiBlocklistMode) audits
// and versions it and does not publish; the reload does the same.
func (b hotReloadPosture) versionedLocalChanges(a hotReloadPosture) []string {
	if b.blocklistMode != a.blocklistMode {
		return []string{fmt.Sprintf("blocklist mode %q → %q (node-local)", b.blocklistMode, a.blocklistMode)}
	}
	return nil
}

// distributedChanges names what changed in the versioned state the fleet
// receives, between b (before) and a (after).
func (b hotReloadPosture) distributedChanges(a hotReloadPosture) []string {
	var out []string
	if b.blocklistFP != a.blocklistFP {
		out = append(out, fmt.Sprintf("blocklist %d → %d entries", b.blocklistN, a.blocklistN))
	}
	if b.policyFP != a.policyFP {
		out = append(out, fmt.Sprintf("policy rules %d → %d (content changed)", b.policyN, a.policyN))
	}
	if b.defaultAction != a.defaultAction {
		out = append(out, fmt.Sprintf("default action %q → %q", b.defaultAction, a.defaultAction))
	}
	if b.rateLimit != a.rateLimit {
		out = append(out, fmt.Sprintf("rate limit %s → %s", b.rateLimit, a.rateLimit))
	}
	if b.ipFilterMode != a.ipFilterMode {
		out = append(out, fmt.Sprintf("IP filter mode %q → %q", b.ipFilterMode, a.ipFilterMode))
	}
	if !rewriteListsContentEqual(b.rewrite, a.rewrite) {
		out = append(out, fmt.Sprintf("rewrite rules %d → %d (content changed)", len(b.rewrite), len(a.rewrite)))
	}
	return out
}

// rewriteListsContentEqual compares rewrite lists by ordered content. A reload
// mints new rule identities on every publication (the YAML-seed posture), so
// identity alone would report every reload of rewrite rules as a change.
func rewriteListsContentEqual(a, b []RewriteRule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Host != b[i].Host || !rewriteRuleContentEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// recordHotReload audits the reload's effect, versions a versioned change,
// publishes a distributed change, and otherwise leaves the policy-file
// reload's publish rule (publishAfterPolicyFileReload) as it was.
func recordHotReload(before, after hotReloadPosture, holdReason string, held bool, policyFile string, policyReloaded bool) {
	dist := before.distributedChanges(after)
	local := before.versionedLocalChanges(after)
	parts := append(append([]string(nil), dist...), local...)
	if before.upstreamChanged(after) {
		parts = append(parts, fmt.Sprintf("upstream proxy pool %d → %d configured entries (node-local)", len(before.upstream), len(after.upstream)))
	}
	detail := "no effective change"
	if len(parts) > 0 {
		detail = strings.Join(parts, "; ")
	}
	if held {
		detail += fmt.Sprintf("; distributed settings NOT reloaded: %q", holdReason)
	}
	now := time.Now()
	auditAdd(AuditEntry{
		TS: now.UnixMilli(), Time: now.Format("2006-01-02 15:04:05"),
		Actor: hotReloadAuditActor, Action: hotReloadAuditAction, Object: "config file", Detail: detail,
	})
	if len(dist)+len(local) > 0 {
		saveConfigVersion(hotReloadAuditActor, hotReloadAuditAction)
	}
	if len(dist) == 0 {
		publishAfterPolicyFileReload(policyFile, policyReloaded)
		return
	}
	_ = publishClusterSettingChange(hotReloadAuditAction) // a refusal is logged, latched and alerted there
}
