package main

// socks5_policy.go — SWG-901: Stage-2 policy for SOCKS5 destinations.
//
// Owner Decision 4 (roadmap/VERIFICATION-PROGRAM.md) puts SOCKS5 inside the
// managed security boundary. A SOCKS5 CONNECT that has passed every earlier
// gate (posture, connection limit, admission, authentication through the shared
// credential resolver, canonicalization, blocklist, threat feed, plugin) meets
// Stage-2 policy here, at the position CONNECT meets it: after the pre-dispatch
// blocks, before the SSRF guard and dial. The evaluator is the CONNECT
// evaluator — PolicyStore.Evaluate, or its non-accounting half
// PolicyStore.matchAccessRule in shadow (ADR-0026 §4) — with the principal the
// shared resolver produced (identity, groups, auth source; "unauth" for a
// NO-AUTH client), so identity-, group- and auth-source-scoped rules match
// SOCKS5 clients exactly as they match the same credential over HTTP.
//
// The verdict always decides (socks5_policy_enforce.go): it is the real
// decision path, so it charges rule accounting and writes request-log entries
// the way the CONNECT dispatcher (applyPolicyDecision) does. There is no
// listener-wide bypass. The former modes are retired (contract SWG-901):
// legacy (no Stage-2 evaluation) on 2026-11-23, and the shadow preview
// (evaluate and record, never refuse) on 2026-12-05, with the setting that
// selected between them, proxy.socks5_policy_mode. Previewing a CANDIDATE
// policy is a protocol-independent concern for the policy engine, not a
// per-listener switch that stops enforcing the ACTIVE one; the non-accounting
// evaluator half (PolicyStore.matchAccessRule, ADR-0026 §4) is kept for it.
//
// What SOCKS5 cannot honour is refused, never downgraded: an Allow rule that
// requires TLS inspection (SSLAction Inspect) would be served by CONNECT as an
// inspected tunnel, and SOCKS5 has no inspection path, so it is refused with
// reason inspection_unsupported (owner direction 2026-11-23, superseding
// proposal decision D5). The only exceptions are the GENERIC ones that already
// turn a CONNECT inspection into a raw tunnel — the operator's explicit SSL
// bypass list and a fail-open decryption profile's learned exclusion — because
// enforce asks resolveSSLDecision, the CONNECT function, whether the tunnel
// would be inspected. No SOCKS5-specific exception exists.
//
// The threat feed and the blocklist are NOT Stage-2 policy: they apply before
// it (socks5ContentBlocked, socks5.go).

import (
	"fmt"
	"io"
	"net"
	"sync/atomic"
)

// socks5PolicyModeKey is the retired YAML key, as operators wrote it.
const socks5PolicyModeKey = "proxy.socks5_policy_mode"

// socks5PolicyModeRetired is the load-time check for the retired key. Absent
// ("") and "enforce" — the only behaviour, which earlier documentation told
// operators to write explicitly — load, so such a config keeps starting;
// enforce is inert and startup says to remove it. Every other value stops
// startup: "shadow" and "legacy" asked for a posture that no longer exists,
// and refusing them is how an operator who expected verdicts to be observed
// rather than enforced learns it at load instead of from refused traffic. A
// typo is refused for the same reason. Values are case-sensitive, like every
// other enum key in config.yaml.
func socks5PolicyModeRetired(raw string) error {
	switch raw {
	case "", "enforce":
		return nil
	case "shadow", "legacy":
		return fmt.Errorf("%s: %q was retired (contract SWG-901): SOCKS5 always enforces the active access policy. "+
			"Remove the key", socks5PolicyModeKey, raw)
	}
	return fmt.Errorf("%s is retired (contract SWG-901): SOCKS5 always enforces the active access policy. "+
		"Remove the key (got %q)", socks5PolicyModeKey, raw)
}

// validateSOCKS5PolicyMode refuses a retired proxy.socks5_policy_mode at load.
func (fc *FileConfig) validateSOCKS5PolicyMode() []string {
	if err := socks5PolicyModeRetired(fc.Proxy.SOCKS5PolicyMode); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// installSOCKS5PolicyMode announces the SOCKS5 policy posture at startup. raw
// has already passed FileConfig.validate; it selects nothing — every value,
// including one that slipped past validation, leaves SOCKS5 enforcing. A
// configured key is reported as retired so the operator removes it. Nothing is
// logged when the listener is disabled and the key is absent, so an ordinary
// appliance's startup output is unchanged.
func installSOCKS5PolicyMode(raw string, listenerConfigured bool) {
	if raw != "" {
		msg := "has no effect"
		if err := socks5PolicyModeRetired(raw); err != nil {
			msg = "value " + sanitizeLog(raw) + " is not honoured"
		}
		logger.Printf("SOCKS5 policy: %s is retired and %s; SOCKS5 always enforces the active access policy. Remove the key", socks5PolicyModeKey, msg)
	}
	if !listenerConfigured {
		return
	}
	logger.Printf("SOCKS5 policy: enforce — destinations are decided by Stage-2 policy (the CONNECT evaluator and default action); " +
		"rules that require TLS inspection are refused (inspection_unsupported)")
}

// socks5Grant is what an ALLOWED connection carries to its request-log entries:
// the matched rule (Allow by rule only) and the attribution the CONNECT allow
// branch records.
type socks5Grant struct {
	match       *PolicyMatch
	ruleMatched string
	actionTaken string
}

// socks5ApplyPolicy is handleSOCKS5's single Stage-2 hook. It returns the grant
// and true when the connection may proceed to the SSRF guard and dial; false
// means it has already refused the connection (reply or RST, request log) and
// the caller must return.
func socks5ApplyPolicy(conn net.Conn, who ProxyIdentity, host string, atyp byte) (socks5Grant, bool) {
	return socks5EnforcePolicy(conn, who, host, atyp)
}

// Verdict reason labels. Bounded by construction: these constants are the only
// values the counters below are indexed by.
const (
	socks5ReasonRule       = "rule"
	socks5ReasonDefault    = "default"
	socks5ReasonInspection = "inspection_unsupported"
)

// socks5Verdict is one Stage-2 verdict. rule is the matched rule (nil when the
// default action decided); read-only.
type socks5Verdict struct {
	refuse bool
	reason string
	rule   *PolicyRule
}

// classifySOCKS5Policy maps a match onto the verdict applyPolicyDecision would
// dispatch for a CONNECT: an Allow rule (or an empty action, which
// canonicalizes to Allow) proceeds; Drop, Block_Page, Redirect and an UNKNOWN
// action (SEC-POLICYACTION-1, fail closed) refuse; no match follows the default
// action. The inspection refusal is layered on by the caller, which knows
// whether it may charge the SSL decision.
func classifySOCKS5Policy(rule *PolicyRule, defaultAllow bool) socks5Verdict {
	if rule == nil {
		return socks5Verdict{refuse: !defaultAllow, reason: socks5ReasonDefault}
	}
	if action, known := canonicalPolicyAction(rule.Action); known && action == ActionAllow {
		return socks5Verdict{reason: socks5ReasonRule, rule: rule}
	}
	return socks5Verdict{refuse: true, reason: socks5ReasonRule, rule: rule}
}

// socks5PolicyHost is the port-less, bracket-free destination the Stage-2
// evaluator, the SSL decision and the threat feed expect (the form
// HTTP/CONNECT passes after SplitHostPort). The FQDN matcher would strip the
// brackets itself via normalizeHost, but the geo condition reads the RAW host
// (geo.LookupCached), so the evaluator must be handed exactly the CONNECT
// form, not one that happens to normalize the same.
func socks5PolicyHost(host string) string {
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// defaultPolicyAllows reads the process-wide default action (one load of the
// packed word), the same read applyPolicyDecision makes.
func defaultPolicyAllows() bool { return defaultPolicyActionState.Load()&1 == 1 }

// ── Evidence counters ───────────────────────────────────────────────────────

// SOCKS5 ATYP wire values (RFC 1928 §4).
const (
	socks5ATYPIPv4   byte = 0x01
	socks5ATYPDomain byte = 0x03
	socks5ATYPIPv6   byte = 0x04
)

var (
	// socks5PolicyDecisions is indexed [refused][reason]: allow/refuse ×
	// rule/default/inspection_unsupported. The array bounds the label set;
	// allow × inspection_unsupported is unreachable and never emitted.
	socks5PolicyDecisions [2][3]atomic.Int64
	// socks5PolicyATYP is indexed ipv4/ipv6/domain.
	socks5PolicyATYP [3]atomic.Int64
)

func socks5ReasonIndex(reason string) int {
	switch reason {
	case socks5ReasonDefault:
		return 1
	case socks5ReasonInspection:
		return 2
	}
	return 0
}

func noteSOCKS5PolicyDecision(v socks5Verdict) {
	r := 0
	if v.refuse {
		r = 1
	}
	socks5PolicyDecisions[r][socks5ReasonIndex(v.reason)].Add(1)
}

func noteSOCKS5RequestATYP(atyp byte) {
	switch atyp {
	case socks5ATYPIPv4:
		socks5PolicyATYP[0].Add(1)
	case socks5ATYPIPv6:
		socks5PolicyATYP[1].Add(1)
	case socks5ATYPDomain:
		socks5PolicyATYP[2].Add(1)
	}
}

// writeSOCKS5PolicyMetrics emits the SOCKS5 policy families, and ONLY on a
// node that configured the SOCKS5 listener: elsewhere the series are absent,
// not zero, so an ordinary appliance's /metrics is unchanged. The mode label
// is the constant "enforce": the label set existed while a shadow mode did,
// and keeping it leaves every existing series identity — and the dashboards
// and alerts that select on it — unchanged.
func writeSOCKS5PolicyMetrics(w io.Writer) {
	if socks5PolicyListenerPort.Load() <= 0 {
		return
	}
	d := &socks5PolicyDecisions
	_, _ = fmt.Fprintf(w, `# HELP culvert_socks5_policy_decisions_total SOCKS5 CONNECT requests decided by Stage-2 policy, by verdict and reason (mode is always enforce)
# TYPE culvert_socks5_policy_decisions_total counter
culvert_socks5_policy_decisions_total{mode="enforce",verdict="allow",reason="rule"} %[1]d
culvert_socks5_policy_decisions_total{mode="enforce",verdict="allow",reason="default"} %[2]d
culvert_socks5_policy_decisions_total{mode="enforce",verdict="block",reason="rule"} %[3]d
culvert_socks5_policy_decisions_total{mode="enforce",verdict="block",reason="default"} %[4]d
culvert_socks5_policy_decisions_total{mode="enforce",verdict="block",reason="inspection_unsupported"} %[5]d

# HELP culvert_socks5_requests_total SOCKS5 CONNECT requests that reached Stage-2 policy evaluation, by destination address type
# TYPE culvert_socks5_requests_total counter
culvert_socks5_requests_total{atyp="ipv4"} %[6]d
culvert_socks5_requests_total{atyp="ipv6"} %[7]d
culvert_socks5_requests_total{atyp="domain"} %[8]d
`,
		d[0][0].Load(), d[0][1].Load(),
		d[1][0].Load(), d[1][1].Load(), d[1][2].Load(),
		socks5PolicyATYP[0].Load(), socks5PolicyATYP[1].Load(), socks5PolicyATYP[2].Load(),
	)
}
