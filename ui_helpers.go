package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// auditEvent records a configuration change to the audit ring buffer.
// It extracts the caller's IP from the HTTP request as the actor identity.
// action follows "resource.verb" e.g. "policy.add", "blocklist.remove".
// Credentials must NEVER appear in object or detail.
func auditEvent(r *http.Request, action, object, detail string) {
	auditEventDiff(r, action, object, detail, nil, nil)
}

// auditActor derives the audit actor from a request: the client IP, enriched
// with the authenticated admin identity from the admin UI session cookie
// (ps_ui_session) — not the proxy-user ps_session, which belongs to a different
// identity and must not attribute admin actions. The IP is always kept for
// accountability; the username adds readability. Callers that drive a backend
// service (which audits via the headless auditAdd) use this to pass the same
// actor string the audit ring would record.
//
// It resolves the SAME identity family as sessionAdmin, in the same precedence
// order (UI session cookie Sub → Email → the HTTP Basic username the auth
// middleware authenticated into context). Keeping the two in step is the point:
// one admin action writes an actor to BOTH the audit ring (here) and the
// config-version store (sessionAdmin), so if only one of them learned the Basic
// fallback the same action would be attributed to two different identities —
// a bare IP in the audit trail next to a username in config history. The Basic
// username is only ever present after cfg.VerifyUIUser succeeded
// (uiAuthMiddleware), so it is authenticated, never request-asserted.
//
// The result is a PRINCIPAL and is deliberately NOT length-bounded. Non-audit
// callers compare it for identity — the MCP publication and approval handlers
// cast it to approval.PrincipalID, so four-eyes (approver == requester) is an
// equality test on it — and persist it in records written before this
// distinction existed. A lossy bound here made two distinct configured admins
// whose names share the bounded prefix and length compare equal, refusing the
// second one's legitimate approval as self-approval (Codex review, PR #1532).
// The CHAOS-63 bound applies to the RENDERED audit entry only, and it is
// applied in exactly one place: addAuditEntry (store.go), behind auditAdd,
// which every AuditEntry producer reaches. Hand auditActor's full value to the
// audit sink; never pre-bound it.
func auditActor(r *http.Request) string {
	// RISK-019: attribute to the real client behind a configured trusted proxy
	// so audit lines don't all name the reverse proxy (falls back to the peer).
	actor := realClientIP(r)
	if name := adminPrincipalName(r); name != "" {
		actor = name + "@" + actor
	}
	return actor
}

// adminPrincipalName returns the authenticated admin's name WITHOUT the client
// address: the session subject (or email), else the Basic-auth username the
// middleware authenticated (programmatic/CLI access carries no session cookie).
// Empty when the request carries neither, which only the first-time-setup
// bootstrap window admits. This is the value to compare for identity;
// auditActor's "name@ip" is the audit rendering of it.
func adminPrincipalName(r *http.Request) string {
	if sess, err := readUISessionCookie(r); err == nil && sess != nil {
		if sess.Sub != "" {
			return sess.Sub
		}
		if sess.Email != "" {
			return sess.Email
		}
	}
	return uiUser(r)
}

// auditEventDiff records an audit event with optional before/after JSON snapshots.
func auditEventDiff(r *http.Request, action, object, detail string, before, after any) {
	auditEventDiffID(r, action, object, "", detail, before, after)
}

// auditEventDiffID is auditEventDiff plus the changed item's stable ULID
// (objectID), recorded in the structured ObjectID field so an object's audit
// trail survives a rename — history is correlatable by ID, not just by the
// mutable display name (§1 identity seam). objectID "" behaves exactly like
// auditEventDiff (the field is omitempty).
func auditEventDiffID(r *http.Request, action, object, objectID, detail string, before, after any) {
	// C2c — observability hook. When the request was wrapped by
	// uiMetadataEnforcement (the admin UI middleware chain), flip the
	// per-request audit-emission flag to true. Plain non-UI callers
	// have no flag in context and this is a no-op. See
	// ui_metadata_enforcement.go for the post-handler check.
	markAuditEmitted(r)

	entry := AuditEntry{
		TS:       time.Now().UnixMilli(),
		Time:     time.Now().Format("2006-01-02 15:04:05"),
		Actor:    auditActor(r), // bounded for rendering inside auditAdd (addAuditEntry)
		Action:   action,
		Object:   object,
		ObjectID: objectID,
		Detail:   detail,
	}
	if before != nil {
		if b, err := json.Marshal(before); err == nil {
			entry.Before = string(b)
		}
	}
	if after != nil {
		if a, err := json.Marshal(after); err == nil {
			entry.After = string(a)
		}
	}
	auditAdd(entry)
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// Response headers already sent; can't write an HTTP error at this point.
		logger.Printf("ERROR: jsonOK encode failed: %v", err)
	}
}

// refuseManagedDataPlaneWrite writes the established managed-DP ownership
// refusal (F3a-2 / 2E-A-2 §4: the DPI, domain-allowlist, SaaS-feed and PAC
// doors) and reports true when this node is an enrolled data plane. A door
// whose state the Control Plane distributes in ConfigSnapshot calls it after
// its role check and BEFORE any mutation, persistence, audit or version: a
// local edit would persist on this node and diverge from the fleet until the
// CP next publishes a newer version, which then silently overwrites it.
// subject names the CP-owned state, singular ("the X is control-plane
// managed ...").
func refuseManagedDataPlaneWrite(w http.ResponseWriter, subject string) bool {
	if !isManagedDataPlane() {
		return false
	}
	http.Error(w, subject+" is control-plane managed on this data-plane node", http.StatusConflict)
	return true
}

// isValidBlocklistWildcard checks that a wildcard blocklist entry uses only the
// allowed *.example.com format. Rejects **.example.com, *.*.example.com,
// *example.com (no dot after star), and any other non-standard wildcard usage.
func isValidBlocklistWildcard(h string) bool {
	// Only a single leading "*." prefix is allowed.
	if !strings.HasPrefix(h, "*.") {
		return false // e.g. *example.com (no dot after star)
	}
	rest := h[2:] // everything after "*."
	if rest == "" {
		return false // "*." alone is not a valid domain
	}
	// No additional wildcards anywhere in the remainder.
	if strings.Contains(rest, "*") {
		return false // e.g. *.*.example.com or **.example.com
	}
	return true
}

// validateStoredPolicyRule is validatePolicyRule for a rule that ALREADY EXISTS
// in a persisted or published rulebase — a config-version snapshot being rolled
// back, or the running rule a draft candidate inherited. It applies every check
// validatePolicyRule does except one: an action this build does not dispatch is
// tolerated (POL-004).
//
// The ingress validator is exact on purpose: there is a caller to tell. Stored
// data has no caller, and refusing it here DROPS the rule — a rollback that
// silently removed a retained unknown-action rule let its traffic fall through
// to a lower Allow or the default, the same fail-open Load and ReplaceAll were
// just fixed for; and a draft commit that refused the inherited rule left the
// administrator unable to commit anything until they deleted the restriction.
//
// Only an UNKNOWN action is tolerated. A known action is validated exactly as
// at ingress, so this is never a way to store a sloppy spelling.
func validateStoredPolicyRule(rule PolicyRule, rules []PolicyRule, selfPriority int) error {
	if _, known := canonicalPolicyAction(rule.Action); known {
		return validatePolicyRule(rule, rules, selfPriority)
	}
	probe := rule
	probe.Action = ActionBlockPage // what a match on it does; lets every other check run
	return validatePolicyRule(probe, rules, selfPriority)
}

// validatePolicyRule checks that a rule has a valid action, a non-empty name,
// a safe redirect URL when required, a parseable timezone, and name uniqueness.
// existingRules is the current rule set; editPriority is the priority of the rule
// being edited (use -1 when adding a new rule) so its own name is not flagged as
// a duplicate.
func validatePolicyRule(rule PolicyRule, existingRules []PolicyRule, editPriority int) error {
	if err := validateRuleUniqueness(rule, existingRules, editPriority); err != nil {
		return err
	}
	return validateRuleShape(rule)
}

// validateRuleUniqueness is the STATE-DEPENDENT half of validatePolicyRule:
// the duplicate-name and duplicate-priority checks against an existing rule
// list. The API handlers run it INSIDE the coordinator fence against the
// authoritative snapshot (2E-C concurrency-status correction) — run outside
// it, a concurrent reorder or create between resolution and validation made
// a request that had merely lost a state race look malformed.
func validateRuleUniqueness(rule PolicyRule, existingRules []PolicyRule, editPriority int) error {
	if rule.Name == "" {
		return fmt.Errorf("name is required")
	}
	// Duplicate name check (Finding 2.2).
	for i := range existingRules {
		if strings.EqualFold(existingRules[i].Name, rule.Name) && existingRules[i].Priority != editPriority {
			return fmt.Errorf("rule name already exists")
		}
	}
	// Duplicate priority check. When rule.Priority > 0, the caller is
	// supplying an explicit slot; reject it if another rule already owns that
	// slot. For update operations editPriority is the current slot (excluded
	// from the check so keeping the same priority is always allowed).
	if rule.Priority > 0 {
		for i := range existingRules {
			if existingRules[i].Priority == rule.Priority && existingRules[i].Priority != editPriority {
				return fmt.Errorf("priority %d is already in use", rule.Priority)
			}
		}
	}
	return nil
}

// validateVerbatimPriorities is the SET half of the shared uniqueness check
// (POL-006), for the doors that install a rule set with its priorities as
// written: a replace-mode import and a draft commit. validateRuleUniqueness
// cannot serve them alone: it identifies the rule being judged by its
// priority, so it cannot see another rule holding the same one, and it skips a
// priority <= 0 because the single-rule doors assign one (Add). Here nothing
// is assigned, so two rules holding the same priority, 0 and negative
// included, would install a tie decided only by stored order (POL-001). It
// returns the index of the first rule that shares its priority with an earlier
// one, and the error naming the earlier rule; -1 and nil when there is none.
//
// A tie whose two rules both hold that priority unchanged from running (same
// ID, same priority) is inherited, not new: a legacy rulebase that a faithful
// restore admitted, reported by the policy_priority_ties diagnostics row.
// Refusing it would block every unrelated draft on that node until someone
// renumbered it. A replace import passes running nil: everything it installs
// comes from the payload, so every tie in it is new.
func validateVerbatimPriorities(rules, running []PolicyRule) (int, error) {
	runningPriority := make(map[string]int, len(running))
	for i := range running {
		if running[i].ID != "" {
			runningPriority[running[i].ID] = running[i].Priority
		}
	}
	inherited := func(r *PolicyRule) bool {
		p, ok := runningPriority[r.ID]
		return ok && p == r.Priority // running never maps an empty ID
	}
	first := make(map[int]int, len(rules)) // priority -> index of the first rule holding it
	for i := range rules {
		j, seen := first[rules[i].Priority]
		if !seen {
			first[rules[i].Priority] = i
			continue
		}
		if inherited(&rules[i]) && inherited(&rules[j]) {
			continue
		}
		return i, fmt.Errorf("priority %d is already in use by rule %q", rules[i].Priority,
			sanitizeLog(boundedRuleName(rules[j].Name)))
	}
	return -1, nil
}

// keepAddressedPriority gives an update-by-priority body with no usable
// priority (absent, 0 or negative) the addressed rule's priority, as an
// id-addressed edit always does (POL-006). Stored verbatim, such a value let a
// second rule share the slot: two edits without a priority both landed at 0.
// validateRuleUniqueness skips its duplicate check for a priority <= 0, so the
// caller normalizes BEFORE it, and the audit then records the stored value.
func keepAddressedPriority(rule *PolicyRule, addressed int) {
	if rule.Priority <= 0 {
		rule.Priority = addressed
	}
}

// validateRuleShape is the STATE-INDEPENDENT half of validatePolicyRule: the
// structural checks a request fails on its own, whatever the rulebase holds.
// The API handlers run it BEFORE the fence (a 400 that no refresh can fix).
//
// It is the STRICT reading of checkRuleShape: a rule this node could not
// verify is refused like an invalid one, with its own typed error
// (errRuleUnverifiable).
func validateRuleShape(rule PolicyRule) error {
	return checkRuleShape(context.Background(), rule).strict()
}

// errRuleUnverifiable marks a finding that says nothing about the RULE: this
// node could not, right now, establish whether the rule is valid. Today that
// is exactly one thing: a Redirect host whose DNS lookup failed or was not
// made in time. Test with errors.Is. A rule that is positively invalid never
// carries it.
//
// THE PRINCIPLE for adding anything to this class: a rule may be installed
// with a warning (which is what a ruleset import does with an unverifiable
// finding) ONLY when enforcement of the unverified part is fail-closed at the
// point of use. A Redirect target is: the serve path re-checks it on every
// match and answers 403 (checkRedirectURL). A schedule timezone is not, so it
// is refused instead (checkScheduleTimezone).
var errRuleUnverifiable = errors.New("could not be verified on this node")

type ruleUnverifiableError struct{ msg string }

func (e *ruleUnverifiableError) Error() string        { return e.msg }
func (e *ruleUnverifiableError) Is(target error) bool { return target == errRuleUnverifiable }

// ruleCheck is the outcome of the state-independent validation of one rule.
// The two halves are kept apart because they are different facts:
//
//   - err: the rule is INVALID — a pure domain invariant, the same on every
//     node. Refused at every operator-facing door.
//   - unverifiable: the rule may be perfectly good, but this node cannot
//     confirm it. What a door does with that is the door's policy, stated once
//     in policy_ruleset_ingress.go.
type ruleCheck struct {
	unverifiable []error // each errors.Is(errRuleUnverifiable)
	err          error
}

// strict is the reading for a door that accepts only what it could verify.
func (c ruleCheck) strict() error {
	if c.err != nil {
		return c.err
	}
	if len(c.unverifiable) > 0 {
		return c.unverifiable[0]
	}
	return nil
}

func (c *ruleCheck) note(unverifiable, invalid error) {
	if c.err == nil {
		c.err = invalid
	}
	if unverifiable != nil {
		c.unverifiable = append(c.unverifiable, unverifiable)
	}
}

// checkRuleShape is the single definition of the state-independent rule
// checks. ctx bounds the one check that waits on the network (a Redirect
// host's DNS lookup).
func checkRuleShape(ctx context.Context, rule PolicyRule) (c ruleCheck) {
	if rule.Name == "" {
		c.err = fmt.Errorf("name is required")
		return c
	}
	if !knownRuleType(rule.RuleType) {
		c.err = fmt.Errorf("ruleType %q is not recognised (use %q or %q)", sanitizeLog(rule.RuleType), ruleTypeAccess, ruleTypeAuth)
		return c
	}
	// Schedule timezone is validated for both rule types.
	if rule.Schedule != nil && rule.Schedule.Timezone != "" {
		if c.err = checkScheduleTimezone(rule.Schedule.Timezone); c.err != nil {
			return c
		}
	}

	// ── Auth (Stage-1) rules validate via validateAuthRule and skip the
	// access-specific action/redirect checks (their decision is auth.outcome, not a
	// PolicyAction). Slice 3: VALID auth rules are accepted and persisted (Load /
	// ReplaceAll keep them; resolveAuthOutcome still returns Default, so they are
	// inert at runtime). Invalid auth rules are rejected here, fail-closed.
	if ruleTypeOf(&rule) == ruleTypeAuth {
		warnings, err := validateAuthRule(rule)
		if err != nil {
			c.err = err
			return c
		}
		for _, w := range warnings {
			logWarnf("Policy: auth rule %q: %s", sanitizeLog(rule.Name), strings.ReplaceAll(w, "\n", " "))
		}
		return c
	}
	c.note(checkAccessRule(ctx, rule))
	return c
}

// plausibleTimezoneName reports whether name could be an IANA zone name at
// all. It only matters on a node with no timezone database (see
// checkScheduleTimezone); a name that fails it is invalid on every node.
func plausibleTimezoneName(name string) bool {
	if len(name) > 64 || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "//") {
		return false
	}
	const zoneNameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-+"
	return strings.Trim(name, zoneNameChars) == ""
}

// nodeHasTimezoneDatabase reports whether this node can load IANA zones at
// all, probed once with two zones every database has. A var so tests can
// stand in for an image built without zoneinfo.
var nodeHasTimezoneDatabase = sync.OnceValue(func() bool {
	for _, zone := range []string{"Europe/London", "America/New_York"} {
		if _, err := time.LoadLocation(zone); err == nil {
			return true
		}
	}
	return false
})

// errNoTimezoneDatabase marks the refusal of a schedule timezone on a node
// that has no timezone database at all: the rule may be right, the node
// cannot enforce it. Test with errors.Is; it is still a refusal.
var errNoTimezoneDatabase = errors.New("this node has no timezone database")

type noTimezoneDatabaseError struct{ zone string }

func (e *noTimezoneDatabaseError) Error() string {
	return fmt.Sprintf("schedule timezone %q cannot be enforced here: this node has no timezone database, so the schedule cannot be evaluated as written; install tzdata (or use an image that embeds it) and submit the rule again",
		sanitizeLog(boundedRuleName(e.zone)))
}
func (e *noTimezoneDatabaseError) Is(target error) bool { return target == errNoTimezoneDatabase }

// checkScheduleTimezone refuses a schedule timezone this node cannot load, at
// every operator door and for every rule type. It is never "installed with a
// warning", because nothing downstream is fail-closed about it: an ACCESS
// rule's schedule would be evaluated in UTC (scheduleLocationResolved,
// policy.go: "falling back to UTC"), so an Allow window opens or a Block
// window lapses at the wrong hours; an AUTH rule would stop matching
// (authScheduleParseable, authpolicy.go), which silently removes an
// authentication requirement when the default outcome is Exempt.
//
//   - the node HAS a timezone database: the name is not a known timezone (a
//     typo: "Europe/Pariss", "garbage");
//   - the node has NO database: refused with errNoTimezoneDatabase, which says
//     what to install. The rule may be perfectly good.
func checkScheduleTimezone(name string) error {
	if _, err := time.LoadLocation(name); err == nil {
		return nil
	}
	if nodeHasTimezoneDatabase() || !plausibleTimezoneName(name) {
		return fmt.Errorf("invalid schedule timezone: %s is not a known timezone", sanitizeLog(boundedRuleName(name)))
	}
	return &noTimezoneDatabaseError{zone: name}
}

// checkScheduleWindow refuses a schedule whose days or time bounds the matcher
// would read as something other than what is written. Like the timezone, it is
// refused and never "installed with a warning", because nothing downstream is
// fail-closed about it (matchScheduleMemo, policy.go):
//
//   - a day that is not one of Mon..Sun (any case) equals no weekday, so
//     "Thursday" makes the rule inert: a Drop drops nothing;
//   - a bound that is not zero-padded 24-hour "HH:MM" is compared as TEXT
//     (scheduleTimeMatchLegacy), so "9:00"-"17:00" is active 00:00-16:59: an
//     Allow for office hours is open overnight.
//
// An empty bound stays accepted: it is the documented "any". It is an INGRESS
// check and deliberately not part of checkRuleShape, which also judges stored
// rules (config-version rollback, the rules a draft inherited): refusing one
// there would drop it or strand the draft. Stored rules keep matching exactly
// as before.
func checkScheduleWindow(s *PolicySchedule) error {
	for _, d := range s.Days {
		if !scheduleDayKnown(d) {
			return fmt.Errorf("invalid schedule days: %q is not a day (use Mon, Tue, Wed, Thu, Fri, Sat or Sun)", sanitizeLog(boundedRuleName(d)))
		}
	}
	for _, b := range [...]struct{ field, value string }{{"timeStart", s.TimeStart}, {"timeEnd", s.TimeEnd}} {
		if b.value == "" {
			continue
		}
		if _, ok := parseClockMinutes(b.value); !ok {
			return fmt.Errorf(`invalid schedule %s: %q is not a 24-hour "HH:MM" time (for example "09:00")`, b.field, sanitizeLog(boundedRuleName(b.value)))
		}
	}
	return nil
}

// scheduleDayKnown reports whether d is a day name scheduleDayMatchWeekday can
// ever match: a weekday's three-letter form, in any case.
func scheduleDayKnown(d string) bool {
	for wd := time.Sunday; wd <= time.Saturday; wd++ {
		if strings.EqualFold(d, wd.String()[:3]) {
			return true
		}
	}
	return false
}

// checkAccessRule validates the Stage-2 subset of a policy rule (RuleType
// "" or "access" — named "access" rather than "policy" to stay distinct from
// the validatePolicyRule dispatcher above, which covers both Stage-1 and
// Stage-2). SubjectMatch and Auth specs are rejected here: SubjectMatch is
// not yet enforced by Evaluate (so it would fail open on an access rule), and
// an auth spec only belongs on auth rules.
func checkAccessRule(ctx context.Context, rule PolicyRule) (unverifiable, invalid error) {
	if rule.Auth != nil {
		return nil, fmt.Errorf(`auth spec is only valid on ruleType "auth" rules`)
	}
	if rule.SubjectMatch != nil {
		return nil, fmt.Errorf("subjectMatch is not yet enforced on access rules and cannot be set until the access matcher lands")
	}
	// Deliberately EXACT, not canonicalPolicyAction: the ingress validator
	// refuses sloppy input at the door, where there is a caller to tell. The
	// load gate (policyRulePersistable) is the tolerant one, because it decides
	// what to do with data already on disk. See canonicalPolicyAction.
	validActions := map[PolicyAction]bool{
		ActionAllow: true, ActionDrop: true,
		ActionBlockPage: true, ActionRedirect: true,
	}
	if !validActions[rule.Action] {
		return nil, fmt.Errorf("action must be Allow, Drop, Block_Page, or Redirect")
	}
	if rule.Action == ActionRedirect {
		return checkRedirectURL(ctx, rule.RedirectURL)
	}
	return nil, nil
}

// checkRedirectURL applies isSafeRedirectURL's rule to a Redirect target, but
// keeps apart the reasons that function folds into one "false":
//
//   - invalid: empty, not an absolute http/https URL, a host that IS a private
//     or internal address, or a name that RESOLVES to one;
//   - unverifiable: the host is a DNS name and its lookup failed, or was not
//     made within ctx. Nothing was learned about the destination.
//
// Only a DNS name can be unverifiable. Whether an address literal is internal
// is arithmetic, so it is decided first, with no lookup and no context
// (redirectHostLiteral): a cancelled request or a spent time budget can never
// turn `http://169.254.169.254/` into "could not be verified".
//
// Accepting an unverifiable target does not open a redirect to an internal
// address: the serve path re-runs isSafeRedirectURL on every match and answers
// 403 unless the host resolves to a public address at that moment
// (applyPolicyDecision, proxy.go).
func checkRedirectURL(ctx context.Context, raw string) (unverifiable, invalid error) {
	if raw == "" {
		return nil, fmt.Errorf("redirectURL is required when action is Redirect")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("redirectURL must be an absolute http/https URL")
	}
	host := u.Hostname() // no port, no brackets: "[::1]" and "[::1]:80" are both "::1"
	if literal, internal := redirectHostLiteral(host); literal {
		if internal {
			return nil, fmt.Errorf("redirectURL must be an absolute http/https URL with a public host: %q is a private, internal or non-canonical address", host)
		}
		return nil, nil
	}
	err = isPrivateHostContext(ctx, host)
	switch {
	case err == nil:
		return nil, nil
	case errors.Is(err, errSSRFBlocked):
		return nil, fmt.Errorf("redirectURL must be an absolute http/https URL with a public host: %q resolves to a private or internal address", host)
	case ctx.Err() != nil:
		return &ruleUnverifiableError{fmt.Sprintf(
			"redirectURL host %q was not verified: the time allowed for verification ran out before its DNS lookup was made or answered; a request matching the rule is blocked until the host resolves to a public address",
			host)}, nil
	}
	return &ruleUnverifiableError{fmt.Sprintf(
		"redirectURL host %q could not be verified on this node (DNS lookup failed); a request matching the rule is blocked until the host resolves to a public address",
		host)}, nil
}

// redirectHostLiteral classifies a Redirect host that needs no DNS lookup.
// literal reports that the verdict is final; internal that it is refused.
//
//   - An IP literal (v4, v6, zoned v6): internal when it is private, loopback,
//     link-local, unspecified, a metadata address (the SSRF guard table,
//     isPrivateIP) or carries a zone, which is link-scoped by definition. A
//     public literal is valid.
//   - "localhost" and any name under it, with or without the root dot: always
//     loopback (RFC 6761), whatever the resolver says.
//   - A host that looks numeric but is not a canonical literal ("2130706433",
//     "0x7f.1", "127.1"): refused. Browsers and getaddrinfo read these as
//     IPv4 addresses (WHATWG URL: a host whose last label is a number is an
//     IPv4 address); Go's parser does not, so they would otherwise go to DNS as
//     names. No DNS name ends in a numeric label, so nothing legitimate is lost.
//   - Anything else holding a colon or a bracket is a malformed literal.
//
// The serve path is at least as strict for each: isSafeRedirectURL resolves
// the host, and every one of these either resolves to an internal address or
// does not resolve, which is a 403.
func redirectHostLiteral(host string) (literal, internal bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return true, addr.Zone() != "" || addr.IsUnspecified() || isPrivateIP(net.IP(addr.Unmap().WithZone("").AsSlice()))
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || strings.ContainsAny(name, ":[]%") {
		return true, true
	}
	last := name[strings.LastIndexByte(name, '.')+1:]
	if last == "" || strings.HasPrefix(last, "0x") || strings.Trim(last, "0123456789") == "" {
		return true, true
	}
	return false, false
}

// validateRuleIngress is the per-rule validation of a rule an operator SUBMITS
// through a single-rule door (the policy and auth-policy API handlers,
// policy-learning acceptance). It is the STRICT reading of checkRuleIngress,
// the one per-rule core every operator-facing door shares; see
// policy_ruleset_ingress.go for the doors and what each does with a rule this
// node could not verify.
//
// The STORED and WIRE doors (PolicyStore.Load and ReplaceAll, config-version
// rollback, control-plane snapshot publish and apply, a pending draft on disk)
// deliberately do not run it: they hold data that has no caller, they stay on
// the pure POL-005 gate (policy_ruletype_gate.go, storedRulesetError), and
// Load warns about an inert source literal instead (warnInertSourceIP).
func validateRuleIngress(rule PolicyRule) error {
	return checkRuleIngress(context.Background(), rule).strict()
}

// checkRuleIngress is checkRuleShape plus these state-independent checks:
//
//   - the schedule window (checkScheduleWindow), for every rule type;
//   - the destination pattern (validateRuleDestFQDN), for every rule type: an
//     auth rule scopes its destination through the same matcher;
//   - the destination countries (validateRuleDestCountry), for every rule type,
//     for the same reason;
//   - the reserved-"Any" door (POL-008), for every rule type: an auth rule
//     scopes its destination through the same matcher (matchDestNorm), so a
//     destCategory "any" is as inert there as on an access rule;
//   - the source literal check, for an access rule only; an auth rule scopes
//     clients with subjectMatch, which validateAuthRule covers;
//   - the sslAction check, for an access rule only (validateRuleSSLAction).
//
// Being in the core, all of them reach every operator-facing door, the ruleset
// import included (policy_ruleset_ingress.go). The stored and wire doors do
// not run it: a stored reserved-name variant keeps loading and is reported by
// the unresolved-reference diagnostics (policy_category_health.go), never
// rewritten.
func checkRuleIngress(ctx context.Context, rule PolicyRule) ruleCheck {
	c := checkRuleShape(ctx, rule)
	if c.err == nil && rule.Schedule != nil {
		c.err = checkScheduleWindow(rule.Schedule)
	}
	if c.err == nil {
		c.err = validateDestCategoryNotReservedVariant(rule.DestCategory)
	}
	if c.err == nil {
		c.err = validateRuleDestFQDN(rule.DestFQDN)
	}
	if c.err == nil {
		c.err = validateRuleDestCountry(rule.DestCountry)
	}
	if c.err == nil && ruleTypeOf(&rule) != ruleTypeAuth {
		c.err = validateRuleSourceIP(rule.SourceIP)
	}
	if c.err == nil && ruleTypeOf(&rule) != ruleTypeAuth {
		c.err = validateRuleSSLAction(rule.SSLAction)
	}
	return c
}

// validateRuleSSLAction refuses an access rule's sslAction that is not exactly
// "Inspect", "Bypass" or absent (absent is a bypass).
//
// The tunnel decision compares the stored value exactly (resolveSSLDecision,
// proxy.go): only "Inspect" inspects. Nothing checked the value on the way in,
// so "inspect" (the spelling the request log prints) or any other string was
// accepted, listed as written and never decrypted. Exact for the reason the
// action check is (checkAccessRule): there is a caller to tell. The value is
// never canonicalized, and a stored rule keeps loading and deciding as before.
func validateRuleSSLAction(a SSLAction) error {
	if a == "" || a == SSLInspect || a == SSLBypass {
		return nil
	}
	return fmt.Errorf("sslAction must be %s or %s", SSLInspect, SSLBypass)
}

// validateDestCategoryNotReservedVariant refuses a destCategory that case-folds
// to the reserved wildcard "Any" without being exactly "Any" (POL-008).
//
// Only exact "Any" and "" are wildcards on the hot path (matchDestNorm,
// policy.go); category matching folds case, so "any" or "ANY" is a reference to
// a CATEGORY of that name. It matches nothing unless some authority carries the
// name, which makes a Drop rule written as "any" silently inert. The value is
// refused at the door, state-independently, and NEVER canonicalized: rewriting
// a stored "any" to "Any" would turn a Drop that matches nothing into drop-all
// (and an Allow into allow-all). Stored rules keep loading unchanged.
func validateDestCategoryNotReservedVariant(c URLCategory) error {
	if c == CategoryAny || !strings.EqualFold(string(c), string(CategoryAny)) {
		return nil
	}
	return fmt.Errorf(`destCategory %q is not a category; use "Any" (exact) or omit destCategory for any destination`, string(c))
}

// reservedCategoryName reports whether a category NAME case-folds to the
// reserved wildcard "Any". Such a name can never be referenced by a rule as
// written ("Any" is the wildcard; every other spelling is refused at the rule
// door), so creating one only manufactures the ambiguity POL-008 closes.
func reservedCategoryName(name string) bool {
	return strings.EqualFold(name, string(CategoryAny))
}

// validateRuleSourceIP reports whether a SourceIP is one the matcher can ever
// match: empty (any source), a CIDR net.ParseCIDR accepts (the form
// PolicyStore.sortLocked and matchIPOrCIDR parse), or a single address
// netip.ParseAddr accepts (zoned literals included; they keep their exact
// string comparison). Anything else (" 10.0.0.5", "10.0.0.1-10.0.0.9",
// "10.0.0.0/33") was accepted and never matched, which is fail-open for a Drop
// rule under first-match-wins.
func validateRuleSourceIP(sourceIP string) error {
	if sourceIP == "" {
		return nil
	}
	if strings.Contains(sourceIP, "/") {
		if _, _, err := net.ParseCIDR(sourceIP); err != nil {
			return fmt.Errorf("sourceIP %q is not a valid CIDR", sourceIP)
		}
		return nil
	}
	if _, err := netip.ParseAddr(sourceIP); err != nil {
		return fmt.Errorf("sourceIP %q must be a single IP address or a CIDR", sourceIP)
	}
	return nil
}

// validateRuleDestFQDN reports whether a destFQDN is one the matcher can ever
// match against a destination the proxy can dial. The matcher compares the
// pattern with the request HOST (a DNS name or an IP literal: no scheme, port
// or path) and knows one wildcard, a leading "*." (hostutil.MatchFQDNNorm).
// Anything else ("https://evil.example", "evil.example:443", ".evil.example",
// "evil.*", a list) was accepted and never matched, which is fail-open for a
// Drop rule under first-match-wins.
//
// It judges the pattern in the form publication stores it (normalizeHost: case
// folded, one root dot removed), and refuses only what no such host can equal
// or end with. The value is never rewritten.
func validateRuleDestFQDN(destFQDN string) error {
	pattern := normalizeHost(destFQDN)
	if destFQDN == "" || pattern == "*" {
		return nil
	}
	const use = `use a host name ("example.com", which also covers its subdomains), "*.example.com", an IP address or "*"`
	shown := sanitizeLog(boundedRuleName(destFQDN))
	if strings.Contains(pattern, ":") {
		// Only an IP literal holds a colon; publication compares it by address.
		if _, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(pattern, "["), "]")); err != nil {
			return fmt.Errorf("destFQDN %q is matched against the destination host only, without a scheme or port; %s", shown, use)
		}
		return nil
	}
	name := strings.TrimPrefix(pattern, "*.")
	if strings.ContainsAny(name, "*/\\,;?#@[]% \t\r\n") {
		return fmt.Errorf("destFQDN %q is not a host pattern: the only wildcard is a leading \"*.\", and a URL, path, list or space never matches; %s", shown, use)
	}
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return fmt.Errorf("destFQDN %q has an empty label, which no host name has; %s", shown, use)
	}
	return nil
}

// decodeJSON decodes the request body into v using strict mode:
// unknown fields are rejected (prevents payload-inflation / field confusion).
func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func parseTimestampParam(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	// Try Unix timestamp (integer seconds) first.
	if ts, err := strconv.ParseInt(s, 10, 64); err == nil {
		return ts, nil
	}
	// Try ISO 8601 / RFC 3339.
	t, err := time.Parse(time.RFC3339, s)
	if err == nil {
		return t.Unix(), nil
	}
	// Try RFC 3339 without timezone (assume UTC).
	t, err = time.Parse("2006-01-02T15:04:05", s)
	if err == nil {
		return t.UTC().Unix(), nil
	}
	// Try date-only format.
	t, err = time.Parse("2006-01-02", s)
	if err == nil {
		return t.UTC().Unix(), nil
	}
	return 0, fmt.Errorf("unrecognized timestamp format: %s", s)
}
