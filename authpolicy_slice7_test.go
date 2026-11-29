package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Phase 1 Slice 7 — runtime wiring of AuthOutcome Exempt into the proxy's
// no-credentials auth path. Covers the required behavior matrix: session wins,
// credentials win, failed credentials always 407, exempt only when credentials
// are absent, no identity creation, authSource="exempt" visible to Stage-2,
// default-deny still applies, kill switch, UnauthMode untouched, and the
// byte-identical empty-ruleset contract.

// slice7ExemptRule returns an enabled exempt rule scoped to the test client
// (127.0.0.0/8, the RemoteAddr makeRequest sets) and the given destination.
func slice7ExemptRule(destFQDN string) PolicyRule {
	enabled := true
	return PolicyRule{
		Priority: 1,
		Name:     "slice7-exempt",
		RuleType: ruleTypeAuth,
		Enabled:  &enabled,
		SubjectMatch: &SubjectMatch{
			SchemaVersion: 1,
			All:           []SubjectPredicate{{Type: subjectPredicateCIDR, Values: []string{"127.0.0.0/8"}}},
		},
		DestFQDN: destFQDN,
		Auth:     &AuthRuleSpec{Outcome: OutcomeExempt, Owner: "ops", Reason: "slice7 test"},
	}
}

// gateTestBackend is the proxy credential backend setupAuthGateTest installs:
// a legacy (YAML-style) provider that accepts alice/secret and supplies no
// identity of its own, so a valid credential resolves to identity "alice" with
// auth source "local" — exactly what the helper's former backend produced.
//
// Owner Decision 2 (2026-11-23): that former backend was the local admin pair
// (cfg.SetAuth("alice", "secret")), which no longer authenticates proxy
// traffic. The tests on this helper are about Stage-1 rule semantics (valid
// credentials win over Exempt/CredentialRequired, bad credentials 407), not
// about which backend verified the credential, so they now get a supported
// proxy backend with the same verdicts and the same attribution.
type gateTestBackend struct{}

func (gateTestBackend) Verify(u, p string) bool { return u == "alice" && p == "secret" }
func (gateTestBackend) Name() string            { return "gate-test-backend" }

// setupAuthGateTest configures an auth-required proxy (a legacy proxy
// credential provider accepting alice/secret, see gateTestBackend) with a
// clean policy store and a released kill switch.
func setupAuthGateTest(t *testing.T) {
	t.Helper()
	setupProxyTest(t)
	// Restored on cleanup (installLegacyProviderForTest): a provider left on
	// the global cfg made every later test that does not rebuild cfg see a
	// configured, credential-capable node.
	installLegacyProviderForTest(t, gateTestBackend{})
	setAuthExemptDisabled(false)
	t.Cleanup(func() { setAuthExemptDisabled(false) })
}

// installAuthGateTestIdP makes "test-idp" a LIVE provider for the duration of
// the test.
//
// Call it from the tests that mint a SESSION naming "test-idp" to assert that
// a valid session wins over an Exempt or CredentialRequired rule. Before
// CHAOS-88 the `pvd` field was never validated, so those fixtures
// authenticated against no registry at all; now a session naming a provider
// outside the live set stops being an identity, so an empty registry would
// turn each of them into the REMOVED-provider case — testing the opposite of
// the property each one states. TestChaos88_* owns that case deliberately.
//
// IT IS DELIBERATELY NOT FOLDED INTO setupAuthGateTest. Several tests on that
// helper re-reset the globals MID-TEST to reach a different posture —
// TestS3_DefaultMode_Parity's second half calls setupProxyTest again for a
// NO-BACKEND appliance and asserts Stage-1 stays inert — and a registry
// installed by the helper is restored only by t.Cleanup, so it survives that
// reset, makes ssoCapable true, and turns the inert case into a 407. This is
// the pitfall CLAUDE.md records about setupProxyTest: it clears globals at
// test START and never at cleanup, so a shared fixture that installs state
// leaks FORWARD within the same test.
func installAuthGateTestIdP(t *testing.T) {
	t.Helper()
	prev := idpRegistry
	profile := &IdPProfile{ID: "test-idp", Name: "Test IdP", Type: IdPTypeOIDC, Enabled: true}
	idpRegistry = &IdPRegistry{
		profiles: []*IdPProfile{profile},
		live:     map[string]IdentityProvider{"test-idp": &testProxyIdentityProvider{}},
	}
	t.Cleanup(func() { idpRegistry = prev })
}

func exemptCount() int64 { return atomic.LoadInt64(&statAuthExempt) }

// ── Exempt skips the challenge; Stage-2 default-deny still applies ───────────

func TestSlice7_Exempt_SkipsChallenge_DefaultDenyApplies(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-dd.example.test"
	policyStore.Add(slice7ExemptRule(host))

	before := exemptCount()
	w := httptest.NewRecorder()
	r := makeRequest("http://"+host+"/", nil) // no credentials, non-browser
	handleRequest(w, r)

	if w.Code == http.StatusProxyAuthRequired {
		t.Fatal("exempt request must not receive a 407 challenge")
	}
	if got := w.Header().Get("Proxy-Authenticate"); got != "" {
		t.Errorf("exempt response must not carry Proxy-Authenticate, got %q", got)
	}
	// Default-deny still applies: the request proceeds to Stage-2 and is blocked.
	if w.Code != http.StatusForbidden {
		t.Errorf("default-deny must still apply to exempt traffic: got %d, want 403", w.Code)
	}
	if got := r.Header.Get("X-User-Identity"); got != "" {
		t.Errorf("X-User-Identity must not be set for exempt requests, got %q", got)
	}
	if got := exemptCount(); got != before+1 {
		t.Errorf("exempt metric: %d → %d, want +1", before, got)
	}
	// Log entry carries the auth observability block and no identity.
	e := findLogByHost(t, host)
	if e.AuthOutcome != "Exempt" || e.AuthPolicyRuleName != "slice7-exempt" {
		t.Errorf("log entry missing exempt fields: %+v", e)
	}
	if e.Identity != "" {
		t.Errorf("exempt log entry must carry no identity, got %q", e.Identity)
	}
	if e.Status != "POLICY_DEFAULT_DENY" {
		t.Errorf("expected POLICY_DEFAULT_DENY status, got %q", e.Status)
	}
}

// ── Stage-2 sees authSource="exempt"; exempt-targeted rules can match ────────

func TestSlice7_Exempt_Stage2SeesAuthSourceExempt(t *testing.T) {
	setupAuthGateTest(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-User-Identity"); got != "" {
			t.Errorf("backend received X-User-Identity = %q, want absent", got)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(backend.Close)
	host := strings.TrimPrefix(backend.URL, "http://")
	hostOnly := host[:strings.LastIndex(host, ":")]

	policyStore.Add(slice7ExemptRule(hostOnly))
	policyStore.Add(PolicyRule{
		Priority: 2, Name: "allow-exempt-traffic", Action: ActionAllow,
		AuthSource: "exempt", DestFQDN: hostOnly,
	})

	w := httptest.NewRecorder()
	r := makeRequest(backend.URL+"/", nil)
	handleRequest(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("an AuthSource=exempt allow rule must match exempt traffic: got %d, want 200", w.Code)
	}
	if body := w.Body.String(); body != "ok" {
		t.Errorf("expected backend body, got %q", body)
	}
	e := findLogByHost(t, host)
	if e.RuleMatched != "allow-exempt-traffic" {
		t.Errorf("Stage-2 matched %q, want allow-exempt-traffic", e.RuleMatched)
	}
	if e.AuthOutcome != "Exempt" || e.Identity != "" {
		t.Errorf("exempt log fields wrong: %+v", e)
	}
}

func TestSlice7_UnauthRuleDoesNotMatchExemptTraffic(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-unauth.example.test"
	policyStore.Add(slice7ExemptRule(host))
	// This rule matches plain unauthenticated traffic only — NOT exempt traffic.
	policyStore.Add(PolicyRule{
		Priority: 2, Name: "allow-unauth-only", Action: ActionAllow,
		AuthSource: "unauth", DestFQDN: host,
	})

	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://"+host+"/", nil))

	// authSource is "exempt", so the unauth-scoped rule must not match and
	// default-deny applies.
	if w.Code != http.StatusForbidden {
		t.Fatalf("AuthSource=unauth rule must not match exempt traffic: got %d, want 403", w.Code)
	}
	if e := findLogByHost(t, host); e.RuleMatched != "" || e.Status != "POLICY_DEFAULT_DENY" {
		t.Errorf("expected default deny with no rule, got %+v", e)
	}
}

// Slice 3 (S2): under default Exempt (open) a SCOPED Exempt rule still FIRES by
// priority — it is NOT skipped. The exempt metric moves and the log carries
// AuthOutcome=Exempt with the rule's identity (authSource becomes "exempt", not
// "unauth"). (Pre-S2 this asserted UnauthMode skipped exempt evaluation entirely;
// that whole-gate skip is exactly what S2 removes.)
func TestSlice7_DefaultExempt_ScopedExemptStillFires(t *testing.T) {
	setupAuthGateTest(t)
	withFreshPolicyStore(t)                  // restore the global store on cleanup (no rule leak)
	cfg.SetDefaultAuthOutcome(OutcomeExempt) // open mode (defaultAuthOutcome Exempt)
	t.Cleanup(func() { cfg.SetDefaultAuthOutcome(OutcomeDefault) })
	const host = "slice7-unauthmode.example.test"
	policyStore.Add(slice7ExemptRule(host)) // scoped Exempt — now fires by priority

	before := exemptCount()
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://"+host+"/", nil))

	if got := exemptCount(); got != before+1 {
		t.Errorf("scoped Exempt must fire over default Exempt: metric %d → %d", before, got)
	}
	e := findLogByHost(t, host)
	if e.AuthOutcome != "Exempt" {
		t.Errorf("scoped Exempt traffic must carry AuthOutcome=Exempt, got %+v", e)
	}
	if e.AuthPolicyRuleName != "slice7-exempt" {
		t.Errorf("scoped Exempt must record the rule identity, got %q", e.AuthPolicyRuleName)
	}
}

// ── Credentials always win; failures are never exempted ─────────────────────

func TestSlice7_FailedCredentials_Still407_NeverExempt(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-badcreds.example.test"
	policyStore.Add(slice7ExemptRule(host))

	before := exemptCount()
	creds := base64.StdEncoding.EncodeToString([]byte("alice:wrong"))
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://"+host+"/", map[string]string{
		"Proxy-Authorization": "Basic " + creds,
	}))

	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("failed credentials must 407 even with a matching exempt rule: got %d", w.Code)
	}
	if got := exemptCount(); got != before {
		t.Errorf("failed credentials must never increment the exempt metric: %d → %d", before, got)
	}
}

// A PRESENT but malformed Proxy-Authorization header (bad base64, unsupported
// scheme, missing colon) makes parseProxyAuth return ok=false — but it is still
// presented credentials and must take the 407 path, never an exemption. This is
// the regression test for the resolveNoCredAuthOutcome header-presence guard.
func TestSlice7_MalformedCredentials_Still407_NeverExempt(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-malformed.example.test"
	policyStore.Add(slice7ExemptRule(host))

	for name, header := range map[string]string{
		"bad base64":         "Basic not-base64!!!",
		"unsupported scheme": "Bearer some-opaque-token",
		"missing colon":      "Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon-here")),
	} {
		before := exemptCount()
		w := httptest.NewRecorder()
		handleRequest(w, makeRequest("http://"+host+"/", map[string]string{
			"Proxy-Authorization": header,
		}))
		if w.Code != http.StatusProxyAuthRequired {
			t.Errorf("%s: malformed Proxy-Authorization must 407 even with a matching exempt rule, got %d", name, w.Code)
		}
		if got := exemptCount(); got != before {
			t.Errorf("%s: malformed credentials must never increment the exempt metric: %d → %d", name, before, got)
		}
	}
}

func TestSlice7_ValidCredentialsWin(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-goodcreds.example.test"
	policyStore.Add(slice7ExemptRule(host))

	before := exemptCount()
	creds := base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	w := httptest.NewRecorder()
	r := makeRequest("http://"+host+"/", map[string]string{
		"Proxy-Authorization": "Basic " + creds,
	})
	handleRequest(w, r)

	if w.Code == http.StatusProxyAuthRequired {
		t.Fatal("valid credentials must authenticate")
	}
	if got := exemptCount(); got != before {
		t.Errorf("authenticated requests must not evaluate exempt: metric %d → %d", before, got)
	}
	e := findLogByHost(t, host)
	if e.Identity != "alice" {
		t.Errorf("authenticated identity must be recorded, got %q", e.Identity)
	}
	if e.AuthOutcome != "" {
		t.Errorf("authenticated entries must carry no auth outcome, got %q", e.AuthOutcome)
	}
}

func TestSlice7_ValidSessionWins(t *testing.T) {
	setupAuthGateTest(t)
	installAuthGateTestIdP(t) // the session below names it; see CHAOS-88
	const host = "slice7-session.example.test"
	policyStore.Add(slice7ExemptRule(host))

	before := exemptCount()
	w := httptest.NewRecorder()
	r := makeRequest("http://"+host+"/", nil)
	r.AddCookie(sessionCookieForIdentity(t, &Identity{Sub: "bob@example.com", Provider: "test-idp"}))
	handleRequest(w, r)

	if w.Code == http.StatusProxyAuthRequired {
		t.Fatal("a valid session must authenticate without a challenge")
	}
	if got := exemptCount(); got != before {
		t.Errorf("session-authenticated requests must not evaluate exempt: metric %d → %d", before, got)
	}
	if e := findLogByHost(t, host); e.Identity != "bob@example.com" || e.AuthOutcome != "" {
		t.Errorf("session identity must win (no exempt fields), got %+v", e)
	}
}

// Documented Slice 7 decision: a stale/expired session cookie with no
// Proxy-Authorization is treated as "no credentials" and is exempt-eligible.
func TestSlice7_StaleSessionCookie_ExemptEligible(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-stale.example.test"
	policyStore.Add(slice7ExemptRule(host))

	if !sessionSecretSet() {
		initSessionSecret()
	}
	value, err := encodeSession(&Session{
		Sub: "bob@example.com", Provider: "test-idp",
		Exp: time.Now().Add(-time.Hour).Unix(), // expired
		Jti: newSessionJti(),
	})
	if err != nil {
		t.Fatalf("encode session: %v", err)
	}

	before := exemptCount()
	w := httptest.NewRecorder()
	r := makeRequest("http://"+host+"/", nil)
	r.AddCookie(&http.Cookie{
		Name: sessionCookieName, Value: value, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	handleRequest(w, r)

	if w.Code == http.StatusProxyAuthRequired {
		t.Fatal("expired session + matching exempt rule must be exempt-eligible (treated as no credentials)")
	}
	if got := exemptCount(); got != before+1 {
		t.Errorf("expected exempt metric +1 for stale-session request: %d → %d", before, got)
	}
	if e := findLogByHost(t, host); e.Identity != "" {
		t.Errorf("stale session must not produce an identity, got %q", e.Identity)
	}
}

// ── No-match behavior is byte-identical to today ─────────────────────────────

func TestSlice7_EmptyAuthRuleset_407ByteIdentical(t *testing.T) {
	setupAuthGateTest(t) // zero policy rules of any kind

	failBefore := atomic.LoadInt64(&statAuthFail)
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://slice7-noauthrules.example.test/", nil))

	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("got %d, want 407", w.Code)
	}
	if got := w.Header().Get("Proxy-Authenticate"); got != `Basic realm="Culvert"` {
		t.Errorf("Proxy-Authenticate = %q, want %q", got, `Basic realm="Culvert"`)
	}
	if body := w.Body.String(); body != "Proxy Authentication Required\n" {
		t.Errorf("407 body changed: %q", body)
	}
	if got := atomic.LoadInt64(&statAuthFail); got != failBefore+1 {
		t.Errorf("statAuthFail must still increment on the no-credentials 407: %d → %d", failBefore, got)
	}
}

func TestSlice7_NoMatchingExemptRule_407(t *testing.T) {
	setupAuthGateTest(t)
	// Exempt rule exists but for a DIFFERENT destination — must not fire.
	policyStore.Add(slice7ExemptRule("other.example.test"))

	before := exemptCount()
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://slice7-nomatch.example.test/", nil))

	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("non-matching exempt rule must leave the 407 path unchanged: got %d", w.Code)
	}
	if got := exemptCount(); got != before {
		t.Errorf("metric must not move on a non-match: %d → %d", before, got)
	}
}

// ── Browser SSO redirect: preserved on no-match, bypassed on explicit match ──

func TestSlice7_BrowserRedirect_PreservedAndBypassed(t *testing.T) {
	setupAuthGateTest(t)
	origRegistry := idpRegistry
	idpRegistry = &IdPRegistry{
		profiles: []*IdPProfile{{ID: "test-idp", Name: "Test IdP", Type: IdPTypeOIDC, Enabled: true}},
		live:     map[string]IdentityProvider{"test-idp": &testProxyIdentityProvider{}},
	}
	t.Cleanup(func() { idpRegistry = origRegistry })

	browserHeaders := map[string]string{"User-Agent": "Mozilla/5.0"}

	// (a) No exempt rule → captive redirect unchanged.
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://slice7-redirect.example.test/", browserHeaders))
	if w.Code != http.StatusFound {
		t.Fatalf("browser with no exempt match must still get the SSO redirect: got %d, want 302", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "/auth/test-idp") {
		t.Errorf("unexpected redirect target %q", loc)
	}

	// (b) Matching exempt rule → redirect bypassed, Stage-2 default-deny applies.
	const host = "slice7-bypass.example.test"
	policyStore.Add(slice7ExemptRule(host))
	before := exemptCount()
	w = httptest.NewRecorder()
	handleRequest(w, makeRequest("http://"+host+"/", browserHeaders))
	if w.Code == http.StatusFound || w.Code == http.StatusProxyAuthRequired {
		t.Fatalf("matched exempt rule must bypass the SSO redirect: got %d", w.Code)
	}
	if w.Code != http.StatusForbidden {
		t.Errorf("exempt browser traffic still hits default-deny: got %d, want 403", w.Code)
	}
	if got := exemptCount(); got != before+1 {
		t.Errorf("expected exempt metric +1: %d → %d", before, got)
	}
}

// ── Kill switch ──────────────────────────────────────────────────────────────

func TestSlice7_KillSwitch_Forces407(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-kill.example.test"
	policyStore.Add(slice7ExemptRule(host))
	setAuthExemptDisabled(true)
	t.Cleanup(func() { setAuthExemptDisabled(false) })

	before := exemptCount()
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest("http://"+host+"/", nil))

	if w.Code != http.StatusProxyAuthRequired {
		t.Fatalf("kill switch must force the 407 path: got %d", w.Code)
	}
	if got := exemptCount(); got != before {
		t.Errorf("kill switch engaged: metric must not move: %d → %d", before, got)
	}
}

// ── CONNECT ──────────────────────────────────────────────────────────────────

func TestSlice7_Connect_ExemptProceedsToPolicy(t *testing.T) {
	setupAuthGateTest(t)
	const host = "slice7-connect.example.test"
	rule := slice7ExemptRule(host)
	rule.Auth.Protocol = "connect"
	policyStore.Add(rule)

	before := exemptCount()
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodConnect, "http://"+host+":443", http.NoBody)
	r.Host = host + ":443"
	r.RemoteAddr = "127.0.0.1:12345"
	handleRequest(w, r)

	if w.Code == http.StatusProxyAuthRequired {
		t.Fatal("CONNECT with a matching connect-protocol exempt rule must not 407")
	}
	// Default-deny applies to the tunnel before any dial happens.
	if w.Code != http.StatusForbidden {
		t.Errorf("CONNECT exempt traffic still hits default-deny: got %d, want 403", w.Code)
	}
	if got := exemptCount(); got != before+1 {
		t.Errorf("expected exempt metric +1 for CONNECT: %d → %d", before, got)
	}
}
