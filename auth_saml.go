package main

// SAMLProvider implements SAML 2.0 SP-initiated SSO using github.com/crewjam/saml.
//
// Security properties enforced by the vendored crewjam/saml fork
// (third_party/saml, bound by the go.mod replace directive; see
// third_party/saml/PATCHES.md for the GO-2026-6909 patches):
//   - XML signature on SAMLResponse validated against IdP certificate.
//   - Conditions NotBefore / NotOnOrAfter and SubjectConfirmationData
//     NotOnOrAfter enforced, each with MaxClockSkew tolerance, plus
//     IssueInstant + MaxIssueDelay.
//   - Audience restriction validated against the SP EntityID.
//   - Recipient validated against the SP ACS URL.
//   - In-response-to (request ID) prevents unsolicited responses.
//   - Replay detection via one-time use of the assertion ID.
//
// NOT enforced, and listed here because this comment claimed it was:
// SessionNotOnOrAfter. It is an <AuthnStatement> attribute, and neither
// validateAssertion nor anything in this file reads Assertion.AuthnStatements —
// so an IdP's requested session cap does NOT bound the Culvert session, whose
// lifetime comes from the local session TTL alone. Do not start reading
// AuthnStatements to change that without first namespace-qualifying
// Assertion.AuthnStatements: it is the one validation-adjacent field the
// GO-2026-6909 patch left on a bare tag (safe only BECAUSE it is unread), so a
// foreign-namespace <x:AuthnStatement> is appended to that slice today.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/KidCarmi/Culvert/internal/authstate"
	"github.com/KidCarmi/Culvert/internal/idpmeta"
)

// ---------------------------------------------------------------------------
// SAMLProvider
// ---------------------------------------------------------------------------

// SAMLProvider wraps a crewjam/saml Service Provider for one IdP profile.
type SAMLProvider struct {
	profile    *IdPProfile
	cfg        *SAMLProfileConfig
	sp         *saml.ServiceProvider
	middleware *samlsp.Middleware
	// cachedAt is when the metadata this provider was built from was fetched,
	// if it came from the last-known-good cache; zero when fetched live or
	// inline. Read only by the publish sites (idpNotePublishedGeneration).
	cachedAt time.Time
	// validUntil is the metadata's own expiry (the earlier of the
	// EntityDescriptor's and an enclosing EntitiesDescriptor's validUntil);
	// zero when it declares none. It caps how long a CACHED document may be
	// served (idpStaleCeilingSweep), alongside idpmeta.StaleMaxAge.
	validUntil time.Time
}

func (p *SAMLProvider) servedDocumentCachedAt() time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.cachedAt
}

func (p *SAMLProvider) servedDocumentValidUntil() time.Time {
	if p == nil {
		return time.Time{}
	}
	return p.validUntil
}

// NewSAMLProvider builds a SAMLProvider from an IdPProfile.
func NewSAMLProvider(p *IdPProfile) (*SAMLProvider, error) {
	return newSAMLProviderAt(p, nil)
}

// newSAMLProviderAt is NewSAMLProvider for a compile whose cache retirement
// epoch was captured when the profile was SELECTED (see idpFetchGeneration);
// nil captures it immediately before the metadata fetch.
func newSAMLProviderAt(p *IdPProfile, gen *idpmeta.Generation) (*SAMLProvider, error) {
	cfg := p.SAML
	if cfg.MetadataURL == "" && cfg.MetadataXML == "" {
		return nil, fmt.Errorf("saml[%s]: metadata_url or metadata_xml required", p.ID)
	}
	if err := validateSAMLNameIDFormat(cfg.NameIDFormat); err != nil {
		return nil, fmt.Errorf("saml[%s] name_id_format: %w", p.ID, err)
	}

	idpMeta, cachedAt, validUntil, err := fetchSAMLMetadata(p.ID, cfg, gen)
	if err != nil {
		return nil, fmt.Errorf("saml[%s] metadata: %w", p.ID, err)
	}

	spKey, spCert, err := ensureSPKeyPair()
	if err != nil {
		return nil, fmt.Errorf("saml[%s] sp key: %w", p.ID, err)
	}

	rootURL, err := url.Parse(proxyBaseURL(nil)) // nil: called at startup, no request context
	if err != nil {
		return nil, fmt.Errorf("saml[%s] base url: %w", p.ID, err)
	}

	middleware, err := samlsp.New(samlsp.Options{
		URL:               *rootURL,
		Key:               spKey,
		Certificate:       spCert,
		IDPMetadata:       idpMeta,
		AllowIDPInitiated: false, // SP-initiated only for security
	})
	if err != nil {
		return nil, fmt.Errorf("saml[%s] sp init: %w", p.ID, err)
	}
	configureSAMLServiceProviderURLs(&middleware.ServiceProvider, rootURL)
	middleware.ServiceProvider.AuthnNameIDFormat = saml.NameIDFormat(requestedSAMLNameIDFormat(cfg))

	return &SAMLProvider{
		profile:    p,
		cfg:        cfg,
		sp:         &middleware.ServiceProvider,
		middleware: middleware,
		cachedAt:   cachedAt,
		validUntil: validUntil,
	}, nil
}

func configureSAMLServiceProviderURLs(sp *saml.ServiceProvider, rootURL *url.URL) {
	if sp == nil || rootURL == nil {
		return
	}
	sp.EntityID = rootURL.String()
	acsURL := *rootURL
	acsURL.Path = strings.TrimRight(acsURL.Path, "/") + "/auth/saml/callback"
	acsURL.RawPath = ""
	acsURL.RawQuery = ""
	acsURL.Fragment = ""
	sp.AcsURL = acsURL
}

func (p *SAMLProvider) Name() string { return "saml:" + p.profile.ID }

// DisplayName returns the admin-configured label shown to end users (e.g. on
// the IdP selection screen), falling back to the machine key if unset.
func (p *SAMLProvider) DisplayName() string {
	if p.profile.Name != "" {
		return p.profile.Name
	}
	return p.Name()
}

// Verify always returns false — SAML is a browser-only protocol.
// Non-browser clients must use OIDC or LDAP.
func (p *SAMLProvider) Verify(_, _ string) bool { return false }

// ResolveIdentity is not applicable for SAML (browser-only flow).
func (p *SAMLProvider) ResolveIdentity(_, _ string) (*Identity, bool) { return nil, false }

// CaptiveLoginURL generates a SAML AuthnRequest and returns the redirect URL.
// relayURL is stored server-side; RelayState carries an opaque request handle.
func (p *SAMLProvider) CaptiveLoginURL(relayURL string, r *http.Request) string {
	authReq, err := p.sp.MakeAuthenticationRequest(
		p.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding),
		saml.HTTPRedirectBinding,
		saml.HTTPPostBinding,
	)
	if err != nil {
		logger.Printf("SAML[%s] AuthnRequest error: %v", p.profile.ID, err)
		return ""
	}
	state := mustRandHex(16)
	// Attributed to the requesting client so a flood from one source can only
	// evict its own in-flight state, never another user's mid-login entry.
	globalSAMLStateStore.Set(state, authStateClientKey(r), &samlStateEntry{
		requestID:  authReq.ID,
		relayURL:   authstate.BoundRelay(relayURL),
		providerID: p.profile.ID,
	})
	redirectURL, err := authReq.Redirect(state, p.sp)
	if err != nil {
		globalSAMLStateStore.Pop(state)
		logger.Printf("SAML[%s] redirect build error: %v", p.profile.ID, err)
		return ""
	}
	return redirectURL.String()
}

// ExchangeAssertion validates the SAMLResponse POST, extracts attributes,
// and returns the Identity + relay URL (original destination).
func (p *SAMLProvider) ExchangeAssertion(r *http.Request) (*Identity, string, error) {
	if err := r.ParseForm(); err != nil {
		return nil, "", fmt.Errorf("saml callback: form parse: %w", err)
	}
	state := r.FormValue("RelayState")
	entry, ok := globalSAMLStateStore.Peek(state)
	if !ok {
		return nil, "", fmt.Errorf("saml callback: invalid or expired state")
	}
	if entry.providerID != p.profile.ID {
		return nil, "", fmt.Errorf("saml callback: state belongs to different provider")
	}
	// authSAMLCallback tries each SAML provider; consume only after the
	// state proves this provider owns the original AuthnRequest.
	entry, ok = globalSAMLStateStore.Pop(state)
	if !ok {
		return nil, "", fmt.Errorf("saml callback: invalid or expired state")
	}

	assertion, err := p.sp.ParseResponse(r, []string{entry.requestID})
	if err != nil {
		return nil, "", fmt.Errorf("saml response validation: %w", samlValidationError(err))
	}
	id := extractSAMLIdentity(assertion, p.cfg, p.profile.ID)
	if err := requireStableSAMLIdentity(id); err != nil {
		return nil, "", err
	}
	return id, entry.relayURL, nil
}

func samlValidationError(err error) error {
	var invalid *saml.InvalidResponseError
	if errors.As(err, &invalid) && invalid.PrivateErr != nil {
		return fmt.Errorf("%s: %w", invalid.PrivateErr, err)
	}
	return err
}

type samlStateEntry struct {
	requestID  string
	relayURL   string
	providerID string
}

// samlStateStore is the bounded, fair-share store for in-flight SAML
// AuthnRequests, keyed by the opaque RelayState handle.
//
// Like the OIDC PKCE store it is populated by UNAUTHENTICATED requests (the
// captive-portal path resolves a login URL before the client has any
// identity), so its eviction policy is a security control: an anonymous flood
// must not be able to destroy other users' in-flight login state. See
// internal/authstate.
type samlStateStore = authstate.Store[*samlStateEntry]

const samlStateTTL = 10 * time.Minute
const samlStateStoreMax = 1000

var globalSAMLStateStore = newSAMLStateStore()

func newSAMLStateStore() *samlStateStore {
	return authstate.New[*samlStateEntry](samlStateTTL, samlStateStoreMax)
}

// ---------------------------------------------------------------------------
// SAML metadata fetch + parse
// ---------------------------------------------------------------------------

// fetchSAMLMetadata resolves the IdP EntityDescriptor for a profile.
//
// CHAOS-87: the remote branch goes through acquireIdPDocument, so a metadata
// endpoint that is momentarily unreachable degrades to the last successfully
// fetched document (bounded by idpmeta.StaleMaxAge) instead of destroying the
// provider. The bytes it returns are parsed by the SAME samlsp.ParseMetadata
// call as network bytes — the cache is a source of bytes, never a source of
// trust.
//
// The third result is the metadata's own validUntil (zero when it declares
// none); see samlMetadataValidUntil.
//
// captured is the cache retirement epoch the caller took when it selected the
// profile; nil captures it immediately before the fetch. See
// idpFetchGeneration.
func fetchSAMLMetadata(profileID string, cfg *SAMLProfileConfig, captured *idpmeta.Generation) (ed *saml.EntityDescriptor, cachedAt, validUntil time.Time, err error) {
	var xmlData []byte

	if cfg.MetadataURL != "" {
		// Reject a malformed or wrong-scheme URL HERE, before the fetch, so
		// that a CONFIGURATION error can never be mistaken for an
		// AVAILABILITY error and answered from the last-known-good cache.
		// Only the parse verdict is used; the parsed value is deliberately
		// discarded and the raw configured string is what reaches the
		// fetcher, which parses and guards it once in the same function that
		// issues the request.
		if err := validateSAMLMetadataURL(cfg.MetadataURL); err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		// The retirement epoch is taken BEFORE the fetch — or earlier, when the
		// profile was selected for recovery — so a deletion committed in
		// between can refuse this fetch's cache write (IDP-18).
		gen := idpFetchGeneration(profileID, captured)
		fetched, fetchErr := fetchSAMLMetadataOverNetwork(idpRemoteURL(cfg.MetadataURL))
		doc, docCachedAt, err := resolveIdPDocument(profileID, idpmeta.KindSAMLMetadata, cfg.MetadataURL, gen, fetched, fetchErr,
			validateSAMLMetadataDocument, samlMetadataValidUntil)
		if err != nil {
			return nil, time.Time{}, time.Time{}, err
		}
		xmlData = doc
		cachedAt = docCachedAt
	} else {
		// Inline metadata needs no network, so a remote-fetch episode this
		// profile may still carry no longer applies — but it is NOT cleared
		// here. Compiling is not committing: an invalid inline document fails
		// the parse below, and even a good one can still fail to persist, and
		// in both cases Upsert/ReplaceAll keep the OLD remote profile
		// authoritative. Clearing at compile time therefore erased a genuine
		// outage episode on a REJECTED edit and suppressed its alert (Codex
		// review round 5). The clear now runs at the publication sites, after
		// persistence lands, under the same rule the disabled case already
		// used: a profile with no remote source left can never have its
		// episode cleared by evidence again.
		xmlData = []byte(cfg.MetadataXML)
	}

	ed, err = samlsp.ParseMetadata(xmlData)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	return ed, cachedAt, samlValidUntilOf(xmlData, ed), nil
}

// samlMetadataValidUntil reports a metadata document's own expiry: the earlier
// of the selected EntityDescriptor's validUntil and an enclosing
// EntitiesDescriptor's. Zero means the document declares none (or does not
// parse, which the validator refuses separately). It is resolveIdPDocument's
// expiry hook: a CACHED document past this instant is never served, whatever
// its age against idpmeta.StaleMaxAge.
func samlMetadataValidUntil(doc []byte) time.Time {
	ed, err := samlsp.ParseMetadata(doc)
	if err != nil {
		return time.Time{}
	}
	return samlValidUntilOf(doc, ed)
}

// samlValidUntilOf is samlMetadataValidUntil for an already-parsed descriptor.
// samlsp.ParseMetadata returns the first IdP EntityDescriptor of an aggregate
// and drops the wrapper, so the wrapper's validUntil (which bounds every entity
// it contains) is read separately here.
func samlValidUntilOf(doc []byte, ed *saml.EntityDescriptor) time.Time {
	var vu time.Time
	if ed != nil {
		vu = ed.ValidUntil
	}
	var outer saml.EntitiesDescriptor
	if err := xml.Unmarshal(doc, &outer); err == nil && outer.ValidUntil != nil && !outer.ValidUntil.IsZero() {
		if vu.IsZero() || outer.ValidUntil.Before(vu) {
			vu = *outer.ValidUntil
		}
	}
	return vu
}

// validateSAMLMetadataDocument is the document gate resolveIdPDocument applies
// before persisting a fetched document as last-known-good: the SAME parser the
// compile runs on the result, so only a document the compile would accept can
// ever replace the cached copy.
func validateSAMLMetadataDocument(doc []byte) error {
	_, err := samlsp.ParseMetadata(doc)
	return err
}

// samlMetadataFetchBudget bounds ONE metadata acquisition end to end — the
// pre-flight host check AND the HTTP request share it, so the guard can never
// outlive the operation it guards.
const samlMetadataFetchBudget = 15 * time.Second

// validateSAMLMetadataURL reports whether a configured metadata URL is
// well-formed and carries a scheme this appliance will fetch. It returns no
// parsed value on purpose: nothing derived from it may reach an outbound
// request, so the raw configured string stays the single thing the fetcher
// parses (see fetchSAMLMetadataOverNetwork).
func validateSAMLMetadataURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("metadata URL parse: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("metadata URL must use http or https scheme")
	}
	return nil
}

// fetchSAMLMetadataOverNetwork performs exactly the request the pre-CHAOS-87
// code performed: same 15 s budget, same SSRF-safe dialer, same 1 MiB read
// limit, same HTTP-status rule. It is split out only so acquireIdPDocument can
// own the cache/fallback decision around it.
//
// THE SCHEME CHECK IS REPEATED HERE ON PURPOSE, and must not be "cleaned up"
// as redundant with the caller's. The repo convention (CLAUDE.md, SSRF guards)
// is that the guard is inlined in the same function as the outbound request so
// CodeQL can verify it — relying on a check in a calling function is exactly
// what the convention forbids. Splitting this helper out of
// fetchSAMLMetadata without carrying the guard raised a critical
// go/request-forgery alert on the first CI run of CHAOS-87.
// samlMetadataURLShape is the go/request-forgery barrier for
// fetchSAMLMetadataOverNetwork: CodeQL recognises Regexp.MatchString on the
// tainted value as a sanitiser (the same barrier internal/otlp and
// internal/alerts use for their operator-configured endpoints), whereas
// whether it models the isPrivateHostContext wrapper is not established — the
// PR's CodeQL run flagged this request with that wrapper in place. It admits
// only what the scheme check below admits anyway (case-insensitive http/https,
// followed by an authority), so it narrows nothing a valid metadata URL uses.
var samlMetadataURLShape = regexp.MustCompile(`(?i)^https?://[^/]`)

func fetchSAMLMetadataOverNetwork(src idpRemoteURL) ([]byte, error) {
	raw := string(src)
	if !samlMetadataURLShape.MatchString(raw) {
		return nil, fmt.Errorf("metadata URL must be an absolute http or https URL")
	}
	metaURL, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("metadata URL parse: %w", err)
	}
	if metaURL.Scheme != "http" && metaURL.Scheme != "https" {
		return nil, fmt.Errorf("metadata URL must use http or https scheme")
	}
	// The PRE-FLIGHT half of the guard, inline per the repo's SSRF convention
	// (url.Parse + scheme check + a private-host check in the same function as
	// the request). The check is spelled isPrivateHostContext rather than
	// isPrivateHost; the static-analysis barrier is the samlMetadataURLShape
	// regexp at the top of this function, NOT this call. The bounded form is
	// mandatory (below) and an unbounded one would be traded for a
	// static-analysis result, which is the wrong direction.
	//
	// It is not new enforcement either: ssrfSafeDialContext below already
	// refuses a private destination at connect time, so the set of URLs this
	// function will fetch is unchanged — a private metadata host failed before
	// and fails now, just earlier and with an error that names the reason. The
	// two layers are complementary rather than redundant: this one refuses a
	// host that resolves private NOW, the dialer catches one that resolves
	// public here and private at connect time (DNS rebinding), which is the
	// authoritative half.
	//
	// BOUNDED by the same 15 s budget as the request below, from ONE context.
	// isPrivateHost resolves under context.Background(), so on a wedged
	// resolver the first shape of this pre-flight blocked for the OS budget
	// BEFORE the request context existed — an unbounded step introduced into a
	// bounded operation by the guard itself, the CHAOS-60/64 shape this sweep
	// cites, reintroduced inside a fix for something else. A bounded operation
	// is only as bounded as its first step. Do not un-bound this for CodeQL.
	ctx, cancel := context.WithTimeout(context.Background(), samlMetadataFetchBudget)
	defer cancel()
	if err := isPrivateHostContext(ctx, metaURL.Host); err != nil {
		// A resolution failure is an outage (stale-eligible); a definite
		// private verdict is a policy refusal and is not (idpFetchUnavailable).
		return nil, idpFetchUnavailable(fmt.Errorf("metadata URL host refused: %w", err))
	}

	// Use an SSRF-safe transport that rejects private/internal IPs at
	// the dial level — even if DNS changes between validation and
	// connection, the transport blocks the request.
	//
	// DisableKeepAlives: the transport is built for ONE request and dropped on
	// return, so a kept-alive connection can never be reused and nothing holds
	// the transport to close it. A zero-value Transport has no idle timeout, so
	// without this every successful fetch parked a connection, its descriptor
	// and two transport goroutines until the IdP hung up
	// (TestIdPDocumentFetch_ReleasesItsConnection).
	client := &http.Client{
		Timeout: samlMetadataFetchBudget,
		Transport: &http.Transport{
			DialContext:       ssrfSafeDialContext,
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("metadata request: %w", err)
	}
	// Every failure below is CLASSIFIED for resolveIdPDocument's
	// stale-if-error rule: transport and 5xx may be answered from the
	// last-known-good cache, a 4xx/other status may not.
	resp, err := client.Do(req)
	if err != nil {
		return nil, idpFetchUnavailable(fmt.Errorf("fetch: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, idpFetchStatusError(resp.StatusCode, fmt.Errorf("HTTP %d fetching metadata", resp.StatusCode))
	}
	xmlData, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, idpFetchUnavailable(fmt.Errorf("read: %w", err))
	}
	return xmlData, nil
}

// ---------------------------------------------------------------------------
// Identity extraction from SAML assertion
// ---------------------------------------------------------------------------

func extractSAMLIdentity(a *saml.Assertion, cfg *SAMLProfileConfig, providerID string) *Identity {
	if a == nil {
		return &Identity{Provider: providerID}
	}

	id := &Identity{Provider: providerID}

	if a.Subject != nil && a.Subject.NameID != nil {
		nameID := a.Subject.NameID
		if isStableSAMLNameIDFormat(nameID.Format) {
			id.Sub = nameID.Value
			if strings.Contains(id.Sub, "@") {
				id.Email = id.Sub
			}
		}
	}

	var groupsAttr, emailAttr, nameAttr string
	if cfg != nil {
		groupsAttr = cfg.GroupsAttribute
		emailAttr = cfg.EmailAttribute
		nameAttr = cfg.NameAttribute
	}
	if groupsAttr == "" {
		groupsAttr = "groups"
	}
	if emailAttr == "" {
		emailAttr = "email"
	}
	if nameAttr == "" {
		nameAttr = "displayName"
	}

	for _, stmt := range a.AttributeStatements {
		for _, attr := range stmt.Attributes {
			vals := samlAttrValues(attr)
			switch {
			case samlAttrMatches(attr, emailAttr,
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
				"urn:oid:0.9.2342.19200300.100.1.3"):
				if id.Email == "" && len(vals) > 0 {
					id.Email = vals[0]
				}
			case samlAttrMatches(attr, nameAttr, "cn", "displayName",
				"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"):
				if id.Name == "" && len(vals) > 0 {
					id.Name = vals[0]
				}
			case samlAttrMatches(attr, groupsAttr, "memberOf", "Role",
				"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
				"http://schemas.xmlsoap.org/claims/Group",
				"eduPersonAffiliation",
				"urn:oid:1.3.6.1.4.1.5923.1.1.1.1"):
				id.Groups = append(id.Groups, vals...)
			}
		}
	}
	if id.Sub == "" && id.Email != "" {
		id.Sub = id.Email
	}
	return id
}

func samlAttrMatches(attr saml.Attribute, names ...string) bool {
	for _, name := range names {
		switch name {
		case "":
			continue
		case attr.Name, attr.FriendlyName:
			return true
		}
	}
	return false
}

func requestedSAMLNameIDFormat(cfg *SAMLProfileConfig) string {
	if cfg != nil && cfg.NameIDFormat != "" {
		return cfg.NameIDFormat
	}
	return string(saml.EmailAddressNameIDFormat)
}

func isStableSAMLNameIDFormat(format string) bool {
	switch saml.NameIDFormat(format) {
	case saml.EmailAddressNameIDFormat, saml.PersistentNameIDFormat:
		return true
	default:
		return false
	}
}

func validateSAMLNameIDFormat(format string) error {
	if format == "" || isStableSAMLNameIDFormat(format) {
		return nil
	}
	return fmt.Errorf("must be stable (emailAddress or persistent), got %q", format)
}

func requireStableSAMLIdentity(id *Identity) error {
	if id == nil || id.Sub == "" {
		return fmt.Errorf("saml response validation: missing stable identity")
	}
	return nil
}

func samlAttrValues(attr saml.Attribute) []string {
	out := make([]string, 0, len(attr.Values))
	for _, v := range attr.Values {
		if v.Value != "" {
			out = append(out, v.Value)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// SP RSA key pair (ephemeral, generated once per process)
// ---------------------------------------------------------------------------

var (
	spKeyOnce   sync.Once
	spKeyCache  *rsa.PrivateKey
	spCertCache *x509.Certificate
	spKeyErr    error
)

// ensureSPKeyPair returns the SP's RSA private key and self-signed certificate.
// The pair is generated once at first call and reused for the process lifetime.
func ensureSPKeyPair() (*rsa.PrivateKey, *x509.Certificate, error) {
	spKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			spKeyErr = fmt.Errorf("rsa keygen: %w", err)
			return
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "Culvert SAML SP"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			spKeyErr = fmt.Errorf("cert create: %w", err)
			return
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			spKeyErr = fmt.Errorf("cert parse: %w", err)
			return
		}
		spKeyCache = key
		spCertCache = cert
	})
	return spKeyCache, spCertCache, spKeyErr
}

// Compile-time interface checks.
var _ IdentityProvider = (*SAMLProvider)(nil)
var _ IdentityProvider = (*OIDCFlowProvider)(nil)
