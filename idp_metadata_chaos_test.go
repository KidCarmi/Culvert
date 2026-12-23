package main

// idp_metadata_chaos_test.go — CHAOS-87 gates.
//
// Every DEFECT gate here was verified FAILING against the pre-fix tree before
// the fix was written (the reproduction is recorded in the PR and in
// roadmap/CHAOS-ENGINEERING-REVIEW.md §49). The CONTROLS matter as much: the
// cheapest way to pass every defect gate is to always prefer the cached
// document, which would silently stop this appliance from ever noticing an
// IdP-side signing-key rotation — strictly worse than the defect being fixed.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/idpmeta"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// ── fixtures ────────────────────────────────────────────────────────────────

// chaos87IdP is a real SAML IdP metadata endpoint that can be taken down on
// demand and counts every request it receives.
type chaos87IdP struct {
	srv  *httptest.Server
	down atomic.Bool
	hits atomic.Int64
	doc  atomic.Value // string
	// hold, when set, makes every request BLOCK until the channel is closed.
	// It is what lets a gate schedule the ReplaceAll compile window: that
	// compile runs OUTSIDE r.mu and reaches the network, so an admin Upsert can
	// land in the middle of it (round 16). An atomic.Value because the handler
	// goroutine reads it while the gate installs it.
	hold atomic.Value // chan struct{}
	// held counts the requests blocked on the CURRENT hold (holdRequests
	// zeroes it). A waiter reads it instead of a hits baseline: a baseline
	// read after the fetching goroutine started misses a fetch that was
	// already on the wire, and then waits for a second one the hold never
	// lets through.
	held atomic.Int64
	// status, when non-zero, makes the handler answer that HTTP status instead
	// of the document. `down` already covers the 5xx/outage case (it answers
	// 503, which IS stale-eligible); this is for the DEFINITIVE answers — 404
	// withdrawn, 410 gone, 401/403 refused — which the owner-decision round
	// deliberately excluded from the cache fallback.
	status atomic.Int64
}

// chaos87NoHold is the typed nil stored to clear a hold. atomic.Value panics on
// a type change, so the cleared value must carry the same concrete type as the
// channel it replaces — a plain nil literal would not.
var chaos87NoHold chan struct{}

// liveRemoteSource reads which source is CURRENTLY published for a profile,
// the same way the production cleanup does rather than re-deriving it. It lives
// in the test file because nothing in production needs it, and putting a
// test-only accessor in auth_idp.go is how production code accretes surface
// that only gates use.
func (r *IdPRegistry) liveRemoteSource(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.liveRemoteSourceLocked(id)
}

// holdRequests makes this server block every response until the returned
// release func is called. Safe to call before any request has been served.
func (m *chaos87IdP) holdRequests() (release func()) {
	ch := make(chan struct{})
	m.held.Store(0)
	m.hold.Store(ch)
	var once sync.Once
	return func() {
		once.Do(func() {
			m.hold.Store(chaos87NoHold)
			close(ch)
		})
	}
}

func newChaos87IdP(t *testing.T) *chaos87IdP {
	t.Helper()
	m := &chaos87IdP{}
	m.doc.Store(chaos87MetadataXML(t, "cert-A"))
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		m.hits.Add(1)
		if h, ok := m.hold.Load().(chan struct{}); ok && h != nil {
			m.held.Add(1)
			<-h
		}
		if m.down.Load() {
			http.Error(w, "maintenance", http.StatusServiceUnavailable)
			return
		}
		if code := m.status.Load(); code != 0 {
			http.Error(w, http.StatusText(int(code)), int(code))
			return
		}
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write([]byte(m.doc.Load().(string)))
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *chaos87IdP) URL() string { return m.srv.URL + "/metadata" }

// rotateSigningKey replaces the published signing certificate, the way an IdP
// does on an automatic key rollover.
func (m *chaos87IdP) rotateSigningKey(t *testing.T) { m.doc.Store(chaos87MetadataXML(t, "cert-B")) }

func chaos87MetadataXML(t *testing.T, cn string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example/%s">
 <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <KeyDescriptor use="signing">
   <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo>
  </KeyDescriptor>
  <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example/sso"/>
 </IDPSSODescriptor>
</EntityDescriptor>`, cn, base64.StdEncoding.EncodeToString(der))
}

// chaos87Env isolates every process-global this sweep touches: the document
// store singleton, the metadata health record, the SSRF posture, the dialer
// AND the global IdP registry.
//
// The registry is the one that bites, and it is not hypothetical — it was
// caught by the full suite after these gates passed on their own. Tests that
// drive syncSnapshotIdPProfiles go through the GLOBAL idpRegistry, so a gate
// that compiles a SAML provider and does not restore it leaves that provider
// live for the rest of the package. `resolveRequestAuth` then reads
// `ssoCapable = idpRegistry.HasEnabledInteractiveProvider()` as true, flips
// `authRequired` on, and every later test that proxies a request without
// credentials gets 407 instead of 200 — which surfaced as twenty unrelated
// MITM/H2 failures in a package that had passed. That is the PR3d
// fence-pollution class, and under -shuffle it is order-dependent, so it must
// be isolated here rather than per test.
// chaos87Source derives a stable remote source for a profile id. Episodes are
// keyed by (profile, SOURCE) since round 6, so repeated calls for one profile
// must name the SAME source or they are two episodes rather than one run.
func chaos87Source(profileID string) string { return "https://" + profileID + ".invalid/document" }

// chaos87Ref lifts a bare source into the (KIND, source) identity episodes have
// been keyed by since Codex round 19.
//
// The kind is INFERRED from the source, which is sound for these fixtures and
// not a guess: an OIDC source is only ever produced by oidcWellKnownURL, so it
// always carries that suffix, while a SAML metadata_url in this suite never
// does. Hard-coding SAML here instead was wrong and the suite caught it — three
// episode-ownership gates build OIDC profiles, so a SAML-stamped key seeded an
// episode production never touched and they failed with two episodes where they
// expect one.
//
// A gate that needs a specific kind — notably the collision gate, whose whole
// point is a SAML source that DOES carry the OIDC suffix — constructs its
// idpDocRef literally and does not come through here.
func chaos87Ref(source string) idpDocRef {
	if strings.HasSuffix(source, "/.well-known/openid-configuration") {
		return idpDocRef{Kind: idpmeta.KindOIDCDiscovery, Source: source}
	}
	return idpDocRef{Kind: idpmeta.KindSAMLMetadata, Source: source}
}

func chaos87Env(t *testing.T) *idpmeta.Store {
	t.Helper()
	prevRegistry := idpRegistry
	idpRegistry = &IdPRegistry{live: make(map[string]IdentityProvider)}
	t.Cleanup(func() { idpRegistry = prevRegistry })

	// A recovery that publishes a provider is a proxy-auth activation: it
	// establishes the posture. Own the ratchet, so that whether this test's
	// activation is the establishing one does not depend on what an earlier
	// test left behind, and so it does not leak an established posture into
	// later tests (idp_recovery.go's post-recovery republish ran only when no
	// earlier test had established the global posture).
	ownProxyAuthPostureForTest(t)

	store := idpmeta.New(t.TempDir())
	t.Cleanup(swapIdPMetadataStore(store))
	resetIdPMetadataHealthForTest()
	t.Cleanup(resetIdPMetadataHealthForTest)
	t.Cleanup(ssrf.AllowLoopbackForTest())
	ssrf.CacheReset()
	t.Cleanup(ssrf.CacheReset)
	orig := ssrfSafeDialContext
	ssrfSafeDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { ssrfSafeDialContext = orig })
	return store
}

func chaos87Profile(id, metadataURL string) *IdPProfile {
	return &IdPProfile{
		ID: id, Name: id, Type: IdPTypeSAML, Enabled: true,
		SAML: &SAMLProfileConfig{MetadataURL: metadataURL},
	}
}

// chaos87DeadTLSEndpoint is an https URL on loopback whose connections are
// accepted and immediately closed — a metadata endpoint that is reachable but
// not answering — counting every connection.
func chaos87DeadTLSEndpoint(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hits := &atomic.Int64{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	return "https://" + ln.Addr().String() + "/metadata", hits
}

// ── DEFECT GATES ────────────────────────────────────────────────────────────

// D1 (defect): a provider that compiled successfully cannot be compiled again
// once its metadata endpoint stops answering. Pre-fix there was no
// last-known-good at all, so the second compile failed outright.
func TestChaos87_CompileSurvivesAnIdPOutageFromLastKnownGood(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy compile: %v", err)
	}
	idp.down.Store(true)

	prov, err := NewSAMLProvider(chaos87Profile("corp", idp.URL()))
	if err != nil {
		t.Fatalf("compile must survive the outage from the cached document: %v", err)
	}
	if prov == nil || prov.sp == nil || prov.sp.IDPMetadata == nil {
		t.Fatal("the degraded provider must carry real IdP metadata")
	}
	if snap := idpMetadataState(); snap.StaleServed != 1 {
		t.Fatalf("StaleServed = %d, want exactly 1 — the degradation must be counted, not silent", snap.StaleServed)
	}
}

// D1b (defect): the cache must survive a PROCESS RESTART — a boot during an
// IdP outage is the case that turned a transient blip into a permanent dark
// provider, and an in-memory cache would not have helped it at all.
func TestChaos87_CachedDocumentSurvivesRestart(t *testing.T) {
	store := chaos87Env(t)
	idp := newChaos87IdP(t)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy compile: %v", err)
	}
	idp.down.Store(true)

	// A brand-new Store over the same directory is what the next boot builds.
	restore := swapIdPMetadataStore(idpmeta.New(storeDirOf(t, store)))
	t.Cleanup(restore)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("a boot during an IdP outage must compile from the persisted document: %v", err)
	}
}

// D3 (defect): one unreachable IdP rejected the ENTIRE profile set, including
// a profile whose metadata is pasted inline and needs no network at all.
// With a cached document the healthy set now applies.
func TestChaos87_OneRecoverableIdPNoLongerRejectsTheWholeSet(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	if err := reg.ReplaceAll([]*IdPProfile{
		{ID: "inline-idp", Name: "inline-idp", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "inline")}},
		chaos87Profile("remote-idp", idp.URL()),
	}); err != nil {
		t.Fatalf("healthy ReplaceAll: %v", err)
	}
	idp.down.Store(true)

	if err := reg.ReplaceAll([]*IdPProfile{
		{ID: "inline-idp", Name: "inline-idp", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "inline")}},
		chaos87Profile("remote-idp", idp.URL()),
	}); err != nil {
		t.Fatalf("an IdP outage must not reject the profile set once a document is cached: %v", err)
	}
	if n := len(reg.EnabledInteractiveProviders()); n != 2 {
		t.Fatalf("%d live providers, want 2", n)
	}
}

// D4 (defect, the sharpest): a failed IdP metadata fetch ABORTED the config
// snapshot apply, so an IdP maintenance window stopped POLICY, blocklist and
// threat-feed distribution to every data plane in the fleet — a failure in the
// identity plane taking out the config plane.
func TestChaos87_IdPOutageNoLongerAbortsTheConfigSnapshot(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	snap := ConfigSnapshot{Version: 42, IdPProfiles: []*IdPProfile{chaos87Profile("corp", idp.URL())}}

	if err := syncSnapshotIdPProfiles(snap); err != nil {
		t.Fatalf("healthy sync: %v", err)
	}
	idp.down.Store(true)

	snap.Version = 43
	if err := syncSnapshotIdPProfiles(snap); err != nil {
		t.Fatalf("an unreachable IdP must not veto the operator's config push: %v", err)
	}
}

// D6 (defect): amplification. Because the version never advanced, every DP
// retried the whole apply — fetch included — every 30 s, indefinitely.
// Measured 1:1 pre-fix. With a cached document the compile succeeds, so a
// failed fetch costs ONE connection per apply instead of blocking the version
// and repeating forever.
func TestChaos87_OutageDoesNotBlockTheVersionAndSoDoesNotAmplify(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	if err := syncSnapshotIdPProfiles(ConfigSnapshot{Version: 1, IdPProfiles: []*IdPProfile{chaos87Profile("corp", idp.URL())}}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	idp.down.Store(true)

	// The DP applies the new version once and MOVES ON — the pre-fix tree
	// could not advance past it, which is what made the retry unbounded.
	for v := 2; v <= 4; v++ {
		if err := syncSnapshotIdPProfiles(ConfigSnapshot{Version: int64(v), IdPProfiles: []*IdPProfile{chaos87Profile("corp", idp.URL())}}); err != nil {
			t.Fatalf("apply v%d during outage: %v", v, err)
		}
	}
}

// D2/D5 (defect): a boot-time compile failure was PERMANENT. Nothing in the
// process retried, so an IdP that came back thirty seconds later stayed dark
// until a restart or an admin re-save. The recovery loop closes it, and
// recovery is declared on OBSERVED evidence — a provider that actually
// compiled — never on elapsed time.
func TestChaos87_DarkProviderRecoversWithoutARestart(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	idp.down.Store(true)

	dir := t.TempDir()
	path := filepath.Join(dir, "idp_profiles.json")
	seed := `[{"id":"corp","name":"corp","type":"saml","enabled":true,"saml":{"metadataUrl":"` + idp.URL() + `"}}]`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	if err := reg.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if reg.HasEnabledInteractiveProvider() {
		t.Fatal("precondition: the provider must start dark")
	}
	if enabled, live := reg.enabledInteractiveCounts(); enabled != 1 || live != 0 {
		t.Fatalf("enabled=%d live=%d, want 1/0 — the divergence must be observable", enabled, live)
	}

	// Drive the loop's recovery step directly rather than sleeping out a
	// backoff: the gate is about the RECOVERY, not about the cadence (which
	// has its own gate below).
	idp.down.Store(false)
	for _, dc := range reg.darkEnabledProfiles() {
		prov, err := compileIdPProfile(dc.candidate)
		if err != nil {
			t.Fatalf("recompile after the IdP recovered: %v", err)
		}
		if !reg.publishRecompiled(dc.candidate.ID, dc.generation, dc.candidate, prov) {
			t.Fatal("publishRecompiled refused a legitimately recovered provider")
		}
	}
	if !reg.HasEnabledInteractiveProvider() {
		t.Fatal("the provider must be live after recovery, with no restart")
	}
	if enabled, live := reg.enabledInteractiveCounts(); enabled != live {
		t.Fatalf("enabled=%d live=%d, want them equal after recovery", enabled, live)
	}
}

// The recovery loop must return immediately on a healthy appliance — it must
// not be a goroutine that lives for the process lifetime doing nothing.
func TestChaos87_RecoveryLoopExitsWhenNothingIsDark(t *testing.T) {
	chaos87Env(t)
	done := make(chan struct{})
	go func() { defer close(done); runIdPRecoveryLoop(context.Background()) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop must return at once when every enabled profile is live")
	}
}

// The loop's wait must be INTERRUPTIBLE, so shutdown never sits out a backoff.
func TestChaos87_RecoveryLoopStopsPromptlyOnShutdown(t *testing.T) {
	chaos87Env(t)
	deadURL, _ := chaos87DeadTLSEndpoint(t)
	prev := idpRegistry
	idpRegistry = &IdPRegistry{
		live:     map[string]IdentityProvider{},
		profiles: []*IdPProfile{chaos87Profile("corp", deadURL)},
	}
	t.Cleanup(func() { idpRegistry = prev })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancel must interrupt the backoff, not be waited out")
	}
}

// publishRecompiled must re-check EVERYTHING under the lock. The compile ran
// without it, so the profile may have been deleted, disabled or replaced in
// the meantime — publishing then would resurrect a deleted IdP or overwrite a
// newer provider with one built from older config.
func TestChaos87_RecompiledProviderIsNotPublishedOverANewerDecision(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	p := chaos87Profile("corp", idp.URL())
	prov, err := compileIdPProfile(p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	t.Run("deleted while compiling", func(t *testing.T) {
		reg := &IdPRegistry{live: map[string]IdentityProvider{}}
		if reg.publishRecompiled("corp", p, p, prov) {
			t.Fatal("a profile deleted while we compiled must not be resurrected")
		}
	})
	t.Run("disabled while compiling", func(t *testing.T) {
		disabled := chaos87Profile("corp", idp.URL())
		disabled.Enabled = false
		reg := &IdPRegistry{live: map[string]IdentityProvider{}, profiles: []*IdPProfile{disabled}}
		if reg.publishRecompiled("corp", disabled, disabled, prov) {
			t.Fatal("a profile disabled while we compiled must not go live")
		}
	})
	t.Run("replaced by a newer generation", func(t *testing.T) {
		newer := chaos87Profile("corp", idp.URL())
		reg := &IdPRegistry{live: map[string]IdentityProvider{}, profiles: []*IdPProfile{newer}}
		if reg.publishRecompiled("corp", p, p, prov) {
			t.Fatal("a stale generation must not overwrite a newer profile")
		}
	})
	t.Run("already live", func(t *testing.T) {
		reg := &IdPRegistry{live: map[string]IdentityProvider{"corp": prov}, profiles: []*IdPProfile{p}}
		if reg.publishRecompiled("corp", p, p, prov) {
			t.Fatal("an admin write or snapshot that got there first must win")
		}
	})
}

// ── SECURITY GATES ──────────────────────────────────────────────────────────

// The staleness ceiling is the security half of this change: past it, a
// withdrawn IdP signing key must stop being trusted and the compile must fail
// exactly as it did before CHAOS-87.
func TestChaos87_CompileFailsOncePastTheStalenessCeiling(t *testing.T) {
	store := chaos87Env(t)
	idp := newChaos87IdP(t)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy compile: %v", err)
	}
	idp.down.Store(true)
	store.SetClockForTest(func() time.Time { return time.Now().Add(idpmeta.StaleMaxAge + time.Hour) })

	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err == nil {
		t.Fatal("a cached document past the ceiling must be refused — it would keep trusting a key the IdP may have withdrawn")
	}
	if snap := idpMetadataState(); snap.Unavailable != 1 {
		t.Fatalf("Unavailable = %d, want 1", snap.Unavailable)
	}
}

// Re-pointing a profile at a DIFFERENT IdP must get no cache. Otherwise a
// deliberate migration could be answered by the provider being migrated away
// from, which is a trust decision rather than a caching one.
func TestChaos87_RepointingAProfileGetsNoCachedDocument(t *testing.T) {
	chaos87Env(t)
	oldIdP := newChaos87IdP(t)
	newIdP := newChaos87IdP(t)
	if _, err := NewSAMLProvider(chaos87Profile("corp", oldIdP.URL())); err != nil {
		t.Fatalf("seed: %v", err)
	}
	newIdP.down.Store(true)

	if _, err := NewSAMLProvider(chaos87Profile("corp", newIdP.URL())); err == nil {
		t.Fatal("a re-pointed profile must NOT be served the previous IdP's document")
	}
}

// Cached bytes go through the IDENTICAL parser as network bytes. A cache file
// edited on disk must be refused by the same validation, never trusted because
// "we fetched it once".
func TestChaos87_CachedBytesAreParsedByTheSameValidator(t *testing.T) {
	store := chaos87Env(t)
	idp := newChaos87IdP(t)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("seed: %v", err)
	}
	idp.down.Store(true)

	dir := storeDirOf(t, store)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	tampered := false
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".doc" {
			continue
		}
		// Same byte length so the index's length check cannot be what refuses
		// it — the PARSER must.
		// gosec's taint analysis treats a name from os.ReadDir as attacker
		// controlled, which is why both paths carry a suppression: `dir` is
		// this test's own t.TempDir() and the name was enumerated from that
		// same directory moments earlier, so no external input reaches either
		// path, and tampering with exactly that file is this gate's purpose.
		orig, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G703 -- name enumerated from this test's own t.TempDir()
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		// #nosec G703 -- same path, same reason as the read above
		if err := os.WriteFile(filepath.Join(dir, e.Name()), []byte(strings.Repeat("Z", len(orig))), 0o600); err != nil {
			t.Fatalf("tamper: %v", err)
		}
		tampered = true
	}
	if !tampered {
		t.Fatal("no cached document found to tamper with")
	}
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err == nil {
		t.Fatal("a tampered cached document must be refused by the same parser as network bytes")
	}
}

// ── CONTROLS ────────────────────────────────────────────────────────────────

// CONTROL. The cheapest way to pass every defect gate above is to always serve
// the cached document. That would silently stop this appliance from ever
// picking up an IdP-side signing-key rotation — the standard SAML/OIDC
// operational event — which is strictly worse than the outage being fixed.
// The network must always WIN when it answers.
func TestChaos87Control_FreshDocumentAlwaysBeatsTheCache(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	first, err := NewSAMLProvider(chaos87Profile("corp", idp.URL()))
	if err != nil {
		t.Fatalf("first compile: %v", err)
	}
	before := first.sp.IDPMetadata.EntityID

	idp.rotateSigningKey(t)
	second, err := NewSAMLProvider(chaos87Profile("corp", idp.URL()))
	if err != nil {
		t.Fatalf("second compile: %v", err)
	}
	if got := certCNOf(t, second); got != "cert-B" {
		t.Fatalf("the rotated signing certificate must be picked up, got %q (entityID before=%q)", got, before)
	}
	if snap := idpMetadataState(); snap.StaleServed != 0 {
		t.Fatalf("StaleServed = %d, want 0 — a healthy fetch must never be answered from cache", snap.StaleServed)
	}
}

// CONTROL. A healthy appliance must be observably unchanged: every acquisition
// fresh, nothing degraded, no page.
func TestChaos87Control_HealthyApplianceReportsHealthy(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("compile: %v", err)
	}
	snap := idpMetadataState()
	if snap.FetchFailures != 0 || snap.Degraded || snap.StaleServed != 0 {
		t.Fatalf("healthy appliance reported failures=%d degraded=%v stale=%d", snap.FetchFailures, snap.Degraded, snap.StaleServed)
	}
	if row := checkIdPMetadata(); row.Status != diagOK {
		t.Fatalf("contract row = %s (%s), want ok", row.Status, row.Message)
	}
}

// CONTROL + emission rule. An appliance that never configured a remote IdP
// must emit NOTHING on this plane. A flat `0` from every such appliance is
// indistinguishable from one whose IdP is dead, and the paging rule is `> 0`.
func TestChaos87Control_NodeWithNoRemoteIdPEmitsNothing(t *testing.T) {
	chaos87Env(t)
	prev := idpRegistry
	idpRegistry = &IdPRegistry{live: map[string]IdentityProvider{}}
	t.Cleanup(func() { idpRegistry = prev })

	if snap := idpMetadataState(); snap.Used {
		t.Fatal("an unused plane must report Used=false so /metrics emits nothing")
	}
	row := checkIdPMetadata()
	if row.Status != diagOK || !strings.Contains(row.Message, "No remote IdP") {
		t.Fatalf("row = %s %q, want a no-claim ok row", row.Status, row.Message)
	}
}

// An inline metadata_xml profile involves no network and must not touch this
// plane at all — counting it would make a node with no remote IdP look healthy
// for a reason that says nothing about any IdP.
func TestChaos87_InlineMetadataDoesNotTouchTheMetadataPlane(t *testing.T) {
	chaos87Env(t)
	if _, err := NewSAMLProvider(&IdPProfile{
		ID: "inline", Name: "inline", Type: IdPTypeSAML, Enabled: true,
		SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "inline")},
	}); err != nil {
		t.Fatalf("inline compile: %v", err)
	}
	if snap := idpMetadataState(); snap.Used || snap.RemoteAttempts != 0 {
		t.Fatalf("inline metadata must not register on the remote-document plane (used=%v attempts=%d)", snap.Used, snap.RemoteAttempts)
	}
}

// The contract row must report the enabled-but-dark state — the state that had
// NO surface at all before CHAOS-87 — and must warn, never fail: an IdP outage
// is fleet-wide, so failing readiness would eject every node at once over a
// dependency none of them can fix by restarting.
func TestChaos87_ContractRowReportsDarkProvidersAsWarnNotFail(t *testing.T) {
	chaos87Env(t)
	deadURL, _ := chaos87DeadTLSEndpoint(t)
	prev := idpRegistry
	idpRegistry = &IdPRegistry{
		live:     map[string]IdentityProvider{},
		profiles: []*IdPProfile{chaos87Profile("corp", deadURL)},
	}
	t.Cleanup(func() { idpRegistry = prev })

	row := checkIdPMetadata()
	if row.Status != diagWarn {
		t.Fatalf("row status = %s, want warn (a fail row would eject a serving fleet)", row.Status)
	}
	if !strings.Contains(row.Message, "NO live provider") {
		t.Fatalf("row message must name the dark state, got %q", row.Message)
	}
	if row.OperatorAction == "" {
		t.Fatal("the row must tell the operator what to do")
	}
}

// The alert Detail must be BOUNDED. Store.Dispatch dedups on
// `event + ":" + Detail`, so an unbounded Detail yields one dedup key per
// failure, which the window cannot suppress and which evicts real threat
// alerts from the 500-entry retry queue (the WK-12/RS-5 defect). The raw error
// embeds the configured IdP URL and must never reach it.
func TestChaos87_AlertDetailIsBoundedAndCarriesNoURL(t *testing.T) {
	chaos87Env(t)
	var details []string
	prev := fireIdPMetadataAlert
	fireIdPMetadataAlert = func(d string) { details = append(details, d) }
	t.Cleanup(func() { fireIdPMetadataAlert = prev })

	// A URL, not a credential — but it is exactly the kind of value that must
	// never reach an alert Detail, because Dispatch dedups on it.
	privateURL := "https://idp.internal.example/private-metadata-path"
	idpMetadata.mu.Lock()
	idpMetadataEpisodeLocked(idpEpisodeKey("corp", chaos87Ref(chaos87Source("corp")))).firstFailure = time.Now().Add(-2 * idpMetadataDegradedAfter)
	idpMetadata.mu.Unlock()
	idpMetadataEverUsed.Store(true)
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaUnavailable, fmt.Errorf("fetch %s: connection refused", privateURL))

	if len(details) != 1 {
		t.Fatalf("want exactly one page per degradation episode, got %d", len(details))
	}
	if strings.Contains(details[0], privateURL) || strings.Contains(details[0], "idp.internal.example") {
		t.Fatalf("alert Detail leaked the IdP URL: %q", details[0])
	}

	// Fire-once per episode: a second failure must not page again.
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaUnavailable, fmt.Errorf("again"))
	if len(details) != 1 {
		t.Fatalf("the latch must fire once per episode, got %d pages", len(details))
	}

	// Recovery is on OBSERVED evidence — a document actually fetched — and it
	// re-arms the latch so a second incident pages again.
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaFresh, nil)
	idpMetadata.mu.Lock()
	idpMetadataEpisodeLocked(idpEpisodeKey("corp", chaos87Ref(chaos87Source("corp")))).firstFailure = time.Now().Add(-2 * idpMetadataDegradedAfter)
	idpMetadata.mu.Unlock()
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaUnavailable, fmt.Errorf("second incident"))
	if len(details) != 2 {
		t.Fatalf("a second incident must page again, got %d pages", len(details))
	}
}

// Recovery must never be declared by ELAPSED TIME. A node whose fetch failures
// stop because nothing is compiling any more has not recovered, and reporting
// that as recovery is the mistake ca_health.go and storage_health.go both name.
func TestChaos87_RecoveryRequiresObservedEvidence(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaUnavailable, fmt.Errorf("down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: must be failing")
	}
	time.Sleep(50 * time.Millisecond)
	if !idpMetadataState().Failing {
		t.Fatal("elapsed time alone must NEVER clear a failing state")
	}
	noteIdPMetadataOutcome("corp", chaos87Ref(chaos87Source("corp")), idpMetaFresh, nil)
	if idpMetadataState().Failing {
		t.Fatal("an observed successful fetch must clear it")
	}
}

// The admin "test this issuer" probe must never consult or populate the cache:
// a diagnostic that answers from cache reports a dead IdP as healthy, and a
// cache keyed on a caller-supplied issuer is a seeding surface.
func TestChaos87_AdminDiscoveryProbeIsCacheFree(t *testing.T) {
	store := chaos87Env(t)
	if _, err := probeOIDCDiscovery("https://issuer.invalid.example"); err == nil {
		t.Fatal("probe against an unreachable issuer must fail")
	}
	if store.Len() != 0 {
		t.Fatalf("the admin probe must not populate the cache, %d entries", store.Len())
	}
	if idpMetadataState().Used {
		t.Fatal("the admin probe must not register on the compile-path health plane")
	}
}

// Codex review (P1): a document the IdP served with HTTP 200 but that the
// compile's own parser rejects must NOT replace the last-known-good copy.
// Pre-fix the bytes were persisted BEFORE parsing, so one malformed answer
// overwrote the valid cache and a later outage fell back to the broken bytes —
// the provider could no longer recover from the cache at all.
//
// Owner decision (#1485): an invalid 200 is an ANSWER, not an outage, so it is
// no longer answered from the cache either — the compile fails — but it still
// must not overwrite the valid copy a later genuine outage falls back to.
func TestChaos87_InvalidFetchedDocumentDoesNotReplaceLastKnownGood(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy compile: %v", err)
	}
	idp.doc.Store("<html>edge error page, not SAML metadata</html>")
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err == nil {
		t.Fatal("an invalid 200 answer is not an outage and must NOT be answered from the cache")
	}
	if snap := idpMetadataState(); snap.StaleServed != 0 || !snap.Failing {
		t.Fatalf("an invalid document must be a failed acquisition NOT served from cache: %+v", snap)
	}

	idp.down.Store(true)
	if _, err := NewSAMLProvider(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("after an invalid answer the cache must still hold the VALID document: %v", err)
	}
}

// Codex review (P2): failure episodes are PER PROFILE. With one
// process-global episode, a healthy sibling's successful fetch cleared the
// dead profile's episode, so it never reached the degradation threshold and
// never paged.
func TestChaos87_HealthySiblingDoesNotClearAnotherProfilesEpisode(t *testing.T) {
	chaos87Env(t)
	var details []string
	prev := fireIdPMetadataAlert
	fireIdPMetadataAlert = func(d string) { details = append(details, d) }
	t.Cleanup(func() { fireIdPMetadataAlert = prev })

	noteIdPMetadataOutcome("dead", chaos87Ref(chaos87Source("dead")), idpMetaStale, fmt.Errorf("down"))
	idpMetadata.mu.Lock()
	idpMetadataEpisodeLocked(idpEpisodeKey("dead", chaos87Ref(chaos87Source("dead")))).firstFailure = time.Now().Add(-2 * idpMetadataDegradedAfter)
	idpMetadata.mu.Unlock()

	noteIdPMetadataOutcome("healthy", chaos87Ref(chaos87Source("healthy")), idpMetaFresh, nil)
	if snap := idpMetadataState(); !snap.Failing || !snap.Degraded {
		t.Fatalf("a sibling's success must not clear the dead profile's episode: %+v", snap)
	}
	noteIdPMetadataOutcome("dead", chaos87Ref(chaos87Source("dead")), idpMetaStale, fmt.Errorf("still down"))
	if len(details) != 1 {
		t.Fatalf("the dead profile must page once it crosses the threshold, got %d pages", len(details))
	}
	noteIdPMetadataOutcome("dead", chaos87Ref(chaos87Source("dead")), idpMetaFresh, nil)
	if idpMetadataState().Failing {
		t.Fatal("the profile's OWN success must clear its episode")
	}
}

// ── helpers ─────────────────────────────────────────────────────────────────

func storeDirOf(t *testing.T, s *idpmeta.Store) string {
	t.Helper()
	// The store's directory is not exported; recover it from the singleton the
	// env installed by writing a probe and locating it. Simpler: the env
	// created the store over a TempDir, so ask the store to persist and scan.
	if err := s.Put("__probe__", idpmeta.KindSAMLMetadata, "probe", []byte("x")); err != nil {
		t.Fatalf("probe put: %v", err)
	}
	return s.Dir()
}

func certCNOf(t *testing.T, p *SAMLProvider) string {
	t.Helper()
	md := p.sp.IDPMetadata
	if md == nil || len(md.IDPSSODescriptors) == 0 {
		t.Fatal("no IdP descriptors")
	}
	kds := md.IDPSSODescriptors[0].KeyDescriptors
	for i := range kds {
		for _, c := range kds[i].KeyInfo.X509Data.X509Certificates {
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Data))
			if err != nil {
				continue
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			return cert.Subject.CommonName
		}
	}
	t.Fatal("no certificate in IdP metadata")
	return ""
}

// ── Codex review round (2026-09-25) ─────────────────────────────────────────

// P1. A RESOLUTION failure must route to the cache, not be reported as a
// configuration error before the cache can be consulted. validateExternalURL
// resolves the host, so using it as the OIDC admission gate made "DNS is down"
// return early — leaving the OIDC half of this sweep's headline defect open
// after the SAML half was closed.
func TestChaos87_StructuralValidatorDecidesWithoutAResolver(t *testing.T) {
	// A name that cannot resolve is a RESOLUTION question: structural
	// validation must accept it and leave the verdict to the fetch, which is
	// what lets the cached document answer during a DNS outage.
	unresolvable := "https://idp-that-does-not-resolve.invalid/.well-known/openid-configuration"
	if err := validateExternalURLStructure(unresolvable); err != nil {
		t.Fatalf("an unresolvable HOST is not a configuration error: %v", err)
	}
	// The DNS-backed form is what must refuse it — the two are not
	// interchangeable, which is the whole point of the split.
	if err := validateExternalURL(unresolvable); err == nil {
		t.Fatal("validateExternalURL must still fail closed on an unresolvable host")
	}

	// CONFIGURATION errors still fail fast, from the string alone.
	for _, bad := range []string{
		"",                    // empty
		"not-a-url",           // not absolute
		"ftp://idp.example/x", // wrong scheme
		"https://127.0.0.1/x", // private IP literal
		"https://10.0.0.1/x",  // private IP literal
		"https://[::1]/x",     // private IP literal, v6
	} {
		if err := validateExternalURLStructure(bad); err == nil {
			t.Errorf("structural validation must refuse %q", bad)
		}
	}
	// ...and a public literal is still fine.
	if err := validateExternalURLStructure("https://93.184.216.34/x"); err != nil {
		t.Fatalf("a public IP literal must pass structurally: %v", err)
	}
}

// P2. The pre-flight host check must not outlive the operation it guards.
// isPrivateHost resolves under context.Background(), so on a wedged resolver
// it blocked for the OS budget BEFORE the request context existed.
//
// ROUND 5: this wall is a TABLE over BOTH fetchers. It covered only the SAML
// half, and the OIDC half carried the identical unbounded guard — the third
// finding this sweep has produced from the same SAML/OIDC asymmetry (the
// admission gates and the endpoint validator were the other two). A wall
// scoped to one of two symmetric paths is how that asymmetry keeps surviving,
// so the fix is to wall the PAIR rather than the instance.
// chaos87FetcherBody slices one fetcher out of its source file.
//
// By hand rather than with a bare strings.Index: Index returns -1 when the
// anchor is absent, which slices from the END of the file and silently makes
// every assertion vacuous — a wall that passes because it stopped looking is
// worse than no wall (gocritic offBy1 flags exactly this).
func chaos87FetcherBody(t *testing.T, file, fn string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), file))
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func "+fn)
	if start < 0 {
		t.Fatalf("%s not found — this wall is pinning nothing", fn)
	}
	out := body[start:]
	end := strings.Index(out, "\n}\n")
	if end < 0 {
		t.Fatalf("could not find the end of %s", fn)
	}
	return out[:end]
}

// chaos87AssertPreflightBounded is ROUND 5's half: the guard may not outlive
// the operation it guards.
func chaos87AssertPreflightBounded(t *testing.T, fn string) {
	t.Helper()
	if strings.Contains(fn, "isPrivateHost(") && !strings.Contains(fn, "isPrivateHostContext(") {
		t.Fatal("the pre-flight must use the ctx-bounded form, not the Background() one")
	}
	if !strings.Contains(fn, "isPrivateHostContext(ctx,") {
		t.Fatal("the pre-flight must be bounded by the SAME ctx the request uses")
	}
	if strings.Count(fn, "context.WithTimeout") != 1 {
		t.Fatal("guard and request must share ONE deadline, not one each")
	}
	// validateExternalURL RESOLVES under Background(). Reaching it here is the
	// defect in its original form, whatever else the function also does.
	if strings.Contains(fn, "validateExternalURL(") {
		t.Fatal("the resolving validator must not be the pre-flight: it " +
			"resolves under context.Background(), outside this function's budget")
	}
}

// chaos87AssertForgeryBarrier is the OWNER-DECISION ROUND's half: the two
// properties that actually clear CodeQL go/request-forgery.
//
// The regexp must gate the RAW value BEFORE url.Parse — CodeQL recognises
// Regexp.MatchString as a sanitiser and does not demonstrably model the
// isPrivateHostContext wrapper, and BOTH halves of this pair were flagged
// critical with the wrapper alone, SAML first and OIDC on this round. And the
// request must be built from the PARSED url, so the URL fetched is the one the
// guard checked rather than a sibling of it.
func chaos87AssertForgeryBarrier(t *testing.T, fn, raw, barrier, parsed string) {
	t.Helper()
	guard := strings.Index(fn, barrier+".MatchString("+raw+")")
	parse := strings.Index(fn, "url.Parse("+raw+")")
	if guard < 0 || parse < 0 || guard > parse {
		t.Fatalf("%s must gate %s BEFORE url.Parse, in the same function as the request", barrier, raw)
	}
	if !strings.Contains(fn, "http.MethodGet, "+parsed+".String(),") {
		t.Fatalf("the request must be built from %s.String(), not from the raw %s", parsed, raw)
	}
	if strings.Contains(fn, "http.MethodGet, "+raw+",") {
		t.Fatalf("the request is built from the raw %s: the guard checked the parsed URL", raw)
	}
}

func TestChaos87_MetadataPreflightsAreBoundedByTheRequestBudget(t *testing.T) {
	if samlMetadataFetchBudget <= 0 || oidcDiscoveryFetchBudget <= 0 {
		t.Fatal("both shared budgets must be positive")
	}
	for _, tc := range []struct{ file, fn, raw, barrier, parsed string }{
		{"auth_saml.go", "fetchSAMLMetadataOverNetwork", "raw", "samlMetadataURLShape", "metaURL"},
		{"auth_oidc_flow.go", "fetchOIDCDiscoveryOverNetwork", "wellKnown", "oidcDiscoveryURLShape", "u"},
	} {
		t.Run(tc.fn, func(t *testing.T) {
			fn := chaos87FetcherBody(t, tc.file, tc.fn)
			chaos87AssertPreflightBounded(t, fn)
			chaos87AssertForgeryBarrier(t, fn, tc.raw, tc.barrier, tc.parsed)
		})
	}
}

// ROUND 5 P2. The degradation watchdog is the ONLY thing that evaluates the
// elapsed-time threshold for a provider that is live while serving a cached
// document, and it is started once at boot. Gating that start on a remote
// profile EXISTING at boot meant an appliance that later gained one — an admin
// write, or a CP->DP snapshot — had no goroutine left to notice its outage, so
// the documented alert could never fire for exactly the profile an operator
// had just added.
//
// Structural, because the defect is a start that never happens: no behavioural
// test can observe a goroutine that was not spawned, and the sweep is a no-op
// with no episodes, so an absent watchdog looks identical to a healthy one.
func TestChaos87_DegradationWatchdogStartIsUnconditional(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "ui_access_policy_startup.go"))
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	body := string(src)
	i := strings.Index(body, "go runIdPMetadataDegradationWatchdog(")
	if i < 0 {
		t.Fatal("the degradation watchdog is never started — the documented " +
			"alert can never fire for a cache-serving provider")
	}
	// INDENTATION, not keywords. The first version of this wall looked for a
	// condition mentioning "Profile" on the preceding lines, which pins one
	// spelling of one gate: any other condition — including the enclosing
	// `if cfg.IdPProfilesFile != ""` block this start also had to leave —
	// would have passed it. The statement must sit at FUNCTION-BODY depth,
	// which no conditional wrapper can satisfy.
	lineStart := strings.LastIndex(body[:i], "\n") + 1
	indent := body[lineStart:i]
	if indent != "\t" {
		t.Fatalf("the watchdog start is nested (indent %q, want one tab): it is "+
			"conditional on boot-time state, so a remote profile added later — by "+
			"an admin write or a CP->DP snapshot — would never be watched", indent)
	}
}

// ROUND 6 P2. resolveIdPDocument may run its validator TWICE — once on fetched
// bytes to decide whether to cache them, once on cached bytes to decide whether
// they are still usable — so a validator that resolves DNS and records a
// counter charges both twice. Each acquisition whose authorization host cannot
// be resolved therefore paid the authorization-host budget twice and
// double-counted culvert_idp_authz_endpoint_unverified_total, on boot and on
// every CP->DP snapshot apply.
func TestChaos87_UnverifiedAuthzEndpointIsCountedOncePerAcquisition(t *testing.T) {
	store := chaos87Env(t)

	const issuer = "https://idp-round6-unreachable.invalid"
	wellKnown := oidcWellKnownURL(issuer)
	// The authorization endpoint is on a host that cannot be resolved, so the
	// address check returns "unknown" and admits it unverified — the state the
	// counter exists to make visible.
	doc := []byte(`{"issuer":"` + issuer + `",` +
		`"authorization_endpoint":"https://authz-round6-unresolvable.invalid/authorize",` +
		`"token_endpoint":"` + issuer + `/token"}`)
	if err := store.Put("round6", idpmeta.KindOIDCDiscovery, wellKnown, doc); err != nil {
		t.Fatalf("seed last-known-good: %v", err)
	}

	before := idpAuthzEndpointUnverified.Load()
	// The fetch fails (unreachable issuer), so this takes the stale path, which
	// is the one that runs the validator on the CACHED bytes as well.
	if _, err := compileIdPProfile(&IdPProfile{
		ID: "round6", Name: "round6", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: issuer, ClientID: "c", ClientSecret: "s"},
	}); err != nil {
		t.Fatalf("precondition: the cached document must compile: %v", err)
	}
	if got := idpAuthzEndpointUnverified.Load() - before; got != 1 {
		t.Fatalf("culvert_idp_authz_endpoint_unverified_total moved by %d for ONE acquisition, want 1 — "+
			"the side-effecting, DNS-resolving parser is being run more than once per document, "+
			"so the counter over-reports and each acquisition pays the authorization-host "+
			"budget repeatedly", got)
	}
}

// ROUND 6 P2. An episode describes a failed fetch against a SOURCE, so it is
// keyed by (profile, source). Keyed by profile alone, a speculative compile of
// a candidate that REUSES an id shared one entry with the live profile, and the
// fresh evidence beyond the round-3 thread is the case where the live source is
// ALREADY FAILING when the repoint arrives: the refusal path then deleted a
// genuine, ongoing outage episode for the source still in service, losing its
// fire-once alert latch and restarting its degradation clock.
func TestChaos87_RefusedRepointPreservesTheLiveSourcesEpisode(t *testing.T) {
	store := chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	const liveIssuer = "https://idp-live-already-failing.invalid"
	live := &IdPProfile{
		ID: "shared", Name: "shared", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: liveIssuer, ClientID: "c", ClientSecret: "s"},
	}
	liveSource := idpRemoteDocumentSource(live)
	// Cached so the live profile compiles and stays authoritative.
	if err := store.Put("shared", idpmeta.KindOIDCDiscovery, liveSource, []byte(
		`{"issuer":"`+liveIssuer+`","authorization_endpoint":"`+liveIssuer+`/a",`+
			`"token_endpoint":"`+liveIssuer+`/t"}`)); err != nil {
		t.Fatalf("seed last-known-good: %v", err)
	}
	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	if err := reg.ReplaceAll([]*IdPProfile{live}); err != nil {
		t.Fatalf("precondition: the live profile must register: %v", err)
	}
	// It is serving from cache, so it ALREADY has an open episode. Clear the
	// alert latch state by re-recording, then age it to just under threshold.
	noteIdPMetadataOutcome("shared", chaos87Ref(liveSource), idpMetaStale, fmt.Errorf("origin down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the live source must be failing")
	}
	firstFailure := idpMetadataState().FailingFor

	// The admin repoints the SAME id at a DIFFERENT unreachable source, with
	// nothing cached for it, so the candidate is refused.
	if err := reg.Upsert(&IdPProfile{
		ID: "shared", Name: "shared", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{
			Issuer: "https://idp-candidate-unreachable.invalid", ClientID: "c", ClientSecret: "s",
		},
	}); err == nil {
		t.Fatal("precondition: an unreachable issuer with nothing cached must be refused")
	}

	if !idpMetadataState().Failing {
		t.Fatal("the REFUSED repoint deleted the live source's genuine outage episode: " +
			"its degradation clock is restarted and its fire-once page is lost, while the " +
			"profile is still live on that same failing source")
	}
	if got := idpMetadataState().FailingFor; got < firstFailure {
		t.Fatalf("the live episode's clock was restarted (FailingFor %s < %s)", got, firstFailure)
	}
	// And the candidate must not have left an episode of its own behind.
	idpMetadata.mu.Lock()
	n := len(idpMetadata.episodes)
	idpMetadata.mu.Unlock()
	if n != 1 {
		t.Fatalf("want exactly the live source's episode, got %d — a refused candidate "+
			"left an episode describing a configuration that is not in service", n)
	}
}

// ROUND 5 P2. An inline transition IS the resolution of a remote-fetch episode
// — with no remote fetch left nothing else can ever clear it — but COMPILING is
// not COMMITTING. The first shape cleared the episode inside compileIdPProfile,
// which runs before the inline document is parsed and before the registry
// mutation is persisted, so a REJECTED inline edit erased a live profile's
// genuine outage episode and suppressed its alert while that profile stayed
// authoritative.
//
// Driven through Upsert — the outermost caller — because that is the lesson
// this sweep has now learned three times: a gate entering below the layer that
// refuses cannot observe a refusal.
func TestChaos87_InlineSwitchClearsTheEpisodeOnlyOnCommit(t *testing.T) {
	const metaURL = "https://saml-idp-that-does-not-resolve.invalid/metadata"

	// A registered, live REMOTE profile carrying a real failure episode.
	arrange := func(t *testing.T) *IdPRegistry {
		t.Helper()
		store := chaos87Env(t)
		idpMetadataEverUsed.Store(true)
		if err := store.Put("switching", idpmeta.KindSAMLMetadata, metaURL,
			[]byte(chaos87MetadataXML(t, "round5-remote"))); err != nil {
			t.Fatalf("seed last-known-good: %v", err)
		}
		reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
		remote := &IdPProfile{
			ID: "switching", Name: "switching", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataURL: metaURL},
		}
		if err := reg.ReplaceAll([]*IdPProfile{remote}); err != nil {
			t.Fatalf("precondition: the remote profile must register: %v", err)
		}
		noteIdPMetadataOutcome("switching", chaos87Ref(chaos87Source("switching")), idpMetaUnavailable, fmt.Errorf("down"))
		if !idpMetadataState().Failing {
			t.Fatal("precondition: the profile must have an open episode")
		}
		return reg
	}

	// THE DEFECT GATE: a refused inline edit must leave the episode alone.
	t.Run("a rejected inline edit preserves the episode", func(t *testing.T) {
		reg := arrange(t)
		err := reg.Upsert(&IdPProfile{
			ID: "switching", Name: "switching", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataXML: "<not-valid-saml-metadata"},
		})
		if err == nil {
			t.Fatal("precondition: an unparseable inline document must be refused")
		}
		if !idpMetadataState().Failing {
			t.Fatal("a REFUSED inline edit cleared the live remote profile's episode: " +
				"the old profile is still authoritative and still failing, so its " +
				"degradation is now invisible and its alert suppressed")
		}
	})

	// THE CONTROL: the cheapest way to pass the gate above is to stop clearing
	// at all, which would hold the degraded gauge and the contract row at a
	// permanent outage for a dependency that no longer exists.
	t.Run("a committed inline switch clears the episode", func(t *testing.T) {
		reg := arrange(t)
		before := idpMetadataState().RemoteAttempts
		if err := reg.Upsert(&IdPProfile{
			ID: "switching", Name: "switching", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "round5-inline")},
		}); err != nil {
			t.Fatalf("a valid inline switch must commit: %v", err)
		}
		if idpMetadataState().Failing {
			t.Fatal("a committed inline switch must clear the profile's now-unresolvable episode")
		}
		if got := idpMetadataState().RemoteAttempts; got != before {
			t.Fatalf("RemoteAttempts = %d, want %d — going inline fetches nothing "+
				"and must count no attempt", got, before)
		}
	})

	// It must clear ONLY that profile's episode.
	t.Run("it does not clear another profile's episode", func(t *testing.T) {
		reg := arrange(t)
		noteIdPMetadataOutcome("other", chaos87Ref(chaos87Source("other")), idpMetaUnavailable, fmt.Errorf("down"))
		if err := reg.Upsert(&IdPProfile{
			ID: "switching", Name: "switching", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "round5-inline")},
		}); err != nil {
			t.Fatalf("inline switch: %v", err)
		}
		if !idpMetadataState().Failing {
			t.Fatal("one profile going inline must not clear another profile's episode")
		}
	})
}

// P1, behavioural. The structural check above is worth nothing unless the OIDC
// compile path actually consults it: a DNS outage must reach the cache. This is
// the gate that fails against the pre-fix shape, where validateExternalURL —
// which resolves — was the admission gate and returned before the cache.
func TestChaos87_OIDCDNSOutageIsAnsweredFromCache(t *testing.T) {
	store := chaos87Env(t)

	const issuer = "https://idp-that-does-not-resolve.invalid"
	wellKnown := issuer + "/.well-known/openid-configuration"
	doc := []byte(`{"issuer":"` + issuer + `",` +
		`"authorization_endpoint":"https://idp-that-does-not-resolve.invalid/authorize",` +
		`"token_endpoint":"https://idp-that-does-not-resolve.invalid/token"}`)
	if err := store.Put("dns-out", idpmeta.KindOIDCDiscovery, wellKnown, doc); err != nil {
		t.Fatalf("seed last-known-good: %v", err)
	}

	got, _, err := fetchOIDCDiscovery("dns-out", issuer)
	if err != nil {
		t.Fatalf("a resolvable-yesterday issuer must still compile from cache: %v", err)
	}
	if got.TokenEndpoint != "https://idp-that-does-not-resolve.invalid/token" {
		t.Fatalf("token endpoint = %q, want the cached one", got.TokenEndpoint)
	}
	if st := idpMetadataState(); !st.Failing || st.StaleServed == 0 {
		t.Fatalf("a cache-served compile must be reported stale, got %+v", st)
	}
}

// The structural validator's ONLY security-relevant job is classifying an IP
// LITERAL without a resolver, and the direction it must not get wrong is
// admitting a private one. IPv4-mapped IPv6 is the form that gets this wrong in
// the fail-open direction (the same class the shared prefixSet normaliser in
// security.go carries a differential test for), so it is pinned explicitly
// rather than left to the reader of ssrf.PrivateIP.
//
// A non-literal host is deliberately NOT this function's problem and is pinned
// as such: obfuscated forms (decimal, octal, abbreviated) are resolved by the
// guards downstream, whose refusal is based on the RESOLVED address and is
// therefore robust to spelling in a way no string check can be. Go's pure
// resolver rejects them outright; cgo's getaddrinfo accepts them and the
// pre-flight then refuses them by resolved address. Both are closed, which is
// why this gate asserts only that they are passed ON rather than misclassified.
func TestChaos87_StructuralValidatorClassifiesOnlyLiterals(t *testing.T) {
	private := []string{
		"https://[::ffff:10.0.0.1]/x",            // IPv4-mapped, RFC1918
		"https://[::ffff:127.0.0.1]/x",           // IPv4-mapped, loopback
		"https://[0:0:0:0:0:ffff:192.168.1.1]/x", // IPv4-mapped, long form
		"https://[::ffff:a00:1]/x",               // IPv4-mapped, hex spelling
		"https://[fc00::1]/x",                    // IPv6 unique-local
		"https://[fe80::1]/x",                    // IPv6 link-local
		"https://[::1]/x",                        // IPv6 loopback
		"https://169.254.169.254/x",              // cloud metadata
	}
	for _, u := range private {
		if err := validateExternalURLStructure(u); err == nil {
			t.Errorf("a private IP literal must be refused without a resolver: %q", u)
		}
	}

	// Public literals must still pass — refusing them would break an operator
	// who addresses their IdP by address.
	for _, u := range []string{"https://93.184.216.34/x", "https://[2606:2800:220:1::1]/x"} {
		if err := validateExternalURLStructure(u); err != nil {
			t.Errorf("a public IP literal must pass structurally: %q: %v", u, err)
		}
	}

	// Non-literals are passed on, whatever they are spelled like. The verdict
	// belongs to the resolving guards, not to this function.
	for _, u := range []string{
		"https://2130706433/x", // decimal 127.0.0.1
		"https://0177.0.0.1/x", // octal
		"https://127.1/x",      // abbreviated
		"https://localhost/x",
		"https://idp.example.com/x",
	} {
		if err := validateExternalURLStructure(u); err != nil {
			t.Errorf("a NAME is not this function's verdict to make: %q: %v", u, err)
		}
	}
}

// CodeQL go/request-forgery (PR #1485): the SAML metadata fetch carries a
// Regexp.MatchString barrier on the raw URL, ahead of url.Parse, and that
// barrier admits exactly the shapes the scheme check admits.
func TestChaos87_SAMLMetadataURLShapeBarrier(t *testing.T) {
	for _, ok := range []string{
		"https://idp.example.com/metadata",
		"http://idp.example.com:8080/saml/metadata",
		"HTTPS://IDP.example.com/metadata",
	} {
		if !samlMetadataURLShape.MatchString(ok) {
			t.Errorf("barrier refused a valid metadata URL %q", ok)
		}
	}
	for _, bad := range []string{
		"", "ftp://idp.example.com/m", "file:///etc/passwd", "https:///path-only",
		"//idp.example.com/m", "idp.example.com/metadata", "gopher://x",
	} {
		if samlMetadataURLShape.MatchString(bad) {
			t.Errorf("barrier admitted %q", bad)
		}
		if _, err := fetchSAMLMetadataOverNetwork(idpRemoteURL(bad)); err == nil {
			t.Errorf("fetch accepted %q", bad)
		}
	}
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "auth_saml.go"))
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func fetchSAMLMetadataOverNetwork")
	if start < 0 {
		t.Fatal("fetchSAMLMetadataOverNetwork not found")
	}
	fn := body[start:]
	guard := strings.Index(fn, "samlMetadataURLShape.MatchString(raw)")
	parse := strings.Index(fn, "url.Parse(raw)")
	if guard < 0 || parse < 0 || guard > parse {
		t.Fatal("the regexp barrier must run on raw BEFORE url.Parse, in the same function as the request")
	}
}

// CodeQL go/request-forgery, owner-decision round: the OIDC half of the same
// barrier. The SAML gate above shipped earlier in this PR and this path was
// left with the isPrivateHostContext wrapper alone, which CodeQL flagged
// critical on auth_oidc_flow.go — the same alert, on the sibling of the
// function that had already been fixed for it.
//
// The CONTROL matters as much as the barrier: the cheapest way to pass a
// "nothing unvalidated is fetched" assertion is a barrier that refuses
// everything, which would take every OIDC discovery fetch down, so the
// positive cases are asserted too.
func TestChaos87_OIDCDiscoveryURLShapeBarrier(t *testing.T) {
	for _, ok := range []string{
		"https://idp.example.com/.well-known/openid-configuration",
		"http://idp.example.com:8080/.well-known/openid-configuration",
		"HTTPS://IDP.example.com/.well-known/openid-configuration",
	} {
		if !oidcDiscoveryURLShape.MatchString(ok) {
			t.Errorf("barrier refused a valid discovery URL %q", ok)
		}
	}
	for _, bad := range []string{
		"", "ftp://idp.example.com/c", "file:///etc/passwd", "https:///path-only",
		"//idp.example.com/c", "idp.example.com/c", "gopher://x",
	} {
		if oidcDiscoveryURLShape.MatchString(bad) {
			t.Errorf("barrier admitted %q", bad)
		}
		if _, err := fetchOIDCDiscoveryOverNetwork(idpRemoteURL(bad)); err == nil {
			t.Errorf("fetch accepted %q", bad)
		}
	}
	// The pair must agree: one barrier, two call sites, so a future narrowing
	// of one cannot silently diverge from the other.
	if oidcDiscoveryURLShape.String() != samlMetadataURLShape.String() {
		t.Errorf("the two fetchers' barriers diverged: oidc %q vs saml %q",
			oidcDiscoveryURLShape.String(), samlMetadataURLShape.String())
	}
}

// ── Codex review round 2 (2026-09-25) ───────────────────────────────────────

// P1. The headline defect, on the path it was actually about. The previous
// gate called fetchOIDCDiscovery DIRECTLY, so it proved the cache fallback
// works BELOW the registry's admission gates and proved nothing about whether
// those gates are reachable during a resolver outage — and they were not:
// both called the RESOLVING validateExternalURL on the issuer before
// compilation, so a DNS outage refused the admin write and aborted the whole
// CP->DP snapshot exactly as before the sweep.
//
// This drives ReplaceAll, which is the fleet-wide path.
func TestChaos87_ReplaceAllSurvivesAnUnresolvableIssuer(t *testing.T) {
	store := chaos87Env(t)

	const issuer = "https://idp-that-does-not-resolve.invalid"
	wellKnown := issuer + "/.well-known/openid-configuration"
	doc := []byte(`{"issuer":"` + issuer + `",` +
		`"authorization_endpoint":"https://idp-that-does-not-resolve.invalid/authorize",` +
		`"token_endpoint":"https://idp-that-does-not-resolve.invalid/token"}`)
	if err := store.Put("dp-sync", idpmeta.KindOIDCDiscovery, wellKnown, doc); err != nil {
		t.Fatalf("seed last-known-good: %v", err)
	}

	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	profile := &IdPProfile{
		ID: "dp-sync", Name: "dp-sync", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{
			Issuer: issuer, ClientID: "cid", ClientSecret: "sec",
		},
	}
	if err := reg.ReplaceAll([]*IdPProfile{profile}); err != nil {
		t.Fatalf("an unresolvable issuer with a valid cached document must not "+
			"abort the config snapshot: %v", err)
	}
	if _, ok := reg.live["dp-sync"]; !ok {
		t.Fatal("the profile should have compiled from the cached document")
	}
}

// P1, the configuration half: the gates must still fail FAST on a genuine
// configuration error, which is the whole reason the two questions were split.
func TestChaos87_AdmissionGatesStillRefuseBadConfiguration(t *testing.T) {
	// Deliberately NOT chaos87Env: that helper calls ssrf.AllowLoopbackForTest,
	// which makes 127.0.0.1 non-private and would let this gate pass against a
	// validator that had stopped refusing private literals. This case is pure
	// validation and needs no environment, so it runs under the real posture.
	for _, bad := range []string{"", "not-a-url", "ftp://idp.example", "https://127.0.0.1", "https://10.0.0.1"} {
		p := &IdPProfile{
			ID: "x", Name: "x", Type: IdPTypeOIDC, Enabled: true,
			OIDC: &OIDCProfileConfig{
				Issuer: bad, ClientID: "cid", ClientSecret: "sec",
			},
		}
		if err := validateIdPProfile(p); err == nil {
			t.Errorf("a configuration error must still fail fast: issuer %q", bad)
		}
	}
}

// P2, security. The authorization endpoint is handed to the user's BROWSER, so
// no dialer of ours is ever consulted and isSafeCaptiveRedirect checks only
// the SHAPE. Dropping the resolving validator from the discovery parser
// therefore opened a redirect-to-internal path; this pins that a discovery
// document naming a private authorization endpoint is refused.
func TestChaos87_PrivateAuthorizationEndpointIsRefused(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost", "10.0.0.1", "[::1]"} {
		doc := []byte(`{"issuer":"https://idp.example",` +
			`"authorization_endpoint":"https://` + host + `/authorize",` +
			`"token_endpoint":"https://idp.example/token"}`)
		if _, err := parseAndValidateOIDCDiscovery("t", doc); err == nil {
			t.Errorf("a private authorization_endpoint must be refused: %q", host)
		}
	}
	// A public one still passes — the guard must not refuse everything.
	ok := []byte(`{"issuer":"https://idp.example",` +
		`"authorization_endpoint":"https://idp.example/authorize",` +
		`"token_endpoint":"https://idp.example/token"}`)
	if _, err := parseAndValidateOIDCDiscovery("t", ok); err != nil {
		t.Fatalf("a public authorization_endpoint must pass: %v", err)
	}
}

// P2, security — the CONTROL that keeps the guard from becoming the defect it
// replaces. An UNRESOLVABLE host is "unknown", not "private": refusing it
// would hand a resolver outage the power to reject a cached document, which is
// this sweep's headline defect in miniature.
func TestChaos87_UnresolvableAuthorizationEndpointIsNotRefused(t *testing.T) {
	doc := []byte(`{"issuer":"https://idp.example",` +
		`"authorization_endpoint":"https://idp-that-does-not-resolve.invalid/authorize",` +
		`"token_endpoint":"https://idp-that-does-not-resolve.invalid/token"}`)
	if _, err := parseAndValidateOIDCDiscovery("t", doc); err != nil {
		t.Fatalf("an unresolvable host is unknown, not private, and must not be "+
			"refused — that would break the cache fallback: %v", err)
	}
}

// P2. An episode recorded while compiling a candidate whose mutation is then
// REJECTED has no owner: the profile never entered the registry, degradation
// is derived from elapsed time, and only a fetch or an inline transition
// cleared one — so it would report an indefinite outage for a dependency
// nobody configured.
func TestChaos87_RejectedCandidateLeavesNoEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	// An enabled profile whose issuer cannot be compiled: never registered.
	bad := &IdPProfile{
		ID: "ghost", Name: "ghost", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: "ftp://nope", ClientID: "c", ClientSecret: "s"},
	}
	// Seed the episode against the CANDIDATE'S OWN source, derived from the
	// profile by the production function rather than spelled out here — an
	// episode recorded against some other source is not the one a refusal of
	// THIS candidate is responsible for, and hard-coding the string would let
	// the test drift from how the compile path names it.
	noteIdPMetadataOutcome("ghost", idpRemoteDocumentRef(bad), idpMetaUnavailable, fmt.Errorf("down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the candidate must have an open episode")
	}
	if err := reg.ReplaceAll([]*IdPProfile{bad}); err == nil {
		t.Fatal("precondition: this snapshot must be rejected")
	}
	if idpMetadataState().Failing {
		t.Fatal("a rejected candidate must not leave an episode nothing can clear")
	}
}

// P2, the other direction: a profile that IS registered keeps its episode when
// an EDIT of it is refused — the existing provider is still authoritative and
// still down, so deleting that signal would hide a real outage.
//
// NOTE ON WHAT THIS ACTUALLY COVERS (corrected in round 3). The candidate here
// carries `ftp://nope`, so `validateUpsertProfile` refuses it BEFORE the lock
// and before any episode logic runs — this gate therefore pins the
// VALIDATION-refusal path, on which no forget is reachable at all. That is a
// real path worth pinning, but it is NOT the compile-refusal path the comment
// above describes, and reading it as such is how a gate comes to pass for a
// reason other than the one it claims. The compile-refusal path — where the
// forget decision actually lives — is covered by
// TestChaos87_RejectedEditOnTheSameSourceKeepsTheEpisode and
// TestChaos87_RejectedReusedIDWithADifferentSourceLeavesNoEpisode, which use a
// structurally valid but unresolvable issuer so admission passes.
func TestChaos87_RejectedEditKeepsTheLiveProfilesEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	reg := &IdPRegistry{
		live:     make(map[string]IdentityProvider),
		profiles: []*IdPProfile{{ID: "live-one", Name: "live-one", Type: IdPTypeOIDC}},
	}
	noteIdPMetadataOutcome("live-one", chaos87Ref(chaos87Source("live-one")), idpMetaUnavailable, fmt.Errorf("down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the registered profile must have an open episode")
	}

	bad := &IdPProfile{
		ID: "live-one", Name: "live-one", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: "ftp://nope", ClientID: "c", ClientSecret: "s"},
	}
	_ = reg.Upsert(bad)
	if !idpMetadataState().Failing {
		t.Fatal("a refused EDIT must not delete the live profile's episode")
	}
}

// ---------------------------------------------------------------------------
// Codex review round 3. Four findings, each verified against its pre-fix shape.
// ---------------------------------------------------------------------------

// ROUND 3 P1. The headline defect a THIRD time, on the SAML half: round 2
// converted the OIDC issuer gates to the structural validator and left
// validateSAMLProfileConfig resolving, so one unresolvable metadata host still
// refused an admin write and aborted the whole CP->DP snapshot. Driven through
// ReplaceAll — the outermost caller — because that is the lesson of round 2: a
// gate entering below the layer that refuses cannot observe a refusal.
func TestChaos87_SAMLAdmissionSurvivesAnUnresolvableMetadataHost(t *testing.T) {
	store := chaos87Env(t)

	const metaURL = "https://saml-idp-that-does-not-resolve.invalid/metadata"
	xml := chaos87MetadataXML(t, "round3-saml")
	if err := store.Put("dp-saml", idpmeta.KindSAMLMetadata, metaURL, []byte(xml)); err != nil {
		t.Fatalf("seed last-known-good: %v", err)
	}

	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}
	profile := &IdPProfile{
		ID: "dp-saml", Name: "dp-saml", Type: IdPTypeSAML, Enabled: true,
		SAML: &SAMLProfileConfig{MetadataURL: metaURL},
	}
	if err := reg.ReplaceAll([]*IdPProfile{profile}); err != nil {
		t.Fatalf("an unresolvable SAML metadata host with a valid cached document "+
			"must not abort the config snapshot: %v", err)
	}
	if _, ok := reg.live["dp-saml"]; !ok {
		t.Fatal("the SAML profile should have compiled from the cached document")
	}
}

// The configuration half of the same split: a genuine SAML misconfiguration
// must still fail FAST. Deliberately NOT chaos87Env — that helper allows
// loopback, which would let a private literal through.
func TestChaos87_SAMLAdmissionStillRefusesBadConfiguration(t *testing.T) {
	for _, bad := range []string{"not-a-url", "ftp://idp.example", "https://127.0.0.1", "https://10.0.0.1"} {
		cfg := &SAMLProfileConfig{MetadataURL: bad}
		if err := validateSAMLProfileConfig(cfg); err == nil {
			t.Errorf("a SAML configuration error must still fail fast: metadata_url %q", bad)
		}
	}
}

// ROUND 3 P2. Episode ownership is decided by SOURCE, not by id alone. An edit
// that REUSES a registered id and repoints it at a different unreachable source
// leaves an episode opened by the CANDIDATE's fetch; the profile that stays
// authoritative never had that dependency, so inheriting it reports an
// indefinite outage against the published configuration.
//
// Both halves use a structurally VALID but unresolvable issuer, so admission
// passes and the failure happens in COMPILE — which is where the episode is
// opened and where the forget decision lives.
func TestChaos87_RejectedReusedIDWithADifferentSourceLeavesNoEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	reg := &IdPRegistry{
		live: make(map[string]IdentityProvider),
		profiles: []*IdPProfile{{
			ID: "shared-id", Name: "shared-id", Type: IdPTypeOIDC, Enabled: true,
			OIDC: &OIDCProfileConfig{
				Issuer: "https://idp-a-live.invalid", ClientID: "c", ClientSecret: "s",
			},
		}},
	}

	// The candidate repoints the SAME id at a DIFFERENT unreachable issuer.
	candidate := &IdPProfile{
		ID: "shared-id", Name: "shared-id", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{
			Issuer: "https://idp-b-candidate.invalid", ClientID: "c", ClientSecret: "s",
		},
	}
	if err := reg.Upsert(candidate); err == nil {
		t.Fatal("precondition: an unreachable issuer with nothing cached must be refused")
	}
	if idpMetadataState().Failing {
		t.Fatal("an episode opened against the CANDIDATE's source must not be " +
			"inherited by the profile that stays live on a different source")
	}
}

// The CONTROL, and the one that makes the rule non-vacuous: when the candidate
// keeps the SAME source as the live profile, the episode describes a dependency
// the live provider really does have, so it must SURVIVE the refusal. The
// cheapest way to pass the gate above is to forget unconditionally, which would
// delete a real outage signal.
func TestChaos87_RejectedEditOnTheSameSourceKeepsTheEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	const issuer = "https://idp-shared-source.invalid"
	reg := &IdPRegistry{
		live: make(map[string]IdentityProvider),
		profiles: []*IdPProfile{{
			ID: "shared-id", Name: "shared-id", Type: IdPTypeOIDC, Enabled: true,
			OIDC: &OIDCProfileConfig{Issuer: issuer, ClientID: "c", ClientSecret: "s"},
		}},
	}

	candidate := &IdPProfile{
		ID: "shared-id", Name: "shared-id", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: issuer, ClientID: "c", ClientSecret: "other"},
	}
	if err := reg.Upsert(candidate); err == nil {
		t.Fatal("precondition: an unreachable issuer with nothing cached must be refused")
	}
	if !idpMetadataState().Failing {
		t.Fatal("a refused edit on the SAME source must keep the live profile's " +
			"episode — that outage is real and deleting it hides it")
	}
}

// ROUND 3 P2. The cached bytes go through the caller's validator BEFORE the
// stale outcome is recorded. Validating only the FETCHED bytes let the stale
// path claim a compile that never happened: the counter moved, the log said
// compilation was continuing, and the caller then rejected the document.
func TestChaos87_UnusableCachedDocumentIsNotReportedAsServed(t *testing.T) {
	store := chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	const src = "https://idp.example/.well-known/openid-configuration"
	if err := store.Put("corrupt", idpmeta.KindOIDCDiscovery, src, []byte("{not-usable}")); err != nil {
		t.Fatalf("seed: %v", err)
	}

	fetchErr := idpFetchUnavailable(fmt.Errorf("dial tcp: no such host"))
	reject := func([]byte) error { return fmt.Errorf("cannot parse") }

	got, _, err := resolveIdPDocument("corrupt", idpmeta.KindOIDCDiscovery, src, store.Generation("corrupt"), nil, fetchErr, reject, nil)
	if err == nil {
		t.Fatal("a cached document the caller cannot use is not a fallback — " +
			"resolveIdPDocument must return the fetch error")
	}
	if got != nil {
		t.Fatalf("no document should be handed back, got %d bytes", len(got))
	}
	st := idpMetadataState()
	if st.StaleServed != 0 {
		t.Errorf("an unusable cached document must not be counted as stale-SERVED, got %d", st.StaleServed)
	}
	if !st.Failing {
		t.Error("the profile is dark, so the episode must stay open")
	}
}

// The CONTROL: a cached document the caller CAN use is still served stale. The
// cheapest way to pass the gate above is to stop trusting the cache at all,
// which would delete the entire last-known-good mechanism this sweep exists for.
func TestChaos87_UsableCachedDocumentIsStillServedStale(t *testing.T) {
	store := chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	const src = "https://idp.example/.well-known/openid-configuration"
	doc := []byte(`{"issuer":"https://idp.example"}`)
	if err := store.Put("good", idpmeta.KindOIDCDiscovery, src, doc); err != nil {
		t.Fatalf("seed: %v", err)
	}

	got, _, err := resolveIdPDocument("good", idpmeta.KindOIDCDiscovery, src, store.Generation("good"), nil,
		idpFetchUnavailable(fmt.Errorf("dial tcp: no such host")), func([]byte) error { return nil }, nil)
	if err != nil {
		t.Fatalf("a usable cached document must still be served: %v", err)
	}
	if !bytes.Equal(got, doc) {
		t.Fatalf("the cached document should come back verbatim, got %q", got)
	}
	if idpMetadataState().StaleServed == 0 {
		t.Error("serving from cache must be counted as stale-served")
	}
}

// ROUND 3 P2. Clearing a disabled profile's episode is a DURABLE transition, so
// it happens only after the write lands. On a persist failure the OLD enabled
// profile and its live provider stay authoritative, so clearing there erases a
// genuine outage signal and suppresses its alert.
func TestChaos87_DisableClearsTheEpisodeOnlyAfterPersistSucceeds(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	// A path that cannot be written: the parent is a FILE, not a directory.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("seed blocker: %v", err)
	}
	reg := &IdPRegistry{
		live: make(map[string]IdentityProvider),
		path: filepath.Join(blocker, "profiles.json"),
		profiles: []*IdPProfile{{
			ID: "going-dark", Name: "going-dark", Type: IdPTypeOIDC, Enabled: true,
			OIDC: &OIDCProfileConfig{
				Issuer: "https://idp-live.invalid", ClientID: "c", ClientSecret: "s",
			},
		}},
	}
	noteIdPMetadataOutcome("going-dark", chaos87Ref(chaos87Source("going-dark")), idpMetaUnavailable, fmt.Errorf("down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the live profile must have an open episode")
	}

	disabled := &IdPProfile{
		ID: "going-dark", Name: "going-dark", Type: IdPTypeOIDC, Enabled: false,
		OIDC: &OIDCProfileConfig{
			Issuer: "https://idp-live.invalid", ClientID: "c", ClientSecret: "s",
		},
	}
	if err := reg.Upsert(disabled); err == nil {
		t.Fatal("precondition: the persist must fail for this gate to mean anything")
	}
	if !idpMetadataState().Failing {
		t.Fatal("a FAILED disable leaves the enabled profile authoritative and " +
			"still down — its episode must not be erased")
	}
}

// The CONTROL: a disable that PERSISTS does clear the episode, because the
// profile then really has no remote fetch left to produce evidence.
func TestChaos87_PersistedDisableClearsTheEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	reg := &IdPRegistry{
		live: make(map[string]IdentityProvider),
		path: filepath.Join(t.TempDir(), "profiles.json"),
		profiles: []*IdPProfile{{
			ID: "going-dark", Name: "going-dark", Type: IdPTypeOIDC, Enabled: true,
			OIDC: &OIDCProfileConfig{
				Issuer: "https://idp-live.invalid", ClientID: "c", ClientSecret: "s",
			},
		}},
	}
	noteIdPMetadataOutcome("going-dark", chaos87Ref(chaos87Source("going-dark")), idpMetaUnavailable, fmt.Errorf("down"))

	disabled := &IdPProfile{
		ID: "going-dark", Name: "going-dark", Type: IdPTypeOIDC, Enabled: false,
		OIDC: &OIDCProfileConfig{
			Issuer: "https://idp-live.invalid", ClientID: "c", ClientSecret: "s",
		},
	}
	if err := reg.Upsert(disabled); err != nil {
		t.Fatalf("a disable with a writable path must succeed: %v", err)
	}
	if idpMetadataState().Failing {
		t.Fatal("a PERSISTED disable leaves no remote fetch, so the episode must be cleared")
	}
}

// chaos87StubProvider is a minimal IdentityProvider for the publication gates:
// they assert on WHICH pointer is published, never on provider behaviour.
type chaos87StubProvider struct{}

func (chaos87StubProvider) Verify(string, string) bool                       { return false }
func (chaos87StubProvider) ResolveIdentity(string, string) (*Identity, bool) { return nil, false }
func (chaos87StubProvider) Name() string                                     { return "chaos87-stub" }
func (chaos87StubProvider) DisplayName() string                              { return "chaos87-stub" }
func (chaos87StubProvider) CaptiveLoginURL(string, *http.Request) string     { return "" }

// ---------------------------------------------------------------------------
// Codex review round 4. Three findings, each verified against its pre-fix shape.
// ---------------------------------------------------------------------------

// ROUND 4 P1. ReplaceAll is the CP->DP snapshot-apply path, so a `null` entry in
// idp_profiles must be REFUSED, not fatal. validateIdPProfile handles nil
// correctly; the cleanup helper added in round 3 then dereferenced it and
// panicked the data plane.
func TestChaos87_NilSnapshotProfileIsRefusedNotFatal(t *testing.T) {
	chaos87Env(t)
	reg := &IdPRegistry{live: make(map[string]IdentityProvider)}

	// A nil entry alongside a legitimate one, in both orders: the panic must
	// not depend on where in the snapshot the malformed entry sits.
	good := func() *IdPProfile {
		return &IdPProfile{
			ID: "ok", Name: "ok", Type: IdPTypeSAML, Enabled: false,
			SAML: &SAMLProfileConfig{MetadataXML: chaos87MetadataXML(t, "nilsnap")},
		}
	}
	for _, snapshot := range [][]*IdPProfile{
		{nil},
		{nil, good()},
		{good(), nil},
	} {
		err := reg.ReplaceAll(snapshot) // must RETURN, never panic
		if err == nil {
			t.Fatalf("a snapshot carrying a nil profile must be refused, got nil error (len=%d)", len(snapshot))
		}
	}
	if len(reg.profiles) != 0 {
		t.Fatalf("a refused snapshot must publish nothing, got %d profile(s)", len(reg.profiles))
	}
}

// ROUND 4 P2. The degradation page must not depend on another fetch happening.
// A provider that fell back to cache once and whose config never changed again
// crosses the elapsed-time threshold with nothing left to evaluate it: no
// compile, and no recovery loop either, because that loop covers DARK profiles
// and a cache-serving provider is LIVE.
func TestChaos87_DegradationAlertFiresWithoutAFurtherFetch(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	// ONE failure, then nothing ever compiles this profile again.
	noteIdPMetadataOutcome("cache-serving", chaos87Ref(chaos87Source("cache-serving")), idpMetaStale, fmt.Errorf("HTTP 503"))

	// Before the threshold: no page.
	if fired := idpMetadataDegradationSweep(time.Now()); len(fired) != 0 {
		t.Fatalf("swept %d alert(s) before the threshold elapsed, want 0", len(fired))
	}

	// Past the threshold, with NO further fetch recorded.
	fired := idpMetadataDegradationSweep(time.Now().Add(idpMetadataDegradedAfter + time.Minute))
	if len(fired) != 1 {
		t.Fatalf("the degradation page must fire without another fetch, got %d", len(fired))
	}
	if fired[0] != idpMetaStale {
		t.Errorf("the alert must carry the episode's BOUNDED outcome class, got %q", fired[0])
	}

	// Fire-once: the latch must hold across sweeps, or a ticking watchdog
	// would page every interval for one episode.
	if again := idpMetadataDegradationSweep(time.Now().Add(2 * idpMetadataDegradedAfter)); len(again) != 0 {
		t.Fatalf("the fire-once latch leaked: swept %d further alert(s)", len(again))
	}
}

// The CONTROL: the sweep must not invent pages. An episode that RECOVERED on
// observed evidence is gone, and the cheapest way to pass the gate above is to
// fire for anything at all.
func TestChaos87_DegradationSweepDoesNotPageARecoveredProfile(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	noteIdPMetadataOutcome("recovers", chaos87Ref(chaos87Source("recovers")), idpMetaStale, fmt.Errorf("HTTP 503"))
	noteIdPMetadataOutcome("recovers", chaos87Ref(chaos87Source("recovers")), idpMetaFresh, nil) // observed evidence

	if fired := idpMetadataDegradationSweep(time.Now().Add(10 * idpMetadataDegradedAfter)); len(fired) != 0 {
		t.Fatalf("a recovered profile must never be paged, got %d alert(s)", len(fired))
	}
	// And a sweep with no episodes at all is inert.
	if fired := idpMetadataDegradationSweep(time.Now()); len(fired) != 0 {
		t.Fatalf("an empty sweep must be inert, got %d", len(fired))
	}
}

// The watchdog interval must stay BELOW the threshold it detects, or the page
// lands late by design (CHAOS-55's recoveryPollCeiling rule).
func TestChaos87_WatchdogIntervalIsCappedBelowTheThreshold(t *testing.T) {
	if idpMetadataWatchdogInterval >= idpMetadataDegradedAfter {
		t.Fatalf("watchdog interval %s must be < the degradation threshold %s, or the page straddles it",
			idpMetadataWatchdogInterval, idpMetadataDegradedAfter)
	}
}

// ROUND 4 P2, wiring. A detection-only watchdog must not fetch, compile, or
// clear an episode — recovery stays on OBSERVED evidence.
func TestChaos87_DegradationSweepNeverClearsAnEpisode(t *testing.T) {
	chaos87Env(t)
	idpMetadataEverUsed.Store(true)

	noteIdPMetadataOutcome("still-down", chaos87Ref(chaos87Source("still-down")), idpMetaUnavailable, fmt.Errorf("down"))
	_ = idpMetadataDegradationSweep(time.Now().Add(idpMetadataDegradedAfter + time.Minute))

	if !idpMetadataState().Failing {
		t.Fatal("the sweep must not clear the episode — only observed evidence may")
	}
}

// ROUND 4 P3. Compiling writes the five discovered endpoints into the profile,
// and the recovery compile runs OUTSIDE r.mu, so the loop must not be handed the
// registry's own pointer. Run under -race, this fails on the pre-fix shape.
func TestChaos87_RecoveryCompilesACopyNotTheRegistrysProfile(t *testing.T) {
	chaos87Env(t)

	live := &IdPProfile{
		ID: "racy", Name: "racy", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: "https://idp.example", ClientID: "c", ClientSecret: "s"},
	}
	reg := &IdPRegistry{live: make(map[string]IdentityProvider), profiles: []*IdPProfile{live}}

	dark := reg.darkEnabledProfiles()
	if len(dark) != 1 {
		t.Fatalf("want 1 dark candidate, got %d", len(dark))
	}
	dc := dark[0]
	if dc.generation != live {
		t.Error("the generation token must be the registry's own pointer, or publishRecompiled's identity check is meaningless")
	}
	if dc.candidate == live {
		t.Fatal("the candidate handed to the compile must NOT be the registry's profile")
	}
	if dc.candidate.OIDC == live.OIDC {
		t.Fatal("the OIDC config must be deep-copied — that is the struct the compile writes into")
	}

	// Simulate what NewOIDCFlowProvider does, then prove it did not touch the
	// registry's profile until publication carries it across under the lock.
	dc.candidate.OIDC.TokenEndpoint = "https://idp.example/token"
	if live.OIDC.TokenEndpoint != "" {
		t.Fatal("a compile-time write reached the registry's profile without the lock")
	}
	if !reg.publishRecompiled(dc.candidate.ID, dc.generation, dc.candidate, chaos87StubProvider{}) {
		t.Fatal("publishRecompiled refused a legitimate recovery")
	}
	if live.OIDC.TokenEndpoint != "https://idp.example/token" {
		t.Error("discovered endpoints must be carried onto the authoritative profile at publication, " +
			"or the admin UI silently stops showing them for any recovered provider")
	}
}

// The CONTROL for P3: cloning must not defeat the generation check. A profile
// REPLACED while the compile ran must still be refused.
func TestChaos87_PublishStillRefusesASupersededGeneration(t *testing.T) {
	chaos87Env(t)

	live := &IdPProfile{
		ID: "racy", Name: "racy", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: "https://idp.example", ClientID: "c", ClientSecret: "s"},
	}
	reg := &IdPRegistry{live: make(map[string]IdentityProvider), profiles: []*IdPProfile{live}}
	dc := reg.darkEnabledProfiles()[0]

	// An admin write replaces the profile with a NEW generation.
	reg.mu.Lock()
	reg.profiles = []*IdPProfile{{
		ID: "racy", Name: "racy", Type: IdPTypeOIDC, Enabled: true,
		OIDC: &OIDCProfileConfig{Issuer: "https://other.example", ClientID: "c", ClientSecret: "s"},
	}}
	reg.mu.Unlock()

	if reg.publishRecompiled(dc.candidate.ID, dc.generation, dc.candidate, chaos87StubProvider{}) {
		t.Fatal("a provider built from a SUPERSEDED generation must never be published")
	}
}

// ── Codex review round 7 ────────────────────────────────────────────────────

// chaos87OIDCServer is a discovery endpoint whose document can be switched
// between a healthy one and one naming a private authorization endpoint.
type chaos87OIDCServer struct {
	srv      *httptest.Server
	serveBad atomic.Bool
}

func newChaos87OIDCServer(t *testing.T, badAuthzHost string) *chaos87OIDCServer {
	t.Helper()
	s := &chaos87OIDCServer{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		authz := s.srv.URL + "/authorize"
		if s.serveBad.Load() {
			authz = "https://" + badAuthzHost + "/authorize"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q}`,
			s.srv.URL, authz, s.srv.URL+"/token")
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *chaos87OIDCServer) goodAuthz() string { return s.srv.URL + "/authorize" }

// idpMetadataHasEpisode reports whether an episode exists for (profile, source)
// WITHOUT creating one. idpMetadataEpisodeLocked is get-or-create, so it cannot
// answer a presence question — calling it would manufacture the episode the
// assertion is looking for.
func idpMetadataHasEpisode(profileID string, ref idpDocRef) bool {
	idpMetadata.mu.Lock()
	defer idpMetadata.mu.Unlock()
	_, ok := idpMetadata.episodes[idpEpisodeKey(profileID, ref)]
	return ok
}

// R7-D1 (P1, defect). THE DOCUMENT GATE resolveIdPDocument APPLIES MUST BE THE
// SAME VERDICT THE COMPILE USES.
//
// Round 6 split the OIDC parser and wired the validator to the STRUCTURAL half,
// so a 200 document that parses and whose endpoints are structurally legal
// passed the gate even when its authorization_endpoint resolved into a private
// range: Store.Put OVERWROTE the last-known-good copy and a FRESH acquisition
// was recorded, and only then did the authoritative parse refuse the provider.
// The document that could be compiled was gone, so the next outage found only
// the refused one — recovery defeated by the acquisition that reported success.
//
// The pre-fix tree fails every assertion here: the compile errors instead of
// degrading, the cache holds the refused bytes, and nothing is counted stale.
func TestChaos87_ARefusedDocumentNeverReplacesTheLastKnownGood(t *testing.T) {
	store := chaos87Env(t)

	// A host with a DEFINITE private verdict, seeded into the SSRF DNS cache so
	// this gate needs no resolver and no /etc/hosts. chaos87Env allows loopback
	// (the discovery server lives there), so loopback is NOT private here — the
	// two hosts therefore get genuinely different verdicts.
	ssrf.CacheStore("authz-private-r7.invalid", true)

	idp := newChaos87OIDCServer(t, "authz-private-r7.invalid")
	issuer := idp.srv.URL
	wellKnown := oidcWellKnownURL(issuer)

	// 1. A healthy acquisition caches the good document. (Also the CONTROL for
	//    the cheapest wrong fix: never replacing the cache at all.)
	got, _, err := fetchOIDCDiscovery("r7", issuer)
	if err != nil {
		t.Fatalf("healthy discovery must compile: %v", err)
	}
	if got.AuthorizationEndpoint != idp.goodAuthz() {
		t.Fatalf("authorization_endpoint = %q, want %q", got.AuthorizationEndpoint, idp.goodAuthz())
	}
	cached, _, cErr := store.Get("r7", idpmeta.KindOIDCDiscovery, wellKnown)
	if cErr != nil {
		t.Fatalf("a healthy document must be cached as last-known-good: %v", cErr)
	}
	if !bytes.Contains(cached, []byte(idp.goodAuthz())) {
		t.Fatalf("cached document does not name the good authorization endpoint: %s", cached)
	}
	if st := idpMetadataState(); st.Failing {
		t.Fatalf("a healthy acquisition must open no episode, got %+v", st)
	}
	goodBytes := append([]byte(nil), cached...)

	// 2. The IdP now serves a document the COMPILE will refuse.
	idp.serveBad.Store(true)

	// Owner decision (#1485): a refused document is an ANSWER, not an outage,
	// so it fails the compile rather than degrading to the cache — and it must
	// still never become authoritative or replace the cached copy.
	if got2, _, err := fetchOIDCDiscovery("r7", issuer); err == nil {
		t.Fatalf("a refused document must fail the compile, not be answered from cache (got %q)", got2.AuthorizationEndpoint)
	}

	// 3. The cache still holds the document that can be compiled.
	after, _, aErr := store.Get("r7", idpmeta.KindOIDCDiscovery, wellKnown)
	if aErr != nil {
		t.Fatalf("the last-known-good document must survive a refused fetch: %v", aErr)
	}
	if !bytes.Equal(after, goodBytes) {
		t.Fatalf("the cache was replaced by a document the compile refuses:\n got %s\nwant %s", after, goodBytes)
	}

	// 4. And it is reported as the failure it is: failing, never stale-served.
	if st := idpMetadataState(); !st.Failing || st.StaleServed != 0 {
		t.Fatalf("a refused document must be counted failing and NOT stale-served, got %+v", st)
	}
}

// R7-D1b. This gate is BOTH halves and it is worth being precise about which,
// because they are usually different tests.
//
// As a DEFECT gate it pins the MIS-REPORTING half of R7-D1: with nothing cached,
// the pre-fix tree recorded the refused document as a FRESH acquisition —
// LastReason "fresh", LastSuccess advanced, no episode — while the provider did
// not go live, so the operator's only signal said healthy. It was verified
// failing against the verbatim pre-fix block for exactly that reason.
//
// As a CONTROL it pins that the refusal still happens at all. The cheapest way
// to pass R7-D1 is to stop refusing the document, which would reopen the
// browser-redirect-to-internal path round 3 closed; with no fallback available,
// failing closed is the only correct outcome.
func TestChaos87_PrivateAuthzEndpointStillFailsClosedWithNoCache(t *testing.T) {
	chaos87Env(t)
	ssrf.CacheStore("authz-private-r7b.invalid", true)

	idp := newChaos87OIDCServer(t, "authz-private-r7b.invalid")
	idp.serveBad.Store(true)

	if _, _, err := fetchOIDCDiscovery("r7b", idp.srv.URL); err == nil {
		t.Fatal("a private authorization_endpoint with no cached fallback must refuse the compile")
	}
	if st := idpMetadataState(); !st.Failing {
		t.Fatalf("the refusal must open an episode so it is visible, got %+v", st)
	}
}

// chaos87RepointSetup leaves profile "corp" LIVE on source A, serving A's cached
// document, with an open failure episode for A — the state a repoint arrives
// into. Package-level rather than a closure inside the gate: gocognit charges
// each branch by its nesting depth, and these three live two closures deep.
func chaos87RepointSetup(t *testing.T) (sourceA string, healthyB *chaos87IdP) {
	t.Helper()
	chaos87Env(t)
	a := newChaos87IdP(t)
	b := newChaos87IdP(t)

	// A is healthy first, so the profile is REGISTERED and live with a cached
	// document...
	if err := idpRegistry.Upsert(chaos87Profile("corp", a.URL())); err != nil {
		t.Fatalf("initial upsert against a healthy source: %v", err)
	}
	// ...then A stops answering, and a recompile degrades to its cache, which is
	// what opens A's episode while the profile stays live.
	a.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", a.URL())); err != nil {
		t.Fatalf("stale recompile must succeed from cache: %v", err)
	}
	if !idpMetadataHasEpisode("corp", chaos87Ref(a.URL())) {
		t.Fatal("setup: source A must carry an open episode")
	}
	return a.URL(), b
}

// chaos87WantEpisode / chaos87WantNoEpisode keep the assertion branches out of
// the gate bodies for the same reason.
func chaos87WantEpisode(t *testing.T, profileID, source, why string) {
	t.Helper()
	if !idpMetadataHasEpisode(profileID, chaos87Ref(source)) {
		t.Fatal(why)
	}
}

func chaos87WantNoEpisode(t *testing.T, profileID, source, why string) {
	t.Helper()
	if idpMetadataHasEpisode(profileID, chaos87Ref(source)) {
		t.Fatal(why)
	}
}

func chaos87WantNotFailing(t *testing.T, why string) {
	t.Helper()
	if st := idpMetadataState(); st.Failing {
		t.Fatalf("%s: %+v", why, st)
	}
}

func chaos87WantErr(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil {
		t.Fatal(why)
	}
}

// R7-D2 (P2, defect). A COMMITTED REPOINT MUST RETIRE THE SUPERSEDED SOURCE'S
// EPISODE.
//
// Round 6 keyed episodes by (profile, SOURCE), which fixed the REFUSAL path and
// left the COMMIT path leaking: a live profile serving cached metadata from
// source A carries an open episode for A, and a successful edit to a healthy
// source B clears only B's key. Nothing in the process fetches A any more, so
// A's episode can never be cleared by evidence — it ages past the degradation
// threshold and the (now unconditional) watchdog pages for a source that is no
// longer configured.
func TestChaos87_CommittedRepointRetiresThePreviousSourcesEpisode(t *testing.T) {
	t.Run("Upsert", func(t *testing.T) {
		sourceA, healthyB := chaos87RepointSetup(t)
		if err := idpRegistry.Upsert(chaos87Profile("corp", healthyB.URL())); err != nil {
			t.Fatalf("repoint to a healthy source: %v", err)
		}
		chaos87WantNoEpisode(t, "corp", sourceA,
			"the superseded source's episode must be retired on commit — nothing fetches it any more, "+
				"so it can never be cleared by evidence and will page forever")
		chaos87WantNoEpisode(t, "corp", healthyB.URL(),
			"the newly published healthy source must carry no episode")
		chaos87WantNotFailing(t, "no episode must survive a fully healthy repoint")
	})

	t.Run("ReplaceAll", func(t *testing.T) {
		sourceA, healthyB := chaos87RepointSetup(t)
		if err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("corp", healthyB.URL())}); err != nil {
			t.Fatalf("snapshot repoint to a healthy source: %v", err)
		}
		chaos87WantNoEpisode(t, "corp", sourceA,
			"ReplaceAll has the same retention gap as Upsert and must retire the superseded source too")
		chaos87WantNotFailing(t, "no episode must survive a fully healthy snapshot repoint")
	})

	// CONTROL: retire on COMMIT, never on ATTEMPT. A repoint whose candidate
	// cannot be compiled leaves the OLD configuration authoritative, so A is
	// still the source in service and its genuine outage episode must survive.
	t.Run("ControlRefusedRepointKeepsTheLiveSourcesEpisode", func(t *testing.T) {
		sourceA, _ := chaos87RepointSetup(t)
		deadB, _ := chaos87DeadTLSEndpoint(t)
		chaos87WantErr(t, idpRegistry.Upsert(chaos87Profile("corp", deadB)),
			"a repoint to an uncompilable source must be refused")
		chaos87WantEpisode(t, "corp", sourceA,
			"a REFUSED repoint must not retire the live source's episode — "+
				"source A is still what this profile fetches")
		chaos87WantNoEpisode(t, "corp", deadB,
			"the refused candidate must leave no episode of its own")
	})

	// CONTROL: a persist failure is not a commit either.
	t.Run("ControlUnpersistedRepointKeepsTheLiveSourcesEpisode", func(t *testing.T) {
		sourceA, healthyB := chaos87RepointSetup(t)
		idpRegistry.path = filepath.Join(t.TempDir(), "no-such-dir", "idp.json")
		chaos87WantErr(t, idpRegistry.Upsert(chaos87Profile("corp", healthyB.URL())),
			"a repoint that cannot be persisted must be refused")
		chaos87WantEpisode(t, "corp", sourceA,
			"an UNPERSISTED repoint must not retire the live source's episode")
	})

	// CONTROL: episodes are per (profile, source), so retiring one profile's
	// view of source A must not touch another profile's.
	t.Run("ControlAnotherProfilesEpisodeOnTheSameSourceSurvives", func(t *testing.T) {
		sourceA, healthyB := chaos87RepointSetup(t)
		noteIdPMetadataOutcome("other", chaos87Ref(sourceA), idpMetaUnavailable, fmt.Errorf("down"))
		if err := idpRegistry.Upsert(chaos87Profile("corp", healthyB.URL())); err != nil {
			t.Fatalf("repoint: %v", err)
		}
		chaos87WantEpisode(t, "other", sourceA,
			"another profile's episode on the same source must survive")
	})
}

// R7-D3 (P2, defect). ONE DERIVATION MEANS ONE STRING, NORMALISATION INCLUDED.
//
// Round 6 made oidcWellKnownURL the single derivation of the discovery URL —
// the fetch target, the cache key and the episode source — and left the
// trailing-slash normalisation OUTSIDE it, in fetchOIDCDiscovery. So for an
// issuer ending in "/" (which both admission gates accept, since neither
// normalises) the acquisition recorded its episode under one key while
// idpRemoteDocumentSource derived another, and a refused edit's cleanup looked
// up a key that never existed — round 6's own defect, one layer down.
func TestChaos87_IssuerTrailingSlashDerivesExactlyOneSource(t *testing.T) {
	// The derivation itself.
	for _, issuer := range []string{
		"https://idp.example.com",
		"https://idp.example.com/",
		"https://idp.example.com///",
	} {
		if got, want := oidcWellKnownURL(issuer), "https://idp.example.com/.well-known/openid-configuration"; got != want {
			t.Errorf("oidcWellKnownURL(%q) = %q, want %q", issuer, got, want)
		}
	}
	if oidcWellKnownURL("") != "" {
		t.Error("an empty issuer must derive an empty source")
	}

	// And the property it exists for: acquisition and cleanup must agree, so a
	// refused edit carrying a trailing-slash issuer leaves NO episode behind.
	chaos87Env(t)
	bad := &IdPProfile{
		ID: "slash", Name: "slash", Type: IdPTypeOIDC, Enabled: true,
		// ClientID is REQUIRED or NewOIDCFlowProvider refuses before it ever
		// calls fetchOIDCDiscovery — the first draft of this gate omitted it,
		// so no episode was ever recorded and the assertion below passed
		// against the defect it exists to catch. A gate that cannot reach the
		// code under test proves nothing.
		OIDC: &OIDCProfileConfig{
			Issuer:   "https://idp-that-does-not-resolve.invalid/",
			ClientID: "c",
		},
	}
	if err := idpRegistry.Upsert(bad); err == nil {
		t.Fatal("an unresolvable issuer with nothing cached must be refused")
	}
	// The episode the refused compile opened must be gone under EVERY spelling:
	// the acquisition records one key and the cleanup derives another, so
	// checking only one of them would miss the divergence in one direction.
	for _, source := range []string{
		"https://idp-that-does-not-resolve.invalid/.well-known/openid-configuration",
		"https://idp-that-does-not-resolve.invalid//.well-known/openid-configuration",
	} {
		if idpMetadataHasEpisode("slash", chaos87Ref(source)) {
			t.Errorf("a refused edit left an episode under %q", source)
		}
	}
	if st := idpMetadataState(); st.Failing {
		t.Fatalf("a refused edit must leave no episode — the cleanup key must match the one the "+
			"acquisition recorded, whatever the issuer's trailing slashes: %+v", st)
	}
}

// R7 WALL. The runbook quotes an event name and an `outcome="…"` token, and an
// operator builds log parsing and alert routing from exactly those strings — so
// they are a contract, not prose. CHAOS-69 learned this the expensive way: its
// runbook kept a pre-rework example naming a bound the emitter never printed,
// and the doc contradicted its own field list. Prose cannot be unit-tested but a
// QUOTED TOKEN can, so every one the runbook names must be one the code emits.
//
// It pins the CONTRACT, not the layout: which tokens the doc chooses to mention
// stays the author's call, and only their correctness is asserted.
func TestChaos87_RunbookQuotesOnlyRealLogTokens(t *testing.T) {
	// Both reads are anchored to pkgSourceDir(): a CWD-relative read picks up the
	// wrong file the moment any concurrent test calls os.Chdir, which is the class
	// TestTestFileReadsAreCWDIndependent exists to keep out, and it caught the
	// bare .go read here.
	//
	// The docs read had the IDENTICAL hazard and no pattern to catch it — that
	// wall matches a bare `os.ReadFile("x.go")` and `static/index.html`, not a
	// filepath.Join whose first element is a literal repo directory. Widening it
	// was tried and reverted: eleven pre-existing sites across other sweeps match
	// that shape, and some are reads relative to a temp dir the test deliberately
	// chdir'd into, so closing the gap needs per-site review rather than one
	// regexp. Recorded as a wall-coverage gap rather than papered over here;
	// every docs-reading test in this package otherwise already anchors, which is
	// the convention followed below.
	runbook, err := os.ReadFile(filepath.Join(pkgSourceDir(), "docs", "operator", "idp-metadata-availability.md")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read runbook: %v", err)
	}
	health, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_metadata_health.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read health plane: %v", err)
	}

	events := regexp.MustCompile(`IDP_METADATA_[A-Z_]+`).FindAllString(string(runbook), -1)
	if len(events) == 0 {
		t.Fatal("not vacuous: the runbook must name at least one log event")
	}
	seenEvent := map[string]bool{}
	for _, ev := range events {
		if seenEvent[ev] {
			continue
		}
		seenEvent[ev] = true
		if !bytes.Contains(health, []byte(ev)) {
			t.Errorf("the runbook names log event %q, which idp_metadata_health.go never emits", ev)
		}
	}

	valid := map[string]bool{
		string(idpMetaFresh):       true,
		string(idpMetaStale):       true,
		string(idpMetaUnavailable): true,
	}
	outcomes := regexp.MustCompile(`outcome="([a-z_]+)"`).FindAllStringSubmatch(string(runbook), -1)
	if len(outcomes) == 0 {
		t.Fatal("not vacuous: the runbook must quote at least one outcome token")
	}
	for _, m := range outcomes {
		if !valid[m[1]] {
			t.Errorf("the runbook quotes outcome=%q, which is not an idpMetadataOutcome value", m[1])
		}
	}
}

// ── Codex review round 8 ────────────────────────────────────────────────────

// R8-D1 (P1, defect). THE STALENESS CEILING MUST BE ENFORCED ON A LIVE PROVIDER,
// NOT ONLY AT COMPILE TIME.
//
// idpmeta.StaleMaxAge lives inside Store.Get, which is reached only from a
// compile — and on a steady-state node nothing recompiles: an unchanged CP
// snapshot skips ReplaceAll, the recovery loop considers only DARK profiles, and
// the degradation watchdog only alerted. So a provider compiled from cache stayed
// live INDEFINITELY on a document the runbook promises "stops being usable 7 days
// after it was fetched", which for SAML means continuing to trust a signing
// certificate the IdP has withdrawn.
//
// The watchdog now retires such a provider, making it dark — the same state a
// fresh boot past the ceiling produces — and hands it to the recovery loop.
func TestChaos87_StaleCeilingIsEnforcedOnALiveProvider(t *testing.T) {
	chaos87Env(t)

	const profile = "expired"
	source := chaos87Source(profile)

	// A provider live from a cached document fetched just inside the ceiling.
	noteIdPMetadataOutcome(profile, chaos87Ref(source), idpMetaStale, fmt.Errorf("endpoint down"))
	chaos87PublishCacheBuilt(profile, source, time.Now().Add(-idpmeta.StaleMaxAge+time.Hour))
	if got := idpStaleCeilingSweep(time.Now()); len(got) != 0 {
		t.Fatalf("a document still inside the ceiling must not be swept, got %+v", got)
	}

	// Past it, the provider is named for retirement exactly once.
	chaos87PublishCacheBuilt(profile, source, time.Now().Add(-idpmeta.StaleMaxAge-time.Minute))
	got := idpStaleCeilingSweep(time.Now())
	if len(got) != 1 || got[0].profileID != profile {
		t.Fatalf("a document past %s must be swept for retirement, got %+v", idpmeta.StaleMaxAge, got)
	}
	// ONE DOCUMENT, ONE ADJUDICATION — and since round 10 that is enforced at
	// CLAIM time, not at selection time. The sweep deliberately no longer
	// destroys the evidence it selects on: the retirement needs that stamp to
	// tell a still-stale provider from one a same-source refresh republished in
	// the sweep->lock window, and a selection that is never claimed (the profile
	// was deleted, say) must not silently consume it either.
	if again := idpStaleCeilingSweep(time.Now()); len(again) != 1 {
		t.Fatalf("selection is not adjudication: an unclaimed document stays selectable, got %+v", again)
	}
	if !idpClaimStaleServe(profile, source, got[0].servedAt) {
		t.Fatal("the stamp the sweep selected on must be claimable")
	}
	if after := idpStaleCeilingSweep(time.Now()); len(after) != 0 {
		t.Fatalf("a CLAIMED document must never be swept again, got %+v", after)
	}
	if idpClaimStaleServe(profile, source, got[0].servedAt) {
		t.Fatal("a claimed stamp must not be claimable twice")
	}
}

// chaos87CacheBuiltProvider is a provider built from a document the cache
// served, fetched at cachedAt — what a stale compile hands the publish sites.
type chaos87CacheBuiltProvider struct {
	chaos87StubProvider
	cachedAt   time.Time
	validUntil time.Time
}

func (p chaos87CacheBuiltProvider) servedDocumentCachedAt() time.Time   { return p.cachedAt }
func (p chaos87CacheBuiltProvider) servedDocumentValidUntil() time.Time { return p.validUntil }

// chaos87PublishCacheBuilt records, through the production publish seam, that
// the generation now PUBLISHED for profileID serves a cached document fetched at
// cachedAt. Since round 14 only a publication writes this evidence.
func chaos87PublishCacheBuilt(profileID, source string, cachedAt time.Time) {
	idpNotePublishedGeneration(profileID, source, chaos87CacheBuiltProvider{cachedAt: cachedAt})
}

// chaos87SeedStaleServe records the stale-serve stamp a ceiling sweep would
// select on, and returns it, so a gate can drive retireStaleProvider directly.
// Since round 10 the retirement CLAIMS this stamp atomically, so a gate that
// does not seed it is asserting against a retirement that can never fire.
func chaos87SeedStaleServe(profileID, source string) time.Time {
	served := time.Now().Add(-8 * 24 * time.Hour)
	// Mirror production: resolveIdPDocument records the STALE outcome (which
	// opens the fetch-health episode) and the publish site records the served
	// generation. Since round 14 these are separate records, and the ceiling
	// reads only the second.
	noteIdPMetadataOutcome(profileID, chaos87Ref(source), idpMetaStale, fmt.Errorf("seeded outage"))
	chaos87PublishCacheBuilt(profileID, source, served)
	return served
}

// R8-D1b (P1, defect, end to end). The registry must actually stop serving it,
// and must leave the profile ENABLED so the recovery loop owns it — retiring by
// disabling or deleting would discard the operator's configuration over an
// expired document.
func TestChaos87_RetiringAnExpiredProviderLeavesItDarkNotDeleted(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("setup: the provider must be live")
	}

	src := idpRemoteDocumentSource(chaos87Profile("corp", idp.URL()))
	served := chaos87SeedStaleServe("corp", src)
	if !idpRegistry.retireStaleProvider("corp", src, served) {
		t.Fatal("a live enabled profile must be retirable")
	}
	if idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("an expired provider must no longer be live — this is the fail-closed half: " +
			"serving it means trusting a signing key the IdP may have withdrawn")
	}
	if !idpRegistry.hasDarkEnabledProfile() {
		t.Fatal("the profile must be DARK (enabled, stored, no live provider) so the recovery loop owns it")
	}
	// The operator's configuration is untouched.
	found := false
	for _, p := range idpRegistry.All() {
		if p.ID == "corp" {
			found = true
			if !p.Enabled {
				t.Fatal("retiring must not disable the profile — the config is correct, the DOCUMENT expired")
			}
		}
	}
	if !found {
		t.Fatal("retiring must not delete the profile")
	}
	// Idempotent: a second retirement changes nothing.
	if idpRegistry.retireStaleProvider("corp", src, served) {
		t.Fatal("retiring an already-dark provider must report no change")
	}
}

// R9-D1 (P2, defect, Codex round 9). THE SOURCE IS PART OF THE RETIREMENT
// VERDICT. idpStaleCeilingSweep picks a victim under idpMetadata.mu and RELEASES
// it before retireStaleProvider takes r.mu — deliberately, since no subsystem
// may hold its own lock across a call into another's. An admin repoint lands in
// that window: Upsert publishes a HEALTHY provider for a NEW source, and an
// id-and-enabled check cannot tell it from the expired one it replaced, so the
// sweep deletes a provider that is serving correctly and browser SSO goes down
// for that profile until the recovery loop recompiles it.
//
// Verified failing against the reintroduced pre-fix shape (retireStaleProvider
// taking profileID alone): the replacement provider is deleted and
// HasEnabledInteractiveProvider reports false.
func TestChaos87_RetirementIsRefusedAfterARepoint(t *testing.T) {
	chaos87Env(t)
	oldIdP := newChaos87IdP(t)
	newIdP := newChaos87IdP(t)

	// Live on the OLD source, and that is the source the sweep would select.
	if err := idpRegistry.Upsert(chaos87Profile("corp", oldIdP.URL())); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	expired := idpRemoteDocumentSource(chaos87Profile("corp", oldIdP.URL()))
	if expired == "" {
		t.Fatal("setup: the victim source must be derivable")
	}

	// The repoint the sweep cannot see, because it already let go of its lock.
	if err := idpRegistry.Upsert(chaos87Profile("corp", newIdP.URL())); err != nil {
		t.Fatalf("repoint upsert: %v", err)
	}
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("setup: the replacement provider must be live before the stale sweep runs")
	}

	expiredServed := chaos87SeedStaleServe("corp", expired)
	if idpRegistry.retireStaleProvider("corp", expired, expiredServed) {
		t.Fatal("a retirement selected for the PREVIOUS source must not delete the provider " +
			"published for the new one — the expired document is not what this profile serves")
	}
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("the healthy replacement provider must still be live")
	}
	if idpRegistry.hasDarkEnabledProfile() {
		t.Fatal("the profile must not be dark — nothing was wrong with it")
	}

	// CONTROL: the cheapest way to pass the above is to stop retiring at all,
	// which would delete round 8's whole enforcement of the staleness ceiling.
	// A victim naming the source STILL IN SERVICE must retire exactly as before.
	inService := idpRemoteDocumentSource(chaos87Profile("corp", newIdP.URL()))
	inServiceServed := chaos87SeedStaleServe("corp", inService)
	if !idpRegistry.retireStaleProvider("corp", inService, inServiceServed) {
		t.Fatal("a victim naming the source actually in service must still retire the provider")
	}
	if idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("the ceiling must still be enforced for the source in service")
	}
}

// R10-D1 (P2, defect, Codex round 10). A SAME-SOURCE REFRESH HAS THE SAME
// SOURCE AND A DIFFERENT GENERATION. Round 9 closed the REPOINT case by
// comparing sources, which cannot see a profile that was re-fetched from the
// SAME endpoint inside the sweep->lock window: the comparison passes and a
// freshly-compiled, healthy provider is deleted, taking SSO dark until the
// recovery loop runs.
//
// The stale-serve stamp is the generation token — a fresh compile for this
// (profile, source) deletes the episode carrying it — so the retirement claims
// that exact stamp atomically instead of comparing anything.
//
// Verified failing against round 9's source-only shape: the refreshed provider
// was deleted and HasEnabledInteractiveProvider reported false.
func TestChaos87_RetirementIsRefusedAfterASameSourceRefresh(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("initial upsert: %v", err)
	}
	src := idpRemoteDocumentSource(chaos87Profile("corp", idp.URL()))
	served := chaos87SeedStaleServe("corp", src)

	// The window: a SAME-source Upsert re-fetches fresh metadata and publishes a
	// new healthy provider. Round 9's source comparison cannot distinguish this.
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("same-source refresh upsert: %v", err)
	}
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("setup: the refreshed provider must be live before the retirement runs")
	}

	if idpRegistry.retireStaleProvider("corp", src, served) {
		t.Fatal("a retirement selected before a SAME-source refresh must not delete the " +
			"provider that refresh published — the expired document is not what it serves")
	}
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("the freshly-refreshed provider must still be live")
	}
	if idpRegistry.hasDarkEnabledProfile() {
		t.Fatal("the profile must not be dark — its document was just fetched successfully")
	}
}

// R10-C1 (CONTROL). The cheapest way to pass R10-D1 is to stop retiring, which
// would delete round 8's enforcement of the staleness ceiling outright. A stamp
// that IS still the current evidence must retire exactly as before.
func TestChaos87_CurrentStaleEvidenceStillRetires(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	src := idpRemoteDocumentSource(chaos87Profile("corp", idp.URL()))
	served := chaos87SeedStaleServe("corp", src)

	if !idpRegistry.retireStaleProvider("corp", src, served) {
		t.Fatal("a victim whose stale-serve stamp is still current must retire the provider")
	}
	if idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("the ceiling must still be enforced")
	}
	// And the evidence is CONSUMED: one document, one adjudication.
	if idpClaimStaleServe("corp", src, served) {
		t.Fatal("a claimed stale-serve stamp must not be claimable twice")
	}
}

// R8-D1c (P1, defect). RETIRING IS ONLY SAFE BECAUSE RECOVERY IS RE-ARMED.
// runIdPRecoveryLoop RETURNS once nothing is dark and was started once at boot,
// so a retirement would otherwise leave SSO down with nothing retrying it —
// strictly worse than the expired document. The watchdog therefore re-arms while
// anything is dark, and the arming is single-flighted.
func TestChaos87_RecoveryIsReArmedAndSingleFlighted(t *testing.T) {
	chaos87Env(t)

	idpRecoveryRunning.Store(false)
	t.Cleanup(func() { idpRecoveryRunning.Store(false) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := &atomic.Int64{}
	release := make(chan struct{})
	prevArm := idpArmRecovery
	idpArmRecovery = func(context.Context) {
		if !idpRecoveryRunning.CompareAndSwap(false, true) {
			return
		}
		started.Add(1)
		go func() { <-release; idpRecoveryRunning.Store(false) }()
	}
	t.Cleanup(func() { idpArmRecovery = prevArm })

	for i := 0; i < 5; i++ {
		idpArmRecovery(ctx)
	}
	if got := started.Load(); got != 1 {
		t.Fatalf("arming must be single-flighted: %d loops started, want 1", got)
	}
	close(release)
}

// R8-D1c CONTROL. The production arming must really start the loop, or every
// assertion above passes against a no-op. Verified by observing the guard flip.
func TestChaos87_ProductionArmingActuallyStartsTheLoop(t *testing.T) {
	chaos87Env(t)
	idpRecoveryRunning.Store(false)
	t.Cleanup(func() { idpRecoveryRunning.Store(false) })

	// Nothing is dark in this registry, so the loop returns immediately; what is
	// asserted is that arming RAN it — the guard must return to false on its own.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	armIdPRecoveryLoop(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !idpRecoveryRunning.Load() {
			return // the loop ran and released the guard
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("armIdPRecoveryLoop did not run the loop (the guard never cleared)")
}

// R8-D1 CONTROL. A provider live from a FRESH fetch must NEVER be retired,
// however old the cached copy beside it is. Retiring on cache age alone would
// take SSO down every 7 days on a completely healthy fleet — a self-inflicted
// outage far worse than the defect.
//
// Round 13 moved what clears the evidence: it is the PUBLICATION of a
// freshly-built generation, no longer the fetch alone (a fetch whose generation
// is never published must not rescue the one still in service — R14-D1).
func TestChaos87_AHealthyLiveProviderIsNeverRetired(t *testing.T) {
	chaos87Env(t)

	const profile = "healthy"
	source := chaos87Source(profile)
	// It once served a very old cached document...
	noteIdPMetadataOutcome(profile, chaos87Ref(source), idpMetaStale, fmt.Errorf("was down"))
	chaos87PublishCacheBuilt(profile, source, time.Now().Add(-10*idpmeta.StaleMaxAge))
	// ...and has since fetched successfully AND published that generation.
	noteIdPMetadataOutcome(profile, chaos87Ref(source), idpMetaFresh, nil)
	idpNotePublishedGeneration(profile, source, chaos87CacheBuiltProvider{})

	if got := idpStaleCeilingSweep(time.Now()); len(got) != 0 {
		t.Fatalf("a provider serving a FRESH document must never be retired, got %+v", got)
	}
}

// R8-D2 (P2, defect). EVERY ABORT ROLLS BACK EVERY CANDIDATE'S EPISODE.
//
// ReplaceAll is all-or-nothing, but its two in-loop abort paths discarded only
// the profile that failed. A snapshot that compiled an earlier changed-source
// candidate from stale cache — opening an episode for a source that is about to
// be rejected with the rest of the snapshot — then left that episode behind to
// age into a degradation alert for a configuration nobody ever ran. The rule was
// already written on the persist branch and applied to one of three paths.
func TestChaos87_AbortedSnapshotRollsBackEveryCandidatesEpisode(t *testing.T) {
	for _, tc := range []struct {
		name string
		bad  *IdPProfile
	}{
		{"validation", &IdPProfile{ID: "bad", Name: "bad", Type: IdPTypeSAML, Enabled: true,
			SAML: &SAMLProfileConfig{}}}, // neither metadata_url nor metadata_xml
		{"compile", nil}, // filled in below with an unreachable source
	} {
		t.Run(tc.name, func(t *testing.T) {
			chaos87Env(t)

			// The candidate whose episode leaks must have a CHANGED source: an
			// episode for the source ALREADY IN SERVICE is a genuine outage
			// signal and must survive a refusal (rounds 6/7), so only a
			// repointed candidate's episode is speculative.
			//
			// oldSrc is cached and then taken down; the profile is left live on
			// newSrc, which stays healthy — so after the refusal there is no
			// legitimate episode anywhere and any survivor is the leak.
			oldIdP := newChaos87IdP(t)
			if err := idpRegistry.Upsert(chaos87Profile("first", oldIdP.URL())); err != nil {
				t.Fatalf("seed against the old source: %v", err)
			}
			newIdP := newChaos87IdP(t)
			if err := idpRegistry.Upsert(chaos87Profile("first", newIdP.URL())); err != nil {
				t.Fatalf("move to the new source: %v", err)
			}
			oldIdP.down.Store(true) // cached, unreachable, and NOT in service

			bad := tc.bad
			if bad == nil {
				deadURL, _ := chaos87DeadTLSEndpoint(t)
				bad = chaos87Profile("bad", deadURL)
			}
			// The snapshot repoints "first" BACK to the dead-but-cached source —
			// which stale-compiles and opens a speculative episode — and then
			// fails on "bad", rejecting the whole snapshot.
			err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("first", oldIdP.URL()), bad})
			if err == nil {
				t.Fatal("the snapshot must be rejected")
			}
			if idpMetadataHasEpisode("first", chaos87Ref(oldIdP.URL())) {
				t.Fatal("the earlier candidate's speculative episode survived an aborted snapshot — " +
					"its source was never published, so it pages for a configuration nobody ran")
			}
			if st := idpMetadataState(); st.Failing {
				t.Fatalf("a REJECTED snapshot must leave no candidate's episode behind — "+
					"nothing it compiled entered service, so any surviving episode pages for a "+
					"configuration that was never published: %+v", st)
			}
		})
	}
}

// R8-D1 WALL. The sweep, the retirement and the re-arming are worthless unless
// the watchdog actually invokes them, and that is the one thing no behavioural
// gate here can observe: the interval is a constant and a loop that was never
// wired looks exactly like a healthy one with nothing to do (round 5's
// "a start that never happens cannot be seen behaviourally", one mechanism over).
//
// It pins the CALLS, not their arrangement, so the body stays free to change.
func TestChaos87_WatchdogEnforcesTheCeilingAndReArmsRecovery(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_metadata_health.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read health plane: %v", err)
	}
	body := string(src)
	extract := func(decl string) string {
		t.Helper()
		start := strings.Index(body, decl)
		if start < 0 {
			t.Fatalf("%s not found — rename it and this wall must be updated with it", decl)
		}
		end := strings.Index(body[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("could not delimit the body of %s", decl)
		}
		return body[start : start+end]
	}

	// CHAOS-118 split the tick body into idpMetadataDegradationWatchdogRound so
	// the detached loop has a single panic-guarded call (an unrecovered panic in
	// any goroutine terminates the gateway). The enforcement therefore lives in
	// the ROUND, and the loop's job is to keep calling it — so this wall pins
	// the whole chain rather than one function, which is stricter than before:
	// moving the calls out of the round no longer satisfies it, and neither does
	// a loop that stops invoking the round.
	loop := extract("func runIdPMetadataDegradationWatchdog(")
	if !strings.Contains(loop, "idpMetadataDegradationWatchdogRound(") {
		t.Error("the watchdog loop no longer invokes its round — the ticker would run no enforcement at all")
	}
	fn := extract("func idpMetadataDegradationWatchdogRound(")

	for _, must := range []string{
		"idpMetadataDegradationSweep(", // still alerts
		"idpStaleCeilingSweep(",        // enforces idpmeta.StaleMaxAge on live providers
		"idpRetireStaleProvider(",      // acts on the verdict
		"idpAnyProfileDark(",           // supervises
		"idpArmRecovery(",              // gives a retired provider a way back
	} {
		if !strings.Contains(fn, must) {
			t.Errorf("the watchdog round no longer calls %s — detection without enforcement is what round 8 found, "+
				"and a retirement without re-arming leaves SSO down with nothing retrying it", must)
		}
	}
}

// ── ROUND 12: a superseded recovery attempt must not leave an episode ────────

// chaos87RecoveryCandidate returns the (generation, candidate) pair the recovery
// loop would work with for id, taken from the live registry exactly as the loop
// takes it.
func chaos87RecoveryCandidate(reg *IdPRegistry, id string) darkCandidate {
	for _, dc := range reg.darkEnabledProfiles() {
		if dc.candidate != nil && dc.candidate.ID == id {
			return dc
		}
	}
	return darkCandidate{}
}

// chaos87SeedDarkProfile installs one enabled-but-dark remote profile on the
// registry chaos87Env already swapped in, and returns the recovery candidate.
func chaos87SeedDarkProfile(t *testing.T, id string) darkCandidate {
	t.Helper()
	idpRegistry.mu.Lock()
	idpRegistry.profiles = []*IdPProfile{chaos87Profile(id, chaos87Source(id))}
	idpRegistry.mu.Unlock()
	dc := chaos87RecoveryCandidate(idpRegistry, id)
	if dc.candidate == nil {
		t.Fatal("precondition: the profile must be dark and enabled")
	}
	return dc
}

// ROUND 12 P2 (DEFECT GATE). The recovery compile runs without r.mu, so an admin
// delete/disable/repoint can commit while it is in flight. The committed
// mutation's own cleanup runs BEFORE the late failure records its episode, so
// without a failure-path re-check that episode describes a source nothing
// fetches: unclearable by evidence, it ages past idpMetadataDegradedAfter and
// the unconditional watchdog pages indefinitely for a configuration the operator
// removed.
//
// Verified FAILING against the pre-fix shape (a bare `continue`).
func TestChaos87_SupersededRecoveryFailureLeavesNoEpisode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(id string)
	}{
		{"profile deleted mid-compile", func(string) {
			idpRegistry.mu.Lock()
			idpRegistry.profiles = nil
			idpRegistry.mu.Unlock()
		}},
		{"profile disabled mid-compile", func(id string) {
			disabled := chaos87Profile(id, chaos87Source(id))
			disabled.Enabled = false
			idpRegistry.mu.Lock()
			idpRegistry.profiles = []*IdPProfile{disabled}
			idpRegistry.mu.Unlock()
		}},
		{"profile repointed mid-compile", func(id string) {
			idpRegistry.mu.Lock()
			idpRegistry.profiles = []*IdPProfile{chaos87Profile(id, "https://elsewhere.invalid/document")}
			idpRegistry.mu.Unlock()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chaos87Env(t)
			const id = "corp"
			src := chaos87Source(id)
			dc := chaos87SeedDarkProfile(t, id)

			// The compile is in flight; the admin mutation commits and runs its
			// own cleanup, exactly as retireEpisodeAfterCommit would.
			tc.after(id)
			forgetIdPMetadataEpisodeForSource(id, chaos87Ref(src))

			// Now the late failure lands, opening an episode for a source that is
			// no longer authoritative.
			noteIdPMetadataOutcome(id, chaos87Ref(src), idpMetaUnavailable, fmt.Errorf("late failure"))
			if !idpMetadataState().Failing {
				t.Fatal("precondition: the late failure must have opened an episode")
			}

			discardSupersededRecoveryEpisode(dc)

			if idpMetadataState().Failing {
				t.Fatalf("a superseded recovery failure left an episode for %q, which "+
					"nothing fetches any more — it can never be cleared by evidence "+
					"and the watchdog will page for it indefinitely", src)
			}
		})
	}
}

// ROUND 12 CONTROL. The cheapest way to pass the gate above is to discard the
// episode unconditionally, which would erase an ONGOING outage's signal on every
// failed recovery attempt — rounds 6/7/9/10's rule, and strictly worse than the
// leak being fixed, since culvert_idp_metadata_degraded could then never reach
// its threshold for exactly the profile the loop is retrying.
func TestChaos87_StillAuthoritativeRecoveryFailureKeepsItsEpisode(t *testing.T) {
	chaos87Env(t)
	const id = "corp"
	src := chaos87Source(id)
	dc := chaos87SeedDarkProfile(t, id)

	// Nothing changed: the same source is still what this profile fetches.
	noteIdPMetadataOutcome(id, chaos87Ref(src), idpMetaUnavailable, fmt.Errorf("still down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the failure must have opened an episode")
	}

	discardSupersededRecoveryEpisode(dc)

	if !idpMetadataState().Failing {
		t.Fatal("the source is STILL in service, so its episode is a live outage " +
			"signal and must survive a failed recovery attempt")
	}
}

// A same-source REPUBLISH is not a supersession (Codex P2). Episodes are keyed
// by (profile, document ref), so a recovery attempt for an older generation
// must keep an episode the newer generation still owns because it depends on
// the same document. The earlier predicate compared generation pointers and
// deleted it, resetting the newer provider's degradation clock and alert latch.
func TestChaos87_SameSourceRepublishKeepsTheEpisode(t *testing.T) {
	chaos87Env(t)
	const id = "corp"
	src := chaos87Source(id)
	dc := chaos87SeedDarkProfile(t, id)

	// An admin Upsert publishes a NEWER generation for the same source while
	// the recovery compile is in flight.
	idpRegistry.mu.Lock()
	idpRegistry.profiles = []*IdPProfile{chaos87Profile(id, src)}
	idpRegistry.mu.Unlock()

	noteIdPMetadataOutcome(id, chaos87Ref(src), idpMetaUnavailable, fmt.Errorf("still down"))
	if !idpMetadataState().Failing {
		t.Fatal("precondition: the failure must have opened an episode")
	}

	discardSupersededRecoveryEpisode(dc)

	if !idpMetadataState().Failing {
		t.Fatal("the newer generation still fetches the same source, so the episode is its live " +
			"outage signal and must survive the older generation's failed recovery")
	}
}

// A revalidation that falls back to the SAME cached document must not leave an
// episode behind for a profile disabled while the fetch was in flight (Codex
// P2). The disable's own cleanup ran before the late 503 reopened the episode,
// and nothing fetches for a disabled profile, so the watchdog would page for it.
func TestChaos87_StaleRevalidationAfterADisableLeavesNoEpisode(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	idp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("upsert during the outage must publish from cache: %v", err)
	}
	if !idpRegistry.hasCacheServingProfile() {
		t.Fatal("setup: the live provider must be serving from cache")
	}

	release := idp.holdRequests()
	defer release()
	before := idp.hits.Load()
	done := make(chan struct{})
	go func() {
		defer close(done)
		revalidateCacheServingProviders()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for idp.hits.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("the revalidation fetch never reached the IdP")
		}
		time.Sleep(5 * time.Millisecond)
	}

	disabled := chaos87Profile("corp", idp.URL())
	disabled.Enabled = false
	if err := idpRegistry.Upsert(disabled); err != nil {
		t.Fatalf("disable: %v", err)
	}
	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("revalidation did not finish")
	}

	if idpMetadataState().Failing {
		t.Fatal("a stale revalidation that completed after the profile was disabled left an episode " +
			"nothing will ever clear — the watchdog would page for a provider no longer in service")
	}
}

// THE CONTROL for the gate above, and it closes a measured hole. The cheapest
// wrong fix for that defect is to forget UNCONDITIONALLY on the non-adopting
// branch, and with that mutation in place the entire suite still passed: every
// gate above is satisfied by a revalidation that deletes the episode whether or
// not the profile is still in service. But falling back to the same cached
// document is the ORDINARY outcome on every watchdog tick while an IdP is down,
// so an unconditional discard erases precisely the degradation signal this
// subsystem exists to raise — a silent failure, and strictly worse than the
// leaked episode it would be fixing. The discard must stay guarded, which is
// only meaningful because the guard now asks document-source ownership
// (TestChaos87_SameSourceRepublishKeepsTheEpisode).
func TestChaos87_NonAdoptingRevalidationKeepsALiveEpisode(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	idp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("upsert during the outage must publish from cache: %v", err)
	}
	if !idpRegistry.hasCacheServingProfile() {
		t.Fatal("setup: the live provider must be serving from cache")
	}
	if !idpMetadataState().Failing {
		t.Fatal("setup: the outage must have opened an episode")
	}

	// Nothing changes underneath: the profile is still enabled on this source,
	// the IdP is still down, and the revalidation falls back to the same cache.
	revalidateCacheServingProviders()

	if !idpMetadataState().Failing {
		t.Fatal("the profile is still in service and still degraded on this exact document, so its episode " +
			"is a LIVE outage signal: discarding it here silences the alert on every watchdog tick")
	}
}

// ── ROUND 13: a negative cache age is EXPIRED on the live-provider path too ───

// ROUND 13 P2 (DEFECT GATE). idpmeta.Get already refuses a negative age — the
// store's own rule, CHAOS-61's "a negative age is stale, never maximally fresh".
// idpStaleCeilingSweep is the LIVE-PROVIDER half of the same ceiling and read it
// naively, so a wall clock stepping backwards after a provider began serving
// cache put the age comfortably under StaleMaxAge and the provider kept trusting
// possibly-withdrawn SAML signing material until the clock caught up.
//
// Verified FAILING against the pre-fix condition (`age < idpmeta.StaleMaxAge`).
func TestChaos87_NegativeCacheAgeIsRetired(t *testing.T) {
	chaos87Env(t)
	const id = "corp"
	src := chaos87Source(id)

	served := chaos87SeedStaleServe(id, src)

	// The clock steps BACKWARDS past the moment the document was fetched.
	rolledBack := served.Add(-time.Hour)
	victims := idpStaleCeilingSweep(rolledBack)

	var found bool
	for _, v := range victims {
		if v.profileID == id && v.source == src {
			found = true
		}
	}
	if !found {
		t.Fatalf("a NEGATIVE age (clock rolled back past the fetch time) was treated as "+
			"comfortably under the %s ceiling, so the live provider keeps serving a "+
			"document whose signing material may have been withdrawn", idpmeta.StaleMaxAge)
	}
}

// ROUND 13 CONTROL. The cheapest way to pass the gate above is to retire on every
// age, which would take SSO down on every sweep for every provider serving a
// perfectly fresh cached document — round 8's control, and far worse than a clock
// rollback.
func TestChaos87_FreshCacheAgeIsNotRetired(t *testing.T) {
	chaos87Env(t)
	const id = "corp"
	src := chaos87Source(id)

	served := chaos87SeedStaleServe(id, src)

	// Well inside the ceiling, clock moving forward as normal.
	victims := idpStaleCeilingSweep(served.Add(time.Minute))
	for _, v := range victims {
		if v.profileID == id && v.source == src {
			t.Fatal("a document fetched a minute ago is inside the ceiling and must " +
				"NOT be retired — retiring it would take SSO down on a healthy fleet")
		}
	}
}

// ── ROUND 14: the SERVED generation is not the FETCHED one ───────────────────

// R14-D1 (P1, defect, Codex round 14). A FETCH IS NOT A PUBLICATION.
//
// The stale-serve evidence the ceiling watchdog enforces idpmeta.StaleMaxAge
// with used to live on the fetch-health episode, and a successful fetch deletes
// that episode. So an admin edit that fetched FRESH metadata and then failed to
// SAVE destroyed the evidence for the provider that stayed in service — the old
// generation, still built from the cached document — and it was never retired:
// for SAML, a signing certificate the IdP may have withdrawn trusted forever.
//
// The served generation is now recorded only where a generation is PUBLISHED,
// so a failed save leaves the old generation's evidence untouched and it ages
// toward the ceiling and retires on schedule.
func TestChaos87_FailedSaveKeepsTheServedGenerationsCeiling(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	src := idpRemoteDocumentSource(chaos87Profile("corp", idp.URL()))

	// Cache a document, then publish a generation built FROM that cache.
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("seed: %v", err)
	}
	idp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("stale-serving generation: %v", err)
	}
	past := time.Now().Add(idpmeta.StaleMaxAge + time.Hour)
	if got := idpStaleCeilingSweep(past); len(got) != 1 {
		t.Fatalf("setup: the cache-built generation must be subject to the ceiling, got %+v", got)
	}

	// The IdP answers again, the edit fetches FRESH metadata — and the save fails,
	// so the OLD, cache-built generation stays in service.
	idp.down.Store(false)
	idpRegistry.path = filepath.Join(t.TempDir(), "no-such-dir", "idp.json")
	chaos87WantErr(t, idpRegistry.Upsert(chaos87Profile("corp", idp.URL())),
		"an update that cannot be persisted must be refused")
	if !idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("setup: the old generation must still be live after the failed save")
	}

	got := idpStaleCeilingSweep(past)
	if len(got) != 1 || got[0].profileID != "corp" || got[0].source != src {
		t.Fatalf("a fetch whose generation was never published must not erase the served "+
			"generation's ceiling evidence — the cache-built provider would be trusted forever, got %+v", got)
	}
	if !idpRegistry.retireStaleProvider(got[0].profileID, got[0].source, got[0].servedAt) {
		t.Fatal("the still-served cache-built generation must retire at the ceiling")
	}
	if idpRegistry.HasEnabledInteractiveProvider() {
		t.Fatal("the expired generation must no longer be live")
	}
}

// R14-C1 (CONTROL). The cheapest way to pass R14-D1 is to never clear the
// evidence, which would retire a healthy fleet every seven days. A SUCCESSFUL
// save of a freshly-fetched generation must clear it.
func TestChaos87_SuccessfulFreshPublishClearsTheCeiling(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("seed: %v", err)
	}
	idp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("stale-serving generation: %v", err)
	}
	past := time.Now().Add(idpmeta.StaleMaxAge + time.Hour)
	if got := idpStaleCeilingSweep(past); len(got) != 1 {
		t.Fatalf("setup: the cache-built generation must be subject to the ceiling, got %+v", got)
	}
	idp.down.Store(false)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("fresh publish: %v", err)
	}
	if got := idpStaleCeilingSweep(past); len(got) != 0 {
		t.Fatalf("a PUBLISHED fresh generation must not be retired, got %+v", got)
	}
}

// TestChaos87_EveryInteractiveProviderIsBoundToTheCeiling is a STRUCTURAL WALL
// over the PAIR, not over either instance (Codex round 15, self-found while
// reviewing round 14).
//
// idpServedDocumentAger is unexported and satisfied IMPLICITLY, so the
// staleness ceiling's only link to a provider is a type assertion that fails
// SILENTLY and FAIL-OPEN: idpServedEntry returns !ok, the publish site DELETES
// the record, and the profile is exempt from idpmeta.StaleMaxAge forever.
// Measured against this tree before the fix: renaming
// OIDCFlowProvider.servedDocumentCachedAt left `go build ./...` clean and the
// WHOLE root suite green (428 s, every test), while every OIDC profile stopped
// being retired. The compile-time assertions in idp_metadata_health.go make
// that a build failure for the two providers that exist today; this wall is
// what makes it a failure for a THIRD interactive type nobody has written yet.
//
// It derives the type list from IdPType.Interactive() rather than hard-coding
// two names, because a hand-list is exactly how this sweep's four earlier
// one-of-two-paths findings survived. A new interactive IdPType either gets an
// assertion or fails here.
func TestChaos87_EveryInteractiveProviderIsBoundToTheCeiling(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "auth_idp.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read auth_idp.go: %v", err)
	}

	// 1. Every declared IdPType, taken from source so a new constant is seen.
	declRe := regexp.MustCompile(`(?m)^\s*(IdPType[A-Za-z]+)\s+IdPType\s*=\s*"([a-z]+)"`)
	decls := declRe.FindAllStringSubmatch(string(src), -1)
	if len(decls) < 3 {
		t.Fatalf("IdPType constant scan found %d declarations, expected at least the shipped 3 — the wall has gone vacuous", len(decls))
	}

	// 2. compileIdPProfileAt is the ONE dispatch from a type to a provider
	//    (compileIdPProfile delegates to it with a nil epoch), so the
	//    constructor it names for each type is the authority on which concrete
	//    type goes live. Reading it keeps this wall honest if the dispatch
	//    changes.
	compile := chaos87FuncSource(t, string(src), "func compileIdPProfileAt(")
	ctorRe := regexp.MustCompile(`case (IdPType[A-Za-z]+):`)
	if len(ctorRe.FindAllString(compile, -1)) < 3 {
		t.Fatalf("compileIdPProfileAt no longer dispatches on IdPType constants — the wall cannot map a type to its provider")
	}

	health, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_metadata_health.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read idp_metadata_health.go: %v", err)
	}

	checkedInteractive := 0
	for _, d := range decls {
		constName, literal := d[1], d[2]
		if !IdPType(literal).Interactive() {
			// LDAP is deliberately never interactive and fetches no remote
			// document, so it is correctly exempt — pinned below so that
			// "exempt" can never quietly grow to include a browser protocol.
			continue
		}
		checkedInteractive++

		// The constructor named for this type in compileIdPProfileAt: either
		// New<Provider>(p) or new<Provider>At(p, gen).
		armRe := regexp.MustCompile(`case ` + regexp.QuoteMeta(constName) + `:[\s\S]*?return (?:New|new)([A-Za-z]+?)(?:At)?\(p[,)]`)
		m := armRe.FindStringSubmatch(compile)
		if m == nil {
			t.Fatalf("interactive type %s: compileIdPProfileAt has no `return New…(p)` / `return new…At(p, gen)` arm; cannot identify the provider bound to the ceiling", constName)
		}
		provType := m[1] // e.g. SAMLProvider

		// A compile-time assertion for that concrete type must exist, so a
		// rename or deletion of servedDocumentCachedAt is a BUILD failure
		// rather than a silently unenforced ceiling.
		want := `_ idpServedDocumentAger = (*` + provType + `)(nil)`
		if !strings.Contains(string(health), want) {
			t.Fatalf("interactive type %s compiles to *%s, but idp_metadata_health.go carries no compile-time assertion %q.\n"+
				"Without it, renaming or deleting servedDocumentCachedAt on that provider compiles cleanly and idpServedEntry "+
				"silently returns !ok, deleting the served-generation record and exempting every profile of this type from "+
				"idpmeta.StaleMaxAge — a possibly-withdrawn signing key trusted indefinitely, with no metric, log or counter.",
				constName, provType, want)
		}
	}

	if checkedInteractive < 2 {
		t.Fatalf("wall checked only %d interactive types; the shipped tree has 2 (oidc, saml) — the derivation has gone vacuous", checkedInteractive)
	}
}

// TestChaos87_LDAPIsDeliberatelyExemptFromTheCeiling is the CONTROL for the
// wall above. The cheapest way to pass it is to assert the ager interface on
// EVERY provider, which would be wrong: LDAP resolves no remote document, so
// effectiveRemoteSource is empty for it and a ceiling is meaningless. This
// pins that the exemption is about having no remote source — not about which
// providers happen to implement a method — so idpServedEntry's `source == ""`
// arm stays the reason LDAP is exempt.
func TestChaos87_LDAPIsDeliberatelyExemptFromTheCeiling(t *testing.T) {
	if IdPType("ldap").Interactive() {
		t.Fatal("LDAP became interactive; it now needs a served-generation binding and its own ceiling reasoning")
	}
	// A provider that DOES implement the ager but carries no remote source must
	// still produce no record: the source, not the method, is what decides.
	if _, ok := idpServedEntry("", chaos87CacheBuiltProvider{cachedAt: time.Now().Add(-time.Hour)}); ok {
		t.Fatal("idpServedEntry recorded a ceiling for a provider with NO remote source; a profile that fetches nothing must never be retired for staleness")
	}
	// And the same provider WITH a source must produce one, or the wall above
	// would be pinning a mechanism that does nothing.
	if _, ok := idpServedEntry("https://idp.example/metadata", chaos87CacheBuiltProvider{cachedAt: time.Now().Add(-time.Hour)}); !ok {
		t.Fatal("idpServedEntry produced no record for a cache-built provider with a remote source; the ceiling has no evidence to act on")
	}
}

// chaos87FuncSource returns the source of the function whose declaration starts
// with decl, up to the next top-level declaration. A wall that scans a WHOLE
// file can be satisfied by a match in an unrelated function, so the scanning
// walls above slice the one function they are talking about.
func chaos87FuncSource(t *testing.T, src, decl string) string {
	t.Helper()
	start := strings.Index(src, decl)
	if start < 0 {
		t.Fatalf("declaration %q not found — the wall is scanning nothing", decl)
	}
	rest := src[start:]
	// The next line that begins at column 0 with "func " or "}" followed by a
	// blank line ends the body; "\n}\n" is the closing brace of a top-level func.
	if end := strings.Index(rest, "\n}\n"); end >= 0 {
		return rest[:end+3]
	}
	return rest
}

// ── Codex review round 16 (2026-09-26) ──────────────────────────────────────

// chaos87OverlapSetup builds the one state both round-16 gates need: profile
// "corp" LIVE at source A, with cached documents for BOTH A and B under that
// profile id, so a later stale compile against either can succeed.
//
// The order matters. B is seeded FIRST and A last, because what the gate is
// about is ReplaceAll reading "corp is at A" and that reading going stale — so
// A must be the registered source at the moment ReplaceAll is entered.
func chaos87OverlapSetup(t *testing.T) (a, b *chaos87IdP) {
	t.Helper()
	store := chaos87Env(t)
	a = newChaos87IdP(t)
	b = newChaos87IdP(t)

	// corp is live on A and has a cached document for B, so an Upsert that
	// repoints it onto a DOWN B degrades to cache instead of being refused —
	// which is the state the round-16 ownership gates need.
	//
	// This used to be built by Upserting B and then A, on the recorded
	// reasoning that "B's cache entry survives — it is keyed by
	// (profile, source)". Since Codex round 19 it does not: a successful fetch
	// retires that profile's superseded sources for the same kind, because a
	// superseded entry is UNREACHABLE (Get is keyed by the CURRENT source) and
	// leaving it behind is what let dead keys evict live profiles' fallbacks.
	// A profile therefore holds at most ONE document per kind, so the old
	// two-Upsert shape now leaves A's entry and no B — the compile is refused
	// and the gates fail in their setup rather than on their claim.
	//
	// B's document is written DIRECTLY through the store instead. corp stays
	// live on A, which is healthy here and so needs no cache of its own.
	if err := idpRegistry.Upsert(chaos87Profile("corp", a.URL())); err != nil {
		t.Fatalf("setup: register corp on A: %v", err)
	}
	if err := store.Put("corp", idpmeta.KindSAMLMetadata, b.URL(), []byte(b.doc.Load().(string))); err != nil {
		t.Fatalf("setup: seed B's cache: %v", err)
	}
	if idpRegistry.liveRemoteSource("corp") != a.URL() {
		t.Fatalf("setup: the registered source must be A, got %q", idpRegistry.liveRemoteSource("corp"))
	}
	return a, b
}

// chaos87RunWithInterveningUpsert runs fn (a slow ReplaceAll) while an admin
// Upsert of "corp" to `to` lands in the MIDDLE of its compile loop, and returns
// the ReplaceAll's error.
//
// The window is opened by a HELD metadata response on a SEPARATE gating
// profile, not by a sleep and not by holding the source the Upsert also needs.
// The first draft of this helper held the very source the Upsert targeted, so
// both calls parked on the same channel, both fell through on the same 15 s
// fetch budget, and the ReplaceAll's abort ran BEFORE the Upsert had published
// anything — the gates then passed against the defect, which is worse than no
// gate. The gating profile must therefore be one the Upsert never touches, so
// the Upsert completes FAST (its own source answers immediately) while the
// snapshot is still genuinely parked.
func chaos87RunWithInterveningUpsert(t *testing.T, gate *chaos87IdP, to string, fn func() error) error {
	t.Helper()
	release := gate.holdRequests()
	errCh := make(chan error, 1)
	go func() { errCh <- fn() }()

	abandon := func(format string, args ...any) {
		t.Helper()
		release()
		<-errCh
		t.Fatalf(format, args...)
	}

	// Wait until the snapshot's compile is actually parked in the gate handler.
	deadline := time.Now().Add(10 * time.Second)
	for gate.hits.Load() == 0 {
		if time.Now().After(deadline) {
			abandon("the gating source was never fetched; the window this gate is about never opened")
		}
		time.Sleep(time.Millisecond)
	}

	if err := idpRegistry.Upsert(chaos87Profile("corp", to)); err != nil {
		abandon("the intervening admin Upsert must succeed (degrading to cache): %v", err)
	}
	if got := idpRegistry.liveRemoteSource("corp"); got != to {
		abandon("the intervening Upsert must have published %q, got %q", to, got)
	}
	if !idpMetadataHasEpisode("corp", chaos87Ref(to)) {
		abandon("the intervening Upsert must open a REAL episode for %q, or there is no episode to lose", to)
	}

	release()
	return <-errCh
}

// R16-D1 (P2, defect). AN ABORT MUST NOT DELETE THE EPISODE A CONCURRENTLY
// PUBLISHED PROVIDER OWNS.
//
// ReplaceAll used to snapshot the registered set at entry — BEFORE the compile
// loop, which reaches the network — and then decide episode ownership against
// that snapshot. Upsert cannot drift this way because it holds r.mu across its
// whole body; ReplaceAll deliberately does not, because the compile reaches the
// network and HasEnabledInteractiveProvider is on the proxy request path. That
// asymmetry is the window.
//
// Here the snapshot records source A, an admin Upsert then publishes source B
// with a REAL stale-cache episode, and the snapshot aborts: the stale
// comparison reads B != A, concludes the episode is the candidate's, and
// deletes the episode that now belongs to the LIVE provider — suppressing a
// genuine degradation page for as long as the outage lasts.
func TestChaos87_AbortDoesNotDeleteAConcurrentlyPublishedEpisode(t *testing.T) {
	a, b := chaos87OverlapSetup(t)
	b.down.Store(true) // so the intervening Upsert degrades to cache and opens an episode
	gate := newChaos87IdP(t)

	// The snapshot names B too, behind a gating profile that parks the compile
	// loop, and carries a final profile that cannot compile so the whole thing
	// aborts AFTER corp has been compiled.
	bad := &IdPProfile{ID: "bad", Name: "bad", Type: IdPTypeSAML, Enabled: true}
	err := chaos87RunWithInterveningUpsert(t, gate, b.URL(), func() error {
		return idpRegistry.ReplaceAll([]*IdPProfile{
			chaos87Profile("gate", gate.URL()),
			chaos87Profile("corp", b.URL()),
			bad,
		})
	})
	chaos87WantErr(t, err, "the snapshot must be rejected: its second profile cannot compile")

	chaos87WantEpisode(t, "corp", b.URL(),
		"the aborted snapshot deleted the episode owned by the provider an admin Upsert published while it was "+
			"compiling: ownership was decided against a registry snapshot taken before the network fetch, so a real "+
			"outage on the LIVE source is now invisible and will never page")
	if got := idpRegistry.liveRemoteSource("corp"); got != b.URL() {
		t.Fatalf("the rejected snapshot must leave the Upsert's provider live; live source is %q", got)
	}
	_ = a
}

// R16-D2 (P2, defect). A COMMIT MUST RETIRE THE SOURCE THAT WAS ACTUALLY
// SUPERSEDED, NOT THE ONE A STALE SNAPSHOT RECORDED.
//
// The mirror of R16-D1, and it fails the other way: the snapshot recorded A,
// an Upsert published B (opening a real episode for B), and the snapshot then
// committed corp back to A. Round 7's retirement compares prev against new —
// against the stale reading that is A == A, so NOTHING is retired, and B's
// episode is left behind with nothing left to fetch it. It ages past
// idpMetadataDegradedAfter and the (round-5, unconditional) watchdog pages
// forever for a source no longer configured: the exact leak round 7 closed,
// reopened by reading the wrong generation.
func TestChaos87_CommitRetiresTheActuallySupersededSource(t *testing.T) {
	a, b := chaos87OverlapSetup(t)
	b.down.Store(true) // the intervening Upsert degrades to cache and opens B's episode
	gate := newChaos87IdP(t)

	// The snapshot puts corp back on A, which is healthy, so it COMMITS.
	err := chaos87RunWithInterveningUpsert(t, gate, b.URL(), func() error {
		return idpRegistry.ReplaceAll([]*IdPProfile{
			chaos87Profile("gate", gate.URL()),
			chaos87Profile("corp", a.URL()),
		})
	})
	if err != nil {
		t.Fatalf("the snapshot must commit: %v", err)
	}

	chaos87WantNoEpisode(t, "corp", b.URL(),
		"the committed snapshot left behind the episode of the source it actually superseded: it compared against a "+
			"registry snapshot taken before the network fetch, so it thought it was replacing A with A and retired "+
			"nothing — nothing fetches B any more, so that episode can never be cleared by evidence and will page forever")
	chaos87WantNotFailing(t, "no episode may survive a commit onto a healthy source")
}

// R16-C1 (CONTROL). A GENUINELY SPECULATIVE CANDIDATE EPISODE IS STILL
// DISCARDED ON ABORT.
//
// The cheapest way to pass both defect gates above is to stop discarding
// candidate episodes at all, which would reinstate the round-3/round-8 leak:
// a refused snapshot that stale-compiled a repointed candidate would leave an
// episode for a source that never entered service. No concurrency here — this
// is the ordinary abort, which must keep working exactly as round 8 left it.
func TestChaos87_AbortStillDiscardsATrulySpeculativeEpisode(t *testing.T) {
	a, b := chaos87OverlapSetup(t) // corp live at A, B's document cached
	b.down.Store(true)

	bad := &IdPProfile{ID: "bad", Name: "bad", Type: IdPTypeSAML, Enabled: true}
	err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("corp", b.URL()), bad})
	chaos87WantErr(t, err, "the snapshot must be rejected: its second profile cannot compile")

	chaos87WantNoEpisode(t, "corp", b.URL(),
		"a refused snapshot must leave behind no episode of its OWN: corp is still live on A, B never entered "+
			"service, and an episode nothing will ever fetch for can never be cleared by evidence")
	if got := idpRegistry.liveRemoteSource("corp"); got != a.URL() {
		t.Fatalf("the rejected snapshot must leave A live, got %q", got)
	}
}

// ── Codex review round 17 (2026-09-26) ──────────────────────────────────────

// chaos87AtomicCleanupVerdict applies the round-17 predicate to a source text:
// the check and the act must sit inside ONE hold of r.mu. It is a function so
// the CONTROL below can run the identical predicate over a verbatim pre-fix
// body and require it to be REJECTED — without that, a selector typo would
// leave the wall passing forever (the sanitizeLog scan-count precedent).
func chaos87AtomicCleanupVerdict(t *testing.T, src string) (ok bool, why string) {
	t.Helper()
	cleanup := chaos87FuncSource(t, src, "func (r *IdPRegistry) forgetEpisodeIfSuperseded(")
	body := cleanup[strings.Index(cleanup, "{")+1:]
	stmts := strings.Fields(body)
	if len(stmts) == 0 || stmts[0] != "r.mu.RLock()" {
		return false, "forgetEpisodeIfSuperseded must take r.mu.RLock() as its FIRST statement"
	}
	if !strings.Contains(cleanup, "defer r.mu.RUnlock()") {
		return false, "forgetEpisodeIfSuperseded must hold the read lock for its whole body"
	}
	if !strings.Contains(cleanup, "stillFetchesSourceLocked(") {
		return false, "the authority CHECK must happen inside that lock hold"
	}
	if !strings.Contains(cleanup, "forgetIdPMetadataEpisodeForSource(") {
		return false, "the ACT must happen inside the SAME lock hold as the check"
	}
	// The check must not take the lock itself: a self-locking check is exactly
	// what makes every caller a check-then-act across a lock release.
	probe := chaos87FuncSource(t, src, "func (r *IdPRegistry) stillFetchesSourceLocked(")
	if strings.Contains(probe, "r.mu.RLock()") {
		return false, "stillFetchesSourceLocked must NOT acquire r.mu itself — the caller holds it across the act"
	}
	// ROUND 20: and it must not re-admit the generation comparison. Closing
	// the race around this predicate did not make the predicate right — the
	// harm this round-17 comment describes was reachable with NO race at all,
	// because a republish that lands before the lock is taken leaves the
	// current profile at a different pointer on the same source. See
	// TestChaos87_SameSourceRepublishKeepsTheEpisode.
	if strings.Contains(probe, "generation") {
		return false, "stillFetchesSourceLocked must ask DOCUMENT-SOURCE ownership only — comparing the " +
			"generation pointer deletes the episode of a newer provider that is legitimately degraded on " +
			"the same source, resetting its degradation clock and dropping the alert latch"
	}
	// And the caller must delegate rather than act on a released answer.
	caller := chaos87FuncSource(t, src, "func discardSupersededRecoveryEpisode(")
	if strings.Contains(caller, "forgetIdPMetadataEpisodeForSource(") {
		return false, "discardSupersededRecoveryEpisode must not forget directly — it would be acting outside the lock that decided"
	}
	return true, ""
}

// R17-D1 (P2, defect). THE SUPERSEDED-EPISODE CLEANUP MUST CHECK AND ACT UNDER
// ONE HOLD OF r.mu.
//
// Round 12 asked "does this generation still fetch this source?" and then, on
// "no", forgot that episode — but the question RELEASED r.mu before the answer
// was used. A concurrent Upsert or ReplaceAll can republish the SAME profile and
// source from stale cache in that window, opening a LEGITIMATE episode under the
// identical key, which this superseded attempt then deletes: the published
// provider is left serving cached metadata with its degradation signal erased,
// and nothing restores it until the next fetch, so the operator's alert never
// fires. Exactly the class round 16 fixed in ReplaceAll, on the path round 12
// added.
//
// THIS IS A STRUCTURAL WALL, AND THE REASON IS WORTH KEEPING. The window is
// microseconds wide and cannot be scheduled from a test — and the obvious
// behavioural gate (hold the write lock, require the cleanup not to complete)
// was BUILT FIRST AND PASSED AGAINST THE DEFECT, because the pre-fix shape also
// blocks behind a held writer: its check takes the read lock too. The
// difference is only WHERE the lock is released, which no observer outside the
// function can see. A gate that passes against the defect is worse than no
// gate, so the mechanism is asserted directly and the behavioural half is
// relabelled below as the control it actually is.
func TestChaos87_WallSupersededCleanupChecksAndActsUnderOneLock(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_recovery.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read idp_recovery.go: %v", err)
	}
	if ok, why := chaos87AtomicCleanupVerdict(t, string(src)); !ok {
		t.Fatalf("%s — a republish landing between the check and the act has its LEGITIMATE episode deleted, "+
			"and the published provider then serves cached metadata with no degradation alert", why)
	}
}

// R17-C1 (CONTROL for the wall). The predicate must REJECT the verbatim pre-fix
// shape. Without this the wall could go vacuous on a selector typo and pass
// forever while asserting nothing.
func TestChaos87_WallRejectsTheSplitCheckAndAct(t *testing.T) {
	const preFix = `package main

func discardSupersededRecoveryEpisode(dc darkCandidate) {
	src := idpRemoteDocumentSource(dc.candidate)
	if src == "" {
		return
	}
	if idpRegistry.stillFetchesSourceLocked(dc.candidate.ID, dc.generation, chaos87Ref(src)) {
		return
	}
	forgetIdPMetadataEpisodeForSource(dc.candidate.ID, chaos87Ref(src))
}

func (r *IdPRegistry) forgetEpisodeIfSuperseded(id string, generation *IdPProfile, chaos87Ref(source string)) {
	if r.stillFetchesSourceLocked(id, generation, chaos87Ref(source)) {
		return
	}
	forgetIdPMetadataEpisodeForSource(id, chaos87Ref(source))
}

func (r *IdPRegistry) stillFetchesSourceLocked(id string, generation *IdPProfile, chaos87Ref(source string)) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return false
}
`
	if ok, _ := chaos87AtomicCleanupVerdict(t, preFix); ok {
		t.Fatal("the round-17 predicate accepted the verbatim pre-fix shape (self-locking check, act outside it) — " +
			"the wall asserts nothing and would pass forever")
	}
}

// R17-C2 (CONTROL). The cleanup must be EXCLUDED by a writer, and must not
// block forever.
//
// This was written as the defect gate and demoted when it turned out to pass
// against the defect (see the wall above). It still earns its place: it is the
// only thing that would catch a "fix" that dropped the lock entirely, or one
// that deadlocked — both of which the structural wall alone would accept.
func TestChaos87_SupersededCleanupIsExcludedByAWriterAndCompletes(t *testing.T) {
	chaos87Env(t)
	const source = "https://superseded.invalid/metadata"

	idpRegistry.mu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			idpRegistry.mu.Unlock()
		}
	}
	defer unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		idpRegistry.forgetEpisodeIfSuperseded("corp", chaos87Ref(source))
	}()

	select {
	case <-done:
		unlock()
		t.Fatal("the cleanup completed while a writer held r.mu — it consults the registry without excluding the " +
			"writers that can invalidate its answer")
	case <-time.After(100 * time.Millisecond):
	}

	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the cleanup never completed after the writer released r.mu — blocking forever is not the fix")
	}
}

// R18-D2 (P2, defect). A SUCCESSFUL RECOVERY WHOSE PUBLICATION LOSES THE RACE
// MUST NOT BE DISCARDED SILENTLY.
//
// The recovery compile runs without r.mu because it reaches the network, so an
// admin Upsert can publish the same profile — from the STALE cache — while the
// fetch is in flight. publishRecompiled then correctly refuses to overwrite that
// generation (its live-guard is what rounds 9, 10, 16 and 17 all rest on), and
// the freshly fetched document is left in the cache unread while the live
// provider keeps serving the older one. For SAML that is newly published signing
// metadata going unadopted until the next compile.
//
// Publishing the discarded provider is NOT the fix: it was compiled against a
// generation the admin has since replaced. Adopting the fresh document means
// recompiling the AUTHORITATIVE generation — register row IDP-4. What this gate
// pins is that the discard is VISIBLE, which is the half that can be fixed here.
func TestChaos87_SupersededSuccessfulRecoveryIsCounted(t *testing.T) {
	chaos87Env(t)
	gate := newChaos87IdP(t)
	corp := newChaos87IdP(t)

	// Cache a document for corp while its server is healthy, then take it down
	// so the intervening Upsert compiles from that cache rather than the wire.
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err != nil {
		t.Fatalf("setup: seed corp's cache: %v", err)
	}
	corp.down.Store(true)

	// Both profiles DARK, gate first so the loop parks on it before it reaches
	// corp — the round-16 lesson: if the two operations in a race gate can block
	// on the same resource they serialise and the gate passes for the wrong
	// reason, so the thing that opens the window is never the thing under test.
	idpRegistry.mu.Lock()
	idpRegistry.profiles = []*IdPProfile{
		chaos87Profile("gate", gate.URL()),
		chaos87Profile("corp", corp.URL()),
	}
	idpRegistry.live = map[string]IdentityProvider{}
	idpRegistry.mu.Unlock()

	before := idpRecoverySuperseded.Load()
	release := gate.holdRequests()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()

	deadline := time.Now().Add(10 * time.Second)
	for gate.hits.Load() == 0 {
		if time.Now().After(deadline) {
			release()
			cancel()
			<-done
			t.Fatal("the recovery loop never reached the gating profile; the window was never opened")
		}
		time.Sleep(time.Millisecond)
	}

	// The admin publishes corp from the stale cache while the loop is parked.
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err != nil {
		release()
		cancel()
		<-done
		t.Fatalf("the intervening Upsert must succeed from cache: %v", err)
	}
	// corp answers again, so the loop's own compile will fetch FRESH and succeed
	// — which is the whole point: the work is good and gets thrown away.
	corp.down.Store(false)
	release()

	deadline = time.Now().Add(15 * time.Second)
	for idpRecoverySuperseded.Load() == before {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("a successful recovery compile was discarded without being counted: a freshly fetched " +
				"document is sitting in the cache unread while the live provider serves an older one, and " +
				"nothing on any surface says so")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

// R18-C2 (CONTROL). An ordinary recovery — no race — must publish and must NOT
// be counted as superseded. The cheapest way to pass the gate above is to count
// every recovery attempt, which would make the counter meaningless and turn a
// healthy self-heal into a standing operator signal.
func TestChaos87_OrdinaryRecoveryIsNotCountedAsSuperseded(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	idpRegistry.mu.Lock()
	idpRegistry.profiles = []*IdPProfile{chaos87Profile("corp", idp.URL())}
	idpRegistry.live = map[string]IdentityProvider{}
	idpRegistry.mu.Unlock()

	before := idpRecoverySuperseded.Load()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()

	select {
	case <-done:
	case <-time.After(15 * time.Second):
		cancel()
		<-done
		t.Fatal("a healthy recovery must publish and let the loop exit")
	}

	if got := idpRegistry.liveRemoteSource("corp"); got != idp.URL() {
		t.Fatalf("the recovered provider must be live, live source is %q", got)
	}
	if n := idpRecoverySuperseded.Load(); n != before {
		t.Fatalf("an ordinary recovery moved the superseded counter (%d -> %d): the counter no longer "+
			"distinguishes a discarded fetch from a successful self-heal", before, n)
	}
}

// --- Codex review round 19: an episode is keyed by (profile, KIND, source) ---

// TestChaos87_EpisodeKeyDistinguishesDocumentKind pins that two documents which
// differ only in KIND never share one failure episode.
//
// `internal/idpmeta` has always keyed its cache kind|profile|source, and Kind's
// own comment says why ("so one profile that somehow carries both cannot have
// them collide"). The episode key re-derived a NARROWER identity of
// (profile, source), so the two layers disagreed about what a document IS: a
// profile id reused across a SAML/OIDC type flip whose SAML metadata_url equals
// the OIDC well-known URL shared one episode between two different documents.
// The candidate's successful fetch then cleared the LIVE profile's real outage
// episode, and a failed persist left that profile authoritative and stale with
// its degradation clock and fire-once alert latch erased.
//
// The trigger is contrived on purpose — /.well-known/openid-configuration is an
// OIDC-specific path — so this gate states the INVARIANT rather than staging the
// unreachable scenario: identity is (profile, kind, source), full stop.
func TestChaos87_EpisodeKeyDistinguishesDocumentKind(t *testing.T) {
	chaos87Env(t)

	const shared = "https://idp.invalid/.well-known/openid-configuration"
	saml := idpDocRef{Kind: idpmeta.KindSAMLMetadata, Source: shared}
	oidc := idpDocRef{Kind: idpmeta.KindOIDCDiscovery, Source: shared}

	if idpEpisodeKey("dual", saml) == idpEpisodeKey("dual", oidc) {
		t.Fatal("two documents differing only in kind share one episode key")
	}

	// The live SAML document is failing: a real, ongoing outage.
	noteIdPMetadataOutcome("dual", saml, idpMetaStale, fmt.Errorf("origin down"))
	if !idpMetadataHasEpisode("dual", saml) {
		t.Fatal("precondition: the SAML episode should be open")
	}

	// A speculative OIDC compile against the same URL succeeds. That says
	// nothing about the SAML document and must not clear its episode.
	noteIdPMetadataOutcome("dual", oidc, idpMetaFresh, nil)

	if !idpMetadataHasEpisode("dual", saml) {
		t.Fatal("a success for the OIDC document erased the SAML document's live outage episode")
	}
}

// TestChaos87_EpisodeKeyIsInjectiveAcrossKindAndSource is the injectivity half.
// Length-framing the kind as well as the profile id is what stops a collision
// being reintroduced by a kind whose name happens to prefix a source.
func TestChaos87_EpisodeKeyIsInjectiveAcrossKindAndSource(t *testing.T) {
	// The corpus MUST contain a pair that collides when the kind is not
	// length-framed, or this gate proves nothing about the framing: ("a","b:c")
	// and ("a:b","c") both concatenate to "a:b:c". A first version of this
	// test omitted that pair and PASSED against an unframed key — a gate whose
	// claim was broader than what it checked, the vacuity this sweep keeps
	// finding in its own walls.
	seen := map[string]string{}
	for _, id := range []string{"a", "ab", "a:b", ""} {
		for _, k := range []idpmeta.Kind{idpmeta.KindSAMLMetadata, idpmeta.KindOIDCDiscovery, "", "saml_metadata:x", "a", "a:b"} {
			for _, src := range []string{"", "s", "saml_metadata:s", "https://x.invalid/d", "b:c", "c"} {
				ref := idpDocRef{Kind: k, Source: src}
				key := idpEpisodeKey(id, ref)
				desc := fmt.Sprintf("id=%q kind=%q src=%q", id, k, src)
				if prev, dup := seen[key]; dup {
					t.Fatalf("episode key collision: %s and %s both yield %q", prev, desc, key)
				}
				seen[key] = desc
			}
		}
	}
}

// TestChaos87_EpisodeProfilePrefixStillMatchesEveryKey is the CONTROL for the
// key change: forgetIdPMetadataEpisode sweeps a profile by PREFIX, so adding a
// field in the wrong position would silently stop that sweep from matching and
// leave episodes nothing can ever clear.
func TestChaos87_EpisodeProfilePrefixStillMatchesEveryKey(t *testing.T) {
	for _, id := range []string{"a", "profile-with-dashes", "a:b"} {
		prefix := idpEpisodeProfilePrefix(id)
		for _, k := range []idpmeta.Kind{idpmeta.KindSAMLMetadata, idpmeta.KindOIDCDiscovery} {
			key := idpEpisodeKey(id, idpDocRef{Kind: k, Source: "https://x.invalid/d"})
			if !strings.HasPrefix(key, prefix) {
				t.Fatalf("key %q does not carry this profile's sweep prefix %q", key, prefix)
			}
		}
	}
}

// ── Owner-decision round: a speculative compile may not retire a cached document ──

// TestChaos87_RefusedRepointKeepsTheInServiceFallback is the DEFECT gate for
// the finding CodeRabbit and Codex raised independently on round 19's
// supersession.
//
// Round 19 retired superseded documents inside idpmeta.Store.Put. Put is
// reached from compileIdPProfile, i.e. from the SPECULATIVE half of a registry
// write, and both writers can abandon that candidate afterwards — Upsert when
// r.persist fails, ReplaceAll when any later profile fails. So a repoint from A
// to B that was then REFUSED left A authoritative with its last-known-good
// already deleted, and the next A outage took a healthy profile dark: the
// pre-CHAOS-87 failure this package exists to prevent, reintroduced by the
// round that bounded the cache.
//
// COMPILING IS NOT COMMITTING — this section's rule from rounds 4 and 6,
// applied to durable cache state rather than to episode state.
func TestChaos87_RefusedRepointKeepsTheInServiceFallback(t *testing.T) {
	sourceA, healthyB := chaos87RepointSetup(t)
	kind := chaos87Ref(sourceA).Kind

	if _, _, err := idpMetadataStore().Get("corp", kind, sourceA); err != nil {
		t.Fatalf("setup: source A must have a cached document: %v", err)
	}

	// The write cannot be persisted, so the repoint is refused and A stays in
	// service — but B has already been fetched and cached by the compile.
	idpRegistry.path = filepath.Join(t.TempDir(), "no-such-dir", "idp.json")
	chaos87WantErr(t, idpRegistry.Upsert(chaos87Profile("corp", healthyB.URL())),
		"a repoint that cannot be persisted must be refused")

	if _, _, err := idpMetadataStore().Get("corp", kind, sourceA); err != nil {
		t.Fatalf("a REFUSED repoint retired the in-service source's fallback: %v — "+
			"source A is still what this profile fetches, so its last-known-good "+
			"document is the only thing standing between an A outage and a dark profile", err)
	}
}

// TestChaos87_CommittedRepointRetiresTheSupersededDocument is the CONTROL, and
// it is what stops the fix above from being "never retire anything".
//
// Round 19's property must survive the move: a repoint that COMMITS makes A
// unreachable (Get is keyed by the profile's current source), so leaving A
// behind accumulates one dead key per repoint and the global, oldest-first,
// liveness-blind eviction can then drop a live profile's only fallback.
func TestChaos87_CommittedRepointRetiresTheSupersededDocument(t *testing.T) {
	sourceA, healthyB := chaos87RepointSetup(t)
	kind := chaos87Ref(sourceA).Kind

	if err := idpRegistry.Upsert(chaos87Profile("corp", healthyB.URL())); err != nil {
		t.Fatalf("a healthy repoint must commit: %v", err)
	}

	if _, _, err := idpMetadataStore().Get("corp", kind, sourceA); err == nil {
		t.Fatal("a COMMITTED repoint must retire the superseded document: it is " +
			"unreachable through Get and drives the liveness-blind eviction")
	}
	if _, _, err := idpMetadataStore().Get("corp", chaos87Ref(healthyB.URL()).Kind, healthyB.URL()); err != nil {
		t.Fatalf("the newly authoritative source must still be cached: %v", err)
	}
}

// TestChaos87_SupersessionRunsOnlyFromTheCommitSites is the STRUCTURAL wall.
//
// Behavioural coverage cannot reach every future caller of the retirement, and
// the defect was a CALL SITE rather than a computation: the same function, one
// phase too early. So the wall pins the phase — Put must not retire, the
// retirement must be reachable only from the exported commit-time operation,
// and both registry commit sites must carry it.
func TestChaos87_SupersessionRunsOnlyFromTheCommitSites(t *testing.T) {
	store, err := os.ReadFile(filepath.Join(pkgSourceDir(), "internal", "idpmeta", "idpmeta.go"))
	if err != nil {
		t.Fatalf("read store source: %v", err)
	}
	src := string(store)

	put := chaos87SliceFunc(t, src, "func (s *Store) Put(")
	if strings.Contains(put, "supersedeLocked(") {
		t.Fatal("Put must NOT retire superseded documents: it runs on the speculative " +
			"compile path, before either registry writer has decided to publish")
	}
	retire := chaos87SliceFunc(t, src, "func (s *Store) RetireSuperseded(")
	if !strings.Contains(retire, "supersedeLocked(") {
		t.Fatal("RetireSuperseded must be the one caller of supersedeLocked")
	}
	if got := strings.Count(src, "s.supersedeLocked("); got != 1 {
		t.Fatalf("supersedeLocked has %d call sites, want exactly 1 (RetireSuperseded)", got)
	}

	root, err := os.ReadFile(filepath.Join(pkgSourceDir(), "auth_idp.go"))
	if err != nil {
		t.Fatalf("read auth_idp.go: %v", err)
	}
	body := string(root)
	// Delete is the third commit site, and it sweeps the whole profile.
	del := chaos87SliceFunc(t, body, "func (r *IdPRegistry) Delete(")
	// Delete delegates to forgetDeletedProfileDocuments, shared with
	// ReplaceAll's snapshot commit; the delegation is self-checking, like
	// retireAfterSnapshotCommit's below.
	if !strings.Contains(del, "forgetDeletedProfileDocuments(") ||
		!strings.Contains(chaos87SliceFunc(t, body, "func forgetDeletedProfileDocuments("), "Forget(") {
		t.Fatal("Delete must retire the deleted profile's cached documents after its persist lands (IDP-11)")
	}
	if !strings.Contains(chaos87SliceFunc(t, body, "func retireAfterSnapshotCommit("), "forgetDeletedProfileDocuments(") {
		t.Fatal("ReplaceAll's commit must retire the cached documents of profiles the snapshot removed")
	}
	for _, fn := range []string{"func (r *IdPRegistry) Upsert(", "func (r *IdPRegistry) ReplaceAll("} {
		w := chaos87SliceFunc(t, body, fn)
		// ReplaceAll delegates both halves to retireAfterSnapshotCommit, which
		// the complexity gate forced out of its body. The DELEGATION IS
		// SELF-CHECKING: the helper is re-read below and must itself carry both
		// retirements, so the allowance cannot become a hole — the
		// draftTestSetup precedent for exactly this shape.
		w += chaos87DelegatedCommitBody(t, body, w)
		if !strings.Contains(w, "retireSupersededDocuments(") {
			t.Fatalf("%s must retire superseded cached documents after its persist lands", fn)
		}
		// Both halves of one rule, at one seam, so they cannot drift apart.
		if !strings.Contains(w, "retireEpisodeAfterCommit(") {
			t.Fatalf("%s must still retire the failure episode at the same commit site", fn)
		}
	}
}

// chaos87DelegatedCommitBody returns the body of the post-commit retirement
// helper when the caller delegates to it, and "" when it does not — so a
// commit site may satisfy the wall either directly or through the one helper,
// and never by delegating to something that does not retire.
func chaos87DelegatedCommitBody(t *testing.T, file, caller string) string {
	t.Helper()
	const helper = "retireAfterSnapshotCommit("
	if !strings.Contains(caller, helper) {
		return ""
	}
	return chaos87SliceFunc(t, file, "func "+helper)
}

// chaos87SliceFunc slices a function out of already-read source, failing rather
// than slicing from the end of the file when the anchor is absent — the
// offBy1 trap the other walls in this file document.
func chaos87SliceFunc(t *testing.T, body, anchor string) string {
	t.Helper()
	start := strings.Index(body, anchor)
	if start < 0 {
		t.Fatalf("%q not found — this wall is pinning nothing", anchor)
	}
	out := body[start:]
	end := strings.Index(out, "\n}\n")
	if end < 0 {
		t.Fatalf("could not find the end of %q", anchor)
	}
	return out[:end]
}

// TestChaos87_DeleteRetiresTheProfilesCachedDocuments closes IDP-11's reachable
// half, raised again by CodeRabbit on the owner-decision round.
//
// Get is keyed by (profile, kind, source), so a profile RECREATED under the
// same id pointed at the same source was served the PRE-DELETION document
// during an outage — metadata the operator had deliberately deleted, including
// whatever signing material it carried, for up to StaleMaxAge. The retirement
// is post-commit, like every other one here: a delete whose persist fails
// leaves the profile stored AND live, so its fallback must survive.
func TestChaos87_DeleteRetiresTheProfilesCachedDocuments(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	kind := chaos87Ref(idp.URL()).Kind

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err != nil {
		t.Fatalf("setup: the profile must have a cached document: %v", err)
	}

	if err := idpRegistry.Delete("corp"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err == nil {
		t.Fatal("a committed delete must retire the profile's cached documents: left behind " +
			"they feed the liveness-blind eviction for a profile that no longer exists, and a " +
			"recreate under the same id and source would be served the pre-deletion document")
	}

	// And the recreate cannot resurrect it: with the IdP down there is no
	// fallback left, so the profile is dark rather than silently serving
	// metadata from before the delete.
	idp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err == nil {
		t.Fatal("a profile recreated during an outage must NOT compile from the " +
			"deleted profile's document")
	}
}

// TestChaos87_SnapshotRemovalRetiresTheProfilesCachedDocuments is Delete's
// rule on the other writer that removes profiles. A CP->DP snapshot that drops
// an id is a deletion on that DP, and ReplaceAll's commit used to forget
// nothing for it, so a later snapshot reintroducing the same id and source
// during an outage compiled from the pre-deletion metadata (Codex, P2).
func TestChaos87_SnapshotRemovalRetiresTheProfilesCachedDocuments(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	kind := chaos87Ref(idp.URL()).Kind

	if err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("corp", idp.URL())}); err != nil {
		t.Fatalf("healthy snapshot: %v", err)
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err != nil {
		t.Fatalf("setup: the profile must have a cached document: %v", err)
	}

	if err := idpRegistry.ReplaceAll(nil); err != nil {
		t.Fatalf("snapshot removing the profile: %v", err)
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err == nil {
		t.Fatal("a committed snapshot that removes a profile must retire its cached documents")
	}

	idp.down.Store(true)
	if err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("corp", idp.URL())}); err == nil {
		t.Fatal("a profile reintroduced by a snapshot during an outage must NOT compile from " +
			"the removed profile's document")
	}
}

// TestChaos87_SnapshotDisableKeepsTheCachedDocuments is the CONTROL: a snapshot
// that keeps a profile but disables it has not deleted it, and its documents
// are retained so re-enabling it during an outage still compiles.
func TestChaos87_SnapshotDisableKeepsTheCachedDocuments(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	kind := chaos87Ref(idp.URL()).Kind

	if err := idpRegistry.ReplaceAll([]*IdPProfile{chaos87Profile("corp", idp.URL())}); err != nil {
		t.Fatalf("healthy snapshot: %v", err)
	}
	disabled := chaos87Profile("corp", idp.URL())
	disabled.Enabled = false
	if err := idpRegistry.ReplaceAll([]*IdPProfile{disabled}); err != nil {
		t.Fatalf("snapshot disabling the profile: %v", err)
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err != nil {
		t.Fatalf("a DISABLED profile must keep its cached document: %v", err)
	}
}

// TestChaos87_RefusedDeleteKeepsTheCachedDocuments is the CONTROL: a delete that
// cannot be persisted leaves the profile stored and live, so retiring its
// fallback would take a profile that is still serving dark at the next outage.
func TestChaos87_RefusedDeleteKeepsTheCachedDocuments(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)
	kind := chaos87Ref(idp.URL()).Kind

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	idpRegistry.path = filepath.Join(t.TempDir(), "no-such-dir", "idp.json")
	if err := idpRegistry.Delete("corp"); err == nil {
		t.Fatal("precondition: the delete must fail to persist for this gate to mean anything")
	}
	if _, _, err := idpMetadataStore().Get("corp", kind, idp.URL()); err != nil {
		t.Fatalf("a REFUSED delete must keep the cached document — the profile is still "+
			"stored and live: %v", err)
	}
}

// ── Codex review round 21 (2026-10-24) ──────────────────────────────────────

// R21-D1 (P2, defect, end to end). THE DARK RECOVERY LOOP'S LOST-RACE BRANCH
// MUST ALSO DISCARD A SUPERSEDED EPISODE.
//
// "The compile SUCCEEDED" does not mean the FETCH did. A dark profile holding a
// usable cached document compiles FROM it while the IdP is down, and the 5xx
// behind that fallback opens an episode exactly as a stale acquisition does. So
// when the admin disables the profile mid-fetch and publication is then
// correctly refused, the disable's own cleanup has already run — before this
// episode existed — and the episode is left for a configuration no longer in
// service: nothing fetches that source again, no evidence can ever clear it,
// and the watchdog pages for a provider the operator turned off.
//
// FOURTH INSTANCE IN THIS SWEEP of one rule enforced at one layer and not the
// next. The failure branch has discarded since round 12 and the revalidation
// loop's non-adopting branch since round 20; this one only logged. The round-20
// session reasoned this branch could not hold an episode BECAUSE the compile
// succeeded — which is the precise mistake above, and the reason this gate is
// behavioural and drives the real loop rather than asserting the call.
func TestChaos87_DarkRecoveryLostRaceLeavesNoEpisode(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	// Live first, so a usable cached document exists...
	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	// ...then DARK: enabled and stored, no live provider, document intact.
	chaos87GoDark(t, "corp")

	idp.down.Store(true) // the recovery compile will fall back to the cache
	release := idp.holdRequests()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	before := idp.hits.Load()
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()
	chaos87WaitForHeldFetch(t, idp, before, release)

	// The admin DISABLES the profile mid-flight: the commit clears the episode
	// and deliberately keeps the document (IDP-13).
	off := chaos87Profile("corp", idp.URL())
	off.Enabled = false
	if err := idpRegistry.Upsert(off); err != nil {
		release()
		t.Fatalf("disable: %v", err)
	}
	chaos87WantNoEpisode(t, "corp", idp.URL(), "setup: the disable must have cleared the episode")

	release()
	chaos87WaitForLoop(t, done, cancel)

	chaos87WantNoEpisode(t, "corp", idp.URL(),
		"the compile succeeded FROM CACHE and publication refused it because the profile is disabled, so the "+
			"episode its 5xx opened belongs to nothing: it can never be cleared and ages straight into a page")
}

// R21-C1 (CONTROL for R21-D1). The same branch must KEEP the episode when the
// source is still in service.
//
// The cheapest wrong fix is a bare, unconditional forget on that branch. But
// the OTHER way to lose the publication race is for the profile to have gone
// LIVE — an admin write publishing it from the same cache — and then the
// episode is that new provider's live outage signal. Forgetting it there
// erases the degradation alert for a provider that is serving stale metadata
// right now, which is the failure this subsystem exists to report.
func TestChaos87_DarkRecoveryLostRaceToALiveProviderKeepsTheEpisode(t *testing.T) {
	chaos87Env(t)
	idp := newChaos87IdP(t)

	if err := idpRegistry.Upsert(chaos87Profile("corp", idp.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	chaos87GoDark(t, "corp")

	idp.down.Store(true)
	release := idp.holdRequests()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	before := idp.hits.Load()
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()
	chaos87WaitForHeldFetch(t, idp, before, release)

	// The profile goes LIVE on the SAME source while the recovery compile is
	// still out, so publication loses the race to a live provider on the very
	// document this episode describes.
	//
	// THE PROVIDER IS INSTALLED DIRECTLY AND NOT THROUGH Upsert, and the reason
	// is recorded: Upsert holds r.mu across its own compileIdPProfile (register
	// row IDP-10), which would fetch THIS HELD ENDPOINT and park behind the
	// same channel. The first draft of this control did exactly that and hung
	// for 46 s until the fetch budget expired — the identical vacuity the
	// round-16 gates hit, where "it held the very source the intervening Upsert
	// also needed, so both calls parked on one channel". What this branch needs
	// is only the state publishRecompiled reads: a live entry under the same
	// id, with the profile still enabled on the same source.
	idpRegistry.mu.Lock()
	idpRegistry.live["corp"] = chaos87StubProvider{}
	idpRegistry.mu.Unlock()

	release()
	chaos87WaitForLoop(t, done, cancel)

	chaos87WantEpisode(t, "corp", idp.URL(),
		"the profile is live and degraded on this exact document, so its episode must survive the superseded "+
			"recovery attempt: discarding it here erases the alert for a provider serving stale metadata now")
}

// R21-W1 (STRUCTURAL WALL). EVERY post-compile branch that does not publish
// must ask the ownership question, and a count is the only assertion that
// catches the branch nobody has written yet.
//
// This rule has now been missed four times, each time on a NEW branch rather
// than by regressing an old one, so a behavioural gate per branch cannot be the
// whole defence: it can only cover branches that exist.
//
// The revalidation loop has THREE non-publishing terminal branches — the
// compile failed, it succeeded without adopting (a fallback to the same cached
// document), and publication was refused — and the dark recovery loop has TWO,
// because it has no adoption test. Five sites. The counts are asserted per loop
// as well as in total, since five could otherwise be reached by putting three
// in one loop and two in the wrong places.
//
// THE FIRST DRAFT OF THIS WALL ASSERTED FOUR AND WAS WRONG, and that is the
// strongest argument for counting: the author of the round that added the fifth
// branch miscounted the branches of the function being fixed, and the wall is
// what said so. Adding a branch changes these counts and fails here — the
// author is made to decide rather than to default to silence.
//
// The precedent is this file's own `supersedeLocked` call-site count.
func TestChaos87_WallEveryUnpublishedCompileBranchDiscardsItsEpisode(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_recovery.go")) // #nosec G304 -- fixed in-repo path
	if err != nil {
		t.Fatalf("read idp_recovery.go: %v", err)
	}
	body := string(src)

	if got := strings.Count(body, "discardSupersededRecoveryEpisode(rc.darkCandidate)") +
		strings.Count(body, "discardSupersededRecoveryEpisode(dc)"); got != 5 {
		t.Fatalf("the guarded discard has %d call sites, want exactly 5 — one per post-compile branch that does "+
			"NOT publish, across both loops. A new branch here needs its own discard; four rounds of this "+
			"review have each missed a NEW branch rather than regressed an old one", got)
	}
	for _, tc := range []struct {
		fn      string
		want    int
		because string
	}{
		{"func revalidateCacheServingProviders(", 3,
			"the compile failed, it succeeded without adopting, and publication was refused"},
		{"func runIdPRecoveryLoop(", 2,
			"the compile failed, and publication was refused (it has no adoption test)"},
	} {
		loop := chaos87SliceFunc(t, body, tc.fn)
		if !strings.Contains(loop, "noteIdPRecoverySuperseded(") {
			t.Fatalf("%s must still record a superseded publication", tc.fn)
		}
		if got := strings.Count(loop, "discardSupersededRecoveryEpisode("); got != tc.want {
			t.Fatalf("%s has %d guarded discards, want %d — one on each non-publishing branch: %s",
				tc.fn, got, tc.want, tc.because)
		}
	}
}

// chaos87GoDark leaves a profile ENABLED and STORED with no live provider and
// its cached document intact — the state runIdPRecoveryLoop selects on, and the
// one a boot whose startup compile failed leaves behind.
func chaos87GoDark(t *testing.T, id string) {
	t.Helper()
	idpRegistry.mu.Lock()
	delete(idpRegistry.live, id)
	idpRegistry.mu.Unlock()
	if n := len(idpRegistry.darkEnabledProfiles()); n != 1 {
		t.Fatalf("setup: expected one dark profile, got %d", n)
	}
}

// chaos87WaitForHeldFetch blocks until the recovery compile is actually ON THE
// WIRE against a held endpoint, so the admin write below is scheduled against
// the real window rather than against a sleep. It releases the hold before
// failing, or the loop goroutine would outlive the test still blocked.
//
// before is the endpoint's hit count read BEFORE the fetching goroutine was
// started. Read here instead, it raced that goroutine: a fetch that landed
// first was already counted, the count never moved again (the fetch is held),
// and the wait timed out on a run whose fetch had in fact arrived.
func chaos87WaitForHeldFetch(t *testing.T, idp *chaos87IdP, before int64, release func()) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for idp.held.Load() == 0 {
		if time.Now().After(deadline) {
			release()
			t.Fatal("the recovery compile never reached the held endpoint")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// chaos87WaitForLoop waits for the recovery loop to return on its own — it
// exits once nothing is dark and nothing is cache-serving — and cancels only to
// avoid leaking the goroutine on failure.
func chaos87WaitForLoop(t *testing.T, done <-chan struct{}, cancel context.CancelFunc) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		cancel()
		t.Fatal("the recovery loop did not finish")
	}
}

// IDP-18 (Codex review round 21). A fetch already on the wire when a deletion
// commits must not write the deleted generation's document back afterwards.
// Without the retirement fence the committed Forget is undone by the late Put,
// and recreating the same id and source while the IdP is down then compiles
// from the DELETED profile's signing material for up to StaleMaxAge.
func TestChaos87_LateFetchCannotUndoACommittedDelete(t *testing.T) {
	store := chaos87Env(t)
	corp := newChaos87IdP(t)
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if _, _, err := store.Get("corp", idpmeta.KindSAMLMetadata, corp.URL()); err != nil {
		t.Fatalf("setup: the live profile's document is not cached: %v", err)
	}

	hitsBefore := corp.hits.Load()
	release := corp.holdRequests()
	defer release()
	done := make(chan error, 1)
	go func() {
		_, err := compileIdPProfile(chaos87Profile("corp", corp.URL()))
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for corp.hits.Load() == hitsBefore {
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("the compile never reached the IdP")
		}
		time.Sleep(time.Millisecond)
	}
	if err := idpRegistry.Delete("corp"); err != nil {
		release()
		<-done
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := store.Get("corp", idpmeta.KindSAMLMetadata, corp.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		release()
		<-done
		t.Fatalf("the committed delete did not retire the document (Get = %v)", err)
	}
	release() // the IdP is UP: the in-flight fetch succeeds after the delete
	if err := <-done; err != nil {
		t.Fatalf("the in-flight compile failed: %v", err)
	}
	if _, _, err := store.Get("corp", idpmeta.KindSAMLMetadata, corp.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		t.Fatalf("a fetch that straddled the delete wrote the deleted generation's document back (Get = %v)", err)
	}
	corp.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err == nil {
		t.Fatal("a profile recreated during an outage compiled from the DELETED profile's cached metadata")
	}
}

// IDP-18 CONTROL. The fence must not become a tombstone: a profile recreated
// after the delete, with the IdP up, caches its own document and can then ride
// out an outage from it exactly like any other profile.
func TestChaos87_RecreateAfterDeleteStillCaches(t *testing.T) {
	store := chaos87Env(t)
	corp := newChaos87IdP(t)
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := idpRegistry.Delete("corp"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := idpRegistry.Upsert(chaos87Profile("corp", corp.URL())); err != nil {
		t.Fatalf("recreate: %v", err)
	}
	if _, _, err := store.Get("corp", idpmeta.KindSAMLMetadata, corp.URL()); err != nil {
		t.Fatalf("the recreated profile's own fetch was not cached: %v", err)
	}
	corp.down.Store(true)
	if _, err := compileIdPProfile(chaos87Profile("corp", corp.URL())); err != nil {
		t.Fatalf("the recreated profile cannot ride out an outage from its own document: %v", err)
	}
}

// IDP-19, Codex review round 22. The revalidation loop compiles its candidates
// one after another, so a candidate can wait behind another's slow fetch. A
// profile deleted during that wait used to capture the ALREADY-ADVANCED
// retirement epoch when its own fetch began, so the fence accepted its write and
// the deleted generation's document was cached again. The epoch is now captured
// when the candidate is SELECTED, under the registry lock.
func TestChaos87_QueuedRevalidationCandidateCannotRecacheADeletedProfile(t *testing.T) {
	store := chaos87Env(t)
	slow := newChaos87IdP(t)
	gone := newChaos87IdP(t)
	for _, p := range []*IdPProfile{chaos87Profile("slow", slow.URL()), chaos87Profile("gone", gone.URL())} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("healthy upsert %s: %v", p.ID, err)
		}
	}
	slow.down.Store(true)
	gone.down.Store(true)
	for _, p := range []*IdPProfile{chaos87Profile("slow", slow.URL()), chaos87Profile("gone", gone.URL())} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("upsert %s during the outage must publish from cache: %v", p.ID, err)
		}
	}
	if got := len(idpRegistry.cacheServingProfiles()); got != 2 {
		t.Fatalf("setup: %d cache-serving providers, want 2", got)
	}

	release := slow.holdRequests()
	defer release()
	before := slow.hits.Load()
	done := make(chan struct{})
	go func() {
		defer close(done)
		revalidateCacheServingProviders()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for slow.hits.Load() == before {
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("the first candidate's fetch never reached its IdP")
		}
		time.Sleep(time.Millisecond)
	}
	// "gone" is queued behind "slow" and has not fetched yet.
	goneHits := gone.hits.Load()
	if err := idpRegistry.Delete("gone"); err != nil {
		release()
		<-done
		t.Fatalf("delete: %v", err)
	}
	gone.down.Store(false) // its IdP answers when the queued fetch finally runs
	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("revalidation did not finish")
	}
	if gone.hits.Load() == goneHits {
		t.Fatal("setup: the queued candidate never fetched, so the gate exercised nothing")
	}
	if _, _, err := store.Get("gone", idpmeta.KindSAMLMetadata, gone.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		t.Fatalf("a candidate selected before the delete cached the deleted generation's document (Get = %v)", err)
	}
	gone.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("gone", gone.URL())); err == nil {
		t.Fatal("a profile recreated during an outage compiled from the DELETED profile's cached metadata")
	}
}

// IDP-19 (round 22), the PAIR wall. Both loops in idp_recovery.go — dark recovery
// and revalidation — compile candidates selected earlier under r.mu, so both
// must hand the compile the epoch captured at selection. The behavioural gate
// above drives the revalidation loop; this pins that neither loop compiles
// through the capture-at-fetch entry point, so the dark loop cannot drift.
func TestChaos87_RecoveryLoopsCompileWithTheSelectionEpoch(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(pkgSourceDir(), "idp_recovery.go"))
	if err != nil {
		t.Fatalf("read source: %v", err)
	}
	body := string(src)
	if strings.Contains(body, "compileIdPProfile(") {
		t.Fatal("idp_recovery.go compiles through compileIdPProfile, which captures the cache " +
			"retirement epoch at fetch time: a candidate queued behind a slow fetch would miss a delete")
	}
	if got := strings.Count(body, ".cacheGen)"); got != 2 {
		t.Fatalf("%d compile sites pass a candidate's captured cacheGen, want 2 (dark recovery + revalidation)", got)
	}
}

// IDP-19 (round 22), the DARK RECOVERY half — Codex's own reproducer. Two dark
// profiles with cached documents; the FIRST one's fetch is held so the second
// queues behind it; the second is deleted while it waits. Its compile then runs
// after the delete's Forget. Capturing the epoch when that fetch began accepted
// the write and cached the deleted generation's document again; the epoch taken
// at selection refuses it.
func TestChaos87_QueuedDarkRecoveryCandidateCannotRecacheADeletedProfile(t *testing.T) {
	store := chaos87Env(t)
	first := newChaos87IdP(t)
	gone := newChaos87IdP(t)
	for _, p := range []*IdPProfile{chaos87Profile("first", first.URL()), chaos87Profile("gone", gone.URL())} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("healthy upsert %s: %v", p.ID, err)
		}
	}
	// Both DARK: enabled and stored, no live provider, documents intact.
	idpRegistry.mu.Lock()
	delete(idpRegistry.live, "first")
	delete(idpRegistry.live, "gone")
	idpRegistry.mu.Unlock()
	if n := len(idpRegistry.darkEnabledProfiles()); n != 2 {
		t.Fatalf("setup: expected two dark profiles, got %d", n)
	}

	release := first.holdRequests()
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	before := first.hits.Load()
	go func() { defer close(done); runIdPRecoveryLoop(ctx) }()
	chaos87WaitForHeldFetch(t, first, before, release)

	// "gone" is queued behind "first" and has not fetched yet.
	goneHits := gone.hits.Load()
	if err := idpRegistry.Delete("gone"); err != nil {
		release()
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := store.Get("gone", idpmeta.KindSAMLMetadata, gone.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		release()
		t.Fatalf("setup: the committed delete did not retire the document (Get = %v)", err)
	}
	release() // both IdPs are UP: "first" goes live, "gone" fetches after its delete
	chaos87WaitForLoop(t, done, cancel)

	if gone.hits.Load() == goneHits {
		t.Fatal("setup: the queued candidate never fetched, so the gate exercised nothing")
	}
	if _, _, err := store.Get("gone", idpmeta.KindSAMLMetadata, gone.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		t.Fatalf("a dark candidate selected before the delete cached the deleted generation's document (Get = %v)", err)
	}
	gone.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("gone", gone.URL())); err == nil {
		t.Fatal("a profile recreated during an outage compiled from the DELETED profile's cached metadata")
	}
}

// IDP-19 CONTROL. The epoch is per profile, so a delete of an UNRELATED profile
// while a candidate waits in the queue must not fence that candidate: its fetch
// still refreshes its own cached document. This is the property the cheaper
// per-pass alternative recorded in row IDP-19 would give up, and the one
// TestPutIfCurrent_AnUnrelatedDeleteDoesNotFence pins at the store.
func TestChaos87_QueuedCandidateStillCachesAfterAnUnrelatedDelete(t *testing.T) {
	store := chaos87Env(t)
	slow := newChaos87IdP(t)
	keep := newChaos87IdP(t)
	other := newChaos87IdP(t)
	for _, p := range []*IdPProfile{chaos87Profile("slow", slow.URL()), chaos87Profile("keep", keep.URL()), chaos87Profile("other", other.URL())} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("healthy upsert %s: %v", p.ID, err)
		}
	}
	slow.down.Store(true)
	keep.down.Store(true)
	for _, p := range []*IdPProfile{chaos87Profile("slow", slow.URL()), chaos87Profile("keep", keep.URL())} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("upsert %s during the outage must publish from cache: %v", p.ID, err)
		}
	}
	if got := len(idpRegistry.cacheServingProfiles()); got != 2 {
		t.Fatalf("setup: %d cache-serving providers, want 2", got)
	}

	release := slow.holdRequests()
	defer release()
	before := slow.hits.Load()
	done := make(chan struct{})
	go func() {
		defer close(done)
		revalidateCacheServingProviders()
	}()
	deadline := time.Now().Add(5 * time.Second)
	for slow.hits.Load() == before {
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("the first candidate's fetch never reached its IdP")
		}
		time.Sleep(time.Millisecond)
	}
	// "keep" is queued behind "slow"; an UNRELATED profile is deleted meanwhile.
	if err := idpRegistry.Delete("other"); err != nil {
		release()
		<-done
		t.Fatalf("delete: %v", err)
	}
	keep.rotateSigningKey(t)
	keep.down.Store(false)
	release()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("revalidation did not finish")
	}
	doc, _, err := store.Get("keep", idpmeta.KindSAMLMetadata, keep.URL())
	if err != nil {
		t.Fatalf("the queued candidate's document is gone after an unrelated delete: %v", err)
	}
	if want, _ := keep.doc.Load().(string); string(doc) != want {
		t.Fatal("an unrelated profile's delete fenced the queued candidate: its fresh document was not cached")
	}
}

// IDP-20 (Codex review round 23). ReplaceAll is the THIRD serial compile queue
// outside r.mu. A snapshot [first, gone, invalid]: "first" is held on the
// wire, "gone" is deleted while it waits, then "gone" compiles and the invalid
// candidate aborts the snapshot. The abort publishes nothing, so "gone" stays
// deleted, and with the epoch captured at fetch time its document was back in
// the cache, where a recreate during an outage compiled from it. Every
// candidate's epoch is now captured before the queue starts.
func TestChaos87_QueuedSnapshotCandidateCannotRecacheADeletedProfile(t *testing.T) {
	store := chaos87Env(t)
	first := newChaos87IdP(t)
	gone := newChaos87IdP(t)
	if err := idpRegistry.Upsert(chaos87Profile("gone", gone.URL())); err != nil {
		t.Fatalf("healthy upsert: %v", err)
	}
	invalid := chaos87Profile("invalid", gone.URL())
	invalid.Name = "" // fails validateIdPProfile AFTER "gone" has compiled

	release := first.holdRequests()
	defer release()
	before := first.hits.Load()
	done := make(chan error, 1)
	go func() {
		done <- idpRegistry.ReplaceAll([]*IdPProfile{
			chaos87Profile("first", first.URL()), chaos87Profile("gone", gone.URL()), invalid,
		})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for first.hits.Load() == before {
		if time.Now().After(deadline) {
			release()
			<-done
			t.Fatal("the snapshot's first compile never reached its IdP")
		}
		time.Sleep(time.Millisecond)
	}
	// "gone" is queued behind "first" and has not fetched yet.
	goneHits := gone.hits.Load()
	if err := idpRegistry.Delete("gone"); err != nil {
		release()
		<-done
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := store.Get("gone", idpmeta.KindSAMLMetadata, gone.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		release()
		<-done
		t.Fatalf("setup: the committed delete did not retire the document (Get = %v)", err)
	}
	release()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("setup: the snapshot with an invalid candidate was accepted")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("ReplaceAll did not finish")
	}
	if gone.hits.Load() == goneHits {
		t.Fatal("setup: the queued candidate never fetched, so the gate exercised nothing")
	}
	if _, _, err := store.Get("gone", idpmeta.KindSAMLMetadata, gone.URL()); !errors.Is(err, idpmeta.ErrNoEntry) {
		t.Fatalf("an aborted snapshot left the deleted profile's document cached (Get = %v)", err)
	}
	gone.down.Store(true)
	if err := idpRegistry.Upsert(chaos87Profile("gone", gone.URL())); err == nil {
		t.Fatal("a profile recreated during an outage compiled from the DELETED profile's cached metadata")
	}
}

// IDP-20 CONTROL. The epoch is captured PER CANDIDATE, so deleting an
// unrelated profile while another waits in the snapshot queue must not fence
// it: its own document still refreshes. Nothing pinned this — a single epoch
// shared across the pass passes
// TestChaos87_QueuedSnapshotCandidateCannotRecacheADeletedProfile and silently
// gives the per-profile fence up, which is the same property
// TestChaos87_QueuedCandidateStillCachesAfterAnUnrelatedDelete pins for the
// recovery loops and TestPutIfCurrent_AnUnrelatedDeleteDoesNotFence pins at the
// store.
//
// "keep" is deleted and recreated FIRST so its retirement epoch is non-zero
// while every other profile's is still 0. That is what makes this control
// discriminate: a shared epoch carries some other profile's reading, which no
// longer matches "keep", and PutIfCurrent refuses a write the per-candidate
// capture accepts. Without that step both shapes read 0 everywhere and the
// control proves nothing — measured, not assumed: the first draft of this test
// omitted it and the per-pass mutation passed.
func TestChaos87_QueuedSnapshotCandidateStillCachesAfterAnUnrelatedDelete(t *testing.T) {
	store := chaos87Env(t)
	slow := newChaos87IdP(t)
	keep := newChaos87IdP(t)
	other := newChaos87IdP(t)
	for _, p := range []*IdPProfile{
		chaos87Profile("slow", slow.URL()),
		chaos87Profile("keep", keep.URL()),
		chaos87Profile("other", other.URL()),
	} {
		if err := idpRegistry.Upsert(p); err != nil {
			t.Fatalf("healthy upsert %s: %v", p.ID, err)
		}
	}
	if err := idpRegistry.Delete("keep"); err != nil {
		t.Fatalf("bump keep's epoch (delete): %v", err)
	}
	if err := idpRegistry.Upsert(chaos87Profile("keep", keep.URL())); err != nil {
		t.Fatalf("bump keep's epoch (recreate): %v", err)
	}
	keep.doc.Store(chaos87MetadataXML(t, "cert-B")) // a NEW document, so a refusal is visible

	snapshot := []*IdPProfile{
		chaos87Profile("slow", slow.URL()),
		chaos87Profile("keep", keep.URL()),
		chaos87Profile("other", other.URL()),
	}
	release := slow.holdRequests()
	defer release()
	errCh := make(chan error, 1)
	before := slow.hits.Load()
	go func() { errCh <- idpRegistry.ReplaceAll(snapshot) }()
	chaos87WaitForHeldFetch(t, slow, before, release)

	if err := idpRegistry.Delete("other"); err != nil {
		release()
		t.Fatalf("delete unrelated: %v", err)
	}
	release()
	select {
	case <-errCh:
		// "other" was deleted mid-flight; either outcome is fine for this control.
	case <-time.After(30 * time.Second):
		t.Fatal("ReplaceAll did not return")
	}

	doc, _, err := store.Get("keep", idpmeta.KindSAMLMetadata, keep.URL())
	if err != nil {
		t.Fatalf("an unrelated delete fenced a queued candidate's own cache write (Get = %v)", err)
	}
	if !bytes.Contains(doc, []byte("cert-B")) {
		t.Fatal("an unrelated delete stopped a queued candidate refreshing its own document")
	}
}
