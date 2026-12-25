package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

// samlTestCertB64 returns a self-signed certificate expiring at notAfter, in
// the base64 form IdP metadata carries (wrapped, to prove whitespace is ignored).
func samlTestCertB64(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString(der)
	return b[:40] + "\n  " + b[40:]
}

func samlTestMetadata(keys ...saml.KeyDescriptor) *saml.EntityDescriptor {
	return &saml.EntityDescriptor{IDPSSODescriptors: []saml.IDPSSODescriptor{{
		SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: keys}},
	}}}
}

func samlTestKey(use, data string) saml.KeyDescriptor {
	return saml.KeyDescriptor{Use: use, KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
		X509Certificates: []saml.X509Certificate{{Data: data}}}}}
}

// The latest signing certificate decides: an encryption-only certificate and
// an unparseable one are ignored, and an older certificate published beside a
// newer one (an IdP mid-rotation) does not pull the answer earlier.
func TestSAMLLatestSigningCertExpiry(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	old, next, enc := now.Add(-24*time.Hour), now.Add(400*24*time.Hour), now.Add(900*24*time.Hour)
	ed := samlTestMetadata(
		samlTestKey("signing", samlTestCertB64(t, old)),
		samlTestKey("", samlTestCertB64(t, next)),
		samlTestKey("encryption", samlTestCertB64(t, enc)),
		samlTestKey("signing", "not-base64!"),
	)
	if got := samlLatestSigningCertExpiry(ed); !got.Equal(next.UTC()) {
		t.Fatalf("latest signing expiry = %v, want %v", got, next.UTC())
	}
	if got := samlLatestSigningCertExpiry(nil); !got.IsZero() {
		t.Fatalf("nil metadata must yield zero, got %v", got)
	}
	if got := samlLatestSigningCertExpiry(samlTestMetadata(samlTestKey("encryption", samlTestCertB64(t, enc)))); !got.IsZero() {
		t.Fatalf("metadata without a signing certificate must yield zero, got %v", got)
	}
}

func TestSAMLSigningCertCheck(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if _, ok := samlSigningCertCheck("Okta", false, time.Time{}, now); ok {
		t.Fatal("no signing certificate must contribute nothing")
	}
	if _, ok := samlSigningCertCheck("Okta", false, now.Add(samlSigningCertWarnWindow+time.Hour), now); ok {
		t.Fatal("a certificate valid beyond the window must contribute nothing")
	}

	warn, ok := samlSigningCertCheck("Okta", false, now.Add(10*24*time.Hour+time.Hour), now)
	if !ok || warn.Code != "saml_idp_signing_cert" || warn.Status != diagWarn {
		t.Fatalf("want a warn row inside the window, got %+v ok=%v", warn, ok)
	}
	for _, want := range []string{`"Okta"`, "2027-01-03", "in 10 day(s)"} {
		if !strings.Contains(warn.Message, want) {
			t.Errorf("warn message %q lacks %q", warn.Message, want)
		}
	}
	if !strings.Contains(warn.OperatorAction, "paste") {
		t.Errorf("inline-metadata action must say to paste new metadata: %q", warn.OperatorAction)
	}

	fail, ok := samlSigningCertCheck("ADFS", true, now.Add(-time.Hour), now)
	if !ok || fail.Status != diagFail || !strings.Contains(fail.Message, "has expired") || !strings.Contains(fail.Message, `"ADFS"`) {
		t.Fatalf("want a fail row once expired, got %+v ok=%v", fail, ok)
	}
	if !strings.Contains(fail.OperatorAction, "re-save") {
		t.Errorf("remote-metadata action must say to re-save the provider: %q", fail.OperatorAction)
	}
}

// End to end through the registry: only a LIVE, enabled SAML provider is
// judged, and it is named by its profile name.
func TestCheckSAMLIdPSigningCert(t *testing.T) {
	orig := idpRegistry
	t.Cleanup(func() { idpRegistry = orig })
	prov := func(id, name string, expiry time.Time) (*IdPProfile, *SAMLProvider) {
		p := &IdPProfile{ID: id, Name: name, Type: IdPTypeSAML, Enabled: true, SAML: &SAMLProfileConfig{MetadataXML: "<x/>"}}
		return p, &SAMLProvider{profile: p, cfg: p.SAML, sp: &saml.ServiceProvider{
			IDPMetadata: samlTestMetadata(samlTestKey("signing", samlTestCertB64(t, expiry)))}}
	}
	healthyP, healthy := prov("s-ok", "Healthy Entra", time.Now().Add(200*24*time.Hour))
	soonP, soon := prov("s-soon", "Corporate Okta", time.Now().Add(5*24*time.Hour))
	deadP, dead := prov("s-dead", "Old ADFS", time.Now().Add(-time.Hour))
	offP, off := prov("s-off", "Disabled Lab", time.Now().Add(-time.Hour))
	offP.Enabled = false
	notLiveP, _ := prov("s-dark", "Not Compiled", time.Now().Add(-time.Hour))

	idpRegistry = &IdPRegistry{
		profiles: []*IdPProfile{healthyP, offP, notLiveP},
		live:     map[string]IdentityProvider{"s-ok": healthy, "s-off": off},
	}
	if got := checkSAMLIdPSigningCert(); len(got) != 0 {
		t.Fatalf("healthy, disabled and non-live providers must contribute nothing, got %+v", got)
	}

	idpRegistry.profiles = append(idpRegistry.profiles, soonP, deadP)
	idpRegistry.live["s-soon"], idpRegistry.live["s-dead"] = soon, dead
	got := checkSAMLIdPSigningCert()
	if len(got) != 2 {
		t.Fatalf("want two rows, got %+v", got)
	}
	if got[0].Status != diagWarn || !strings.Contains(got[0].Message, "Corporate Okta") {
		t.Errorf("row 0 = %+v, want warn naming Corporate Okta", got[0])
	}
	if got[1].Status != diagFail || !strings.Contains(got[1].Message, "Old ADFS") {
		t.Errorf("row 1 = %+v, want fail naming Old ADFS", got[1])
	}

	rows := 0
	for _, c := range buildOperatorContract().Checks {
		if c.Code == "saml_idp_signing_cert" {
			rows++
		}
	}
	if rows != 2 {
		t.Errorf("Diagnostics shows %d signing-certificate rows, want 2", rows)
	}
}
