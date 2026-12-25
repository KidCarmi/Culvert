package main

// ca_upload_keyusage_test.go — the MITM-CA upload gate must also refuse a CA
// whose own key usage forbids signing certificates.
//
// The gate in front of the upload (ca.CheckCustomCA) is documented as "a CA
// that can sign a leaf right now", and checks the validity window only. A
// certificate with BasicConstraints CA:TRUE and a keyUsage extension that
// lacks keyCertSign (a TLS-server or signing certificate issued from the wrong
// template is the ordinary way to get one) is inside its window, so it was
// answered 200 "persisted" and replaced the working CA in memory and on disk.
// x509.CreateCertificate does not look at the parent's key usage, so the proxy
// goes on minting leaves — and every client rejects every one of them (RFC 5280
// §4.2.1.3; Go, BoringSSL and NSS all enforce it). Unlike the expired case, the
// sign path does not fail closed and Usable() stays nil, so nothing on the
// gateway reports it.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// customCAPEMWithKeyUsage issues a self-signed, currently valid CA:TRUE
// certificate carrying exactly the given key usage.
func customCAPEMWithKeyUsage(t *testing.T, usage x509.KeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Customer Inspection CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// clientAcceptsLeafFromActiveCA mints a leaf the way an inspected CONNECT does
// and verifies it the way a client that trusts the active CA does.
func clientAcceptsLeafFromActiveCA(t *testing.T) error {
	t.Helper()
	leaf, err := certMgr.GetCert(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil {
		return err
	}
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatalf("parse minted leaf: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certMgr.CACertPEM()) {
		t.Fatal("active CA PEM does not parse")
	}
	_, err = parsed.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com"})
	return err
}

func TestCertsUploadMITM_CAThatMayNotSignCertificatesIsRefused(t *testing.T) {
	bundlePath, workingPEM := withPersistedWorkingCA(t)
	if err := clientAcceptsLeafFromActiveCA(t); err != nil {
		t.Fatalf("precondition: a client rejects the working CA's leaf: %v", err)
	}
	// CA:TRUE, inside its validity window, keyUsage = digitalSignature only.
	certPEM, keyPEM := customCAPEMWithKeyUsage(t, x509.KeyUsageDigitalSignature)

	w := uploadMITMCA(t, certPEM, keyPEM)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for a CA without keyCertSign; body=%q", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "key usage") {
		t.Errorf("body = %q, want it to name the key usage as the fault", w.Body.String())
	}
	// The consequence, not just the status code: whatever CA is active after
	// the upload must still produce leaves a client accepts.
	if err := clientAcceptsLeafFromActiveCA(t); err != nil {
		t.Errorf("after the upload every inspected TLS handshake fails at the client: %v", err)
	}
	assertWorkingCASurvived(t, bundlePath, workingPEM)
}

// Negative control: a CA certificate with NO keyUsage extension is unrestricted
// (RFC 5280: the extension is what restricts), clients accept its leaves, and
// plenty of privately issued roots look like this. It must keep installing.
func TestCertsUploadMITM_CAWithoutKeyUsageExtensionIsStillInstalled(t *testing.T) {
	_, workingPEM := withPersistedWorkingCA(t)
	certPEM, keyPEM := customCAPEMWithKeyUsage(t, 0)

	w := uploadMITMCA(t, certPEM, keyPEM)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a CA with no keyUsage extension; body=%q", w.Code, w.Body.String())
	}
	if bytes.Equal(certMgr.CACertPEM(), workingPEM) {
		t.Fatal("the uploaded CA was not installed")
	}
	if err := clientAcceptsLeafFromActiveCA(t); err != nil {
		t.Errorf("a client rejects the leaf of a CA with no keyUsage extension: %v", err)
	}
}
