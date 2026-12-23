package ca

// key_mismatch_test.go — a bundle whose private key is not the certificate's.
//
// ImportBundle parsed the two PEM blocks independently and never compared
// them, so such a bundle loaded as a healthy CA (Ready, Usable) that could not
// sign one leaf: x509.CreateCertificate refuses a signer that is not the
// parent's key.

import (
	"crypto/tls"
	"errors"
	"testing"
)

// bundleParts returns the certificate and key PEM blocks of a fresh CA.
func bundleParts(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	cm := New()
	if err := cm.InitCA(); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	b, err := cm.exportBundle()
	if err != nil {
		t.Fatalf("exportBundle: %v", err)
	}
	return b.certPEM, b.keyPEM
}

func TestUsable_KeyThatIsNotTheCertificatesIsUnusable(t *testing.T) {
	certA, keyA := bundleParts(t)
	_, keyB := bundleParts(t)

	cm := New()
	if err := cm.ImportBundle(append(append([]byte{}, certA...), keyB...)); err != nil {
		t.Fatalf("ImportBundle: %v (the load posture is unchanged; the fault is reported by Usable)", err)
	}
	// The premise: this CA cannot sign anything.
	if _, err := cm.GetCert(&tls.ClientHelloInfo{ServerName: "mismatch.example"}); err == nil {
		t.Fatal("premise broken: a CA whose key is not its certificate's signed a leaf")
	}
	err := cm.Usable()
	if err == nil {
		t.Fatal("Usable() = nil for a CA that cannot sign a single leaf")
	}
	if !errors.Is(err, ErrCAUnusable) || !errors.Is(err, ErrCAKeyMismatch) {
		t.Fatalf("Usable() = %v, want ErrCAKeyMismatch wrapping ErrCAUnusable", err)
	}

	// Negative control: the same certificate with its own key is usable, and a
	// later install of a matching pair clears the verdict.
	if err := cm.ImportBundle(append(append([]byte{}, certA...), keyA...)); err != nil {
		t.Fatalf("ImportBundle(matching): %v", err)
	}
	if err := cm.Usable(); err != nil {
		t.Fatalf("Usable() = %v for a matching pair, want nil", err)
	}
	if _, err := cm.GetCert(&tls.ClientHelloInfo{ServerName: "match.example"}); err != nil {
		t.Fatalf("matching pair could not sign: %v", err)
	}
}
