package main

// ca_bundle_key_mismatch_test.go — a ca.bundle whose private key is not the
// certificate's (a hand-merged or half-rotated bundle, or a damaged backup).
//
// It loaded as a healthy CA and could not sign one leaf. Two consequences are
// pinned here: restore's validation accepted it over a working CA, and the
// gateway reported itself healthy while every inspected connection failed
// after the 200.

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ca"
	"github.com/KidCarmi/Culvert/internal/decryptobs"
)

// freshCABundleBlocks returns the CERTIFICATE and EC PRIVATE KEY PEM blocks of
// a newly generated CA, as SaveCA writes them without a passphrase.
func freshCABundleBlocks(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	cm := ca.New()
	if err := cm.InitCA(); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.bundle")
	if err := cm.SaveCA(path, ""); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}
	rest, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			certPEM = pem.EncodeToMemory(block)
		case "EC PRIVATE KEY":
			keyPEM = pem.EncodeToMemory(block)
		}
	}
	if certPEM == nil || keyPEM == nil {
		t.Fatal("bundle is missing a block")
	}
	return certPEM, keyPEM
}

// mismatchedCABundle is CA A's certificate beside CA B's key.
func mismatchedCABundle(t *testing.T) []byte {
	t.Helper()
	certA, _ := freshCABundleBlocks(t)
	_, keyB := freshCABundleBlocks(t)
	return bytes.Join([][]byte{certA, keyB}, nil)
}

func TestValidateCABundle_RefusesKeyThatIsNotTheCertificates(t *testing.T) {
	if err := validateCABundle(mismatchedCABundle(t), ""); err == nil {
		t.Fatal("restore validation accepted a ca.bundle whose key cannot sign for its certificate")
	}

	// Negative control: a matching pair still validates.
	certA, keyA := freshCABundleBlocks(t)
	if err := validateCABundle(bytes.Join([][]byte{certA, keyA}, nil), ""); err != nil {
		t.Fatalf("restore validation refused a matching bundle: %v", err)
	}
}

// An inspect-matched CONNECT must be refused BEFORE the 200 and counted, the
// same way an expired CA is (CHAOS-28) — not accepted and then dropped in the
// client handshake with nothing recorded as a CA fault.
func TestHandleTunnel_MismatchedCAKeyFailsClosedBeforeThe200(t *testing.T) {
	cm := ca.New()
	if err := cm.ImportBundle(mismatchedCABundle(t)); err != nil {
		t.Fatalf("ImportBundle: %v (the load posture is unchanged by this fix)", err)
	}
	prev := certMgr
	certMgr = cm
	prevLoadErr := sslInspectionLoadFailure()
	sslInspectionLoadError.Store("")
	resetCAUsabilityHealthForTest()
	t.Cleanup(func() {
		certMgr = prev
		sslInspectionLoadError.Store(prevLoadErr)
		resetCAUsabilityHealthForTest()
	})
	muteCAAlerts(t)

	const host = "ca-key-mismatch.example"
	dec := sslResolution{Action: SSLInspect, Source: decryptobs.DecisionPolicyInspect, ScopeID: "prof-ca"}
	match := &PolicyMatch{Rule: &PolicyRule{ID: "r-ca-mm", Name: "inspect-all"}}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodConnect, "http://"+host+":443", http.NoBody)
	r.Host = host + ":443"
	rr := httptest.NewRecorder()

	handleTunnel(rr, r, dec, match, ProxyIdentity{ClientIP: "198.51.100.78"})

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("CONNECT returned %d, want 502 (fail closed)", rr.Code)
	}
	if got := caUsabilityFailures().Blocks; got != 1 {
		t.Fatalf("CA usability blocks = %d, want 1: the CONNECT was not refused as an unusable-CA fault", got)
	}
	e, ok := findDecFailEntry(t, host)
	if !ok || e.Dec == nil {
		t.Fatal("no DECRYPT_FAILED row for the refused CONNECT")
	}
	if e.Dec.Outcome != "failed" || e.Dec.DecisionSource != "no_fail_open_502" {
		t.Fatalf("outcome/source = %q/%q, want failed/no_fail_open_502 (never a bypass)", e.Dec.Outcome, e.Dec.DecisionSource)
	}
	if b := rr.Body.String(); strings.Contains(strings.ToLower(b), "key") {
		t.Fatalf("502 body describes the CA fault to the client: %q", b)
	}
	if caInspectionUsable() {
		t.Fatal("caInspectionUsable() = true for a CA that cannot sign")
	}
}
