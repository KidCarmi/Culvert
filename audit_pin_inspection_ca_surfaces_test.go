package main

// Equivalence-audit pins for three CA-dependent arms that read the
// process-wide inspection CA manager (certMgr):
//
//   - apiCACert's PEM download (ui_security.go, `writeCACertPEM(w)` after the
//     JSON check): reached by a GET without an application/json Accept header
//     while a CA is loaded;
//   - apiCAStatus's `expiresIn` field (ui_security.go, `if !expiry.IsZero()`):
//     reached only while a CA is loaded;
//   - the tls support collector's string extraction fallback
//     (support_collectors_posture.go, `return ""`): reached only while NO CA is
//     loaded, because CACertInfo then carries no subject/issuer/fingerprint.
//
// certMgr is initialised in place (certMgr.InitCA) by tests such as
// TestAPICACert_Get_JSON and swapped by others, so whether a test that read the
// global saw a loaded CA depended on which tests the shuffle ran before it.
// Each pin installs its own manager (covIsoSecInstallCA / covIsoSecInstallEmptyCA,
// restored on cleanup) and asserts both outcomes.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// auditPinCACertGet calls GET /api/ca-cert as an admin with the given Accept
// header ("" for none).
func auditPinCACertGet(t *testing.T, accept string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/ca-cert", http.NoBody)
	r.RemoteAddr = "127.0.0.1:9999"
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	apiCACert(w, adminCtx(r))
	return w
}

// TestAuditPin_CACertDownloadServesPEMWithoutJSONAccept: with a CA loaded, a
// GET that does not ask for JSON downloads the CA certificate as PEM; one that
// asks for JSON gets the metadata instead.
func TestAuditPin_CACertDownloadServesPEMWithoutJSONAccept(t *testing.T) {
	cm := covIsoSecInstallCA(t)

	w := auditPinCACertGet(t, "")
	if w.Code != http.StatusOK {
		t.Fatalf("PEM download status = %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/x-pem-file" {
		t.Fatalf("PEM download Content-Type = %q, want application/x-pem-file", ct)
	}
	if want := string(cm.CACertPEM()); want == "" || w.Body.String() != want {
		t.Fatalf("PEM download body is not the installed CA's PEM (%d bytes, want %d)", w.Body.Len(), len(want))
	}

	// Control: the JSON Accept arm returns the metadata, not the PEM.
	w = auditPinCACertGet(t, "application/json")
	if w.Code != http.StatusOK {
		t.Fatalf("JSON metadata status = %d, want 200", w.Code)
	}
	var info map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil {
		t.Fatalf("JSON metadata body %q: %v", w.Body.String(), err)
	}
	if info["fingerprint"] != cm.CACertInfo()["fingerprint"] || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("JSON metadata = %v, want the installed CA's metadata without PEM", info)
	}
}

// auditPinCAStatus calls GET /api/ca/status as an admin and decodes it.
func auditPinCAStatus(t *testing.T) map[string]any {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/ca/status", http.NoBody)
	r.RemoteAddr = "127.0.0.1:9999"
	w := httptest.NewRecorder()
	apiCAStatus(w, adminCtx(r))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/ca/status = %d, want 200", w.Code)
	}
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode /api/ca/status: %v", err)
	}
	return m
}

// TestAuditPin_CAStatusReportsExpiresInForLoadedCA: a loaded CA's status
// carries expiresIn, its remaining lifetime rounded to the hour; a node with
// no CA has no expiry to report and omits the field.
func TestAuditPin_CAStatusReportsExpiresInForLoadedCA(t *testing.T) {
	covIsoSecInstallEmptyCA(t)
	if m := auditPinCAStatus(t); m["expiresIn"] != nil {
		t.Fatalf("control: expiresIn = %v with no CA loaded, want absent", m["expiresIn"])
	}

	cm := covIsoSecInstallCA(t)
	m := auditPinCAStatus(t)
	got, ok := m["expiresIn"].(string)
	if !ok {
		t.Fatalf("expiresIn = %v with a CA loaded, want a duration string", m["expiresIn"])
	}
	d, err := time.ParseDuration(got)
	if err != nil {
		t.Fatalf("expiresIn %q is not a duration: %v", got, err)
	}
	if want := time.Until(cm.CAExpiry()); d <= 0 || d > want+time.Hour || d < want-2*time.Hour {
		t.Fatalf("expiresIn = %v, want about %v (the installed CA's remaining lifetime)", d, want)
	}
}

// TestAuditPin_TLSCollectorWithoutCAReportsNoCAIdentity: with no CA loaded the
// collector reports ca_ready false and an empty subject, issuer, fingerprint
// and validity dates (the extraction falls back to ""); with a CA loaded the
// same fields are populated.
func TestAuditPin_TLSCollectorWithoutCAReportsNoCAIdentity(t *testing.T) {
	identity := []string{"ca_subject", "ca_issuer", "ca_fingerprint_sha256", "ca_not_before", "ca_not_after"}

	covIsoSecInstallEmptyCA(t)
	m := covIsoSecCollectTLS(t)
	if m["ca_ready"] != false {
		t.Fatalf("ca_ready = %v with no CA loaded, want false", m["ca_ready"])
	}
	for _, k := range identity {
		if v, present := m[k]; present && v != "" {
			t.Errorf("%s = %v with no CA loaded, want empty", k, v)
		}
	}

	// Control: a loaded CA populates every identity field.
	covIsoSecInstallCA(t)
	m = covIsoSecCollectTLS(t)
	for _, k := range identity {
		if s, _ := m[k].(string); s == "" {
			t.Errorf("%s = %v with a CA loaded, want a value", k, m[k])
		}
	}
}
