package main

// cdr_enroll_receipts_gui_test.go — the console's "Enrollments that need
// attention" panel (CDR → Instances).
//
// An enrollment whose answer was lost, or whose credential could not be saved,
// leaves a durable receipt. Settling it was reachable only through the API.
// These tests pin the panel's wiring in the served console and the response
// fields its script reads, so a renamed field cannot silently empty the panel.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCDREnrollReceiptsGUI_PanelAndWiringRender(t *testing.T) {
	fx := newE2EFixture(t)
	resp := mustGet(t, fx.anonClient(), fx.srv.URL+"/") // SPA shell is public
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(body)

	for _, marker := range []string{
		`id="cdr-receipts-panel"`,
		`id="cdr-receipts-tbody"`,
		`id="cdr-receipts-result"`,
		// both actions must be in the click dispatch table, or the buttons do nothing
		`case 'cdrResolveEnrollment': cdrResolveEnrollment(arg); break;`,
		`case 'cdrRevokeOrphanCredential': cdrRevokeOrphanCredential(arg); break;`,
		// the endpoints the script calls
		`api('` + cdrEnrollReceiptsAPI + `')`,
		`api('` + cdrEnrollRecoverPath + `'`,
		// every classification the recover endpoint can return is worded
		`'` + cdrRecoverLanded + `'`,
		`'` + cdrRecoverNotIssued + `'`,
		`'` + cdrRecoverNotStored + `'`,
		// the two unsettled states select the rows
		`r.state === '` + cdrReceiptDispatched + `'`,
		`r.state === '` + cdrReceiptIssuedNotStored + `'`,
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("served console is missing %q", marker)
		}
	}
	// The panel starts hidden: a node with nothing unsettled shows nothing.
	if i := strings.Index(html, `id="cdr-receipts-panel"`); i >= 0 {
		if seg := html[i:min(i+80, len(html))]; !strings.Contains(seg, "display:none") {
			t.Errorf("cdr-receipts-panel must start hidden; got %q", seg)
		}
	}
}

// The script reads these keys from GET …/enroll/receipts and POST …/enroll/recover.
func TestCDREnrollReceiptsGUI_ResponseFieldsThePanelReads(t *testing.T) {
	resetCDRState(t)
	tlReceiptsOnDisk(t)
	orphan := "sha256:" + strings.Repeat("0b", 32)
	const op = "gui-orphan-0123456789abcdef"
	if err := cdrEnrollReceipts.Put(CDREnrollReceipt{OperationID: op, Name: "sluice-01", Endpoint: "sluice:8443",
		ServerFingerprint: strings.Repeat("ab", 32), State: cdrReceiptIssuedNotStored, Fingerprint: orphan, Actor: "admin@198.51.100.1"}); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	apiCDREnrollReceipts(w, newAdminRequest(http.MethodGet, cdrEnrollReceiptsAPI, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET receipts: %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Receipts  []map[string]any `json:"receipts"`
		Integrity map[string]any   `json:"integrity"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Receipts) != 1 {
		t.Fatalf("receipts = %v; want the one seeded", list.Receipts)
	}
	for k, want := range map[string]any{"operationId": op, "name": "sluice-01", "endpoint": "sluice:8443",
		"state": cdrReceiptIssuedNotStored, "fingerprint": orphan, "actor": "admin@198.51.100.1"} {
		if list.Receipts[0][k] != want {
			t.Errorf("receipt[%q] = %v; want %v", k, list.Receipts[0][k], want)
		}
	}
	if _, ok := list.Receipts[0]["startedAt"]; !ok {
		t.Error("receipt must carry startedAt")
	}
	if ok, _ := list.Integrity["ok"].(bool); !ok {
		t.Errorf("integrity.ok = %v; want true for a sound file", list.Integrity["ok"])
	}
}
