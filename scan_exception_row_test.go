package main

// F-018, second half — the allow row of a plain-HTTP request, and of an
// inspected inner request whose rule does not log full URLs, is written at the
// policy decision, before the response body exists. When that body was then
// forwarded WITHOUT a completed inspection, nothing in the traffic record said
// so.
//
// The record is completed by exception: one SCAN_INCOMPLETE follow-up row for
// failed_open, skipped_size and scanned_partial, and nothing more for a clean
// scan or for a response that was not scanned because of how the node is
// configured. These tests drive whole requests through handleRequest (and the
// inspected exchange through the production pipeline) against the engines
// scan_inspection_outcome_test.go stands up, and read the rows back from the
// ring by content — never by ring length.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/logstore"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// ── fixtures ──────────────────────────────────────────────────────────────────

// exceptionOrigin is a plain-HTTP origin that answers every request with body.
// chunked ⇒ no Content-Length (the body is flushed before the handler ends),
// which is the only way a plain-HTTP body can reach the scan window and run
// past it.
func exceptionOrigin(t *testing.T, body []byte, chunked bool) (url, hostPort string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		if chunked {
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, strings.TrimPrefix(srv.URL, "http://")
}

// allowRuleFor installs one allow rule for the origin and returns its ULID.
// setupProxyTest clears the rulebase at start only, so the previous rules are
// restored afterwards.
func allowRuleFor(t *testing.T, name, hostPort string, mutate func(*PolicyRule)) string {
	t.Helper()
	setupProxyTest(t)
	snapshotPolicyStoreForTest(t)
	hostOnly, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("origin address %q: %v", hostPort, err)
	}
	rule := PolicyRule{Priority: 1, Name: name, Action: ActionAllow, DestFQDN: hostOnly}
	if mutate != nil {
		mutate(&rule)
	}
	policyStore.Add(rule)
	return ruleIDByName(t, name)
}

// rowsFor returns the ring rows for host with the given status, oldest first.
func rowsFor(host, status string) []LogEntry {
	entries := logGet() // newest first
	var out []LogEntry
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Host == host && entries[i].Status == status {
			out = append(out, entries[i])
		}
	}
	return out
}

// assertNoRowExcept fails if the ring holds a row for host whose status is not
// allowed ("" = no row at all is allowed).
func assertNoRowExcept(t *testing.T, host, allowed string) {
	t.Helper()
	entries := logGet()
	for i := range entries { // index-based: LogEntry is large
		if entries[i].Host == host && (allowed == "" || entries[i].Status != allowed) {
			t.Fatalf("unexpected row for %s: %+v", host, entries[i])
		}
	}
}

// proxyGET sends one plain-HTTP GET through the whole request path.
func proxyGET(t *testing.T, url string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	handleRequest(w, makeRequest(url, nil))
	return w
}

// assertFollowsAllowRow checks the follow-up row is the allow row's twin in
// every field a person joins the two on, and says what the allow row could not.
func assertFollowsAllowRow(t *testing.T, allow, follow LogEntry, want secscan.Outcome) {
	t.Helper()
	if follow.Inspection != string(want) {
		t.Errorf("follow-up row inspection = %q, want %q", follow.Inspection, want)
	}
	if follow.Level != "WARN" {
		t.Errorf("follow-up row level = %q, want WARN (kept under storage pressure)", follow.Level)
	}
	if allow.Inspection != "" {
		t.Errorf("the allow row gained an inspection value %q; it is written before the body exists", allow.Inspection)
	}
	for _, f := range []struct{ name, allow, follow string }{
		{"client", allow.IP, follow.IP},
		{"method", allow.Method, follow.Method},
		{"host", allow.Host, follow.Host},
		{"uri", allow.URI, follow.URI},
		{"identity", allow.Identity, follow.Identity},
		{"auth source", allow.AuthSource, follow.AuthSource},
		{"rule", allow.RuleMatched, follow.RuleMatched},
		{"rule id", allow.RuleID, follow.RuleID},
		{"action", allow.ActionTaken, follow.ActionTaken},
		{"ssl action", allow.SSLAction, follow.SSLAction},
	} {
		if f.allow != f.follow {
			t.Errorf("follow-up row %s = %q, allow row has %q: the two rows cannot be joined", f.name, f.follow, f.allow)
		}
	}
	if follow.TS < allow.TS {
		t.Errorf("follow-up row (ts %d) precedes the allow row (ts %d)", follow.TS, allow.TS)
	}
}

// ── plain HTTP: a forwarded body without a completed inspection ───────────────

func TestScanException_PlainHTTPForwardedUnscannedWritesOneFollowUpRow(t *testing.T) {
	small := []byte("an ordinary body well inside the scan window")
	overWindow := append(bytes.Repeat([]byte("A"), inspectionTestLimit), []byte("-past-the-window")...)

	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T)
		body    []byte
		chunked bool
		want    secscan.Outcome
	}{
		{"scan service refuses connections (fail-open)",
			func(t *testing.T) { inspectionEngines(t, nil, refusedScanService(t)) }, small, false, secscan.OutcomeFailedOpen},
		{"scan service errors (fail-open)",
			func(t *testing.T) { inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusInternalServerError)) }, small, false, secscan.OutcomeFailedOpen},
		{"local antivirus errors (fail-open)",
			func(t *testing.T) { inspectionEngines(t, brokenClam{}, "") }, small, false, secscan.OutcomeFailedOpen},
		{"scan service window exceeded (413)",
			func(t *testing.T) {
				inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusRequestEntityTooLarge))
			}, small, false, secscan.OutcomeSkippedSize},
		{"declared Content-Length over the scan window",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, overWindow, false, secscan.OutcomeSkippedSize},
		{"body runs past the scan window",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, overWindow, true, secscan.OutcomeScannedPartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			url, host := exceptionOrigin(t, tc.body, tc.chunked)
			ruleID := allowRuleFor(t, "f018-exception", host, nil)

			w := proxyGET(t, url+"/download.bin")
			if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), tc.body) {
				t.Fatalf("status=%d, %d body bytes: the response must still be forwarded unchanged", w.Code, w.Body.Len())
			}

			allow := rowsFor(host, "OK")
			follow := rowsFor(host, scanIncompleteStatus)
			if len(allow) != 1 || len(follow) != 1 {
				t.Fatalf("got %d allow row(s) and %d follow-up row(s), want exactly one of each", len(allow), len(follow))
			}
			assertFollowsAllowRow(t, allow[0], follow[0], tc.want)
			if follow[0].RuleID != ruleID || follow[0].RuleMatched != "f018-exception" {
				t.Errorf("follow-up row attributed to %q (%q), want the allow rule", follow[0].RuleMatched, follow[0].RuleID)
			}
			if follow[0].URI != "" {
				t.Errorf("follow-up row logged a URL (%q) for a rule that does not log full URLs", follow[0].URI)
			}
		})
	}
}

// A clean scan, a response that needed no scan, a refused response and a
// response not scanned because of configuration all leave the record as it
// was: the allow row (and, for a refusal, the block row) and nothing else.
func TestScanException_PlainHTTPOrdinaryAndConfiguredOutcomesWriteNoFollowUpRow(t *testing.T) {
	small := []byte("an ordinary body well inside the scan window")
	exactlyWindow := bytes.Repeat([]byte("B"), inspectionTestLimit)

	for _, tc := range []struct {
		name      string
		setup     func(t *testing.T, host string)
		body      []byte
		chunked   bool
		wantCode  int
		wantBlock string // status of the one block row expected, "" = none
	}{
		{"scanned and clean", func(t *testing.T, _ string) { inspectionEngines(t, cleanClam{}, "") }, small, false, http.StatusOK, ""},
		{"clean body of exactly the window size", func(t *testing.T, _ string) { inspectionEngines(t, cleanClam{}, "") }, exactlyWindow, true, http.StatusOK, ""},
		{"empty body", func(t *testing.T, _ string) { inspectionEngines(t, cleanClam{}, "") }, nil, false, http.StatusOK, ""},
		{"body scanning disabled", func(t *testing.T, _ string) { inspectionEngines(t, nil, "") }, small, false, http.StatusOK, ""},
		{"host on the scan allowlist, engine would have refused it", func(t *testing.T, host string) {
			inspectionEngines(t, findingClam{}, "")
			excludeScanHost(t, host)
		}, small, false, http.StatusOK, ""},
		{"host on the scan allowlist, declared length over the window", func(t *testing.T, host string) {
			inspectionEngines(t, cleanClam{}, "")
			excludeScanHost(t, host)
		}, bytes.Repeat([]byte("C"), inspectionTestLimit*2), false, http.StatusOK, ""},
		{"antivirus finding is refused", func(t *testing.T, _ string) { inspectionEngines(t, findingClam{}, "") }, small, false, http.StatusForbidden, "SCAN_BLOCKED"},
		{"exhausted scan budget is refused", func(t *testing.T, _ string) { inspectionEngines(t, shortScanBudget(t), "") }, small, false, http.StatusForbidden, "SCAN_BLOCKED"},
		{"scan service at capacity is refused", func(t *testing.T, _ string) {
			inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusTooManyRequests))
		}, small, false, http.StatusForbidden, "SCAN_BLOCKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url, host := exceptionOrigin(t, tc.body, tc.chunked)
			tc.setup(t, host)
			allowRuleFor(t, "f018-ordinary", host, nil)

			w := proxyGET(t, url+"/download.bin")
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d: the posture must not change", w.Code, tc.wantCode)
			}
			if got := rowsFor(host, scanIncompleteStatus); len(got) != 0 {
				t.Fatalf("unexpected follow-up row: %+v", got[0])
			}
			if got := rowsFor(host, "OK"); len(got) != 1 {
				t.Fatalf("got %d allow rows, want the one written at the policy decision", len(got))
			}
			if tc.wantBlock == "" {
				assertNoRowExcept(t, host, "OK")
				return
			}
			if got := rowsFor(host, tc.wantBlock); len(got) != 1 {
				t.Fatalf("got %d %s rows, want the existing block row only", len(got), tc.wantBlock)
			}
		})
	}
}

// The follow-up row repeats the URL exactly when the allow row has one, and
// names "default-allow" exactly when no rule matched.
func TestScanException_PlainHTTPFollowUpMirrorsURLAndDefaultAllow(t *testing.T) {
	body := []byte("forwarded without a verdict")

	t.Run("rule logs full URLs", func(t *testing.T) {
		inspectionEngines(t, nil, refusedScanService(t))
		url, host := exceptionOrigin(t, body, false)
		allowRuleFor(t, "f018-fulluri", host, func(r *PolicyRule) { r.LogFullURI = true })

		if w := proxyGET(t, url+"/files/report.bin?token=secret"); w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		allow, follow := rowsFor(host, "OK"), rowsFor(host, scanIncompleteStatus)
		if len(allow) != 1 || len(follow) != 1 {
			t.Fatalf("got %d allow / %d follow-up rows, want one of each", len(allow), len(follow))
		}
		assertFollowsAllowRow(t, allow[0], follow[0], secscan.OutcomeFailedOpen)
		if follow[0].URI != host+"/files/report.bin" {
			t.Fatalf("follow-up row uri = %q, want host+path with no query", follow[0].URI)
		}
	})

	t.Run("no rule matched, default allow", func(t *testing.T) {
		inspectionEngines(t, nil, refusedScanService(t))
		url, host := exceptionOrigin(t, body, false)
		setupProxyTest(t)
		snapshotPolicyStoreForTest(t)
		t.Cleanup(func() { setDefaultPolicyAction("deny") }) // what setupProxyTest leaves
		setDefaultPolicyAction("allow")

		if w := proxyGET(t, url+"/x"); w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		allow, follow := rowsFor(host, "OK"), rowsFor(host, scanIncompleteStatus)
		if len(allow) != 1 || len(follow) != 1 {
			t.Fatalf("got %d allow / %d follow-up rows, want one of each", len(allow), len(follow))
		}
		assertFollowsAllowRow(t, allow[0], follow[0], secscan.OutcomeFailedOpen)
		if follow[0].RuleMatched != "default-allow" || follow[0].RuleID != "" {
			t.Fatalf("follow-up row rule = %q (%q), want default-allow with no rule id", follow[0].RuleMatched, follow[0].RuleID)
		}
	})

	// "Log traffic" off silences the routine allow row. It does not silence
	// the exception, exactly as it does not silence a block.
	t.Run("rule with traffic logging off still records the exception", func(t *testing.T) {
		inspectionEngines(t, nil, refusedScanService(t))
		url, host := exceptionOrigin(t, body, false)
		off := false
		ruleID := allowRuleFor(t, "f018-quiet", host, func(r *PolicyRule) { r.LogTraffic = &off })

		if w := proxyGET(t, url+"/x"); w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
		if got := rowsFor(host, "OK"); len(got) != 0 {
			t.Fatalf("a quiet rule wrote an allow row: %+v", got[0])
		}
		follow := rowsFor(host, scanIncompleteStatus)
		if len(follow) != 1 || follow[0].Inspection != string(secscan.OutcomeFailedOpen) || follow[0].RuleID != ruleID {
			t.Fatalf("follow-up rows = %+v, want one failed_open row attributed to the rule", follow)
		}
	})
}

// The follow-up row is a second ROW, not a second REQUEST and not a block:
// every counter keyed off a request moves exactly as it does for the same
// request with a clean scan.
func TestScanException_FollowUpRowIsNotCountedAsARequestOrABlock(t *testing.T) {
	body := []byte("forwarded without a verdict")

	run := func(t *testing.T, setup func(t *testing.T)) (total, blocked, fileBlocked, top int64, rows int) {
		t.Helper()
		setup(t)
		url, host := exceptionOrigin(t, body, false)
		allowRuleFor(t, "f018-counters", host, nil)
		// A difference, like the others: the host is 127.0.0.1 with a random
		// port, which an earlier test's origin may have used.
		top0, _ := topHosts.count(host)
		t0, b0, f0 := atomic.LoadInt64(&statTotal), atomic.LoadInt64(&statBlocked), atomic.LoadInt64(&statFileBlocked)
		const n = 5
		for range n {
			if w := proxyGET(t, url+"/x"); w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
		}
		top, _ = topHosts.count(host)
		return atomic.LoadInt64(&statTotal) - t0, atomic.LoadInt64(&statBlocked) - b0, atomic.LoadInt64(&statFileBlocked) - f0,
			top - top0, len(rowsFor(host, scanIncompleteStatus))
	}

	cTotal, cBlocked, cFile, cTop, cRows := run(t, func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") })
	eTotal, eBlocked, eFile, eTop, eRows := run(t, func(t *testing.T) { inspectionEngines(t, nil, refusedScanService(t)) })

	if cRows != 0 || eRows != 5 {
		t.Fatalf("follow-up rows: clean=%d outage=%d, want 0 and 5", cRows, eRows)
	}
	if cTotal != 5 || eTotal != 5 {
		t.Errorf("requests counted: clean=%d outage=%d, want 5 and 5 — a follow-up row is not a request", cTotal, eTotal)
	}
	if cBlocked != 0 || eBlocked != 0 || cFile != 0 || eFile != 0 {
		t.Errorf("block counters moved: clean=%d/%d outage=%d/%d — a follow-up row is not a block", cBlocked, cFile, eBlocked, eFile)
	}
	if cTop != 5 || eTop != 5 {
		t.Errorf("top-hosts count: clean=%d outage=%d, want 5 and 5", cTop, eTop)
	}
}

// An upgrade request the origin declined is an ordinary plain-HTTP response
// relayed by a second code path; it is completed the same way.
func TestScanException_DeclinedUpgradeResponseWritesFollowUpRow(t *testing.T) {
	inspectionEngines(t, nil, refusedScanService(t))
	const host = "declined-upgrade.f018.test"
	body := []byte("a file, not a websocket")
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/socket", http.NoBody)
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	match := &PolicyMatch{Rule: &PolicyRule{ID: "01F018RULEWS", Name: "f018-ws", Action: ActionAllow}, Action: ActionAllow}
	id := ProxyIdentity{ClientIP: "198.51.100.40", Identity: "alice", AuthSource: "local"}

	w := httptest.NewRecorder()
	relayDeclinedUpgrade(w, r, resp, match, id)
	if !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("relayed %q, want the origin's body", w.Body.Bytes())
	}
	row := mustInspectionRow(t, host, scanIncompleteStatus)
	if row.Inspection != string(secscan.OutcomeFailedOpen) || row.IP != id.ClientIP || row.Identity != "alice" ||
		row.RuleID != "01F018RULEWS" || row.Method != http.MethodGet {
		t.Fatalf("follow-up row = %+v", row)
	}
}

// ── inspected tunnel ──────────────────────────────────────────────────────────

func quietURLRule(name string) *PolicyMatch {
	return &PolicyMatch{Rule: &PolicyRule{ID: "01F018RULE" + name, Name: name, Action: ActionAllow}, Action: ActionAllow}
}

// runTunnelExchange drives one inner request of an inspected tunnel through
// the production exchange pipeline and then through the row writer of the
// named transport driver, exactly as that driver calls it on delivery.
func runTunnelExchange(t *testing.T, transport, host string, match *PolicyMatch, body []byte, deliverErr error) exchangeOutcome {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/files/report", http.NoBody)
	id := ProxyIdentity{ClientIP: "198.51.100.41", Identity: "alice", AuthSource: "local"}
	ex := &inspectExchange{
		outer: req, req: req, match: match, id: id, host: host, clientIP: id.ClientIP,
		responder: &spyResponder{},
		roundTrip: func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
				ContentLength: int64(len(body)),
				Body:          io.NopCloser(bytes.NewReader(body)),
			}, nil
		},
		deliver: func(resp *http.Response) error {
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				return err
			}
			return deliverErr
		},
	}
	out := runInspectExchange(ex)
	switch transport {
	case "h1":
		if out.kind == exDelivered {
			logInspectedInnerRequest(id.ClientIP, req, host, match, id, nil, out.inspection)
		}
	case "h2":
		if out.kind != exDeliverError { // the driver resets the stream on a delivery error
			handleH2StreamOutcome(httptest.NewRecorder(), out, req, host, req.URL.Path, id.ClientIP, match, id, nil)
		}
	default:
		t.Fatalf("unknown transport %q", transport)
	}
	return out
}

// With "log full URL" on, the delivered row already carries the outcome: no
// second row. With it off there is no delivered row, so the exception gets the
// follow-up row — on both transports.
func TestScanException_InspectedTunnelNoDuplicateWithFullURLFollowUpWithout(t *testing.T) {
	for _, transport := range []string{"h1", "h2"} {
		t.Run(transport+"/log full URL on: the delivered row says it, no follow-up", func(t *testing.T) {
			tunnelFullURLWritesNoFollowUp(t, transport)
		})
		t.Run(transport+"/log full URL off: one follow-up row", func(t *testing.T) {
			tunnelQuietRuleWritesOneFollowUp(t, transport)
		})
		t.Run(transport+"/log full URL off, clean scan: nothing", func(t *testing.T) {
			tunnelQuietRuleCleanScanWritesNothing(t, transport)
		})
	}
}

var tunnelUnscannedBody = []byte("forwarded without a verdict")

func tunnelFullURLWritesNoFollowUp(t *testing.T, transport string) {
	t.Helper()
	inspectionEngines(t, nil, refusedScanService(t))
	host := "fulluri-" + transport + ".tunnel.f018.test"
	if out := runTunnelExchange(t, transport, host, fullURLRule("f018-t-on"), tunnelUnscannedBody, nil); out.kind != exDelivered {
		t.Fatalf("exchange kind = %v, want delivered", out.kind)
	}
	delivered := rowsFor(host, "OK")
	if len(delivered) != 1 || delivered[0].Inspection != string(secscan.OutcomeFailedOpen) {
		t.Fatalf("delivered rows = %+v, want one carrying failed_open", delivered)
	}
	if got := rowsFor(host, scanIncompleteStatus); len(got) != 0 {
		t.Fatalf("duplicate: a follow-up row was written beside the delivered row: %+v", got[0])
	}
}

func tunnelQuietRuleWritesOneFollowUp(t *testing.T, transport string) {
	t.Helper()
	inspectionEngines(t, nil, refusedScanService(t))
	host := "quiet-" + transport + ".tunnel.f018.test"
	match := quietURLRule("f018-t-off")
	if out := runTunnelExchange(t, transport, host, match, tunnelUnscannedBody, nil); out.kind != exDelivered {
		t.Fatalf("exchange kind = %v, want delivered", out.kind)
	}
	if got := rowsFor(host, "OK"); len(got) != 0 {
		t.Fatalf("a rule without log-full-URL wrote a delivered row: %+v", got[0])
	}
	follow := rowsFor(host, scanIncompleteStatus)
	if len(follow) != 1 {
		t.Fatalf("got %d follow-up rows, want one", len(follow))
	}
	// The rows of an inspected tunnel that follow its CONNECT row carry
	// CONNECT, the bare host and "inspect" (as its block rows do), and the
	// follow-up row is attributed to the rule that allowed it.
	want := LogEntry{
		TS: follow[0].TS, Time: follow[0].Time,
		IP: "198.51.100.41", Identity: "alice", AuthSource: "local",
		Method: http.MethodConnect, Host: host, SSLAction: "inspect",
		Status: scanIncompleteStatus, Level: "WARN",
		RuleMatched: match.Rule.Name, RuleID: match.Rule.ID, ActionTaken: string(ActionAllow),
		Inspection: string(secscan.OutcomeFailedOpen),
	}
	gotJSON, _ := json.Marshal(follow[0])
	wantJSON, _ := json.Marshal(want)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("follow-up row\n got  %s\n want %s", gotJSON, wantJSON)
	}
}

func tunnelQuietRuleCleanScanWritesNothing(t *testing.T, transport string) {
	t.Helper()
	inspectionEngines(t, cleanClam{}, "")
	host := "clean-" + transport + ".tunnel.f018.test"
	if out := runTunnelExchange(t, transport, host, quietURLRule("f018-t-clean"), tunnelUnscannedBody, nil); out.kind != exDelivered {
		t.Fatalf("exchange kind = %v, want delivered", out.kind)
	}
	assertNoRowExcept(t, host, "")
}

// Every outcome, on the path where only a follow-up row can carry it.
func TestScanException_InspectedTunnelOnlyTheThreeExceptionsProduceARow(t *testing.T) {
	const bin, text = "application/octet-stream", "text/plain; charset=utf-8"
	small := []byte("an ordinary body well inside the scan window")
	overWindow := append(bytes.Repeat([]byte("A"), inspectionTestLimit), []byte("-past-the-window")...)

	for _, tc := range []struct {
		name  string
		host  string
		setup func(t *testing.T)
		ct    string
		body  []byte
		want  secscan.Outcome // OutcomeNone = no follow-up row
	}{
		{"refused scan service", "refused.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, refusedScanService(t)) }, bin, small, secscan.OutcomeFailedOpen},
		{"local antivirus error", "clamdown.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, brokenClam{}, "") }, bin, small, secscan.OutcomeFailedOpen},
		{"scan service 413", "svc413.x.f018.test",
			func(t *testing.T) {
				inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusRequestEntityTooLarge))
			}, bin, small, secscan.OutcomeSkippedSize},
		{"body past the scan window", "partial.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, overWindow, secscan.OutcomeScannedPartial},
		{"scanned and clean", "clean.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, small, secscan.OutcomeNone},
		{"no body bytes", "empty.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, nil, secscan.OutcomeNone},
		{"no engine enabled", "off.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "") }, bin, small, secscan.OutcomeNone},
		{"content type no enabled engine buffers", "type.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "", `f018-never-[0-9]+`) }, bin, small, secscan.OutcomeNone},
		{"text read by the pattern engine", "pattern.x.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "", `f018-never-[0-9]+`) }, text, small, secscan.OutcomeNone},
		{"host on the scan allowlist", "allowlisted.x.f018.test",
			func(t *testing.T) {
				inspectionEngines(t, findingClam{}, "")
				excludeScanHost(t, "allowlisted.x.f018.test")
			}, bin, small, secscan.OutcomeNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tc.host+"/a", http.NoBody)
			match := quietURLRule("f018-x")
			id := ProxyIdentity{ClientIP: "198.51.100.42"}
			ex := &inspectExchange{
				outer: req, req: req, match: match, id: id, host: tc.host, clientIP: id.ClientIP,
				responder: &spyResponder{},
				roundTrip: func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode:    http.StatusOK,
						Header:        http.Header{"Content-Type": []string{tc.ct}},
						ContentLength: int64(len(tc.body)),
						Body:          io.NopCloser(bytes.NewReader(tc.body)),
					}, nil
				},
				deliver: func(resp *http.Response) error {
					_, err := io.Copy(io.Discard, resp.Body)
					return err
				},
			}
			out := runInspectExchange(ex)
			if out.kind != exDelivered {
				t.Fatalf("exchange kind = %v, want delivered — the posture must not change", out.kind)
			}
			logInspectedInnerRequest(id.ClientIP, req, tc.host, match, id, nil, out.inspection)

			follow := rowsFor(tc.host, scanIncompleteStatus)
			if tc.want == secscan.OutcomeNone {
				if len(follow) != 0 {
					t.Fatalf("outcome %q wrote a follow-up row: %+v", out.inspection, follow[0])
				}
				return
			}
			if len(follow) != 1 || follow[0].Inspection != string(tc.want) {
				t.Fatalf("follow-up rows = %+v, want one carrying %q", follow, tc.want)
			}
		})
	}
}

// A refused inner response leaves its block row and nothing else.
func TestScanException_InspectedTunnelBlockedResponseWritesOnlyTheBlockRow(t *testing.T) {
	inspectionEngines(t, findingClam{}, "")
	const host = "finding.tunnel.f018.test"
	if out := runTunnelExchange(t, "h1", host, quietURLRule("f018-t-block"), []byte("payload"), nil); out.kind != exBlocked {
		t.Fatalf("exchange kind = %v, want blocked", out.kind)
	}
	if got := rowsFor(host, "SCAN_BLOCKED"); len(got) != 1 {
		t.Fatalf("got %d SCAN_BLOCKED rows, want the existing block row", len(got))
	}
	if got := rowsFor(host, scanIncompleteStatus); len(got) != 0 {
		t.Fatalf("a refused response also wrote a follow-up row: %+v", got[0])
	}
}

// A delivery that breaks part-way writes no delivered row on either transport,
// so the exception is recorded by the exchange itself — whatever the rule logs.
func TestScanException_InspectedTunnelBrokenDeliveryStillRecordsTheException(t *testing.T) {
	broken := errors.New("client went away")
	for _, tc := range []struct {
		name  string
		match *PolicyMatch
	}{
		{"rule logs full URLs", fullURLRule("f018-t-broken-on")},
		{"rule does not", quietURLRule("f018-t-broken-off")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspectionEngines(t, nil, refusedScanService(t))
			host := "broken-" + tc.match.Rule.Name + ".tunnel.f018.test"
			if out := runTunnelExchange(t, "h1", host, tc.match, []byte("forwarded without a verdict"), broken); out.kind != exDeliverError {
				t.Fatalf("exchange kind = %v, want a delivery error", out.kind)
			}
			follow := rowsFor(host, scanIncompleteStatus)
			if len(follow) != 1 || follow[0].Inspection != string(secscan.OutcomeFailedOpen) {
				t.Fatalf("follow-up rows = %+v, want one failed_open row", follow)
			}
			if got := rowsFor(host, "OK"); len(got) != 0 {
				t.Fatalf("a failed delivery wrote a delivered row: %+v", got[0])
			}
		})
	}

	t.Run("clean scan, broken delivery: nothing", func(t *testing.T) {
		inspectionEngines(t, cleanClam{}, "")
		const host = "broken-clean.tunnel.f018.test"
		runTunnelExchange(t, "h1", host, quietURLRule("f018-t-broken-clean"), []byte("clean"), broken)
		assertNoRowExcept(t, host, "")
	})
}

// ── every sink, with destination privacy on ───────────────────────────────────

func TestScanException_FollowUpRowReachesEverySinkPseudonymized(t *testing.T) {
	isolateLogRing(t)
	swapDecRedact(t, true)
	swapTrafficKey(t, []byte(testTrafficKey))

	// First: arming the syslog feed snapshots (and resets) request-log
	// persistence, so the JSONL file is configured after it.
	col := startLineCollector(t)
	armSyslogFeed(t, "tcp://"+col.addr)

	jsonl := filepath.Join(t.TempDir(), "request.jsonl")
	if err := initRequestLog(jsonl, 200); err != nil {
		t.Fatalf("initRequestLog: %v", err)
	}
	store, err := logstore.OpenTTL(t.TempDir(), 0, 0, nil, nil)
	if err != nil {
		t.Fatalf("open history store: %v", err)
	}
	prevStore := globalLogStore.Load()
	globalLogStore.Store(store)
	t.Cleanup(func() { globalLogStore.Store(prevStore); _ = store.Close() })

	const host, path = "patient-portal.f018x.test", "/records/alice"
	token := redactDestinationHost(host)
	id := ProxyIdentity{ClientIP: "198.51.100.43", Identity: "alice", AuthSource: "local"}
	recordScanException(id, http.MethodGet, host, "", path, fullURLRule("f018-sinks-x"), nil, secscan.OutcomeFailedOpen)

	check := func(sink string, raw []byte) {
		t.Helper()
		if !bytes.Contains(raw, []byte(`"status":"SCAN_INCOMPLETE"`)) || !bytes.Contains(raw, []byte(`"inspection":"failed_open"`)) {
			t.Errorf("%s: follow-up row or its outcome missing: %s", sink, raw)
		}
		if !bytes.Contains(raw, []byte(token)) {
			t.Errorf("%s: pseudonymized destination missing: %s", sink, raw)
		}
		if bytes.Contains(raw, []byte(host)) || bytes.Contains(raw, []byte("patient-portal")) {
			t.Errorf("%s: plaintext destination leaked: %s", sink, raw)
		}
	}

	row := mustInspectionRow(t, token, scanIncompleteStatus)
	ringJSON, _ := json.Marshal(row)
	check("ring", ringJSON)

	get := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		apiLogs(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logs?"+query, http.NoBody))
		return rec
	}
	rec := get("status=SCAN_INCOMPLETE")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs: %d %s", rec.Code, rec.Body.String())
	}
	check("api (memory)", rec.Body.Bytes())
	// The status filter is exact: the follow-up row is not a block row.
	if rec = get("status=SCAN_BLOCKED"); bytes.Contains(rec.Body.Bytes(), []byte(token)) {
		t.Errorf("the follow-up row matched the SCAN_BLOCKED filter: %s", rec.Body.Bytes())
	}

	stored := drainLogStore(t, store, 1)
	storeJSON, _ := json.Marshal(stored)
	check("history store", storeJSON)
	if rec = get("source=store&status=SCAN_INCOMPLETE"); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs?source=store: %d %s", rec.Code, rec.Body.String())
	}
	check("api (store)", rec.Body.Bytes())

	check("syslog", []byte(col.waitFor(t, token)))

	deadline := time.Now().Add(20 * time.Second)
	for {
		rec = get("source=file&status=SCAN_INCOMPLETE")
		if rec.Code == http.StatusOK && bytes.Contains(rec.Body.Bytes(), []byte(token)) {
			check("jsonl via api (file)", rec.Body.Bytes())
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the JSONL file never returned the row: %d %s", rec.Code, rec.Body.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ── the vocabulary and where it is presented ──────────────────────────────────

// Exactly three outcomes are exceptions. A value added to the vocabulary has
// to be classified here before it can ship.
func TestScanExceptionOutcome_ClassifiesTheWholeVocabulary(t *testing.T) {
	want := map[secscan.Outcome]bool{
		secscan.OutcomeFailedOpen:     true,
		secscan.OutcomeSkippedSize:    true,
		secscan.OutcomeScannedPartial: true,

		secscan.OutcomeScannedClean:    false,
		secscan.OutcomeNotApplicable:   false,
		secscan.OutcomeSkippedDisabled: false,
		secscan.OutcomeSkippedType:     false,
		secscan.OutcomeSkippedExcluded: false,
		// Refusals have their own block row and are never "forwarded".
		secscan.OutcomeBlocked:      false,
		secscan.OutcomeFailedClosed: false,
		secscan.OutcomeNone:         false,
	}
	for _, o := range append(secscan.Outcomes(), secscan.OutcomeNone) {
		exception, classified := want[o]
		if !classified {
			t.Errorf("outcome %q is not classified as exception / not exception", o)
			continue
		}
		if got := scanExceptionOutcome(o); got != exception {
			t.Errorf("scanExceptionOutcome(%q) = %v, want %v", o, got, exception)
		}
	}
}

func TestHTTPScanTrack_FinalAndNilSafety(t *testing.T) {
	var none *httpScanTrack
	none.set(secscan.OutcomeSkippedSize) // must not panic: callers may record nothing
	none.scanned(secscan.OutcomeScannedClean, eofReader{})

	for _, tc := range []struct {
		name  string
		set   secscan.Outcome
		rest  io.Reader
		fired bool
		want  secscan.Outcome
	}{
		{"body ended inside the window", secscan.OutcomeScannedClean, eofReader{}, false, secscan.OutcomeScannedClean},
		{"window filled, nothing relayed past it", secscan.OutcomeScannedClean, &overflowSignalReader{}, false, secscan.OutcomeScannedClean},
		{"window filled, tail relayed", secscan.OutcomeScannedClean, &overflowSignalReader{}, true, secscan.OutcomeScannedPartial},
		// An overflow never softens an outcome that already says "not scanned".
		{"fail-open, tail relayed", secscan.OutcomeFailedOpen, &overflowSignalReader{}, true, secscan.OutcomeFailedOpen},
		{"413, tail relayed", secscan.OutcomeSkippedSize, &overflowSignalReader{}, true, secscan.OutcomeSkippedSize},
	} {
		var tr httpScanTrack
		tr.scanned(tc.set, tc.rest)
		if o, ok := tc.rest.(*overflowSignalReader); ok {
			o.fired = tc.fired
		}
		if got := tr.final(); got != tc.want {
			t.Errorf("%s: final = %q, want %q", tc.name, got, tc.want)
		}
	}
	var untouched httpScanTrack
	if got := untouched.final(); got != secscan.OutcomeNone {
		t.Errorf("a response that never reached the scan stage reports %q", got)
	}
}

// The status is offered, coloured and explained wherever statuses are listed.
func TestScanException_StatusIsPresentedEverywhere(t *testing.T) {
	if got := levelForStatus(scanIncompleteStatus); got != "WARN" {
		t.Errorf("level = %q, want WARN", got)
	}
	read := func(parts ...string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(parts...)) // #nosec G304 -- repository files
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	legacy := read(staticIndexHTMLPath())
	for _, want := range []string{
		`<option value="SCAN_INCOMPLETE">`,
		`if (status === 'SCAN_INCOMPLETE')`,
	} {
		if !bytes.Contains(legacy, []byte(want)) {
			t.Errorf("static/index.html lacks %s", want)
		}
	}
	console := read(pkgSourceDir(), "frontend", "src", "features", "monitor", "trafficStatus.ts")
	if bytes.Count(console, []byte("SCAN_INCOMPLETE")) < 2 {
		t.Error("frontend trafficStatus.ts must give SCAN_INCOMPLETE a tone/meaning AND offer it in the status filter")
	}
	if !bytes.Contains(read(pkgSourceDir(), "api", "openapi", "openapi.yaml"), []byte("SCAN_INCOMPLETE")) {
		t.Error("api/openapi/openapi.yaml does not document SCAN_INCOMPLETE")
	}
	if !bytes.Contains(read(pkgSourceDir(), "docs", "operator", "scan-capacity-and-timeouts.md"), []byte("SCAN_INCOMPLETE")) {
		t.Error("the operator runbook does not document SCAN_INCOMPLETE")
	}
}

// A HEAD response repeats the resource's Content-Length and has no body. With
// a declared length past the scan window it used to be noted as skipped_size
// and produce a SCAN_INCOMPLETE row although nothing was forwarded. The same
// response to a GET is the control: it still is an exception.
func TestScanException_HEADResponseOverTheWindowIsNotAnException(t *testing.T) {
	inspectionEngines(t, cleanClam{}, "")
	for _, tc := range []struct {
		method string
		body   io.Reader
		want   secscan.Outcome
	}{
		{http.MethodHead, http.NoBody, ""},
		{http.MethodGet, bytes.NewReader(bytes.Repeat([]byte("A"), inspectionTestLimit+16)), secscan.OutcomeSkippedSize},
	} {
		r := httptest.NewRequestWithContext(t.Context(), tc.method, "http://files.example.com/big.bin", http.NoBody)
		resp := &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			ContentLength: int64(inspectionTestLimit + 16),
			Body:          io.NopCloser(tc.body),
		}
		var track httpScanTrack
		handled, err := scanHTTPResponseTracked(httptest.NewRecorder(), r, resp, ProxyIdentity{ClientIP: "198.51.100.77"}, &track)
		if handled || err != nil {
			t.Fatalf("%s: handled=%v err=%v, want the response forwarded", tc.method, handled, err)
		}
		if got := track.final(); got != tc.want {
			t.Errorf("%s: outcome = %q, want %q", tc.method, got, tc.want)
		}
		if scanExceptionOutcome(track.final()) != (tc.want != "") {
			t.Errorf("%s: exception row decision is wrong for outcome %q", tc.method, track.final())
		}
	}
}
