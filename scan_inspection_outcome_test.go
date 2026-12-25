package main

// F-018 — the request log could not tell a body that was scanned and found
// clean from one that was forwarded without a scan.
//
// These tests drive the real scan pipelines (scanInspectBody,
// scanHTTPResponseBody, runInspectExchange) against real engines stood up for
// the purpose — a ClamAV stand-in, the content-pattern engine, a scan service
// that refuses the connection — and assert on the request-log ROW each one
// leaves, read back from the ring by a host unique to the test. Rows are
// matched on content, never on ring length.
//
// What the field deliberately does NOT cover is pinned too
// (TestInspection_DecisionTimeRowsCarryNone): a row written at the policy
// decision is built before the upstream is contacted and stays byte-identical.
// The follow-up row that completes such a request when its body went out
// without a completed inspection is covered in scan_exception_row_test.go.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/logstore"
	"github.com/KidCarmi/Culvert/internal/scanner"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// ── fixtures ──────────────────────────────────────────────────────────────────

// findingClam reports every body as infected.
type findingClam struct{}

func (findingClam) Ping() error { return nil }
func (findingClam) Scan([]byte) (name string, found bool, err error) {
	return "Eicar-Test-Signature", true, nil
}

// brokenClam is a daemon that errors on every scan (CHAOS-10 fail-open leg).
type brokenClam struct{}

func (brokenClam) Ping() error { return nil }
func (brokenClam) Scan([]byte) (name string, found bool, err error) {
	return "", false, io.ErrUnexpectedEOF
}

// stalledClam holds every scan until the test ends, so the scan budget is
// what ends it.
type stalledClam struct{ release chan struct{} }

func (s stalledClam) Ping() error { return nil }
func (s stalledClam) Scan([]byte) (name string, found bool, err error) {
	<-s.release
	return "", false, nil
}

const inspectionTestLimit = 64

// inspectionEngines installs the scanning posture for one test and restores
// every singleton it touches. clam nil ⇒ local body scanning off. patterns ⇒
// the content-pattern (DPI) engine is on with them. remoteURL ⇒ the node
// delegates to a scan service at that address.
func inspectionEngines(t *testing.T, clam secscan.ClamScanner, remoteURL string, patterns ...string) {
	t.Helper()
	isolateLogRing(t)
	origSec, origDPI, origRemote := globalSecScanner, dpiScanner, globalRemoteScanner
	t.Cleanup(func() { globalSecScanner, dpiScanner, globalRemoteScanner = origSec, origDPI, origRemote })

	deps := secscan.Deps{}
	if clam != nil {
		deps.Clam = clam
	}
	sc := secscan.New(deps)
	sc.Init("", inspectionTestLimit, nil)
	t.Cleanup(sc.WaitStatusProbe) // LIFO: before the restore above
	globalSecScanner = sc

	dpiScanner = scanner.New(inspectionTestLimit)
	for _, p := range patterns {
		if err := dpiScanner.Add(p); err != nil {
			t.Fatalf("add pattern %q: %v", p, err)
		}
	}

	globalRemoteScanner = &RemoteScanner{}
	if remoteURL != "" {
		globalRemoteScanner.Init(remoteURL)
	}
}

// refusedScanService returns the address of a scan service nobody is
// listening on: every dial is refused.
func refusedScanService(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	return url
}

func scanServiceAnswering(t *testing.T, status int) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func shortScanBudget(t *testing.T) stalledClam {
	t.Helper()
	t.Cleanup(secscan.SetScanBudgetForTest(40 * time.Millisecond))
	clam := stalledClam{release: make(chan struct{})}
	t.Cleanup(func() { close(clam.release) })
	return clam
}

func excludeScanHost(t *testing.T, host string) {
	t.Helper()
	hashes, hosts := globalScanExclusions.Lists()
	t.Cleanup(func() { globalScanExclusions.Replace(hashes, hosts) })
	globalScanExclusions.Replace(hashes, append(append([]string(nil), hosts...), host))
}

// inspectionRow finds the newest ring row for host with the given status.
func inspectionRow(t *testing.T, host, status string) (LogEntry, bool) {
	t.Helper()
	entries := logGet()
	for i := range entries {
		if entries[i].Host == host && entries[i].Status == status {
			return entries[i], true
		}
	}
	return LogEntry{}, false
}

func mustInspectionRow(t *testing.T, host, status string) LogEntry {
	t.Helper()
	e, ok := inspectionRow(t, host, status)
	if !ok {
		t.Fatalf("no %s row for host %q in the request log", status, host)
	}
	return e
}

func fullURLRule(name string) *PolicyMatch {
	return &PolicyMatch{Rule: &PolicyRule{ID: "01F018RULE" + name, Name: name, Action: ActionAllow, LogFullURI: true}, Action: ActionAllow}
}

// runInspectedExchange drives ONE inner request of an inspected tunnel through
// the production exchange pipeline and then writes the row the transport
// driver writes on delivery, exactly as runH1InspectLoop does.
func runInspectedExchange(t *testing.T, host, contentType string, body []byte) (out exchangeOutcome, clientGot []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/files/report", http.NoBody)
	match := fullURLRule("f018-" + host)
	id := ProxyIdentity{ClientIP: "198.51.100.18", Identity: "alice", AuthSource: "local"}
	var delivered bytes.Buffer
	ex := &inspectExchange{
		outer: req, req: req, match: match, id: id, host: host, clientIP: id.ClientIP,
		responder: &spyResponder{},
		roundTrip: func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": []string{contentType}},
				ContentLength: int64(len(body)),
				Body:          io.NopCloser(bytes.NewReader(body)),
			}, nil
		},
		deliver: func(resp *http.Response) error {
			_, err := io.Copy(&delivered, resp.Body)
			return err
		},
	}
	out = runInspectExchange(ex)
	if out.kind == exDelivered {
		logInspectedInnerRequest(id.ClientIP, req, host, match, id, nil, out.inspection)
	}
	return out, delivered.Bytes()
}

// ── delivered bodies: the allow row of an inspected inner request ─────────────

// Every way an inspected body can reach the client, and the outcome its row
// must carry. Before the field existed all eleven rows were identical.
func TestInspection_DeliveredInnerRequestRowSaysWhatTheScanDid(t *testing.T) {
	const bin, text = "application/octet-stream", "text/plain; charset=utf-8"
	small := []byte("an ordinary body well inside the scan window")
	overWindow := append(bytes.Repeat([]byte("A"), inspectionTestLimit), []byte("-past-the-window")...)

	for _, tc := range []struct {
		name  string
		host  string
		setup func(t *testing.T)
		ct    string
		body  []byte
		want  secscan.Outcome
	}{
		{"scanned and clean", "clean.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, small, secscan.OutcomeScannedClean},
		{"scan window clean, remainder forwarded unscanned", "partial.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, overWindow, secscan.OutcomeScannedPartial},
		{"refused scan service fails open", "refused.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, refusedScanService(t)) }, bin, small, secscan.OutcomeFailedOpen},
		{"erroring scan service fails open", "http500.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusInternalServerError)) }, bin, small, secscan.OutcomeFailedOpen},
		{"local antivirus error fails open", "clamdown.f018.test",
			func(t *testing.T) { inspectionEngines(t, brokenClam{}, "") }, bin, small, secscan.OutcomeFailedOpen},
		{"scan service window exceeded (413)", "svc413.f018.test",
			func(t *testing.T) {
				inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusRequestEntityTooLarge))
			}, bin, small, secscan.OutcomeSkippedSize},
		{"no engine enabled", "off.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "") }, bin, small, secscan.OutcomeSkippedDisabled},
		{"only the text-pattern engine is on and the body is binary", "type.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "", `f018-never-[0-9]+`) }, bin, small, secscan.OutcomeSkippedType},
		{"only the text-pattern engine is on and it read the body", "pattern.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "", `f018-never-[0-9]+`) }, text, small, secscan.OutcomeScannedClean},
		{"host on the scan allowlist", "allowlisted.f018.test",
			func(t *testing.T) {
				inspectionEngines(t, findingClam{}, "")
				excludeScanHost(t, "allowlisted.f018.test")
			}, bin, small, secscan.OutcomeSkippedExcluded},
		{"no body bytes", "empty.f018.test",
			func(t *testing.T) { inspectionEngines(t, cleanClam{}, "") }, bin, nil, secscan.OutcomeNotApplicable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			out, delivered := runInspectedExchange(t, tc.host, tc.ct, tc.body)
			if out.kind != exDelivered {
				t.Fatalf("exchange kind = %v, want delivered — the posture must not change", out.kind)
			}
			if !bytes.Equal(delivered, tc.body) {
				t.Fatalf("delivered %d bytes, want the %d-byte body unchanged", len(delivered), len(tc.body))
			}
			row := mustInspectionRow(t, tc.host, "OK")
			if row.Inspection != string(tc.want) {
				t.Fatalf("row inspection = %q, want %q", row.Inspection, tc.want)
			}
			if row.URI == "" || row.SSLAction != "inspect" {
				t.Fatalf("row lost its existing fields: uri=%q sslAction=%q", row.URI, row.SSLAction)
			}
		})
	}
}

// ── refused bodies: the block row says finding vs. unfinished scan ────────────

func TestInspection_InspectBlockRowSeparatesFindingFromUnfinishedScan(t *testing.T) {
	for _, tc := range []struct {
		name   string
		host   string
		setup  func(t *testing.T)
		ct     string
		body   string
		status string
		want   secscan.Outcome
	}{
		{"antivirus finding", "finding.f018.test",
			func(t *testing.T) { inspectionEngines(t, findingClam{}, "") },
			"application/octet-stream", "payload", "SCAN_BLOCKED", secscan.OutcomeBlocked},
		{"content pattern", "pattern-hit.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, "", `f018-secret-[0-9]+`) },
			"text/plain", "leak f018-secret-42", "DPI_BLOCKED", secscan.OutcomeBlocked},
		{"exhausted scan budget fails closed", "budget.f018.test",
			func(t *testing.T) { inspectionEngines(t, shortScanBudget(t), "") },
			"application/octet-stream", "payload the scanner never answers for", "SCAN_BLOCKED", secscan.OutcomeFailedClosed},
		{"scan service at capacity fails closed", "capacity.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusTooManyRequests)) },
			"application/octet-stream", "payload", "SCAN_BLOCKED", secscan.OutcomeFailedClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			out, delivered := runInspectedExchange(t, tc.host, tc.ct, []byte(tc.body))
			if out.kind != exBlocked {
				t.Fatalf("exchange kind = %v, want blocked", out.kind)
			}
			if len(delivered) != 0 {
				t.Fatalf("a refused body reached the client: %q", delivered)
			}
			row := mustInspectionRow(t, tc.host, tc.status)
			if row.Inspection != string(tc.want) {
				t.Fatalf("%s row inspection = %q, want %q", tc.status, row.Inspection, tc.want)
			}
			if _, ok := inspectionRow(t, tc.host, "OK"); ok {
				t.Fatal("a refused inner request must not also log a delivered row")
			}
		})
	}
}

func plainHTTPScan(t *testing.T, host string, body []byte) (handled bool, rec *httptest.ResponseRecorder) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/download.bin", http.NoBody)
	r.RemoteAddr = "198.51.100.19:4321"
	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	rec = httptest.NewRecorder()
	handled, readErr := scanHTTPResponseBody(rec, r, resp, ProxyIdentity{Identity: "alice", AuthSource: "local"})
	if readErr != nil {
		t.Fatalf("unexpected body read error: %v", readErr)
	}
	return handled, rec
}

func TestInspection_PlainHTTPBlockRowSeparatesFindingFromUnfinishedScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		host  string
		setup func(t *testing.T)
		want  secscan.Outcome
	}{
		{"antivirus finding", "finding.plain.f018.test",
			func(t *testing.T) { inspectionEngines(t, findingClam{}, "") }, secscan.OutcomeBlocked},
		{"exhausted scan budget fails closed", "budget.plain.f018.test",
			func(t *testing.T) { inspectionEngines(t, shortScanBudget(t), "") }, secscan.OutcomeFailedClosed},
		{"scan service at capacity fails closed", "capacity.plain.f018.test",
			func(t *testing.T) { inspectionEngines(t, nil, scanServiceAnswering(t, http.StatusTooManyRequests)) }, secscan.OutcomeFailedClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			handled, rec := plainHTTPScan(t, tc.host, []byte("plain-http payload"))
			if !handled || rec.Code != http.StatusForbidden {
				t.Fatalf("handled=%v status=%d, want a served 403 block", handled, rec.Code)
			}
			row := mustInspectionRow(t, tc.host, "SCAN_BLOCKED")
			if row.Inspection != string(tc.want) {
				t.Fatalf("SCAN_BLOCKED row inspection = %q, want %q", row.Inspection, tc.want)
			}
		})
	}
}

// A refused scan service on the plain-HTTP path still forwards the body
// (fail-open, unchanged) — and the SCAN STAGE writes no row for it: this
// path's allow row was written at the policy decision, and the follow-up row
// that completes it is written by the caller once the body has been relayed
// (scan_exception_row_test.go). Pinned so the stage stays side-effect-free for
// a body it does not refuse.
func TestInspection_PlainHTTPFailOpenForwardsAndWritesNoScanRow(t *testing.T) {
	inspectionEngines(t, nil, refusedScanService(t))
	const host = "refused.plain.f018.test"
	before := secscan.Counters().RemoteScanFail
	handled, rec := plainHTTPScan(t, host, []byte("forwarded without a verdict"))
	if handled || rec.Body.Len() != 0 {
		t.Fatalf("handled=%v wrote=%d bytes: a refused scan service must stay fail-open on this path", handled, rec.Body.Len())
	}
	if got := secscan.Counters().RemoteScanFail - before; got != 1 {
		t.Fatalf("fail-open counter moved by %d, want 1", got)
	}
	entries := logGet()
	for i := range entries {
		if entries[i].Host == host {
			t.Fatalf("unexpected row for the forwarded body: %+v", entries[i])
		}
	}
}

// ── rows written before the body exists ───────────────────────────────────────

func TestInspection_DecisionTimeRowsCarryNone(t *testing.T) {
	isolateLogRing(t)
	recordRequestAuthURI("198.51.100.20", "GET", "decision.f018.test", "OK", "allow-all", string(ActionAllow), "alice", "", "", AuthLogFields{AuthSource: "local"})
	recordInspectBlock(ProxyIdentity{ClientIP: "198.51.100.20"}, "FILE_BLOCKED", "exe", "", "prescan.f018.test", "/a.exe", nil, nil)
	persistTunnelClose("198.51.100.20", "CONNECT", "tunnel.f018.test", "alice", "allow-all", "", 10, 20, time.Now(), "bypass")

	for _, probe := range []struct{ host, status string }{
		{"decision.f018.test", "OK"}, {"prescan.f018.test", "FILE_BLOCKED"}, {"tunnel.f018.test", "TUNNEL_CLOSED"},
	} {
		row := mustInspectionRow(t, probe.host, probe.status)
		if row.Inspection != "" {
			t.Fatalf("%s row carries inspection %q; a row written before the body-scan stage must carry none", probe.status, row.Inspection)
		}
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if bytes.Contains(raw, []byte(`"inspection"`)) {
			t.Fatalf("%s row serializes an inspection key: %s", probe.status, raw)
		}
	}
}

// ── wire and persistence compatibility ────────────────────────────────────────

// preInspectionEntry is the request-log record as a reader built BEFORE the
// field existed declares it (the fields such a reader would name).
type preInspectionEntry struct {
	TS        int64  `json:"ts"`
	Host      string `json:"host"`
	Status    string `json:"status"`
	SSLAction string `json:"sslAction,omitempty"`
}

func TestInspection_WireIsAdditive(t *testing.T) {
	base := LogEntry{TS: 1, Time: "t", IP: "198.51.100.21", Method: "GET", Host: "wire.f018.test", Status: "OK", Level: "INFO"}

	without, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(without, []byte("inspection")) {
		t.Fatalf("an entry with no outcome must serialize exactly as before, got %s", without)
	}

	stamped := base
	stamped.Inspection = string(secscan.OutcomeFailedOpen)
	with, err := json.Marshal(stamped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(with, []byte(`"inspection":"failed_open"`)) {
		t.Fatalf("outcome missing from the wire: %s", with)
	}
	// The only difference between the two encodings is the one new member.
	if got := strings.Replace(string(with), `,"inspection":"failed_open"`, "", 1); got != string(without) {
		t.Fatalf("the field is not purely additive:\n with    %s\n without %s", with, without)
	}

	// Old record → new reader: decodes, outcome empty (never "clean").
	var fromOld LogEntry
	if err := json.Unmarshal(without, &fromOld); err != nil || fromOld.Inspection != "" || fromOld.Host != base.Host {
		t.Fatalf("old record through the new reader: err=%v entry=%+v", err, fromOld)
	}
	// New record → old reader: the unknown member is ignored, nothing else moves.
	var old preInspectionEntry
	if err := json.Unmarshal(with, &old); err != nil || old.Host != base.Host || old.Status != "OK" || old.TS != 1 {
		t.Fatalf("new record through an old reader: err=%v entry=%+v", err, old)
	}
}

// lineCollector is a syslog collector that keeps what it receives.
type lineCollector struct {
	addr  string
	lines chan string
}

func startLineCollector(t *testing.T) *lineCollector {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	c := &lineCollector{addr: ln.Addr().String(), lines: make(chan string, 256)}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(cn net.Conn) {
				defer cn.Close() //nolint:errcheck // test collector
				go func() { <-done; _ = cn.Close() }()
				sc := bufio.NewScanner(cn)
				sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
				for sc.Scan() {
					select {
					case c.lines <- sc.Text():
					default:
					}
				}
			}(conn)
		}
	}()
	return c
}

func (c *lineCollector) waitFor(t *testing.T, marker string) string {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case line := <-c.lines:
			if strings.Contains(line, marker) {
				return line
			}
		case <-deadline:
			t.Fatalf("no syslog line containing %q arrived", marker)
		}
	}
}

// One scan-stage row, written by the production recorder, must arrive with
// its outcome in every sink the record fans out to — and, with the
// destination-privacy posture on, must still arrive pseudonymized: the new
// field rides alongside the redaction and carries no destination itself.
func TestInspection_CarriedThroughEverySinkUnderDestinationPrivacy(t *testing.T) {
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

	const host, path = "patient-portal.f018.test", "/records/alice"
	token := redactDestinationHost(host)
	match := fullURLRule("f018-sinks")
	id := ProxyIdentity{ClientIP: "198.51.100.22", Identity: "alice", AuthSource: "local"}
	recordInspectScanBlock(id, "SCAN_BLOCKED", "timeout", "scan timeout", host, path, match, nil, secscan.OutcomeFailedClosed)

	check := func(sink string, raw []byte) {
		t.Helper()
		if !bytes.Contains(raw, []byte(`"inspection":"failed_closed"`)) {
			t.Errorf("%s: outcome missing: %s", sink, raw)
		}
		if !bytes.Contains(raw, []byte(token)) {
			t.Errorf("%s: pseudonymized destination missing: %s", sink, raw)
		}
		if bytes.Contains(raw, []byte(host)) || bytes.Contains(raw, []byte("patient-portal")) {
			t.Errorf("%s: plaintext destination leaked: %s", sink, raw)
		}
	}

	// Ring and the drill-down API over it.
	row := mustInspectionRow(t, token, "SCAN_BLOCKED")
	ringJSON, _ := json.Marshal(row)
	check("ring", ringJSON)

	rec := httptest.NewRecorder()
	apiLogs(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logs?status=SCAN_BLOCKED", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs: %d %s", rec.Code, rec.Body.String())
	}
	check("api (memory)", rec.Body.Bytes())

	// History store, and the API over it.
	stored := drainLogStore(t, store, 1)
	storeJSON, _ := json.Marshal(stored)
	check("history store", storeJSON)
	rec = httptest.NewRecorder()
	apiLogs(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logs?source=store&status=SCAN_BLOCKED", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs?source=store: %d %s", rec.Code, rec.Body.String())
	}
	check("api (store)", rec.Body.Bytes())

	// Syslog / SIEM export.
	check("syslog", []byte(col.waitFor(t, token)))

	// JSONL file, read back through the API's file source (which reads what the
	// writer has persisted; the writer batches, so poll rather than assume).
	deadline := time.Now().Add(20 * time.Second)
	for {
		rec = httptest.NewRecorder()
		apiLogs(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/logs?source=file&status=SCAN_BLOCKED", http.NoBody))
		if rec.Code == http.StatusOK && bytes.Contains(rec.Body.Bytes(), []byte(token)) {
			check("jsonl via api (file)", rec.Body.Bytes())
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the JSONL file never returned the row: %d %s", rec.Code, rec.Body.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if raw, err := os.ReadFile(jsonl); err != nil || !bytes.Contains(raw, []byte(`"inspection":"failed_closed"`)) { // #nosec G304 -- test temp file
		t.Fatalf("the JSONL file on disk does not hold the outcome (err=%v): %s", err, raw)
	}
}

// The outcome vocabulary the legacy console and the API description present is
// the engine's: a value added to one and not the others fails here.
func TestInspection_VocabularyIsPresentedEverywhere(t *testing.T) {
	legacy, err := os.ReadFile(staticIndexHTMLPath())
	if err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile(filepath.Join(pkgSourceDir(), "api", "openapi", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, labels, found := bytes.Cut(legacy, []byte("const INSPECTION_TEXT = {"))
	if !found {
		t.Fatal("static/index.html has no INSPECTION_TEXT table")
	}
	labels, _, found = bytes.Cut(labels, []byte("};"))
	if !found {
		t.Fatal("static/index.html INSPECTION_TEXT table is not terminated")
	}
	for _, o := range secscan.Outcomes() {
		if !bytes.Contains(labels, []byte(string(o)+":")) {
			t.Errorf("static/index.html INSPECTION_TEXT has no label for %q", o)
		}
		if !bytes.Contains(spec, []byte(string(o))) {
			t.Errorf("api/openapi/openapi.yaml does not document %q", o)
		}
	}
	if !bytes.Contains(legacy, []byte("${inspectionHTML(e.inspection)}")) {
		t.Error("the legacy traffic row no longer renders the inspection outcome")
	}
}

// ── the tracker ───────────────────────────────────────────────────────────────

func TestInspectionTrack_FinalAndNilSafety(t *testing.T) {
	var none *inspectionTrack
	none.set(secscan.OutcomeScannedClean) // must not panic: callers may record nothing
	none.noteOverflow()

	for _, tc := range []struct {
		set      secscan.Outcome
		overflow bool
		want     secscan.Outcome
	}{
		{secscan.OutcomeScannedClean, false, secscan.OutcomeScannedClean},
		{secscan.OutcomeScannedClean, true, secscan.OutcomeScannedPartial},
		// An overflow never softens an outcome that already says "not scanned".
		{secscan.OutcomeFailedOpen, true, secscan.OutcomeFailedOpen},
		{secscan.OutcomeSkippedSize, true, secscan.OutcomeSkippedSize},
		{secscan.OutcomeNone, true, secscan.OutcomeNone},
	} {
		var tr inspectionTrack
		tr.set(tc.set)
		if tc.overflow {
			tr.noteOverflow()
		}
		if got := tr.final(); got != tc.want {
			t.Errorf("set %q overflow=%v: final = %q, want %q", tc.set, tc.overflow, got, tc.want)
		}
	}
}

func TestDeliveredInspection(t *testing.T) {
	for _, tc := range []struct {
		engine  secscan.Outcome
		pattern bool
		want    secscan.Outcome
	}{
		{secscan.OutcomeScannedClean, false, secscan.OutcomeScannedClean},
		{secscan.OutcomeSkippedDisabled, true, secscan.OutcomeScannedClean},
		{secscan.OutcomeSkippedDisabled, false, secscan.OutcomeSkippedExcluded},
		// A clean pattern pass does not launder a failed antivirus leg.
		{secscan.OutcomeFailedOpen, true, secscan.OutcomeFailedOpen},
		{secscan.OutcomeSkippedSize, true, secscan.OutcomeSkippedSize},
		{secscan.OutcomeNotApplicable, true, secscan.OutcomeNotApplicable},
	} {
		if got := deliveredInspection(tc.engine, tc.pattern); got != tc.want {
			t.Errorf("engine %q patternScanned=%v: got %q, want %q", tc.engine, tc.pattern, got, tc.want)
		}
	}
}
