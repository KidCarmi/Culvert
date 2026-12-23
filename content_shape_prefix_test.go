package main

// content_shape_prefix_test.go — the bounded content-shape stage reads no more
// than its verdict needs, and leaves alone the first bytes it cannot judge.

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// A live stream's first record must be deliverable as soon as the origin sends
// it, whatever content type it declares: waiting for the whole signature window
// would withhold an NDJSON "{}\n" until the next record. The pipe never sends
// more, so a stage that waits hangs here.
func TestContentShape_ShortFirstRecordIsNotWithheld(t *testing.T) {
	const record = "{}\n"
	for _, leg := range []string{"plain HTTP", "inspected HTTPS"} {
		t.Run(leg, func(t *testing.T) {
			pr, pw := io.Pipe()
			t.Cleanup(func() { _ = pw.Close() })
			go func() { _, _ = pw.Write([]byte(record)) }()
			resp := &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": {"application/x-ndjson"}},
				ContentLength: -1,
				Body:          pr,
			}
			defer func() { _ = resp.Body.Close() }()
			got := make(chan string, 1)
			go func() {
				if leg == "plain HTTP" {
					if handled, err := scanHTTPResponseBody(httptest.NewRecorder(), chaos129Req(), resp, ProxyIdentity{}); handled || err != nil {
						got <- "handled"
						return
					}
				} else if out := scanInspectBody(chaos129Req(), chaos129Req(), resp, &spyResponder{}, nil, ProxyIdentity{}, "files.example.com", nil, nil); out != scanClean {
					got <- "not clean"
					return
				}
				b := make([]byte, 64)
				n, _ := io.ReadAtLeast(resp.Body, b, len(record))
				got <- string(b[:n])
			}()
			select {
			case s := <-got:
				if s != record {
					t.Fatalf("delivered %q, want the first record %q", s, record)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the first record was withheld: the stage waited for bytes its verdict does not need")
			}
		})
	}
}

// Stopping early must not stop too early: a signature that arrives one byte per
// read is still recognised, and a clean body read that way arrives intact.
func TestContentShape_SignatureSplitAcrossReads(t *testing.T) {
	t.Cleanup(reqlog.SwapRingForTest())
	serve := func(body []byte) (bool, []byte) {
		resp := chaos129HTTPResp(t, body, http.Header{"Content-Type": {"text/plain"}})
		defer func() { _ = resp.Body.Close() }()
		resp.Body = io.NopCloser(iotest.OneByteReader(bytes.NewReader(body)))
		handled, err := scanHTTPResponseBody(httptest.NewRecorder(), chaos129Req(), resp, ProxyIdentity{})
		if err != nil {
			t.Fatal(err)
		}
		if handled {
			return true, nil
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return false, got
	}
	if blocked, _ := serve(chaos129Zip()); !blocked {
		t.Error("a ZIP served as text/plain one byte at a time was forwarded")
	}
	// Starts like a ZIP and then is not one, so the stage reads several bytes.
	clean := []byte("PK is a pair of letters")
	if blocked, got := serve(clean); blocked || !bytes.Equal(got, clean) {
		t.Errorf("clean body: blocked=%v delivered=%q, want it intact", blocked, got)
	}
}

// The first bytes of a mid-file range are arbitrary file content. They must not
// be judged, but only for a range the client asked for: an origin cannot opt a
// whole response out by calling it partial.
func TestContentShape_MidFileRange(t *testing.T) {
	t.Cleanup(reqlog.SwapRingForTest())
	body := append([]byte("MZ"), bytes.Repeat([]byte("v"), 100)...) // chance match inside a video
	for _, tc := range []struct {
		name, reqRange, contentRange string
		status                       int
		block                        bool
	}{
		{"requested, mid-file", "bytes=1000-", "bytes 1000-1101/5000", http.StatusPartialContent, false},
		{"requested, from the start", "bytes=0-", "bytes 0-101/5000", http.StatusPartialContent, true},
		{"not requested", "", "bytes 1000-1101/5000", http.StatusPartialContent, true},
		{"requested, but a full response", "bytes=1000-", "bytes 1000-1101/5000", http.StatusOK, true},
		{"requested, malformed Content-Range", "bytes=1000-", "bytes -5/5000", http.StatusPartialContent, true},
		{"requested, no Content-Range", "bytes=1000-", "", http.StatusPartialContent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := chaos129Req()
			if tc.reqRange != "" {
				r.Header.Set("Range", tc.reqRange)
			}
			mk := func() *http.Response {
				h := http.Header{"Content-Type": {"video/mp4"}}
				if tc.contentRange != "" {
					h.Set("Content-Range", tc.contentRange)
				}
				resp := chaos129HTTPResp(t, body, h)
				resp.StatusCode = tc.status
				return resp
			}
			presp := mk()
			defer func() { _ = presp.Body.Close() }()
			handled, err := scanHTTPResponseBody(httptest.NewRecorder(), r, presp, ProxyIdentity{})
			if err != nil || handled != tc.block {
				t.Errorf("plain HTTP: blocked=%v err=%v, want blocked=%v", handled, err, tc.block)
			}
			iresp := mk()
			defer func() { _ = iresp.Body.Close() }()
			out := scanInspectBody(r, r, iresp, &spyResponder{}, nil, ProxyIdentity{}, "files.example.com", nil, nil)
			if (out == scanBlocked) != tc.block {
				t.Errorf("inspected HTTPS: outcome=%v, want blocked=%v", out, tc.block)
			}
		})
	}
}

// "identity" is the absence of an encoding, so declaring it is not a way past.
func TestContentShape_IdentityEncodingIsStillJudged(t *testing.T) {
	t.Cleanup(reqlog.SwapRingForTest())
	resp := chaos129HTTPResp(t, chaos129Zip(), http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"identity"}})
	defer func() { _ = resp.Body.Close() }()
	if handled, _ := scanHTTPResponseBody(httptest.NewRecorder(), chaos129Req(), resp, ProxyIdentity{}); !handled {
		t.Error("a ZIP served as text/plain with Content-Encoding: identity was forwarded")
	}
}

// The stage's log lines name the destination, so they follow the
// destination-privacy posture like every other request-path line.
func TestContentShape_LogLinesFollowDestinationPrivacy(t *testing.T) {
	tok := f020PostureOn(t)
	t.Cleanup(reqlog.SwapRingForTest())
	r := chaos129Req()
	r.Host = f020Host
	serve := func(name, wantLine string, body io.ReadCloser) {
		t.Helper()
		resp := chaos129HTTPResp(t, nil, http.Header{"Content-Type": {"text/plain"}})
		defer func() { _ = resp.Body.Close() }()
		resp.ContentLength, resp.Body = -1, body
		out := captureLogger(t, func() {
			if handled, _ := scanHTTPResponseBody(httptest.NewRecorder(), r, resp, ProxyIdentity{}); !handled {
				t.Errorf("%s: not handled, so no line was written", name)
			}
		})
		if !strings.Contains(out, wantLine) || !strings.Contains(out, tok) || strings.Contains(out, f020Host) {
			t.Errorf("%s: log = %q, want %q with the token %q and no plaintext host", name, out, wantLine, tok)
		}
	}
	serve("polyglot", "POLYGLOT_BLOCKED", io.NopCloser(bytes.NewReader(chaos129Zip())))
	serve("read error", "body read error", &erroringBody{prefix: strings.NewReader(""), err: errors.New("lookup " + f020Host + ": no such host")})
}

// A body that keeps returning neither bytes nor an error ends as a failed read,
// not as a loop.
func TestContentShape_NoProgressBodyFailsClosed(t *testing.T) {
	_, _, err := readShapePrefix(stuckReader{})
	if !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("err = %v, want io.ErrNoProgress", err)
	}
}

type stuckReader struct{}

func (stuckReader) Read([]byte) (int, error) { return 0, nil }
