package main

// content_shape.go — the two content-shape blocks, and the bounded path that
// reaches them when no scanner will buffer the body (CHAOS-129).
//
// ── What the content-shape stage is ──────────────────────────────────────────
//
// Archive magic bytes (F4) and Content-Type/magic polyglots (F5) are the only
// two response blocks in this product that decide from the FIRST BYTES of a
// body alone. They consult no daemon, no rule set and no feed: F4 asks the
// admin's own file profile whether the detected archive type is blocked, and F5
// compares the detected type against the header the origin itself sent. Their
// position says so — inspectMagicStage (proxy_tunnel.go) is documented as
// running "before CDR and before any scanner".
//
// ── What CHAOS-129 found ─────────────────────────────────────────────────────
//
// That documented independence was true of their ORDER and false of their
// PRECONDITION. Both legs reached them only from INSIDE the scanner's
// buffering branch, so the stage inherited a precondition it has no need of:
//
//   - plain HTTP (scanHTTPResponseBody): the enclosing gate was
//     `globalRemoteScanner.Enabled() || globalSecScanner.BodyScanEnabled()`,
//     and the function returned before the stage when it was false.
//   - SSL-inspect (scanInspectBody): the enclosing gate was
//     `bodyNeedsBuffering(ct)`, which is false for every content type unless a
//     remote scanner, ClamAV, a loaded YARA rule set or DPI-on-text is active.
//
// So on a node with no body scanner — no ClamAV address, no YARA rules, no
// sidecar; the shipped Compose file configures the first two — NEITHER leg
// evaluated either block. Measured on the production function: the
// same ZIP body served as `Content-Type: text/plain` is 403 POLYGLOT_BLOCKED
// with a clean ClamAV client configured and 200, forwarded, without one.
//
// It also flipped at RUNTIME. BodyScanEnabled is `clam != nil || yara.Loaded()`
// (internal/secscan/secscan.go), and deleting the last YARA rule through the
// admin API (globalYARA.DeleteRule, ui_security.go) takes Loaded() false. On a
// YARA-only node that turned both content-shape blocks off fleet-wide with no
// log line, no counter and no alert — an operator removing one malware rule had
// no reason to expect file-type and polyglot blocking to leave with it. A
// ClamAV daemon OUTAGE correctly does not do this: clam stays non-nil, so the
// stage survives the failure of the thing it never depended on.
//
// A third arm was silent in the same way: a response whose DECLARED length is
// past the scan window also returned early, so an origin could place a body
// outside both blocks by declaring it large — with a scanner fully configured.
//
// ── Why the bound is the prefix window and not the scan window ───────────────
//
// The fix must not buy parity with the memory the gate was protecting. It does
// not: filemagic.PrefixWindow() is 6 bytes — the longest offset-0 signature in
// the table — and readShapePrefix never reads past it, so the shape-only path
// retains the prefix, not a scan window. ISO9660 is the one signature outside that window (its "CD001" sits at
// sector 16, filemagic.MaxWindow() = 32 774 bytes); reaching it on every
// response would retain ~32 KiB per in-flight body to add one type. It is left
// to the scanner-configured path, which still buffers the full window, and
// recorded as a residue rather than quietly claimed. filemagic.Detect declines
// any signature longer than the data it is handed, so a short window cannot
// MISreport — only decline to match.
//
// Encoded bodies are left to the full-window path for a correctness reason, not
// a cost one: six bytes cannot be expanded, and testing the COMPRESSED bytes
// would block a gzip-encoded PDF as "GZIP disguised as application/pdf". The
// full-window path decompresses first (decompressForScan), so deferring to it
// keeps the two paths' verdicts identical and adds no false positive.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/filemagic"
	"github.com/KidCarmi/Culvert/internal/secscan"
)

// readShapePrefix reads only as much of body as the verdict needs: it stops at
// the first read after which a signature has matched or none still can, and
// never reads past filemagic.PrefixWindow(). rest is the untouched remainder.
//
// Stopping early is what keeps a live stream live. The stage runs before the
// response reaches the client, so waiting for the whole window would hold back
// a record the origin has already sent: an NDJSON stream that flushes "{}" and
// a newline and then waits would be withheld until its next record.
func readShapePrefix(body io.Reader) (prefix []byte, rest io.Reader, err error) {
	buf := make([]byte, filemagic.PrefixWindow())
	n := 0
	for empty := 0; n < len(buf); {
		m, rerr := body.Read(buf[n:])
		n += m
		if errors.Is(rerr, io.EOF) {
			return buf[:n], eofReader{}, nil
		}
		if rerr != nil {
			return nil, nil, rerr
		}
		if m > 0 && !filemagic.PrefixUndecided(buf[:n]) {
			break
		}
		if m > 0 {
			empty = 0
			continue
		}
		empty++
		if empty >= maxEmptyShapeReads {
			return nil, nil, io.ErrNoProgress
		}
	}
	return buf[:n], body, nil
}

// maxEmptyShapeReads bounds consecutive reads that return neither a byte nor
// an error, as bufio does.
const maxEmptyShapeReads = 100

// streamingContentTypes are the content types whose contract is "the body
// arrives when the server has something to say". They are skipped by the
// shape-only path for an availability reason, and it is the one place this
// round trades coverage for it.
//
// The stage reads up to shapeStagePrefixBytes() before the response reaches the
// client, and on these types that read can block indefinitely: an idle SSE or
// gRPC server-stream sends headers and then nothing until an event occurs, so
// a six-byte read holds the headers back with it. Before this round the
// no-scanner path read NOTHING, so stalling one is a regression in working
// traffic, which is a worse outcome than the coverage gap — the more so because
// an operator on a node with no scanner has had no reason to populate the
// scan-exclusion host allowlist that is the existing remedy.
//
// This never makes anything worse than the status quo: with a scanner
// configured these same types go through the FULL window path, which is
// content-type-independent and already buffers them. The gap is confined to the
// posture that had no content-shape coverage at all, and it is a real evasion —
// an origin that declares `text/event-stream` and serves a PE is not shape-
// checked on an unscanned node. Recorded as a residue; closing it needs a
// deadline-bounded read, which io.Reader cannot express.
var streamingContentTypes = []string{
	"text/event-stream",
	"application/grpc",
	"multipart/x-mixed-replace",
}

// contentShapeNotJudged reports whether the bounded stage must leave a response
// alone, because its first bytes cannot be judged or must not be waited for.
//
//   - A declared Content-Encoding: six bytes cannot be expanded, and judging the
//     compressed bytes would block a gzip-encoded PDF as "GZIP disguised as
//     application/pdf" (see the file comment).
//   - A streaming content type: see streamingContentTypes.
//   - A requested range that does not start at byte 0: see midFileRange.
func contentShapeNotJudged(req *http.Request, resp *http.Response) bool {
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return true
	}
	if midFileRange(req, resp) {
		return true
	}
	ct := filemagic.MediaType(resp.Header.Get("Content-Type"))
	for _, s := range streamingContentTypes {
		if strings.HasPrefix(ct, s) {
			return true
		}
	}
	return false
}

// midFileRange reports whether resp is the partial content the client asked for
// and starts past the beginning of the file. Its first bytes are then arbitrary
// file content, not a signature: four of the signatures are two bytes long, so
// about one resumed download or video seek in 16 000 would be refused by
// chance. The client's own Range header is required, so an origin cannot opt a
// whole response out by calling it partial.
func midFileRange(req *http.Request, resp *http.Response) bool {
	if resp.StatusCode != http.StatusPartialContent || req.Header.Get("Range") == "" {
		return false
	}
	spec, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Range"))), "bytes ")
	if !ok {
		return false
	}
	start, _, ok := strings.Cut(strings.TrimSpace(spec), "-")
	if !ok {
		return false
	}
	n, err := strconv.ParseUint(start, 10, 64)
	return err == nil && n > 0
}

// shapeReassembledBody is "the prefix this stage read, then the untouched
// remainder", with the ORIGIN's Close preserved.
//
// The preservation is the point. Replacing resp.Body with io.NopCloser strands
// the handle the caller closes, so an undelivered origin body is never
// released. On the inspect leg that is not theoretical: it is what
// TestRunInspectExchange_BodyClose caught when this stage was first wired in,
// because the exchange seam closes exactly the handle it is left with. The
// inspect leg's full-window reassembly (scanInspectBody) uses this too. The
// plain-HTTP one does not need it: that handler defers the origin's own Close.
type shapeReassembledBody struct {
	io.Reader
	orig io.Closer
}

// Close closes the body this stage read from, not the reader wrapping it.
func (b shapeReassembledBody) Close() error { return b.orig.Close() }

// reassembleShapeBody rebuilds resp.Body from the prefix and the remainder
// without losing the origin's Close.
func reassembleShapeBody(orig io.ReadCloser, prefix []byte, rest io.Reader) io.ReadCloser {
	return shapeReassembledBody{
		Reader: io.MultiReader(bytes.NewReader(prefix), rest),
		orig:   orig,
	}
}

// httpMagicStage runs the two content-shape blocks for the plain-HTTP leg and
// reports whether one of them blocked the response. It is the sibling of
// inspectMagicStage (proxy_tunnel.go) and the single place the plain-HTTP
// bookkeeping for these two blocks lives, so the full-window path and the
// bounded shape-only path below cannot drift in what they count, log or serve.
//
// scanData is the bytes to decide from: the decompressed scan window on the
// full-window path, the identity-encoded prefix on the shape-only path.
func httpMagicStage(w http.ResponseWriter, r *http.Request, scanData []byte, contentType string, id ProxyIdentity) bool {
	// F4: block archives even if the URL/Content-Disposition doesn't reveal the
	// true format.
	if archType := IsBlockedArchive(scanData); archType != "" {
		cip, _, _ := net.SplitHostPort(r.RemoteAddr)
		atomic.AddInt64(&statFileBlocked, 1)
		atomic.AddInt64(&statBlocked, 1)
		recordRequestAuthURI(cip, r.Method, r.Host, "FILE_BLOCKED", "magic:"+archType, "", id.Identity, "inspect", "", AuthLogFields{AuthSource: id.AuthSource, Inspection: secscan.OutcomeBlocked})
		logger.Printf("FILE_BLOCKED (magic) %s -> %q (type=%s)", cip, logDestHost(r.Host), archType)
		serveBlockPage(w, r.Host+r.URL.Path, "File Block", "magic:"+archType)
		return true
	}
	// F5: block files whose Content-Type doesn't match their actual magic bytes
	// (disguised executables).
	if reason := CheckMagicVsContentType(scanData, contentType); reason != "" {
		cip, _, _ := net.SplitHostPort(r.RemoteAddr)
		atomic.AddInt64(&statFileBlocked, 1)
		atomic.AddInt64(&statBlocked, 1)
		recordRequestAuthURI(cip, r.Method, r.Host, "POLYGLOT_BLOCKED", reason, "", id.Identity, "inspect", "", AuthLogFields{AuthSource: id.AuthSource, Inspection: secscan.OutcomeBlocked})
		logger.Printf("POLYGLOT_BLOCKED %s -> %q (%s)", cip, logDestHost(r.Host), sanitizeLog(reason))
		serveBlockPage(w, r.Host+r.URL.Path, "Polyglot Detection", reason)
		return true
	}
	return false
}

// scanHTTPContentShape is the plain-HTTP leg's bounded content-shape pass: the
// path CHAOS-129 added for the responses no scanner will buffer. It returns the
// same (handled, upstreamReadErr) pair as scanHTTPResponseBody.
//
// The read error arm is the CHAOS-17 contract, narrowed to this window: nothing
// has been written to the client, the origin failed inside the first few bytes
// of its own body, and forwarding would stream a truncated body the shape stage
// never saw. The error is returned so the caller still charges the upstream
// breaker attribution (CHAOS-11).
func scanHTTPContentShape(w http.ResponseWriter, r *http.Request, resp *http.Response, id ProxyIdentity) (handled bool, upstreamReadErr error) {
	if contentShapeNotJudged(r, resp) {
		return false, nil
	}
	prefix, rest, err := readShapePrefix(resp.Body)
	if err != nil {
		logger.Printf("HTTP content shape: body read error for %q: %v — failing closed", logDestHost(r.Host), logDestErr(err, r.Host))
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true, err
	}
	if httpMagicStage(w, r, prefix, resp.Header.Get("Content-Type"), id) {
		return true, nil
	}
	// Reassemble: the prefix this stage read, then the untouched remainder. No
	// overflow signal is raised: "forwarded past the scan window" is the
	// scanners' signal, and this stage would raise it on every response.
	resp.Body = reassembleShapeBody(resp.Body, prefix, rest)
	return false, nil
}

// inspectContentShape is the SSL-inspect leg's bounded content-shape pass — the
// same stage as scanHTTPContentShape, reported through scanBodyOutcome.
//
// scanReadError rather than a block on a read failure: the caller must tear the
// tunnel down (H1) or reset the stream (H2) and must never let this surface as
// a clean empty 200, which is the distinction scanInspectBody's own contract
// turns on.
func inspectContentShape(req *http.Request, br blockResponder, resp *http.Response, match *PolicyMatch, hostOnly string, id ProxyIdentity, dec *DecryptionBlock) scanBodyOutcome {
	if contentShapeNotJudged(req, resp) {
		return scanClean
	}
	origBody := resp.Body
	prefix, rest, err := readShapePrefix(origBody)
	if err != nil {
		origBody.Close()
		logger.Printf("SSL_INSPECT content shape: body read error for %q: %v", logDestHost(hostOnly), logDestErr(err, hostOnly))
		return scanReadError
	}
	ct := resp.Header.Get("Content-Type")
	if archType := IsBlockedArchive(prefix); archType != "" {
		inspectMagicBlock(br, origBody, match, "FILE_BLOCKED", "magic:"+archType, "magic bytes", hostOnly, id, req.URL.Path, dec)
		return scanBlocked
	}
	if reason := CheckMagicVsContentType(prefix, ct); reason != "" {
		inspectMagicBlock(br, origBody, match, "POLYGLOT_BLOCKED", reason, "polyglot", hostOnly, id, req.URL.Path, dec)
		return scanBlocked
	}
	resp.Body = reassembleShapeBody(origBody, prefix, rest)
	return scanClean
}
