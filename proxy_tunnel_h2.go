package main

// HTTP/2 SSL-inspection transport (PR3). All protocol-specific HTTP/2 decisions
// live here, in the transport layer; the inspection pipeline (runInspectExchange)
// is reused verbatim per stream, so there is ONE enforcement path for H1 and H2.
//
// Scope: native-ALPN dispatch, per-stream request/response proxying via
// runInspectExchange, pre-commit block emission, trailer forwarding (PR3b), the
// per-stream inactivity watchdog + frame/header caps (PR3c). Rapid Reset
// (CVE-2023-44487) and the HTTP/2 CONTINUATION flood (CVE-2023-45288 — the Go /
// x-net identifier; not the Apache-httpd CVE-2024-27316) are mitigated by default
// in the vendored x/net v0.57.0 (the effective Rapid-Reset cap equals
// MaxConcurrentStreams). :authority pinning is enforced in the shared
// runInspectExchange seam (SEC-TUNHOST-1, inspect_host_pin.go): upstreamCC is
// pinned to the CONNECT target's address, so a client :authority cannot redirect
// the request off that connection (no SSRF), but a shared front end routes by
// :authority, so an unpinned stream reached a vhost policy never evaluated. A
// mismatch is refused with the frozen pre-commit 403, not a 421; an IP-literal
// CONNECT target is out of the pin's scope. Notes:
//   - upstream (origin-initiated) GOAWAY → per-stream failure mapping is already
//     handled: an origin GOAWAY errors the in-flight upstreamCC.RoundTrip, mapped to
//     exRoundTripError/exDeliverError by handleH2StreamOutcome. No extra work.
//   - perf: the response body copy is pooled (relayBufPool) + adaptive-flush
//     (h2CopyBody); forged-leaf session resumption for native tunnels (ticket-key
//     sharing) is the remaining deferred perf item.
//
// PR3d graceful GOAWAY-on-shutdown is implemented in proxy_tunnel_h2_drain.go: the
// shared ConfigureServer'd server (used below) + the order-95 drain hook +
// drainActiveTunnels re-fire/backstop send every active inspected-H2 client a GOAWAY
// on process shutdown and force-close laggards at the drain deadline.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/KidCarmi/Culvert/internal/alpnpeek"
	"golang.org/x/net/http2"
)

// h2MaxConcurrentStreams bounds concurrent streams per inspected H2 connection.
// This is the primary per-connection resource cap: the scan pipeline buffers up
// to maxScanBufferBytes per in-flight response, so the per-connection
// scan-buffer memory ceiling is maxScanBufferBytes × this.
//
// That arithmetic covers the BUFFERING stage only. A Content-Encoding adds the
// expansion stage on top, and before CHAOS-106 that stage was bounded by a flat
// secscan.MaxDecompressBytes (64 MiB) with no relation to the window at all —
// so the real per-connection ceiling was 64 MiB × this (measured 2.0 GiB held,
// 3.64 GiB peak from 5 MiB of wire bytes), not maxScanBufferBytes × this.
// secscan's expansion is now bounded against the bytes the origin actually
// transferred, which restores the proportionality the line above assumes; the
// honest statement is that a stream holds up to maxScanBufferBytes buffered
// PLUS its expansion, with the expansion bounded by
// min(MaxDecompressBytes, secscan's ratio allowance for the buffered bytes).
// Bounding the AGGREGATE across streams needs an admission gate on concurrent
// inspected responses, which this cap is not (CHAOS-106 §7).
//
// Kept intentionally low (not the
// 100 browsers advertise) because native H2 multiplies H1's single-in-flight
// memory by this factor; 32 keeps a malicious connection's buffered footprint an
// order of magnitude below the naive 100 while covering real client fan-out. It
// also tightens the vendored x/net Rapid-Reset backstop (CVE-2023-44487), whose
// effective cap equals MaxConcurrentStreams. Per-stream stall/inactivity bounds
// are PR3c.
const h2MaxConcurrentStreams uint32 = 32

// h2ConnWriteByteTimeout bounds a stuck client write on the H2 leg so a stalled
// reader cannot pin a handler goroutine + its scan buffer indefinitely.
const h2ConnWriteByteTimeout = 30 * time.Second

// h2MaxReadFrameSize pins the largest HTTP/2 frame the server will read. 1 MiB
// equals the x/net default, so this does not tighten below the library — it pins
// the value explicitly so a future default change can't silently widen it.
// h2MaxHeaderBytes caps the decoded header-list size per request (1 MiB), the
// effective defense against oversized / compression-amplified header blocks
// (SETTINGS_MAX_HEADER_LIST_SIZE).
const (
	h2MaxReadFrameSize = 1 << 20
	h2MaxHeaderBytes   = 1 << 20
)

// hopByHopTrailerNames are the RFC 7230 §6.1 hop-by-hop header names (canonicalized
// http.Header keys) that must not be forwarded by an intermediary. removeHopHeaders
// strips these from request/response header blocks; the H2 deliver path filters
// them out of forwarded trailers too (removeHopHeaders operates on Header, not
// Trailer). Keep in sync with removeHopHeaders' list.
var hopByHopTrailerNames = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailer": true,
	"Transfer-Encoding": true, "Upgrade": true,
}

// h2StreamStallTimeout bounds per-stream body inactivity. It is the HTTP/2
// analogue of the H1 stallDetectReadCloser: H2 cannot use a per-conn read deadline
// (one conn multiplexes many streams), so each stream gets an inactivity timer
// that cancels only that stream's context on stall. A var (not const) so tests can
// shorten it; production keeps the H1 body-stall posture.
var h2StreamStallTimeout = sslInspectBodyStallTimeout

// h2StallReader wraps a per-stream body reader and re-arms a shared inactivity
// timer whenever the read makes progress. Request-upload and response-download
// share one timer, so if a byte moves in either direction the stream stays alive;
// if neither moves within h2StreamStallTimeout the timer cancels the stream
// context, aborting RoundTrip / delivery — a slow-loris stream cannot pin a
// handler goroutine + its buffer indefinitely.
type h2StallReader struct {
	rc    io.ReadCloser
	reset func()
}

func (s *h2StallReader) Read(p []byte) (int, error) {
	n, err := s.rc.Read(p)
	if n > 0 {
		s.reset()
	}
	return n, err
}

func (s *h2StallReader) Close() error { return s.rc.Close() }

// handleInspectNativeALPN runs the native-ALPN inspection flow for a rule with
// StripALPN==false. It has already received the freshly-dialled (not yet
// handshaked) upstream TCP conn. Sequence (plan C1): send 200 → peek the client's
// ALPN offer → build the upstream ALPN offer as the intersection(client-offer,
// policy) → upstream handshake → constrain the forged-leaf offer to the protocol
// the upstream negotiated → client handshake → dispatch (h2↔h2 to handleInspectH2,
// otherwise the shared HTTP/1.1 loop). The intersection guarantees the two legs
// can only both be h2 or both be h1 — the mixed quadrants are impossible by
// construction, so an HTTP/1.1-only client is never stranded. (Residual edge: a
// client offering ONLY "h2" against an h1-only origin is forced to http/1.1
// downstream and its handshake fails with no_application_protocol — but this is
// identical to the strip path, which pins http/1.1 for all clients, and browsers
// always include http/1.1 in their offer.)
func handleInspectNativeALPN(w http.ResponseWriter, r *http.Request, rawUpstream net.Conn, targetHost, hostOnly string, dec sslResolution, match *PolicyMatch, id ProxyIdentity) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		rawUpstream.Close() //nolint:errcheck // best-effort cleanup
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	rawClient, clientBuf, err := hijacker.Hijack()
	if err != nil {
		rawUpstream.Close() //nolint:errcheck // best-effort cleanup
		logger.Printf("SSL_INSPECT(native) hijack error: %v", err)
		return
	}
	// CHAOS-125: adopting the leg re-arms the deadline Hijack cleared. This leg
	// has MORE unbounded reads ahead of it than the strip path does — the
	// first-byte peek, peekClientALPN's two record peeks, and the forged-leaf
	// handshake, all of them AHEAD of the origin handshake, so a silent client
	// here pins a dialled origin socket too. The origin leg's own window was
	// armed by the caller (handleTunnelInspect, right after the dial); both are
	// cleared once the tunnel is established.
	peekBuf := adoptHijackedInspectLeg(rawClient, clientBuf)

	// CHAOS-125: every way the client can stop short of an ALPN offer (silence,
	// a partial ClientHello, a non-TLS first byte) ends here, on the client leg,
	// before the origin is handshaked.
	clientOffer, delivered := readNativeClientOffer(peekBuf, rawClient, rawUpstream, hostOnly, dec, match, id)
	if !delivered {
		return
	}

	// Upstream ALPN offer, bounded by the client offer so up ∈ client's set.
	upstreamProtos := []string{"http/1.1"}
	if alpnpeek.OffersH2(clientOffer) {
		upstreamProtos = []string{"h2", "http/1.1"}
	}
	upstreamTLS, up, effectiveSkip, err := handshakeUpstreamALPN(r.Context(), rawUpstream, hostOnly, dec.SkipVerify, upstreamProtos, match)
	if err != nil {
		rawClient.Close() //nolint:errcheck // best-effort cleanup (200 already sent; cannot 502)
		// Learn-only on the native path: the 200 is already sent, so the current
		// session cannot be rescued (unlike the strip path). A qualifying failure
		// still learns the host so the NEXT session self-heals via the cache.
		learned, _ := maybeFailOpenOrigin(hostOnly, match, id, err)
		recordDecryptFailureEntry(withLearn(originInspectFailureOutcome(err, hostOnly, dec, match), learned, dec.ScopeID), id, hostOnly, match, decRedactHosts()) // ADR-0011 failure taxonomy + feed row (learner fields when this session fed the cache)
		logger.Printf("SSL_INSPECT(native) upstream TLS handshake %q: %v", logDestHost(targetHost), logDestErr(err, targetHost))
		return
	}

	// Constrain the forged-leaf downstream offer to exactly what the upstream
	// negotiated (a protocol the client is guaranteed to also support).
	downstreamProtos := []string{"http/1.1"}
	if up == "h2" {
		downstreamProtos = []string{"h2"}
	}
	clientTLS := tls.Server(readerConn{Conn: rawClient, r: peekBuf, tunnelHost: hostOnly}, newMITMClientConfigForALPN(downstreamProtos))
	if err := clientTLS.HandshakeContext(r.Context()); err != nil {
		clientTLS.Close()                                                                                                                                         //nolint:errcheck // best-effort cleanup
		upstreamTLS.Close()                                                                                                                                       //nolint:errcheck // best-effort cleanup
		learned := maybeFailOpenClient(hostOnly, match, id, err)                                                                                                  // learn a pinning rejection (learn-only)
		recordDecryptFailureEntry(withLearn(clientInspectFailureOutcome(err, hostOnly, dec, match), learned, dec.ScopeID), id, hostOnly, match, decRedactHosts()) // ADR-0011 failure taxonomy + feed row (learner fields when this session fed the cache)
		logger.Printf("SSL_INSPECT(native) client TLS handshake %q: %v", logDestHost(hostOnly), logDestErr(err, hostOnly))
		return
	}

	// CHAOS-125: tunnel established — end the setup window on both legs before
	// either enforcement loop starts. On this path the H2 server owns the client
	// leg's deadlines from here (IdleTimeout/WriteByteTimeout, proxy_tunnel_h2_drain.go)
	// and a left-over setup WRITE deadline would kill a long-lived inspected H2
	// connection 30 s in.
	clearInspectSetupDeadline(rawClient, rawUpstream)

	down := clientTLS.ConnectionState().NegotiatedProtocol
	recordInspectUpstreamALPN(up)
	logger.Printf("SSLInspect(native): tunnel %q up=%q down=%q", logDestHost(targetHost), sanitizeLog(up), sanitizeLog(down))
	// CHAOS-57: counted before, but held by no registry — a native tunnel that
	// negotiated http/1.1 (dispatchNativeInspect → runH1InspectLoop) had no deadline
	// backstop at all. A tunnel that negotiates h2 ALSO registers its client leg in
	// h2InspectConns; that is deliberate and not double-counting — this registry owns
	// the single activeConns increment, while culvert_h2_inspect_active measures the
	// GOAWAY-capable subset. Both backstops fire at the same deadline and a second
	// Close is a no-op.
	defer registerDrainableTunnel(tunnelClassConnectInspect, clientTLS, upstreamTLS)()

	dispatchNativeInspect(r, clientTLS, upstreamTLS, up, down, hostOnly, dec, match, id, effectiveSkip)
}

// readNativeClientOffer reads the native leg's client up to its ALPN offer: the
// first-byte peek, then peekClientALPN. Every way that can end short of an
// offer is a CLIENT-leg outcome reached before the origin is handshaked, so it
// closes both legs, records the outcome and returns false, and the caller
// returns without touching the origin.
//
// Non-TLS over CONNECT: we cannot MITM, so SEC-INSPECT-PLAINTEXT-1 applies
// here exactly as it does on the strip path (proxy_tunnel.go) — REFUSE,
// never relay. This leg used to raw-relay the client to the plaintext
// upstream conn and called itself a mirror of the strip path's fallback; it
// outlived that twin. The rule says the session is inspected, and a raw
// relay delivers the opposite: no inner-host pin, file block, DPI, scan or
// per-request log row, on a destination an operator marked for inspection.
//
// It was also the MORE reachable of the two. The strip path handshakes the
// origin BEFORE this peek, so its fallback needed an origin that speaks TLS
// and a client that does not; here the upstream handshake is still ahead of
// us (it needs the client's ALPN offer), so the client alone decided — any
// first byte that is not 0x16 turned an inspect rule into a bypass for any
// origin, TLS or not.
//
// Recorded as a client-hello protocol failure through the ADR-0011
// taxonomy, and maybeFailOpenClient is deliberately NOT consulted: learning
// an auto-exclusion here would bypass inspection for the host on the next
// connection, recreating the hole this closes. The 200 is already sent, so
// the refusal is both legs closed rather than a 502 — the same shape
// handleInspectNativeALPN's upstream-handshake failure uses.
//
// A genuine non-TLS protocol over CONNECT (SSH/RDP) to a host matched by an
// InspectHTTP2 rule is now refused rather than tunneled. That case is an
// explicit Bypass rule for the destination, which is auditable; a silent
// per-connection opt-out chosen by the client is not.
func readNativeClientOffer(peekBuf *bufio.Reader, rawClient, rawUpstream net.Conn, hostOnly string, dec sslResolution, match *PolicyMatch, id ProxyIdentity) ([]string, bool) {
	firstByte, ferr := peekBuf.Peek(1)
	if ferr != nil {
		// CHAOS-125: this branch used to return in COMPLETE silence — no log
		// line, no metric, no drill-down row — so the native leg's share of the
		// stall this round bounds (and of every ordinary client that disconnects
		// after the 200) left no trace anywhere.
		failNativeClientHello(ferr, rawClient, rawUpstream, hostOnly, dec, match, id)
		return nil, false
	}
	if firstByte[0] != 0x16 {
		refuseNonTLSInspectClient(rawClient, rawUpstream, firstByte[0], "(native)", hostOnly, dec, match, id)
		return nil, false
	}

	// CHAOS-125: a client that sent 0x16 and then stalled passed the first-byte
	// peek above, and the setup deadline expires here instead. That is the same
	// client-leg failure, so it is recorded the same way and the origin is never
	// handshaked for it. Only a read failure lands here; a buffered ClientHello
	// with no usable ALPN offer still returns the HTTP/1.1 fallback.
	clientOffer, perr := peekClientALPN(peekBuf)
	if perr != nil {
		failNativeClientHello(perr, rawClient, rawUpstream, hostOnly, dec, match, id)
		return nil, false
	}
	return clientOffer, true
}

// failNativeClientHello ends a native-ALPN tunnel whose client failed to deliver
// its ClientHello, at the first-byte peek or inside peekClientALPN. Both legs
// are closed (the 200 is already sent, so there is no 502 to send), and the
// failure is recorded on the CLIENT leg through recordInspectClientHelloFailure,
// which never consults the auto-exclusion learner. The origin has been dialled
// but not handshaked, and it is not handshaked now.
func failNativeClientHello(err error, rawClient, rawUpstream net.Conn, hostOnly string, dec sslResolution, match *PolicyMatch, id ProxyIdentity) {
	_ = rawClient.Close()   // best-effort cleanup; the failure being recorded is the one that matters
	_ = rawUpstream.Close() // best-effort cleanup
	recordInspectClientHelloFailure(err, "(native)", hostOnly, dec, match, id)
}

// dispatchNativeInspect finalises an established native-ALPN inspected tunnel: it builds
// the ADR-0011 inspected outcome ONCE from the completed origin TLS state, counts the
// session (both the H2 and H1-fallback dispatches are inspect-success terminals that never
// reach the strip path's counter or the close seam — without this native-ALPN rules
// under-report in culvert_decrypt_sessions_total), then routes to the H2 or H1 enforcement
// loop, threading the projected dec block onto both paths' per-request log entries. The
// block carries the native (h2 or h1) leg's negotiated TLS state — the piece the earlier
// nil-block follow-up left out. redact=false mirrors the strip path.
func dispatchNativeInspect(r *http.Request, clientTLS, upstreamTLS *tls.Conn, up, down, hostOnly string, dec sslResolution, match *PolicyMatch, id ProxyIdentity, effectiveSkip bool) {
	inspected := inspectedOutcome(dec, hostOnly, upstreamTLS.ConnectionState(), match, effectiveSkip)
	recordDecryptSession(inspected)
	decBlock := inspected.toBlock(decRedactHosts())
	if up == "h2" && down == "h2" {
		handleInspectH2(r, clientTLS, upstreamTLS, hostOnly, match, id, decBlock)
		return
	}
	// Both legs HTTP/1.1 (origin declined h2, or client offered only h1) — reuse the
	// shared H1 inspection loop. One enforcement path for both protocols.
	runH1InspectLoop(r, clientTLS, upstreamTLS, hostOnly, match, id, decBlock)
}

// handshakeUpstreamALPN performs the upstream inspect-leg TLS handshake offering
// the given ALPN protocols and returns the connection and the negotiated protocol.
// It closes the connection on handshake failure. tlsSkipVerify (admin-configured
// per rule) disables upstream cert verification for internal/self-signed hosts.
// The returned effectiveSkip is the InsecureSkipVerify the handshake's own
// tls.Config carried — the ground truth for the ADR-0011 cert_verify record
// (captured, never re-resolved against the live profile store; CWE-367).
func handshakeUpstreamALPN(ctx context.Context, rawUpstream net.Conn, hostOnly string, tlsSkipVerify bool, protos []string, match *PolicyMatch) (*tls.Conn, string, bool, error) {
	cfg := upstreamInspectTLSConfigForMatch(hostOnly, tlsSkipVerify, match)
	cfg.NextProtos = protos
	up := tls.Client(rawUpstream, cfg)
	if err := up.HandshakeContext(ctx); err != nil {
		up.Close()                       //nolint:errcheck // best-effort cleanup (closes underlying TCP conn)
		recordProfileMintlsReject(match) // attribute the drop if a profile set a min-TLS floor
		return nil, "", false, err
	}
	return up, up.ConnectionState().NegotiatedProtocol, cfg.InsecureSkipVerify, nil
}

// peekClientALPN reads the client's offered ALPN protocols from the buffered
// ClientHello WITHOUT consuming it (tls.Server re-reads the same bytes via
// readerConn). It has two outcomes, and they must not be confused:
//
//   - The record is in the buffer, but it offers no ALPN, does not parse, or is
//     larger than the buffered window: it returns ["http/1.1"] and a nil error.
//     That is a protocol decision, and it is fail-closed: the tunnel degrades to
//     the fully-inspected HTTP/1.1 path rather than mis-negotiating. The parser
//     itself is bounds-checked and fuzzed (alpnpeek.Parse).
//   - Reading the record failed (the setup deadline expired, the client went
//     away, the connection was reset): it returns the read error. The client
//     never delivered a ClientHello, so there is nothing to decide. The caller
//     records a client-hello failure and does not start an origin handshake.
//     Before CHAOS-125's follow-up this case returned the HTTP/1.1 fallback, so
//     a client that sent 0x16 and then stalled was charged to the origin
//     handshake instead of the client leg.
func peekClientALPN(br *bufio.Reader) ([]string, error) {
	fallback := []string{"http/1.1"}
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 {
		return fallback, nil
	}
	want := 5 + (int(hdr[3])<<8 | int(hdr[4]))
	if want > br.Size() {
		// ClientHello larger than the buffered window (rare): the real handshake
		// still succeeds (reads from the conn), but we cannot read ALPN here, so
		// the decision downgrades to http/1.1. Filling the window first is what
		// Peek(want) did here before, and it keeps a stall during that fill a
		// client failure rather than a silent downgrade: bufio reports an
		// over-sized Peek as ErrBufferFull even when the fill hit a read error.
		if _, err := br.Peek(br.Size()); err != nil {
			return nil, err
		}
		return fallback, nil
	}
	full, err := br.Peek(want)
	if err != nil {
		return nil, err
	}
	if protos, ok := alpnpeek.Parse(full); ok {
		return protos, nil
	}
	return fallback, nil
}

// newMITMClientConfigForALPN builds a per-connection forged-leaf TLS config that
// offers exactly the given ALPN protocol(s). It mirrors mitmClientTLSConfig
// (GetCertificate via certMgr, TLS 1.2 floor) but is per-connection so the ALPN
// offer can vary per tunnel without mutating the shared global (RF2). Native
// tunnels therefore do not share the global's session-ticket keys — session
// resumption for native tunnels is a deferred perf optimization, not a
// correctness gap.
func newMITMClientConfigForALPN(protos []string) *tls.Config {
	return &tls.Config{
		GetCertificate: mitmGetCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     protos,
	}
}

// handleInspectH2 proxies an inspected HTTP/2 tunnel: it serves the client leg
// with an http2.Server and, per stream, runs the shared inspection pipeline
// (runInspectExchange) with H2 transport hooks that round-trip over a single
// upstream http2.ClientConn and deliver via the stream's ResponseWriter.
// ServeConn blocks until the client connection is done; both conns are closed on
// return.
func handleInspectH2(outer *http.Request, clientTLS, upstreamTLS *tls.Conn, hostOnly string, match *PolicyMatch, id ProxyIdentity, decBlock *DecryptionBlock) {
	defer clientTLS.Close()   //nolint:errcheck // best-effort cleanup at tunnel end
	defer upstreamTLS.Close() //nolint:errcheck // best-effort cleanup at tunnel end

	// Admission fence (PR3d): once the shutdown drain has begun, do not serve a NEW
	// inspected flow on a departing node — close so the client re-routes/retries
	// against the surviving node rather than being force-closed mid-flow in ≤15s. By
	// the time we reach here the 200 was sent and both TLS handshakes completed
	// (that work is in handleInspectNativeALPN); the fence prevents SERVING H2
	// streams, and the refused client sees a bare TLS close (no h2 GOAWAY frame — the
	// h2 server never starts), which is the intended "don't admit the flow" signal,
	// distinct from the graceful GOAWAY the ALREADY-serving tunnels get. A tunnel
	// racing this check (shutdown fires after it) is still caught by the drain's
	// per-tick GOAWAY re-fire and the deadline backstop.
	if h2InspectShuttingDown.Load() {
		logger.Printf("SSL_INSPECT(h2) refusing new tunnel %q during shutdown drain", logDestHost(hostOnly))
		return
	}

	// Register the client leg for the drain backstop BEFORE any upstream work, so a
	// stalled tr.NewClientConn cannot leave this tunnel invisible to BOTH the GOAWAY
	// re-fire (it isn't in the h2 server state until ServeConn) AND the deadline
	// force-close. The active gauge tracks from here; the deferred unregister
	// balances every exit path below.
	registerH2InspectConn(clientTLS)
	defer unregisterH2InspectConn(clientTLS)

	// One upstream H2 client connection carries every stream of this tunnel;
	// http2.ClientConn.RoundTrip is safe for concurrent use (h2 multiplexing).
	//lint:ignore SA1019 temporary compatibility bridge: x/net v0.59 deprecated this x/net/http2 API; kept until the inspected-H2 path migrates to Go's stdlib HTTP/2 APIs.
	tr := &http2.Transport{}
	//lint:ignore SA1019 temporary compatibility bridge: x/net v0.59 deprecated this x/net/http2 API; kept until the inspected-H2 path migrates to Go's stdlib HTTP/2 APIs.
	upstreamCC, err := tr.NewClientConn(upstreamTLS)
	if err != nil {
		logger.Printf("SSL_INSPECT(h2) upstream client-conn %q: %v", logDestHost(hostOnly), logDestErr(err, hostOnly))
		return
	}
	// Explicitly close the upstream client conn on teardown so the origin gets a
	// GOAWAY rather than a bare mid-stream FIN, and the ClientConn's reader
	// goroutine is reaped deterministically (closing upstreamTLS alone also reaps
	// it, but this documents the teardown).
	defer upstreamCC.Close() //nolint:errcheck // best-effort GOAWAY + reader-goroutine reap

	clientIP, _, _ := net.SplitHostPort(outer.RemoteAddr)

	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h2InspectStream(outer, w, req, upstreamCC, hostOnly, clientIP, match, id, decBlock)
	})

	// Serve on the SHARED, ConfigureServer'd server (PR3d) so this tunnel's
	// serverConn registers into the graceful-shutdown state and receives a client
	// GOAWAY on process shutdown. The server carries the same caps as before —
	// MaxConcurrentStreams (primary per-connection bound + effective Rapid-Reset
	// cap), IdleTimeout, WriteByteTimeout, MaxReadFrameSize, and the base server's
	// MaxHeaderBytes — moved onto the shared instance, not changed. serveConn picks
	// the BaseConfig wiring that keeps both GOAWAY and those caps on whichever x/net
	// server implementation this build compiles (see proxy_tunnel_h2_drain.go).
	// Eager-init makes h2InspectSrv non-nil in production; the fallback covers
	// direct-call tests.
	sh := h2InspectSrv
	if sh == nil {
		// A nil here in production would mean init ordering regressed — the tunnel
		// would use a per-conn server the global GOAWAY trigger can't reach (only the
		// backstop registry closes it). Warn once so that regression is loud, not a
		// silently dropped graceful shutdown.
		warnH2InspectFallbackOnce()
		sh = newH2InspectServer()
	}

	// ServeConn runs each stream's handler in its own goroutine and blocks until
	// the client connection is no longer readable (or a shutdown GOAWAY + stream
	// completion, or the backstop force-close).
	sh.serveConn(outer.Context(), clientTLS, handler)
}

// h2InspectStream handles one HTTP/2 stream: it reshapes the server-side request
// for an upstream round-trip and runs the shared inspection pipeline. The pipeline
// is protocol-agnostic; only the roundTrip (upstream http2 RoundTrip) and deliver
// (h2 ResponseWriter) hooks and the block responder are H2-specific.
//
//lint:ignore SA1019 temporary compatibility bridge: x/net v0.59 deprecated this x/net/http2 API; kept until the inspected-H2 path migrates to Go's stdlib HTTP/2 APIs.
func h2InspectStream(outer *http.Request, w http.ResponseWriter, req *http.Request, upstreamCC *http2.ClientConn, hostOnly, clientIP string, match *PolicyMatch, id ProxyIdentity, decBlock *DecryptionBlock) {
	// Per-request debug log, parity with the H1 loop's SSL_INNER line so admins can
	// trace file-block/scan decisions on H2 tunnels too. Logged before the reshape
	// (req.URL.Path is unchanged by it). Parity is now STRUCTURAL rather than a
	// duplicated format string: both transports render through the one emitter in
	// proxy_sslinner_line.go, so the two lines cannot drift apart.
	logSSLInnerRequest(clientIP, req.Method, hostOnly, req.URL.Path, match)

	// Reshape the h2 server request for an h2 client RoundTrip: RoundTrip requires
	// an absolute URL (scheme+host) and an empty RequestURI. The request travels
	// over upstreamCC, which is pinned to the CONNECT target, so the :authority
	// cannot redirect it off that connection (no SSRF). runInspectExchange pins
	// req.Host (:authority) to the authorized CONNECT host before this request
	// is forwarded (SEC-TUNHOST-1).
	reqPath := req.URL.Path

	// Per-stream inactivity watchdog: cancel this stream's context if no body byte
	// moves in either direction within h2StreamStallTimeout. This is the H2
	// analogue of the H1 stallDetectReadCloser; a per-conn read deadline can't be
	// used because one conn multiplexes many streams. On cancel, RoundTrip aborts
	// (→ exRoundTripError before headers, or a body-read error → exDeliverError →
	// stream reset). The base ServeConn context still bounds the whole tunnel.
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	stallTO := resolveH2StallTimeout(match) // profile StallTimeoutSecs, else engine default
	stall := time.AfterFunc(stallTO, cancel)
	defer stall.Stop()
	resetStall := func() { stall.Reset(stallTO) }
	req = req.WithContext(ctx)

	req.URL.Scheme = "https"
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.RequestURI = ""
	if req.Body != nil {
		req.Body = &h2StallReader{rc: req.Body, reset: resetStall} // client-upload progress re-arms
	}

	ex := &inspectExchange{
		outer:     outer,
		req:       req,
		match:     match,
		id:        id,
		host:      hostOnly,
		clientIP:  clientIP,
		dec:       decBlock, // ADR-0011: rides block-log rows too
		responder: &h2BlockResponder{w: w},
		roundTrip: func(rq *http.Request) (*http.Response, error) {
			resp, err := upstreamCC.RoundTrip(rq)
			if err != nil {
				return nil, err
			}
			// Wrap here (not in deliver) so download progress re-arms the watchdog
			// during BOTH the scanInspectBody buffering phase and delivery — a slow
			// but steadily-progressing large download must not be falsely cancelled
			// mid-scan.
			resp.Body = &h2StallReader{rc: resp.Body, reset: resetStall}
			return resp, nil
		},
		deliver: func(resp *http.Response) error { return h2DeliverResponse(w, resp) },
	}

	out := runInspectExchange(ex)
	// If the per-stream watchdog (or the client) cancelled the context mid-exchange,
	// reset the stream — including the mid-scan case, which otherwise surfaces as
	// exBlocked with nothing written (a clean, empty 200). A genuinely delivered
	// response (exDelivered) completed its copy, so it is never reset here.
	if ctx.Err() != nil && out.kind != exDelivered {
		panic(http.ErrAbortHandler)
	}
	handleH2StreamOutcome(w, out, req, hostOnly, reqPath, clientIP, match, id, decBlock)
}

// handleH2StreamOutcome maps an inspection outcome to the H2 stream's terminal
// action. Extracted from h2InspectStream to keep it under the complexity cap.
func handleH2StreamOutcome(w http.ResponseWriter, out exchangeOutcome, req *http.Request, hostOnly, reqPath, clientIP string, match *PolicyMatch, id ProxyIdentity, decBlock *DecryptionBlock) {
	switch out.kind {
	case exRoundTripError:
		// Upstream failed before any byte was delivered — emit a clean 502.
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	case exUpgrade:
		// HTTP/2 has no 101 Switching Protocols; an upstream that returns one is
		// malformed for h2. Close the surfaced body and fail the stream rather than
		// raw-relaying a shared conn.
		if out.resp != nil {
			out.resp.Body.Close() //nolint:errcheck // best-effort; avoid an fd leak on this near-impossible path
		}
		logger.Printf("SSL_INSPECT(h2) unexpected 101 upgrade for %q — failing stream", logDestHost(hostOnly))
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
	case exDeliverError:
		// Delivery failed AFTER the response headers were committed (upstream body
		// truncation, a stalled stream cancelled by the watchdog, or the client went
		// away). Reset the stream with RST_STREAM so the client observes an error
		// rather than a clean-but-truncated 200 — http2.Server recovers
		// ErrAbortHandler into a stream reset.
		panic(http.ErrAbortHandler)
	case exDelivered:
		// Per-rule "log full URL" parity with the H1 path (log-only; the enclosing
		// CONNECT was already counted at allow time).
		if match != nil && match.Rule != nil && match.Rule.LogFullURI && ruleLogsTraffic(match.Rule) {
			recordRequestLogOnly(clientIP, req.Method, hostOnly, "OK", match.Rule.Name, string(ActionAllow), id.Identity, "inspect", policyLogURI(hostOnly, reqPath), AuthLogFields{RuleID: match.Rule.ID, Dec: decBlock, AuthSource: id.AuthSource, Inspection: out.inspection})
		}
	case exBlocked:
		// The h2 block responder already wrote the 403 to the stream.
	}
}

// h2BlockResponder emits a policy block on an HTTP/2 stream via its ResponseWriter.
// It writes a 403 with a text body and NO connection-specific headers
// (Connection: close is illegal in HTTP/2, RFC 9113 §8.2.2). Pre-commit only: it
// must run before any response header/body has been written to the stream, which
// the pipeline guarantees (blocks fire before deliver).
type h2BlockResponder struct {
	w http.ResponseWriter
}

func (h *h2BlockResponder) blockBeforeResponse(contentType, body string) {
	h.w.Header().Set("Content-Type", contentType)
	h.w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	h.w.WriteHeader(http.StatusForbidden)
	io.WriteString(h.w, body) //nolint:errcheck // best-effort; client may have gone
}

// h2DeliverResponse forwards a clean upstream response onto the client stream:
// status + headers, body, then any trailers (e.g. gRPC grpc-status). Hop-by-hop
// and connection-specific headers were already stripped by the pipeline
// (removeHopHeaders) before deliver, so nothing HTTP/2-illegal is emitted.
// Trailers are read after the body is drained (they are populated on EOF) and
// emitted via the http.TrailerPrefix mechanism, which does not require
// pre-announcing them — the correct pattern for forwarding gRPC trailers whose
// values are unknown until the message completes.
func h2DeliverResponse(w http.ResponseWriter, resp *http.Response) error {
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if err := h2CopyBody(w, resp.Body); err != nil {
		return err
	}
	for k, vs := range resp.Trailer {
		if hopByHopTrailerNames[k] {
			continue // don't forward hop-by-hop names as trailers
		}
		for _, v := range vs {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
	return nil
}

// h2CopyBody streams an upstream response body onto the client H2 stream.
//
// The GUARANTEED win is allocation: it uses a pooled 128 KiB relay buffer (the same
// relayBufPool every other tunnel relay uses) instead of io.Copy's fresh 32 KiB
// per-response allocation, so the byte-moving hot path allocates nothing per
// response.
//
// Flushing is ADAPTIVE and NEVER delays a byte the origin has finished sending: it
// forces a Flush after any SHORT read (nr < 128 KiB) — every real streaming message
// (SSE events, gRPC frames, long-poll bodies are all far below 128 KiB) lands as a
// short read and flushes exactly as the old unconditional per-write flush did, so
// streaming latency is unchanged. The flush is skipped ONLY when a read fills the
// whole 128 KiB buffer, which means more data was already waiting; back-to-back
// full reads then coalesce into the h2 write scheduler instead of paying a Flush
// each. This coalescing is OPPORTUNISTIC, not guaranteed — a real http2.Transport
// body reads out of a flow-control-bounded pipe and often returns < 128 KiB even
// under sustained bulk, in which case the cadence is effectively the old per-read
// flush (no worse). So the change is a strict improvement (pooled buffer always;
// fewer flushes when full reads happen) but the bulk-coalescing magnitude depends
// on the upstream's read sizes.
//
// A full-buffer final chunk is still delivered: a 128 KiB write goes straight
// through the h2 handler's ~4 KiB bufio to the frame scheduler, and on normal
// completion the h2 server flushes the sub-4 KiB remainder on END_STREAM when the
// handler returns — no tail is stranded on the success path. The only deferral is a
// streamed chunk that EXACTLY fills the buffer then pauses on a still-open stream;
// its < 4 KiB bufio remainder waits for the next read, bounded by the per-stream
// watchdog. That does not arise for real streaming protocols.
//
// The src is the watchdog-wrapped body (h2StallReader), so every Read here re-arms
// the per-stream inactivity timer exactly as before — flushing less often does not
// affect the stall bound.
func h2CopyBody(w http.ResponseWriter, src io.Reader) error {
	flusher, _ := w.(http.Flusher)
	bp := getRelayBuf()
	defer relayBufPool.Put(bp)
	buf := *bp
	for {
		// Mirrors io.Copy's read/write loop (including the benign (0,nil) case: a
		// well-behaved body — the h2StallReader-wrapped http2 body here — never spins,
		// same assumption io.Copy makes). len(buf) is relayBufSize (getRelayBuf never
		// returns a larger slice), so "nr < len(buf)" is the 128 KiB short-read test.
		nr, rerr := src.Read(buf)
		if nr > 0 {
			// Preserve io.Copy's byte-integrity guarantee: a short write with a nil
			// error (an io.Writer contract violation the production h2 responseWriter
			// never commits, but which the replaced io.Copy still guarded) must fail
			// the exchange → exDeliverError → RST_STREAM, never a clean truncated 200.
			nw, werr := w.Write(buf[:nr])
			if werr != nil {
				return werr
			}
			if nw < nr {
				return io.ErrShortWrite
			}
			if flusher != nil && nr < len(buf) {
				flusher.Flush()
			}
		}
		if rerr != nil {
			// errors.Is (not ==) so a body that ever wraps EOF (%w) still ends the
			// stream cleanly rather than surfacing as exDeliverError → a spurious
			// RST_STREAM on a fully-delivered response.
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}
