package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// socks5Server owns the SOCKS5 accept loop. It wraps a pre-bound listener
// and spawns one handleSOCKS5 goroutine per accepted connection. Stop closes
// the listener, which causes Accept to return net.ErrClosed; the serve loop
// treats that as the expected stop signal and returns. P1.5 / S4.SOCKS5.
//
// Out of scope here: in-flight SOCKS5 tunnels are NOT drained on Stop.
// The per-conn 30s deadline set in handleSOCKS5 covers only the
// handshake/negotiation phase — it is cleared before the relay starts, so
// an established tunnel runs until either peer closes (no idle deadline;
// tracked as CHAOS-03). Graceful tunnel drain is tracked separately for
// Phase 2.
type socks5Server struct {
	ln   net.Listener
	done chan struct{}

	// stopping is closed by Stop BEFORE the listener is closed, so the accept
	// loop's backoff sleep is interruptible (CHAOS-54). Without it, a Stop that
	// lands while the loop is sleeping off an accept error would wait out the
	// remaining backoff — up to socks5AcceptBackoffMax — inside a 2 s shutdown
	// budget. stopOnce keeps Stop idempotent: closing a closed channel panics.
	stopping chan struct{}
	stopOnce sync.Once
}

// newSOCKS5Server wraps a pre-bound listener. Tests use this directly with
// a 127.0.0.1:0 listener; production callers go through startSOCKS5 which
// also binds the listener.
func newSOCKS5Server(ln net.Listener) *socks5Server {
	return &socks5Server{
		ln:       ln,
		done:     make(chan struct{}),
		stopping: make(chan struct{}),
	}
}

// startSOCKS5 lives in socks5_bind.go (CHAOS-66). It used to bind here and
// `logFatalf` on failure — which os.Exit(1)s the process — so an occupied
// SOCKS5 port, or a privileged one on a deployment that had dropped
// CAP_NET_BIND_SERVICE, terminated the whole appliance from `initSOCKS5`,
// BEFORE the HTTP/HTTPS proxy listener and the admin UI were ever started.
// The bind is now supervised: it retries at a bounded rate and the rest of the
// appliance is unaffected. Supports CONNECT (TCP proxy) only; UDP ASSOCIATE is
// rejected by handleSOCKS5. Respects the global blocklist, IP filter, rate
// limiter, and plugin chain.

// Start spawns the accept-loop goroutine. No-ops on a nil receiver or a
// server constructed from a nil listener; that branch exists so future
// callers cannot panic the serve loop. Must not be called more than once
// on the same non-nil-listener server.
func (s *socks5Server) Start() {
	if s == nil || s.ln == nil {
		return
	}
	go s.serve()
}

// Addr returns the listener's bound address (useful for logs and tests).
// Returns nil if the receiver or its listener is nil.
func (s *socks5Server) Addr() net.Addr {
	if s == nil || s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Stop closes the listener and waits for the accept loop to exit, bounded
// by ctx. Nil-safe and idempotent: a nil receiver or a nil-listener server
// returns nil; a second call after a successful Stop returns nil because
// closing an already-closed listener is filtered. Stop expects Start to
// have been called for a non-nil listener (production goes through
// startSOCKS5, which does both). P1.5 / S4.SOCKS5.
func (s *socks5Server) Stop(ctx context.Context) error {
	if s == nil || s.ln == nil {
		return nil
	}
	// Signal first, close second: the accept loop may be sleeping off an accept
	// backoff, and only the signal wakes it early (CHAOS-54). Closing the
	// listener alone would be observed no sooner than the next Accept call.
	s.stopOnce.Do(func() { close(s.stopping) })
	closeErr := s.ln.Close()
	select {
	case <-s.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if errors.Is(closeErr, net.ErrClosed) {
		return nil
	}
	return closeErr
}

// socks5AcceptFatal reports whether an accept error means the LISTENING SOCKET
// itself is gone, so that retrying can never succeed (CHAOS-54).
//
// The distinction is the whole safety argument for retrying forever. EMFILE,
// ENFILE, ENOBUFS and ENOMEM are resource conditions that clear on their own —
// backing off and retrying is exactly right, and giving up on them would turn a
// transient descriptor spike into a permanent SOCKS5 outage requiring a
// restart. EBADF/ENOTSOCK/EINVAL/EFAULT/ENOTCONN mean the descriptor is no
// longer a listening socket; every subsequent Accept returns the same error
// immediately, so a retry loop is a pure spin that will never accept anything.
//
// UNRECOGNISED errors are NOT fatal. That is the fail-safe direction here:
// backed off to one syscall per second, retrying an unknown error costs
// nothing and keeps a recoverable service alive, whereas misclassifying a
// transient fault as fatal is a customer-visible outage. The degradation is
// never silent — a listener stuck retrying is reported degraded after
// socks5AcceptDegradedAfter with an alert, a warn row and a gauge.
//
// The errno set is matched with errors.As rather than by string: net wraps
// accept errors in *net.OpError{Err: *os.SyscallError{Err: syscall.Errno}} and
// the text is platform-specific.
func socks5AcceptFatal(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.EBADF, syscall.ENOTSOCK, syscall.EINVAL, syscall.EFAULT, syscall.ENOTCONN:
		return true
	}
	return false
}

// socks5AcceptReason classifies an accept error into a BOUNDED reason string
// for the health record.
//
// It must stay bounded. The reason reaches the alert Detail, which
// alerts.Store.Dispatch dedups on `event + ":" + Detail`; a raw err.Error()
// embeds the listener address and would yield a distinct key per failure that
// the dedup window cannot suppress by construction — the WK-12/RS-5 defect. It
// also reaches the viewer-role /api/diagnostics row, which must not carry
// internal addresses. The full error text goes to the rate-limited log line.
func socks5AcceptReason(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "accept_error"
	}
	switch errno {
	case syscall.EMFILE:
		return "process_fd_limit"
	case syscall.ENFILE:
		return "system_fd_limit"
	case syscall.ENOBUFS, syscall.ENOMEM:
		return "kernel_memory"
	case syscall.ECONNABORTED:
		return "connection_aborted"
	case syscall.EBADF, syscall.ENOTSOCK, syscall.EINVAL, syscall.EFAULT, syscall.ENOTCONN:
		return "listener_socket_invalid"
	}
	return "accept_error"
}

// nextSOCKS5AcceptBackoff advances the accept backoff: 5 ms on the first
// failure, doubling, capped at 1 s. Same schedule net/http.Server.Serve uses.
func nextSOCKS5AcceptBackoff(cur time.Duration) time.Duration {
	if cur == 0 {
		return socks5AcceptBackoffInitial
	}
	cur *= 2
	if cur > socks5AcceptBackoffMax {
		return socks5AcceptBackoffMax
	}
	return cur
}

// serve is the accept loop.
//
// Returns cleanly when the listener is closed (errors.Is(err, net.ErrClosed)),
// which is Stop's signal.
//
// CHAOS-54 — every other branch used to be `log and retry immediately`, which
// under EMFILE spun at ~870,000 attempts/second, pinned a core, and flooded the
// process log fast enough to rotate away the evidence of the incident (see
// socks5_health.go for the full chain). The loop now:
//
//   - backs off exponentially on a retryable error, 5 ms → 1 s, resetting on an
//     observed successful accept;
//   - sleeps INTERRUPTIBLY so Stop stays prompt;
//   - stops, closes the listener and reports the service DOWN when the socket
//     itself is unrecoverable, rather than spinning on an error that can never
//     clear. Closing is deliberate: a bound-but-never-accepting port is a black
//     hole in which clients hang, while connection-refused fails fast and is
//     what a health check can see.
//
// The whole loop runs under a panic guard for the same reason handleSOCKS5
// does. A panic here would otherwise take the entire proxy process down, and
// the CHAOS-24 objection to recovering at the top of a worker goroutine
// (turning a loud crash into a silent stall) does not apply: this guard reports
// the listener DOWN — fail row, alert, gauge at zero — which is the loudest
// state this file can produce.
func (s *socks5Server) serve() {
	defer close(s.done)
	defer func() {
		if v := recover(); v != nil {
			recordCrash("socks5-accept", "", v)
			_ = s.ln.Close()
			noteSOCKS5ListenerDown("accept loop panicked")
		}
	}()

	var backoff time.Duration
	for {
		conn, err := s.ln.Accept()
		if err == nil {
			// One atomic load on a healthy listener (socks5EverFailed); the
			// mutex is only taken when there is an episode to close out.
			suppressed := noteSOCKS5AcceptSuccess()
			if backoff > 0 {
				logger.Printf("SOCKS5 accept recovered after backing off to %s (%d further error lines suppressed)",
					backoff, suppressed)
				backoff = 0
			}
			go handleSOCKS5(conn)
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			// net.ErrClosed means the listener is gone, but it does NOT by
			// itself mean this was a shutdown: Stop is only one of the ways a
			// listener can end up closed. Ask whether Stop actually ran.
			//
			// The check is race-free in the direction that matters because
			// Stop closes `stopping` BEFORE `ln.Close()`, so an in-progress
			// shutdown is always visible here by the time Accept returns.
			//
			// Treating every ErrClosed as an expected stop would leave the one
			// hole this whole change exists to close: the loop exits, nothing
			// is recorded, and `/healthz` keeps saying `socks5: ready` with
			// `culvert_socks5_listener_up 1` on a node whose SOCKS5 service is
			// gone — PX-18 in a narrower costume. Raised by Codex review on
			// PR #1208.
			select {
			case <-s.stopping:
				return
			default:
			}
			noteSOCKS5ListenerDown("listener_closed_unexpectedly")
			logger.Printf("SOCKS5 accept: listener was closed without a shutdown request — the supervisor is rebinding; no restart required")
			return
		}
		reason := socks5AcceptReason(err)
		if socks5AcceptFatal(err) {
			_ = s.ln.Close()
			noteSOCKS5ListenerDown(reason)
			logger.Printf("SOCKS5 accept FATAL (%s): %v — listener closed, the supervisor is rebinding; no restart required",
				reason, err)
			return
		}
		backoff = nextSOCKS5AcceptBackoff(backoff)
		if noteSOCKS5AcceptFailure(reason, backoff, time.Now()) {
			logger.Printf("SOCKS5 accept error (%s): %v; retrying in %s", reason, err, backoff)
		}
		select {
		case <-s.stopping:
			return
		case <-time.After(backoff):
		}
	}
}

// errSOCKS5ATYPUnsupported is returned by parseSOCKS5Request for an unknown
// address type. It is the ONLY parse error the caller answers with a reply
// (0x08, "address type not supported"), reproducing the prior inline behavior;
// every other parse failure (bad version, short read) returns a distinct error
// and the caller closes silently.
var errSOCKS5ATYPUnsupported = errors.New("socks5: unsupported address type")

// parseSOCKS5Request reads a SOCKS5 request — VER(1) CMD(1) RSV(1) ATYP(1),
// the ATYP-typed destination address, and the 2-byte big-endian port — from r.
// It is a pure wire parser: it performs NO writes, dials, logging, or policy
// checks; the caller owns every reply and side effect. Host formatting matches
// the wire: IPv4/IPv6 via net.IP.String() (IPv6 bracketed), domain as the raw
// string. A zero-length domain is accepted (host == "", err == nil), exactly as
// the prior inline parser did — it is rejected later by the SSRF guard, not here.
// The returned cmd is NOT validated (the caller enforces CONNECT-only) so the
// full address+port frame is consumed first, preserving the original read order.
// atyp is the wire ATYP byte (0x01/0x03/0x04) of a successfully parsed request,
// returned so callers need not re-derive it from the host text (a DOMAINNAME
// may itself spell an IP literal).
func parseSOCKS5Request(r io.Reader) (cmd byte, host string, port uint16, atyp byte, err error) {
	req := make([]byte, 4)
	if _, err = io.ReadFull(r, req); err != nil {
		return 0, "", 0, 0, err
	}
	if req[0] != 0x05 {
		return 0, "", 0, 0, fmt.Errorf("socks5: bad request version 0x%02x", req[0])
	}
	cmd = req[1]
	atyp = req[3]

	switch req[3] { // ATYP
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err = io.ReadFull(r, b); err != nil {
			return 0, "", 0, 0, err
		}
		host = net.IP(b).String()
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err = io.ReadFull(r, lenBuf); err != nil {
			return 0, "", 0, 0, err
		}
		domain := make([]byte, lenBuf[0])
		if _, err = io.ReadFull(r, domain); err != nil {
			return 0, "", 0, 0, err
		}
		host = string(domain)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err = io.ReadFull(r, b); err != nil {
			return 0, "", 0, 0, err
		}
		host = "[" + net.IP(b).String() + "]"
	default:
		return 0, "", 0, 0, errSOCKS5ATYPUnsupported
	}

	portBuf := make([]byte, 2)
	if _, err = io.ReadFull(r, portBuf); err != nil {
		return 0, "", 0, 0, err
	}
	return cmd, host, binary.BigEndian.Uint16(portBuf), atyp, nil
}

// socks5SourceDenied applies the two source-address admission gates — the IP
// filter, then the rate limiter — and reports whether the connection was
// refused. Each records the request-history action string it has always used
// (`IP_BLOCKED`, `RATE_LIMITED`) and closes without a reply, exactly as the
// inline checks did.
//
// The pair is extracted together and left exactly where it was, AFTER the
// per-IP connection limit, because the order has side effects: `rl.AllowAuto`
// COUNTS the attempt, so a connection the connection limiter refuses must
// still not consume a rate-limit token. The connection limit itself is not in
// here — it hands back a slot whose Release is deferred for the tunnel's whole
// lifetime, which belongs to the caller.
//
// Extracted by CHAOS-102 so that adding the posture gate to handleSOCKS5 does
// not push it past the configured cyclop threshold; the conventions ask for a
// coherent helper rather than a suppression, and "the gates keyed on the
// source address" is the coherent unit.
func socks5SourceDenied(clientIP string) bool {
	if !ipf.Allowed(clientIP) {
		recordRequest(clientIP, "SOCKS5", "", "IP_BLOCKED", "", "", "", "")
		return true
	}
	if !rl.AllowAuto(clientIP) {
		recordRequest(clientIP, "SOCKS5", "", "RATE_LIMITED", "", "", "", "")
		return true
	}
	return false
}

func handleSOCKS5(conn net.Conn) {
	defer recoverGoroutine("socks5") // the whole SOCKS5 chain runs in its own goroutine
	defer conn.Close()
	negotiationDeadline := time.Now().Add(30 * time.Second)
	conn.SetDeadline(negotiationDeadline) //nolint:errcheck // deadline is best-effort; a set failure still yields a bounded relay via peer close

	clientIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	// ── Admission posture not installed yet ──────────────────────────────────
	// CHAOS-102. main binds this listener one statement before it restores the
	// GUI-persisted admission posture, so inside that window all three gates
	// below are at their compiled defaults: an unconfigured ipf admits every
	// address, rl has no limit and connLimiter is disabled. Refuse rather than
	// relay. Checked FIRST, ahead of even the connection limit, because every
	// gate after it is part of the state that is missing — a refusal must not
	// depend on the posture it exists to compensate for. See
	// socks5_posture_gate.go for why this is a gate and not a reorder of main.
	if socks5PostureHeld() {
		noteSOCKS5PostureRefusal(clientIP)
		recordRequest(clientIP, "SOCKS5", "", "NOT_READY", "", "", "", "")
		return
	}

	// ── Connection limit per IP ──────────────────────────────────────────────
	// Symmetric with handleRequest (proxy.go): SOCKS5 tunnels hold goroutines
	// and FDs for their full lifetime, so they must consume the same per-IP
	// budget as HTTP/CONNECT — otherwise one IP can exhaust the process with
	// idle tunnels the limiter was configured to prevent (CHAOS-02).
	if !connLimiter.Acquire(clientIP) {
		recordRequest(clientIP, "SOCKS5", "", "CONN_LIMITED", "", "", "", "")
		logger.Printf("SOCKS5 CONN_LIMITED %s", clientIP)
		return
	}
	defer connLimiter.Release(clientIP)

	// ── IP filter, then rate limit ───────────────────────────────────────────
	if socks5SourceDenied(clientIP) {
		return
	}

	// ── Greeting + auth negotiation ─────────────────────────────────────────
	who, authed := socks5Negotiate(conn, clientIP)
	if !authed {
		return
	}

	// ── Request: VER(1) CMD(1) RSV(1) ATYP(1) + address + port ──────────────
	cmd, host, port, atyp, err := parseSOCKS5Request(conn)
	if err != nil {
		// Only the unsupported-ATYP case emits a reply before closing, exactly
		// as the prior inline parser did; every other parse failure (bad VER,
		// short read) closes silently.
		if errors.Is(err, errSOCKS5ATYPUnsupported) {
			socks5Reply(conn, 0x08) // address type not supported
		}
		return
	}
	// host keeps the wire form (an ATYP 0x04 address is bracketed); every gate
	// that compares an address, and the dial target, takes the bare form CONNECT
	// sees after SplitHostPort (socks5BareHost).
	bare := socks5BareHost(host)
	target := net.JoinHostPort(bare, fmt.Sprintf("%d", port))

	if cmd != 0x01 { // only CONNECT supported
		socks5Reply(conn, 0x07)
		return
	}

	// ── Destination canonicalization + bound (RISK-013, CHAOS-69) ───────────
	if socks5DestinationRejected(conn, who, host) {
		return
	}

	// ── Pre-policy content gates: blocklist → threat feed → plugin ───────────
	// The CONNECT order (preDispatchBlocked), in every policy mode.
	if socks5ContentBlocked(conn, who, host) {
		return
	}

	// ── Stage-2 policy (SWG-901) ─────────────────────────────────────────────
	// After the pre-dispatch blocks, before the SSRF guard and dial — the
	// CONNECT order. The verdict decides. See socks5_policy.go.
	grant, allowed := socks5ApplyPolicy(conn, who, host, atyp)
	if !allowed {
		return
	}

	// ── SSRF guard + dial, cancelled if the client hangs up ──────────────────
	destConn, early, ok := socks5GuardAndDial(conn, who, host, target, negotiationDeadline)
	if !ok {
		return
	}
	defer destConn.Close()

	// CHAOS-57: refuse to MINT a new long-lived tunnel on a node that is already
	// past the point where the drain can account for it. Checked here — after the
	// dial, immediately before the success reply — so the check-to-register window
	// is microseconds instead of spanning the 30s negotiation deadline and the 10s
	// dial above. See socks5DrainFenced.
	if socks5DrainFenced(conn, who, host) {
		return
	}

	socks5Reply(conn, 0x00)       // success
	conn.SetDeadline(time.Time{}) //nolint:errcheck // remove deadline for streaming

	atomic.AddInt64(&statTotal, 1)
	recordSOCKS5Established(who, host, grant)
	logger.Printf("SOCKS5 OK %s -> %q", clientIP, logDestHost(target))

	socks5RelayPrefixed(conn, destConn, early, who, grant.match, host)
}

// socks5DestinationRejected applies the destination canonicalization and
// length gates and reports whether it refused the connection (reply 0x02).
// Extracted from handleSOCKS5 (SWG-901) to keep it within funlen; the gates,
// their order and their accounting are unchanged.
//
// Destination-host bound (CHAOS-69, fail-closed): this path needs NO raw
// pre-cap: RFC 1928 §4 length-prefixes DOMAINNAME with ONE byte, so the
// protocol structurally caps the destination at 255 — already inside
// maxRawDestAuthorityBytes (1024), which is why a raw gate here would be
// permanently dead code. An earlier version of this change added one anyway
// and its test passed vacuously; see the note in proxy_host_bounds.go. The
// bound that IS reachable here is the CANONICAL one, applied once the host has
// been normalized — a 255-byte ASCII name measures 255 and is refused, while a
// 255-byte UTF-8 IDN normalizes to ~150 and is served.
//
// Host canonicalization gate (RISK-013, fail-closed): mirror of the
// handleRequest gate — a destination that cannot be IDNA-normalized, or that is
// a zoned IPv6 literal, would reach the blocklist/plugin matchers un-normalized.
func socks5DestinationRejected(conn net.Conn, who ProxyIdentity, host string) bool {
	clientIP := who.ClientIP
	// The same refusal covers a zoned IPv6 literal. ATYP 0x04 is sixteen bytes
	// and cannot carry a zone, but the DOMAIN form is free text: "fe80::1%eth0"
	// there becomes the dial target "[fe80::1%eth0]:port" through JoinHostPort
	// (see destIPv6Zoned). Carried over from main's #2055 gate when this
	// function was extracted (SWG-901 integration).
	normSOCKS5Host, invalid := socks5DestHostValidity(host)
	if invalid != "" {
		atomic.AddInt64(&statBlocked, 1)
		socks5Reply(conn, 0x02)
		recordRequestAuth(clientIP, "SOCKS5", host, "INVALID_HOST", invalid, "", who.Identity, socks5LogFields(who))
		logger.Printf("SOCKS5 INVALID_HOST %s -> %q {action=block source=%s}", clientIP, logDestHost(host), sanitizeLog(invalid))
		return true
	}
	// CHAOS-69 canonical tier: refuse a destination that cannot be a DNS name.
	// Nothing is recorded with the destination in it — the counter and the
	// rate-limited line carry the LENGTH, never the value.
	if canonicalHostOversize(normSOCKS5Host) {
		atomic.AddInt64(&statBlocked, 1) // same accounting as the INVALID_HOST twin above
		// Charge BEFORE replying: the reply is what the client observes, so
		// an accounting that lands after it races any reader (and a test)
		// that acts on the refusal.
		noteOversizeHostRejection("SOCKS5", clientIP, len(normSOCKS5Host), "canonical")
		socks5Reply(conn, 0x02)
		return true
	}
	return false
}

// socks5DrainFenced refuses a tunnel the drain could no longer account for
// (CHAOS-57) and reports whether it did. Without it, a session accepted just
// before Stop could establish after the drain, the force-close backstop AND the
// flush hooks had all run, and be reset at process exit with no TUNNEL_CLOSED
// entry: PX-8 surviving inside its own fix. Reply 0x01 (general SOCKS server
// failure) is protocol-correct and is what lets the client retry elsewhere
// instead of being handed a success and a tunnel that dies seconds later.
func socks5DrainFenced(conn net.Conn, who ProxyIdentity, host string) bool {
	if !tunnelEstablishmentFenced() {
		return false
	}
	clientIP := who.ClientIP
	noteTunnelFenceRefusal()
	socks5Reply(conn, 0x01)
	recordRequestAuth(clientIP, "SOCKS5", host, "SHUTTING_DOWN", "", "", who.Identity, socks5LogFields(who))
	logger.Printf("SOCKS5 SHUTTING_DOWN %s -> %s (refused: node is draining)", clientIP, logDestHost(host))
	return true
}

// socks5LogFields is the request-log auth block for a SOCKS5 principal: the
// server-resolved auth source (F5), never anything client-supplied.
func socks5LogFields(who ProxyIdentity) AuthLogFields {
	return AuthLogFields{AuthSource: who.AuthSource}
}

// socks5ContentBlocked applies the pre-policy content gates in the CONNECT
// order (preDispatchBlocked): legacy blocklist, threat-intelligence feed,
// plugin chain. It reports whether it refused the connection, having replied
// 0x02 (connection not allowed by ruleset) and recorded the request. All three
// apply in every SOCKS5 policy mode: they are security defaults, not Stage-2
// policy.
//
// Threat feed (SWG-901 stage 3, decision D7): the same domain check, the same
// THREAT_BLOCKED status/source/reason, statBlocked and threat-feed counters as
// a CONNECT. The feed is keyed by bare host, so an IPv6 destination is passed
// without the SOCKS5 brackets — the form CONNECT's SplitHostPort produces.
func socks5ContentBlocked(conn net.Conn, who ProxyIdentity, host string) bool {
	clientIP := who.ClientIP
	// Blocklist and plugins compare the bare address, as CONNECT does
	// (socks5BareHost; #2169).
	bare := socks5BareHost(host)
	if bl.IsBlocked(bare) {
		atomic.AddInt64(&statBlocked, 1)
		socks5Reply(conn, 0x02)
		recordRequestAuth(clientIP, "SOCKS5", host, "BLOCKED", "", "", who.Identity, socks5LogFields(who))
		logger.Printf("SOCKS5 BLOCKED %s -> %q", clientIP, logDestHost(host))
		return true
	}
	if globalSecScanner.Enabled() {
		if result := globalSecScanner.CheckDomain(socks5PolicyHost(host)); result != nil {
			atomic.AddInt64(&statBlocked, 1)
			socks5Reply(conn, 0x02)
			recordRequestAuth(clientIP, "SOCKS5", host, "THREAT_BLOCKED", result.Source, result.Reason, who.Identity, socks5LogFields(who))
			logger.Printf("SOCKS5 THREAT_BLOCKED %s -> %q (%q)", clientIP, logDestHost(host), sanitizeLog(result.Reason))
			return true
		}
	}
	if pluginDecision(clientIP, "SOCKS5", bare) == DecisionBlock {
		atomic.AddInt64(&statBlocked, 1)
		socks5Reply(conn, 0x02)
		recordRequestAuth(clientIP, "SOCKS5", host, "BLOCKED", "", "", who.Identity, socks5LogFields(who))
		return true
	}
	return false
}

// recordSOCKS5Established writes the request-log entry for an established
// tunnel. A default-allow records "default-allow"/"Allow" and an Allow rule is
// attributed as the CONNECT allow branch of applyPolicyDecision does — rule
// name, Allow, rule ID and the per-rule "log traffic" gate (off: counted for
// stats, no feed entry).
// The per-rule "log full URL" has nothing to add for an opaque SOCKS5 tunnel:
// there is no path, and the destination is already the entry's host.
func recordSOCKS5Established(who ProxyIdentity, host string, g socks5Grant) {
	fields := socks5LogFields(who)
	if g.match != nil && g.match.Rule != nil {
		fields.RuleID = g.match.Rule.ID
		if !ruleLogsTraffic(g.match.Rule) {
			recordStats(who.ClientIP, host, "OK", g.ruleMatched, g.actionTaken)
			return
		}
	}
	recordRequestAuth(who.ClientIP, "SOCKS5", host, "OK", g.ruleMatched, g.actionTaken, who.Identity, fields)
}

// socks5StatusAbandoned is the request-log status for a connect phase the
// CLIENT ended before the destination verdict was decided: the SSRF pre-flight
// was still resolving when the client hung up, so nothing was demonstrated
// about the destination and nothing was dialled.
//
// A non-verdict status, like the sibling SHUTTING_DOWN / CONN_LIMITED /
// NOT_READY rows this listener already writes, and deliberately NOT "BLOCKED":
// charging an SSRF refusal that was never demonstrated is what
// ssrf.lookupAbandoned exists to avoid. The Traffic console leaves an
// unlisted status neutral with no stated meaning
// (frontend/src/features/monitor/trafficStatus.ts), which is the honest
// rendering for an undecided outcome.
//
// It exists so the ROW survives: the attempt itself — client IP, destination,
// timestamp — is the detection signal for internal-host probing over SOCKS5,
// and a client must not be able to suppress it by closing the connection.
const socks5StatusAbandoned = "ABANDONED"

// socks5GuardAndDial runs the pre-flight SSRF guard and the upstream dial under
// a context that ends when the client hangs up (socks5HangupWatch), and replies
// to the client on every failure. On success it returns the connected
// destination and any byte the client sent early, which the caller must
// forward before relaying. The watcher is always stopped before this returns,
// so the caller is the only reader of conn afterwards.
//
// Verdicts are unchanged: an undetermined destination still fails closed (no
// dial), and ssrfControl still re-checks the resolved address at connect time.
// The only new outcome is a client that left mid-check — it is recorded as
// socks5StatusAbandoned rather than as an SSRF BLOCKED, because nothing was
// decided about the destination (the same reason ssrf.ErrLookupBudget is not
// ErrBlocked), but it IS recorded.
func socks5GuardAndDial(conn net.Conn, who ProxyIdentity, host, target string, readDeadline time.Time) (net.Conn, []byte, bool) {
	clientIP := who.ClientIP
	ctx, watch := watchSOCKS5Hangup(conn, readDeadline)

	// ── SSRF guard: block private/internal destinations ───────────────────────
	// Bounded by tunnelGuardBudget AND by the client: the 30 s negotiation
	// deadline governs socket I/O only, not the resolver — unbounded, a wedged
	// resolver pinned this goroutine, the client socket and its connLimiter slot
	// for the OS resolver budget, even after the client had gone.
	if err := isPrivateHostBounded(ctx, target); err != nil {
		watch.stop(readDeadline)
		// A demonstrated private destination is ALWAYS recorded as BLOCKED,
		// even if the client left in the same instant: only the VERDICT is
		// waived for an undecided check, never the request-log row. Returning
		// with a log line alone would let a client suppress the row by hanging
		// up on a cache-miss destination (ssrf.lookupAbandoned is never
		// ErrBlocked), and before the connect phase became cancellable the
		// guard always ran to completion and always recorded one.
		if socks5ClientGone(ctx) && !errors.Is(err, errSSRFBlocked) {
			logger.Printf("SOCKS5 client closed during SSRF pre-flight %s -> %q", clientIP, logDestHost(target))
			recordRequestAuth(clientIP, "SOCKS5", host, socks5StatusAbandoned, "", "", who.Identity, socks5LogFields(who))
			return nil, nil, false
		}
		socks5Reply(conn, 0x02) // Connection not allowed by ruleset
		// The error embeds the destination, so it carries the same client-chosen
		// bytes the target does and is sanitised for the same reason.
		logger.Printf("SOCKS5 SSRF block %s -> %q: %q", clientIP, logDestHost(target), sanitizeLog(logDestErr(err, target)))
		recordRequestAuth(clientIP, "SOCKS5", host, "BLOCKED", "", "", who.Identity, socks5LogFields(who))
		return nil, nil, false
	}

	// ── Dial target ───────────────────────────────────────────────────────────
	// Use Dialer.Control so the final connect() is rejected when DNS rebinding
	// flipped the target to a private IP between isPrivateHost and here.
	destConn, err := (&net.Dialer{Timeout: 10 * time.Second, Control: ssrfControl}).DialContext(ctx, "tcp", target)
	early := watch.stop(readDeadline)
	if err != nil {
		if socks5ClientGone(ctx) && !errors.Is(err, errSSRFBlocked) {
			logger.Printf("SOCKS5 client closed during dial %s -> %q", clientIP, logDestHost(target))
			return nil, nil, false
		}
		socks5Reply(conn, 0x05)
		logger.Printf("SOCKS5 dial error %q: %q", logDestHost(target), sanitizeLog(logDestErr(err, target)))
		return nil, nil, false
	}
	return destConn, early, true
}

// socks5Relay bidirectionally copies between the client and destination conns,
// waiting for BOTH directions to finish. Closing the write half of each side
// (CloseWrite) unblocks the peer's io.Copy so the second direction returns —
// the same relay contract as the CONNECT/WebSocket tunnels (CLAUDE.md relay
// pattern). On teardown it records the per-connection tunnel-close accounting
// entry (byte counts + lifetime); log-only — the OK request-log entry already
// ran the stats fan-out for this connection.
func socks5Relay(client, dest net.Conn, clientIP, host string) {
	socks5RelayPrefixed(client, dest, nil, ProxyIdentity{ClientIP: clientIP}, nil, host)
}

// socks5RelayPrefixed is socks5Relay that first delivers early — bytes the
// client sent during the connect phase, captured by socks5HangupWatch — to the
// destination, counting them toward the upstream byte total. who and match
// attribute the TUNNEL_CLOSED entry (identity, auth source; the enforce Allow
// rule, whose "log traffic" gate applies as for a CONNECT tunnel — the byte
// totals are always counted). match is nil outside enforce, which always logs.
func socks5RelayPrefixed(client, dest net.Conn, early []byte, who ProxyIdentity, match *PolicyMatch, host string) {
	// CHAOS-57: SOCKS5 sessions were the drain's largest blind spot. `Stop` waits
	// only for the ACCEPT LOOP — every session runs in a detached
	// `go handleSOCKS5(conn)` — so nothing in the shutdown sequence waited for or
	// closed them, and a long-lived SSH-over-SOCKS5 session was reset by process
	// exit without its TUNNEL_CLOSED accounting ever being written.
	defer registerDrainableTunnel(tunnelClassSOCKS5, client, dest)()
	start := time.Now()
	// Byte counts: each direction is written by exactly one goroutine before
	// its done-send and read only after both receives (channel happens-before).
	var toDest, toClient int64
	// Idle-bounded via the shared tunnel helper (CHAOS-03): both directions
	// share one activity stamp, so a half-open peer that never sends again is
	// reaped after tunnelIdleTimeout instead of pinning goroutines + FDs
	// forever. Each direction reads its own peer conn, so the idle deadline
	// anchors on src itself. This also moves SOCKS5 onto the pooled relay
	// buffers the other tunnel paths use.
	shared := newTunnelActivityStamp()
	done := make(chan struct{}, 2)
	relay := func(dst, src net.Conn, count *int64) {
		defer func() {
			if v := recover(); v != nil {
				recordCrash("socks5-relay", "", v)
				_ = dst.Close()
				_ = src.Close()
			}
			done <- struct{}{} // sole sender
		}()
		*count += idleCopyCounted(dst, src, src, shared) // += keeps the early-byte prefix in toDest
	}
	if len(early) > 0 {
		n, err := dest.Write(early)
		toDest += int64(n)
		if err != nil {
			recordTunnelCloseGated(match, who, "SOCKS5", host, toDest, toClient, start, "")
			return
		}
	}
	go relay(dest, client, &toDest)
	go relay(client, dest, &toClient)
	<-done
	// Unblock the peer goroutine by closing write halves so io.Copy returns.
	if tc, ok := dest.(interface{ CloseWrite() error }); ok {
		tc.CloseWrite() //nolint:errcheck
	}
	if tc, ok := client.(interface{ CloseWrite() error }); ok {
		tc.CloseWrite() //nolint:errcheck
	}
	<-done

	recordTunnelCloseGated(match, who, "SOCKS5", host, toDest, toClient, start, "")
}

// socks5Reply sends a minimal SOCKS5 reply (IPv4 bind address 0.0.0.0:0).
func socks5Reply(conn net.Conn, rep byte) {
	conn.Write([]byte{0x05, rep, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) //nolint:errcheck
}

// socks5BareHost returns host without the brackets parseSOCKS5Request puts
// around an ATYP 0x04 (IPv6) address: the form HTTP CONNECT hands the same
// gates after net.SplitHostPort. A blocklist entry "2001:db8::1" did not match
// "[2001:db8::1]", and net.JoinHostPort bracketed the address a second time, so
// the dial target was "[[2001:db8::1]]:443" and no IPv6 CONNECT could succeed
// (it failed closed at the SSRF guard's resolution, masking the blocklist miss).
// Names and IPv4 literals are returned unchanged.
func socks5BareHost(host string) string {
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}
