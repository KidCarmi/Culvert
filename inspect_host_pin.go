package main

import (
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/hostpin"
)

// ── Inner-host pinning on a TLS-inspected tunnel ─────────────────────────────
//
// A CONNECT request is authorized ONCE, against the authority the client named
// in the CONNECT line. handleTunnelInspect derives hostOnly from that authority
// and everything downstream is decided against it: policyStore.Evaluate ran on
// it, the decryption profile resolved on it, the forged leaf is issued FOR it
// when the client sends no SNI (internal/ca: exactly one SAN), the upstream TLS
// ServerName is it, and every log row, scan verdict and CDR decision this
// tunnel produces is attributed to it (runInspectExchange threads ex.host, never
// ex.req.Host, into inspectFileBlocked and scanInspectBody).
//
// The decrypted stream, however, carries its OWN destination on every inner
// request: the HTTP/1.1 Host header, or the HTTP/2 :authority pseudo-header. The
// inspection pipeline forwarded that value upstream VERBATIM — rq.Write writes
// req.Host on the H1 leg, and upstreamCC.RoundTrip sends req.Host/req.URL.Host
// as :authority on the H2 leg — while still deciding and recording against the
// CONNECT host. Nothing compared the two.
//
// That is a policy-enforcement gap, not merely a logging one. The upstream
// connection is pinned to the CONNECT target's IP, so this is not SSRF; but a
// shared front end — a CDN, a cloud load balancer, any multi-tenant vhost —
// routes by Host/:authority, so the request that comes back is the one the
// CLIENT named, not the one policy allowed:
//
//	CONNECT allowed.example.com:443      → evaluated, allowed, MITM established
//	  GET / Host: blocked.example.com    → forwarded; the shared front end
//	                                       serves blocked.example.com
//
// Policy is consulted once, on a host the client then declines to use, and the
// request log records allowed.example.com for a retrieval of
// blocked.example.com — so the bypass is also invisible to the operator
// reviewing traffic afterwards. Scanning and CDR verdicts are mis-keyed the same
// way.
//
// ── Why refusing a mismatch is safe ──────────────────────────────────────────
//
// It cannot break a conforming client. HTTP/1.1 requires Host to name the
// request target's authority, which over this connection is the tunnel
// destination. HTTP/2 permits a client to reuse a connection for another origin
// (RFC 9113 §9.1.1 coalescing) ONLY when the server's certificate is
// authoritative for that origin — and the forged leaf carries a SINGLE SAN
// (internal/ca: one dNSName, or one iPAddress for an address, minted per client
// SNI via the GetCertificate hook), so no second origin is ever covered. A mismatched
// authority on an inspected tunnel is therefore a misconfigured client or
// deliberate evasion, never legitimate coalescing.
//
// ── Scope: a NAMED CONNECT target only ───────────────────────────────────────
//
// The pin compares the inner host against the CONNECT authority, because that is
// the value POLICY evaluated — not against the client's SNI. Pinning to the SNI
// would be weaker in exactly the case that matters: a client may present
// SNI = Host = blocked.example.com while CONNECTing to allowed.example.com, so
// SNI and Host agree with each other and still name a destination policy never
// saw. The authorizing value is the only safe anchor.
//
// When the CONNECT authority is an IP LITERAL the pin does not fire, and that is
// deliberate rather than an oversight. A client that resolved the name itself
// legitimately CONNECTs to an address and names the origin in SNI and Host
// (curl --resolve, a client with its own resolver, and the shape this
// repository's own inspect harness models by passing target and serverName
// separately — see connectAndTLS). The proxy holds no name for such a
// destination, so there is nothing to compare: refusing would break supported
// traffic, and comparing an address against a name would refuse every one of
// those requests.
//
// What that leaves open is stated plainly, because it is NOT closed by this
// gate: a deployment whose rules authorize a destination by IP or CIDR gets no
// name-level enforcement on the inner request, exactly as before. Closing it
// properly means EVALUATING POLICY on the inner host rather than comparing it —
// re-running the rulebase, the decryption profile and the attribution per inner
// request — which is a policy-engine change, not a gate, and is the documented
// follow-up. This gate closes the case that is both exploitable today and
// decidable here: a tunnel authorized for a NAME, reused for a different name.
//
// 421 Misdirected Request is the standards-correct answer and is what the H2
// path's own TODO anticipated ("strict :authority pinning / 421 handling"), but
// blockResponder is deliberately frozen to one pre-commit shape (see
// inspect_block.go), which emits 403 on both protocols. A 403 is the honest
// answer here too: the destination the client actually asked for was never
// authorized by policy. Refusing costs the client nothing it is entitled to — it
// may open a CONNECT tunnel for the host it really wants, which then receives
// its OWN policy decision, which is precisely the property being restored.
//
// Fail-closed, per the repository's posture: a host that cannot be canonicalized
// on either side is refused rather than compared loosely, and an exchange with
// no recorded tunnel destination is refused rather than forwarded on a
// client-chosen host.

// proxyInnerHostMismatchBlocked counts inner requests refused because their
// Host/:authority did not name the CONNECT target the tunnel was authorized for.
// Exported on /metrics as culvert_proxy_inner_host_mismatch_blocked_total.
//
// It is the operator's signal for this class: a climbing counter means a client
// is reusing an authorized tunnel to reach a destination policy never saw.
var proxyInnerHostMismatchBlocked atomic.Int64

// innerHostPinnedToTunnel is the pipeline's binding to the predicate, which
// internal/hostpin owns (ADR-0052): whether an inner request's host names the
// destination the CONNECT tunnel was authorized for. Every refusal rule, and the
// reasoning for each, is documented and tested there. This file keeps what is
// the pipeline's: the counter, the log line and the block.
func innerHostPinnedToTunnel(innerHost, tunnelHost string) bool {
	return hostpin.Pinned(innerHost, tunnelHost)
}

// blockInnerHostMismatch charges the counters, logs the refusal and emits the
// block through the protocol-neutral responder — the same shape the sibling
// tunnel blocks use (dpiBlock, scanBlockConn, emitFileBlock), so an H2 stream
// block does not close the shared connection and the H1 loop still owns
// teardown.
//
// BOTH hosts are logged, because the pair is the finding: either one alone says
// nothing. Both are client-influenced, so both go through sanitizeLog and %q
// (CWE-117).
func blockInnerHostMismatch(br blockResponder, clientIP, tunnelHost, innerHost string) {
	proxyInnerHostMismatchBlocked.Add(1)
	atomic.AddInt64(&statBlocked, 1)
	logger.Printf("INNER_HOST_MISMATCH %s tunnel=%q inner=%q {action=block}",
		sanitizeLog(clientIP), sanitizeLog(tunnelHost), sanitizeLog(innerHost))
	const body = "Blocked: request host does not match the authorized tunnel destination\r\n"
	br.blockBeforeResponse("text/plain; charset=utf-8", body)
}

// resetInnerHostMismatchStateForTest clears the counter. A process global, so a
// test asserting on it must isolate it.
func resetInnerHostMismatchStateForTest() {
	proxyInnerHostMismatchBlocked.Store(0)
}
