package main

// ha_promise.go — ADR-0064 part C, rule 2: the standby promise. The wire
// format and the revalidating LEADER's side.
//
// A restarting legacy leader resumes on rule 2 only on a PROMISE from its
// recorded standby: "I will not promote for D from my grant". The standby runs
// no Control Plane listener, so the exchange rides on its own HASync poll:
//
//  1. the standby polls; the revalidating leader answers the starting status
//     (CULVERT_NODE_STARTING stays the prefix: an older standby reads
//     "starting") with a promise request appended;
//  2. the standby verifies it, persists the promise, and its next poll carries
//     the grant (or promise_refused with a reason);
//  3. the leader verifies the grant against the request it issued at S (its
//     own monotonic clock, read before the answer carrying the request was
//     returned) and resumes with the commit deadline S + D − M.
//
// No timestamp crosses the wire: the standby measures D on its clock from its
// grant, which is after S; the leader measures its bound on its clock from S.
// The standby's side is ha_promise_standby.go.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	// haPromiseDuration (D) is how long a standby promises not to promote,
	// from its grant: one poll round trip carrying the grant, the resume's
	// own steps and a margin, while a leader that dies right after getting a
	// promise holds the standby off for at most a minute.
	haPromiseDuration = 60 * time.Second
	// haPromiseMargin (M) covers clock-rate drift between the nodes
	// (microseconds over D), the check-to-exposure latency and one sync
	// interval of slack. The leader commits only before S + D − M.
	haPromiseMargin = 15 * time.Second
	// haPromiseCap bounds the promised time of one episode for a standby with
	// automatic failover: the bound a leader stuck in start-up already has.
	haPromiseCap = haStartingGrace

	cpPromiseRequestMarker = "CULVERT_PROMISE_REQUEST"
	haPromiseRequestLabel  = "culvert-promise-request"
	haPromiseGrantLabel    = "culvert-promise-grant"
)

// haPromiseMAC is HMAC-SHA256 keyed with the HA token's UTF-8 bytes over
// label || 0x00 || nonce (16 bytes) || term (uint64 BE) || dur_ms (uint64 BE).
func haPromiseMAC(token, label string, nonce []byte, term, durMS uint64) []byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write(nonce)
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], term)
	binary.BigEndian.PutUint64(b[8:], durMS)
	m.Write(b[:])
	return m.Sum(nil)
}

// haTokenFingerprint scopes a persisted record to an HA token without storing
// the token.
func haTokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// haPromiseRequest is a request as it travels in the starting answer.
type haPromiseRequest struct {
	Nonce []byte
	Term  uint64
	DurMS uint64
	MAC   []byte
}

func (r haPromiseRequest) marker() string {
	return fmt.Sprintf("%s nonce=%s term=%d dur_ms=%d mac=%s", cpPromiseRequestMarker,
		hex.EncodeToString(r.Nonce), r.Term, r.DurMS, hex.EncodeToString(r.MAC))
}

// parsePromiseRequest extracts a request from a starting answer; ok is false
// when the answer carries none (or a malformed one).
func parsePromiseRequest(err error) (r haPromiseRequest, ok bool) {
	if !isCPStartingStatus(err) {
		return r, false
	}
	msg := status.Convert(err).Message()
	i := strings.Index(msg, cpPromiseRequestMarker+" ")
	if i < 0 {
		return r, false
	}
	fields := map[string]string{}
	for _, f := range strings.Fields(msg[i+len(cpPromiseRequestMarker)+1:]) {
		if k, v, found := strings.Cut(f, "="); found {
			fields[k] = v
		}
	}
	var e1, e2, e3, e4 error
	r.Nonce, e1 = hex.DecodeString(fields["nonce"])
	r.Term, e2 = strconv.ParseUint(fields["term"], 10, 64)
	r.DurMS, e3 = strconv.ParseUint(fields["dur_ms"], 10, 64)
	r.MAC, e4 = hex.DecodeString(fields["mac"])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || len(r.Nonce) != 16 || len(r.MAC) != sha256.Size {
		return haPromiseRequest{}, false
	}
	return r, true
}

// haPromiseGrant is the grant in the standby's poll (JSON field "promise").
type haPromiseGrant struct {
	Nonce string `json:"nonce"`
	Term  uint64 `json:"term"`
	DurMS uint64 `json:"dur_ms"`
	MAC   string `json:"mac"`
}

// ── the leader's side ──────────────────────────────────────────────────────

// legacyPromise is the revalidating leader's promise state. Guarded by
// legacyAuthority.mu.
type legacyPromise struct {
	nonce    []byte    // the outstanding request
	issuedAt time.Time // S: haDecisionNow (monotonic) before the answer carrying it was returned
	// granted: a valid grant for the outstanding request arrived from the
	// recorded standby; deadline = issuedAt + D − M.
	granted  bool
	deadline time.Time
	refused  string // the standby's last stated refusal, for the HA status
}

// haProbeCancel cancels a probe that is running when a grant arrives (M1);
// haProbeParent is that probe's parent context (probes are serialized by
// resumeAttemptMu).
var (
	haProbeCancel atomic.Pointer[context.CancelFunc]
	haProbeParent atomic.Pointer[context.Context]
)

// promiseRequestAnswerLocked returns the starting answer carrying the
// outstanding request, issuing a fresh one when there is none or the old one
// can no longer be used. Caller holds legacyAuthority.mu.
func promiseRequestAnswerLocked(cfg *haConfig) error {
	p := &legacyAuthority.promise
	now := haDecisionNow()
	if p.nonce == nil || !now.Before(p.issuedAt.Add(haPromiseDuration-haPromiseMargin)) {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return cpStartingStatus("HASync") // no request this time (fail closed)
		}
		p.nonce, p.issuedAt, p.granted, p.deadline = nonce, now, false, time.Time{}
	}
	durMS := uint64(haPromiseDuration / time.Millisecond)
	r := haPromiseRequest{Nonce: p.nonce, Term: cfg.Term, DurMS: durMS,
		MAC: haPromiseMAC(cfg.Token, haPromiseRequestLabel, p.nonce, cfg.Term, durMS)}
	return status.Errorf(codes.Unavailable, "%s; %s", status.Convert(cpStartingStatus("HASync")).Message(), r.marker())
}

// acceptPromiseGrantLocked records a grant if it answers the outstanding
// request, carries a valid MAC and the requested duration, and comes from the
// recorded standby. Reports whether it was accepted. Caller holds
// legacyAuthority.mu.
func acceptPromiseGrantLocked(ctx context.Context, cfg *haConfig, g *haPromiseGrant, advertised string) bool {
	p := &legacyAuthority.promise
	if g == nil || p.nonce == nil || !fromRecordedStandby(ctx, cfg, advertised) {
		return false
	}
	nonce, err := hex.DecodeString(g.Nonce)
	mac, err2 := hex.DecodeString(g.MAC)
	durMS := uint64(haPromiseDuration / time.Millisecond)
	if err != nil || err2 != nil || !hmac.Equal(nonce, p.nonce) || g.Term != cfg.Term || g.DurMS < durMS ||
		!hmac.Equal(mac, haPromiseMAC(cfg.Token, haPromiseGrantLabel, nonce, g.Term, g.DurMS)) {
		return false
	}
	deadline := p.issuedAt.Add(haPromiseDuration - haPromiseMargin)
	if !haDecisionNow().Before(deadline) {
		return false // too late to be used: a fresh request follows
	}
	p.granted, p.deadline, p.refused = true, deadline, ""
	if c := haProbeCancel.Load(); c != nil {
		(*c)() // a running probe must not eat the bound (M1)
	}
	return true
}

// fromRecordedStandby reports whether a poll comes from the recorded standby:
// its advertised address, normalised against the observed peer as the leader
// records it, equals the persisted standby_addr, and when that address's host
// is an IP literal the observed peer has that IP.
func fromRecordedStandby(ctx context.Context, cfg *haConfig, advertised string) bool {
	if cfg.StandbyAddr == "" || normalizeAdvertisedAddr(ctx, advertised) != cfg.StandbyAddr {
		return false
	}
	host, _, err := net.SplitHostPort(cfg.StandbyAddr)
	if err != nil || net.ParseIP(host) == nil {
		return true
	}
	pr, ok := peer.FromContext(ctx)
	if !ok || pr.Addr == nil {
		return true // no transport peer (an in-process call): the address is what we have
	}
	peerHost, _, err := net.SplitHostPort(pr.Addr.String())
	return err == nil && net.ParseIP(peerHost).Equal(net.ParseIP(host))
}

// takeValidGrant returns the commit deadline of a usable grant, if any.
func takeValidGrant() (deadline time.Time, ok bool) {
	legacyAuthority.mu.Lock()
	defer legacyAuthority.mu.Unlock()
	p := legacyAuthority.promise
	if !p.granted || !haDecisionNow().Before(p.deadline) {
		return time.Time{}, false
	}
	return p.deadline, true
}

// promiseStatus describes the leader's promise state for the HA status.
func promiseStatus() string {
	legacyAuthority.mu.Lock()
	defer legacyAuthority.mu.Unlock()
	p := legacyAuthority.promise
	switch {
	case p.granted && haDecisionNow().Before(p.deadline):
		return "granted by the standby: committing"
	case p.refused != "":
		return "refused by the standby: " + p.refused
	case p.nonce != nil:
		return "requested from the standby (waiting for its next poll)"
	}
	return "no standby has polled yet"
}

// runPromiseProbe runs a probe that a grant arriving meanwhile cancels.
func runPromiseProbe(cfg *haConfig, addr string) haPeerProbe {
	ctx, cancel := context.WithCancel(context.Background())
	haProbeParent.Store(&ctx)
	haProbeCancel.Store(&cancel)
	defer func() { haProbeCancel.Store(nil); haProbeParent.Store(nil); cancel() }()
	return haProbePeerLeader(cfg, addr)
}
