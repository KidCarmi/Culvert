package main

// ha_promise_standby.go — ADR-0064 part C, rule 2: the STANDBY's side of the
// promise (the wire and the leader's side are in ha_promise.go).
//
// A standby grants a revalidating leader's request on its own poll: it
// persists ha_promise.json, and only then sets its in-memory expiry and sends
// the grant on its next poll. While a promise is valid it does not promote —
// promote() itself checks, under promiseMu, for every caller — and does not
// page for a manual failover. When a promise ends without a sync, the failure
// count restarts, so haStandbyMaxFail fresh failed rounds are needed. A
// standby that restarts honours a promise file for the full D from the load.
//
// Lock order: promiseMu is taken BEFORE HAState.mu and never under it.

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// haPromiseFile sits next to ha_config.json.
const haPromiseFile = "ha_promise.json"

// haPromiseNow is the standby's clock for promises. Test seam.
var haPromiseNow = time.Now

// errPromisePending: a promotion refused because this standby has promised a
// revalidating leader not to promote.
type errPromisePending struct{ remaining time.Duration }

func (e errPromisePending) Error() string {
	return fmt.Sprintf("promise_pending: this standby has promised its revalidating leader not to promote for another %s "+
		"(ADR-0064 part C). Wait for it to expire, or — only if that leader is known to be down — promote with "+
		"{\"break_promise\": true}", e.remaining.Round(time.Second))
}

// standbyPromise is the standby's promise state. Guarded by h.promiseMu.
type standbyPromise struct {
	active       bool
	nonce        []byte
	term         uint64
	expiry       time.Time // monotonic (haPromiseNow)
	episodeStart time.Time // first grant of the episode; zero: no episode
	grant        *haPromiseGrant
	refused      string // the last refusal, sent on the next poll
}

// standbyPromiseView is what the HA status shows (read without promiseMu).
type standbyPromiseView struct {
	expiry  time.Time
	refused string
}

// haPromiseRecord is ha_promise.json. No timestamp: a restart honours it for
// the full D from the load.
type haPromiseRecord struct {
	TokenSHA256 string `json:"token_sha256"`
	Term        uint64 `json:"term"`
	Nonce       string `json:"nonce"`
	DurMS       uint64 `json:"dur_ms"`
}

func haPromisePath() string { return filepath.Join(filepath.Dir(haConfigPath()), haPromiseFile) }

// haPromiseWrite persists a promise. Test seam (fault injection).
var haPromiseWrite = func(rec haPromiseRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return atomicWriteFile(haPromisePath(), data, 0o600)
}

func removePromiseFile() {
	if err := os.Remove(haPromisePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		logger.Printf("HA: the promise file could not be removed (%v); a restart honours it for one more promise duration", err)
	}
}

// publishPromiseViewLocked mirrors the promise for the HA status. Caller holds
// promiseMu.
func (h *HAState) publishPromiseViewLocked() {
	v := &standbyPromiseView{refused: h.promise.refused}
	if h.promise.active {
		v.expiry = h.promise.expiry
	}
	h.promiseView.Store(v)
}

// loadPromiseAtStandbyStart runs in startAsStandby BEFORE the promote context
// is set and before the standby loop or the promote API can act (M4): a
// promise file of this token means "promised for D from now"; an unreadable
// or corrupt one too (fail closed); one of another token is not this
// cluster's and is removed. It also starts the stint: no bundle applied yet.
func (h *HAState) loadPromiseAtStandbyStart(token string) {
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	h.promise = standbyPromise{}
	h.appliedTerm.Store(0)
	defer h.publishPromiseViewLocked()
	data, err := os.ReadFile(haPromisePath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var rec haPromiseRecord
	if err == nil && json.Unmarshal(data, &rec) == nil && rec.TokenSHA256 != "" && rec.TokenSHA256 != haTokenFingerprint(token) {
		removePromiseFile() // another cluster's
		return
	}
	now := haPromiseNow()
	h.promise.active, h.promise.expiry, h.promise.episodeStart = true, now.Add(haPromiseDuration), now
	logger.Printf("HA: a promise not to promote is on disk (%s) — honouring it for %s from now", haPromiseFile, haPromiseDuration)
}

// considerPromiseRequest handles a promise request carried by the leader's
// answer to this standby's poll. Under promiseMu, with every precondition —
// standby role, not promoted or promoting, not lease mode, scope, cap — it
// persists the promise and only then sets the expiry and queues the grant for
// the next poll; otherwise it queues the refusal reason.
func (h *HAState) considerPromiseRequest(answer error, token string) {
	r, ok := parsePromiseRequest(answer)
	if !ok {
		return
	}
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	defer h.publishPromiseViewLocked()
	if reason := h.promiseRefusalLocked(r, token); reason != "" {
		h.promise.refused = reason
		logger.Printf("HA: promise to the revalidating leader refused: %s", reason)
		return
	}
	now := haPromiseNow()
	dur, _ := promiseRequestDuration(r) // range-checked by promiseRefusalLocked
	if err := haPromiseWrite(haPromiseRecord{TokenSHA256: haTokenFingerprint(token), Term: r.Term,
		Nonce: hex.EncodeToString(r.Nonce), DurMS: r.DurMS}); err != nil {
		// A still-valid earlier grant keeps being sent; the reason goes with
		// it (promiseForPoll), so the leader sees why the renewal failed.
		h.promise.refused = "write failed: " + err.Error()
		logger.Printf("HA: promise to the revalidating leader refused: it could not be persisted (%v)", err)
		return
	}
	// Persisted: only now does the promise exist, and only now does the
	// episode (and its cap clock) start.
	if h.promise.episodeStart.IsZero() {
		h.promise.episodeStart = now
	}
	h.promise.active, h.promise.nonce, h.promise.term, h.promise.expiry = true, r.Nonce, r.Term, now.Add(dur)
	h.promise.refused = ""
	h.promise.grant = &haPromiseGrant{Nonce: hex.EncodeToString(r.Nonce), Term: r.Term, DurMS: r.DurMS,
		MAC: hex.EncodeToString(haPromiseMAC(token, haPromiseGrantLabel, r.Nonce, r.Term, r.DurMS))}
}

// promiseRefusalLocked returns why a request is refused, or "". Caller holds
// promiseMu.
func (h *HAState) promiseRefusalLocked(r haPromiseRequest, token string) string {
	switch {
	case !hmac.Equal(r.MAC, haPromiseMAC(token, haPromiseRequestLabel, r.Nonce, r.Term, r.DurMS)):
		return "request not authenticated with this cluster's HA token"
	case h.leaseConfigured():
		return "lease-mode standby: its promotion is arbitrated by the fencing lease, which a promise cannot bind"
	case h.Status().Role != "standby":
		return "not a standby"
	case h.promoted.Load():
		return "promoted or promoting"
	}
	dur, ok := promiseRequestDuration(r)
	if !ok {
		return "requested duration out of range"
	}
	if at := h.appliedTerm.Load(); at != 0 && at != r.Term {
		return fmt.Sprintf("term mismatch: the last bundle applied in this standby stint was term %d, the request is term %d", at, r.Term)
	}
	if h.autoFailoverEnabled() && !h.promise.episodeStart.IsZero() &&
		haPromiseNow().Add(dur).Sub(h.promise.episodeStart) > haPromiseCap {
		return fmt.Sprintf("cap reached: %s of promised time in this episode (automatic failover is on)", haPromiseCap)
	}
	return ""
}

// promiseRequestDuration is a request's duration, if it is in (0, cap].
func promiseRequestDuration(r haPromiseRequest) (time.Duration, bool) {
	if r.DurMS == 0 || r.DurMS > uint64(haPromiseCap/time.Millisecond) {
		return 0, false
	}
	return time.Duration(r.DurMS) * time.Millisecond, true //nolint:gosec // G115: bounded above by haPromiseCap just checked
}

// promiseForPoll returns what this standby's next poll carries.
func (h *HAState) promiseForPoll() (grant *haPromiseGrant, refused string) {
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	if h.promise.active && haPromiseNow().Before(h.promise.expiry) {
		grant = h.promise.grant
	}
	return grant, h.promise.refused
}

// promiseRestrains reports whether a promise keeps this standby from
// promoting this round. A promise that has just ended (expired without a
// sync) restarts the failure count, so haStandbyMaxFail fresh failed rounds
// are needed (H1); the grace clock (startingSince) is not touched.
func (h *HAState) promiseRestrains(s *standbyLoopState) bool {
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	if !h.promise.active {
		return false
	}
	if remaining := h.promise.expiry.Sub(haPromiseNow()); remaining > 0 {
		logger.Printf("HA: the leader is unreachable, but this standby has promised its revalidating leader not to "+
			"promote for another %s — not promoting, not paging", remaining.Round(time.Second))
		return true
	}
	h.promise.active, h.promise.grant = false, nil
	removePromiseFile()
	h.publishPromiseViewLocked()
	s.setFail(0)
	logger.Printf("HA: the promise to the revalidating leader expired without a sync — the failure count restarts")
	return true
}

// promiseBlocksPromotion is promote()'s check, right after its once-guard:
// while a promise is valid it blocks, unless breakPromise. A broken or
// finished promise ends the episode.
func (h *HAState) promiseBlocksPromotion(breakPromise bool) (broken time.Duration, err error) {
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	defer h.publishPromiseViewLocked()
	if h.promise.active {
		if remaining := h.promise.expiry.Sub(haPromiseNow()); remaining > 0 {
			if !breakPromise {
				return 0, errPromisePending{remaining: remaining}
			}
			broken = remaining // an ACTUAL break: reported whatever the promotion then does
			logger.Printf("HA: PROMISE BROKEN — promoting although this standby promised its revalidating leader not to "+
				"promote for another %s (operator override)", remaining.Round(time.Second))
		}
	}
	h.promise = standbyPromise{}
	removePromiseFile()
	return broken, nil
}

// endPromiseEpisode ends the episode on an applied sync: the leader resumed.
func (h *HAState) endPromiseEpisode() {
	h.promiseMu.Lock()
	defer h.promiseMu.Unlock()
	if !h.promise.active && h.promise.episodeStart.IsZero() && h.promise.refused == "" {
		return
	}
	h.promise = standbyPromise{}
	removePromiseFile()
	h.publishPromiseViewLocked()
}

// promiseRemaining is the time left on this standby's promise (0: none).
func (h *HAState) promiseRemaining() time.Duration {
	v := h.promiseView.Load()
	if v == nil || v.expiry.IsZero() {
		return 0
	}
	if d := v.expiry.Sub(haPromiseNow()); d > 0 {
		return d
	}
	return 0
}
