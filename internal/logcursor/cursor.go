package logcursor

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
)

// MaxLen bounds cursor decoding (CWE-770).
const MaxLen = 256

// Cursor is the decoded form. Its JSON field names are the wire format.
type Cursor struct {
	V   int    `json:"v"`
	TS  int64  `json:"ts"`
	Seq uint32 `json:"seq"`
	FP  string `json:"fp"`
}

// Error is a refusal reason. Its text is the HTTP 400 body.
type Error string

func (e Error) Error() string { return string(e) }

// Refusals: ErrMalformed for a cursor that does not decode to a version-1
// position, ErrMismatch for one issued for another query or time window.
const (
	ErrMalformed Error = "invalid cursor"
	ErrMismatch  Error = "cursor does not match query"
)

// Fingerprint is a bounded fingerprint of the logical query a cursor belongs
// to: 16 hex chars of SHA-256 over the length-framed values of the time window
// and every filter parameter, in a fixed order. limit and cursor are excluded.
func Fingerprint(q url.Values) string {
	h := sha256.New()
	for _, p := range [...]string{
		"from", "to", "filter", "status", "level", "method", "identity",
		"dec_outcome", "dec_decision_source", "dec_fail_category", "dec_profile_id",
	} {
		v := q.Get(p)
		h.Write([]byte(strconv.Itoa(len(v))))
		h.Write([]byte{0})
		h.Write([]byte(v))
		h.Write([]byte{0xff})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Encode returns the opaque form of c.
func Encode(c Cursor) string {
	b, err := json.Marshal(c)
	if err != nil {
		return "" // unreachable for this struct; fail closed to "no cursor"
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Decode validates an opaque cursor against the current query: bounded decode,
// version check, fingerprint match, and ts inside the request's effective time
// window (a bound of 0 is not applied).
func Decode(raw, wantFP string, fromMs, toMsEffective int64) (Cursor, error) {
	var c Cursor
	if len(raw) > MaxLen {
		return c, ErrMalformed
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return c, ErrMalformed
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, ErrMalformed
	}
	if c.V != 1 || c.TS <= 0 {
		return c, ErrMalformed
	}
	if c.FP != wantFP {
		return c, ErrMismatch
	}
	if fromMs > 0 && c.TS < fromMs {
		return c, ErrMismatch
	}
	if toMsEffective > 0 && c.TS > toMsEffective {
		return c, ErrMismatch
	}
	return c, nil
}
