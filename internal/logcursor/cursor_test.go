package logcursor

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func goldenQuery() url.Values {
	return url.Values{
		"from": {"1700000000"}, "to": {"1700003600"}, "filter": {"example.com"},
		"status": {"BLOCKED"}, "dec_profile_id": {"p1"}, "limit": {"50"}, "cursor": {"x"},
	}
}

// The golden values were produced by the root-package implementation this
// package replaced (origin/main 111768cf): a cursor issued before the move
// must still decode after it, and the reverse.
const (
	goldenFP      = "c6a6bfce84615d7f"
	goldenEmptyFP = "1dbb4febb451c46b"
	goldenCursor  = "eyJ2IjoxLCJ0cyI6MTcwMDAwMDAwMDEyMywic2VxIjo3LCJmcCI6ImM2YTZiZmNlODQ2MTVkN2YifQ"
)

func TestWireFormatMatchesPreMoveImplementation(t *testing.T) {
	if got := Fingerprint(goldenQuery()); got != goldenFP {
		t.Fatalf("fingerprint = %s, want %s", got, goldenFP)
	}
	if got := Fingerprint(url.Values{}); got != goldenEmptyFP {
		t.Fatalf("empty fingerprint = %s, want %s", got, goldenEmptyFP)
	}
	want := Cursor{V: 1, TS: 1700000000123, Seq: 7, FP: goldenFP}
	if got := Encode(want); got != goldenCursor {
		t.Fatalf("encode = %s, want %s", got, goldenCursor)
	}
	got, err := Decode(goldenCursor, goldenFP, 1700000000000, 1700003600000)
	if err != nil || got != want {
		t.Fatalf("decode = %+v, %v; want %+v", got, err, want)
	}
}

func TestFingerprintBindsEveryFilterAndIgnoresPaging(t *testing.T) {
	base := Fingerprint(goldenQuery())
	for _, p := range []string{
		"from", "to", "filter", "status", "level", "method", "identity",
		"dec_outcome", "dec_decision_source", "dec_fail_category", "dec_profile_id",
	} {
		q := goldenQuery()
		q.Set(p, q.Get(p)+"x")
		if Fingerprint(q) == base {
			t.Errorf("changing %q did not change the fingerprint", p)
		}
	}
	q := goldenQuery()
	q.Set("limit", "500")
	q.Set("cursor", "other")
	if Fingerprint(q) != base {
		t.Error("limit/cursor must not be part of the fingerprint")
	}
	// Length framing: a value cannot slide from one parameter into the next.
	a := Fingerprint(url.Values{"filter": {"ab"}, "status": {""}})
	b := Fingerprint(url.Values{"filter": {"a"}, "status": {"b"}})
	if a == b {
		t.Error("fingerprint is not framed per parameter")
	}
}

func TestDecodeRefusals(t *testing.T) {
	const from, to = 1700000000000, 1700003600000
	enc := Encode
	raw := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, tc := range map[string]struct {
		in   string
		want error
	}{
		"empty":           {"", ErrMalformed},
		"not base64":      {"!!!", ErrMalformed},
		"padded base64":   {goldenCursor + "==", ErrMalformed},
		"not JSON":        {raw("nope"), ErrMalformed},
		"over length":     {strings.Repeat("A", MaxLen+1), ErrMalformed},
		"version 0":       {enc(Cursor{V: 0, TS: from + 1, FP: goldenFP}), ErrMalformed},
		"version 2":       {enc(Cursor{V: 2, TS: from + 1, FP: goldenFP}), ErrMalformed},
		"zero ts":         {enc(Cursor{V: 1, TS: 0, FP: goldenFP}), ErrMalformed},
		"negative ts":     {enc(Cursor{V: 1, TS: -5, FP: goldenFP}), ErrMalformed},
		"seq overflow":    {raw(`{"v":1,"ts":1700000000123,"seq":4294967296,"fp":"` + goldenFP + `"}`), ErrMalformed},
		"other query":     {enc(Cursor{V: 1, TS: from + 1, FP: goldenEmptyFP}), ErrMismatch},
		"before window":   {enc(Cursor{V: 1, TS: from - 1, FP: goldenFP}), ErrMismatch},
		"after window":    {enc(Cursor{V: 1, TS: to + 1, FP: goldenFP}), ErrMismatch},
		"missing fp":      {raw(`{"v":1,"ts":1700000000123}`), ErrMismatch},
		"fp wrong length": {enc(Cursor{V: 1, TS: from + 1, FP: goldenFP[:8]}), ErrMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(tc.in, goldenFP, from, to); !errors.Is(err, tc.want) {
				t.Fatalf("Decode error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDecodeWindowBounds(t *testing.T) {
	const from, to = 1700000000000, 1700003600000
	for _, ts := range []int64{from, to} {
		if _, err := Decode(Encode(Cursor{V: 1, TS: ts, FP: goldenFP}), goldenFP, from, to); err != nil {
			t.Errorf("ts %d on the window edge refused: %v", ts, err)
		}
	}
	// A bound of 0 means "not set" and is not applied.
	if _, err := Decode(Encode(Cursor{V: 1, TS: 1, FP: goldenFP}), goldenFP, 0, 0); err != nil {
		t.Errorf("unbounded window refused: %v", err)
	}
	if len(Encode(Cursor{V: 1, TS: 1<<63 - 1, Seq: 1<<32 - 1, FP: goldenFP})) > MaxLen {
		t.Error("the largest cursor Encode can issue exceeds MaxLen")
	}
}

func TestRefusalTextIsTheHTTPBody(t *testing.T) {
	if ErrMalformed.Error() != "invalid cursor" || ErrMismatch.Error() != "cursor does not match query" {
		t.Fatalf("refusal text changed: %q / %q", ErrMalformed, ErrMismatch)
	}
}
