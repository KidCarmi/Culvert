package provenance

import (
	"bytes"
	"testing"
)

// FuzzDecode: the ring is read from disk and, sealed, from an HA bundle.
// Decoding never panics, and what it accepts round-trips stably.
func FuzzDecode(f *testing.F) {
	seed, _ := Encode(Ring{Keys: []Key{seqKey(0, 1)}})
	f.Add(seed)
	f.Add([]byte(`{"format":1,"keys":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err != nil {
			return
		}
		enc, err := Encode(r)
		if err != nil {
			t.Fatalf("a decoded ring does not encode: %v", err)
		}
		again, err := Decode(enc)
		if err != nil {
			t.Fatalf("an encoded ring does not decode: %v", err)
		}
		if enc2, _ := Encode(again); !bytes.Equal(enc, enc2) {
			t.Fatal("round trip is not stable")
		}
	})
}

// FuzzVerify: a reported tag is attacker-controlled. Verification never
// panics and never accepts a tag for a version it was not made for.
func FuzzVerify(f *testing.F) {
	k := seqKey(0, 1)
	ring := Ring{Keys: []Key{k}}
	l, d := testLineage(), Digest([]byte("x"))
	genuine, _ := Tag(k, l, 77, d)
	f.Add(genuine[:], int64(77))
	f.Add([]byte{}, int64(-1))
	f.Fuzz(func(t *testing.T, tag []byte, v int64) {
		ok := ring.Verify(tag, l, v, d)
		if ok && (v != 77 || !bytes.Equal(tag, genuine[:])) {
			t.Fatalf("verified a tag that was not issued: v=%d tag=%x", v, tag)
		}
	})
}
