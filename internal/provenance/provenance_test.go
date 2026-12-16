package provenance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func seqKey(start byte, created int64) Key {
	var k Key
	for i := range k.Material {
		k.Material[i] = start + byte(i)
	}
	k.ID, k.Created = IDOf(k.Material), created
	return k
}

func testLineage() [16]byte {
	var l [16]byte
	for i := range l {
		l[i] = 0xA0 + byte(i)
	}
	return l
}

// Cross-checked against an independent implementation (Python hmac/hashlib):
// key material 00..1f, lineage a0..af, version 1234567890123, digest of
// "committed bytes".
func TestTag_GoldenValue(t *testing.T) {
	k := seqKey(0, 1)
	d := Digest([]byte("committed bytes"))
	if got := hex.EncodeToString(d[:]); got != "bd9d61af8c2082b7b8073f3fe347543aefba3dbddb0d6de46638f85ae7040717" {
		t.Fatalf("digest = %s", got)
	}
	if got := hex.EncodeToString(k.ID[:]); got != "630dcd29" {
		t.Fatalf("key ID = %s", got)
	}
	tag, err := Tag(k, testLineage(), 1234567890123, d)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(tag[:]); got != "630dcd29f9a9274ebcb406a2ed1f89949c345ca217552182aa3dc2ba911731d4592cba29" {
		t.Fatalf("tag = %s", got)
	}
}

func TestTag_Refusals(t *testing.T) {
	k := seqKey(0, 1)
	d := Digest(nil)
	for _, v := range []int64{0, -1} {
		if _, err := Tag(k, testLineage(), v, d); err == nil {
			t.Errorf("version %d was tagged", v)
		}
	}
	bad := k
	bad.ID[0] ^= 1
	if _, err := Tag(bad, testLineage(), 1, d); err == nil {
		t.Error("a key whose ID does not match its material tagged")
	}
}

// A valid tag verifies only for exactly what it was made for.
func TestVerify(t *testing.T) {
	k := seqKey(0, 1)
	ring := Ring{Keys: []Key{k}}
	l, d := testLineage(), Digest([]byte("x"))
	tag, err := Tag(k, l, 77, d)
	if err != nil {
		t.Fatal(err)
	}
	if !ring.Verify(tag[:], l, 77, d) {
		t.Fatal("a genuine tag did not verify")
	}
	otherL := l
	otherL[0] ^= 1
	otherD := d
	otherD[31] ^= 1
	flipped := tag
	flipped[TagSize-1] ^= 1
	badID := tag
	badID[0] ^= 1
	cases := map[string]struct {
		tag []byte
		l   [16]byte
		v   int64
		d   [DigestSize]byte
	}{
		"other lineage":      {tag[:], otherL, 77, d},
		"other version":      {tag[:], l, 78, d},
		"other digest":       {tag[:], l, 77, otherD},
		"flipped MAC byte":   {flipped[:], l, 77, d},
		"unknown key ID":     {badID[:], l, 77, d},
		"truncated":          {tag[:TagSize-1], l, 77, d},
		"oversized":          {append(tag[:], 0), l, 77, d},
		"empty":              {nil, l, 77, d},
		"zero version":       {tag[:], l, 0, d},
		"negative version":   {tag[:], l, -77, d},
		"replayed elsewhere": {tag[:], l, 1 << 40, d},
	}
	for name, tc := range cases {
		if ring.Verify(tc.tag, tc.l, tc.v, tc.d) {
			t.Errorf("%s: verified", name)
		}
	}
	if (&Ring{}).Verify(tag[:], l, 77, d) {
		t.Error("an empty ring verified a tag")
	}
}

// Two keys with one ID (possible across nodes): every key with the ID is
// tried, in either order.
func TestVerify_TriesEveryKeyWithTheID(t *testing.T) {
	k := seqKey(0, 1)
	twin := seqKey(100, 2)
	twin.ID = k.ID // forced collision, as a peer's ring could hold
	l, d := testLineage(), Digest(nil)
	tag, _ := Tag(k, l, 5, d)
	for _, ring := range []Ring{{Keys: []Key{twin, k}}, {Keys: []Key{k, twin}}} {
		if !ring.Verify(tag[:], l, 5, d) {
			t.Fatal("the matching key was not tried")
		}
	}
}

type scripted struct{ chunks [][]byte }

func (s *scripted) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, errors.New("exhausted")
	}
	n := copy(p, s.chunks[0])
	s.chunks = s.chunks[1:]
	return n, nil
}

func TestNewKey(t *testing.T) {
	existing := seqKey(0, 1)
	ring := Ring{Keys: []Key{existing}}
	fresh := seqKey(50, 0)
	src := &scripted{chunks: [][]byte{existing.Material[:], fresh.Material[:]}}
	k, err := NewKey(src, &ring, 9)
	if err != nil {
		t.Fatal(err)
	}
	if k.Material != fresh.Material || k.ID != fresh.ID || k.Created != 9 {
		t.Fatalf("a colliding key was not regenerated: %+v", k)
	}

	if _, err := NewKey(&scripted{}, &ring, 9); err == nil {
		t.Error("a failing randomness source produced a key")
	}
	always := &scripted{}
	for range maxRegenerations {
		always.chunks = append(always.chunks, existing.Material[:])
	}
	if _, err := NewKey(always, &ring, 9); err == nil || !strings.Contains(err.Error(), "collisions") {
		t.Errorf("an always-colliding source: %v", err)
	}
}

func TestMerge_BoundedUnionWithPins(t *testing.T) {
	var a, b Ring
	for i := range 10 {
		a.Keys = append(a.Keys, seqKey(byte(i*3), int64(i)))
	}
	for i := 5; i < 20; i++ { // overlaps a on keys 5..9
		b.Keys = append(b.Keys, seqKey(byte(i*3), int64(i)))
	}
	pinned := a.Keys[1].ID
	got := Merge(a, b, func(id KeyID) bool { return id == pinned })
	if len(got.Keys) != MaxKeys {
		t.Fatalf("merged ring has %d keys, want %d", len(got.Keys), MaxKeys)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if got.Keys[0].ID != pinned {
		t.Fatalf("the pinned key was dropped: first is created %d", got.Keys[0].Created)
	}
	// 20 distinct keys, 4 to drop: the oldest unpinned (created 0, 2, 3, 4).
	for _, k := range got.Keys {
		if c := k.Created; c == 0 || c == 2 || c == 3 || c == 4 {
			t.Errorf("key created %d should have been dropped", c)
		}
	}
	if s, _ := got.Signing(); s.Created != 19 {
		t.Fatalf("signing key is created %d, want the newest", s.Created)
	}
	swapped := Merge(b, a, func(id KeyID) bool { return id == pinned })
	if ea, eb := mustEncode(t, got), mustEncode(t, swapped); !bytes.Equal(ea, eb) {
		t.Fatal("the union depends on argument order: peers would disagree on the ring")
	}
	if again := Merge(got, got, nil); len(again.Keys) != len(got.Keys) {
		t.Fatal("merging a ring with itself changed it")
	}

	// Everything else pinned: the bound yields, and the newest (signing)
	// key is never the one dropped.
	all := Merge(a, b, func(id KeyID) bool { return id != b.Keys[len(b.Keys)-1].ID })
	if len(all.Keys) != 20 {
		t.Fatalf("pinned keys were dropped: %d", len(all.Keys))
	}
	if _, ok := (&Ring{}).Signing(); ok {
		t.Fatal("an empty ring has a signing key")
	}
}

// One material seen with two creation times (a peer re-adding a key) keeps
// the earlier, in either argument order; a key whose ID does not match its
// material is dropped.
func TestMerge_DuplicateMaterialAndBadIDsAreOrderIndependent(t *testing.T) {
	early, late := seqKey(1, 5), seqKey(1, 9) // same material
	other := seqKey(40, 7)
	bad := seqKey(80, 8)
	bad.ID[0] ^= 1
	a, b := Ring{Keys: []Key{early, other}}, Ring{Keys: []Key{late, bad}}
	ab, ba := Merge(a, b, nil), Merge(b, a, nil)
	if ea, eb := mustEncode(t, ab), mustEncode(t, ba); !bytes.Equal(ea, eb) {
		t.Fatalf("merge depends on argument order:\n%s\n%s", ea, eb)
	}
	if len(ab.Keys) != 2 || ab.Keys[0].Created != 5 {
		t.Fatalf("merged = %+v, want the earlier copy and the other key only", ab.Keys)
	}
	if s, _ := ab.Signing(); s.Material != other.Material {
		t.Fatal("the signing key depends on a duplicate's creation time")
	}
}

func TestValidate_RefusesWhatDecodeWould(t *testing.T) {
	var r Ring
	for i := range MaxStoredKeys + 1 {
		r.Keys = append(r.Keys, seqKey(byte(i), int64(i)))
	}
	if _, err := Encode(r); err == nil {
		t.Fatal("a ring over MaxStoredKeys was encoded")
	}
	r.Keys = r.Keys[:MaxStoredKeys]
	if _, err := Decode(mustEncode(t, r)); err != nil {
		t.Fatalf("an encoded ring at the bound does not decode: %v", err)
	}
}

func mustEncode(t *testing.T, r Ring) []byte {
	t.Helper()
	b, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncodeDecode(t *testing.T) {
	r := Ring{Keys: []Key{seqKey(0, 1), seqKey(7, 2)}}
	data, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Encode(got)
	if !bytes.Equal(data, again) {
		t.Fatalf("round trip changed the ring")
	}
	wk := func(m, id string, c int64) map[string]any {
		return map[string]any{"material": m, "id": id, "created": c}
	}
	k0, k1 := r.Keys[0], r.Keys[1]
	m0, id0 := hex.EncodeToString(k0.Material[:]), hex.EncodeToString(k0.ID[:])
	m1, id1 := hex.EncodeToString(k1.Material[:]), hex.EncodeToString(k1.ID[:])
	enc := func(keys ...map[string]any) string {
		b, _ := json.Marshal(map[string]any{"format": 1, "keys": keys})
		return string(b)
	}
	many := make([]map[string]any, MaxStoredKeys+1) // distinct and ordered: only the bound refuses it
	for i := range many {
		k := seqKey(byte(i), int64(i))
		many[i] = wk(hex.EncodeToString(k.Material[:]), hex.EncodeToString(k.ID[:]), k.Created)
	}
	for name, data := range map[string]string{
		"not json":       "{",
		"unknown format": `{"format":2,"keys":[]}`,
		"short material": enc(wk("abcd", id0, 1)),
		"non-hex":        enc(wk(strings.Repeat("zz", 32), id0, 1)),
		"ID mismatch":    enc(wk(m0, id1, 1)),
		"duplicate":      enc(wk(m0, id0, 1), wk(m0, id0, 1)),
		"out of order":   enc(wk(m1, id1, 2), wk(m0, id0, 1)),
		"oversized":      enc(many...),
	} {
		if _, err := Decode([]byte(data)); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	bad := r
	bad.Keys = []Key{k1, k0}
	if _, err := Encode(bad); err == nil {
		t.Error("an out-of-order ring encoded")
	}
}
