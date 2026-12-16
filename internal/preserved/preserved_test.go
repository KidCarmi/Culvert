package preserved

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

func sample() Snapshot {
	b := []byte(`{"version":7,"lineage":"0a"}`)
	s := Snapshot{Lineage: [16]byte{0xa}, Version: 7, Digest: sha256.Sum256(b), Record: []byte(`{"v":1}`), Bytes: b}
	return s
}

func TestPreserved_RoundTripKeepsTheCommitsOwnTuple(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		s := sample()
		if tagged {
			s.Tag, s.Tagged = [TagSize]byte{1, 2, 3, 4, 5}, true
		}
		enc, err := Encode(s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(enc)
		if err != nil {
			t.Fatal(err)
		}
		if got.Lineage != s.Lineage || got.Version != s.Version || got.Digest != s.Digest || got.Tagged != tagged ||
			got.Tag != s.Tag || !bytes.Equal(got.Bytes, s.Bytes) || !bytes.Equal(got.Record, s.Record) {
			t.Fatalf("round trip changed the snapshot: %+v", got)
		}
	}
}

func TestPreserved_EncodeRefusesWhatDecodeWould(t *testing.T) {
	bad := sample()
	bad.Bytes = append([]byte{}, bad.Bytes...)
	bad.Bytes[0] = '['
	if _, err := Encode(bad); err == nil {
		t.Fatal("encoded bytes that do not match their digest")
	}
}

func TestPreserved_DecodeRejects(t *testing.T) {
	good, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, data := range map[string][]byte{
		"not json":         []byte("{"),
		"trailing data":    append(append([]byte{}, good...), []byte(` {}`)...),
		"unknown field":    mutate(func(m map[string]any) { m["extra"] = 1 }),
		"unknown version":  mutate(func(m map[string]any) { m["v"] = 2 }),
		"zero lineage":     mutate(func(m map[string]any) { m["lineage"] = strings.Repeat("0", 32) }),
		"short lineage":    mutate(func(m map[string]any) { m["lineage"] = "0a" }),
		"zero version":     mutate(func(m map[string]any) { m["version"] = 0 }),
		"negative version": mutate(func(m map[string]any) { m["version"] = -1 }),
		"short digest":     mutate(func(m map[string]any) { m["digest"] = "ab" }),
		"short tag":        mutate(func(m map[string]any) { m["tag"] = "ab" }),
		"no record":        mutate(func(m map[string]any) { delete(m, "record") }),
		"no bytes":         mutate(func(m map[string]any) { delete(m, "bytes") }),
		"relabelled bytes": mutate(func(m map[string]any) { m["bytes"] = []byte(`{"version":8,"lineage":"0a"}`) }),
		"other digest":     mutate(func(m map[string]any) { m["digest"] = strings.Repeat("ab", 32) }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(data); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
