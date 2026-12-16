package ancestry

import (
	"bytes"
	"testing"
)

// FuzzDecode: the stored and replicated form is parsed from a file and, later,
// from an HA bundle. Decoding never panics, and what it accepts is a valid
// record that encodes to a form decoding to the same record.
func FuzzDecode(f *testing.F) {
	var r Record
	_ = r.Activate(lin(1))
	_ = r.Commit(lin(1), 5)
	seed, _ := Encode(r)
	f.Add(seed)
	f.Add([]byte(`{"format":1,"state":"resyncing","segments":[],"horizon":3}`))
	f.Add([]byte(`{"format":1,"state":"normal","segments":[{"lineage":"00","first":1,"last":1,"end":"open"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Decode(data)
		if err != nil {
			return
		}
		if err := got.Validate(); err != nil {
			t.Fatalf("decoded an invalid record: %v", err)
		}
		enc, err := Encode(got)
		if err != nil {
			t.Fatalf("a decoded record does not encode: %v", err)
		}
		again, err := Decode(enc)
		if err != nil {
			t.Fatalf("an encoded record does not decode: %v", err)
		}
		enc2, _ := Encode(again)
		if !bytes.Equal(enc, enc2) {
			t.Fatalf("round trip is not stable:\n%s\n%s", enc, enc2)
		}
	})
}
