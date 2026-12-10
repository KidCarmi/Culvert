package preserved

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAck_RoundTripsAndPinsItsForm(t *testing.T) {
	a := Ack{Lineage: [16]byte{0x0a, 15: 0x0b}, Version: 42}
	b, err := EncodeAck(a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"lineage":"0a00000000000000000000000000000b","version":42}`; string(b) != want {
		t.Fatalf("stored form %s, want %s", b, want)
	}
	got, err := DecodeAck(b)
	if err != nil || got != a {
		t.Fatalf("round trip %+v (%v), want %+v", got, err, a)
	}
	for name, bad := range map[string]Ack{"zero lineage": {Version: 1}, "zero version": {Lineage: a.Lineage}, "negative version": {Lineage: a.Lineage, Version: -1}} {
		if _, err := EncodeAck(bad); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
}

func TestAck_DecodeIsStrict(t *testing.T) {
	good, err := EncodeAck(Ack{Lineage: [16]byte{1}, Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(map[string]any)) []byte {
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
		"short lineage":    mutate(func(m map[string]any) { m["lineage"] = "01" }),
		"zero version":     mutate(func(m map[string]any) { m["version"] = 0 }),
		"negative version": mutate(func(m map[string]any) { m["version"] = -1 }),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeAck(data); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
