package upstream

import (
	"net/url"
	"testing"
)

// SameInlineSecret is how a caller outside this package (the SIGHUP reload
// audit, ADR-0066 RC6) tells that a reload rotated, added or removed an inline
// YAML password without ever holding the secret.
func TestSameInlineSecret(t *testing.T) {
	entry := func(pw string) ManagedEntry {
		u := &url.URL{Scheme: "http", User: url.User("user"), Host: "127.0.0.1:3128"}
		if pw != "" {
			u.User = url.UserPassword("user", pw)
		}
		out, err := YAMLEntries([]Entry{{URL: u.String()}})
		if err != nil {
			t.Fatalf("YAMLEntries: %v", err)
		}
		return out[0]
	}
	cases := []struct {
		name string
		a, b string
		same bool
	}{
		{"same password", "s3cret", "s3cret", true},
		{"neither has one", "", "", true},
		{"rotated", "s3cret", "r0tated", false},
		{"removed", "s3cret", "", false},
		{"added", "", "s3cret", false},
	}
	for _, c := range cases {
		a, b := entry(c.a), entry(c.b)
		if got := a.SameInlineSecret(&b); got != c.same {
			t.Errorf("%s: SameInlineSecret = %t, want %t", c.name, got, c.same)
		}
	}
}
