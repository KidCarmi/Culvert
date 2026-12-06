package authstate

import (
	"strings"
	"testing"
)

// TestBoundLoginRelay is relocated from the root auth_login_relay_bound_test.go
// with its cases and assertions unchanged.
func TestBoundLoginRelay(t *testing.T) {
	pad := func(n int) string { return strings.Repeat("a", n) }
	atLimit := "https://app.example/" + pad(MaxRelayBytes-len("https://app.example/"))
	tests := []struct {
		name  string
		relay string
		want  string
	}{
		{"empty", "", ""},
		{"ordinary absolute URL is untouched", "https://app.example/protected?x=1", "https://app.example/protected?x=1"},
		{"same-origin path is untouched", "/dashboard", "/dashboard"},
		{"exactly at the limit is untouched", atLimit, atLimit},
		{"one byte over degrades to the origin root", atLimit + "a", "https://app.example/"},
		{"oversized http path", "http://app.example:8080/" + pad(1<<20), "http://app.example:8080/"},
		{"oversized query with no path", "https://app.example?" + pad(1<<20), "https://app.example/"},
		{"oversized fragment with no path", "https://app.example#" + pad(1<<20), "https://app.example/"},
		{"oversized authority has no usable origin", "http://" + pad(1<<20) + "/x", ""},
		{"oversized with empty authority", "http:///" + pad(1<<20), ""},
		{"oversized same-origin path", "/" + pad(1<<20), ""},
		{"oversized non-http scheme", "javascript://app.example/" + pad(1<<20), ""},
		{"oversized opaque value", pad(1 << 20), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BoundRelay(tt.relay)
			if got != tt.want {
				t.Fatalf("BoundRelay(len=%d) = %q (len %d), want %q", len(tt.relay), clampForTest(got), len(got), tt.want)
			}
			if len(got) > MaxRelayBytes {
				t.Fatalf("retained %d bytes, above the %d-byte bound", len(got), MaxRelayBytes)
			}
		})
	}
}

func clampForTest(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
