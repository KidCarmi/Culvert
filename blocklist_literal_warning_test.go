package main

import (
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// TestBlocklistEntryMatchWarning_IPLiteralSpelling is a differential check
// against the real matcher: an address entry is flagged if and only if storing
// it does not block (or, as an exception, unblock) the address it names, and
// the spelling the warning suggests does.
func TestBlocklistEntryMatchWarning_IPLiteralSpelling(t *testing.T) {
	cases := []struct{ entry, address string }{
		{"192.0.2.7", "192.0.2.7"},
		{"2001:db8::1", "2001:db8::1"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"::ffff:c000:207", "192.0.2.7"},
		{"2001:db8:0:0::1", "2001:db8::1"},
		{"[2001:db8::1]", "2001:db8::1"},
	}
	for _, tc := range cases {
		listed := blocklist.New()
		listed.AddManualBulk([]string{tc.entry})
		inert := !listed.IsBlocked(tc.address)

		excepted := blocklist.New()
		excepted.AddManualBulk([]string{tc.address})
		excepted.AddException(tc.entry)
		if got := excepted.IsBlocked(tc.address); got != inert {
			t.Errorf("entry %q: exception inert = %t but list entry inert = %t", tc.entry, got, inert)
		}

		for name, warning := range map[string]string{
			"list":      blocklistEntryMatchWarning(tc.entry),
			"exception": blocklistExceptionWarning(normalizeHost(tc.entry)),
		} {
			if (warning != "") != inert {
				t.Errorf("%s entry %q: warning = %q; the matcher says inert = %t", name, tc.entry, warning, inert)
			}
			if inert && !strings.Contains(warning, "(enter "+tc.address+")") {
				t.Errorf("%s entry %q: warning %q does not name %s", name, tc.entry, warning, tc.address)
			}
		}
	}
}
