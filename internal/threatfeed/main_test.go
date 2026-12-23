package threatfeed

import (
	"os"
	"testing"
)

// No test in this package may send a request to a supplier: their terms
// restrict use by a commercial developer. Tests use local servers
// (SetSourceURLsForTest, httptest); anything else is refused.
func TestMain(m *testing.M) {
	RefuseSupplierRequestsForTest()
	os.Exit(m.Run())
}

func TestSupplierRequestsAreRefusedInTests(t *testing.T) {
	for url, want := range map[string]bool{
		urlHausTextFeed: true, openPhishFeed: true,
		urlHausAuthExportPrefix + testKey + urlHausAuthExportSuffix: true,
		"http://127.0.0.1:8080/x":                                   false, "http://[::1]:9/x": false,
		"http://localhost.attacker.example/x": true, "://bad": true,
	} {
		if got := refusedInTest(url); got != want {
			t.Errorf("refusedInTest(%q) = %v, want %v", url, got, want)
		}
	}
	// A default feed, synced: both lists fail with the refusal, nothing is sent.
	tf := New()
	tf.Init("", 0)
	if tf.syncRound(t.Context()) {
		t.Fatal("a sync against the real suppliers reported success inside a test")
	}
	_, _, summary := tf.SyncStatus()
	if want := "requests to a supplier are refused in a test binary"; !contains(summary, want) {
		t.Fatalf("summary %q does not carry the refusal", summary)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
