package threatfeed

import (
	"net/url"
	"testing"
)

// A listed URL must not stop matching because the request spells its path
// with an empty segment ("//") or a dot segment ("/./", "/../"). RFC 3986
// §5.2.4 makes the dot-segment spellings the same URL; mainstream origins
// (nginx with its default merge_slashes) answer the "//" spelling with the
// same resource. The spelling is chosen by whoever writes the link.

const listedPayload = "http://evil.example.com/downloads/payload.exe"

func spellingFeed() *Feed {
	tf := newEnabledFeed()
	tf.SeedForTest(map[string]string{listedPayload: "urlhaus"}, nil)
	return tf
}

// checkBoth asks both entry points, so the test fails if either diverges.
func checkBoth(t *testing.T, tf *Feed, raw string) bool {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	parsed, _ := tf.CheckRequestURL(u)
	str, _ := tf.CheckURL(raw)
	if parsed != str {
		t.Fatalf("%q: CheckRequestURL = %v, CheckURL = %v", raw, parsed, str)
	}
	return parsed
}

func TestCheckURL_ListedURLMatchesEquivalentPathSpellings(t *testing.T) {
	tf := spellingFeed()
	for _, raw := range []string{
		listedPayload, // control: the listed spelling itself
		"http://evil.example.com//downloads/payload.exe",
		"http://evil.example.com/downloads//payload.exe",
		"http://evil.example.com/downloads/./payload.exe",
		"http://evil.example.com/x/../downloads/payload.exe",
		"http://evil.example.com/downloads/payload.exe/.",
		"http://evil.example.com/DOWNLOADS//payload.exe?x=1",
		"http://evil.example.com/downloads/%2e/payload.exe", // net/url decodes it to "/./"
	} {
		if !checkBoth(t, tf, raw) {
			t.Errorf("%q passed the feed; it is %q spelled differently", raw, listedPayload)
		}
	}
}

// Negative control: resolving segments must not make different paths match.
func TestCheckURL_PathSpellingDoesNotWidenTheMatch(t *testing.T) {
	tf := spellingFeed()
	for _, raw := range []string{
		"http://evil.example.com/downloads/.payload.exe",
		"http://evil.example.com/downloads/payload.exe/more",
		"http://evil.example.com/downloads/../payload.exe",
		"http://evil.example.com//other//payload.exe",
		"http://evil.example.com/downloads/payload..exe",
		"http://clean.example.com//downloads//payload.exe",
	} {
		if checkBoth(t, tf, raw) {
			t.Errorf("%q matched the listed URL %q", raw, listedPayload)
		}
	}
}

// A feed row that is itself written with "//" keeps matching the request that
// spells it the same way: the verbatim key is still probed first.
func TestCheckURL_VerbatimRowWithEmptySegmentStillMatches(t *testing.T) {
	tf := newEnabledFeed()
	row, _ := NormaliseURL("http://evil.example.com/a//b.exe")
	tf.SeedForTest(map[string]string{row: "urlhaus"}, nil)
	if !checkBoth(t, tf, "http://evil.example.com/a//b.exe") {
		t.Error("a row listed with an empty segment stopped matching its own spelling")
	}
}
