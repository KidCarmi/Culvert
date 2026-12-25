package main

import (
	"slices"
	"testing"
)

// Rate-limit exemptions are restored on every start, whatever the saved
// limit. They used to be restored only with a positive limit: an exemption
// the admin added while rate limiting was off (a NAT gateway, a monitoring
// probe) was dropped at the next start, the next save wrote the empty list
// over it, and on a control plane that empty list was published and wiped
// every data plane's exemptions (CLU-010's recorded exception, narrowed by
// this change to the missing, unreadable or quarantined settings file).
func TestRateLimitExemptions_SurviveRestartWhileLimitOff(t *testing.T) {
	path := rc3Env(t)
	rc3Boot(t, "", path)

	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 0})
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitExemptAdd": "198.51.100.0/24"})
	if s := rc3ReadSettings(t, path); !slices.Contains(s.RateLimitExemptions, "198.51.100.0/24") || s.RateLimitRPM != 0 {
		t.Fatalf("precondition: want rpm 0 with the exemption on disk, got rpm=%d exemptions=%v", s.RateLimitRPM, s.RateLimitExemptions)
	}

	rc3Boot(t, "", path)
	if !rl.IsExempt("198.51.100.7") {
		t.Fatalf("exemption saved with rate limiting off was not restored at start: %v", rl.ListExemptions())
	}
	// The next unrelated save must not write the list away.
	rc3UnrelatedSave(t)
	if s := rc3ReadSettings(t, path); !slices.Contains(s.RateLimitExemptions, "198.51.100.0/24") {
		t.Fatalf("an unrelated save after the restart erased the exemption: %v", s.RateLimitExemptions)
	}

	// Turning the limiter on later keeps the exempted source unthrottled.
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 1})
	for range 5 {
		if !rl.Allow("198.51.100.7") {
			t.Fatal("exempted source throttled once rate limiting was turned on")
		}
	}
}

// Control: the restore with a positive limit is unchanged.
func TestRateLimitExemptions_PositiveLimitRestoreUnchanged(t *testing.T) {
	path := rc3Env(t)
	yaml := "security:\n  rate_limit_rpm: 50\n"
	rc3Boot(t, yaml, path)
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitRPM": 300})
	rc3Door(t, apiSecurity, "/api/security", map[string]any{"rateLimitExemptAdd": "198.51.100.0/24"})

	rc3Boot(t, yaml, path)
	if lim := rl.Limit(); lim != 300 {
		t.Fatalf("saved limit not restored: %d", lim)
	}
	if !rl.IsExempt("198.51.100.7") {
		t.Errorf("exemption not restored with a positive limit: %v", rl.ListExemptions())
	}
}
