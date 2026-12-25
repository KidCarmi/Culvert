package main

// docker_compose_revocations_file_test.go — deployment-artifact contract:
// a shipped compose service that forwards CULVERT_SESSION_SECRET also
// persists the session revocation list.
//
// docs/operator/session-revocation.md §3 states the coupling: with a STABLE
// session signing key (CULVERT_SESSION_SECRET, required on every clustered
// node), a cookie outlives a restart, so the revocation list must survive it
// too — "if you set CULVERT_SESSION_SECRET (or session_secret), you must also
// set --revocations-file. One without the other is the configuration in which
// a revoked session comes back." Revocation persistence is opt-in
// (resolveSessionStartupConfig: no flag ⇒ in-memory only), so the shipped
// compose files have to opt in themselves.
//
// Before this test both shipped services that forward the key did not:
// docker-compose.yml's proxy and docker-compose.ha.yml's proxy (where the key
// is not optional — HA needs it fleet-wide). On those deployments an admin
// logout, or the deletion of an admin account, is undone by the next
// `docker compose restart`: the cookie still verifies under the unchanged key
// and the in-memory revocation that refused it is gone.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// composeServiceBlock returns the text of the named top-level service in a
// compose file (from its 2-space-indented header to the next one), with
// full-line YAML comments removed so a commented-out example never satisfies
// the contract.
func composeServiceBlock(t *testing.T, compose, service string) string {
	t.Helper()
	header := regexp.MustCompile(`(?m)^ {2}` + regexp.QuoteMeta(service) + `:\s*$`)
	loc := header.FindStringIndex(compose)
	if loc == nil {
		t.Fatalf("no top-level %q service", service)
	}
	rest := compose[loc[1]:]
	next := regexp.MustCompile(`(?m)^ {2}[a-zA-Z0-9_-]+:\s*$|^\S`)
	if end := next.FindStringIndex(rest); end != nil {
		rest = rest[:end[0]]
	}
	var kept []string
	for _, line := range strings.Split(rest, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func TestShippedComposeWithSessionSecretPersistsRevocations(t *testing.T) {
	forwardsSecret := regexp.MustCompile(`(?m)^\s*-\s*CULVERT_SESSION_SECRET=\$\{[A-Z_]+:-\}`)
	// Matches both the exec-form array (`"-revocations-file", "/data/x"`)
	// and the shell-string form (`-revocations-file /data/x`). The path must
	// be on the service's /data volume, or the list is lost with the
	// container filesystem on every recreate.
	revocationsOnVolume := regexp.MustCompile(`-?-revocations-file"?\s*,?\s*"?/data/[^"\s]+`)

	cases := []struct{ file, service string }{
		{"docker-compose.yml", "proxy"},
		{"docker-compose.ha.yml", "proxy"},
	}
	for _, c := range cases {
		t.Run(c.file+"/"+c.service, func(t *testing.T) {
			raw, err := os.ReadFile(c.file)
			if err != nil {
				t.Fatalf("read %s: %v", c.file, err)
			}
			block := composeServiceBlock(t, string(raw), c.service)
			if !forwardsSecret.MatchString(block) {
				t.Fatalf("%s %s no longer forwards CULVERT_SESSION_SECRET; re-derive this contract", c.file, c.service)
			}
			if !strings.Contains(block, "proxy-data:/data") {
				t.Fatalf("%s %s no longer mounts proxy-data at /data; re-derive this contract", c.file, c.service)
			}
			if !revocationsOnVolume.MatchString(block) {
				t.Fatalf("%s %s forwards CULVERT_SESSION_SECRET (a stable session signing key) but its "+
					"command does not pass -revocations-file under /data: revocations stay in memory, so "+
					"a logout or an admin-account deletion is undone by the next restart while the cookie "+
					"still verifies under the unchanged key (docs/operator/session-revocation.md §3)",
					c.file, c.service)
			}
		})
	}
}
