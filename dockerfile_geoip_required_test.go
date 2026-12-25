package main

// dockerfile_geoip_required_test.go — compliance finding F-029.
//
// The image's default command points at /app/GeoLite2-Country.mmdb. The geoip
// build stage used to replace a failed download with an EMPTY file and carry
// on, for every build including the published one, so a release could ship
// with country rules that never match. The download now lives in
// scripts/fetch-geoip.sh: a failed download fails the build when
// GEOIP_REQUIRED=1 (which the release workflow passes) and is tolerated
// otherwise, and either way the image records what it carries.
//
// The script is run here against a fake wget, so both outcomes are executed,
// not just read.

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// runFetchGeoIP runs scripts/fetch-geoip.sh with a fake wget first on PATH.
// payload is what the fake writes to stdout; a nil payload makes it fail.
func runFetchGeoIP(t *testing.T, payload []byte, required string) (db, prov string, out []byte, err error) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if mkErr := os.Mkdir(bin, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	fake := "#!/bin/sh\nexit 4\n"
	if payload != nil {
		blob := filepath.Join(dir, "payload")
		if wErr := os.WriteFile(blob, payload, 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		fake = "#!/bin/sh\ncat '" + blob + "'\n"
	}
	if wErr := os.WriteFile(filepath.Join(bin, "wget"), []byte(fake), 0o755); wErr != nil { //nolint:gosec // test-only executable stub
		t.Fatal(wErr)
	}
	db, prov = filepath.Join(dir, "db.mmdb"), filepath.Join(dir, "GEOIP-DATABASE.txt")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "scripts/fetch-geoip.sh", db, prov) // #nosec G204 -- fixed script, arguments are this test's temp paths
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GEOIP_REQUIRED="+required, "GEOIP_MONTH=2026-12")
	out, err = cmd.CombinedOutput()
	return db, prov, out, err
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchGeoIP_SuccessRecordsTheEdition(t *testing.T) {
	want := []byte("fake-mmdb-content")
	for _, required := range []string{"0", "1"} {
		db, prov, out, err := runFetchGeoIP(t, gzipped(t, want), required)
		if err != nil {
			t.Fatalf("GEOIP_REQUIRED=%s: %v\n%s", required, err, out)
		}
		got, _ := os.ReadFile(db)
		if !bytes.Equal(got, want) {
			t.Fatalf("GEOIP_REQUIRED=%s: database = %q, want the decompressed download", required, got)
		}
		p, _ := os.ReadFile(prov)
		for _, s := range []string{"DB-IP", "CC BY 4.0", "edition: 2026-12", "bytes: 17", "sha256: "} {
			if !strings.Contains(string(p), s) {
				t.Errorf("GEOIP_REQUIRED=%s: provenance lacks %q:\n%s", required, s, p)
			}
		}
	}
}

func TestFetchGeoIP_FailedDownloadFailsARequiredBuild(t *testing.T) {
	// Both a refused download and a body that is not gzip must fail.
	for name, payload := range map[string][]byte{"refused": nil, "not gzip": []byte("<html>blocked</html>")} {
		db, prov, out, err := runFetchGeoIP(t, payload, "1")
		if err == nil {
			t.Fatalf("%s: the script succeeded with GEOIP_REQUIRED=1; a release image would ship an empty database\n%s", name, out)
		}
		if !strings.Contains(string(out), "GEOIP_REQUIRED=1") {
			t.Errorf("%s: the failure does not say why:\n%s", name, out)
		}
		for _, f := range []string{db, prov} {
			if _, statErr := os.Stat(f); statErr == nil {
				t.Errorf("%s: %s was left behind by a failed required build", name, filepath.Base(f))
			}
		}
	}
}

func TestFetchGeoIP_FailedDownloadIsToleratedAndRecordedOtherwise(t *testing.T) {
	for _, required := range []string{"0", ""} {
		db, prov, out, err := runFetchGeoIP(t, nil, required)
		if err != nil {
			t.Fatalf("GEOIP_REQUIRED=%q: a local build must still succeed: %v\n%s", required, err, out)
		}
		st, statErr := os.Stat(db)
		if statErr != nil || st.Size() != 0 {
			t.Fatalf("GEOIP_REQUIRED=%q: want an empty database file (the COPY needs one), got %v %v", required, st, statErr)
		}
		p, _ := os.ReadFile(prov)
		if !strings.Contains(string(p), "Bundled country database: NONE") {
			t.Errorf("GEOIP_REQUIRED=%q: the image would not say that it carries no database:\n%s", required, p)
		}
		if !strings.Contains(string(out), "WARN") {
			t.Errorf("GEOIP_REQUIRED=%q: no build warning:\n%s", required, out)
		}
	}
}

// The wiring: the Dockerfile must run the script with the build argument and
// ship the provenance file, and the workflow that publishes images must ask for
// the strict mode. A tolerant default keeps every other build as it was.
func TestGeoIPRequired_ReleaseBuildIsWiredStrict(t *testing.T) {
	df, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, re := range []string{
		`(?m)^ARG GEOIP_REQUIRED=0$`,
		`(?m)^COPY scripts/fetch-geoip\.sh /fetch-geoip\.sh$`,
		`GEOIP_REQUIRED="\$\{GEOIP_REQUIRED\}" sh /fetch-geoip\.sh /GeoLite2-Country\.mmdb /GEOIP-DATABASE\.txt`,
		`(?m)^COPY --from=geoip\s+--chown=proxy:proxy /GEOIP-DATABASE\.txt \./licenses/GEOIP-DATABASE\.txt$`,
	} {
		if !regexp.MustCompile(re).Match(df) {
			t.Errorf("Dockerfile does not match %s", re)
		}
	}
	if regexp.MustCompile(`touch /GeoLite2-Country\.mmdb`).Match(df) {
		t.Error("Dockerfile still creates the empty database inline, bypassing GEOIP_REQUIRED")
	}
	ci, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	push := regexp.MustCompile(`(?s)push: true.*?build-args: \|\n((?:\s+\S+=.*\n)+)`).FindSubmatch(ci)
	if len(push) < 2 || !strings.Contains(string(push[1]), "GEOIP_REQUIRED=1") {
		t.Error("the image-publishing step in ci.yml does not pass GEOIP_REQUIRED=1")
	}
	ignore, _ := os.ReadFile(".dockerignore")
	if regexp.MustCompile(`(?m)^scripts/?$`).Match(ignore) {
		t.Error(".dockerignore excludes scripts/, so the geoip stage cannot copy fetch-geoip.sh")
	}
}
