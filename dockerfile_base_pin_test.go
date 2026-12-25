package main

// dockerfile_base_pin_test.go — compliance finding F-006.
//
// The runtime stage used `FROM alpine:3.25`, a tag. A tag can be repointed, so
// nothing recorded which Alpine a published image was built from, and the
// image carried no record of the packages in it: for the GPL-2.0 ones
// (BusyBox, apk-tools) that is the information a source request is answered
// with. Three things are pinned here:
//
//   - every base image the Dockerfile pulls is named by digest;
//   - scripts/apk-source-inventory.sh turns an Alpine package database into a
//     complete record, and refuses an incomplete one (the script is executed);
//   - the image build writes that record and the image check requires it.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var dockerfileDigestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// unpinnedDockerBases returns the image of every FROM line that pulls an image
// by something other than a digest. A FROM naming an earlier stage, or
// `scratch`, pulls nothing.
func unpinnedDockerBases(dockerfile string) []string {
	stages := map[string]bool{"scratch": true}
	var unpinned []string
	for _, line := range strings.Split(dockerfile, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.EqualFold(f[0], "FROM") {
			continue
		}
		f = f[1:]
		for len(f) > 0 && strings.HasPrefix(f[0], "--") {
			f = f[1:]
		}
		if len(f) == 0 {
			continue
		}
		image := f[0]
		if !stages[strings.ToLower(image)] && !dockerfileDigestRef.MatchString(image) {
			unpinned = append(unpinned, image)
		}
		if len(f) >= 3 && strings.EqualFold(f[1], "AS") {
			stages[strings.ToLower(f[2])] = true
		}
	}
	return unpinned
}

func TestDockerfile_EveryPulledBaseIsPinnedByDigest(t *testing.T) {
	src, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if got := unpinnedDockerBases(string(src)); len(got) != 0 {
		t.Errorf("Dockerfile pulls %q by tag; a tag can be repointed, so the image no longer records what it was built from. Pin by digest (name:tag@sha256:...)", got)
	}
}

// The rule must reject what it exists to reject, or the test above passes
// for as long as nobody adds a stage.
func TestDockerfile_BasePinRuleBites(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name, dockerfile string
		want             int
	}{
		{"tag and digest", "FROM alpine:3.25@" + digest + " AS runtime\n", 0},
		{"tag only", "FROM alpine:3.25 AS runtime\n", 1},
		{"no tag", "FROM alpine\n", 1},
		{"platform flag does not hide a tag", "FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder\n", 1},
		{"platform flag with digest", "FROM --platform=$BUILDPLATFORM golang:1.27-alpine@" + digest + " AS builder\n", 0},
		{"earlier stage is not a pull", "FROM alpine@" + digest + " AS base\nFROM base AS final\n", 0},
		{"a later stage name does not excuse an earlier pull", "FROM base\nFROM alpine@" + digest + " AS base\n", 1},
		{"scratch", "FROM scratch\n", 0},
		{"short digest", "FROM alpine@sha256:0123 AS runtime\n", 1},
		{"lower-case keyword", "from alpine:3 as runtime\n", 1},
	} {
		if got := unpinnedDockerBases(tc.dockerfile); len(got) != tc.want {
			t.Errorf("%s: unpinned = %q, want %d", tc.name, got, tc.want)
		}
	}
}

// Two packages as apk records them, in the order apk does not guarantee.
const apkDBFixture = `C:Q1aaa=
P:busybox
V:1.37.0-r31
A:x86_64
L:GPL-2.0-only
o:busybox
c:c3ef5d10e6ef6528852c51f0564963e2f8c1be19
F:bin
R:busybox

C:Q1bbb=
P:apk-tools
V:3.0.8-r0
L:GPL-2.0-only
o:apk-tools
c:4588b452722bd4800efdc6cce4f6e980e02a997f

C:Q1ccc=
P:libapk
V:3.0.8-r0
L:GPL-2.0-only
o:apk-tools
c:4588b452722bd4800efdc6cce4f6e980e02a997f
`

func runApkSourceInventory(t *testing.T, db string) (record string, out []byte, err error) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "installed")
	if wErr := os.WriteFile(dbPath, []byte(db), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	record = filepath.Join(dir, "ALPINE-PACKAGES.txt")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "scripts/apk-source-inventory.sh", dbPath, record) // #nosec G204 -- fixed script, arguments are this test's temp paths
	out, err = cmd.CombinedOutput()
	return record, out, err
}

func TestApkSourceInventory_RecordsVersionLicenceAndSourceCommit(t *testing.T) {
	record, out, err := runApkSourceInventory(t, apkDBFixture)
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	got, err := os.ReadFile(record) // #nosec G304 -- path under this test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		if !strings.HasPrefix(line, "#") {
			rows = append(rows, line)
		}
	}
	want := []string{
		"apk-tools\t3.0.8-r0\tGPL-2.0-only\tapk-tools\t4588b452722bd4800efdc6cce4f6e980e02a997f",
		"busybox\t1.37.0-r31\tGPL-2.0-only\tbusybox\tc3ef5d10e6ef6528852c51f0564963e2f8c1be19",
		"libapk\t3.0.8-r0\tGPL-2.0-only\tapk-tools\t4588b452722bd4800efdc6cce4f6e980e02a997f",
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("record rows:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(string(got), "not itself a written offer of source") {
		t.Error("the record must say it is not a source offer; it is a record, and reading it as an offer would overstate what ships")
	}
}

func TestApkSourceInventory_RefusesAnIncompleteRecord(t *testing.T) {
	for _, tc := range []struct{ name, drop string }{
		{"no source commit", "c:c3ef5d10e6ef6528852c51f0564963e2f8c1be19\n"},
		{"no licence", "L:GPL-2.0-only\n"},
		{"no version", "V:1.37.0-r31\n"},
	} {
		// The first occurrence of each is in the busybox entry.
		db := strings.Replace(apkDBFixture, tc.drop, "", 1)
		record, out, err := runApkSourceInventory(t, db)
		if err == nil {
			t.Errorf("%s: the script succeeded; an incomplete record would ship looking complete\n%s", tc.name, out)
			continue
		}
		if !strings.Contains(string(out), "busybox") {
			t.Errorf("%s: the error does not name the package: %s", tc.name, out)
		}
		if _, statErr := os.Stat(record); statErr == nil {
			t.Errorf("%s: a record was left behind by a failed run", tc.name)
		}
	}
}

func TestApkSourceInventory_RefusesAnEmptyDatabase(t *testing.T) {
	for _, db := range []string{"", "\n\n"} {
		if _, out, err := runApkSourceInventory(t, db); err == nil {
			t.Errorf("database %q: the script succeeded with no packages\n%s", db, out)
		}
	}
}

// The script is only worth something if the image build runs it on the
// runtime stage's own database and the image check refuses an image without
// the result.
func TestAlpineRecord_IsWrittenByTheBuildAndRequiredByTheImageCheck(t *testing.T) {
	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	runtime := string(dockerfile)
	if i := strings.Index(runtime, " AS runtime\n"); i >= 0 {
		runtime = runtime[i:]
	} else {
		t.Fatal("Dockerfile has no runtime stage")
	}
	upgrade := strings.Index(runtime, "apk upgrade")
	record := strings.Index(runtime, "apk-source-inventory.sh /lib/apk/db/installed /app/licenses/ALPINE-PACKAGES.txt")
	if record < 0 {
		t.Fatal("the runtime stage does not write /app/licenses/ALPINE-PACKAGES.txt from its own package database")
	}
	if upgrade < 0 || record < upgrade {
		t.Error("the record is written before `apk upgrade`: it would describe packages the image no longer carries")
	}
	if !strings.Contains(string(dockerfile), "/licenses/GPL-2.0-only.txt") {
		t.Error("the image does not carry the GPL-2.0 text for the GPL packages it conveys")
	}

	check, err := os.ReadFile(".github/scripts/image-compliance.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GPL-2.0-only.txt", "ALPINE-PACKAGES.txt", "apk-source-inventory.sh", "diff -u"} {
		if !strings.Contains(string(check), want) {
			t.Errorf("image-compliance.sh no longer mentions %q: the image check would accept an image without its package record", want)
		}
	}
}
