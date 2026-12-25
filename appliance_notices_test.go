package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The OVA hands customers third-party software. A build measured at 4524311ba
// shipped 680 dpkg packages (three Docker packages without a copyright file),
// two Alpine-based image archives carrying no licence file at all, three
// ClamAV signature databases, and no notice of its own. The build now collects
// an inventory from the finished disk, installs it in the guest and publishes
// it beside the OVA; collect-notices_test.sh covers the parsers and the gap
// computation on constructed fixtures.
func TestApplianceNotices_CollectorFixtureSuite(t *testing.T) {
	for _, tool := range []string{"bash", "python3", "tar", "gzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	script := filepath.Join(pkgSourceDir(), "appliance", "build", "collect-notices_test.sh")
	out, err := exec.CommandContext(t.Context(), "bash", script).CombinedOutput() //nolint:gosec // G204: fixed interpreter, repository-owned test script
	if err != nil {
		t.Fatalf("collect-notices_test.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS:") {
		t.Fatalf("collect-notices_test.sh printed no PASS line:\n%s", out)
	}
}

// The notices are ADDED outputs. The OVA archive keeps its three members, the
// OVF keeps one file and one disk, a missing source offer never fails the
// build, and nothing in the build writes offer wording itself: that text is
// the distributor's commitment and only arrives through --source-offer.
func TestBuildOVA_NoticesAreAddedWithoutChangingTheOVA(t *testing.T) {
	raw, err := os.ReadFile(buildOVAScript)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	order := []string{
		`log "prepare-guest.sh completed in the guest at $PREP_DONE"`,
		`notices_collect "$DISK" "$NOTICES_DIR/notices" "$SOURCE_OFFER"`,
		`notices_pack "$NOTICES_DIR/notices" "$NOTICES_TAR"`,
		`notices_install "$DISK" "$NOTICES_TAR"`,
		`log "verifying guest contents"`,
		`qemu-img convert -p -f qcow2 -O vmdk`,
	}
	last := -1
	for _, step := range order {
		i := strings.Index(src, step)
		if i < 0 {
			t.Fatalf("build-ova.sh lost %q", step)
		}
		if i < last {
			t.Errorf("build-ova.sh runs %q out of order: notices are collected from the prepared disk and installed before the guest checks and the VMDK", step)
		}
		last = i
	}
	if !strings.Contains(src, `NOTICES_TAR="$OUT/third-party-notices.tar.gz"`) {
		t.Error("the notices archive must be written beside the OVA in --out")
	}
	for _, key := range []string{`"sha256": hashlib.sha256(open(sys.argv[3], "rb").read()).hexdigest()`, `"gap_count": s["gap_count"]`, `"source_offer_included"`, `"external_distribution"`} {
		if !strings.Contains(src, key) {
			t.Errorf("build-info.json no longer records %s for the notices", key)
		}
	}
	pack := regexp.MustCompile(`(?s)-cf "\$OVA" \\\n\s*"\$\(basename "\$OVF"\)" "\$\(basename "\$VMDK"\)" "\$\(basename "\$MF"\)" \)`)
	if len(pack.FindAllString(src, -1)) != 1 {
		t.Error("the OVA must be packed once, from exactly the descriptor, the disk and the manifest")
	}
	if regexp.MustCompile(`(?m)^[^#\n]*NOTICES[^\n]*\$OVADIR|^[^#\n]*\$OVADIR[^\n]*NOTICES`).MatchString(src) {
		t.Error("the notices must not be placed in the OVA directory")
	}
	if !regexp.MustCompile(`(?m)^SOURCE_OFFER=""$`).MatchString(src) {
		t.Error("--source-offer must be optional and default to none")
	}
	if !strings.Contains(src, `[[ -n "$SOURCE_OFFER" ]] || log "WARNING: no --source-offer given`) {
		t.Error("a build without a source offer must say so and continue, not die")
	}

	tmpl, err := os.ReadFile("appliance/build/culvert-appliance.ovf.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(tmpl), "<File "); n != 1 {
		t.Errorf("OVF template has %d file references, want 1", n)
	}
	if n := strings.Count(string(tmpl), "<Disk "); n != 1 {
		t.Errorf("OVF template has %d disks, want 1", n)
	}
	if !strings.Contains(string(tmpl), "/usr/share/doc/culvert-appliance/third-party/") {
		t.Error("the OVF annotation must point at the in-guest notices")
	}
}
