package main

// SEC-INSTALL-VOLLINK-1: scripts/install.sh runs as root on the HOST and reads
// and writes files inside the proxy-data named volume through its host
// mountpoint. That volume is written by the proxy container (USER proxy), so a
// compromised proxy process can plant a symlink there. An absolute link target
// resolves on the host when root follows it, which turns a container compromise
// into a host write (persist_bootstrap_decision: `sudo cp` onto
// bootstrap_decision.json) or a host read handed to the invoking user
// (stage_rollback_floor: `sudo cp` of release_catalog_state.json, then chown).
// These tests drive the REAL installer functions with sudo and the docker
// lookups stubbed.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// runVolumeScript runs fn extracted from scripts/install.sh with sudo as a
// pass-through, the volume mountpoint at mp, and `docker image inspect`
// printing curRef. It returns stdout, stderr and the exit status. With
// SWAP/SWAP_AT in extraEnv, a sudo chmod or chown first replaces SWAP_AT with
// a link to SWAP: the container winning the race between the installer's
// last check and a path-based mode change, made deterministic.
func runVolumeScript(t *testing.T, fn, installDir, mp, curRef string, extraEnv ...string) (stdout, stderr string, rc int) {
	t.Helper()
	script := "set -euo pipefail\n" +
		"warn() { echo \"[!] $*\"; }\ninfo() { echo \"[+] $*\"; }\n" +
		"sudo() { if [[ \"$1\" == docker ]]; then printf '%s\\n' \"$CUR_REF\"; return 0; fi\n" +
		"  if [[ -n \"${SWAP:-}\" && ( \"$1\" == chmod || \"$1\" == chown ) ]]; then ln -sfn \"$SWAP\" \"$SWAP_AT\"; fi\n" +
		"  \"$@\"; }\n" +
		"proxy_data_volume_mountpoint() { echo \"$MP\"; }\n" +
		"PINNED_TAG=culvert/proxy:pinned\n" +
		extractShellFunction(t, "scripts/install.sh", fn) + "\n" +
		"rc=0; " + fn + " || rc=$?; echo \"RC=$rc\" >&2\n"
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- fixed test script content, not external/user input
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "INSTALL_DIR=" + installDir, "MP=" + mp, "CUR_REF=" + curRef}, extraEnv...)
	var outB, errB strings.Builder
	cmd.Stdout, cmd.Stderr = &outB, &errB
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: the script itself failed: %v\nstdout:\n%s\nstderr:\n%s", fn, err, outB.String(), errB.String())
	}
	rc = -1
	for _, l := range strings.Split(errB.String(), "\n") {
		if v, ok := strings.CutPrefix(l, "RC="); ok {
			switch v {
			case "0":
				rc = 0
			case "1":
				rc = 1
			case "2":
				rc = 2
			}
		}
	}
	return outB.String(), errB.String(), rc
}

const testBootstrapRef = "ghcr.io/kidcarmi/culvert@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func writeBootstrapRecord(t *testing.T, dir string) string {
	t.Helper()
	body := `{"image_ref":"` + testBootstrapRef + `","channel":"stable"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".catalog-bootstrap.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return body
}

// Positive control: a regular destination receives the decision, world-readable.
func TestInstallScript_PersistBootstrapDecision_CopiesARegularRecord(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	body := writeBootstrapRecord(t, dir)
	runVolumeScript(t, "persist_bootstrap_decision", dir, mp, testBootstrapRef)
	got, err := os.ReadFile(filepath.Join(mp, "bootstrap_decision.json"))
	if err != nil || string(got) != body {
		t.Fatalf("the decision was not persisted: %q %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(mp, "bootstrap_decision.json")); fi.Mode().Perm() != 0o644 {
		t.Errorf("persisted decision mode %v, want 0644", fi.Mode().Perm())
	}
}

// A link the container planted at the destination must be replaced, never
// written or chmod-ed through onto the host.
func TestInstallScript_PersistBootstrapDecision_DoesNotWriteThroughAVolumeLink(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	body := writeBootstrapRecord(t, dir)
	host := filepath.Join(t.TempDir(), "sudoers")
	if err := os.WriteFile(host, []byte("root ALL=(ALL) ALL\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(mp, "bootstrap_decision.json")); err != nil {
		t.Fatal(err)
	}
	runVolumeScript(t, "persist_bootstrap_decision", dir, mp, testBootstrapRef)
	if got, _ := os.ReadFile(host); string(got) != "root ALL=(ALL) ALL\n" {
		t.Errorf("a link planted in the volume was written through onto the host: %q", got)
	}
	if fi, _ := os.Stat(host); fi.Mode().Perm() != 0o400 {
		t.Errorf("a link planted in the volume had its host target chmod-ed to %v", fi.Mode().Perm())
	}
	fi, err := os.Lstat(filepath.Join(mp, "bootstrap_decision.json"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the persisted decision is not a regular file: %v %v", fi, err)
	}
	if got, _ := os.ReadFile(filepath.Join(mp, "bootstrap_decision.json")); string(got) != body {
		t.Errorf("the persisted decision is %q, want the record", got)
	}
}

// A link at the HOST record must not copy what it names into the volume.
func TestInstallScript_PersistBootstrapDecision_RefusesAHostRecordLink(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(elsewhere, []byte(`{"image_ref":"`+testBootstrapRef+`","secret":"host-only"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, ".catalog-bootstrap.json")); err != nil {
		t.Fatal(err)
	}
	runVolumeScript(t, "persist_bootstrap_decision", dir, mp, testBootstrapRef)
	if _, err := os.Lstat(filepath.Join(mp, "bootstrap_decision.json")); err == nil {
		t.Error("the file a link at the host record names was copied into the volume")
	}
}

// Positive control: a regular floor is staged, and only the dir is printed.
func TestInstallScript_StageRollbackFloor_StagesARegularFloor(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(mp, "release_catalog_state.json"), []byte(`{"floor":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, rc := runVolumeScript(t, "stage_rollback_floor", dir, mp, "")
	if rc != 0 {
		t.Fatalf("a regular floor was not staged (rc=%d)\n%s%s", rc, stdout, stderr)
	}
	fdir := strings.TrimSpace(stdout)
	got, err := os.ReadFile(filepath.Join(fdir, "release_catalog_state.json"))
	if err != nil || string(got) != `{"floor":7}` {
		t.Errorf("staged floor %q %v (stdout must be the staging dir only: %q)", got, err, stdout)
	}
}

// A link the container planted at the floor must not copy the host file it
// names into a dir the invoking user owns, and must fail CLOSED (rc 2): a
// tampered floor is not "no floor", which would drop anti-rollback.
func TestInstallScript_StageRollbackFloor_RefusesAVolumeLinkAndFailsClosed(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		dir, mp := t.TempDir(), t.TempDir()
		secret := filepath.Join(t.TempDir(), "shadow")
		if !dangling {
			if err := os.WriteFile(secret, []byte("root:secret-hash:1:0:99999:7:::\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(secret, filepath.Join(mp, "release_catalog_state.json")); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, rc := runVolumeScript(t, "stage_rollback_floor", dir, mp, "")
		if rc != 2 {
			t.Errorf("dangling=%v: a link at the floor returned rc=%d, want 2 (fail closed)\nstdout:%s\nstderr:%s", dangling, rc, stdout, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Errorf("dangling=%v: stdout is the staging dir for the caller and must be empty on refusal, got %q", dangling, stdout)
		}
		if !strings.Contains(stderr, "symlink") {
			t.Errorf("dangling=%v: the refusal must be explained on stderr, got %q", dangling, stderr)
		}
		assertNoFloorCopied(t, dir, "secret-hash")
	}
}

// The caller turns a refused (tampered) floor into a failed catalog
// resolution, never into "no floor".
func TestInstallScript_TamperedRollbackFloorFailsTheResolution(t *testing.T) {
	s := readContractFile(t, "scripts/install.sh")
	i := strings.Index(s, `floordir="$(stage_rollback_floor)"`)
	if i < 0 {
		t.Fatal(`the caller must capture stage_rollback_floor's status: floordir="$(stage_rollback_floor)" || frc=$?`)
	}
	window := s[i:min(len(s), i+900)]
	if !strings.Contains(window, `"$frc" -eq 2`) || !strings.Contains(window, "return 1") {
		t.Errorf("rc 2 from stage_rollback_floor must fail the resolution (return 1); got:\n%s", window)
	}
}

// assertNoFloorCopied fails when any staged floor under dir (one level of
// .floor.* dirs) holds marker.
func assertNoFloorCopied(t *testing.T, dir, marker string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		staged, _ := os.ReadDir(filepath.Join(dir, e.Name()))
		for _, f := range staged {
			p := filepath.Join(dir, e.Name(), f.Name())
			if b, _ := os.ReadFile(p); strings.Contains(string(b), marker) { // #nosec G304 -- test temp dir
				t.Errorf("the host file a volume link names was copied to %s", p)
			}
		}
	}
}

// The container can swap the destination for a link between the installer's
// last check and a path-based chmod (an inotify racer wins it reliably). The
// mode must be set when the file is created, never by a later chmod/chown of
// the volume path.
func TestInstallScript_PersistBootstrapDecision_NoModeChangeThroughARacedLink(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	writeBootstrapRecord(t, dir)
	host := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(host, []byte("root:secret-hash\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(mp, "bootstrap_decision.json")
	runVolumeScript(t, "persist_bootstrap_decision", dir, mp, testBootstrapRef, "SWAP="+host, "SWAP_AT="+dst)
	if fi, _ := os.Stat(host); fi.Mode().Perm() != 0o400 {
		t.Errorf("a link raced in after the check had its host target chmod-ed to %v", fi.Mode().Perm())
	}
	if fi, err := os.Lstat(dst); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm() != 0o644 {
		t.Errorf("the persisted decision has mode %v, want 0644 set at creation", fi.Mode().Perm())
	}
}

// Without -T, cp treats a destination that is (or links to) a directory as a
// target directory and writes INTO it: a container-planted link to a host
// directory would have root create a file there.
func TestInstallScript_PersistBootstrapDecision_DoesNotWriteIntoALinkedDirectory(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	body := writeBootstrapRecord(t, dir)
	hostDir := t.TempDir()
	if err := os.Symlink(hostDir, filepath.Join(mp, "bootstrap_decision.json")); err != nil {
		t.Fatal(err)
	}
	runVolumeScript(t, "persist_bootstrap_decision", dir, mp, testBootstrapRef)
	if entries, _ := os.ReadDir(hostDir); len(entries) != 0 {
		t.Errorf("root wrote into the host directory a volume link names: %v", entries)
	}
	if got, err := os.ReadFile(filepath.Join(mp, "bootstrap_decision.json")); err != nil || string(got) != body {
		t.Errorf("the link was not replaced by the record: %q %v", got, err)
	}

	// A real directory at the destination is skipped, not written into.
	dir2, mp2 := t.TempDir(), t.TempDir()
	writeBootstrapRecord(t, dir2)
	if err := os.Mkdir(filepath.Join(mp2, "bootstrap_decision.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	runVolumeScript(t, "persist_bootstrap_decision", dir2, mp2, testBootstrapRef)
	if entries, _ := os.ReadDir(filepath.Join(mp2, "bootstrap_decision.json")); len(entries) != 0 {
		t.Errorf("root wrote into a directory planted at the destination: %v", entries)
	}
}

// A FIFO or directory at the floor is as tampered as a link: rc 2, without
// blocking on the FIFO.
func TestInstallScript_StageRollbackFloor_RefusesNonRegularFloors(t *testing.T) {
	for name, plant := range map[string]func(string) error{
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"directory": func(p string) error { return os.Mkdir(p, 0o750) }, // #nosec G703 -- test fixture path from t.TempDir()
	} {
		dir, mp := t.TempDir(), t.TempDir()
		if err := plant(filepath.Join(mp, "release_catalog_state.json")); err != nil {
			t.Fatal(err)
		}
		// A FIFO that blocked would hang here until the go test timeout.
		if _, _, rc := runVolumeScript(t, "stage_rollback_floor", dir, mp, ""); rc != 2 {
			t.Errorf("%s at the floor: rc=%d, want 2 (fail closed)", name, rc)
		}
	}
}

// The staging dir stage_rollback_floor creates in $INSTALL_DIR is removed by
// cleanup_bootstrap_verifier. stage_rollback_floor runs inside "$(...)", a
// subshell, so its own BOOTSTRAP_FLOOR_DIR assignment never reaches the
// caller: the caller must record the dir itself, or every catalog install
// leaves a .floor.* copy of the floor behind. This runs the caller's REAL
// floor block (cut from the script) and the real cleanup.
func TestInstallScript_RollbackFloorStagingDirIsCleanedUp(t *testing.T) {
	s := readContractFile(t, "scripts/install.sh")
	start := strings.Index(s, "  local floordir frc=0\n")
	if start < 0 {
		t.Fatal("the caller's floor block is not where this test expects it")
	}
	end := strings.Index(s[start:], "\n  fi\n")
	if end < 0 {
		t.Fatal("the caller's floor block has no closing fi")
	}
	block := s[start : start+end+len("\n  fi\n")]
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(mp, "release_catalog_state.json"), []byte(`{"floor":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "set -euo pipefail\n" +
		"warn() { echo \"[!] $*\" >&2; }\ninfo() { echo \"[+] $*\" >&2; }\n" +
		"sudo() { \"$@\"; }\nproxy_data_volume_mountpoint() { echo \"$MP\"; }\n" +
		"BOOTSTRAP_VERIFIER_DIR=\"\"; BOOTSTRAP_VERIFIER_BIN=\"\"; BOOTSTRAP_FLOOR_DIR=\"\"\n" +
		extractShellFunction(t, "scripts/install.sh", "stage_rollback_floor") + "\n" +
		extractShellFunction(t, "scripts/install.sh", "cleanup_bootstrap_verifier") + "\n" +
		"resolve() {\n  local -a cmd=(verifier)\n" + block + "  printf 'ARGS=%s\\n' \"${cmd[*]}\"\n}\n" +
		"resolve\ncleanup_bootstrap_verifier\n"
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- fixed test script content, not external/user input
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "INSTALL_DIR=" + dir, "MP=" + mp}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("floor block failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--data-dir "+dir+"/.floor.") {
		t.Fatalf("control: the staged floor was not passed to the verifier:\n%s", out)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".floor.") {
			t.Errorf("the floor staging dir %s was left in $INSTALL_DIR after cleanup", e.Name())
		}
	}
}
