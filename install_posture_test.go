package main

// ADR-0066 RC6 (installer half): an installer trust override leaves a trace.
//
// Before this, CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE (root-runs an unverified
// image's agent installer and binary), CULVERT_BOOTSTRAP_SKIP_VERIFY (runs the
// catalog verifier unverified), CULVERT_INSTALL_ALLOW_TAG_DISCOVERY and the
// other trust overrides of scripts/install.sh printed a terminal warning and
// were gone: no file, no API field, no diagnostics row. These tests drive the
// REAL installer functions under bash (extractShellFunction) and the REAL
// operator diagnostics builder.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// runRecordInstallPosture runs the real install_trust_overrides_in_effect and
// record_install_posture with env set and INSTALL_DIR=dir.
func runRecordInstallPosture(t *testing.T, dir string, env map[string]string) string {
	t.Helper()
	script := "set -euo pipefail\nwarn() { echo \"WARN: $*\"; }\ninfo() { echo \"INFO: $*\"; }\n" +
		extractShellFunction(t, "scripts/install.sh", "install_trust_overrides_in_effect") + "\n" +
		extractShellFunction(t, "scripts/install.sh", "record_install_posture") + "\n" +
		"record_install_posture\n"
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- fixed test script content, not external/user input
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "INSTALL_DIR=" + dir}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("record_install_posture failed: %v\n%s", err, out)
	}
	return string(out)
}

type installPostureLine struct {
	Schema         int      `json:"schema"`
	At             string   `json:"at"`
	Installer      string   `json:"installer"`
	TrustOverrides []string `json:"trust_overrides"`
}

func readInstallPostureLines(t *testing.T, path string) []installPostureLine {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the install posture record: %v", err)
	}
	var out []installPostureLine
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var p installPostureLine
		if err := json.Unmarshal([]byte(l), &p); err != nil {
			t.Fatalf("record line %q is not JSON: %v", l, err)
		}
		out = append(out, p)
	}
	return out
}

// Every run appends one line naming the trust overrides the installer would
// honour; never their values. A clean run records an empty list, so the
// record also proves a run used none.
func TestInstallScript_RecordsTrustOverridesInEffect(t *testing.T) {
	dir := t.TempDir()
	out := runRecordInstallPosture(t, dir, map[string]string{
		"CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE": "1",
		"CULVERT_BOOTSTRAP_SKIP_VERIFY":        "1",
		"CULVERT_PROXY_SEED_REF":               "registry.example/attacker/culvert:evil",
		"CULVERT_INSTALL_ALLOW_TAG_DISCOVERY":  "0", // not honoured (the installer requires "1")
	})
	if !strings.Contains(out, "WARN:") || !strings.Contains(out, "CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE") {
		t.Errorf("a run with trust overrides must say at the terminal that they are recorded; got:\n%s", out)
	}
	runRecordInstallPosture(t, dir, nil)

	rec := filepath.Join(dir, ".install-posture.jsonl")
	lines := readInstallPostureLines(t, rec)
	if len(lines) != 2 {
		t.Fatalf("two runs wrote %d record lines", len(lines))
	}
	want := []string{"CULVERT_BOOTSTRAP_SKIP_VERIFY", "CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE", "CULVERT_PROXY_SEED_REF"}
	if got := strings.Join(lines[0].TrustOverrides, ","); got != strings.Join(want, ",") {
		t.Errorf("the first run recorded %q, want %q", got, strings.Join(want, ","))
	}
	if len(lines[1].TrustOverrides) != 0 || lines[1].TrustOverrides == nil {
		t.Errorf("a clean run must record an empty list (proof of none), got %#v", lines[1].TrustOverrides)
	}
	for _, l := range lines {
		if l.Schema != 1 || l.Installer != "scripts/install.sh" || !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(l.At) {
			t.Errorf("record line %+v lacks schema 1, the installer name or a UTC timestamp", l)
		}
	}
	raw, _ := os.ReadFile(rec)
	if strings.Contains(string(raw), "attacker") {
		t.Errorf("the record carries an override's VALUE; it must carry names only:\n%s", raw)
	}
}

// The host record is bounded by clean runs only: a long-lived host keeps its
// most recent clean runs, and clean re-runs can never trim away the run that
// used an override (a re-run does not undo the override).
func TestInstallScript_InstallPostureRecordIsBounded(t *testing.T) {
	dir := t.TempDir()
	rec := filepath.Join(dir, ".install-posture.jsonl")
	var b strings.Builder
	b.WriteString(`{"schema":1,"at":"2025-01-01T00:00:00Z","installer":"scripts/install.sh","trust_overrides":["CULVERT_PROXY_SEED_REF"]}` + "\n")
	for range 60 {
		b.WriteString(`{"schema":1,"at":"2026-01-01T00:00:00Z","installer":"scripts/install.sh","trust_overrides":[]}` + "\n")
	}
	if err := os.WriteFile(rec, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	runRecordInstallPosture(t, dir, nil)
	runRecordInstallPosture(t, dir, map[string]string{"CULVERT_MAINT_FORCE_BUILD": "1"})
	lines := readInstallPostureLines(t, rec)
	if len(lines) != installPostureMaxCleanRuns+2 {
		t.Fatalf("the record holds %d runs, want %d clean plus the 2 that used an override", len(lines), installPostureMaxCleanRuns)
	}
	if first := lines[0]; len(first.TrustOverrides) != 1 || first.TrustOverrides[0] != "CULVERT_PROXY_SEED_REF" {
		t.Errorf("61 later clean runs trimmed away the oldest run that used an override: first line %+v", first)
	}
	if last := lines[len(lines)-1]; len(last.TrustOverrides) != 1 || last.TrustOverrides[0] != "CULVERT_MAINT_FORCE_BUILD" {
		t.Errorf("the newest run was not kept last: %+v", last)
	}
	if fi, err := os.Stat(rec); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("the record must be a world-readable regular file (names only): %v %v", fi, err)
	}
}

// SEC-INSTALL-ENVLINK-1 threat model: whoever owns the stack dir can plant a
// link at the record path, and the installer may run as root. The record must
// never be written, read into the record, or chmod-ed THROUGH that link.
func TestInstallScript_RecordRefusesALinkAtTheRecordPath(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "shadow")
		if !dangling {
			if err := os.WriteFile(target, []byte("root:secret-hash:1:0:99999:7:::\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		rec := filepath.Join(dir, ".install-posture.jsonl")
		if err := os.Symlink(target, rec); err != nil {
			t.Fatal(err)
		}
		out := runRecordInstallPosture(t, dir, map[string]string{"CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE": "1"})
		if !strings.Contains(out, "Refusing") || !strings.Contains(out, "NOT recorded") {
			t.Errorf("dangling=%v: a link at the record path must be refused out loud; got:\n%s", dangling, out)
		}
		if !strings.Contains(out, "CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE") {
			t.Errorf("dangling=%v: the terminal warning naming the override must still print; got:\n%s", dangling, out)
		}
		got, err := os.ReadFile(target)
		switch {
		case dangling && err == nil:
			t.Errorf("a dangling link's target was created: %q", got)
		case !dangling && string(got) != "root:secret-hash:1:0:99999:7:::\n":
			t.Errorf("the link's target was written through: %q", got)
		}
		if fi, err := os.Lstat(rec); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("dangling=%v: the planted link was replaced or removed (%v): it must be left for the operator", dangling, err)
		}
		if !dangling {
			if fi, _ := os.Stat(target); fi != nil && fi.Mode().Perm() != 0o600 {
				t.Errorf("the link's target was chmod-ed to %v", fi.Mode().Perm())
			}
		}
	}
}

// runPersistInstallPosture runs the real persist_install_posture with sudo as
// a pass-through and the volume mountpoint at mp. With SWAP/SWAP_AT in
// extraEnv, a sudo chmod or chown first replaces SWAP_AT with a link to SWAP:
// the container winning the race between the installer's last check and a
// path-based mode change, made deterministic.
func runPersistInstallPosture(t *testing.T, installDir, mp string, extraEnv ...string) {
	t.Helper()
	script := "set -euo pipefail\n" +
		"sudo() { if [[ -n \"${SWAP:-}\" && ( \"$1\" == chmod || \"$1\" == chown ) ]]; then ln -sfn \"$SWAP\" \"$SWAP_AT\"; fi; \"$@\"; }\n" +
		"proxy_data_volume_mountpoint() { echo \"$MP\"; }\n" +
		extractShellFunction(t, "scripts/install.sh", "persist_install_posture") + "\npersist_install_posture\n"
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- fixed test script content, not external/user input
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "INSTALL_DIR=" + installDir, "MP=" + mp}, extraEnv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("persist_install_posture failed: %v\n%s", err, out)
	}
}

// persistPostureLine is a clean record line the persist tests copy.
const persistPostureLine = `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":[]}` + "\n"

// persist_install_posture copies the record into the proxy-data volume as
// root. A link at the host record must not copy what it names into the
// volume; an entry the container planted in the volume must not be written,
// written into or chmod-ed through onto the host.

// Regular record is copied world-readable.
func TestInstallScript_PersistInstallPosture_CopiesARegularRecordWorldReadable(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".install-posture.jsonl"), []byte(persistPostureLine), 0o600); err != nil {
		t.Fatal(err)
	}
	runPersistInstallPosture(t, dir, mp)
	got, err := os.ReadFile(filepath.Join(mp, installPostureFile))
	if err != nil || string(got) != persistPostureLine {
		t.Fatalf("record not copied: %q %v", got, err)
	}
	if fi, _ := os.Stat(filepath.Join(mp, installPostureFile)); fi.Mode().Perm() != 0o644 {
		t.Errorf("copied record mode %v, want 0644", fi.Mode().Perm())
	}
}

// Link at the host record is not followed.
func TestInstallScript_PersistInstallPosture_DoesNotFollowAHostRecordLink(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("root:secret-hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, ".install-posture.jsonl")); err != nil {
		t.Fatal(err)
	}
	runPersistInstallPosture(t, dir, mp)
	if _, err := os.Lstat(filepath.Join(mp, installPostureFile)); err == nil {
		t.Error("the file a link at the host record names was copied into the volume")
	}
}

// Link planted in the volume is replaced, not written through.
func TestInstallScript_PersistInstallPosture_ReplacesAVolumeLinkInsteadOfWritingThrough(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".install-posture.jsonl"), []byte(persistPostureLine), 0o600); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(t.TempDir(), "sudoers")
	if err := os.WriteFile(host, []byte("root ALL=(ALL) ALL\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(mp, installPostureFile)); err != nil {
		t.Fatal(err)
	}
	runPersistInstallPosture(t, dir, mp)
	if got, _ := os.ReadFile(host); string(got) != "root ALL=(ALL) ALL\n" {
		t.Errorf("a link planted in the volume was written through onto the host: %q", got)
	}
	if fi, _ := os.Stat(host); fi.Mode().Perm() != 0o400 {
		t.Errorf("a link planted in the volume had its host target chmod-ed to %v", fi.Mode().Perm())
	}
	if fi, err := os.Lstat(filepath.Join(mp, installPostureFile)); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the volume copy is not a regular file: %v %v", fi, err)
	}
}

// No mode change through a link raced in after the check.
func TestInstallScript_PersistInstallPosture_NoModeChangeThroughARacedLink(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".install-posture.jsonl"), []byte(persistPostureLine), 0o600); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(host, []byte("root:secret-hash\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(mp, installPostureFile)
	runPersistInstallPosture(t, dir, mp, "SWAP="+host, "SWAP_AT="+dst)
	if fi, _ := os.Stat(host); fi.Mode().Perm() != 0o400 {
		t.Errorf("a link raced in after the check had its host target chmod-ed to %v", fi.Mode().Perm())
	}
}

// Link to a directory in the volume is not written into.
func TestInstallScript_PersistInstallPosture_DoesNotWriteIntoALinkedDirectory(t *testing.T) {
	dir, mp := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".install-posture.jsonl"), []byte(persistPostureLine), 0o600); err != nil {
		t.Fatal(err)
	}
	hostDir := t.TempDir()
	if err := os.Symlink(hostDir, filepath.Join(mp, installPostureFile)); err != nil {
		t.Fatal(err)
	}
	runPersistInstallPosture(t, dir, mp)
	if entries, _ := os.ReadDir(hostDir); len(entries) != 0 {
		t.Errorf("root wrote into the host directory a volume link names: %v", entries)
	}
	if got, err := os.ReadFile(filepath.Join(mp, installPostureFile)); err != nil || string(got) != persistPostureLine {
		t.Errorf("the link was not replaced by the record: %q %v", got, err)
	}
}

// The record is written before the first trust decision (§6 seeds the image)
// and copied into /data after the stack is up, beside the bootstrap decision.
func TestInstallScript_InstallPostureOrdering(t *testing.T) {
	s := readContractFile(t, "scripts/install.sh")
	record := strings.Index(s, "\nrecord_install_posture\n")
	seed := strings.Index(s, "\nif ! seed_pinned_tag; then")
	up := strings.Index(s, "docker compose up -d --wait")
	persist := strings.LastIndex(s, "\npersist_install_posture\n")
	if record < 0 || seed < 0 || record > seed {
		t.Error("record_install_posture must run before the image is seeded (the first trust decision)")
	}
	// bash resolves a function when it is called: a definition after the call
	// is "command not found", which set -e turns into an aborted install.
	for _, fn := range []string{"install_trust_overrides_in_effect", "record_install_posture"} {
		if def := strings.Index(s, "\n"+fn+"() {"); def < 0 || def > record {
			t.Errorf("%s must be defined before record_install_posture is called", fn)
		}
	}
	if def := strings.Index(s, "\npersist_install_posture() {"); def < 0 || def > persist {
		t.Error("persist_install_posture must be defined before it is called")
	}
	if persist < 0 || up < 0 || persist < up {
		t.Error("persist_install_posture must run after the stack is up (the /data volume must exist)")
	}
	if !strings.Contains(s, "install_posture.jsonl") {
		t.Error("persist_install_posture must copy the record into /data as install_posture.jsonl")
	}
}

// Every scripts/install.sh variable the installer channel tags as a trust
// override (contracts/management-surface-expansions.yaml, "Trust override
// (finding RC6)") is one the record names: a new override cannot be added and
// tagged without being recorded.
func TestInstallScript_RecordCoversEveryTaggedTrustOverride(t *testing.T) {
	exp := readContractFile(t, "contracts/management-surface-expansions.yaml")
	fn := extractShellFunction(t, "scripts/install.sh", "install_trust_overrides_in_effect")
	// Split the file into entries at each "- id:" so a field reordering cannot
	// make the tag invisible, and match the name as an actual test of the
	// variable ("${NAME:-}"), not as any mention (a comment would do).
	id := regexp.MustCompile(`(?m)^\s*-?\s*id: "installer:proxy:env:(CULVERT_[A-Z0-9_]+)"`)
	starts := id.FindAllStringSubmatchIndex(exp, -1)
	var tagged []string
	for i, m := range starts {
		end := len(exp)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		if regexp.MustCompile(`(?m)^\s*reason: "Trust override`).MatchString(exp[m[0]:end]) {
			tagged = append(tagged, exp[m[2]:m[3]])
		}
	}
	if len(tagged) < 6 {
		t.Fatalf("control: found %d tagged installer:proxy trust overrides, want at least the 6 the channel tags", len(tagged))
	}
	for _, name := range tagged {
		if !strings.Contains(fn, `"${`+name+`:-}"`) {
			t.Errorf("%s is tagged as an installer trust override but install_trust_overrides_in_effect does not test it", name)
		}
	}
}

// The trace is surfaced where break-glass posture is: a warn row in the
// operator diagnostics report, naming the overrides and when, read from the
// record the installer copies into /data. It is not writable from the admin
// API: the operator acknowledges it on the host.
func TestDiagnostics_InstallTrustOverrideIsSurfaced(t *testing.T) {
	orig := dataDir
	t.Cleanup(func() { dataDir = orig })
	dataDir = t.TempDir()
	rec := filepath.Join(dataDir, installPostureFile)
	row := func() *OperatorContractCheck {
		c := buildOperatorContract()
		for i := range c.Checks {
			if c.Checks[i].Code == "install_trust_override" {
				return &c.Checks[i]
			}
		}
		return nil
	}

	if r := row(); r != nil {
		t.Fatalf("no record must mean no row, got %+v", r)
	}
	clean := `{"schema":1,"at":"2026-12-01T10:00:00Z","installer":"scripts/install.sh","trust_overrides":[]}` + "\n"
	if err := os.WriteFile(rec, []byte(clean), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := row(); r != nil {
		t.Fatalf("a record of clean runs only must mean no row, got %+v", r)
	}

	used := `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":["CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE","CULVERT_BOOTSTRAP_SKIP_VERIFY"]}` + "\n"
	later := `{"schema":1,"at":"2026-12-03T10:00:00Z","installer":"scripts/install.sh","trust_overrides":[]}` + "\n"
	if err := os.WriteFile(rec, []byte(clean+used+later), 0o600); err != nil {
		t.Fatal(err)
	}
	r := row()
	if r == nil {
		t.Fatal("an install run that used trust overrides is not in the operator diagnostics report")
	}
	if r.Status != diagWarn {
		t.Errorf("status = %q, want %q", r.Status, diagWarn)
	}
	for _, want := range []string{"CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE", "CULVERT_BOOTSTRAP_SKIP_VERIFY", "2026-12-02T10:00:00Z", "does not undo"} {
		if !strings.Contains(r.Message, want) {
			t.Errorf("the row's message %q does not name %q", r.Message, want)
		}
	}
	// A re-run keeps the seeded image, the installed agent and an overridden
	// repository: the action must not present it as the fix, or following it
	// clears the only trace while the unverified artifacts keep running.
	for _, want := range []string{installPostureFile, "NOT a fix", "signature-verified release", "signed release", "repository"} {
		if !strings.Contains(r.OperatorAction, want) {
			t.Errorf("the operator action %q does not say %q", r.OperatorAction, want)
		}
	}
}

// A record that cannot be read as the installer writes it (truncated, edited,
// a name that is not a CULVERT_ variable) is itself reported, never silently
// read as "no overrides".
func TestDiagnostics_UnreadableInstallPostureIsReported(t *testing.T) {
	orig := dataDir
	t.Cleanup(func() { dataDir = orig })
	dataDir = t.TempDir()
	for name, body := range map[string]string{
		"not JSON":     "{truncated\n",
		"foreign name": `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":["<script>"]}` + "\n",
		"oversize":     strings.Repeat(`{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":[]}`+"\n", 2000),
		// encoding/json matches keys case-insensitively, last one winning:
		// a case-variant key must not hide the run's overrides.
		"case-variant key hides an override": `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","Trust_Overrides":["CULVERT_PROXY_SEED_REF"],"trust_overrides":[]}` + "\n",
		"trailing data":                      `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":[]} {"x":1}` + "\n",
		"missing key":                        `{"schema":1,"at":"2026-12-02T10:00:00Z","trust_overrides":[]}` + "\n",
		"duplicate key":                      `{"schema":1,"at":"2026-12-02T10:00:00Z","installer":"scripts/install.sh","trust_overrides":["CULVERT_PROXY_SEED_REF"],"trust_overrides":[]}` + "\n",
		"top-level array":                    `[{"schema":1}]` + "\n",
	} {
		if err := os.WriteFile(filepath.Join(dataDir, installPostureFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		rows := checkInstallTrustOverrides()
		if len(rows) != 1 || rows[0].Code != "install_posture_unreadable" || rows[0].Status != diagWarn {
			t.Errorf("%s: got %+v, want one install_posture_unreadable warn row", name, rows)
		}
		if len(rows) == 1 && strings.Contains(rows[0].Message, "<script>") {
			t.Errorf("%s: the row echoes record content: %q", name, rows[0].Message)
		}
	}
}

// A record path that is not a regular file is reported, never opened: a link
// is not what the installer writes, and a FIFO would block the diagnostics
// request forever in open(2).
func TestDiagnostics_NonRegularInstallPostureIsReported(t *testing.T) {
	orig := dataDir
	t.Cleanup(func() { dataDir = orig })
	for name, plant := range map[string]func(string) error{
		"symlink": func(p string) error { return os.Symlink(filepath.Join(t.TempDir(), "x"), p) },
		"fifo":    func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		dataDir = t.TempDir()
		if err := plant(filepath.Join(dataDir, installPostureFile)); err != nil {
			t.Fatal(err)
		}
		done := make(chan []OperatorContractCheck, 1)
		go func() { done <- checkInstallTrustOverrides() }()
		select {
		case rows := <-done:
			if len(rows) != 1 || rows[0].Code != "install_posture_unreadable" {
				t.Errorf("%s: got %+v, want one install_posture_unreadable row", name, rows)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the diagnostics check blocked on the record path", name)
		}
	}
}
