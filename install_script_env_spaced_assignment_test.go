package main

// install_script_env_spaced_assignment_test.go — docker compose's dotenv parser
// accepts blanks around the separator and a YAML-style `:` separator:
// `KEY = value`, `KEY =value` and `KEY: value` all resolve KEY to "value"
// (checked with Docker Compose v5.7.1, `docker compose config`), and the last
// assignment of a key wins.
//
// env_file_value_set() — the one predicate install.sh uses to decide "this
// secret is already configured, never overwrite it" — recognized only
// `[blanks][export ]KEY=`. A re-run on an existing deployment whose operator
// wrote CULVERT_LOG_PASSPHRASE in one of those compose-valid forms read it as
// absent, generated a new passphrase and appended `KEY=<new>`. Compose keeps
// the last assignment, so the stack came back with a different passphrase and
// every request log saved under the operator's passphrase became unreadable.
//
// The reuse-for-CA reader (fresh deployment, log passphrase set, CA not) must
// read the same forms the predicate accepts, or it reports the passphrase as
// unreadable and leaves the Root CA key unencrypted.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// composeLastAssignment mirrors compose's dotenv key handling for the plain
// unquoted values used here: optional `export `, blanks around the separator,
// `=` or `:` as the separator, and the LAST assignment wins.
func composeLastAssignment(envContent, key string) (string, bool) {
	re := regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?` + regexp.QuoteMeta(key) + `[ \t]*[=:][ \t]*(.*)$`)
	val, ok := "", false
	for _, line := range strings.Split(envContent, "\n") {
		if m := re.FindStringSubmatch(strings.TrimRight(line, "\r")); m != nil {
			val, ok = strings.TrimRight(m[1], " \t"), true
		}
	}
	return val, ok
}

func runSetupAtRestEncryptionNonInteractive(t *testing.T, dir string, fresh bool) (string, int) {
	t.Helper()
	setupFn := extractShellFunctionBraceAware(t, "scripts/install.sh", "setup_at_rest_encryption")
	envPutFn := installEnvPutFunctions(t)
	secretFn := installSharedEnvPredicate(t) + "\n" + extractShellFunction(t, "scripts/install.sh", "secret_already_set")
	validateFn := extractShellFunction(t, "scripts/install.sh", "validate_passphrase_for_env_file")
	genFn := extractShellFunction(t, "scripts/install.sh", "gen_passphrase")

	freshRC := "1" // proxy-data volume already exists
	if fresh {
		freshRC = "0"
	}
	stubs := `
info() { :; }
warn() { echo "WARN: $*" >&2; }
error() { echo "ERROR: $*" >&2; exit 7; }
is_fresh_deployment() { return ` + freshRC + `; }
unset CULVERT_LOG_PASSPHRASE CULVERT_CA_PASSPHRASE
` + "INSTALL_DIR=" + dir + "\n"
	script := stubs + secretFn + "\n" + envPutFn + "\n" + validateFn + "\n" + genFn + "\n" + setupFn + "\nsetup_at_rest_encryption\n"

	cmd := exec.CommandContext(t.Context(), "bash", "-c", script) // #nosec G204 -- fixed test script content
	out, err := cmd.CombinedOutput()                              // stdin is /dev/null: the non-interactive path
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("shell script failed to run: %v\n%s", err, out)
		}
		code = ee.ExitCode()
	}
	return string(out), code
}

func TestInstallScript_SetupAtRestEncryption_KeepsComposeValidSpacedPassphrase(t *testing.T) {
	const operatorPass = "operator-log-passphrase-1234"
	lines := []struct {
		name string
		line string
	}{
		// Negative control: the canonical form was already left alone.
		{"canonical", "CULVERT_LOG_PASSPHRASE=" + operatorPass},
		{"blanks around =", "CULVERT_LOG_PASSPHRASE = " + operatorPass},
		{"blank before =", "CULVERT_LOG_PASSPHRASE =" + operatorPass},
		{"export with blanks", "export CULVERT_LOG_PASSPHRASE = " + operatorPass},
		{"yaml-style colon", "CULVERT_LOG_PASSPHRASE: " + operatorPass},
	}
	for _, fresh := range []bool{false, true} {
		for _, tc := range lines {
			name := "existing/" + tc.name
			if fresh {
				name = "fresh/" + tc.name
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				envFile := filepath.Join(dir, ".env")
				body := "CULVERT_INSTALL_CHANNEL=stable\n" + tc.line + "\n"
				if err := os.WriteFile(envFile, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if got, ok := composeLastAssignment(body, "CULVERT_LOG_PASSPHRASE"); !ok || got != operatorPass {
					t.Fatalf("test oracle broken: compose would resolve %q from %q", got, body)
				}

				out, code := runSetupAtRestEncryptionNonInteractive(t, dir, fresh)
				if code != 0 {
					t.Fatalf("setup_at_rest_encryption failed (exit %d):\n%s", code, out)
				}
				after, err := os.ReadFile(envFile)
				if err != nil {
					t.Fatal(err)
				}
				if got, _ := composeLastAssignment(string(after), "CULVERT_LOG_PASSPHRASE"); got != operatorPass {
					t.Fatalf("re-run replaced the operator's CULVERT_LOG_PASSPHRASE: compose now resolves %q, want %q\n.env after:\n%s",
						got, operatorPass, after)
				}
				if !fresh {
					return
				}
				// Fresh deployment: the CA key must be encrypted with the
				// same passphrase, not left unencrypted with a warning.
				if got, _ := composeLastAssignment(string(after), "CULVERT_CA_PASSPHRASE"); got != operatorPass {
					t.Fatalf("CULVERT_CA_PASSPHRASE resolves %q, want the operator's log passphrase %q\noutput:\n%s\n.env after:\n%s",
						got, operatorPass, out, after)
				}
			})
		}
	}
}
