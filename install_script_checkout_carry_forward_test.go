package main

// install_script_checkout_carry_forward_test.go — scripts/install.sh §5
// ("Provision the install dir") picks the stack dir from one of three
// branches: the current directory when it is already a Culvert
// checkout/deployment, an existing $INSTALL_DIR, or a newly provisioned one.
//
// carry_forward_prior_secrets exists because every stack dir whose basename
// lowercases to "culvert" resolves to the SAME compose project and therefore
// the SAME named volumes: the new dir's `docker compose up` reuses the prior
// deployment's still-ENCRYPTED /data/ca.bundle. Without the prior .env,
// setup_at_rest_encryption sees an EXISTING deployment with no passphrases,
// generates a NEW log passphrase and leaves CULVERT_CA_PASSPHRASE empty — the
// proxy then cannot decrypt the CA and (CA load is non-fatal by design)
// silently runs with SSL inspection off, and the previously saved logs are
// unreadable under the new log passphrase.
//
// Only the "newly provisioned" branch called it. The "already inside a Culvert
// checkout" branch is the same hazard (a fresh `git clone` named Culvert has no
// .env, .env is never committed) and skipped it. This test runs the REAL §5
// block, extracted from the script, with sudo/docker/getent stubbed.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// extractInstallProvisionBlock returns §5's top-level stack-dir selection,
// from `step "Setting up Culvert"` up to (not including) `cd "$INSTALL_DIR"`.
func extractInstallProvisionBlock(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("scripts/install.sh")
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	src := string(raw)
	const startMark, endMark = "step \"Setting up Culvert\"\n", "\ncd \"$INSTALL_DIR\"\n"
	start := strings.Index(src, startMark)
	if start < 0 {
		t.Fatalf("install.sh: %q not found — update this test's anchor", startMark)
	}
	end := strings.Index(src[start:], endMark)
	if end < 0 {
		t.Fatalf("install.sh: %q not found after %q — update this test's anchor", endMark, startMark)
	}
	return src[start+len(startMark) : start+end]
}

// runInstallProvisionBlock runs §5 with cwd and INSTALL_DIR as given and a
// prior deployment's .env at $BASE/Culvert/.env (the legacy home-dir default,
// resolved through the stubbed getent).
func runInstallProvisionBlock(t *testing.T, cwd, installDir, base string) string {
	t.Helper()
	block := extractInstallProvisionBlock(t)
	fn := extractShellFunction(t, "scripts/install.sh", "carry_forward_prior_secrets")
	script := `set -euo pipefail
info() { echo "INFO: $*"; }
warn() { echo "WARN: $*" >&2; }
step() { :; }
sudo() {
  case "$1" in
    install) eval "src=\${$(($#-1))}; dst=\${$#}"; cp -- "$src" "$dst" ;;
    mkdir|chown) "$@" 2>/dev/null || true ;;
    *) return 1 ;; # docker inspect: no running container
  esac
}
getent() { echo "tester:x:0:0::$BASE:/bin/sh"; }
INSTALL_DIR="$1"
` + fn + "\n" + block + "\n"
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", script, //nolint:gosec // fixed test script content
		"install_script_checkout_carry_forward_test", installDir)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "BASE="+base, "SUDO_USER=tester")
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh §5 failed: %v\n%s", err, out)
	}
	return string(out)
}

func seedPriorDeployment(t *testing.T, base string) string {
	t.Helper()
	prior := filepath.Join(base, "Culvert")
	if err := os.MkdirAll(prior, 0o750); err != nil {
		t.Fatal(err)
	}
	const priorEnv = "CULVERT_LOG_PASSPHRASE=prior-log-passphrase-1234\nCULVERT_CA_PASSPHRASE=prior-ca-passphrase-5678\n" // #nosec G101 -- synthetic fixture
	if err := os.WriteFile(filepath.Join(prior, ".env"), []byte(priorEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	return priorEnv
}

func seedCheckout(t *testing.T, parent string) string {
	t.Helper()
	checkout := filepath.Join(parent, "src", "Culvert") // basename → compose project "culvert"
	if err := os.MkdirAll(checkout, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "docker-compose.yml"),
		[]byte("services:\n  proxy:\n    image: culvert/proxy:pinned\n    container_name: culvert\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return checkout
}

// A fresh checkout (no .env) run against a host with a prior deployment must
// inherit that deployment's passphrases, exactly as a newly provisioned
// $INSTALL_DIR does.
func TestInstallScript_CheckoutDir_CarriesPriorSecretsForward(t *testing.T) {
	base := t.TempDir()
	priorEnv := seedPriorDeployment(t, base)
	checkout := seedCheckout(t, t.TempDir())

	out := runInstallProvisionBlock(t, checkout, filepath.Join(base, "unused-default"), base)

	got, err := os.ReadFile(filepath.Join(checkout, ".env"))
	if err != nil {
		t.Fatalf("running install.sh from a Culvert checkout with no .env did not carry the prior deployment's "+
			".env forward (%v). The checkout shares the 'culvert' compose project and volumes, so the existing "+
			"encrypted /data/ca.bundle would be started with an EMPTY CULVERT_CA_PASSPHRASE (SSL inspection "+
			"silently off) and a NEW log passphrase (prior saved logs unreadable).\noutput:\n%s", err, out)
	}
	if string(got) != priorEnv {
		t.Fatalf("carried-forward .env = %q, want the prior deployment's %q", got, priorEnv)
	}
}

// Negative control: a checkout that already has its own .env is never
// overwritten.
func TestInstallScript_CheckoutDir_ExistingEnvIsNotOverwritten(t *testing.T) {
	base := t.TempDir()
	seedPriorDeployment(t, base)
	checkout := seedCheckout(t, t.TempDir())
	const own = "CULVERT_LOG_PASSPHRASE=checkout-own-passphrase-0000\n" // #nosec G101 -- synthetic fixture
	if err := os.WriteFile(filepath.Join(checkout, ".env"), []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}

	out := runInstallProvisionBlock(t, checkout, filepath.Join(base, "unused-default"), base)

	got, err := os.ReadFile(filepath.Join(checkout, ".env"))
	if err != nil || string(got) != own {
		t.Fatalf("checkout's own .env changed: got %q (err %v), want %q\noutput:\n%s", got, err, own, out)
	}
}

// Control on the branch that already carried forward: a newly provisioned
// $INSTALL_DIR inherits the prior .env (the harness is not vacuous).
func TestInstallScript_NewInstallDir_CarriesPriorSecretsForward(t *testing.T) {
	base := t.TempDir()
	priorEnv := seedPriorDeployment(t, base)
	cwd := t.TempDir() // not a checkout
	stack := filepath.Join(t.TempDir(), "culvert")

	out := runInstallProvisionBlock(t, cwd, stack, base)

	got, err := os.ReadFile(filepath.Join(stack, ".env"))
	if err != nil || string(got) != priorEnv {
		t.Fatalf("new stack dir .env = %q (err %v), want %q\noutput:\n%s", got, err, priorEnv, out)
	}
}
