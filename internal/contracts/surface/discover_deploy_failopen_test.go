package surface

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regressions for fail-open defects in the deployment channel (#2331 review):
// each construct below used to be read as checked, or skipped, without an
// issue. The channel's claim is that anything it cannot read with certainty
// is an issue.

// targetDockerfile has a non-final stage "alt" a Compose build can select.
// Its CMD and ENV are part of the image that service runs, not build-only.
const targetDockerfile = `FROM golang:1 AS builder
ENV CGO_ENABLED=0
RUN go build -o fx .

FROM alpine:3 AS base
ENV FX_SECRET=from-base
ENTRYPOINT ["./fx"]

FROM base AS alt
ENV ALT_ONLY=1
CMD ["-policy", "/alt/policy.json"]

FROM alpine:3 AS runtime
ENTRYPOINT ["./fx"]
CMD ["-port", "8080"]
`

const targetCompose = "services:\n  proxy:\n    build:\n      context: .\n      target: alt\n"

// Finding 1: a Compose build.target selecting a non-final stage, with no
// command override, ran that stage's CMD/ENTRYPOINT and ENV unresolved.
func TestDeploy_BuildTargetStageIsResolved(t *testing.T) {
	t.Run("selected stage's flags and env resolve, through its FROM chain", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": targetDockerfile, "docker-compose.yml": targetCompose}))
		requireNoIssues(t, inv)
		requireEvidence(t, inv, "flag:fx:default:-policy", "Dockerfile:11")
		// ENV inherited from the stage's base, inside the same Dockerfile.
		requireEvidence(t, inv, "env:fx:FX_SECRET", "Dockerfile:6")
		// ENV no product code reads is a deploy declaration, not build-only.
		requireEvidence(t, inv, "deploy:fx:env:ALT_ONLY", "Dockerfile:10")
		for _, o := range inv.Deployments {
			if (o.Pos == "Dockerfile:6" || o.Pos == "Dockerfile:10") && strings.Contains(o.Resolution, "build stage only") {
				t.Errorf("ENV of the selected stage or its FROM chain is reported as build-only: %+v", o)
			}
		}
		// Control: a stage nothing runs is still build-only.
		requireOccurrence(t, inv, "Dockerfile:2", "CGO_ENABLED", "build stage only")
	})
	t.Run("an undefined flag in the selected stage is an issue", func(t *testing.T) {
		df := strings.Replace(targetDockerfile, `CMD ["-policy", "/alt/policy.json"]`, `CMD ["-no-such-flag"]`, 1)
		inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": df, "docker-compose.yml": targetCompose}))
		requireIssue(t, inv, "passes flag -no-such-flag to")
		// Control: without the target the final stage runs, and it is clean.
		compose := strings.Replace(targetCompose, "      target: alt\n", "", 1)
		requireNoIssues(t, deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": df, "docker-compose.yml": compose})))
	})
	t.Run("a selected stage that starts no product is an issue", func(t *testing.T) {
		compose := strings.Replace(targetCompose, "target: alt", "target: builder", 1)
		inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": targetDockerfile, "docker-compose.yml": compose}))
		requireIssue(t, inv, "(stage builder)")
	})
	t.Run("a Dockerfile outside the scanned roots is resolved when a service builds it", func(t *testing.T) {
		df := "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nCMD [\"-no-such-flag\"]\n"
		inv := deployDiscover(t, deployFixture(t, map[string]string{"agent/Dockerfile": df,
			"docker-compose.yml": "services:\n  proxy:\n    build: ./agent\n"}))
		requireIssue(t, inv, "agent/Dockerfile:3 (stage #0) passes flag -no-such-flag to")
	})
}

// Finding 2: WalkDir does not follow a symlinked directory and handed it to
// classify, which ignores names without an artifact suffix, so units behind
// it were skipped. Every symlink in a scan root is refused, whatever its name.
func TestDeploy_SymlinkInsideAScanRootIsRefused(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "fx.service"), "[Service]\nExecStart=/usr/local/bin/fx -no-such-flag\n")
	dir := deployFixture(t, map[string]string{"packaging/systemd/fx.service": deployUnit})
	if err := os.Symlink(outside, filepath.Join(dir, "packaging", "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "fx.service"), filepath.Join(dir, "deploy-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "deploy"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "fx.service"), filepath.Join(dir, "deploy", "README")); err != nil {
		t.Fatal(err)
	}
	inv := deployDiscover(t, dir)
	requireIssue(t, inv, "packaging/linked is a symlink")
	requireIssue(t, inv, "deploy/README is a symlink")
	// Control: the regular unit beside it is still read, and a root-level
	// symlink that is no artifact (the root is not walked) is not an issue.
	requireEvidence(t, inv, "flag:fx:default:-policy", "packaging/systemd/fx.service:5")
	if hasProblem(inv.Issues, "deploy-link") {
		t.Fatalf("a root-level non-artifact symlink was reported: %v", inv.Issues)
	}
}

// Finding 3: the instruction keyword was cut at the first space, so
// "ENV<TAB>X=y" was one unknown keyword and silently ignored; an unknown
// keyword is now an issue, and so is any instruction that can carry a
// runtime setting the parser does not model.
func TestDeploy_DockerfileInstructionsFailClosed(t *testing.T) {
	compose := map[string]string{"docker-compose.yml": "services:\n  proxy:\n    build: .\n"}
	with := func(df string) map[string]string {
		m := map[string]string{"Dockerfile": df}
		for k, v := range compose {
			m[k] = v
		}
		return m
	}
	t.Run("tab after the keyword", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, with("FROM alpine:3\nENV\tFX_SECRET=x\nENV\tTAB_ONLY=1\nENTRYPOINT\t[\"./fx\"]\nCMD\t[\"-policy\", \"/p\"]\n")))
		requireNoIssues(t, inv)
		requireEvidence(t, inv, "env:fx:FX_SECRET", "Dockerfile:2")
		requireEvidence(t, inv, "deploy:fx:env:TAB_ONLY", "Dockerfile:3")
		requireEvidence(t, inv, "flag:fx:default:-policy", "Dockerfile:5")
		inv = deployDiscover(t, deployFixture(t, with("FROM alpine:3\nENTRYPOINT [\"./fx\"]\nCMD\t[\"-no-such-flag\"]\n")))
		requireIssue(t, inv, "passes flag -no-such-flag to")
	})
	t.Run("legacy ENV form with a tab keeps its value", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, with("FROM alpine:3\nENV FX_SECRET\tsome value\nENTRYPOINT [\"./fx\"]\n")))
		requireNoIssues(t, inv)
		requireOccurrence(t, inv, "Dockerfile:2", "FX_SECRET", "")
		for _, o := range inv.Deployments {
			if o.Pos == "Dockerfile:2" && o.Value != "some value" {
				t.Errorf("legacy ENV value = %q, want %q", o.Value, "some value")
			}
		}
	})
	cases := []struct{ name, df, want string }{
		{"unknown keyword", "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nENVIRONMENT FX_SECRET=x\n", `instruction "ENVIRONMENT" is not a known Dockerfile instruction`},
		{"ONBUILD", "FROM alpine:3 AS base\nONBUILD ENV FX_SECRET=x\nFROM base\nENTRYPOINT [\"./fx\"]\n", "ONBUILD is not modelled"},
		{"instruction before FROM", "ENV FX_SECRET=x\nFROM alpine:3\nENTRYPOINT [\"./fx\"]\n", "ENV before the first FROM"},
		// MED-2: Docker splits on [\t\v\f\r ]+, so each of these is SHELL.
		{"SHELL after a tab", "FROM alpine:3\nSHELL\t[\"/bin/bash\", \"-c\"]\nENTRYPOINT ./fx\n", "SHELL is not modelled"},
		// A vertical tab or form feed is refused earlier, as a control
		// character, whatever instruction it follows.
		{"SHELL after a vertical tab", "FROM alpine:3\nSHELL\v[\"/bin/bash\", \"-c\"]\nENTRYPOINT ./fx\n", "Dockerfile:2: control character in the artifact"},
		{"SHELL after a form feed", "FROM alpine:3\nSHELL\f[\"/bin/bash\", \"-c\"]\nENTRYPOINT ./fx\n", "Dockerfile:2: control character in the artifact"},
		{"CMD after a carriage return", "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nCMD\r[\"-no-such-flag\"]\n", "passes flag -no-such-flag to"},
		// LOW-2: Docker reads a here-document only in RUN, COPY and ADD, so
		// the line after LABEL "<<EOF" is the next instruction, not skipped.
		{"<<EOF in LABEL does not hide the next line", "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nLABEL note=\"see <<EOF\"\nCMD [\"-no-such-flag\"]\n", "passes flag -no-such-flag to"},
		{"<<EOF in ENV does not hide the next line", "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nENV NOTE=\"<<EOF\"\nCMD [\"-no-such-flag\"]\n", "passes flag -no-such-flag to"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireIssue(t, deployDiscover(t, deployFixture(t, with(tc.df))), tc.want)
		})
	}
	// Control: every known non-runtime instruction, a heredoc in RUN and ARG
	// before FROM are accepted.
	known := "ARG V=1\nFROM alpine:3\nLABEL a=b\nMAINTAINER m\nEXPOSE 80\nWORKDIR /app\nUSER app\nSTOPSIGNAL SIGTERM\n" +
		"COPY a b\nADD c d\nRUN <<EOF\necho\nEOF\nHEALTHCHECK CMD wget -q localhost\nENTRYPOINT [\"./fx\"]\n"
	requireNoIssues(t, deployDiscover(t, deployFixture(t, with(known))))
}

// Sweep: Compose lifecycle hooks run commands inside the product container,
// so a product service that sets them is refused like extends.
func TestDeploy_ComposeLifecycleHooksAreRefused(t *testing.T) {
	for _, key := range []string{"post_start", "pre_stop"} {
		t.Run(key, func(t *testing.T) {
			compose := "services:\n  proxy:\n    build: .\n    " + key + ":\n      - command: ./fx -no-such-flag\n"
			inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": compose}))
			requireIssue(t, inv, key+" (line 4) not modelled for a product service")
		})
	}
}

// Sweep: a directory the walk cannot read, and an unreadable repository
// root, were skipped without an issue. Driven directly, because the suite
// runs as root, which can read a mode-000 directory.
func TestDeploy_UnreadableScanTreeIsAnIssue(t *testing.T) {
	dir := t.TempDir()
	top := filepath.Join(dir, "packaging")
	s := newDeployScan(dir, nil, nil, nil)
	var set artifactSet
	s.walkEntry(&set, top, top, nil, fs.ErrNotExist) // control: an absent root is out of scope
	if len(s.issues) != 0 {
		t.Fatalf("an absent scan root is an issue: %v", s.issues)
	}
	s.walkEntry(&set, top, filepath.Join(top, "locked"), nil, fs.ErrPermission)
	s.walkEntry(&set, top, filepath.Join(top, "gone"), nil, fs.ErrNotExist)
	if !hasProblem(s.issues, "packaging/locked cannot be read") || !hasProblem(s.issues, "packaging/gone cannot be read") {
		t.Fatalf("unreadable entries under a scan root are not issues: %v", s.issues)
	}
	s = newDeployScan(filepath.Join(dir, "missing"), nil, nil, nil)
	s.artifacts()
	if !hasProblem(s.issues, "the repository root cannot be read") {
		t.Fatalf("an unreadable repository root is not an issue: %v", s.issues)
	}
}
