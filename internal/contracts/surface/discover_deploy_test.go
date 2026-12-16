package surface

// Deployment channels (discover_deploy.go): a Compose file, a Dockerfile and
// a systemd unit each resolve their flags and environment to the
// declarations Go discovery found; what no declaration covers is reported;
// what the analyser cannot read fails closed.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// deployMain is a product with the flags and env reads the fixtures set.
const deployMain = `package main

import (
	"flag"
	"os"
)

func main() {
	flag.String("policy", "", "policy file")
	flag.String("port", "8080", "listen port")
	flag.Bool("ui-no-tls", false, "plain HTTP admin UI")
	flag.String("ha-join", "", "standby join address")
	flag.Parse()
	_ = os.Getenv("FX_SECRET")
}
`

const deployDockerfile = `# syntax=docker/dockerfile:1
FROM golang:1 AS builder
ENV GOTOOLCHAIN=local
RUN go build -o fx .

FROM alpine:3 AS runtime
ENV FX_SECRET=""
VOLUME ["/data"]
ENTRYPOINT ["./fx"]
CMD ["-port", "8080", \
     "-policy", "/data/policy.json"]
`

const deployCompose = `services:
  clamav:
    image: clamav/clamav:1.4
    environment:
      - CLAMAV_NO_MILTERD=true
  proxy:
    build: .
    volumes:
      - data:/data
    environment:
      - FX_SECRET=${FX_SECRET:-}
    command: [
      "-policy", "/data/rules.json",
      "-ui-no-tls",
    ]
volumes:
  data:
`

const deployUnit = `[Unit]
Description=fx

[Service]
ExecStart=/usr/local/bin/fx --policy /etc/fx/policy.json
Environment=FX_SECRET=x
`

// deployFixture writes the product plus the given artifacts.
func deployFixture(t *testing.T, artifacts map[string]string) string {
	t.Helper()
	files := map[string]string{"main.go": deployMain}
	for k, v := range artifacts {
		files[k] = v
	}
	return fxModule(t, files)
}

// deployDiscover runs discovery and returns the inventory (issues included).
func deployDiscover(t *testing.T, dir string) *Inventory {
	t.Helper()
	inv, err := Discover(dir, fxProduct, testOptions())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return inv
}

func declByID(inv *Inventory, id string) (Decl, bool) {
	for i := range inv.Decls {
		d := &inv.Decls[i]
		if d.ID() == id {
			return *d, true
		}
	}
	return Decl{}, false
}

// requireEvidence fails unless declaration id exists and lists pos among its
// positions.
func requireEvidence(t *testing.T, inv *Inventory, id, pos string) {
	t.Helper()
	d, ok := declByID(inv, id)
	if !ok {
		t.Errorf("declaration %s not discovered", id)
		return
	}
	for _, p := range strings.Split(d.Pos, ", ") {
		if p == pos {
			return
		}
	}
	t.Errorf("%s: positions %q do not include the deployment occurrence %s", id, d.Pos, pos)
}

func requireNoIssues(t *testing.T, inv *Inventory) {
	t.Helper()
	if len(inv.Issues) > 0 {
		t.Fatalf("unexpected issues: %v", inv.Issues)
	}
}

func requireIssue(t *testing.T, inv *Inventory, sub string) {
	t.Helper()
	if !hasProblem(inv.Issues, sub) {
		t.Errorf("no issue contains %q; issues: %v", sub, inv.Issues)
	}
}

func requireOccurrence(t *testing.T, inv *Inventory, pos, name, resolution string) {
	t.Helper()
	for _, o := range inv.Deployments {
		if o.Pos == pos && o.Name == name && strings.Contains(o.Resolution, resolution) {
			return
		}
	}
	t.Errorf("no occurrence %s %s resolving to %q; got %+v", pos, name, resolution, inv.Deployments)
}

func TestDeploy_ComposeResolvesToTheDeclaredFlagAndEnv(t *testing.T) {
	inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": deployCompose}))
	requireNoIssues(t, inv)
	requireEvidence(t, inv, "flag:fx:default:-policy", "docker-compose.yml:13")
	requireEvidence(t, inv, "flag:fx:default:-ui-no-tls", "docker-compose.yml:14")
	requireEvidence(t, inv, "env:fx:FX_SECRET", "docker-compose.yml:11")
	requireOccurrence(t, inv, "docker-compose.yml:9", "/data", "holds /data/rules.json")
	requireOccurrence(t, inv, "docker-compose.yml:3", "clamav", "third-party image")
	for i := range inv.Decls {
		d := &inv.Decls[i]
		if d.Kind == KindDeploy {
			t.Errorf("a resolved occurrence became a new declaration: %s", d.ID())
		}
		if d.Kind == KindEnv && strings.Contains(d.Key, "CLAMAV") {
			t.Errorf("a third-party service's environment was attributed to the product: %s", d.ID())
		}
	}
}

func TestDeploy_DockerfileCMDAndENV(t *testing.T) {
	inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": deployDockerfile}))
	requireNoIssues(t, inv)
	requireEvidence(t, inv, "flag:fx:default:-port", "Dockerfile:10")
	requireEvidence(t, inv, "flag:fx:default:-policy", "Dockerfile:10")
	requireEvidence(t, inv, "env:fx:FX_SECRET", "Dockerfile:7")
	requireOccurrence(t, inv, "Dockerfile:3", "GOTOOLCHAIN", "build stage only")
	requireOccurrence(t, inv, "Dockerfile:8", "/data", "holds /data/policy.json")
	if _, ok := declByID(inv, "env:fx:GOTOOLCHAIN"); ok {
		t.Error("a build stage's ENV was attributed to the runtime image")
	}
}

func TestDeploy_SystemdExecStartAndEnvironment(t *testing.T) {
	unit := deployUnit + "Environment=\"TZ=UTC\"\nEnvironmentFile=-/etc/default/fx\n"
	inv := deployDiscover(t, deployFixture(t, map[string]string{"packaging/systemd/fx.service": unit}))
	requireNoIssues(t, inv)
	requireEvidence(t, inv, "flag:fx:default:-policy", "packaging/systemd/fx.service:5")
	requireEvidence(t, inv, "env:fx:FX_SECRET", "packaging/systemd/fx.service:6")
	// What no declaration covers is a new declaration, never dropped.
	requireEvidence(t, inv, "deploy:fx:env:TZ", "packaging/systemd/fx.service:7")
	requireEvidence(t, inv, "deploy:fx:env_file:/etc/default/fx", "packaging/systemd/fx.service:8")
}

const deployHACompose = `services:
  proxy:
    build: .
    environment:
      - HA_JOIN=${HA_JOIN:-}
      - HA_TOKEN=${HA_TOKEN:-}
    entrypoint: ["/bin/sh", "-c"]
    command:
      - |
        ARGS="-port 8080
          -policy /data/policy.json"
        if [ -n "$$HA_JOIN" ]; then
          if [ -z "$$HA_TOKEN" ]; then
            echo "HA_JOIN without HA_TOKEN" >&2
            exit 1
          fi
          ARGS="$$ARGS --ha-join $$HA_JOIN"
        fi
        exec ./fx $$ARGS
`

func TestDeploy_EntrypointScriptFlagsAndEnv(t *testing.T) {
	inv := deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": deployHACompose}))
	requireNoIssues(t, inv)
	requireEvidence(t, inv, "flag:fx:default:-port", "docker-compose.yml:10")
	requireEvidence(t, inv, "flag:fx:default:-policy", "docker-compose.yml:11")
	requireEvidence(t, inv, "flag:fx:default:-ha-join", "docker-compose.yml:17")
	// HA_JOIN reaches the product only as the -ha-join value: evidence for
	// that flag, not a new surface.
	requireEvidence(t, inv, "flag:fx:default:-ha-join", "docker-compose.yml:5")
	requireOccurrence(t, inv, "docker-compose.yml:5", "HA_JOIN", "entrypoint script passes it as flag:fx:default:-ha-join")
	// HA_TOKEN only feeds the script's guard: a genuine finding.
	d, ok := declByID(inv, "deploy:fx:env:HA_TOKEN")
	if !ok || !strings.Contains(d.Detail, "read only by the entrypoint script") {
		t.Errorf("HA_TOKEN not reported as script-only: %+v (found %v)", d, ok)
	}
}

// deployManifest claims every declaration the product itself makes, so the
// only problems an evaluation can report come from the artifacts.
const deployManifest = `version: 1
owners: ["platform"]
products:
  - component: fx
    module_dir: "."
    main: "example.com/fx"
capabilities:
  - id: baseline.fx
    class: unclassified
    owner: platform
    claims:
      - "flag:fx:default:-policy"
      - "flag:fx:default:-port"
      - "flag:fx:default:-ui-no-tls"
      - "flag:fx:default:-ha-join"
      - "env:fx:FX_SECRET"
`

func evaluateDeploy(t *testing.T, dir, manifest string) []string {
	t.Helper()
	in := RunInput{Repo: dir, Head: []byte(manifest), Today: testToday}
	return Evaluate(in, deployDiscover(t, dir)).Problems
}

// Positive control: every occurrence resolves to a claimed declaration.
func TestDeploy_ResolvedOccurrencesAddNoProblem(t *testing.T) {
	dir := deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": deployCompose,
		"packaging/systemd/fx.service": deployUnit})
	if ps := evaluateDeploy(t, dir, deployManifest); len(ps) > 0 {
		t.Fatalf("want sound, got %v", ps)
	}
	// Non-vacuity: the artifacts were read and resolved.
	inv := deployDiscover(t, dir)
	requireEvidence(t, inv, "flag:fx:default:-policy", "docker-compose.yml:13")
	requireEvidence(t, inv, "flag:fx:default:-policy", "Dockerfile:10")
	requireEvidence(t, inv, "flag:fx:default:-policy", "packaging/systemd/fx.service:5")
}

// Negative control: an undeclared flag in a Compose command IS reported, and
// so are an unread environment variable and a declared but unclaimed flag
// (with the artifact position in the message).
func TestDeploy_UndeclaredSettingsInComposeAreReported(t *testing.T) {
	compose := strings.Replace(deployCompose, `"-ui-no-tls",`, `"-ui-no-tls", "-no-such-flag", "x",`, 1)
	compose = strings.Replace(compose, "- FX_SECRET=${FX_SECRET:-}", "- FX_SECRET=${FX_SECRET:-}\n      - TZ=UTC", 1)
	dir := deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": compose})
	ps := evaluateDeploy(t, dir, strings.Replace(deployManifest, "      - \"flag:fx:default:-ui-no-tls\"\n", "", 1))
	for _, want := range []string{
		"discovery incomplete: deployment artifact docker-compose.yml:15 (service proxy) passes flag -no-such-flag to fx, which defines no such flag",
		`unclassified deploy "fx:env:TZ" at docker-compose.yml:12`,
		`unclassified flag "fx:default:-ui-no-tls" at docker-compose.yml:15, main.go:`,
	} {
		if !hasProblem(ps, want) {
			t.Errorf("missing problem %q; got %v", want, ps)
		}
	}
}

func TestDeploy_FailsClosed(t *testing.T) {
	svc := func(body string) map[string]string {
		return map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": "services:\n  proxy:\n    build: .\n" + body}
	}
	script := func(s string) map[string]string {
		return svc("    entrypoint: [\"/bin/sh\", \"-c\"]\n    command:\n      - |\n        " + strings.ReplaceAll(s, "\n", "\n        ") + "\n")
	}
	unit := func(svc string) map[string]string {
		return map[string]string{"packaging/systemd/fx.service": "[Service]\n" + svc + "\n"}
	}
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"malformed compose", map[string]string{"docker-compose.yml": "services:\n  proxy: [\n"}, "YAML does not parse"},
		{"compose anchor", svc("    environment: &e\n      - A=1\n"), "YAML Anchor is not modelled"},
		{"compose include", map[string]string{"docker-compose.yml": "include:\n  - other.yml\n"}, "include is not modelled"},
		{"unterminated quote", svc("    command: \"-policy 'x\"\n"), "unterminated ' quote"},
		{"positional argument", svc("    command: [\"serve\", \"-port\", \"1\"]\n"), "positional argument \"serve\""},
		{"interpolated flag name", svc("    command: [\"-${FLAG}\", \"1\"]\n"), "has no static name"},
		{"interpolated argument where a flag stands", svc("    command: [\"${EXTRA}\"]\n"), "only known at run time and stands where a flag would"},
		{"product-namespace image without a Dockerfile", map[string]string{"docker-compose.yml": "services:\n  p:\n    image: culvert/other:1\n"}, "no Dockerfile is known to build it"},
		{"interpolated image", map[string]string{"docker-compose.yml": "services:\n  p:\n    image: ${IMAGE}\n"}, "is interpolated"},
		{"override without base", map[string]string{"docker-compose.x.yml": "services:\n  proxy:\n    environment:\n      - A=1\n"}, "neither image nor build"},
		{"product service with configs", svc("    configs:\n      - cfg\n"), "configs (line 4) not modelled"},
		{"interpolated env name", svc("    environment:\n      - ${NAME}=1\n"), "is not static"},
		{"script command substitution", script("exec ./fx -port $(cat /p)"), "command substitution is not modelled"},
		{"script runs another program", script("chown x /data\nexec ./fx"), "runs \"chown\""},
		{"script parameter operator", script("exec ./fx -port $${P:-1}"), "parameter expansion"},
		{"script starts no product", script("echo hi"), "starts no product binary"},
		{"script quoted splice", script("A=\"-port 1\"\nexec ./fx \"$$A\""), "quoted or joined"},
		{"service runs a non-product", svc("    entrypoint: [\"/usr/bin/other\"]\n"), "starts \"/usr/bin/other\", which is not a product binary"},
		{"dockerfile malformed exec form", map[string]string{"Dockerfile": "FROM a\nENTRYPOINT [\"./fx\"\n"}, "is not a JSON list"},
		{"dockerfile runtime is not the product", map[string]string{"Dockerfile": "FROM a\nENTRYPOINT [\"./other\"]\n"}, "which is not a product binary"},
		{"dockerfile SHELL", map[string]string{"Dockerfile": "FROM a\nSHELL [\"/bin/bash\", \"-c\"]\nCMD ./fx\n"}, "SHELL is not modelled"},
		{"dockerfile unclosed heredoc", map[string]string{"Dockerfile": "FROM a\nRUN <<EOF\necho\n"}, "never closed"},
		{"unit shell operator", unit("ExecStart=/usr/local/bin/fx -port 1; rm -rf /"), "not modelled in a unit command line"},
		{"unit malformed line", unit("ExecStart"), "is not Key=Value"},
		{"unit without ExecStart", unit("Environment=A=1"), "no ExecStart"},
		{"unit starts a non-product", unit("ExecStart=/usr/bin/other -x"), "which is not a product binary"},
		{"control character", map[string]string{"docker-compose.yml": "services:\n  p:\n    image: a\x01\n"}, "control character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := deployDiscover(t, deployFixture(t, tc.files))
			requireIssue(t, inv, tc.want)
		})
	}
}

func TestDeploy_SymlinkedArtifactIsRefused(t *testing.T) {
	dir := deployFixture(t, map[string]string{"real.yml": deployCompose})
	if err := os.Symlink(filepath.Join(dir, "real.yml"), filepath.Join(dir, "docker-compose.yml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	requireIssue(t, deployDiscover(t, dir), "docker-compose.yml is not a regular file (a symlink is not followed)")

	// A symlinked scan root, or a build context reached through a symlinked
	// directory, is refused too: nothing outside the checkout is read.
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "systemd", "fx.service"), deployUnit)
	writeFile(t, filepath.Join(outside, "Dockerfile"), deployDockerfile)
	dir = deployFixture(t, map[string]string{"docker-compose.yml": "services:\n  proxy:\n    build: ctx\n"})
	if err := os.Symlink(outside, filepath.Join(dir, "packaging")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "ctx")); err != nil {
		t.Fatal(err)
	}
	inv := deployDiscover(t, dir)
	requireIssue(t, inv, "packaging is not a directory (a symlink is not followed)")
	requireIssue(t, inv, `build Dockerfile "ctx/Dockerfile" is not a file in the checkout`)
}

// Test fixtures and docs are not shipped artifacts: only the root and
// packaging/ and deploy/ are in scope.
func TestDeploy_ScopeExcludesUnshippedTrees(t *testing.T) {
	bad := "services:\n  p:\n    image: culvert/other:1\n"
	inv := deployDiscover(t, deployFixture(t, map[string]string{"test/e2e/docker-compose.yml": bad, "docs/Dockerfile": "FROM a\nENTRYPOINT [\"./other\"]\n"}))
	requireNoIssues(t, inv)
	if len(inv.Deployments) != 0 {
		t.Errorf("unshipped artifacts were scanned: %+v", inv.Deployments)
	}
	inv = deployDiscover(t, deployFixture(t, map[string]string{"deploy/x/docker-compose.yml": bad}))
	requireIssue(t, inv, "no Dockerfile is known to build it")
}

func TestProductFlags_GoFlagSyntax(t *testing.T) {
	toks := func(ss ...string) []argTok {
		out := make([]argTok, len(ss))
		for i, s := range ss {
			out[i] = argTok{text: s, line: 1}
		}
		return out
	}
	// ui-no-tls is boolean, "undefined" is not defined, every other flag
	// takes the next token whatever it looks like (Go reads "-x -y" as
	// x="-y"), and parsing stops at an undefined flag as Go's does.
	takes := func(n string) flagArity {
		switch n {
		case "ui-no-tls":
			return flagBool
		case "undefined":
			return flagStops
		}
		return flagValue
	}
	uses, err := productFlags(toks("--port=1", "-ui-no-tls", "-policy", "p", "-x", "-y", "-ui-no-tls=false", "-undefined", "plain", "--", "z"), takes)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, u := range uses {
		got = append(got, u.name+"="+u.value)
	}
	if strings.Join(got, " ") != "port=1 ui-no-tls= policy=p x=-y ui-no-tls=false undefined=" {
		t.Errorf("got %v", got)
	}
	for _, bad := range [][]argTok{
		toks("--", "-x"), toks("---x"), toks("-=x"), toks("plain"),
		toks("-ui-no-tls", "false"),         // a boolean flag takes no value: "false" is positional
		toks("-ui-no-tls", "\x01EXTRA\x02"), // ... and a run-time token after it stands where a flag would
		toks("-policy"),                     // a value-taking flag with nothing after it
		toks("-policy", "\x03ARGS\x04"),     // a word-split script variable as the value
	} {
		if _, err := productFlags(bad, takes); err == nil {
			t.Errorf("%v: want an error", bad)
		}
	}
}

func TestDeployHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"culvert/proxy:pinned": "culvert/proxy", "quay.io/coreos/etcd:v3": "coreos/etcd", "localhost:5000/a/b@sha256:x": "a/b",
		"docker.io/library/alpine:3": "alpine", "clamav/clamav": "clamav/clamav",
	} {
		if got := imageRepo(in); got != want {
			t.Errorf("imageRepo(%q) = %q, want %q", in, got, want)
		}
	}
	for v, want := range map[string]bool{"/data/x": true, "/data": true, "/database": false, "unix:///run/m/s.sock": false, "/x/data": false} {
		target := "/data"
		if strings.HasPrefix(v, "unix") {
			target = "/run/m/s.sock/"
			want = true
		}
		if got := pathUnder(v, target); got != want {
			t.Errorf("pathUnder(%q, %q) = %v", v, target, got)
		}
	}
	got, err := composeInterpolate("a$$b ${X:-${Y}} $Z $", 1)
	if err != nil || got != "a$b "+markOpaque+" "+markOpaque+" $" {
		t.Errorf("composeInterpolate = %q, %v", got, err)
	}
}
