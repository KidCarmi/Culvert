package surface

// Fail-open cases the adversarial review of the deployment channel found
// (ADR-0066 §16.7). Each one used to resolve as checked, or be skipped,
// while the artifact could hand the product something the analyser did not
// see; each must now be an issue. Every refusal has a control beside it
// that the same construct, written the way the analyser does model, still
// resolves cleanly.

import (
	"strings"
	"testing"
)

// composeWith is the fixture Dockerfile plus one Compose file.
func composeWith(compose string) map[string]string {
	return map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": compose}
}

// LOW-1: Go's flag package never reads the token after a boolean flag as
// its value, so "-ui-no-tls false" stops parsing at the positional "false"
// and the product refuses everything after it; the analyser read "false"
// as the flag's value and went on resolving flags Go never reaches.
func TestDeploy_BooleanFlagTakesNoValue(t *testing.T) {
	t.Run("positional after a boolean flag", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, composeWith("services:\n  proxy:\n    build: .\n    command: [\"-ui-no-tls\", \"false\", \"-port\", \"1\"]\n")))
		requireIssue(t, inv, `positional argument "false"`)
	})
	t.Run("run-time token after a boolean flag", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, composeWith("services:\n  proxy:\n    build: .\n    command: [\"-ui-no-tls\", \"${EXTRA_FLAGS}\"]\n")))
		requireIssue(t, inv, "is only known at run time and stands where a flag would")
	})
	t.Run("value-taking flag with nothing after it", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, composeWith("services:\n  proxy:\n    build: .\n    command: [\"-ui-no-tls\", \"-policy\"]\n")))
		requireIssue(t, inv, "flag -policy takes a value and no argument follows it")
	})
	t.Run("a value that looks like a flag is the value", func(t *testing.T) {
		// Go reads "-policy -ui-no-tls" as policy="-ui-no-tls", so
		// -ui-no-tls is not set there.
		inv := deployDiscover(t, deployFixture(t, composeWith("services:\n  proxy:\n    build: .\n    command: [\"-policy\", \"-ui-no-tls\"]\n")))
		requireNoIssues(t, inv)
		for _, o := range inv.Deployments {
			if o.Pos == "docker-compose.yml:4" && o.Name == "-ui-no-tls" {
				t.Errorf("the value of -policy was read as a flag: %+v", o)
			}
		}
		requireOccurrence(t, inv, "docker-compose.yml:4", "-policy", "flag:fx:default:-policy")
	})
	t.Run("control: -flag=value on a boolean flag", func(t *testing.T) {
		inv := deployDiscover(t, deployFixture(t, composeWith("services:\n  proxy:\n    build: .\n    command: [\"-ui-no-tls=false\", \"-port\", \"1\"]\n")))
		requireNoIssues(t, inv)
		requireEvidence(t, inv, "flag:fx:default:-port", "docker-compose.yml:4")
	})
	t.Run("a Var flag whose value has IsBoolFlag is boolean", func(t *testing.T) {
		main := strings.Replace(deployMain, "\tflag.Parse()", "\tflag.Var(&confirm{}, \"confirm\", \"confirm\")\n\tflag.Parse()", 1) +
			"\ntype confirm struct{ set bool }\n\nfunc (c *confirm) String() string   { return \"\" }\nfunc (c *confirm) Set(string) error { c.set = true; return nil }\nfunc (c *confirm) IsBoolFlag() bool { return true }\n"
		files := composeWith("services:\n  proxy:\n    build: .\n    command: [\"-confirm\", \"yes\"]\n")
		files["main.go"] = main
		requireIssue(t, deployDiscover(t, fxModule(t, files)), `positional argument "yes"`)
	})
}

// LOW-1 (D17): bash reads $'...' with backslash escapes, so the word after
// the boolean flag below is "-no-such-flag" to bash but "$-no-such-flag"
// to the analyser.
func TestDeploy_ShellDollarQuotingIsRefused(t *testing.T) {
	for _, q := range []string{"$$'-no-such-flag'", `$$"-no-such-flag"`} {
		compose := "services:\n  proxy:\n    build: .\n    entrypoint: [\"/bin/bash\", \"-c\"]\n    command:\n      - |\n        exec ./fx -ui-no-tls " + q + "\n"
		requireIssue(t, deployDiscover(t, deployFixture(t, composeWith(compose))), "quoting is not modelled")
	}
}

// MED-4: a script variable the script reads before it first assigns it
// unconditionally still holds whatever the environment gave it, and that
// value was spliced into the product's argv unseen.
func TestDeploy_EnvironmentSeededScriptVariable(t *testing.T) {
	script := func(body string) map[string]string {
		lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
		return composeWith("services:\n  proxy:\n    build: .\n    environment:\n      - ARGS=-no-such-flag\n    entrypoint: [\"/bin/sh\", \"-c\"]\n    command:\n      - |\n        " +
			strings.Join(lines, "\n        ") + "\n")
	}
	const seeded = "can still hold its value from the environment"
	cases := map[string]string{
		"self-reference":                   "ARGS=\"$$ARGS -port 1\"\nexec ./fx $$ARGS\n",
		"assigned only inside an if":       "if [ -n \"$$X\" ]; then\n  ARGS=\"-port 1\"\nfi\nexec ./fx $$ARGS\n",
		"assigned only after && ":          "[ -n \"$$X\" ] && ARGS=\"-port 1\"\nexec ./fx $$ARGS\n",
		"read before it is assigned":       "exec ./fx $$ARGS\nARGS=\"-port 1\"\n",
		"through another variable":         "A=\"-policy /p $$ARGS\"\nARGS=\"-port 1\"\nexec ./fx $$A\n",
		"a command prefix does not assign": "ARGS=\"-port 1\" true\nexec ./fx $$ARGS\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			requireIssue(t, deployDiscover(t, deployFixture(t, script(body))), seeded)
		})
	}
	t.Run("seeded from the image's ENV", func(t *testing.T) {
		files := map[string]string{
			"Dockerfile":         "FROM alpine:3\nENV ARGS=-no-such-flag\nENTRYPOINT [\"./fx\"]\n",
			"docker-compose.yml": "services:\n  proxy:\n    build: .\n    entrypoint: [\"/bin/sh\", \"-c\"]\n    command:\n      - |\n        ARGS=\"$$ARGS -port 1\"\n        exec ./fx $$ARGS\n",
		}
		requireIssue(t, deployDiscover(t, deployFixture(t, files)), seeded)
	})
	t.Run("control: unconditional first assignment, then conditional appends", func(t *testing.T) {
		body := "ARGS=\"-port 1\"\nif [ -n \"$$P\" ]; then\n  ARGS=\"$$ARGS -policy $$P\"\nfi\n[ -n \"$$J\" ] && ARGS=\"$$ARGS -ha-join $$J\"\nexec ./fx $$ARGS\n"
		inv := deployDiscover(t, deployFixture(t, script(body)))
		if hasProblem(inv.Issues, seeded) {
			t.Fatalf("an unconditionally initialised variable was reported as seeded: %v", inv.Issues)
		}
		requireEvidence(t, inv, "flag:fx:default:-ha-join", "docker-compose.yml:13")
	})
}

// LOW-3: commands a product container or unit runs besides its main start.
func TestDeploy_ProbesAndWrappersAreResolved(t *testing.T) {
	t.Run("compose healthcheck CMD starting the product", func(t *testing.T) {
		compose := "services:\n  proxy:\n    build: .\n    healthcheck:\n      test: [\"CMD\", \"./fx\", \"-no-such-flag\"]\n"
		requireIssue(t, deployDiscover(t, deployFixture(t, composeWith(compose))), "(service proxy healthcheck) passes flag -no-such-flag to fx")
	})
	t.Run("compose healthcheck shell naming the product", func(t *testing.T) {
		for _, test := range []string{"[\"CMD-SHELL\", \"./fx -no-such-flag || exit 1\"]", "\"/usr/local/bin/fx -no-such-flag\""} {
			compose := "services:\n  proxy:\n    build: .\n    healthcheck:\n      test: " + test + "\n"
			requireIssue(t, deployDiscover(t, deployFixture(t, composeWith(compose))), `names product binary "fx"`)
		}
	})
	t.Run("compose healthcheck handing the product to another command", func(t *testing.T) {
		compose := "services:\n  proxy:\n    build: .\n    healthcheck:\n      test: [\"CMD\", \"timeout\", \"5\", \"./fx\", \"-no-such-flag\"]\n"
		requireIssue(t, deployDiscover(t, deployFixture(t, composeWith(compose))), `names product binary "fx"`)
	})
	t.Run("Dockerfile HEALTHCHECK starting the product", func(t *testing.T) {
		df := "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nHEALTHCHECK --interval=30s CMD [\"./fx\", \"-no-such-flag\"]\n"
		requireIssue(t, deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": df})), "(stage #0 HEALTHCHECK) passes flag -no-such-flag to fx")
	})
	t.Run("control: probes that start no product", func(t *testing.T) {
		df := "FROM alpine:3\nENTRYPOINT [\"./fx\"]\nHEALTHCHECK --interval=30s --timeout=5s \\\n  CMD [\"/bin/sh\", \"-c\", \"wget -qO- http://localhost:8080/health || exit 1\"]\n"
		compose := "services:\n  proxy:\n    build: .\n    healthcheck:\n      test: [\"CMD\", \"wget\", \"-qO-\", \"http://localhost:8080/health\"]\n" +
			"  other:\n    build: .\n    healthcheck:\n      test: [\"NONE\"]\n"
		requireNoIssues(t, deployDiscover(t, deployFixture(t, map[string]string{"Dockerfile": df, "docker-compose.yml": compose})))
	})
	t.Run("unit Exec line through env", func(t *testing.T) {
		unit := "[Service]\nExecStartPre=/usr/bin/env UNCLAIMED_W=1 /usr/local/bin/fx -no-such-flag\nExecStart=/usr/local/bin/fx -port 1\n"
		inv := deployDiscover(t, deployFixture(t, map[string]string{"packaging/systemd/fx.service": unit}))
		requireIssue(t, inv, "([Service] ExecStartPre) passes flag -no-such-flag to fx")
		requireOccurrence(t, inv, "packaging/systemd/fx.service:2", "UNCLAIMED_W", "deploy:fx:env:UNCLAIMED_W")
	})
	t.Run("env options are refused", func(t *testing.T) {
		unit := "[Service]\nExecStart=/usr/bin/env -i /usr/local/bin/fx -port 1\n"
		requireIssue(t, deployDiscover(t, deployFixture(t, map[string]string{"packaging/systemd/fx.service": unit})), `env option "-i" is not modelled`)
	})
	t.Run("control: env wrapper resolves like a direct start", func(t *testing.T) {
		unit := "[Service]\nExecStart=/usr/bin/env FX_SECRET=x /usr/local/bin/fx -port 1\n"
		inv := deployDiscover(t, deployFixture(t, map[string]string{"packaging/systemd/fx.service": unit}))
		requireNoIssues(t, inv)
		requireEvidence(t, inv, "env:fx:FX_SECRET", "packaging/systemd/fx.service:2")
		requireEvidence(t, inv, "flag:fx:default:-port", "packaging/systemd/fx.service:2")
	})
	t.Run("socket unit", func(t *testing.T) {
		files := map[string]string{"packaging/systemd/fx.socket": "[Socket]\nListenStream=8080\nExecStartPre=/usr/local/bin/fx -no-such-flag\n"}
		requireIssue(t, deployDiscover(t, deployFixture(t, files)), "([Socket] ExecStartPre) passes flag -no-such-flag to fx")
		files = map[string]string{"packaging/systemd/fx.socket.d/x.conf": "[Socket]\nExecStartPre=/usr/local/bin/fx\n"}
		requireIssue(t, deployDiscover(t, deployFixture(t, files)), "fx.socket.d: systemd drop-in directories are not modelled")
	})
	t.Run("control: socket unit without a product command", func(t *testing.T) {
		files := map[string]string{"packaging/systemd/fx.socket": "[Socket]\nListenStream=8080\n"}
		requireNoIssues(t, deployDiscover(t, deployFixture(t, files)))
	})
}

// MED-1: a runtime stage built FROM a product image inherits that image's
// ENTRYPOINT, CMD and ENV, which this Dockerfile does not show.
func TestDeploy_StageFromAProductImageIsRefused(t *testing.T) {
	stage := func(from string) map[string]string {
		return map[string]string{"Dockerfile": "ARG BASE=alpine:3\nFROM " + from + "\nENTRYPOINT [\"./fx\"]\nCMD [\"-port\", \"1\"]\n"}
	}
	for _, from := range []string{"culvert/proxy:1", "ghcr.io/kidcarmi/culvert-edge:2", "${BASE}"} {
		requireIssue(t, deployDiscover(t, deployFixture(t, stage(from))), "the ENTRYPOINT, CMD and ENV it inherits from that image are not modelled")
	}
	// Control: the same stage FROM a third-party image resolves.
	inv := deployDiscover(t, deployFixture(t, stage("alpine:3")))
	requireNoIssues(t, inv)
	requireEvidence(t, inv, "flag:fx:default:-port", "Dockerfile:4")
}

// D20: Compose keeps a base service's command after an override file's new
// entrypoint, so the two are one argv the analyser did not join. Here each
// part resolves alone, but the joined "./fx -ui-no-tls /data/p" stops at a
// positional argument.
func TestDeploy_OverrideEntrypointOverBaseCommandIsRefused(t *testing.T) {
	files := map[string]string{
		"Dockerfile":                  "FROM alpine:3\nENTRYPOINT [\"./fx\", \"-policy\"]\nCMD [\"/p\"]\n",
		"docker-compose.yml":          "services:\n  proxy:\n    build: .\n    command: [\"/data/p\"]\n",
		"docker-compose.override.yml": "services:\n  proxy:\n    entrypoint: [\"./fx\", \"-ui-no-tls\"]\n",
	}
	requireIssue(t, deployDiscover(t, deployFixture(t, files)), "an override service that sets entrypoint without command is not modelled")
	// Control: an override that sets both is one argv of its own.
	files["docker-compose.override.yml"] = "services:\n  proxy:\n    entrypoint: [\"./fx\", \"-ui-no-tls\"]\n    command: [\"-port\", \"1\"]\n"
	requireNoIssues(t, deployDiscover(t, deployFixture(t, files)))
}
