package surface

// Installer channel (discover_installer.go): a product installer's env
// knobs, prompts, product invocations and environment-file writes resolve to
// the declarations Go discovery found or become installer declarations;
// whatever the channel cannot read is an issue, never a silent skip.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// installerMain is a product with default flags, a subcommand with its own
// flag set, and one env read.
const installerMain = `package main

import (
	"flag"
	"os"
)

func resolve(args []string) {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.String("channel", "stable", "release channel")
	fs.Bool("print", false, "print the decision")
	_ = fs.Parse(args)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "resolve" {
		resolve(os.Args[2:])
		return
	}
	flag.String("port", "8080", "listen port")
	flag.Bool("ui-no-tls", false, "plain HTTP admin UI")
	flag.Parse()
	_ = os.Getenv("CULVERT_SECRET")
}
`

// installerScript exercises every modelled construct.
const installerScript = `#!/usr/bin/env bash
set -euo pipefail
INSTALL_DIR="${CULVERT_DIR:-/srv/fx}"
MODE="${MODE:-auto}"
if [ -n "${CULVERT_SKIP_VERIFY:-}" ]; then echo "verification skipped"; fi
if [ -z "${CULVERT_SECRET:-}" ]; then :; fi
env_put() {
  local var="$1" val="$2" file="$3"
  printf '%s=%s\n' "$var" "$val" >>"$file"
}
env_put_required() {
  local var="$1" val="$2" file="$3"
  env_put "$var" "$val" "$file"
}
is_set() {
  local name="$1"
  [[ -n "${!name:-}" ]]
}
is_set CULVERT_TOKEN && echo "token set"
env_put_required CULVERT_SECRET "x" "$INSTALL_DIR/.env"
env_put CULVERT_CHANNEL "stable" "$INSTALL_DIR/.env"
read -rp "Proceed? " answer </dev/tty
while IFS= read -r line; do echo "$line"; done <"$INSTALL_DIR/list"
printf 'a\n' | while read -r piped; do echo "$piped"; done
read -ra parts <<<"a b"
echo "$MODE $answer ${parts[0]}"
sudo -u fx fx --port 8080 -ui-no-tls
cmd=(fx resolve --channel stable)
cmd+=(--print)
CULVERT_SECRET=y "${cmd[@]}"
docker run --rm -e CULVERT_SECRET "culvert/fx:1" -port 9
command -v fx >/dev/null
`

func installerFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	all := map[string]string{"main.go": installerMain}
	for k, v := range files {
		all[k] = v
	}
	return fxModule(t, all)
}

func installerDiscover(t *testing.T, dir string) *Inventory {
	t.Helper()
	inv, err := Discover(dir, fxProduct, testOptions())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	return inv
}

func requireInstallerOcc(t *testing.T, inv *Inventory, pos, name, resolution string) {
	t.Helper()
	for _, o := range inv.Installers {
		if o.Pos == pos && o.Name == name && strings.Contains(o.Resolution, resolution) {
			return
		}
	}
	t.Errorf("no installer occurrence %s %s resolving to %q; got %+v", pos, name, resolution, inv.Installers)
}

// installerManifest claims every declaration the positive fixture yields.
const installerManifest = `version: 1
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
      - "flag:fx:default:-port"
      - "flag:fx:default:-ui-no-tls"
      - "flag:fx:main.resolve:-channel"
      - "flag:fx:main.resolve:-print"
      - "env:fx:CULVERT_SECRET"
      - "installer:fx:env:CULVERT_DIR"
      - "installer:fx:env:MODE"
      - "installer:fx:env:CULVERT_SKIP_VERIFY"
      - "installer:fx:env:CULVERT_TOKEN"
      - "installer:fx:writes_env:CULVERT_CHANNEL"
      - "installer:fx:prompt:answer"
`

// Positive control: every construct resolves, nothing is an issue, and the
// contract that claims the result is sound.
func TestInstaller_ResolvesKnobsPromptsInvocationsAndWrites(t *testing.T) {
	dir := installerFixture(t, map[string]string{"scripts/install.sh": installerScript})
	inv := installerDiscover(t, dir)
	requireNoIssues(t, inv)
	const s = "scripts/install.sh:"
	for _, c := range []struct{ pos, name, res string }{
		{s + "3", "CULVERT_DIR", "installer:fx:env:CULVERT_DIR (NEW"},
		{s + "4", "MODE", "installer:fx:env:MODE (NEW: the installer defaults it from the environment)"},
		{s + "5", "CULVERT_SKIP_VERIFY", "installer:fx:env:CULVERT_SKIP_VERIFY (NEW"},
		{s + "6", "CULVERT_SECRET", "env:fx:CULVERT_SECRET"},
		{s + "19", "CULVERT_TOKEN", "installer:fx:env:CULVERT_TOKEN (NEW"},       // through ${!name}
		{s + "20", "CULVERT_SECRET", "env:fx:CULVERT_SECRET"},                    // writes_env through env_put_required
		{s + "21", "CULVERT_CHANNEL", "installer:fx:writes_env:CULVERT_CHANNEL"}, // writes_env, unread by the product
		{s + "22", "answer", "installer:fx:prompt:answer"},
		{s + "27", "-port", "flag:fx:default:-port"},
		{s + "27", "-ui-no-tls", "flag:fx:default:-ui-no-tls"},
		{s + "28", "-channel", "flag:fx:main.resolve:-channel"},
		{s + "29", "-print", "flag:fx:main.resolve:-print"},
		{s + "30", "CULVERT_SECRET", "env:fx:CULVERT_SECRET"}, // set on the product start
		{s + "31", "-port", "flag:fx:default:-port"},          // docker run of a product image
		{s + "31", "CULVERT_SECRET", "env:fx:CULVERT_SECRET"}, // docker run -e
	} {
		requireInstallerOcc(t, inv, c.pos, c.name, c.res)
	}
	// Non-interactive reads (redirected, piped, here-string) are not prompts;
	// standard and internal variables are not knobs.
	for _, o := range inv.Installers {
		if o.Name == "line" || o.Name == "piped" || o.Name == "parts" || o.Name == "INSTALL_DIR" || o.Name == "var" {
			t.Errorf("%s %s is not an installer setting: %+v", o.Setting, o.Name, o)
		}
	}
	requireEvidence(t, inv, "flag:fx:main.resolve:-channel", s+"28")
	in := RunInput{Repo: dir, Head: []byte(installerManifest), Today: testToday}
	if ps := Evaluate(in, inv).Problems; len(ps) > 0 {
		t.Fatalf("want sound, got %v", ps)
	}
}

// Negative control (adversarial): an installer that starts reading a new
// knob produces a declaration the manifest does not claim.
func TestInstaller_NewKnobIsReported(t *testing.T) {
	script := strings.Replace(installerScript, `MODE="${MODE:-auto}"`, `MODE="${MODE:-auto}"`+"\n"+`NEW="${CULVERT_NEW_KNOB:-x}"`, 1)
	dir := installerFixture(t, map[string]string{"scripts/install.sh": script})
	inv := installerDiscover(t, dir)
	requireNoIssues(t, inv)
	in := RunInput{Repo: dir, Head: []byte(installerManifest), Today: testToday}
	ps := Evaluate(in, inv).Problems
	if !hasProblem(ps, `unclassified installer "fx:env:CULVERT_NEW_KNOB" at scripts/install.sh:5`) {
		t.Fatalf("an unclaimed installer knob is not reported: %v", ps)
	}
}

// Negative controls: everything the channel cannot read with certainty fails
// closed.
func TestInstaller_FailsClosed(t *testing.T) {
	const head = "#!/bin/sh\nset -eu\n"
	cases := []struct{ name, script, want string }{
		{"unparseable script", head + "if then fi\n", "scripts/install.sh does not parse as a shell script"},
		{"unterminated quote", head + "echo \"open\n", "scripts/install.sh does not parse as a shell script"},
		{"no shell interpreter line", "#!/usr/bin/env python3\nprint(1)\n", "is not an sh, bash or dash interpreter line"},
		{"eval", head + "eval \"$CMD\"\n", "scripts/install.sh:3: eval runs text built at run time"},
		{"indirect expansion of a non-parameter", head + "n=CULVERT_X\necho \"${!n}\"\n", "${!n} reads the variable whose name n holds"},
		{"indirect expansion at the top level", head + "echo \"${!1}\"\n", "${!1} reads the variable whose name 1 holds"},
		{"prefix enumeration", head + "echo \"${!CULVERT_*}\"\n", "expands the names of every variable starting \"CULVERT_\""},
		{"source of another file", head + ". ./lib.sh\n", "scripts/install.sh:3: . of another file is not modelled"},
		{"source of a computed path", head + "source \"$LIB\"\n", "source of another file is not modelled"},
		{"nameref", "#!/bin/bash\nf() { local -n ref=\"$1\"; echo \"$ref\"; }\n", "declares a name reference"},
		{"computed read target", head + "read -r \"$v\"\n", "read into a computed variable name"},
		{"computed printf -v target", "#!/bin/bash\nprintf -v \"$v\" '%s' x\n", "printf with a computed variable name"},
		{"computed declare name", "#!/bin/bash\nexport \"$v\"\n", "export with a computed variable name"},
		{"computed sh -c script", head + "sh -c \"$script\"\n", "sh -c runs a computed script"},
		{"computed env writer name", "#!/bin/bash\nenv_put() { printf '%s=%s\\n' \"$1\" \"$2\" >>.env; }\nenv_put \"$name\" v\n",
			"env_put is given a computed variable name as argument 1"},
		{"unknown product flag", head + "fx -port 1 -no-such-flag\n", "passes flag -no-such-flag to fx (flag set default), which defines no such flag"},
		{"unknown subcommand flag", head + "fx resolve --nope\n", "passes flag -nope to fx (flag set main.resolve), which defines no such flag"},
		{"computed word at a flag position", head + "fx -port 1 $EXTRA\n", "has a computed word at a flag position"},
		{"unknown array at a flag position", "#!/bin/bash\nfx \"${extra[@]}\"\n", "expands an array the script never assigns"},
		{"unmodelled docker run option", head + "docker run --foo culvert/fx -port 1\n", "docker run option --foo is not modelled"},
		{"computed docker image", head + "docker run --rm \"$(pick)\" -port 1\n", "docker run of an image the script computes"},
		{"product image under another entrypoint", head + "docker run --entrypoint sh culvert/fx -c x\n", "is run with --entrypoint \"sh\""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := installerFixture(t, map[string]string{"scripts/install.sh": c.script})
			requireIssue(t, installerDiscover(t, dir), c.want)
		})
	}
}

// An array that rebuilds itself ("cmd=(… "${cmd[@]}" …)") keeps every word
// it adds: words before the self-reference must form a modelled wrapper
// command, and words after it are product arguments that are validated as
// flags. A function-local array is expanded in its own function's scope.
// Each fail-open case has a passing twin, so the fix does not just add
// issues.
func TestInstaller_ArrayRebuildsAndScopes(t *testing.T) {
	const head = "#!/bin/bash\nset -eu\n"
	t.Run("fail closed", func(t *testing.T) {
		cases := []struct{ name, script, want string }{
			{"word after the self-reference", head + "cmd=(fx -port 1)\ncmd=(\"${cmd[@]}\" --no-such-flag)\n\"${cmd[@]}\"\n",
				"scripts/install.sh:4 passes flag -no-such-flag to fx (flag set default)"},
			{"unmodelled wrapper before the self-reference", head + "cmd=(fx -port 1)\ncmd=(strace -f \"${cmd[@]}\")\n\"${cmd[@]}\"\n",
				"scripts/install.sh:4: array cmd is rebuilt with words before its own value that are not a modelled wrapper command"},
			{"flag before the self-reference", head + "cmd=(fx -port 1)\ncmd=(--bad \"${cmd[@]}\")\n\"${cmd[@]}\"\n",
				"array cmd is rebuilt with words before its own value that are not a modelled wrapper command"},
			{"rebuild before any product start", head + "cmd=(timeout 5 \"${cmd[@]}\")\ncmd+=(fx -port 1)\n\"${cmd[@]}\"\n",
				"array cmd is rebuilt from its own value before it is assigned"},
			{"self-reference that is not the whole array", head + "cmd=(fx -port 1)\ncmd=(\"${cmd[0]}\" --no-such-flag)\n\"${cmd[@]}\"\n",
				"array cmd is rebuilt from part of its own value"},
			{"two self-references", head + "cmd=(fx -port 1)\ncmd=(\"${cmd[@]}\" \"${cmd[@]}\")\n\"${cmd[@]}\"\n",
				"array cmd is rebuilt from its own value more than once"},
			{"flag array rebuilt with a word after it", head + "extra=(-port 1)\nextra=(\"${extra[@]}\" -no-such-flag)\nfx \"${extra[@]}\"\n",
				"passes flag -no-such-flag to fx (flag set default)"},
			{"local array shadows a global one", head + "extra=(-port 1)\nf() { local -a extra=(-no-such-flag); fx \"${extra[@]}\"; }\nf\n",
				"scripts/install.sh:4 passes flag -no-such-flag to fx (flag set default)"},
			{"local array declared before it is assigned", head + "extra=(-port 1)\nf() {\n  local extra\n  extra=(-no-such-flag)\n  fx \"${extra[@]}\"\n}\nf\n",
				"passes flag -no-such-flag to fx (flag set default)"},
			{"function adds to a global array", head + "extra=(-port 1)\nf() { extra+=(-no-such-flag); }\nf\nfx \"${extra[@]}\"\n",
				"passes flag -no-such-flag to fx (flag set default)"},
			{"function-local product argv", head + "cmd=(fx -port 1)\nf() { local -a cmd=(fx -no-such-flag); \"${cmd[@]}\"; }\nf\n",
				"passes flag -no-such-flag to fx (flag set default)"},
			{"array another function's local may hold", head + "f() { local -a extra=(-port 1); g; fx \"${extra[@]}\"; }\ng() { extra+=(-no-such-flag); }\nf\n",
				"array extra is assigned in g without local while f declares it local"},
			{"array another function's local may hold, read", head + "f() { local -a extra=(-no-such-flag); g; }\ng() { fx \"${extra[@]}\"; }\nextra=(-port 1)\nf\n",
				"array extra is used in g without local while f declares it local"},
			{"element assignment", head + "extra=(-port 1)\nextra[2]=-no-such-flag\nfx \"${extra[@]}\"\n",
				"scripts/install.sh:4: array extra is assigned by an element assignment"},
			{"read -a", head + "extra=(-port 1)\nread -ra extra <<<\"$X\"\nfx \"${extra[@]}\"\n",
				"scripts/install.sh:4: array extra is assigned by read -a"},
			{"mapfile", head + "extra=(-port 1)\nmapfile -t extra <list\nfx \"${extra[@]}\"\n",
				"scripts/install.sh:4: array extra is assigned by mapfile"},
			{"slice of an array", head + "extra=(-port -no-such-flag)\nfx \"${extra[@]:1}\"\n",
				"has a computed word at a flag position"},
			{"branches assign different values", head + "if x; then extra=(-port 1); else extra=(-no-such-flag); fi\nfx \"${extra[@]}\"\n",
				"passes flag -no-such-flag to fx (flag set default)"},
			{"product argv reassigned", head + "cmd=(fx -port 1)\ncmd=(fx -no-such-flag)\n\"${cmd[@]}\"\n",
				"passes flag -no-such-flag to fx (flag set default)"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := installerFixture(t, map[string]string{"scripts/install.sh": c.script})
				requireIssue(t, installerDiscover(t, dir), c.want)
			})
		}
	})
	t.Run("resolve", func(t *testing.T) {
		const s = "scripts/install.sh:"
		cases := []struct{ name, script, pos, flag, res string }{
			{"timeout wrapper before the self-reference", head + "cmd=(fx -port 1)\ncmd=(timeout 120 \"${cmd[@]}\")\n\"${cmd[@]}\"\n",
				s + "3", "-port", "flag:fx:default:-port"},
			{"valid word after the self-reference", head + "cmd=(fx -port 1)\ncmd=(\"${cmd[@]}\" -ui-no-tls)\n\"${cmd[@]}\"\n",
				s + "4", "-ui-no-tls", "flag:fx:default:-ui-no-tls"},
			{"flag array rebuilt with a valid word", head + "extra=(-port 1)\nextra=(\"${extra[@]}\" -ui-no-tls)\nfx \"${extra[@]}\"\n",
				s + "4", "-ui-no-tls", "flag:fx:default:-ui-no-tls"},
			{"function-local flag array", head + "f() { local -a extra=(-port 1); fx \"${extra[@]}\"; }\nf\n",
				s + "3", "-port", "flag:fx:default:-port"},
			{"function-local product argv with a timeout wrapper", head + "f() {\n  local -a cmd=(fx resolve --channel stable)\n  cmd+=(--print)\n  cmd=(timeout 120 \"${cmd[@]}\")\n  \"${cmd[@]}\"\n}\nf\n",
				s + "5", "-print", "flag:fx:main.resolve:-print"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := installerFixture(t, map[string]string{"scripts/install.sh": c.script})
				inv := installerDiscover(t, dir)
				requireNoIssues(t, inv)
				requireInstallerOcc(t, inv, c.pos, c.flag, c.res)
			})
		}
	})
}

// An array assignment the walk records may not run: it can sit in an
// if/case/loop/&&/|| or in a function that is not called. Go's flag package
// stops at the first non-flag word, and a defined non-boolean flag takes the
// next word, so a skipped NAME+=(…) or rebuild can expose a later word to
// flag parsing (or change the subcommand) that the longer value hides. Each
// array value is therefore checked with and without every such assignment;
// each fail-open case has a passing twin.
func TestInstaller_ConditionalArrayAssignments(t *testing.T) {
	const head = "#!/bin/bash\nset -eu\n"
	const bad = "passes flag -no-such-flag to fx (flag set default)"
	t.Run("fail closed", func(t *testing.T) {
		cases := []struct{ name, script, want string }{
			{"positional appended under if", head + "cmd=(fx)\nif false; then cmd+=(positional); fi\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"positional appended under case", head + "cmd=(fx)\ncase \"$X\" in a) cmd+=(positional) ;; esac\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"positional appended in a loop", head + "cmd=(fx)\nfor a in \"$@\"; do cmd+=(positional); done\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"positional appended after &&", head + "cmd=(fx)\n[ -n \"$X\" ] && cmd+=(positional)\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"positional appended after ||", head + "cmd=(fx)\n[ -z \"$X\" ] || cmd+=(positional)\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"positional appended by a function not always called", head + "cmd=(fx)\nadd() { cmd+=(positional); }\n[ -n \"$X\" ] && add\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"valued flag appended without its value", head + "cmd=(fx)\n[ -n \"$X\" ] && cmd+=(-port)\ncmd+=(-no-such-flag)\n\"${cmd[@]}\"\n", bad},
			{"subcommand appended conditionally", head + "cmd=(fx)\n[ -n \"$X\" ] && cmd+=(resolve)\ncmd+=(--print)\n\"${cmd[@]}\"\n",
				"passes flag -print to fx (flag set default)"},
			{"flag array with a conditional positional", head + "extra=(-port 1)\n[ -n \"$X\" ] && extra+=(positional)\nextra+=(-no-such-flag)\nfx \"${extra[@]}\"\n", bad},
			{"conditional rebuild with a positional suffix", head + "extra=(-port 1)\n[ -n \"$X\" ] && extra=(\"${extra[@]}\" positional)\nextra+=(-no-such-flag)\nfx \"${extra[@]}\"\n", bad},
			{"conditional rebuild with a positional prefix", head + "extra=(-ui-no-tls)\n[ -n \"$X\" ] && extra=(positional \"${extra[@]}\")\nextra+=(-no-such-flag)\nfx \"${extra[@]}\"\n", bad},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := installerFixture(t, map[string]string{"scripts/install.sh": c.script})
				requireIssue(t, installerDiscover(t, dir), c.want)
			})
		}
	})
	t.Run("resolve", func(t *testing.T) {
		const s = "scripts/install.sh:"
		cases := []struct{ name, script, pos, flag, res string }{
			{"flag appended under if", head + "cmd=(fx -port 1)\nif [ -n \"$X\" ]; then cmd+=(-ui-no-tls); fi\ncmd+=(-port 2)\n\"${cmd[@]}\"\n",
				s + "4", "-ui-no-tls", "flag:fx:default:-ui-no-tls"},
			{"valued flag appended with its value", head + "cmd=(fx resolve)\nif [ -n \"$X\" ]; then cmd+=(--channel stable); fi\ncmd+=(--print)\n\"${cmd[@]}\"\n",
				s + "5", "-print", "flag:fx:main.resolve:-print"},
			{"install.sh shape: conditional append and timeout rebuild", head + "f() {\n  local -a cmd=(fx resolve --channel stable)\n  if [ -n \"$X\" ]; then cmd+=(--print); fi\n  command -v timeout >/dev/null && cmd=(timeout 120 \"${cmd[@]}\")\n  \"${cmd[@]}\"\n}\nf\n",
				s + "5", "-print", "flag:fx:main.resolve:-print"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				dir := installerFixture(t, map[string]string{"scripts/install.sh": c.script})
				inv := installerDiscover(t, dir)
				requireNoIssues(t, inv)
				requireInstallerOcc(t, inv, c.pos, c.flag, c.res)
			})
		}
	})
}

// A run of another installer passes only what that installer reads.
func TestInstaller_InstallerToInstaller(t *testing.T) {
	inner := "#!/bin/sh\nset -eu\n[ \"${CULVERT_INNER_SKIP:-}\" = 1 ] && echo skip\n"
	outer := "#!/bin/bash\nset -eu\nsub=\"packaging/fx/install.sh\"\nsudo CULVERT_INNER_SKIP=1 bash \"$sub\" /bin/fx\nsudo CULVERT_UNREAD=1 bash packaging/fx/install.sh\n"
	dir := installerFixture(t, map[string]string{"scripts/install.sh": outer, "packaging/fx/install.sh": inner})
	inv := installerDiscover(t, dir)
	requireInstallerOcc(t, inv, "scripts/install.sh:4", "CULVERT_INNER_SKIP", "installer:fx:env:CULVERT_INNER_SKIP")
	requireEvidence(t, inv, "installer:fx:env:CULVERT_INNER_SKIP", "scripts/install.sh:4")
	requireIssue(t, inv, "scripts/install.sh:5 passes CULVERT_UNREAD to installer packaging/fx/install.sh, which does not read it")
}

// The target rule selects install*.sh at the root and under the roots; a
// symlinked installer is refused; other scripts and other trees are bounds.
func TestInstaller_TargetRule(t *testing.T) {
	ok := "#!/bin/sh\n[ -n \"${CULVERT_A:-}\" ] && echo a\n"
	dir := installerFixture(t, map[string]string{
		"install.sh": ok, "scripts/install-extra.sh": ok, "packaging/x/y/install.sh": ok, "deploy/install-z.sh": ok,
		"scripts/setup.sh": ok, "test/install.sh": ok, ".github/install.sh": ok,
	})
	if err := os.Symlink("install.sh", filepath.Join(dir, "scripts", "install-link.sh")); err != nil {
		t.Fatal(err)
	}
	inv := installerDiscover(t, dir)
	d, found := declByID(inv, "installer:fx:env:CULVERT_A")
	if !found {
		t.Fatal("the targets were not read")
	}
	if want := "deploy/install-z.sh:2, install.sh:2, packaging/x/y/install.sh:2, scripts/install-extra.sh:2"; d.Pos != want {
		t.Errorf("targets read: %q, want %q", d.Pos, want)
	}
	requireIssue(t, inv, "scripts/install-link.sh is a symlink")
}

// An excluded script is re-verified on every run: once it names the product
// it is an issue, so an exclusion cannot hide a product installer.
func TestInstaller_ExclusionIsReverified(t *testing.T) {
	clean := "#!/bin/bash\nRUNNER_TOKEN=\"${RUNNER_TOKEN:-}\"\necho \"$RUNNER_TOKEN\"\n"
	dir := installerFixture(t, map[string]string{"scripts/install-runner.sh": clean})
	inv := installerDiscover(t, dir)
	requireNoIssues(t, inv)
	if _, found := declByID(inv, "installer:fx:env:RUNNER_TOKEN"); found {
		t.Error("an excluded script's knobs were declared")
	}
	for _, mut := range []string{"echo \"$CULVERT_X\"\n", "fx -port 1\n", "docker pull culvert/fx:1\n"} {
		dir := installerFixture(t, map[string]string{"scripts/install-runner.sh": clean + mut})
		requireIssue(t, installerDiscover(t, dir), "scripts/install-runner.sh is excluded as not a product installer")
	}
}

// The repository's installers: the rule selects exactly these scripts, the
// product installers parse, and the security-relevant knobs (finding RC6
// trust overrides) are knobs. Mutation guard: a channel that stops scanning
// installers (no targets, no knobs) fails here.
func TestInstaller_RepositoryTargets(t *testing.T) {
	const repo = "../../.."
	prods := []Product{{Component: "proxy", ModuleDir: ".", Main: "github.com/KidCarmi/Culvert"},
		{Component: "maint", ModuleDir: "cmd/culvert-maint", Main: "culvert-maint"}}
	s := newInstallerScan(repo, prods, nil, nil, nil, nil)
	selected := s.selectTargets()
	want := []string{"packaging/culvert-maint/install.sh", "scripts/install-runner.sh", "scripts/install.sh"}
	if strings.Join(selected, ",") != strings.Join(want, ",") {
		t.Fatalf("target rule selected %v, want %v", selected, want)
	}
	for rel := range installerExclusions {
		if !contains(selected, rel) {
			t.Errorf("exclusion %s is stale: the rule does not select it", rel)
		}
	}
	s.run()
	for _, i := range s.issues {
		if strings.Contains(i, "does not parse") || strings.Contains(i, "excluded") || strings.Contains(i, "interpreter line") {
			t.Errorf("repository installer issue: %s", i)
		}
	}
	knobs := map[string]bool{}
	for _, tg := range s.targets {
		for k := range tg.knobs {
			knobs[tg.comp+":"+k] = true
		}
	}
	for _, k := range []string{"maint:CULVERT_MAINT_SKIP_VERIFY", "maint:CULVERT_MAINT_CERT_IDENTITY", "maint:CULVERT_MAINT_RELEASE_BASE",
		"maint:CULVERT_MAINT_GITHUB_REPO", "maint:CULVERT_MAINT_COSIGN_IMAGE", "proxy:CULVERT_BOOTSTRAP_SKIP_VERIFY",
		"proxy:CULVERT_INSTALL_ALLOW_TAG_DISCOVERY", "proxy:CULVERT_MAINT_TRUST_UNVERIFIED_IMAGE", "proxy:CULVERT_PROXY_REPO",
		"proxy:CULVERT_GITHUB_REPO", "proxy:CULVERT_DIR"} {
		if !knobs[k] {
			t.Errorf("knob %s not found in the repository installers", k)
		}
	}
}

// Real-script control for the array model: given the Go facts the real
// products declare for the flags and variables the installers use (the
// subset that matters here: discovery of the Go channel is tested
// elsewhere), the repository installers raise no issue, yield exactly the
// installer declarations contracts/management-surface-expansions.yaml
// records, and install.sh's bootstrap-resolve start (a function-local
// array, a conditional NAME+=(…) and a "timeout 120" rebuild) resolves all
// five flags to the subcommand's flag set.
func TestInstaller_RepositoryDeclarationsAreUnchanged(t *testing.T) {
	const repo = "../../.."
	prods := []Product{{Component: "proxy", ModuleDir: ".", Main: "github.com/KidCarmi/Culvert"},
		{Component: "maint", ModuleDir: "cmd/culvert-maint", Main: "culvert-maint"}}
	resolveFlags := []string{"-channel", "-proxy-repo", "-print", "-out", "-data-dir"}
	var decls []Decl
	for _, f := range resolveFlags {
		decls = append(decls, Decl{Kind: KindFlag, Component: "proxy", Key: "main.runBootstrapResolve:" + f, Pos: "bootstrap_resolve.go"})
	}
	decls = append(decls, Decl{Kind: KindFlag, Component: "maint", Key: "default:-version", Pos: "cmd/culvert-maint/main.go"})
	for _, e := range []string{"CULVERT_CA_PASSPHRASE", "CULVERT_LOG_PASSPHRASE", "CULVERT_RELEASE_CATALOG_URL",
		"CULVERT_RELEASE_PROXY_REPO", "CULVERT_SESSION_SECRET"} {
		decls = append(decls, Decl{Kind: KindEnv, Component: "proxy", Key: e, Pos: "main.go"})
	}
	s := newInstallerScan(repo, prods, decls, nil, map[string]bool{"maint:default:-version": true},
		map[string][]string{"proxy:bootstrap-resolve": {"main.runBootstrapResolve"}})
	s.run()
	for _, i := range s.issues {
		t.Errorf("repository installer issue: %s", i)
	}
	got := map[string]bool{}
	resolved := map[string]bool{}
	for _, d := range s.decls {
		switch {
		case d.Kind == KindInstaller:
			got[d.ID()] = true
		case d.Kind == KindFlag && strings.HasPrefix(d.Pos, "scripts/install.sh:") && strings.HasPrefix(d.Key, "main.runBootstrapResolve:"):
			resolved[strings.TrimPrefix(d.Key, "main.runBootstrapResolve:")] = true
		}
	}
	b, err := os.ReadFile(filepath.Join(repo, ExpansionsPath))
	if err != nil {
		t.Fatal(err)
	}
	exps, err := parseExpansions(b)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, e := range exps {
		if strings.HasPrefix(e.ID, KindInstaller+":") {
			want[e.ID] = true
		}
	}
	if len(want) != 30 || strings.Join(sortedMapKeys(got), ",") != strings.Join(sortedMapKeys(want), ",") {
		t.Errorf("installer declarations changed:\n got  %d %v\n want %d %v", len(got), sortedMapKeys(got), len(want), sortedMapKeys(want))
	}
	for _, f := range resolveFlags {
		if !resolved[f] {
			t.Errorf("install.sh bootstrap-resolve flag %s did not resolve (resolved %v)", f, resolved)
		}
	}
}

// Every expansion kind's channel source exists, so "the base lacks the
// channel" (rule 5) can only mean the channel is new.
func TestInstaller_ExpansionChannelsExist(t *testing.T) {
	for kind, src := range expansionChannels {
		if _, err := os.Stat(filepath.Join("..", "..", "..", src)); err != nil {
			t.Errorf("expansion channel of %s: %v", kind, err)
		}
	}
}

// Every report states the supported channel list with its bounds, and what
// the per-run channels covered, also when discovery found nothing.
func TestReport_StatesSupportedChannels(t *testing.T) {
	for _, r := range []*Report{{}, {Problems: []string{"discovery failed: x"}, Coverage: []string{"installer target a.sh (component fx): env 1"}}} {
		var b, md strings.Builder
		if err := r.Write(&b, false); err != nil {
			t.Fatal(err)
		}
		if err := r.WriteMarkdown(&md, true, "t"); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"channel: go:", "every shipped build variant", "release tag sets", "channel: deploy:", "channel: installer: every install*.sh",
			"channel: legacy gui: static/index.html API calls", "key-level body parity only", "external module internals are declared as modules, not analysed",
			"channel: json configuration: every encoding/json and protojson decode site", "channel: any channel not listed above is unsupported"} {
			if !strings.Contains(b.String(), want) || !strings.Contains(md.String(), want) {
				t.Errorf("report lacks %q:\n%s", want, b.String())
			}
		}
		// Every channel now implemented is listed as covered, never as
		// NOT COVERED, and the go channel no longer claims one variant.
		for _, gone := range []string{"channel: legacy gui: NOT COVERED", "GOOS=linux GOARCH=amd64", "default build tags only",
			"through configSurfaces rows only", "JSON decode sites are not declarations yet", "NOT COVERED"} {
			if strings.Contains(b.String(), gone) || strings.Contains(md.String(), gone) {
				t.Errorf("report still states %q:\n%s", gone, b.String())
			}
		}
		for _, c := range r.Coverage {
			if !strings.Contains(b.String(), "channel coverage: "+c) {
				t.Errorf("report lacks coverage %q", c)
			}
		}
	}
}

// Every registry entry has a name and a bound, and a covered entry says what
// it covers: the list cannot claim a channel without its limits.
func TestReport_ChannelRegistryEntriesAreComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range channelRegistry {
		if c.name == "" || c.bound == "" || seen[c.name] {
			t.Errorf("incomplete or duplicate channel entry %+v", c)
		}
		seen[c.name] = true
	}
	if len(SupportedChannels()) != len(channelRegistry) {
		t.Error("SupportedChannels does not print every registry entry")
	}
}

// The installers refuse any OS but linux, so a product start resolves
// against what every linux build variant declares (installerView), exactly
// as a deployment artifact does: a flag only the windows build defines is an
// undefined flag, a subcommand only the windows build serves is no
// subcommand, and a flag that is boolean only on windows still takes its
// value on linux. The same script under linux/amd64 with the flags in common
// code is the control.
func TestInstaller_ResolvesAgainstTheLinuxBuildVariants(t *testing.T) {
	const script = "#!/bin/sh\nfx -win-only\nfx -mode -port 8080\nfx winsub -w\n"
	win := "package main\n\nimport \"flag\"\n\nfunc init() {\n\tflag.Bool(\"win-only\", false, \"\")\n\tflag.Bool(\"mode\", false, \"\")\n" +
		"\tfs := flag.NewFlagSet(\"winsub\", flag.ContinueOnError)\n\tfs.Bool(\"w\", false, \"\")\n}\n"
	other := "//go:build !windows\n\npackage main\n\nimport \"flag\"\n\nfunc init() { flag.String(\"mode\", \"\", \"\") }\n"
	dir := installerFixture(t, map[string]string{"scripts/install.sh": script, "knob_windows.go": win, "knob_other.go": other})
	inv, err := Discover(dir, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	requireIssue(t, inv, "passes flag -win-only to fx (flag set default), which defines no such flag")
	requireInstallerOcc(t, inv, "scripts/install.sh:3", "-mode", "flag:fx:default:-mode")
	for _, o := range inv.Installers {
		if o.Pos == "scripts/install.sh:3" && o.Name == "-port" {
			t.Errorf("-mode is a string flag on linux, so -port is its value, not a flag: %+v", o)
		}
		if o.Pos == "scripts/install.sh:4" && o.Name == "-w" {
			t.Errorf("winsub is no linux subcommand, so -w is not one of its flags: %+v", o)
		}
	}
	if _, ok := declByID(inv, "flag:fx:default:-win-only"); !ok {
		t.Error("the windows-only flag is no longer in the union inventory")
	}

	common := installerFixture(t, map[string]string{"scripts/install.sh": "#!/bin/sh\nfx -win-only\n",
		"knob.go": "package main\n\nimport \"flag\"\n\nfunc init() { flag.Bool(\"win-only\", false, \"\") }\n"})
	ctl, err := Discover(common, fxProduct, variantOptions(linuxAMD64, windowsAMD64))
	if err != nil {
		t.Fatal(err)
	}
	requireNoIssues(t, ctl)
	requireInstallerOcc(t, ctl, "scripts/install.sh:2", "-win-only", "flag:fx:default:-win-only")
}
