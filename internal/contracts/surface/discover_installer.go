package surface

// Installer channel (ADR-0066 §16.7, "Installers"): the settings an operator
// hands the product through the shipped installer scripts. An environment
// knob the installer reads (CULVERT_MAINT_SKIP_VERIFY, a release-base
// override, the stack directory), an interactive prompt, a flag the
// installer passes to a product binary and a variable it writes into the
// product's environment file are management surfaces whether or not the
// contract sees them.
//
// Targets. A discovery RULE, not a list: every regular file named
// install*.sh at the repository root or anywhere under scripts/, packaging/
// and deploy/ (installerRoots, installerName). Each one must parse with
// mvdan.cc/sh, or it is a discovery issue (fail closed). A script the rule
// selects that does not install the product is excluded only by an entry
// in installerExclusions with its reason; the exclusion is re-verified on
// every run (the script must still parse and must still name no product
// binary, product image or CULVERT_* variable), and an exclusion whose file
// is gone is an issue. Each product installer is attributed to the product
// whose binary name is a directory of its path (packaging/culvert-maint/ ->
// maint), otherwise to the first product of the scope (the repository's
// root product).
//
// Declarations (kind "installer", installer:<component>:<key>):
//
//   - env:<NAME>: an environment variable the installer reads that no
//     product reads. Which reads count: every CULVERT_* name read anywhere
//     (productEnvPrefix), whatever the script also assigns; any name the
//     script defaults from the environment with X="${X:-…}" or
//     : "${X:=…}"; and any name the script reads but never binds, other
//     than the shell's and the host's own variables (standardEnv) and,
//     when the script sources /etc/os-release, that file's fields. Reason:
//     those are exactly the names an operator can set before running the
//     installer. A non-CULVERT name the script binds without the
//     self-default idiom is treated as internal (bound: a read that comes
//     before its first assignment on some path is not detected for it). A
//     variable a product reads too (env:<component>:<NAME>) is not a new
//     surface: the installer position is added to that declaration.
//   - prompt:<VAR>: an interactive read (one whose input is not redirected
//     from anything but /dev/tty and that is not fed by a pipe).
//   - writes_env:<NAME>: a variable the installer writes into the stack's
//     environment file through an installerEnvWriters function, when no
//     product reads it (otherwise the position is evidence on the env
//     declaration).
//   - passes_env:<NAME>: a variable the installer sets on a product
//     invocation that the product does not read.
//
// Product invocations: a command whose word is a product binary (also
// behind sudo, env, timeout, exec, command, nohup and nice), a docker/podman
// run of a product image (productImages, or a repository named after the
// product), docker/podman (compose) exec of a product binary, an array
// built as a product argv and run as "${arr[@]}", and a command named by a
// variable whose next word is a product subcommand (a flag.NewFlagSet
// name). Each flag must be one the product (or that subcommand) defines; an
// unknown flag and a computed word at a flag position are issues. A
// variable set on the invocation resolves like an env read. A run of
// another installer target (bash <script>) passes its prefix variables to
// that installer: each must be one it reads, or it is an issue.
//
// Name-hiding constructs: eval, a source of anything but /etc/os-release,
// ${!prefix*}, a nameref and a computed name given to read/getopts/
// printf -v/mapfile/declare are issues. An indirect expansion ${!v} whose v
// holds a function parameter, and an installerEnvWriters call, are
// resolved through every call site of the function: each must pass a
// literal name, or a parameter of its own caller (followed in turn);
// anything else is an issue.
//
// Bounds (documented, not issues): scripts outside the rule (other names,
// .github/, test/, frontend/) are not read; files an installer generates
// by heredoc, sed or cp are read only through installerEnvWriters (the
// systemd unit it installs is a deployment artifact the deploy channel
// reads); a command named by a variable that is neither a product argv
// array nor followed by a product subcommand is not analysed as a product
// invocation; docker compose up starts the Compose services the deploy
// channel reads.

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// KindInstaller is a setting a product installer reads, prompts for, passes
// or writes that no product declaration covers.
const KindInstaller = "installer"

// InstallerOccurrence is one setting a product installer handles, and what
// discovery resolved it to.
type InstallerOccurrence struct {
	Pos        string // script:line
	Component  string
	Setting    string // env, prompt, flag, passes_env, writes_env, installer_env
	Name       string
	Resolution string
}

// installerRoots are scanned recursively; the repository root is scanned at
// its top level only.
var installerRoots = []string{"scripts", "packaging", "deploy"}

// installerName is the target rule's file-name pattern.
var installerName = regexp.MustCompile(`^install[^/]*\.sh$`)

// productEnvPrefix is the product's environment namespace: every read of a
// name with it is a knob.
const productEnvPrefix = "CULVERT_"

// installerExclusions are scripts the rule selects that are not product
// installers, each with its evidence.
var installerExclusions = map[string]string{
	"scripts/install-runner.sh": "installs a GitHub Actions self-hosted runner for the project's CI " +
		"(Docker, the actions/runner release, the runner's systemd service); it installs and starts no " +
		"Culvert product and reads no CULVERT_* variable",
}

// installerEnvWriters are installer functions that write NAME=VALUE into the
// environment file the product's Compose stack reads, with the (1-based)
// argument that names the variable. Each must be defined by a script that
// calls it.
var installerEnvWriters = map[string]int{"env_put": 1}

// standardEnv are variables the shell or the host provides; reading them is
// not an operator knob of the product.
var standardEnv = set([]string{
	"HOME", "PATH", "PWD", "OLDPWD", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TMPDIR", "HOSTNAME", "IFS",
	"UID", "EUID", "PPID", "RANDOM", "LINENO", "SECONDS", "OSTYPE", "HOSTTYPE", "MACHTYPE", "REPLY", "OPTARG", "OPTIND",
	"BASH", "BASH_VERSION", "BASH_VERSINFO", "BASH_SOURCE", "BASH_LINENO", "BASH_REMATCH", "FUNCNAME", "PIPESTATUS",
	"GROUPS", "MAPFILE", "SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
})

// osReleaseFields are the os-release(5) fields an installer that sources
// /etc/os-release reads: host facts, not operator knobs.
var osReleaseFields = set([]string{
	"ID", "ID_LIKE", "NAME", "PRETTY_NAME", "VERSION", "VERSION_ID", "VERSION_CODENAME", "UBUNTU_CODENAME", "DEBIAN_CODENAME",
	"PLATFORM_ID", "VARIANT", "VARIANT_ID", "BUILD_ID", "IMAGE_ID", "IMAGE_VERSION", "CPE_NAME",
})

// installerTarget is one script the rule selected.
type installerTarget struct {
	rel, comp string
	facts     *shFacts
	knobs     map[string]bool
}

type installerScan struct {
	repo     string
	products []Product
	prod     *productIndex
	env      map[string][]string // NAME -> components whose product reads it
	flags    map[string]bool     // "component:<set>:-name" of every flag
	setBools map[string]bool
	sets     map[string][]string // "component:<subcommand>" -> flag sets
	targets  []*installerTarget
	byPath   map[string]*installerTarget
	decls    []Decl
	occ      []InstallerOccurrence
	issues   []string
	channels []string
	// seen holds the issues and flag occurrences already reported: a
	// start checked as several word lists meets the same word again.
	seen map[string]bool
}

// installers scans the product installers and resolves every setting they
// handle against the declarations Go discovery found in the binaries an
// installer starts (installerView: the hostGOOS build variants).
func (d *discoverer) installers(products []Product) {
	decls, bools, setBools, sets := d.installerView()
	s := newInstallerScan(d.repo, products, decls, bools, setBools, sets)
	s.run()
	d.decls = append(d.decls, s.decls...)
	d.issues = append(d.issues, s.issues...)
	d.installer = s.occ
	d.channels = append(d.channels, s.channels...)
}

func newInstallerScan(repo string, products []Product, decls []Decl, bools, setBools map[string]bool, sets map[string][]string) *installerScan {
	s := &installerScan{repo: repo, products: products, prod: &productIndex{bins: binaries(products), bools: bools},
		env: map[string][]string{}, flags: map[string]bool{}, setBools: setBools, sets: sets, byPath: map[string]*installerTarget{}, seen: map[string]bool{}}
	for i := range decls {
		x := &decls[i]
		switch {
		case x.Dynamic:
		case x.Kind == KindEnv:
			s.env[x.Key] = append(s.env[x.Key], x.Component)
		case x.Kind == KindFlag && strings.Contains(x.Key, ":-"):
			s.flags[x.Component+":"+x.Key] = true
		}
	}
	return s
}

// issue reports a discovery issue once: a start checked as several word
// lists can meet the same one more than once.
func (s *installerScan) issue(format string, a ...any) {
	msg := "installer " + fmt.Sprintf(format, a...)
	if !s.seen[msg] {
		s.seen[msg] = true
		s.issues = append(s.issues, msg)
	}
}

func (s *installerScan) run() {
	selected := s.selectTargets()
	for _, rel := range selected {
		if reason, ok := installerExclusions[rel]; ok {
			s.verifyExclusion(rel, reason)
			continue
		}
		s.parse(rel)
	}
	for _, rel := range sortedMapKeys(installerExclusions) {
		if !contains(selected, rel) {
			// Harmless (it excludes nothing), but visible; the repository
			// test TestInstaller_RepositoryTargets keeps the list current.
			s.channels = append(s.channels, fmt.Sprintf("installer exclusion %s: no such script is selected", rel))
		}
	}
	for _, t := range s.targets {
		s.knobsOf(t)
	}
	for _, t := range s.targets {
		s.resolve(t)
	}
	s.describe(selected)
}

// selectTargets applies the target rule and returns the selected scripts,
// sorted. A symlink or an unreadable directory under a root is an issue.
func (s *installerScan) selectTargets() []string {
	var out []string
	entries, err := os.ReadDir(s.repo)
	if err != nil {
		s.issue("the repository root cannot be read, so its installers are not checked: %v", err)
	}
	for _, e := range entries {
		if installerName.MatchString(e.Name()) {
			out = s.selectEntry(out, e.Name(), e.Type())
		}
	}
	for _, root := range installerRoots {
		top := filepath.Join(s.repo, root)
		if fi, err := os.Lstat(top); err == nil && !fi.IsDir() {
			s.issue("%s is not a directory (a symlink is not followed), so the installers under it cannot be read", root)
			continue
		}
		_ = filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(s.repo, p)
			rel = filepath.ToSlash(rel)
			switch {
			case err != nil && p == top && os.IsNotExist(err):
			case err != nil:
				s.issue("%s cannot be read, so the installers under it are not checked: %v", rel, err)
			case e.Type()&fs.ModeSymlink != 0 && installerName.MatchString(e.Name()):
				s.issue("%s is a symlink: it is not followed, so the installer it points to is not checked", rel)
			case !e.IsDir() && installerName.MatchString(e.Name()):
				out = s.selectEntry(out, rel, e.Type())
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func (s *installerScan) selectEntry(out []string, rel string, typ fs.FileMode) []string {
	if !typ.IsRegular() {
		s.issue("%s is not a regular file (a symlink is not followed)", rel)
		return out
	}
	return append(out, rel)
}

// read returns a target's text, refusing anything but a regular file in the
// checkout no larger than maxArtifactBytes.
func (s *installerScan) read(rel string) ([]byte, error) {
	ds := &deployScan{repo: s.repo}
	if !ds.exists(rel) {
		return nil, fmt.Errorf("%s is not a regular file in the checkout", rel)
	}
	b, err := os.ReadFile(filepath.Join(s.repo, filepath.FromSlash(rel))) // #nosec G304 -- a path inside the checkout, listed by the scan
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if len(b) > maxArtifactBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", rel, maxArtifactBytes)
	}
	return b, nil
}

// parse reads and walks one product installer. A script that cannot be
// read, has no sh-family interpreter line or does not parse is an issue.
func (s *installerScan) parse(rel string) {
	src, err := s.read(rel)
	if err == nil {
		err = checkShebang(rel, src)
	}
	var f *shFacts
	if err == nil {
		f, err = parseShell(rel, src)
	}
	if err != nil {
		s.issue("%v", err)
		return
	}
	for _, i := range f.issues {
		s.issue("%s", i)
	}
	t := &installerTarget{rel: rel, comp: s.componentOf(rel), facts: f, knobs: map[string]bool{}}
	s.targets = append(s.targets, t)
	s.byPath[rel] = t
}

var shebangShell = regexp.MustCompile(`^#!\s*(/usr/bin/env\s+)?(/[\w/]*/)?(sh|bash|dash)(\s|$)`)

func checkShebang(rel string, src []byte) error {
	first, _, _ := strings.Cut(string(src), "\n")
	if !shebangShell.MatchString(first) {
		return fmt.Errorf("%s: the first line %q is not an sh, bash or dash interpreter line: the shell that runs it is not known", rel, first)
	}
	return nil
}

// componentOf attributes an installer to the product whose binary name is a
// directory of its path, otherwise to the scope's first product.
func (s *installerScan) componentOf(rel string) string {
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		if comp, ok := s.prod.bins[strings.ToLower(seg)]; ok {
			return comp
		}
	}
	if len(s.products) == 0 {
		return ""
	}
	return s.products[0].Component
}

// verifyExclusion re-checks an excluded script: it must still parse and
// must still name no product binary, product image or CULVERT_* variable.
func (s *installerScan) verifyExclusion(rel, reason string) {
	src, err := s.read(rel)
	var f *shFacts
	if err == nil {
		f, err = parseShell(rel, src)
	}
	if err != nil {
		s.issue("excluded %v", err)
		return
	}
	var why []string
	for name := range f.reads {
		if strings.HasPrefix(name, productEnvPrefix) {
			why = append(why, "reads "+name)
		}
	}
	for _, c := range f.calls {
		for _, a := range c.call.Args {
			lit, _ := wordLiteral(a)
			if _, ok := s.prod.component(lit); ok || productBase(lit) && !strings.Contains(lit, "$") && lit != "" {
				why = append(why, fmt.Sprintf("names %q on line %d", lit, c.line))
			}
		}
	}
	if len(why) > 0 {
		s.issue("%s is excluded as not a product installer (%s), but it %s: remove the exclusion so the channel reads it",
			rel, reason, strings.Join(uniqSorted(why), ", "))
	}
}

// knobsOf decides which variable reads of a target are knobs, after
// resolving the indirect reads (name sinks), so a later installer-to-
// installer run can check what it passes.
func (s *installerScan) knobsOf(t *installerTarget) {
	f := t.facts
	s.resolveNameSinks(t)
	for name := range f.reads {
		if s.isKnob(f, name) {
			t.knobs[name] = true
		}
	}
	for name := range f.selfDefault {
		t.knobs[name] = true
	}
}

func (s *installerScan) isKnob(f *shFacts, name string) bool {
	switch {
	case strings.HasPrefix(name, productEnvPrefix), len(f.selfDefault[name]) > 0:
		return true
	case f.bound[name] || f.funcs[name] || standardEnv[name]:
		return false
	case f.osRelease && osReleaseFields[name]:
		return false
	}
	return true
}

// resolve turns a target's knobs, prompts and invocations into declarations
// and evidence.
func (s *installerScan) resolve(t *installerTarget) {
	f := t.facts
	for _, name := range sortedMapKeys(t.knobs) {
		line := knobLine(f, name)
		s.envSetting(t.rel, line, t.comp, "env", name, s.knobReason(f, name))
	}
	for _, p := range f.prompts {
		for _, v := range p.vars {
			pos := t.rel + ":" + strconv.Itoa(p.line)
			s.decls = append(s.decls, Decl{Kind: KindInstaller, Component: t.comp, Key: "prompt:" + v, Pos: pos, Detail: "interactive read " + strconv.Quote(p.text)})
			s.record(pos, t.comp, "prompt", v, KindInstaller+":"+t.comp+":prompt:"+v+" (NEW: an interactive prompt)")
		}
	}
	s.invocations(t)
}

func knobLine(f *shFacts, name string) int {
	lines := append(append([]int{}, f.reads[name]...), f.selfDefault[name]...)
	sort.Ints(lines)
	if len(lines) == 0 {
		return 0
	}
	return lines[0]
}

func (s *installerScan) knobReason(f *shFacts, name string) string {
	switch {
	case len(f.selfDefault[name]) > 0:
		return "the installer defaults it from the environment"
	case strings.HasPrefix(name, productEnvPrefix) && f.bound[name]:
		return "a " + productEnvPrefix + "* variable the installer reads (it also assigns it)"
	case strings.HasPrefix(name, productEnvPrefix):
		return "a " + productEnvPrefix + "* variable the installer reads"
	}
	return "the installer reads it and never sets it: it comes from the environment"
}

// envSetting resolves one environment variable an installer reads, writes
// or passes: a variable a product reads adds the position to that
// declaration; any other is a new installer declaration with key
// <setting>:<NAME>.
func (s *installerScan) envSetting(rel string, line int, comp, setting, name, reason string) {
	pos := rel + ":" + strconv.Itoa(line)
	if comps := uniqSorted(append([]string{}, s.env[name]...)); len(comps) > 0 {
		var ids []string
		for _, c := range comps {
			s.decls = append(s.decls, Decl{Kind: KindEnv, Component: c, Key: name, Pos: pos})
			ids = append(ids, KindEnv+":"+c+":"+name)
		}
		s.record(pos, comp, setting, name, strings.Join(ids, ", "))
		return
	}
	key := setting + ":" + name
	s.decls = append(s.decls, Decl{Kind: KindInstaller, Component: comp, Key: key, Pos: pos, Detail: reason})
	s.record(pos, comp, setting, name, KindInstaller+":"+comp+":"+key+" (NEW: "+reason+")")
}

func (s *installerScan) record(pos, comp, setting, name, resolution string) {
	s.occ = append(s.occ, InstallerOccurrence{Pos: pos, Component: comp, Setting: setting, Name: name, Resolution: resolution})
}

// describe states what the channel read, for the report's channel list.
func (s *installerScan) describe(selected []string) {
	counts := map[string]map[string]int{}
	for _, o := range s.occ {
		rel, _, _ := strings.Cut(o.Pos, ":")
		if counts[rel] == nil {
			counts[rel] = map[string]int{}
		}
		counts[rel][o.Setting]++
	}
	for _, t := range s.targets {
		s.channels = append(s.channels, fmt.Sprintf("installer target %s (component %s): %s", t.rel, t.comp, countList(counts[t.rel])))
	}
	for _, rel := range selected {
		if reason, ok := installerExclusions[rel]; ok {
			s.channels = append(s.channels, fmt.Sprintf("installer excluded %s: %s", rel, reason))
		}
	}
	if len(selected) == 0 {
		s.channels = append(s.channels, "installer: the target rule selected no script")
	}
}
