package surface

// Product invocations and variable-name parameters of an installer script
// (installer channel, discover_installer.go).

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// nameSink is a function whose n-th (1-based) argument names a variable it
// reads indirectly (${!v}) or writes into the stack's environment file.
type nameSink struct {
	fn    string
	n     int
	write bool
}

// resolveNameSinks follows every variable-name parameter to the call sites
// that supply it. A literal name is a read (or an environment-file write)
// of that variable at the call; a parameter of the calling function makes
// that function a sink in turn; anything else is an issue.
func (s *installerScan) resolveNameSinks(t *installerTarget) {
	f := t.facts
	var work []nameSink
	for _, ind := range f.indirect {
		n := f.paramVars[ind.fn][ind.v]
		if ind.fn == "" || n < 1 {
			s.issue("%s:%d: ${!%s} reads the variable whose name %s holds, and %s does not hold a function parameter: the variable is not known",
				t.rel, ind.line, ind.v, ind.v, ind.v)
			continue
		}
		work = append(work, nameSink{fn: ind.fn, n: n})
	}
	for _, fn := range sortedMapKeys(installerEnvWriters) {
		if f.funcs[fn] {
			work = append(work, nameSink{fn: fn, n: installerEnvWriters[fn], write: true})
		}
	}
	seen := map[nameSink]bool{}
	for len(work) > 0 {
		k := work[0]
		work = work[1:]
		if seen[k] {
			continue
		}
		seen[k] = true
		work = append(work, s.sinkCalls(t, k)...)
	}
}

// sinkCalls resolves every call of one sink and returns the sinks it adds.
func (s *installerScan) sinkCalls(t *installerTarget, k nameSink) []nameSink {
	f := t.facts
	verb := "reads"
	if k.write {
		verb = "writes"
	}
	var more []nameSink
	for _, c := range f.calls {
		if c.call.Args[0].Lit() != k.fn {
			continue
		}
		if k.n >= len(c.call.Args) {
			s.issue("%s:%d: %s is called without argument %d, the name of the variable it %s", t.rel, c.line, k.fn, k.n, verb)
			continue
		}
		arg := c.call.Args[k.n]
		if lit, ok := wordLiteral(arg); ok && syntax.ValidName(lit) {
			s.nameEvent(t, k, lit, c.line)
			continue
		}
		if m := callerParam(f, c, arg); m > 0 {
			more = append(more, nameSink{fn: c.fn, n: m, write: k.write})
			continue
		}
		s.issue("%s:%d: %s is given a computed variable name as argument %d: the variable it %s is not known", t.rel, c.line, k.fn, k.n, verb)
	}
	return more
}

// callerParam returns M when arg is the calling function's parameter $M,
// directly or through a local that only ever holds it.
func callerParam(f *shFacts, c shCall, arg *syntax.Word) int {
	if c.fn == "" {
		return -1
	}
	if n := positional(arg); n > 0 {
		return n
	}
	pe := singleParam(arg)
	if pe == nil || pe.Param == nil || pe.Exp != nil || pe.Excl || pe.Length || pe.Index != nil {
		return -1
	}
	if n, ok := f.paramVars[c.fn][pe.Param.Value]; ok && n > 0 {
		return n
	}
	return -1
}

func (s *installerScan) nameEvent(t *installerTarget, k nameSink, name string, line int) {
	if !k.write {
		t.facts.reads[name] = append(t.facts.reads[name], line)
		return
	}
	s.envSetting(t.rel, line, t.comp, "writes_env", name, "the installer writes it into the stack's environment file and no product reads it")
}

// productArgv is one product start: the product, its flag set ("default"
// or a subcommand's) and the words after the binary (or subcommand), the
// variables the start sets for it, and the function it is in (arrays in
// its words expand in that function's scope).
type productArgv struct {
	comp, set string
	fn        string
	args      []*syntax.Word
	env       []string
}

// maxArrayValues bounds the argument lists an array expansion is checked
// as (every value each array can hold, combined); past it the words are
// an issue rather than a partial check.
const maxArrayValues = 16

// invocations resolves every product start and installer run of a target.
// A start through an array that can hold more than one value is one start
// per value; each is checked.
func (s *installerScan) invocations(t *installerTarget) {
	for _, c := range t.facts.calls {
		args, env := unwrapCommand(c.call.Args, c.call.Assigns)
		if len(args) == 0 {
			continue
		}
		argvs := s.productStart(t, c.fn, args, c.line, 0)
		if len(argvs) == 0 {
			s.installerRun(t, c, args, env)
			continue
		}
		passed := map[string]bool{}
		for _, argv := range argvs {
			argv.fn = c.fn
			s.productFlags(t, c.line, argv)
			for _, name := range concatStrings(env, argv.env) {
				if k := argv.comp + ":" + name; !passed[k] {
					passed[k] = true
					s.envSetting(t.rel, c.line, argv.comp, "passes_env", name, "the installer sets it on a product invocation and the product reads no such variable")
				}
			}
		}
	}
}

func concatStrings(a, b []string) []string { return append(append([]string{}, a...), b...) }

var envWordName = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)

// unwrapCommand strips the wrappers that run the next word as the command
// (sudo, env, timeout, exec, command, nohup, nice) and returns the command
// and every variable set for it. `command -v` (a lookup) runs nothing.
func unwrapCommand(args []*syntax.Word, assigns []*syntax.Assign) (cmd []*syntax.Word, env []string) {
	for _, a := range assigns {
		if a.Name != nil {
			env = append(env, a.Name.Value)
		}
	}
	for len(args) > 0 {
		switch path.Base(args[0].Lit()) {
		case "sudo":
			args, env = takeEnvWords(skipOpts(args[1:], sudoValued), env)
		case "env":
			args, env = takeEnvWords(skipOpts(args[1:], envValued), env)
		case "timeout":
			if args = skipOpts(args[1:], timeoutValued); len(args) > 0 {
				args = args[1:] // the duration
			}
		case "command":
			if len(args) > 1 && (args[1].Lit() == "-v" || args[1].Lit() == "-V") {
				return nil, nil
			}
			args = skipOpts(args[1:], nil)
		case "exec", "nohup":
			args = skipOpts(args[1:], nil)
		case "nice":
			args = skipOpts(args[1:], niceValued)
		default:
			return args, env
		}
	}
	return args, env
}

var (
	sudoValued    = set([]string{"-u", "-g", "-C", "-D", "-h", "-p", "-U", "-r", "-t", "-T", "--user", "--group", "--chdir", "--prompt", "--other-user", "--role", "--type", "--command-timeout", "--host", "--close-from", "--chroot"})
	envValued     = set([]string{"-u", "--unset", "-C", "--chdir", "-S", "--split-string"})
	timeoutValued = set([]string{"-s", "--signal", "-k", "--kill-after"})
	niceValued    = set([]string{"-n", "--adjustment"})
)

// skipOpts drops leading options; an option in valued without "=" also
// drops its argument. "--" ends the options.
func skipOpts(args []*syntax.Word, valued map[string]bool) []*syntax.Word {
	for len(args) > 0 {
		a := args[0].Lit()
		switch {
		case a == "--":
			return args[1:]
		case !strings.HasPrefix(a, "-") || a == "-":
			return args
		case valued[a] && len(args) > 1:
			args = args[2:]
		default:
			args = args[1:]
		}
	}
	return args
}

// takeEnvWords takes leading NAME=VALUE words (sudo and env set them).
func takeEnvWords(args []*syntax.Word, env []string) (rest []*syntax.Word, all []string) {
	for len(args) > 0 {
		name := envWordOf(args[0])
		if name == "" {
			break
		}
		env = append(env, name)
		args = args[1:]
	}
	return args, env
}

// envWordOf returns NAME when w starts with the literal text NAME=.
func envWordOf(w *syntax.Word) string {
	if len(w.Parts) == 0 {
		return ""
	}
	var lead string
	switch p := w.Parts[0].(type) {
	case *syntax.Lit:
		lead = p.Value
	case *syntax.SglQuoted:
		lead = p.Value
	case *syntax.DblQuoted:
		if len(p.Parts) > 0 {
			if l, ok := p.Parts[0].(*syntax.Lit); ok {
				lead = l.Value
			}
		}
	}
	if m := envWordName.FindStringSubmatch(lead); m != nil {
		return m[1]
	}
	return ""
}

// productStart returns the product starts args are: none when they start
// no product, more than one when an array they run can hold more than one
// value.
func (s *installerScan) productStart(t *installerTarget, fn string, args []*syntax.Word, line, depth int) []productArgv {
	if lit, ok := wordLiteral(args[0]); ok {
		if comp, ok := s.prod.component(lit); ok {
			return []productArgv{s.withSubcommand(t, productArgv{comp: comp, set: "default", args: args[1:]}, line)}
		}
		if b := path.Base(lit); b == "docker" || b == "podman" {
			return s.container(t, fn, args[1:], line)
		}
		return nil
	}
	pe := singleParam(args[0])
	if pe == nil || pe.Param == nil {
		return nil
	}
	if allIndex(pe) {
		if depth > 4 {
			s.issue("%s:%d: \"${%s[@]}\" runs arrays nested too deeply to follow: whether it starts a product is not known", t.rel, line, pe.Param.Value)
			return nil
		}
		argvs := s.arrayArgv(t, fn, pe.Param.Value, line, depth+1)
		for i := range argvs {
			argvs[i].args = concatWords(argvs[i].args, args[1:])
		}
		return argvs
	}
	if len(args) > 1 {
		if lit, ok := wordLiteral(args[1]); ok {
			if comp, set, ok := s.subcommand(t, lit, line); ok {
				return []productArgv{{comp: comp, set: set, args: args[2:]}}
			}
		}
	}
	return nil
}

// concatWords returns the words of every list in order, in a new slice.
func concatWords(lists ...[]*syntax.Word) []*syntax.Word {
	var out []*syntax.Word
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// allIndex reports a plain ${arr[@]} or ${arr[*]}: no slice, replacement or
// other operator, which would change the words it expands to.
func allIndex(pe *syntax.ParamExp) bool {
	if pe.Index == nil || pe.Exp != nil || pe.Excl || pe.Length || pe.Slice != nil || pe.Repl != nil || pe.Names != 0 {
		return false
	}
	w, ok := pe.Index.(*syntax.Word)
	return ok && (w.Lit() == "@" || w.Lit() == "*")
}

// withSubcommand switches to a subcommand's flag set when the first word
// after the binary names one.
func (s *installerScan) withSubcommand(t *installerTarget, argv productArgv, line int) productArgv {
	if len(argv.args) == 0 {
		return argv
	}
	lit, ok := wordLiteral(argv.args[0])
	if !ok || strings.HasPrefix(lit, "-") {
		return argv
	}
	if comp, set, ok := s.subcommand(t, lit, line); ok && comp == argv.comp {
		argv.set, argv.args = set, argv.args[1:]
	}
	return argv
}

// subcommand returns the product and flag set a subcommand word names (a
// flag.NewFlagSet name). A name more than one flag set uses is an issue.
func (s *installerScan) subcommand(t *installerTarget, word string, line int) (comp, set string, ok bool) {
	for _, p := range s.products {
		sets := s.sets[p.Component+":"+word]
		switch {
		case len(sets) == 1:
			return p.Component, sets[0], true
		case len(sets) > 1:
			s.issue("%s:%d: subcommand %q of %s is served by more than one flag set (%s): which flags it takes is not known",
				t.rel, line, word, p.Component, strings.Join(sets, ", "))
		}
	}
	return "", "", false
}

// arrayArgv resolves an array run as "${arr[@]}": one product start per
// value the array can hold that (after the wrappers) starts a product.
func (s *installerScan) arrayArgv(t *installerTarget, fn, name string, line, depth int) []productArgv {
	vals, ok := s.arrayValues(t, fn, name, line, true)
	if !ok {
		return nil
	}
	var out []productArgv
	for _, v := range vals {
		elems, env := unwrapCommand(v, nil)
		if len(elems) == 0 {
			continue
		}
		for _, argv := range s.productStart(t, fn, elems, line, depth) {
			argv.env = append(argv.env, env...)
			out = append(out, argv)
		}
	}
	return out
}

// arrayValues returns every word list the array name can hold where
// function fn expands it, following its assignments in order: NAME=(…) is
// one more value it can hold (an earlier one may survive a branch),
// NAME+=(…) adds its words to a copy of every value, and a rebuild
// NAME=(prefix… "${NAME[@]}" suffix…) puts its words around a copy of
// every value. The values before a NAME+=(…) or rebuild are kept: the walk
// does not follow control flow, so the assignment may not run (an if, case,
// loop, && or ||, or a function that is not called). Assuming it always
// runs is not sound for the flag check: Go's flag package stops at the
// first non-flag word and a defined non-boolean flag takes the next word,
// so a skipped word can expose a later word to flag parsing (or change the
// subcommand) that the longer value hides. When the array is run as a
// command, the prefix of a rebuild must be a wrapper command unwrapCommand
// models (timeout 120, sudo, env X=1 …): anything else is an issue, since
// what it runs is not known. Suffix words are always kept: they are
// arguments. ok is false when an issue was reported.
func (s *installerScan) arrayValues(t *installerTarget, fn, name string, line int, command bool) ([][]*syntax.Word, bool) {
	assigns, why := t.facts.arrayAssigns(fn, name)
	switch {
	case why != "":
		s.issue("%s:%d: %s", t.rel, line, why)
		return nil, false
	case len(assigns) == 0:
		s.issue("%s:%d: \"${%s[@]}\" expands an array the script never assigns: the words it passes are not known", t.rel, line, name)
		return nil, false
	}
	var vals [][]*syntax.Word
	for _, a := range assigns {
		switch {
		case a.unknown != "":
			s.issue("%s:%d: %s", t.rel, a.line, a.unknown)
			return nil, false
		case a.self >= 0:
			more, ok := s.rebuild(t, name, a, vals, command)
			if !ok {
				return nil, false
			}
			vals = append(vals, more...)
		case a.appended && len(vals) > 0:
			vals = append(vals, wrapEach(nil, vals, a.elems)...)
		default:
			vals = append(vals, concatWords(a.elems))
		}
		if len(vals) > maxArrayValues {
			s.issue("%s:%d: array %s can hold more than %d values: the words it passes are not checked", t.rel, line, name, maxArrayValues)
			return nil, false
		}
	}
	return vals, true
}

// rebuild returns the values NAME=(prefix… "${NAME[@]}" suffix…) makes of
// vals (the caller keeps vals: the rebuild may not run). ok is false when
// an issue was reported.
func (s *installerScan) rebuild(t *installerTarget, name string, a shArray, vals [][]*syntax.Word, command bool) ([][]*syntax.Word, bool) {
	prefix, suffix := a.elems[:a.self], a.elems[a.self:]
	if len(vals) == 0 {
		s.issue("%s:%d: array %s is rebuilt from its own value before it is assigned: the words it holds are not modelled", t.rel, a.line, name)
		return nil, false
	}
	if command && len(prefix) > 0 && !isWrapper(prefix) {
		s.issue("%s:%d: array %s is rebuilt with words before its own value that are not a modelled wrapper command: what it runs is not known", t.rel, a.line, name)
		return nil, false
	}
	return wrapEach(prefix, vals, suffix), true
}

// wrapEach returns prefix… v suffix… for every value v, in new slices; none
// when prefix and suffix are empty (the values would only repeat).
func wrapEach(prefix []*syntax.Word, vals [][]*syntax.Word, suffix []*syntax.Word) [][]*syntax.Word {
	if len(prefix)+len(suffix) == 0 {
		return nil
	}
	out := make([][]*syntax.Word, 0, len(vals))
	for _, v := range vals {
		out = append(out, concatWords(prefix, v, suffix))
	}
	return out
}

// isWrapper reports whether words are exactly a wrapper command that
// unwrapCommand models (timeout N, sudo [opts], env [X=v], nice …): put in
// front of a command, they leave that command.
func isWrapper(words []*syntax.Word) bool {
	cmd := &syntax.Word{Parts: []syntax.WordPart{&syntax.Lit{Value: "wrapped-command"}}}
	rest, _ := unwrapCommand(concatWords(words, []*syntax.Word{cmd}), nil)
	return len(rest) == 1 && rest[0] == cmd
}

// expandArrays returns every word list words can be once each
// "${arr[@]}" is replaced by a value the array can hold (arrayValues). ok
// is false when an issue was reported.
func (s *installerScan) expandArrays(t *installerTarget, fn string, words []*syntax.Word, line int) ([][]*syntax.Word, bool) {
	outs := [][]*syntax.Word{nil}
	for _, w := range words {
		pe := singleParam(w)
		if pe == nil || pe.Param == nil || !allIndex(pe) {
			for i := range outs {
				outs[i] = concatWords(outs[i], []*syntax.Word{w})
			}
			continue
		}
		vals, ok := s.arrayValues(t, fn, pe.Param.Value, line, false)
		if !ok {
			return nil, false
		}
		var next [][]*syntax.Word
		for _, o := range outs {
			for _, v := range vals {
				next = append(next, concatWords(o, v))
			}
		}
		if len(next) > maxArrayValues {
			s.issue("%s:%d: the arrays a command expands make more than %d argument lists: the words it passes are not checked", t.rel, line, maxArrayValues)
			return nil, false
		}
		outs = next
	}
	return outs, true
}

// productFlags resolves every flag of a product start, as Go's flag
// package reads them: parsing stops at "--", "-" or the first non-flag
// word, a defined non-boolean flag written without "=" takes the next word,
// and an undefined flag stops it with an error (an issue).
// Arrays expand in the scope of the function the start is in; each word
// list the expansion can make is checked.
func (s *installerScan) productFlags(t *installerTarget, line int, argv productArgv) {
	lists, ok := s.expandArrays(t, argv.fn, argv.args, line)
	if !ok {
		return
	}
	for _, args := range lists {
		s.flagList(t, argv, args)
	}
}

// flagList resolves the flags of one word list of a product start.
func (s *installerScan) flagList(t *installerTarget, argv productArgv, args []*syntax.Word) {
	for i := 0; i < len(args); i++ {
		at := t.rel + ":" + strconv.Itoa(int(args[i].Pos().Line()))
		lit, ok := wordLiteral(args[i])
		if !ok {
			s.issue("%s (a %s start) has a computed word at a flag position: the flags it passes are not known", at, argv.comp)
			return
		}
		if lit == "--" || lit == "-" || !strings.HasPrefix(lit, "-") {
			return
		}
		name, _, hasEq := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(lit, "-"), "-"), "=")
		key := argv.set + ":-" + name
		switch {
		case s.flags[argv.comp+":"+key]:
			if s.flagOnce(at, argv.comp, "-"+name, KindFlag+":"+argv.comp+":"+key) {
				s.decls = append(s.decls, Decl{Kind: KindFlag, Component: argv.comp, Key: key, Pos: at})
			}
			if !hasEq && !s.setBools[argv.comp+":"+key] {
				i++
			}
		case builtinHelp[name]:
			s.flagOnce(at, argv.comp, "-"+name, "flag package built-in: prints the usage and exits")
			return
		default:
			s.issue("%s passes flag -%s to %s (flag set %s), which defines no such flag: Go's flag package refuses it", at, name, argv.comp, argv.set)
			s.flagOnce(at, argv.comp, "-"+name, "ISSUE: the product defines no such flag")
			return
		}
	}
}

// flagOnce records a flag occurrence unless the same word was already
// recorded the same way, and reports whether it is new.
func (s *installerScan) flagOnce(at, comp, name, resolution string) bool {
	k := strings.Join([]string{"flag", at, comp, name, resolution}, "\x00")
	if s.seen[k] {
		return false
	}
	s.seen[k] = true
	s.record(at, comp, "flag", name, resolution)
	return true
}

var (
	dockerRunBool = set([]string{"--rm", "-d", "--detach", "-i", "--interactive", "-t", "--tty", "-it", "-ti", "--privileged",
		"--init", "--read-only", "-q", "--quiet", "-P", "--publish-all", "--no-healthcheck", "--oom-kill-disable", "--sig-proxy"})
	dockerRunValued = set([]string{"-e", "--env", "-v", "--volume", "-w", "--workdir", "-u", "--user", "--name", "--network", "--net",
		"--entrypoint", "-p", "--publish", "--mount", "--env-file", "--platform", "--pull", "--security-opt", "--cap-add", "--cap-drop",
		"-l", "--label", "--tmpfs", "--ulimit", "--add-host", "--dns", "-h", "--hostname", "-m", "--memory", "--cpus", "--restart",
		"--log-driver", "--log-opt", "--group-add", "--device", "--ipc", "--pid", "--userns", "--cidfile", "--stop-signal",
		"--stop-timeout", "--shm-size", "--volumes-from", "--expose", "--label-file", "--cgroupns", "--uts", "--pids-limit", "-a", "--attach"})
	dockerExecValued    = set([]string{"-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir", "--detach-keys"})
	composeGlobalValued = set([]string{"-f", "--file", "-p", "--project-name", "--project-directory", "--env-file", "--profile", "--ansi", "--progress", "--parallel"})
	composeExecValued   = set([]string{"-e", "--env", "-u", "--user", "-w", "--workdir", "--index", "--name", "-v", "--volume", "--entrypoint", "-p", "--publish", "-l", "--label"})
)

// container resolves docker/podman run, exec and compose exec/run.
func (s *installerScan) container(t *installerTarget, fn string, args []*syntax.Word, line int) []productArgv {
	if len(args) == 0 {
		return nil
	}
	switch args[0].Lit() {
	case "run":
		return s.containerRun(t, fn, args[1:], line)
	case "exec":
		return s.execProduct(t, skipOpts(args[1:], dockerExecValued), line)
	case "compose":
		rest := skipOpts(args[1:], composeGlobalValued)
		if len(rest) > 0 && (rest[0].Lit() == "exec" || rest[0].Lit() == "run") {
			return s.execProduct(t, skipOpts(rest[1:], composeExecValued), line)
		}
	}
	return nil
}

// execProduct resolves "<container or service> <command…>": a product
// start when the command is a product binary.
func (s *installerScan) execProduct(t *installerTarget, rest []*syntax.Word, line int) []productArgv {
	if len(rest) < 2 {
		return nil
	}
	lit, ok := wordLiteral(rest[1])
	if !ok {
		return nil
	}
	comp, ok := s.prod.component(lit)
	if !ok {
		return nil
	}
	return []productArgv{s.withSubcommand(t, productArgv{comp: comp, set: "default", args: rest[2:]}, line)}
}

// containerRun resolves `docker run [options] IMAGE [args…]`: a product
// image runs its entrypoint, the product, with args as its flags. Every
// option must be modelled (otherwise which word is the image is not known)
// and the image must resolve to literal candidates.
func (s *installerScan) containerRun(t *installerTarget, fn string, args []*syntax.Word, line int) []productArgv {
	lists, ok := s.expandArrays(t, fn, args, line)
	if !ok {
		return nil
	}
	var out []productArgv
	for _, words := range lists {
		argv, ok := s.runArgv(t, words, line)
		if ok {
			out = append(out, argv)
		}
	}
	return out
}

// runArgv resolves one word list of docker run.
func (s *installerScan) runArgv(t *installerTarget, words []*syntax.Word, line int) (productArgv, bool) {
	i, env, entry, ok := s.runOptions(t, line, words)
	if !ok || i >= len(words) {
		return productArgv{}, false
	}
	comp, ok := s.imageProduct(t, words[i], line)
	if !ok {
		return productArgv{}, false
	}
	if _, isProduct := s.prod.component(entry); entry != "" && !isProduct {
		s.issue("%s:%d: a product image is run with --entrypoint %q: what that entrypoint starts is not modelled", t.rel, line, entry)
		return productArgv{}, false
	}
	return productArgv{comp: comp, set: "default", args: words[i+1:], env: env}, true
}

// runOptions reads docker run's options and returns the index of the image
// word, the variables -e passes and the --entrypoint. An unmodelled option
// is an issue: which word is the image is then not known.
func (s *installerScan) runOptions(t *installerTarget, line int, words []*syntax.Word) (i int, env []string, entry string, ok bool) {
	for ; i < len(words); i++ {
		lit, isLit := wordLiteral(words[i])
		if !isLit || !strings.HasPrefix(lit, "-") || lit == "-" {
			break
		}
		if lit == "--" {
			i++
			break
		}
		name, val, hasEq := strings.Cut(lit, "=")
		if dockerRunBool[name] {
			continue
		}
		if !dockerRunValued[name] {
			s.issue("%s:%d: docker run option %s is not modelled: which word is the image is not known", t.rel, line, name)
			return 0, nil, "", false
		}
		valWord := words[min(i+1, len(words)-1)]
		if !hasEq {
			i++
			val, _ = wordLiteral(valWord)
		}
		switch name {
		case "-e", "--env":
			env = append(env, s.runEnvName(t, line, hasEq, val, valWord))
		case "--entrypoint":
			entry = val
		}
	}
	return i, env, entry, true
}

func (s *installerScan) runEnvName(t *installerTarget, line int, hasEq bool, val string, w *syntax.Word) string {
	if hasEq {
		n, _, _ := strings.Cut(val, "=")
		return n
	}
	if n := envWordOf(w); n != "" {
		return n
	}
	if lit, ok := wordLiteral(w); ok && syntax.ValidName(lit) {
		return lit
	}
	s.issue("%s:%d: docker run -e with a computed variable name: the variable it passes is not known", t.rel, line)
	return ""
}

// imageProduct returns the product an image runs: its literal candidates
// (a literal word, or every literal a variable is assigned or defaults
// to) are checked against productImages and the product's namespace. An
// image with no literal candidate is an issue.
func (s *installerScan) imageProduct(t *installerTarget, w *syntax.Word, line int) (string, bool) {
	var cands []string
	if lit, ok := wordLiteral(w); ok {
		cands = []string{lit}
	} else if pe := singleParam(w); pe != nil && pe.Param != nil && pe.Exp == nil {
		cands = t.facts.literals[pe.Param.Value]
	}
	if len(cands) == 0 {
		s.issue("%s:%d: docker run of an image the script computes: whether it starts a product is not known", t.rel, line)
		return "", false
	}
	for _, c := range uniqSorted(append([]string{}, cands...)) {
		if !productBase(c) {
			continue
		}
		repo := imageRepo(c)
		seg := strings.ToLower(path.Base(repo))
		if comp, ok := s.prod.bins[seg]; ok {
			return comp, true
		}
		for _, p := range s.products {
			if p.Component == seg {
				return p.Component, true
			}
		}
		s.issue("%s:%d: product image %q: which product it runs is not known", t.rel, line, c)
		return "", false
	}
	return "", false
}

// installerRun resolves `bash <installer> …`: each variable set for it must
// be one the other installer reads; its position is evidence on that
// installer's declaration.
func (s *installerScan) installerRun(t *installerTarget, c shCall, args []*syntax.Word, env []string) {
	if b := path.Base(args[0].Lit()); (b != "bash" && b != "sh" && b != "dash") || len(env) == 0 {
		return
	}
	rest := skipOpts(args[1:], nil)
	if len(rest) == 0 {
		return
	}
	var cands []string
	if lit, ok := wordLiteral(rest[0]); ok {
		cands = []string{lit}
	} else if pe := singleParam(rest[0]); pe != nil && pe.Param != nil {
		cands = t.facts.literals[pe.Param.Value]
	}
	for _, rel := range uniqSorted(append([]string{}, cands...)) {
		callee := s.byPath[strings.TrimPrefix(rel, "./")]
		if callee == nil {
			continue
		}
		for _, name := range env {
			if !callee.knobs[name] {
				s.issue("%s:%d passes %s to installer %s, which does not read it", t.rel, c.line, name, callee.rel)
				continue
			}
			s.envSetting(t.rel, c.line, callee.comp, "env", name, s.knobReason(callee.facts, name))
			s.occ[len(s.occ)-1].Setting = "installer_env"
		}
	}
}
