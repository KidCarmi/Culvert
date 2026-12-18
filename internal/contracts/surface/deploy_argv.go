package surface

// Deployment command lines (ADR-0066 §16.7, deployment channels): the argv a
// shipped artifact hands a product binary, and how Go's flag package reads
// it. The restricted shell subset an entrypoint script may use is in
// deploy_shell.go.

import (
	"fmt"
	"path"
	"strings"
)

// Word markers. A deployment artifact is text; one that carries any of these
// bytes is refused before it is read (deployText), so a marker in a token
// always comes from the analyser, never from the artifact.
const (
	markOpaque   = "\x00" // a part known only when the stack starts (host interpolation, a unit specifier)
	markEnvOpen  = "\x01" // \x01NAME\x02: the value of environment variable NAME
	markEnvClose = "\x02"
	markVarOpen  = "\x03" // \x03NAME\x04: the unquoted, word-split value of script variable NAME
	markVarClose = "\x04"
	markAll      = markOpaque + markEnvOpen + markEnvClose + markVarOpen + markVarClose
)

// argTok is one argv element and the artifact line it comes from.
type argTok struct {
	text string
	line int
}

// flagUse is one flag a deployment passes to a product.
type flagUse struct {
	name, value string
	line        int
}

// builtinHelp are the names Go's flag package answers itself (it prints the
// usage and exits) when the program does not define them.
var builtinHelp = map[string]bool{"h": true, "help": true}

// productIndex is what the deployment analyser knows of the products: the
// binary each one starts from and how Go's flag package reads each flag.
type productIndex struct {
	bins  map[string]string // lower-case binary file name -> component
	flags map[string]bool   // "component:name" of every default-set flag
	bools map[string]bool   // "component:name" of every boolean one
}

// component returns the product an executable path starts, if any.
func (p *productIndex) component(exe string) (string, bool) {
	if p == nil {
		return "", false
	}
	c, ok := p.bins[strings.ToLower(path.Base(exe))]
	return c, ok
}

// flagArity is how Go's flag package reads a "-name" token written without
// "=".
type flagArity int

const (
	// flagStops: the product does not define the flag (Go refuses it at
	// start-up, an issue of its own) or it is the built-in -h/-help (Go
	// prints the usage and exits); either way nothing after it is read.
	flagStops flagArity = iota
	flagBool            // a boolean flag: the next token is not its value
	flagValue           // every other flag: the next token is its value
)

// arity returns how a component's flag reads the token after it.
func (p *productIndex) arity(comp, name string) flagArity {
	k := comp + ":" + name
	switch {
	case p == nil || !p.flags[k]:
		return flagStops
	case p.bools[k]:
		return flagBool
	}
	return flagValue
}

// productFlags reads the arguments after a product binary the way Go's flag
// package reads them: "-name=value" is one flag; "-name" alone takes the
// next token as its value, whatever that token looks like, unless the flag
// is boolean, when the next token is read as a flag again; and parsing
// stops at a flag the product does not define or the built-in help (arity).
// It fails closed on anything it cannot resolve: a
// positional argument (Go stops parsing there and the product refuses the
// rest, CHAOS-122), a flag name that is not static, a token that only
// expands at run time where a flag could stand, a value-taking flag with no
// token after it, and a word-split script variable where the value would
// stand (its first word would be the value, the rest flags). A script
// variable spliced where a flag stands is resolved by the caller from every
// value the script assigns it (deploy_shell.go).
func productFlags(toks []argTok, arity func(name string) flagArity) ([]flagUse, error) {
	var uses []flagUse
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if isSplice(t.text) {
			continue
		}
		if t.text == "--" {
			if i+1 < len(toks) {
				return uses, fmt.Errorf("line %d: the arguments after \"--\" are positional, so the product does not read them as flags", t.line)
			}
			break
		}
		if err := flagPosition(t); err != nil {
			return uses, err
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(t.text, "-"), "-"), "=")
		if name == "" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "=") || strings.ContainsAny(name, markAll) {
			return uses, fmt.Errorf("line %d: flag %s has no static name", t.line, showTok(t.text))
		}
		kind := arity(name)
		if kind == flagStops {
			return append(uses, flagUse{name: name, value: value, line: t.line}), nil
		}
		if !hasValue && kind == flagValue {
			if i+1 >= len(toks) {
				return uses, fmt.Errorf("line %d: flag -%s takes a value and no argument follows it: Go's flag package refuses it at start-up", t.line, name)
			}
			if isSplice(toks[i+1].text) {
				return uses, fmt.Errorf("line %d: the value of flag -%s is the word-split script variable %s: its first word is the value and the rest are read as flags, which is not modelled", t.line, name, showTok(toks[i+1].text))
			}
			i++
			value = toks[i].text
		}
		uses = append(uses, flagUse{name: name, value: value, line: t.line})
	}
	return uses, nil
}

// flagPosition fails a token that stands where only a flag may stand but is
// not a static flag token.
func flagPosition(t argTok) error {
	switch {
	case strings.HasPrefix(t.text, markEnvOpen), strings.HasPrefix(t.text, markOpaque):
		return fmt.Errorf("line %d: argument %s is only known at run time and stands where a flag would: it can expand to any flags", t.line, showTok(t.text))
	case !strings.HasPrefix(t.text, "-") || t.text == "-":
		return fmt.Errorf("line %d: positional argument %s: Go's flag parsing stops there and the product refuses the rest (CHAOS-122), so nothing after it can be resolved", t.line, showTok(t.text))
	}
	return nil
}

func isSplice(s string) bool { return strings.HasPrefix(s, markVarOpen) }

// showTok renders an encoded token for a message.
func showTok(s string) string {
	r := strings.NewReplacer(markOpaque, "${…}", markEnvOpen, "$", markEnvClose, "", markVarOpen, "$", markVarClose, "")
	return fmt.Sprintf("%q", r.Replace(s))
}

// envRefs returns the environment variables an encoded token reads.
func envRefs(s string) []string {
	var names []string
	for {
		i := strings.Index(s, markEnvOpen)
		if i < 0 {
			return names
		}
		s = s[i+1:]
		j := strings.Index(s, markEnvClose)
		if j < 0 {
			return names
		}
		names = append(names, s[:j])
		s = s[j+1:]
	}
}

// binaries maps the lower-case file name of each product binary to its
// component. A product's binary is named after the last element of its main
// package path, as `go build` names it.
func binaries(products []Product) map[string]string {
	m := map[string]string{}
	for _, p := range products {
		m[strings.ToLower(path.Base(p.Main))] = p.Component
	}
	return m
}

// shellNames are the shells whose "-c SCRIPT" form an artifact may use to
// start a product; the script is then analysed (deploy_shell.go).
var shellNames = map[string]bool{"sh": true, "bash": true, "ash": true, "dash": true}

// isShellC reports whether argv is "<shell> -c SCRIPT": the option word may
// combine -c with -e, -u and -x.
func isShellC(argv []argTok) bool {
	if len(argv) < 2 || !shellNames[path.Base(argv[0].text)] {
		return false
	}
	o := argv[1].text
	return strings.HasPrefix(o, "-") && strings.Count(o, "c") == 1 && strings.Trim(o[1:], "ceux") == ""
}

// invocation is one start of a product binary by a deployment.
type invocation struct {
	component string
	binary    string
	line      int
	flags     []flagUse
	env       []envSet // VAR=value prefixes on the command (scripts only)
}

// envSet is one environment variable a deployment sets for a product.
type envSet struct {
	name, value string
	line        int
}

// argvResult is what one argv starts: a product directly, or a shell script
// that starts one or more.
type argvResult struct {
	invocations []invocation
	script      *scriptResult // nil for a direct start
	other       string        // the executable when it is neither a product nor a modelled shell
}

// analyseArgv resolves an exec-form argv.
func analyseArgv(argv []argTok, prod *productIndex) (*argvResult, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	if strings.ContainsAny(argv[0].text, markAll) {
		return nil, fmt.Errorf("line %d: the executable %s is only known at run time", argv[0].line, showTok(argv[0].text))
	}
	if path.Base(argv[0].text) == "env" {
		return envWrapped(argv, prod)
	}
	if comp, ok := prod.component(argv[0].text); ok {
		flags, err := productFlags(argv[1:], func(n string) flagArity { return prod.arity(comp, n) })
		if err != nil {
			return nil, err
		}
		return &argvResult{invocations: []invocation{{component: comp, binary: argv[0].text, line: argv[0].line, flags: flags}}}, nil
	}
	if isShellC(argv) {
		if len(argv) != 3 {
			return nil, fmt.Errorf("line %d: %s -c takes the script and nothing after it here (extra words become $0, $1, ... which the analyser does not model)", argv[0].line, argv[0].text)
		}
		sr, err := analyseScript(argv[2].text, argv[2].line, prod)
		if err != nil {
			return nil, err
		}
		return &argvResult{invocations: sr.invocations, script: sr}, nil
	}
	if bin, tok, ok := namesProduct(argv[1:], prod); ok {
		return nil, fmt.Errorf("line %d: %s runs with an argument that names product binary %q (%s): what it does with it is not modelled", tok.line, showTok(argv[0].text), bin, showTok(tok.text))
	}
	return &argvResult{other: argv[0].text}, nil
}

// envWrapped resolves "env [NAME=VALUE ...] COMMAND ...": the assignments
// are environment the product (or script) starts with. An env option, which
// can clear, unset or split the environment and command, is refused.
func envWrapped(argv []argTok, prod *productIndex) (*argvResult, error) {
	i := 1
	var env []envSet
	for ; i < len(argv); i++ {
		t := argv[i]
		if strings.HasPrefix(t.text, "-") {
			return nil, fmt.Errorf("line %d: env option %s is not modelled", t.line, showTok(t.text))
		}
		name, value, ok := strings.Cut(t.text, "=")
		if !ok {
			break
		}
		if !isShellName(name) {
			return nil, fmt.Errorf("line %d: env assignment %s does not name a variable", t.line, showTok(t.text))
		}
		env = append(env, envSet{name: name, value: value, line: t.line})
	}
	if i == len(argv) {
		return nil, fmt.Errorf("line %d: env without a command", argv[0].line)
	}
	res, err := analyseArgv(argv[i:], prod)
	if err != nil {
		return nil, err
	}
	for j := range res.invocations {
		res.invocations[j].env = append(append([]envSet{}, env...), res.invocations[j].env...)
	}
	return res, nil
}

func isPathWordRune(r rune) bool {
	return r == '.' || r == '_' || r == '-' || r == '/' || r >= '0' && r <= '9' || r|0x20 >= 'a' && r|0x20 <= 'z'
}

// namesProduct reports an argument that names a product binary: a word of
// it (split at anything but letters, digits, ".", "_", "-" and "/") whose
// file name is a product's. A command the analyser does not model that is
// handed a product's name may start it, so that is refused.
func namesProduct(args []argTok, prod *productIndex) (string, argTok, bool) {
	for _, t := range args {
		words := strings.FieldsFunc(t.text, func(r rune) bool { return !isPathWordRune(r) })
		for _, w := range words {
			if _, ok := prod.component(w); ok {
				return path.Base(w), t, true
			}
		}
	}
	return "", argTok{}, false
}

// shellWords splits a command string the way Compose and Docker split one
// that is not a JSON list (POSIX words: blanks separate, quotes group,
// backslash escapes; no expansion). Operators are ordinary characters.
func shellWords(s string, line int) ([]argTok, error) {
	w := &wordSplitter{line: line}
	for i := 0; i < len(s); i++ {
		if err := w.step(s, &i); err != nil {
			return nil, err
		}
	}
	if w.quote != 0 {
		return nil, fmt.Errorf("line %d: unterminated %c quote", line, w.quote)
	}
	w.end()
	return w.out, nil
}

type wordSplitter struct {
	out    []argTok
	cur    strings.Builder
	inWord bool
	quote  byte
	line   int
}

func (w *wordSplitter) step(s string, i *int) error {
	c := s[*i]
	switch {
	case w.quote == '\'':
		w.quoted(c)
	case c == '\\':
		if *i+1 >= len(s) {
			return fmt.Errorf("line %d: trailing backslash", w.line)
		}
		*i++
		w.add(s[*i])
	case w.quote == '"':
		w.quoted(c)
	case c == '\'' || c == '"':
		w.quote, w.inWord = c, true
	case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		w.end()
	default:
		w.add(c)
	}
	return nil
}

func (w *wordSplitter) quoted(c byte) {
	if c == w.quote {
		w.quote = 0
		return
	}
	w.cur.WriteByte(c)
}

func (w *wordSplitter) add(c byte) {
	w.cur.WriteByte(c)
	w.inWord = true
}

func (w *wordSplitter) end() {
	if w.inWord {
		w.out = append(w.out, argTok{text: w.cur.String(), line: w.line})
		w.cur.Reset()
		w.inWord = false
	}
}
