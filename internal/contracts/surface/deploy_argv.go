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

// productFlags reads the arguments after a product binary the way Go's flag
// package reads them, over-approximating where only the flag's type would
// tell: every "-name" token is a flag, and a following token that does not
// start with "-" is its value (a boolean flag never takes one, so Go would
// stop at that token; resolving the flags after it anyway can only find
// more, never fewer). It fails closed on anything it cannot resolve: a
// positional argument (Go stops parsing there and the product refuses the
// rest, CHAOS-122), a flag name that is not static, and a token that only
// expands at run time where a flag could stand.
func productFlags(toks []argTok) ([]flagUse, error) {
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
		if !hasValue && i+1 < len(toks) && !strings.HasPrefix(toks[i+1].text, "-") && !isSplice(toks[i+1].text) {
			value = toks[i+1].text
			i++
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
func analyseArgv(argv []argTok, bins map[string]string) (*argvResult, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	if strings.ContainsAny(argv[0].text, markAll) {
		return nil, fmt.Errorf("line %d: the executable %s is only known at run time", argv[0].line, showTok(argv[0].text))
	}
	if comp, ok := bins[strings.ToLower(path.Base(argv[0].text))]; ok {
		flags, err := productFlags(argv[1:])
		if err != nil {
			return nil, err
		}
		return &argvResult{invocations: []invocation{{component: comp, binary: argv[0].text, line: argv[0].line, flags: flags}}}, nil
	}
	if isShellC(argv) {
		if len(argv) != 3 {
			return nil, fmt.Errorf("line %d: %s -c takes the script and nothing after it here (extra words become $0, $1, ... which the analyser does not model)", argv[0].line, argv[0].text)
		}
		sr, err := analyseScript(argv[2].text, argv[2].line, bins)
		if err != nil {
			return nil, err
		}
		return &argvResult{invocations: sr.invocations, script: sr}, nil
	}
	return &argvResult{other: argv[0].text}, nil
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
