package surface

// The restricted shell subset a deployment's entrypoint script may use to
// start a product (docker-compose.ha.yml builds the proxy's argv in a
// variable, then `exec ./culvert $ARGS`). The analyser reads assignments,
// `if`/`then`/`else`/`elif`/`fi`, the conditions and messages around them
// (`[`, `test`, `echo`, `printf`, `exit`, `true`, `false`, `:`),
// redirections and the product's own start, with or without `exec`. It takes
// the union of every branch, so it can only find more flags than one run
// passes, never fewer. Everything else (command substitution, parameter
// operators, positional parameters, here-documents, subshells, loops, case,
// functions, eval, sourcing, any other program) is refused, never skipped.

import (
	"fmt"
	"path"
	"strings"
)

type shSeg struct {
	text   string // literal text, or the variable name of a reference
	ref    bool
	quoted bool
}

type shWord struct {
	segs []shSeg
	line int
}

// literal returns the word's text when it has no reference.
func (w *shWord) literal() (string, bool) {
	var b strings.Builder
	for _, s := range w.segs {
		if s.ref {
			return "", false
		}
		b.WriteString(s.text)
	}
	return b.String(), true
}

// unquotedLiteral reports whether the word is plain unquoted text (a keyword
// or an assignment can only be written that way).
func (w *shWord) unquotedLiteral() (string, bool) {
	if len(w.segs) == 0 || w.segs[0].ref || w.segs[0].quoted {
		return "", false
	}
	return w.segs[0].text, true
}

// shLexer splits a script into words and command separators.
type shLexer struct {
	src      string
	i        int
	line     int
	cmds     [][]*shWord
	cmd      []*shWord
	cur      *shWord
	skipNext bool // the next word is a redirection target
}

func lexShell(src string, line int) ([][]*shWord, error) {
	l := &shLexer{src: src, line: line}
	for l.i < len(l.src) {
		if err := l.step(); err != nil {
			return nil, err
		}
	}
	l.endWord()
	if l.skipNext {
		return nil, fmt.Errorf("line %d: redirection without a target", l.line)
	}
	l.endCmd()
	return l.cmds, nil
}

func (l *shLexer) step() error {
	c := l.src[l.i]
	switch c {
	case '\\':
		return l.backslash()
	case '\'':
		return l.single()
	case '"':
		return l.double()
	case '$':
		return l.dollar(false)
	case '`':
		return fmt.Errorf("line %d: command substitution is not modelled", l.line)
	case ' ', '\t', '\r':
		l.endWord()
	case '\n':
		l.endWord()
		l.endCmd()
		l.line++
	case ';', '&', '|':
		return l.separator()
	case '<', '>':
		return l.redirect()
	case '(', ')', '{', '}':
		return fmt.Errorf("line %d: %q (subshell, group or function) is not modelled", l.line, c)
	case '#':
		if l.cur == nil {
			l.comment()
			return nil
		}
		l.lit("#", false)
	default:
		l.lit(string(c), false)
	}
	l.i++
	return nil
}

func (l *shLexer) lit(s string, quoted bool) {
	if l.cur == nil {
		l.cur = &shWord{line: l.line}
	}
	if n := len(l.cur.segs); n > 0 && !l.cur.segs[n-1].ref && l.cur.segs[n-1].quoted == quoted {
		l.cur.segs[n-1].text += s
		return
	}
	l.cur.segs = append(l.cur.segs, shSeg{text: s, quoted: quoted})
}

func (l *shLexer) ref(name string, quoted bool) {
	if l.cur == nil {
		l.cur = &shWord{line: l.line}
	}
	l.cur.segs = append(l.cur.segs, shSeg{text: name, ref: true, quoted: quoted})
}

func (l *shLexer) endWord() {
	if l.cur == nil {
		return
	}
	if l.skipNext {
		l.skipNext = false
	} else {
		l.cmd = append(l.cmd, l.cur)
	}
	l.cur = nil
}

func (l *shLexer) endCmd() {
	if len(l.cmd) > 0 {
		l.cmds = append(l.cmds, l.cmd)
	}
	l.cmd = nil
}

func (l *shLexer) comment() {
	for l.i < len(l.src) && l.src[l.i] != '\n' {
		l.i++
	}
}

func (l *shLexer) backslash() error {
	if l.i+1 >= len(l.src) {
		return fmt.Errorf("line %d: trailing backslash", l.line)
	}
	next := l.src[l.i+1]
	l.i += 2
	if next == '\n' {
		l.line++
		return nil
	}
	l.lit(string(next), true)
	return nil
}

func (l *shLexer) single() error {
	end := strings.IndexByte(l.src[l.i+1:], '\'')
	if end < 0 {
		return fmt.Errorf("line %d: unterminated single quote", l.line)
	}
	s := l.src[l.i+1 : l.i+1+end]
	l.lit(s, true)
	l.line += strings.Count(s, "\n")
	l.i += end + 2
	return nil
}

func (l *shLexer) double() error {
	l.i++
	l.lit("", true) // "" is an (empty) word
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch c {
		case '"':
			l.i++
			return nil
		case '`':
			return fmt.Errorf("line %d: command substitution is not modelled", l.line)
		case '$':
			if err := l.dollar(true); err != nil {
				return err
			}
			continue
		case '\\':
			l.doubleEscape()
			continue
		case '\n':
			l.line++
		}
		l.lit(string(c), true)
		l.i++
	}
	return fmt.Errorf("line %d: unterminated double quote", l.line)
}

// doubleEscape reads a backslash inside double quotes: it escapes only $, `,
// ", \ and a newline (a line continuation); before anything else it is a
// literal backslash.
func (l *shLexer) doubleEscape() {
	if l.i+1 >= len(l.src) {
		l.lit(`\`, true)
		l.i++
		return
	}
	next := l.src[l.i+1]
	l.i += 2
	switch next {
	case '$', '`', '"', '\\':
		l.lit(string(next), true)
	case '\n':
		l.line++
	default:
		l.lit(`\`+string(next), true)
	}
}

// dollar reads a parameter expansion. Only $NAME and ${NAME} are modelled.
func (l *shLexer) dollar(quoted bool) error {
	rest := l.src[l.i+1:]
	switch {
	case strings.HasPrefix(rest, "{"):
		end := strings.IndexByte(rest, '}')
		if end < 0 || !isShellName(rest[1:end]) {
			return fmt.Errorf("line %d: parameter expansion %q is not modelled (only $NAME and ${NAME})", l.line, "$"+shellSnippet(rest))
		}
		l.ref(rest[1:end], quoted)
		l.i += end + 2
	case strings.HasPrefix(rest, "("):
		return fmt.Errorf("line %d: command substitution is not modelled", l.line)
	case rest != "" && strings.IndexByte("0123456789@*#?$!-", rest[0]) >= 0:
		return fmt.Errorf("line %d: special parameter $%c is not modelled", l.line, rest[0])
	case rest != "" && isNameStart(rest[0]):
		n := 1
		for n < len(rest) && isNameChar(rest[n]) {
			n++
		}
		l.ref(rest[:n], quoted)
		l.i += n + 1
	default:
		l.lit("$", quoted)
		l.i++
	}
	return nil
}

func (l *shLexer) separator() error {
	c := l.src[l.i]
	if c == '&' && strings.HasPrefix(l.src[l.i:], "&>") {
		return l.redirect()
	}
	if strings.HasPrefix(l.src[l.i:], ";;") {
		return fmt.Errorf("line %d: case is not modelled", l.line)
	}
	l.endWord()
	l.endCmd()
	l.i++
	if l.i < len(l.src) && (l.src[l.i] == c && c != ';') {
		l.i++ // && or ||
	}
	return nil
}

// redirect drops a redirection and its target: it changes where output
// goes, never the argv. A here-document is refused.
func (l *shLexer) redirect() error {
	if l.cur != nil {
		if s, ok := l.cur.literal(); ok && s != "" && strings.Trim(s, "0123456789") == "" && !l.cur.segs[0].quoted {
			l.cur = nil // an fd number such as the 2 in 2>&1
		} else {
			l.endWord()
		}
	}
	if strings.HasPrefix(l.src[l.i:], "<<") {
		return fmt.Errorf("line %d: here-document is not modelled", l.line)
	}
	j := l.i
	for j < len(l.src) && strings.IndexByte("<>&|", l.src[j]) >= 0 {
		j++
	}
	op := l.src[l.i:j]
	l.i = j
	if strings.HasSuffix(op, "&") && op != "&" {
		k := l.i
		for k < len(l.src) && strings.IndexByte("0123456789-", l.src[k]) >= 0 {
			k++
		}
		if k > l.i {
			l.i = k
			return nil
		}
	}
	l.skipNext = true
	return nil
}

func isShellName(s string) bool {
	if s == "" || !isNameStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isNameChar(s[i]) {
			return false
		}
	}
	return true
}

func isNameStart(c byte) bool { return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') }
func isNameChar(c byte) bool  { return isNameStart(c) || (c >= '0' && c <= '9') }

func shellSnippet(s string) string {
	if i := strings.IndexAny(s, "\n "); i >= 0 {
		return s[:i]
	}
	return s
}

// scriptResult is what an entrypoint script does with the environment.
type scriptResult struct {
	invocations []invocation
	// refs holds every environment variable the script reads (a name it
	// never assigns), with the first line that reads it.
	refs map[string]int
	// feeds maps an environment variable to the product flags whose value
	// it supplies.
	feeds map[string][]string
}

// script is the analysis state of one script.
type script struct {
	bins    map[string]string
	vars    map[string]bool       // names the script assigns
	defs    map[string][][]argTok // every assignment's value, word-split
	res     *scriptResult
	pending []*invocationWords
}

type invocationWords struct {
	inv   invocation
	words []*shWord
}

// shellKeywords may lead a command; they are dropped (both branches count).
var shellKeywords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "!": true}

// unsupportedKeywords are compound commands the analyser refuses.
var unsupportedKeywords = map[string]bool{"for": true, "while": true, "until": true, "case": true, "select": true, "function": true, "do": true, "done": true}

// inertCommands do not start a program the analyser must follow.
var inertCommands = map[string]bool{"[": true, "test": true, "echo": true, "printf": true, "exit": true, "true": true, "false": true, ":": true}

// analyseScript resolves what a "<shell> -c" script starts.
func analyseScript(src string, line int, bins map[string]string) (*scriptResult, error) {
	cmds, err := lexShell(src, line)
	if err != nil {
		return nil, err
	}
	s := &script{bins: bins, vars: map[string]bool{}, defs: map[string][][]argTok{},
		res: &scriptResult{refs: map[string]int{}, feeds: map[string][]string{}}}
	for i := range cmds {
		cmds[i] = s.stripKeywords(cmds[i])
		for _, w := range leadingAssignments(cmds[i]) {
			name, _, _ := strings.Cut(w.segs[0].text, "=")
			s.vars[name] = true
		}
	}
	for _, cmd := range cmds {
		if err := s.command(cmd); err != nil {
			return nil, err
		}
	}
	for _, p := range s.pending {
		if err := s.finish(p); err != nil {
			return nil, err
		}
	}
	if len(s.res.invocations) == 0 {
		return nil, fmt.Errorf("line %d: the script starts no product binary", line)
	}
	return s.res, nil
}

func (s *script) stripKeywords(cmd []*shWord) []*shWord {
	for len(cmd) > 0 {
		kw, ok := cmd[0].unquotedLiteral()
		if !ok || len(cmd[0].segs) != 1 || !shellKeywords[kw] {
			break
		}
		cmd = cmd[1:]
	}
	return cmd
}

// leadingAssignments returns the NAME=value words that lead a command.
func leadingAssignments(cmd []*shWord) []*shWord {
	var out []*shWord
	for _, w := range cmd {
		t, ok := w.unquotedLiteral()
		name, _, found := strings.Cut(t, "=")
		if !ok || !found || !isShellName(name) {
			break
		}
		out = append(out, w)
	}
	return out
}

func (s *script) command(cmd []*shWord) error {
	if len(cmd) == 0 {
		return nil
	}
	for _, w := range cmd {
		s.collectRefs(w)
	}
	assigns := leadingAssignments(cmd)
	rest := cmd[len(assigns):]
	if len(rest) == 0 {
		return s.assign(assigns)
	}
	name, ok := rest[0].literal()
	if !ok {
		return fmt.Errorf("line %d: the command name is computed at run time", rest[0].line)
	}
	if name == "exec" {
		if len(rest) == 1 {
			return nil // `exec` with only redirections
		}
		rest = rest[1:]
		if name, ok = rest[0].literal(); !ok || strings.HasPrefix(name, "-") {
			return fmt.Errorf("line %d: exec of a computed command or with options is not modelled", rest[0].line)
		}
	}
	switch {
	case unsupportedKeywords[name]:
		return fmt.Errorf("line %d: %q is not modelled", rest[0].line, name)
	case inertCommands[name]:
		return nil
	}
	comp, isProduct := s.bins[strings.ToLower(path.Base(name))]
	if !isProduct {
		return fmt.Errorf("line %d: the script runs %q, which the deployment analyser does not model", rest[0].line, name)
	}
	inv := invocation{component: comp, binary: name, line: rest[0].line}
	for _, a := range assigns {
		n, v, _ := strings.Cut(a.segs[0].text, "=")
		inv.env = append(inv.env, envSet{name: n, value: v, line: a.line})
	}
	s.pending = append(s.pending, &invocationWords{inv: inv, words: rest[1:]})
	return nil
}

func (s *script) collectRefs(w *shWord) {
	for _, g := range w.segs {
		if g.ref && !s.vars[g.text] {
			if _, seen := s.res.refs[g.text]; !seen {
				s.res.refs[g.text] = w.line
			}
		}
	}
}

// assign records each variable's value, split into the words an unquoted
// expansion of it produces.
func (s *script) assign(words []*shWord) error {
	for _, w := range words {
		name, first, _ := strings.Cut(w.segs[0].text, "=")
		segs := append([]shSeg{{text: first, quoted: w.segs[0].quoted}}, w.segs[1:]...)
		toks, err := s.split(segs, w.line)
		if err != nil {
			return err
		}
		s.defs[name] = append(s.defs[name], toks)
	}
	return nil
}

// split word-splits an assigned value. A script variable inside it must
// stand alone (it is spliced); an environment variable becomes part of the
// token it touches.
func (s *script) split(segs []shSeg, line int) ([]argTok, error) {
	sp := &splitter{line: line}
	for _, g := range segs {
		switch {
		case g.ref && s.vars[g.text]:
			if sp.open {
				return nil, fmt.Errorf("line %d: script variable $%s is joined to other text", sp.line, g.text)
			}
			sp.out = append(sp.out, argTok{text: markVarOpen + g.text + markVarClose, line: sp.line})
		case g.ref:
			sp.add(markEnvOpen + g.text + markEnvClose)
		default:
			sp.literal(g.text)
		}
	}
	sp.flush()
	return sp.out, nil
}

// splitter accumulates the words of an unquoted expansion.
type splitter struct {
	out  []argTok
	cur  strings.Builder
	open bool
	line int
}

func (sp *splitter) add(s string) {
	if !sp.open {
		sp.open = true
		sp.out = append(sp.out, argTok{line: sp.line})
	}
	sp.cur.WriteString(s)
}

func (sp *splitter) flush() {
	if sp.open {
		sp.out[len(sp.out)-1].text = sp.cur.String()
		sp.cur.Reset()
		sp.open = false
	}
}

func (sp *splitter) literal(text string) {
	for i := 0; i < len(text); i++ {
		switch c := text[i]; c {
		case ' ', '\t', '\n':
			sp.flush()
			if c == '\n' {
				sp.line++
			}
		default:
			sp.add(string(c))
		}
	}
}

// finish resolves one product start: its own words, then every value of
// each script variable it splices (and of the variables those splice).
func (s *script) finish(p *invocationWords) error {
	primary := make([]argTok, 0, len(p.words))
	for _, w := range p.words {
		t, err := s.execToken(w)
		if err != nil {
			return err
		}
		primary = append(primary, t)
	}
	seqs := [][]argTok{primary}
	seen := map[string]bool{}
	for i := 0; i < len(seqs); i++ {
		for _, t := range seqs[i] {
			if name := strings.Trim(t.text, markVarOpen+markVarClose); isSplice(t.text) && !seen[name] {
				seen[name] = true
				seqs = append(seqs, s.defs[name]...)
			}
		}
	}
	inv := p.inv
	for _, seq := range seqs {
		uses, err := productFlags(seq)
		if err != nil {
			return err
		}
		inv.flags = append(inv.flags, uses...)
	}
	for _, f := range inv.flags {
		for _, e := range envRefs(f.value) {
			s.res.feeds[e] = append(s.res.feeds[e], f.name)
		}
	}
	s.res.invocations = append(s.res.invocations, inv)
	return nil
}

// execToken turns one word of a product start into one argv token. A script
// variable may only be spliced unquoted and alone.
func (s *script) execToken(w *shWord) (argTok, error) {
	if len(w.segs) == 1 && w.segs[0].ref && !w.segs[0].quoted && s.vars[w.segs[0].text] {
		return argTok{text: markVarOpen + w.segs[0].text + markVarClose, line: w.line}, nil
	}
	var b strings.Builder
	for _, g := range w.segs {
		switch {
		case g.ref && s.vars[g.text]:
			return argTok{}, fmt.Errorf("line %d: script variable $%s is quoted or joined to other text where the product reads it", w.line, g.text)
		case g.ref:
			b.WriteString(markEnvOpen + g.text + markEnvClose)
		default:
			b.WriteString(g.text)
		}
	}
	return argTok{text: b.String(), line: w.line}, nil
}
