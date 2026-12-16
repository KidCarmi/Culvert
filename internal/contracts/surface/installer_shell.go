package surface

// Shell facts of one installer script (installer channel,
// discover_installer.go). The script is parsed with mvdan.cc/sh (the Bash
// grammar, which also reads the POSIX sh scripts) and walked once; nothing is
// executed. The walk records, without interpreting control flow:
//
//   - every variable the script reads: $X, ${X}, ${X:-…} and the other
//     parameter operators, ${#X}, ${X[i]}, a bare name in arithmetic, and
//     [[ -v X ]];
//   - every name the script binds: assignments, local/declare/export/
//     readonly/typeset, read targets, for and select variables, getopts,
//     printf -v and mapfile/readarray;
//   - the self-default idiom X="${X:-…}" (and : "${X:=…}"), which makes X an
//     operator knob whatever its name;
//   - the literal values a variable can hold, for the invocation model;
//   - every command, its enclosing function and its prefix assignments;
//   - every interactive read (a prompt);
//   - each construct that could hide a variable name: eval, a source of
//     anything but /etc/os-release, an indirect expansion ${!v}, ${!prefix*},
//     a nameref, and a computed name given to a binding builtin. An indirect
//     expansion whose name comes from a function parameter is resolved
//     through the function's call sites (resolveNameSinks); every other one
//     is a discovery issue.

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// shFacts is what the walk found in one script.
type shFacts struct {
	file  string
	reads map[string][]int // variable -> lines it is read on
	bound map[string]bool  // bound anywhere in the script
	// selfDefault holds X="${X:-…}" and : "${X:=…}" sites.
	selfDefault map[string][]int
	// literals holds the literal values each variable can hold (assigned
	// literals and the literal default of ${X:-lit}); computed marks a
	// variable with a non-literal assignment.
	literals map[string][]string
	computed map[string]bool
	// paramVars[fn][v] is N when every assignment to v inside function fn
	// is "$N" (a positional parameter), -1 when one is not.
	paramVars map[string]map[string]int
	funcs     map[string]bool
	// arrays holds each array's assignments in order, keyed by the scope
	// that owns them: arrayKey(fn, name) for an array function fn declares
	// local, arrayKey("", name) for the global one (assignments inside a
	// function without local included). locals marks the local ones.
	arrays    map[string][]shArray
	locals    map[string]bool
	arrayLog  []shArrayAssign // the assignments as walked, before scoping
	calls     []shCall
	prompts   []shPrompt
	indirect  []shIndirect
	osRelease bool // sources /etc/os-release
	issues    []string
}

// shArray is one array assignment. A rebuild NAME=(prefix… "${NAME[@]}"
// suffix…) keeps its other words in elems, with self the index the earlier
// value goes in (-1: no self-reference). unknown is why the words the
// assignment leaves in the array are not known ("" when they are).
type shArray struct {
	elems    []*syntax.Word
	appended bool // NAME+=(…)
	self     int
	unknown  string
	line     int
}

// shArrayAssign is one array assignment as walked, in function fn.
type shArrayAssign struct {
	fn, name string
	a        shArray
}

// shCall is one simple command.
type shCall struct {
	call *syntax.CallExpr
	fn   string // enclosing function, "" at the top level
	line int
}

// shPrompt is one interactive read.
type shPrompt struct {
	line int
	vars []string
	text string
}

// shIndirect is one ${!v} inside function fn.
type shIndirect struct {
	fn, v string
	line  int
}

// parseShell parses src and walks it. A parse error is returned: the caller
// reports it as a discovery issue (fail closed).
func parseShell(file string, src []byte) (*shFacts, error) {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(bytes.NewReader(src), file)
	if err != nil {
		return nil, fmt.Errorf("%s does not parse as a shell script: %w", file, err)
	}
	w := &shWalker{facts: &shFacts{file: file, reads: map[string][]int{}, bound: map[string]bool{},
		selfDefault: map[string][]int{}, literals: map[string][]string{}, computed: map[string]bool{},
		paramVars: map[string]map[string]int{}, funcs: map[string]bool{}, arrays: map[string][]shArray{}, locals: map[string]bool{}}}
	w.walk(f)
	w.facts.scopeArrays()
	return w.facts, nil
}

type shWalker struct {
	facts *shFacts
	stack []syntax.Node
	fn    []string
	// lineBase offsets the lines of a nested "sh -c" script to its call.
	lineBase int
}

func (w *shWalker) issue(line int, format string, a ...any) {
	w.facts.issues = append(w.facts.issues, fmt.Sprintf("%s:%d: ", w.facts.file, line)+fmt.Sprintf(format, a...))
}

func (w *shWalker) line(p syntax.Pos) int { return w.lineBase + int(p.Line()) }

func (w *shWalker) curFn() string {
	if len(w.fn) == 0 {
		return ""
	}
	return w.fn[len(w.fn)-1]
}

func (w *shWalker) walk(root syntax.Node) {
	syntax.Walk(root, func(n syntax.Node) bool {
		if n == nil {
			if top := w.stack[len(w.stack)-1]; isFunc(top) {
				w.fn = w.fn[:len(w.fn)-1]
			}
			w.stack = w.stack[:len(w.stack)-1]
			return true
		}
		w.stack = append(w.stack, n)
		w.visit(n)
		return true
	})
}

func isFunc(n syntax.Node) bool { _, ok := n.(*syntax.FuncDecl); return ok }

func (w *shWalker) visit(n syntax.Node) {
	switch x := n.(type) {
	case *syntax.FuncDecl:
		w.facts.funcs[x.Name.Value] = true
		w.fn = append(w.fn, x.Name.Value)
	case *syntax.ParamExp:
		w.param(x)
	case *syntax.CallExpr:
		w.callExpr(x)
	case *syntax.DeclClause:
		w.declClause(x)
	case *syntax.ForClause:
		if it, ok := x.Loop.(*syntax.WordIter); ok && it.Name != nil {
			w.bind(it.Name.Value)
		}
	case *syntax.ArithmExp, *syntax.ArithmCmd, *syntax.LetClause, *syntax.CStyleLoop:
		w.arithmNode(n)
	case *syntax.UnaryTest:
		if word, ok := x.X.(*syntax.Word); ok && x.Op == syntax.TsVarSet {
			if lit := word.Lit(); syntax.ValidName(lit) {
				w.read(lit, w.line(word.Pos()))
			}
		}
	case *syntax.BinaryTest:
		if x.Op == syntax.TsReMatch {
			w.bind("BASH_REMATCH")
		}
	}
}

// arithmNode records the variables of an arithmetic command or expansion.
func (w *shWalker) arithmNode(n syntax.Node) {
	switch x := n.(type) {
	case *syntax.ArithmExp:
		w.arithm(x.X)
	case *syntax.ArithmCmd:
		w.arithm(x.X)
	case *syntax.LetClause:
		for _, e := range x.Exprs {
			w.arithm(e)
		}
	case *syntax.CStyleLoop:
		w.arithm(x.Init)
		w.arithm(x.Cond)
		w.arithm(x.Post)
	}
}

// arithm records every bare variable name of an arithmetic expression.
func (w *shWalker) arithm(e syntax.ArithmExpr) {
	if e == nil {
		return
	}
	syntax.Walk(e, func(n syntax.Node) bool {
		if word, ok := n.(*syntax.Word); ok {
			if lit := word.Lit(); syntax.ValidName(lit) {
				w.read(lit, w.line(word.Pos()))
			}
		}
		return n != nil
	})
}

func (w *shWalker) read(name string, line int) {
	w.facts.reads[name] = append(w.facts.reads[name], line)
}

func (w *shWalker) bind(name string) { w.facts.bound[name] = true }

// param records one parameter expansion.
func (w *shWalker) param(pe *syntax.ParamExp) {
	if pe.Param == nil {
		return
	}
	name, line := pe.Param.Value, w.line(pe.Pos())
	if pe.Index != nil {
		w.arithm(pe.Index)
	}
	switch {
	case pe.Excl && pe.Names != 0:
		w.issue(line, "${!%s*} expands the names of every variable starting %q: the variables it reads are not known", name, name)
	case pe.Excl && pe.Index != nil:
		w.read(name, line) // ${!arr[@]}: the keys of arr
	case pe.Excl:
		w.facts.indirect = append(w.facts.indirect, shIndirect{fn: w.curFn(), v: name, line: line})
		w.read(name, line)
	case syntax.ValidName(name):
		w.read(name, line)
	}
}

// callExpr records one simple command: a bare assignment binds; a command
// with arguments is recorded with its prefix assignments, and binding
// builtins and name-hiding constructs are handled.
func (w *shWalker) callExpr(c *syntax.CallExpr) {
	if len(c.Args) == 0 {
		for _, a := range c.Assigns {
			w.assign(a)
		}
		return
	}
	line := w.line(c.Args[0].Pos())
	w.facts.calls = append(w.facts.calls, shCall{call: c, fn: w.curFn(), line: line})
	for _, a := range c.Assigns {
		if a.Name != nil {
			w.bind(a.Name.Value) // X=v cmd: the script sets X for cmd
		}
	}
	switch c.Args[0].Lit() {
	case "eval":
		w.issue(line, "eval runs text built at run time: the variables it reads and sets are not known")
	case ".", "source":
		w.source(c, line)
	case "read":
		w.readBuiltin(c, line)
	case "getopts":
		w.nameArg(c, 2, line)
	case "printf":
		w.optName(c, "-v", line)
	case "mapfile", "readarray":
		w.lastName(c, line)
	case ":":
		w.colon(c)
	case "sh", "bash", "dash":
		w.shellC(c, line)
	}
}

// assign records a bare assignment X=… (or X+=…, X=(…)).
func (w *shWalker) assign(a *syntax.Assign) {
	if a.Name == nil {
		return
	}
	name := a.Name.Value
	w.bind(name)
	switch {
	case a.Array != nil:
		w.array(name, a)
	case a.Index != nil:
		w.arrayUnknown(name, w.line(a.Pos()), "an element assignment")
	}
	switch {
	case a.Value == nil:
		w.computedValue(name)
	case selfDefaultOf(a.Value) == name:
		w.facts.selfDefault[name] = append(w.facts.selfDefault[name], w.line(a.Pos()))
		w.literalValue(name, a.Value)
	default:
		w.literalValue(name, a.Value)
	}
	w.paramVar(name, a.Value)
}

func (w *shWalker) computedValue(name string) { w.facts.computed[name] = true }

// array records an array assignment NAME=(…) or NAME+=(…) in its function.
// A whole-array self-reference "${NAME[@]}" marks where the earlier value
// goes; any other use of the array's own value is not modelled.
func (w *shWalker) array(name string, a *syntax.Assign) {
	x := shArray{appended: a.Append, self: -1, line: w.line(a.Pos())}
	for _, e := range a.Array.Elems {
		switch {
		case e.Value == nil:
		case isWholeArray(e.Value, name) && x.self >= 0:
			x.unknown = fmt.Sprintf("array %s is rebuilt from its own value more than once: the words it holds are not modelled", name)
		case isWholeArray(e.Value, name):
			x.self = len(x.elems)
		case refersTo(e.Value, name):
			x.unknown = fmt.Sprintf("array %s is rebuilt from part of its own value: the words it holds are not modelled", name)
		default:
			x.elems = append(x.elems, e.Value)
		}
	}
	if a.Append && x.self >= 0 && x.unknown == "" {
		x.unknown = fmt.Sprintf("array %s appends its own value: the words it holds are not modelled", name)
	}
	w.logArray(name, x)
}

// arrayUnknown records an assignment that leaves words the walk cannot
// read in an array (an element assignment, read -a, mapfile).
func (w *shWalker) arrayUnknown(name string, line int, how string) {
	w.logArray(name, shArray{self: -1, line: line,
		unknown: fmt.Sprintf("array %s is assigned by %s: the words it holds are not known", name, how)})
}

func (w *shWalker) logArray(name string, x shArray) {
	w.facts.arrayLog = append(w.facts.arrayLog, shArrayAssign{fn: w.curFn(), name: name, a: x})
}

// isWholeArray reports "${name[@]}" (or [*]), nothing else in the word.
func isWholeArray(v *syntax.Word, name string) bool {
	pe := singleParam(v)
	return pe != nil && pe.Param != nil && pe.Param.Value == name && allIndex(pe)
}

// refersTo reports whether a word expands name anywhere.
func refersTo(v *syntax.Word, name string) bool {
	found := false
	syntax.Walk(v, func(n syntax.Node) bool {
		if pe, ok := n.(*syntax.ParamExp); ok && pe.Param != nil && pe.Param.Value == name {
			found = true
		}
		return !found
	})
	return found
}

func arrayKey(fn, name string) string { return fn + "\x00" + name }

// scopeArrays files each logged assignment under the scope that owns it:
// the function's own array when the function declares it local, the
// global array otherwise. A function that assigns an array without local
// while another function declares it local writes to whichever array is
// in scope at run time (bash scopes dynamically): an unknown entry makes
// every use of either array an issue.
func (f *shFacts) scopeArrays() {
	localIn := map[string][]string{}
	for k := range f.locals {
		fn, name, _ := strings.Cut(k, "\x00")
		localIn[name] = append(localIn[name], fn)
	}
	for _, x := range f.arrayLog {
		if x.fn != "" && f.locals[arrayKey(x.fn, x.name)] {
			k := arrayKey(x.fn, x.name)
			f.arrays[k] = append(f.arrays[k], x.a)
			continue
		}
		f.arrays[arrayKey("", x.name)] = append(f.arrays[arrayKey("", x.name)], x.a)
		if x.fn == "" {
			continue
		}
		others := uniqSorted(localIn[x.name])
		if len(others) == 0 {
			continue
		}
		u := shArray{self: -1, line: x.a.line, unknown: fmt.Sprintf(
			"array %s is assigned in %s without local while %s declares it local: which array the words go to depends on the call chain",
			x.name, x.fn, strings.Join(others, ", "))}
		for _, o := range append(others, "") {
			k := arrayKey(o, x.name)
			f.arrays[k] = append(f.arrays[k], u)
		}
	}
}

// arrayAssigns returns the assignments of the array name that a use inside
// function fn sees, and why that is not known ("" when it is): a function
// that uses an array without declaring it local while another function
// declares it local sees that function's array when called from it.
func (f *shFacts) arrayAssigns(fn, name string) (assigns []shArray, unknown string) {
	if fn != "" && f.locals[arrayKey(fn, name)] {
		return f.arrays[arrayKey(fn, name)], ""
	}
	if fn != "" {
		var others []string
		for k := range f.locals {
			if o, n, _ := strings.Cut(k, "\x00"); n == name && o != fn {
				others = append(others, o)
			}
		}
		if len(others) > 0 {
			return nil, fmt.Sprintf("array %s is used in %s without local while %s declares it local: which array it expands depends on the call chain",
				name, fn, strings.Join(uniqSorted(others), ", "))
		}
	}
	return f.arrays[arrayKey("", name)], ""
}

// literalValue records what a variable can hold: a literal word, the
// literal default of ${Y:-lit}, or (anything else) a computed value.
func (w *shWalker) literalValue(name string, v *syntax.Word) {
	if s, ok := wordLiteral(v); ok {
		w.facts.literals[name] = append(w.facts.literals[name], s)
		return
	}
	if pe := singleParam(v); pe != nil && pe.Exp != nil && isDefaultOp(pe.Exp.Op) {
		if s, ok := wordLiteral(pe.Exp.Word); ok {
			w.facts.literals[name] = append(w.facts.literals[name], s)
		}
		w.computedValue(name) // the environment can replace the default
		return
	}
	w.computedValue(name)
}

// paramVar tracks whether a function-local variable only ever holds a
// positional parameter.
func (w *shWalker) paramVar(name string, v *syntax.Word) {
	fn := w.curFn()
	if fn == "" {
		return
	}
	m := w.facts.paramVars[fn]
	if m == nil {
		m = map[string]int{}
		w.facts.paramVars[fn] = m
	}
	n := positional(v)
	if prev, seen := m[name]; seen && prev != n {
		n = -1
	}
	m[name] = n
}

// declClause handles local/declare/export/readonly/typeset.
func (w *shWalker) declClause(d *syntax.DeclClause) {
	line := w.line(d.Pos())
	local := w.declaresLocal(d)
	for _, a := range d.Args {
		if a.Name != nil && local {
			w.facts.locals[arrayKey(w.curFn(), a.Name.Value)] = true
		}
		switch {
		case a.Name != nil && a.Naked:
			w.bind(a.Name.Value)
			w.paramVar(a.Name.Value, nil)
		case a.Name != nil:
			w.assign(a)
		case a.Value != nil && strings.HasPrefix(a.Value.Lit(), "-"):
			if strings.Contains(a.Value.Lit(), "n") && d.Variant.Value != "export" {
				w.issue(line, "%s %s declares a name reference: the variable it reads is not known", d.Variant.Value, a.Value.Lit())
			}
		default:
			w.issue(line, "%s with a computed variable name: the variable it sets is not known", d.Variant.Value)
		}
	}
}

// declaresLocal reports whether a declaration inside a function makes its
// names local: local always, declare and typeset unless given -g.
func (w *shWalker) declaresLocal(d *syntax.DeclClause) bool {
	if w.curFn() == "" {
		return false
	}
	switch d.Variant.Value {
	case "local":
		return true
	case "declare", "typeset":
		for _, a := range d.Args {
			if a.Name == nil && a.Value != nil && strings.HasPrefix(a.Value.Lit(), "-") && strings.Contains(a.Value.Lit(), "g") {
				return false
			}
		}
		return true
	}
	return false
}

// source accepts only /etc/os-release, a host file whose fields
// (osReleaseFields) are host facts, not operator knobs.
func (w *shWalker) source(c *syntax.CallExpr, line int) {
	if len(c.Args) == 2 && c.Args[1].Lit() == "/etc/os-release" {
		w.facts.osRelease = true
		return
	}
	w.issue(line, "%s of another file is not modelled: the variables it reads and sets are not known", c.Args[0].Lit())
}

// readBuiltin binds read's targets and records an interactive read as a
// prompt.
func (w *shWalker) readBuiltin(c *syntax.CallExpr, line int) {
	var vars []string
	text := ""
	intoArray := false
	for i := 1; i < len(c.Args); i++ {
		a := c.Args[i].Lit()
		switch {
		case strings.HasPrefix(a, "-"):
			intoArray = intoArray || strings.Contains(a, "a")
			// options with an argument: -p PROMPT, -d DELIM, -n/-N COUNT, -t TIMEOUT, -u FD
			if k := strings.LastIndexAny(a, "pdnNtu"); k == len(a)-1 && i+1 < len(c.Args) {
				i++
				if a[k] == 'p' {
					text, _ = wordLiteral(c.Args[i])
				}
			}
		case syntax.ValidName(a):
			vars = append(vars, a)
			w.bind(a)
		default:
			w.issue(line, "read into a computed variable name: the variable it sets is not known")
		}
	}
	if len(vars) == 0 {
		vars = []string{"REPLY"}
	}
	for _, v := range vars {
		if intoArray {
			w.arrayUnknown(v, line, "read -a")
		}
	}
	if w.interactive() {
		w.facts.prompts = append(w.facts.prompts, shPrompt{line: line, vars: vars, text: text})
	}
}

// interactive reports whether the read on top of the stack reads the
// terminal: not when its input, or that of an enclosing statement (a
// while loop's `done < file`), is redirected from anything but /dev/tty,
// and not when it is on the right of a pipe.
func (w *shWalker) interactive() bool {
	pos := w.stack[len(w.stack)-1].Pos()
	for i := len(w.stack) - 1; i >= 0; i-- {
		switch x := w.stack[i].(type) {
		case *syntax.Stmt:
			for _, r := range x.Redirs {
				if inputRedirect(r) && !w.isTTY(r.Word) {
					return false
				}
			}
		case *syntax.BinaryCmd:
			if (x.Op == syntax.Pipe || x.Op == syntax.PipeAll) && !x.Y.Pos().After(pos) {
				return false
			}
		}
	}
	return true
}

func inputRedirect(r *syntax.Redirect) bool {
	switch r.Op {
	case syntax.RdrIn, syntax.RdrInOut, syntax.DplIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		return true
	}
	return false
}

// isTTY reports whether a redirect target is /dev/tty, literally or through
// a variable one of whose literal values is /dev/tty.
func (w *shWalker) isTTY(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	if s, ok := wordLiteral(word); ok {
		return s == "/dev/tty"
	}
	if pe := singleParam(word); pe != nil && pe.Param != nil {
		return contains(w.facts.literals[pe.Param.Value], "/dev/tty")
	}
	return false
}

// nameArg binds the literal variable name at argument i.
func (w *shWalker) nameArg(c *syntax.CallExpr, i, line int) {
	if i >= len(c.Args) {
		return
	}
	if a := c.Args[i].Lit(); syntax.ValidName(a) {
		w.bind(a)
		return
	}
	w.issue(line, "%s with a computed variable name: the variable it sets is not known", c.Args[0].Lit())
}

// optName binds the variable named after opt (printf -v NAME).
func (w *shWalker) optName(c *syntax.CallExpr, opt string, line int) {
	for i := 1; i < len(c.Args)-1; i++ {
		if c.Args[i].Lit() == opt {
			w.nameArg(c, i+1, line)
		}
	}
}

// lastName binds mapfile/readarray's array (its last argument, MAPFILE
// when there is none).
func (w *shWalker) lastName(c *syntax.CallExpr, line int) {
	last := c.Args[len(c.Args)-1].Lit()
	if len(c.Args) == 1 || strings.HasPrefix(last, "-") {
		w.bind("MAPFILE")
		return
	}
	w.nameArg(c, len(c.Args)-1, line)
	if syntax.ValidName(last) {
		w.arrayUnknown(last, line, c.Args[0].Lit())
	}
}

// colon handles `: "${X:=default}"`, which assigns X when it is unset.
func (w *shWalker) colon(c *syntax.CallExpr) {
	for _, a := range c.Args[1:] {
		pe := singleParam(a)
		if pe == nil || pe.Param == nil || pe.Exp == nil {
			continue
		}
		if pe.Exp.Op == syntax.AssignUnset || pe.Exp.Op == syntax.AssignUnsetOrNull {
			name := pe.Param.Value
			w.bind(name)
			w.facts.selfDefault[name] = append(w.facts.selfDefault[name], w.line(a.Pos()))
			if s, ok := wordLiteral(pe.Exp.Word); ok {
				w.facts.literals[name] = append(w.facts.literals[name], s)
			}
			w.computedValue(name)
		}
	}
}

// shellC walks the literal script of `sh -c 'SCRIPT'` as part of this one;
// a computed script is an issue.
func (w *shWalker) shellC(c *syntax.CallExpr, line int) {
	for i := 1; i < len(c.Args); i++ {
		a := c.Args[i].Lit()
		if !strings.HasPrefix(a, "-") || !strings.Contains(a, "c") {
			continue
		}
		if i+1 >= len(c.Args) {
			return
		}
		script, ok := wordLiteral(c.Args[i+1])
		if !ok {
			w.issue(line, "%s -c runs a computed script: the variables it reads are not known", c.Args[0].Lit())
			return
		}
		f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), w.facts.file)
		if err != nil {
			w.issue(line, "the script of %s -c does not parse: %v", c.Args[0].Lit(), err)
			return
		}
		nested := &shWalker{facts: w.facts, fn: []string{w.curFn() + "<sh -c>"}, lineBase: line - 1}
		nested.walk(f)
		return
	}
}

// selfDefaultOf returns X when v is "${X:-…}" or "${X-…}", else "".
func selfDefaultOf(v *syntax.Word) string {
	pe := singleParam(v)
	if pe == nil || pe.Param == nil || pe.Exp == nil || !isDefaultOp(pe.Exp.Op) {
		return ""
	}
	return pe.Param.Value
}

func isDefaultOp(op syntax.ParExpOperator) bool {
	return op == syntax.DefaultUnset || op == syntax.DefaultUnsetOrNull
}

// singleParam returns the one parameter expansion v consists of ($X, ${X…},
// or either in double quotes), or nil.
func singleParam(v *syntax.Word) *syntax.ParamExp {
	if v == nil || len(v.Parts) != 1 {
		return nil
	}
	switch p := v.Parts[0].(type) {
	case *syntax.ParamExp:
		return p
	case *syntax.DblQuoted:
		if len(p.Parts) == 1 {
			pe, _ := p.Parts[0].(*syntax.ParamExp)
			return pe
		}
	}
	return nil
}

// positional returns N when v is $N or "$N" (1-9), else -1.
func positional(v *syntax.Word) int {
	pe := singleParam(v)
	if pe == nil || pe.Param == nil || pe.Exp != nil || pe.Excl || pe.Length || pe.Index != nil {
		return -1
	}
	n, err := strconv.Atoi(pe.Param.Value)
	if err != nil || n < 1 || n > 9 {
		return -1
	}
	return n
}

// wordLiteral returns the value of a word made only of literal text and
// quotes (no expansion).
func wordLiteral(v *syntax.Word) (string, bool) {
	if v == nil {
		return "", false
	}
	var b strings.Builder
	for _, p := range v.Parts {
		if !literalPart(&b, p) {
			return "", false
		}
	}
	return b.String(), true
}

func literalPart(b *strings.Builder, p syntax.WordPart) bool {
	switch x := p.(type) {
	case *syntax.Lit:
		b.WriteString(x.Value)
	case *syntax.SglQuoted:
		if x.Dollar {
			return false
		}
		b.WriteString(x.Value)
	case *syntax.DblQuoted:
		if x.Dollar {
			return false
		}
		for _, q := range x.Parts {
			if !literalPart(b, q) {
				return false
			}
		}
	default:
		return false
	}
	return true
}
