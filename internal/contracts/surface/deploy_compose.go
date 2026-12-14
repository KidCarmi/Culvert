package surface

// Docker Compose files (ADR-0066 §16.7, deployment channels): for each
// service that runs a product image, the argv its entrypoint/command start,
// the environment it sets, the env files it loads and the paths it mounts.
// Third-party services (ClamAV, etcd, Prometheus, ...) are listed and not
// analysed. Anchors, aliases, merge keys, tags, `extends` and `include` are
// refused: the analyser would have to model them to know what a service
// really runs.

import (
	"fmt"
	"path"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"
)

type composeCmd struct {
	argv []argTok
	set  bool
}

type composeBuild struct {
	dockerfile, target string // dockerfile is repository-relative
	line               int
}

type composeService struct {
	file, name  string
	line        int
	image       string
	imageLine   int
	build       *composeBuild
	entrypoint  composeCmd
	command     composeCmd
	env         []envSet
	envFiles    []mountUse // target holds the env file path as written, source its repository path ("" when outside)
	mounts      []mountUse
	health      composeCmd // healthcheck test as an argv (CMD-SHELL as /bin/sh -c)
	healthLine  int
	unsupported []string // keys the analyser refuses for a product service
}

// composeInterpolate applies Compose's interpolation to one value: "$$" is a
// literal "$", and "$NAME" or "${...}" is a host value known only when the
// stack starts (markOpaque).
func composeInterpolate(s string, line int) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		rest := s[i+1:]
		switch {
		case strings.HasPrefix(rest, "$"):
			b.WriteByte('$')
			i++
		case strings.HasPrefix(rest, "{"):
			end := closingBrace(rest)
			if end < 0 {
				return "", fmt.Errorf("line %d: unterminated interpolation %q", line, "$"+shellSnippet(rest))
			}
			b.WriteString(markOpaque)
			i += end + 1
		case rest != "" && isNameStart(rest[0]):
			n := 1
			for n < len(rest) && isNameChar(rest[n]) {
				n++
			}
			b.WriteString(markOpaque)
			i += n
		default:
			b.WriteByte('$')
		}
	}
	return b.String(), nil
}

// closingBrace returns the index of the brace that closes s[0] == '{'.
func closingBrace(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// composeRefuser rejects YAML features that would hide what a service runs.
type composeRefuser struct{ err error }

// Visit implements ast.Visitor.
func (r *composeRefuser) Visit(n ast.Node) ast.Visitor {
	if r.err != nil {
		return nil
	}
	switch n.(type) {
	case *ast.AnchorNode, *ast.AliasNode, *ast.MergeKeyNode, *ast.TagNode:
		r.err = fmt.Errorf("line %d: YAML %s is not modelled", yLine(n), n.Type())
		return nil
	}
	return r
}

// parseCompose reads the services of one Compose file.
func parseCompose(exists func(string) bool, file string, src []byte) ([]*composeService, error) {
	f, err := parser.ParseBytes(src, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: YAML does not parse: %s", file, firstLine(err.Error()))
	}
	if len(f.Docs) != 1 || f.Docs[0].Body == nil {
		return nil, fmt.Errorf("%s: want exactly one YAML document", file)
	}
	ref := &composeRefuser{}
	ast.Walk(ref, f.Docs[0].Body)
	if ref.err != nil {
		return nil, fmt.Errorf("%s: %w", file, ref.err)
	}
	top, ok := yEntries(f.Docs[0].Body)
	if !ok {
		return nil, fmt.Errorf("%s: the top level is not a mapping", file)
	}
	var out []*composeService
	for _, e := range top {
		switch yKey(e) {
		case "include":
			return nil, fmt.Errorf("%s:%d: include is not modelled", file, yLine(e.Key))
		case "services":
			svcs, ok := yEntries(e.Value)
			if !ok {
				return nil, fmt.Errorf("%s:%d: services is not a mapping", file, yLine(e.Value))
			}
			for _, s := range svcs {
				cs, err := parseService(exists, file, s)
				if err != nil {
					return nil, fmt.Errorf("%s: service %s: %w", file, yKey(s), err)
				}
				out = append(out, cs)
			}
		}
	}
	return out, nil
}

func parseService(exists func(string) bool, file string, e *ast.MappingValueNode) (*composeService, error) {
	cs := &composeService{file: file, name: yKey(e), line: yLine(e.Key)}
	entries, ok := yEntries(e.Value)
	if !ok {
		return nil, fmt.Errorf("line %d: not a mapping", yLine(e.Value))
	}
	for _, kv := range entries {
		if err := cs.key(exists, kv); err != nil {
			return nil, err
		}
	}
	return cs, nil
}

func (cs *composeService) key(exists func(string) bool, kv *ast.MappingValueNode) error {
	var err error
	switch k := yKey(kv); k {
	case "image":
		var v string
		v, cs.imageLine, err = yString(kv.Value)
		if err == nil {
			cs.image, err = composeInterpolate(v, cs.imageLine)
		}
	case "build":
		cs.build, err = composeBuildOf(exists, cs.file, kv.Value)
	case "entrypoint":
		cs.entrypoint, err = composeCommand(kv.Value)
	case "command":
		cs.command, err = composeCommand(kv.Value)
	case "environment":
		var env []envSet
		env, err = composeEnvironment(kv.Value)
		cs.env = append(cs.env, env...)
	case "env_file":
		err = cs.envFile(exists, kv.Value)
	case "volumes":
		err = cs.volumes(kv.Value)
	case "healthcheck":
		cs.healthLine = yLine(kv.Key)
		cs.health, err = composeHealthcheck(kv.Value)
	case "extends", "configs", "secrets", "volumes_from", "dockerfile_inline", "post_start", "pre_stop":
		cs.unsupported = append(cs.unsupported, fmt.Sprintf("%s (line %d)", k, yLine(kv.Key)))
	}
	return err
}

func composeBuildOf(exists func(string) bool, file string, n ast.Node) (*composeBuild, error) {
	ctx, dockerfile, target := ".", "Dockerfile", ""
	line := yLine(n)
	if s, _, err := yString(n); err == nil {
		ctx = s
	} else {
		entries, ok := yEntries(n)
		if !ok {
			return nil, fmt.Errorf("line %d: build is neither a context nor a mapping", line)
		}
		for _, kv := range entries {
			v, _, err := yString(kv.Value)
			switch yKey(kv) {
			case "context":
				ctx = v
			case "dockerfile":
				dockerfile = v
			case "target":
				target = v
			case "dockerfile_inline":
				return nil, fmt.Errorf("line %d: dockerfile_inline is not modelled", yLine(kv.Key))
			default:
				continue
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if strings.ContainsAny(ctx+dockerfile+target, "$") || strings.Contains(ctx, "://") || strings.HasPrefix(ctx, "git@") {
		return nil, fmt.Errorf("line %d: build context %q, dockerfile %q or target %q is not a static path in the checkout", line, ctx, dockerfile, target)
	}
	p, ok := repoPath(path.Join(path.Dir(file), ctx, dockerfile))
	if !ok || !exists(p) {
		return nil, fmt.Errorf("line %d: build Dockerfile %q is not a file in the checkout", line, path.Join(ctx, dockerfile))
	}
	return &composeBuild{dockerfile: p, target: target, line: line}, nil
}

// repoPath cleans a slash path and reports whether it stays inside the
// repository.
func repoPath(p string) (string, bool) {
	p = path.Clean(p)
	return p, p != ".." && !strings.HasPrefix(p, "../") && !path.IsAbs(p)
}

// composeHealthcheck reads a healthcheck's test: ["CMD", argv...],
// ["CMD-SHELL", script] or a string (run by /bin/sh -c), or ["NONE"].
func composeHealthcheck(n ast.Node) (composeCmd, error) {
	entries, ok := yEntries(n)
	if !ok {
		return composeCmd{}, fmt.Errorf("line %d: healthcheck is not a mapping", yLine(n))
	}
	for _, kv := range entries {
		if yKey(kv) != "test" {
			continue
		}
		if s, line, err := yString(kv.Value); err == nil {
			v, err := composeInterpolate(s, line)
			return shellProbe(v, line), err
		}
		test, err := composeCommand(kv.Value)
		if err != nil || len(test.argv) == 0 {
			return composeCmd{}, fmt.Errorf("line %d: healthcheck test is not a command list: %v", yLine(kv.Value), err)
		}
		switch kind, rest := test.argv[0].text, test.argv[1:]; {
		case kind == "NONE" && len(rest) == 0:
			return composeCmd{}, nil
		case kind == "CMD" && len(rest) > 0:
			return composeCmd{argv: rest, set: true}, nil
		case kind == "CMD-SHELL" && len(rest) == 1:
			return shellProbe(rest[0].text, rest[0].line), nil
		}
		return composeCmd{}, fmt.Errorf("line %d: healthcheck test %q is not [\"CMD\", ...], [\"CMD-SHELL\", script] or [\"NONE\"]", yLine(kv.Value), test.argv[0].text)
	}
	return composeCmd{}, nil
}

func shellProbe(script string, line int) composeCmd {
	return composeCmd{argv: []argTok{{text: "/bin/sh", line: line}, {text: "-c", line: line}, {text: script, line: line}}, set: true}
}

// composeCommand reads entrypoint/command: a list (each item one argv
// element) or a string Compose splits into words.
func composeCommand(n ast.Node) (composeCmd, error) {
	if _, ok := n.(*ast.NullNode); ok {
		return composeCmd{}, nil
	}
	if s, line, err := yString(n); err == nil {
		v, err := composeInterpolate(s, line)
		if err != nil {
			return composeCmd{}, err
		}
		argv, err := shellWords(v, line)
		return composeCmd{argv: argv, set: true}, err
	}
	items, ok := ySeq(n)
	if !ok {
		return composeCmd{}, fmt.Errorf("line %d: neither a string nor a list", yLine(n))
	}
	cmd := composeCmd{set: true}
	for _, it := range items {
		s, line, err := yString(it)
		if err != nil {
			return composeCmd{}, err
		}
		v, err := composeInterpolate(s, line)
		if err != nil {
			return composeCmd{}, err
		}
		cmd.argv = append(cmd.argv, argTok{text: v, line: line})
	}
	return cmd, nil
}

// composeEnvironment reads a list of KEY[=VALUE] or a mapping.
func composeEnvironment(n ast.Node) ([]envSet, error) {
	var out []envSet
	if items, ok := ySeq(n); ok {
		for _, it := range items {
			s, line, err := yString(it)
			if err != nil {
				return nil, err
			}
			k, v, _ := strings.Cut(s, "=")
			out = append(out, envSet{name: k, value: v, line: line})
		}
	} else if entries, ok := yEntries(n); ok {
		for _, kv := range entries {
			v, _, err := yString(kv.Value)
			if err != nil {
				return nil, err
			}
			out = append(out, envSet{name: yKey(kv), value: v, line: yLine(kv.Key)})
		}
	} else {
		return nil, fmt.Errorf("line %d: environment is neither a list nor a mapping", yLine(n))
	}
	for i := range out {
		if err := checkEnvName(out[i].name, out[i].line); err != nil {
			return nil, err
		}
		v, err := composeInterpolate(out[i].value, out[i].line)
		if err != nil {
			return nil, err
		}
		out[i].value = v
	}
	return out, nil
}

func checkEnvName(name string, line int) error {
	if name == "" || strings.ContainsAny(name, "$= \t"+markAll) {
		return fmt.Errorf("line %d: environment variable name %q is not static", line, name)
	}
	return nil
}

func (cs *composeService) envFile(exists func(string) bool, n ast.Node) error {
	var items []ast.Node
	if seq, ok := ySeq(n); ok {
		items = seq
	} else {
		items = []ast.Node{n}
	}
	for _, it := range items {
		if entries, ok := yEntries(it); ok {
			it = nil
			for _, kv := range entries {
				if yKey(kv) == "path" {
					it = kv.Value
				}
			}
			if it == nil {
				return fmt.Errorf("line %d: env_file entry without a path", yLine(n))
			}
		}
		s, line, err := yString(it)
		if err != nil {
			return err
		}
		u := mountUse{target: s, line: line}
		if p, ok := repoPath(path.Join(path.Dir(cs.file), s)); ok && !strings.Contains(s, "$") && exists(p) {
			u.source = p
		}
		cs.envFiles = append(cs.envFiles, u)
	}
	return nil
}

func (cs *composeService) volumes(n ast.Node) error {
	items, ok := ySeq(n)
	if !ok {
		return fmt.Errorf("line %d: volumes is not a list", yLine(n))
	}
	for _, it := range items {
		if entries, ok := yEntries(it); ok {
			u := mountUse{line: yLine(it)}
			for _, kv := range entries {
				v, _, _ := yString(kv.Value)
				switch yKey(kv) {
				case "target":
					u.target = v
				case "source":
					u.source = v
				}
			}
			cs.mounts = append(cs.mounts, u)
			continue
		}
		s, line, err := yString(it)
		if err != nil {
			return err
		}
		parts := strings.Split(s, ":")
		u := mountUse{target: parts[0], source: "(anonymous volume)", line: line}
		if len(parts) >= 2 {
			u = mountUse{source: parts[0], target: parts[1], line: line}
		}
		cs.mounts = append(cs.mounts, u)
	}
	return nil
}

// yEntries returns a mapping's entries (a one-entry mapping can be a bare
// MappingValueNode).
func yEntries(n ast.Node) ([]*ast.MappingValueNode, bool) {
	switch v := n.(type) {
	case *ast.MappingNode:
		return v.Values, true
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{v}, true
	}
	return nil, false
}

func ySeq(n ast.Node) ([]ast.Node, bool) {
	if v, ok := n.(*ast.SequenceNode); ok {
		return v.Values, true
	}
	return nil, false
}

func yKey(kv *ast.MappingValueNode) string {
	s, _, err := yString(kv.Key)
	if err != nil {
		return ""
	}
	return s
}

// yString returns a scalar's text and line. For a block literal the line is
// its first content line: the line after the indicator (goccy positions the
// content token at the block's last line when the block ends the file).
func yString(n ast.Node) (text string, line int, err error) {
	switch v := n.(type) {
	case *ast.StringNode:
		return v.Value, yLine(n), nil
	case *ast.LiteralNode:
		return v.Value.Value, yLine(n) + 1, nil
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode:
		return n.GetToken().Value, yLine(n), nil
	case *ast.NullNode:
		return "", yLine(n), nil
	}
	return "", yLine(n), fmt.Errorf("line %d: expected a scalar, got %s", yLine(n), n.Type())
}

func yLine(n ast.Node) int {
	if n == nil || n.GetToken() == nil || n.GetToken().Position == nil {
		return 0
	}
	return n.GetToken().Position.Line
}
