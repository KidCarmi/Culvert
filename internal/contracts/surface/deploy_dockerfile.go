package surface

// Dockerfiles (ADR-0066 §16.7, deployment channels): the runtime image's
// ENTRYPOINT and CMD (the product start and its default flags), its ENV
// defaults and its VOLUMEs, for the final stage and for any stage a Compose
// build.target selects (with its FROM chain inside the file). Stages no
// container runs are listed but carry no runtime setting. HEALTHCHECK is not
// analysed (it is a probe, not the product's start).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// dockerCmd is an ENTRYPOINT or CMD: exec form, or shell form wrapped in
// /bin/sh -c the way Docker runs it.
type dockerCmd struct {
	argv []argTok
	set  bool // written in the stage chain (an empty list clears it)
}

type dockerStage struct {
	name, base string
	line       int
	entrypoint dockerCmd
	cmd        dockerCmd
	health     dockerCmd // HEALTHCHECK CMD; set with no argv for HEALTHCHECK NONE
	env        []envSet
	volumes    []mountUse
}

// dockerImage is a parsed Dockerfile.
type dockerImage struct {
	file   string
	stages []*dockerStage
}

// mountUse is a path a deployment mounts into a product container.
type mountUse struct {
	target, source string
	line           int
}

// imageConfig is a stage's effective runtime configuration after its FROM
// chain inside the same Dockerfile.
type imageConfig struct {
	entrypoint, cmd dockerCmd
	health          dockerCmd
	env             []envSet
	volumes         []mountUse
	chain           map[*dockerStage]bool
}

var heredocRE = regexp.MustCompile(`<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)

// parseDockerfile reads the instructions this channel needs and fails closed
// on anything in them it cannot read.
func parseDockerfile(file string, src string) (*dockerImage, error) {
	img := &dockerImage{file: file}
	lines := strings.Split(src, "\n")
	if err := dockerDirectives(lines); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for i := 0; i < len(lines); i++ {
		start := i
		text, next := dockerLogicalLine(lines, i)
		i = next
		if text == "" {
			continue
		}
		kw, args := cutBlank(text)
		kw = strings.ToUpper(kw)
		if err := img.known(kw); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, start+1, err)
		}
		// Docker reads a here-document only in RUN, COPY and ADD; in any
		// other instruction "<<EOF" is literal text and the next line is
		// the next instruction, so it is parsed as one.
		if m := heredocRE.FindStringSubmatch(args); m != nil && heredocInstructions[kw] {
			if i = skipHeredoc(lines, i+1, m[1]); i < 0 {
				return nil, fmt.Errorf("%s:%d: here-document %q is never closed", file, start+1, m[1])
			}
			continue
		}
		if err := img.instruction(kw, strings.TrimSpace(args), start+1); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, start+1, err)
		}
	}
	if len(img.stages) == 0 {
		return nil, fmt.Errorf("%s: no FROM instruction", file)
	}
	return img, nil
}

// dockerBlank is the whitespace Docker's parser splits an instruction on
// (BuildKit's reWhitespace, [\t\v\f\r ]+).
const dockerBlank = " \t\v\f\r"

// dockerFields splits text on Dockerfile whitespace only.
func dockerFields(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(dockerBlank, r) })
}

// cutBlank splits text at its first run of Dockerfile whitespace, as Docker
// separates an instruction from its arguments.
func cutBlank(text string) (head, rest string) {
	i := strings.IndexAny(text, dockerBlank)
	if i < 0 {
		return text, ""
	}
	return text[:i], strings.TrimLeft(text[i:], dockerBlank)
}

// inertInstructions are the Dockerfile instructions that set nothing the
// channel models: build steps and metadata. Every other instruction is modelled below or refused, so an
// unknown or misspelled keyword is an issue rather than silently skipped.
var inertInstructions = map[string]bool{
	"ADD": true, "ARG": true, "COPY": true, "EXPOSE": true, "LABEL": true,
	"MAINTAINER": true, "RUN": true, "STOPSIGNAL": true, "USER": true, "WORKDIR": true,
}

// heredocInstructions are the only instructions Docker reads a here-document
// in.
var heredocInstructions = map[string]bool{"RUN": true, "COPY": true, "ADD": true}

// known refuses an instruction the parser does not model: an unknown
// keyword, SHELL and ONBUILD (their effect on CMD, ENTRYPOINT or ENV is not
// modelled), and anything but ARG before the first FROM.
func (img *dockerImage) known(kw string) error {
	switch kw {
	case "FROM", "ENTRYPOINT", "CMD", "ENV", "VOLUME", "HEALTHCHECK":
	case "SHELL":
		return fmt.Errorf("SHELL is not modelled (it changes how a shell-form CMD or ENTRYPOINT runs)")
	case "ONBUILD":
		return fmt.Errorf("ONBUILD is not modelled (its trigger runs in a stage built FROM this one and can set ENV, CMD or ENTRYPOINT there)")
	default:
		if !inertInstructions[kw] {
			return fmt.Errorf("instruction %q is not a known Dockerfile instruction", kw)
		}
	}
	if len(img.stages) == 0 && kw != "FROM" && kw != "ARG" {
		return fmt.Errorf("%s before the first FROM", kw)
	}
	return nil
}

// dockerDirectives refuses an escape directive other than the default
// backslash (the leading comment block of a Dockerfile).
func dockerDirectives(lines []string) error {
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if !strings.HasPrefix(t, "#") {
			return nil
		}
		k, v, ok := strings.Cut(strings.TrimSpace(t[1:]), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "escape") && strings.TrimSpace(v) != `\` {
			return fmt.Errorf("escape directive %q is not modelled", strings.TrimSpace(v))
		}
	}
	return nil
}

// dockerLogicalLine joins line i with its backslash continuations as Docker
// does (the backslash and the newline go; comment and empty lines inside the
// continuation are dropped) and returns the index of the last physical line
// it used.
func dockerLogicalLine(lines []string, i int) (text string, last int) {
	var b strings.Builder
	for ; i < len(lines); i++ {
		l := strings.TrimRight(lines[i], " \t\r")
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "#") || t == "" {
			if b.Len() == 0 {
				return "", i
			}
			continue
		}
		if b.Len() == 0 {
			l = t
		}
		if strings.HasSuffix(l, `\`) {
			b.WriteString(strings.TrimSuffix(l, `\`))
			continue
		}
		b.WriteString(l)
		return strings.TrimSpace(b.String()), i
	}
	return strings.TrimSpace(b.String()), i
}

// skipHeredoc returns the line that ends a here-document, or -1.
func skipHeredoc(lines []string, i int, word string) int {
	for ; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == word {
			return i
		}
	}
	return -1
}

func (img *dockerImage) instruction(kw, args string, line int) error {
	if kw == "FROM" {
		return img.from(args, line)
	}
	if len(img.stages) == 0 {
		return nil // ARG before the first FROM (known refuses anything else)
	}
	st := img.stages[len(img.stages)-1]
	switch kw {
	case "ENTRYPOINT":
		argv, err := dockerArgv(args, line)
		st.entrypoint = dockerCmd{argv: argv, set: true}
		return err
	case "CMD":
		argv, err := dockerArgv(args, line)
		st.cmd = dockerCmd{argv: argv, set: true}
		return err
	case "ENV":
		env, err := dockerEnv(args, line)
		st.env = append(st.env, env...)
		return err
	case "VOLUME":
		vols, err := dockerVolumes(args, line)
		st.volumes = append(st.volumes, vols...)
		return err
	case "HEALTHCHECK":
		var err error
		st.health, err = dockerHealthcheck(args, line)
		return err
	}
	return nil
}

// dockerHealthcheck reads HEALTHCHECK [--option=value ...] CMD command, or
// HEALTHCHECK NONE.
func dockerHealthcheck(args string, line int) (dockerCmd, error) {
	head, rest := cutBlank(args)
	for strings.HasPrefix(head, "--") && strings.Contains(head, "=") {
		head, rest = cutBlank(rest)
	}
	switch strings.ToUpper(head) {
	case "NONE":
		if rest != "" {
			return dockerCmd{}, fmt.Errorf("HEALTHCHECK NONE takes no arguments")
		}
		return dockerCmd{set: true}, nil
	case "CMD":
		argv, err := dockerArgv(rest, line)
		return dockerCmd{argv: argv, set: true}, err
	}
	return dockerCmd{}, fmt.Errorf("HEALTHCHECK %q is neither \"[options] CMD command\" nor NONE", args)
}

func (img *dockerImage) from(args string, line int) error {
	words := dockerFields(args)
	for len(words) > 0 && strings.HasPrefix(words[0], "--") {
		words = words[1:]
	}
	st := &dockerStage{line: line}
	switch {
	case len(words) == 1:
	case len(words) == 3 && strings.EqualFold(words[1], "AS"):
		st.name = strings.ToLower(words[2])
	default:
		return fmt.Errorf("FROM %q is not \"image [AS name]\"", args)
	}
	st.base = strings.ToLower(words[0])
	img.stages = append(img.stages, st)
	return nil
}

// dockerArgv reads an exec-form JSON list, or a shell form that Docker runs
// as /bin/sh -c "<text>".
func dockerArgv(args string, line int) ([]argTok, error) {
	if strings.HasPrefix(args, "[") {
		var list []string
		if err := json.Unmarshal([]byte(args), &list); err != nil {
			return nil, fmt.Errorf("exec form %q is not a JSON list of strings: %w", args, err)
		}
		out := make([]argTok, 0, len(list))
		for _, s := range list {
			out = append(out, argTok{text: s, line: line})
		}
		return out, nil
	}
	if args == "" {
		return nil, fmt.Errorf("empty command")
	}
	return []argTok{{text: "/bin/sh", line: line}, {text: "-c", line: line}, {text: args, line: line}}, nil
}

// dockerEnv reads ENV KEY=VALUE ... (or the legacy ENV KEY VALUE).
func dockerEnv(args string, line int) ([]envSet, error) {
	words, err := shellWords(args, line)
	if err != nil {
		return nil, err
	}
	if len(words) == 0 {
		return nil, fmt.Errorf("ENV without a variable")
	}
	if !strings.Contains(words[0].text, "=") {
		if !isShellName(words[0].text) || len(words) < 2 {
			return nil, fmt.Errorf("ENV %q is not KEY=VALUE", args)
		}
		_, value := cutBlank(strings.TrimSpace(args))
		return []envSet{{name: words[0].text, value: strings.TrimSpace(value), line: line}}, nil
	}
	out := make([]envSet, 0, len(words))
	for _, w := range words {
		k, v, ok := strings.Cut(w.text, "=")
		if !ok || !isShellName(k) {
			return nil, fmt.Errorf("ENV word %q is not KEY=VALUE", w.text)
		}
		out = append(out, envSet{name: k, value: v, line: line})
	}
	return out, nil
}

func dockerVolumes(args string, line int) ([]mountUse, error) {
	var paths []string
	if strings.HasPrefix(args, "[") {
		if err := json.Unmarshal([]byte(args), &paths); err != nil {
			return nil, fmt.Errorf("VOLUME %q is not a JSON list of strings: %w", args, err)
		}
	} else {
		paths = dockerFields(args)
	}
	out := make([]mountUse, 0, len(paths))
	for _, p := range paths {
		out = append(out, mountUse{target: p, source: "(image volume)", line: line})
	}
	return out, nil
}

// stage returns the stage a build selects: the named target, or the last.
func (img *dockerImage) stage(target string) (*dockerStage, error) {
	if target == "" {
		return img.stages[len(img.stages)-1], nil
	}
	for _, st := range img.stages {
		if strings.EqualFold(st.name, target) {
			return st, nil
		}
	}
	return nil, fmt.Errorf("%s has no build stage %q", img.file, target)
}

// config folds a stage's FROM chain inside the Dockerfile. Setting
// ENTRYPOINT in a stage clears the CMD it inherited, as Docker does.
func (img *dockerImage) config(st *dockerStage) imageConfig {
	var chain []*dockerStage
	seen := map[*dockerStage]bool{}
	for cur := st; cur != nil && !seen[cur]; cur = img.byName(cur.base, cur) {
		seen[cur] = true
		chain = append([]*dockerStage{cur}, chain...)
	}
	cfg := imageConfig{chain: seen}
	for _, s := range chain {
		if s.entrypoint.set {
			cfg.entrypoint = s.entrypoint
			cfg.cmd = dockerCmd{}
		}
		if s.cmd.set {
			cfg.cmd = s.cmd
		}
		if s.health.set {
			cfg.health = s.health
		}
		cfg.env = append(cfg.env, s.env...)
		cfg.volumes = append(cfg.volumes, s.volumes...)
	}
	return cfg
}

// root returns the first stage of a stage's FROM chain inside the
// Dockerfile: the one built FROM an image.
func (img *dockerImage) root(st *dockerStage) *dockerStage {
	seen := map[*dockerStage]bool{}
	for !seen[st] {
		seen[st] = true
		b := img.byName(st.base, st)
		if b == nil {
			break
		}
		st = b
	}
	return st
}

// index returns a stage's position in the Dockerfile.
func (img *dockerImage) index(st *dockerStage) int {
	for i, s := range img.stages {
		if s == st {
			return i
		}
	}
	return -1
}

// byName returns the earlier stage a FROM names, or nil for an image.
func (img *dockerImage) byName(name string, before *dockerStage) *dockerStage {
	for _, s := range img.stages {
		if s == before {
			return nil
		}
		if s.name != "" && s.name == name {
			return s
		}
	}
	return nil
}

// argv is the image's default start: ENTRYPOINT followed by CMD.
func (c imageConfig) argv() []argTok {
	return append(append([]argTok{}, c.entrypoint.argv...), c.cmd.argv...)
}
