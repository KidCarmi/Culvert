package surface

// Release-build evidence for the shipped-variant registry (variants.go).
//
// The registry is a constant of the base-built checker, so a pull request
// cannot shrink it; this reader keeps it from falling behind the tree. It
// reads, as data, the release builds the checker knows (releaseBuilds) and
// every workflow, and reports a discovery issue for:
//
//   - a platform a release build ships that the registry does not load for
//     that product: a leg of a matrix job that builds through releaseAction
//     (include-maint decides whether culvert-maint is built on it), or an
//     image platform of a docker/build-push-action step (the root Dockerfile
//     builds both products), or a literal GOOS=/GOARCH= pair on a build line;
//   - a -tags value on a release build that is not the tag set of a
//     registered variant of every product the file builds (a tag counts as
//     shipped only if a release build passes it, and then it must be loaded);
//   - anything it cannot read with certainty: GOFLAGS in a release build file
//     (it can carry -tags), a platform or matrix given by an expression it
//     does not model, a release build file that is missing, not a regular
//     file, or no longer holds a go build command, an unparseable workflow.
//
// Bounds (documented, not issues): platforms and tags are checked
// separately (a release build that passed tags on some legs only is not
// modelled; no release build passes tags today); a build outside
// releaseBuilds and the workflows (the developer Makefile, a test image) is
// not a release build; the host builds' architectures are covered by
// hostCoverage, not here.

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// releaseBuild is a file that holds a shipped binary's go build command, and
// the product components it builds.
type releaseBuild struct {
	path     string
	products []string
}

// releaseBuilds are the release build commands: the composite action the
// release matrix calls (both products), the root Dockerfile (builder: proxy,
// maintbuilder: maint) and the installer's culvert-maint host fallback.
var releaseBuilds = []releaseBuild{
	{path: ".github/actions/build-release-binaries/action.yml", products: []string{"proxy", "maint"}},
	{path: "Dockerfile", products: []string{"proxy", "maint"}},
	{path: "scripts/install.sh", products: []string{"maint"}},
}

// releaseAction is the composite action the release matrix builds through,
// as a workflow step names it; imageProducts are the products the root
// Dockerfile builds, so every image platform ships both.
const (
	releaseAction = "./.github/actions/build-release-binaries"
	workflowsDir  = ".github/workflows"
)

var imageProducts = []string{"proxy", "maint"}

var (
	goBuildRe     = regexp.MustCompile(`(^|[\s;&|(])go\s+(build|install)(\s|$)`)
	shellTargetRe = regexp.MustCompile(`\b(GOOS|GOARCH)=("[^"]*"|'[^']*'|\S+)`)
	yamlTargetRe  = regexp.MustCompile(`^\s*(GOOS|GOARCH)\s*:\s*(.*?)\s*$`)
	matrixRefRe   = regexp.MustCompile(`^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$`)
	matrixEqRe    = regexp.MustCompile(`^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*==\s*'([^']*)'\s*\}\}$`)
	literalRe     = regexp.MustCompile(`^[a-z0-9]+$`)
)

// indirectTargets are the non-literal GOOS/GOARCH values a release build may
// use: the Dockerfile's TARGETOS/TARGETARCH (image platforms) and the
// action's inputs (matrix legs), both read from the workflows.
var indirectTargets = map[string]bool{
	"${TARGETOS}": true, "${TARGETARCH}": true, "$TARGETOS": true, "$TARGETARCH": true,
	"${{ inputs.goos }}": true, "${{ inputs.goarch }}": true,
}

// releaseScan is one pass over the release builds.
type releaseScan struct {
	comps map[string]bool
	// shipped maps component -> "goos/goarch" -> where a release build
	// ships it.
	shipped map[string]map[string][]string
	tagSets map[string][]string // release build file -> each distinct -tags value
	issues  []string
}

// releaseEvidence checks reg against the release builds in repo.
func releaseEvidence(repo string, products []Product, reg map[string][]Variant) []string {
	s := scanReleases(repo, products)
	s.check(reg)
	sort.Strings(s.issues)
	return s.issues
}

func scanReleases(repo string, products []Product) *releaseScan {
	s := &releaseScan{comps: map[string]bool{}, shipped: map[string]map[string][]string{}, tagSets: map[string][]string{}}
	for _, p := range products {
		s.comps[p.Component] = true
	}
	for _, rb := range releaseBuilds {
		s.buildFile(repo, rb)
	}
	s.workflows(repo)
	return s
}

func (s *releaseScan) issue(format string, a ...any) {
	s.issues = append(s.issues, "build variants: "+fmt.Sprintf(format, a...))
}

func (s *releaseScan) ship(comps []string, goos, goarch, where string) {
	for _, c := range comps {
		if !s.comps[c] {
			continue
		}
		if s.shipped[c] == nil {
			s.shipped[c] = map[string][]string{}
		}
		k := goos + "/" + goarch
		s.shipped[c][k] = append(s.shipped[c][k], where)
	}
}

// check reports every shipped platform and tag set the registry lacks.
func (s *releaseScan) check(reg map[string][]Variant) {
	for _, c := range sortedMapKeys(s.shipped) {
		for _, k := range sortedMapKeys(s.shipped[c]) {
			if !registered(reg[c], func(v Variant) bool { return v.GOOS+"/"+v.GOARCH == k }) {
				s.issue("a release build ships %s for %s (%s), which the checker's variant registry does not load: add the variant (variants.go)",
					c, k, strings.Join(uniqSorted(s.shipped[c][k]), ", "))
			}
		}
	}
	for _, rb := range releaseBuilds {
		for _, tags := range s.tagSets[rb.path] {
			for _, c := range rb.products {
				if !s.comps[c] {
					continue
				}
				if !registered(reg[c], func(v Variant) bool { return strings.Join(v.Tags, ",") == tags }) {
					s.issue("%s passes -tags=%s to a release build of %s, a tag set no registered variant of it has: "+
						"a shipped build tag must be loaded (add the variant to variants.go)", rb.path, tags, c)
				}
			}
		}
	}
}

func registered(vs []Variant, match func(Variant) bool) bool {
	for _, v := range vs {
		if match(v) {
			return true
		}
	}
	return false
}

// buildFile reads one release build file's go build commands.
func (s *releaseScan) buildFile(repo string, rb releaseBuild) {
	b, ok := s.readRegular(repo, rb.path)
	if !ok {
		return
	}
	builds := 0
	for _, ll := range logicalLines(b) {
		where := fmt.Sprintf("%s:%d", rb.path, ll.line)
		if strings.Contains(ll.text, "GOFLAGS") {
			s.issue("%s sets GOFLAGS, which can carry build tags the checker does not read", where)
		}
		s.yamlTarget(where, ll.text)
		for _, seg := range goBuildSegments(ll.text) {
			builds++
			s.buildLine(rb, where, seg)
		}
	}
	if builds == 0 {
		s.issue("%s no longer holds a go build command: the checker's list of release builds (variants_evidence.go) is stale", rb.path)
	}
	sort.Strings(s.tagSets[rb.path])
	s.tagSets[rb.path] = uniqSorted(s.tagSets[rb.path])
}

// readRegular reads a regular file of the tree; anything else is an issue.
func (s *releaseScan) readRegular(repo, rel string) ([]byte, bool) {
	p := filepath.Join(repo, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	switch {
	case err != nil:
		s.issue("release build %s is missing or unreadable: the checker cannot confirm the variants it ships", rel)
		return nil, false
	case !fi.Mode().IsRegular():
		s.issue("release build %s is not a regular file", rel)
		return nil, false
	}
	b, err := os.ReadFile(p) // #nosec G304 -- a fixed release build path inside the analysed tree
	if err != nil {
		s.issue("release build %s is unreadable: %v", rel, err)
		return nil, false
	}
	return b, true
}

// buildLine reads one go build command: its -tags and any GOOS/GOARCH
// assignment before it.
func (s *releaseScan) buildLine(rb releaseBuild, where, seg string) {
	tags := buildTags(seg)
	s.tagSets[rb.path] = append(s.tagSets[rb.path], tags)
	target := map[string]string{}
	for _, m := range shellTargetRe.FindAllStringSubmatch(seg, -1) {
		v := strings.Trim(m[2], `"'`)
		switch {
		case indirectTargets[v]:
		case literalRe.MatchString(v):
			target[m[1]] = v
		default:
			s.issue("%s sets %s=%s, a target the checker cannot read", where, m[1], m[2])
		}
	}
	switch goos, goarch := target["GOOS"], target["GOARCH"]; {
	case goos != "" && goarch != "":
		s.ship(rb.products, goos, goarch, where)
	case goos != "" || goarch != "":
		s.issue("%s sets only one of GOOS and GOARCH to a literal: the checker cannot read the target", where)
	}
}

// yamlTarget refuses a GOOS/GOARCH given in a YAML env block unless it is
// the action input the matrix legs supply.
func (s *releaseScan) yamlTarget(where, line string) {
	m := yamlTargetRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	if v := strings.Trim(m[2], `"'`); !indirectTargets[v] {
		s.issue("%s sets %s: %s, a target the checker cannot read (only the action inputs the release matrix supplies)", where, m[1], m[2])
	}
}

// buildTags returns the -tags value of one go build command, normalized to
// sorted comma-separated tags ("" for none).
func buildTags(seg string) string {
	fields := strings.Fields(seg)
	var tags []string
	for i, f := range fields {
		f = strings.Trim(f, `"'`)
		name, val, hasVal := strings.Cut(f, "=")
		if name != "-tags" && name != "--tags" {
			continue
		}
		if !hasVal && i+1 < len(fields) {
			val = strings.Trim(fields[i+1], `"'`)
		}
		tags = append(tags, strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' })...)
	}
	return strings.Join(uniqSorted(tags), ",")
}

// goBuildSegments returns each go build/install command of a logical line,
// with the assignments before it, up to the next shell separator.
func goBuildSegments(line string) []string {
	var out []string
	for _, cmd := range regexp.MustCompile(`&&|\|\||;|\|`).Split(line, -1) {
		if goBuildRe.MatchString(cmd) {
			out = append(out, cmd)
		}
	}
	return out
}

type logicalLine struct {
	line int
	text string
}

// logicalLines drops comment lines and joins backslash continuations.
func logicalLines(b []byte) []logicalLine {
	var out []logicalLine
	var cur strings.Builder
	start := 0
	for i, raw := range strings.Split(string(b), "\n") {
		l := strings.TrimRight(raw, "\r")
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		if strings.HasSuffix(l, "\\") {
			cur.WriteString(strings.TrimSuffix(l, "\\") + " ")
			continue
		}
		cur.WriteString(l)
		out = append(out, logicalLine{line: start, text: cur.String()})
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, logicalLine{line: start, text: cur.String()})
	}
	return out
}

// workflows reads every workflow's release-matrix legs and image platforms.
func (s *releaseScan) workflows(repo string) {
	ents, err := os.ReadDir(filepath.Join(repo, workflowsDir))
	if err != nil {
		s.issue("%s is unreadable: the checker cannot confirm the shipped variants", workflowsDir)
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".yml") && !strings.HasSuffix(n, ".yaml") {
			continue
		}
		rel := path.Join(workflowsDir, n)
		b, ok := s.readRegular(repo, rel)
		if !ok {
			continue
		}
		var wf workflowFile
		if err := yaml.NewDecoder(bytes.NewReader(b)).Decode(&wf); err != nil {
			s.issue("%s does not parse: %s", rel, firstLine(err.Error()))
			continue
		}
		for _, job := range sortedMapKeys(wf.Jobs) {
			s.workflowJob(repo, rel+" job "+job, wf.Env, wf.Jobs[job])
		}
	}
}

// workflowFile is the part of a workflow the release reader models.
type workflowFile struct {
	Env  any                    `yaml:"env"`
	Jobs map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Env      any `yaml:"env"`
	Strategy struct {
		Matrix any `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []map[string]any `yaml:"steps"`
}

// buildEnv are the variables that change what a go build compiles: GOFLAGS
// can carry -tags, GOEXPERIMENT adds goexperiment.* tags, and the target and
// cgo setting select files. The release action sets the target and cgo
// itself, but an inherited value is refused anyway, so nothing depends on it.
var buildEnv = map[string]bool{"GOFLAGS": true, "GOOS": true, "GOARCH": true, "CGO_ENABLED": true, "GOEXPERIMENT": true}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// workflowJob reads one job's release-action legs and image platforms. A job
// that builds through the release action passes it the environment of the
// workflow, the job and the calling step, plus whatever an earlier step
// exports through $GITHUB_ENV: a build variable there, an env block the
// reader cannot read, or any $GITHUB_ENV write in the job (or in a local
// action it uses) is an issue.
func (s *releaseScan) workflowJob(repo, where string, wfEnv any, j workflowJob) {
	release := false
	for _, st := range j.Steps {
		uses, _ := st["uses"].(string)
		with, _ := st["with"].(map[string]any)
		switch {
		case uses == releaseAction:
			release = true
			s.matrixLegs(where, j.Strategy.Matrix, with)
			s.inheritedEnv(where+" step "+releaseAction, st["env"])
		case strings.HasPrefix(uses, "docker/build-push-action@"):
			s.imagePlatforms(where, with)
		}
	}
	if !release {
		return
	}
	s.inheritedEnv(where+" (workflow env)", wfEnv)
	s.inheritedEnv(where, j.Env)
	for _, st := range j.Steps {
		s.envExports(repo, where, st)
	}
}

// inheritedEnv refuses a build variable in an env block a release build
// inherits, and an env block or name the reader cannot read.
func (s *releaseScan) inheritedEnv(where string, env any) {
	if env == nil {
		return
	}
	m, ok := env.(map[string]any)
	if !ok {
		s.issue("%s: an env block the checker cannot read (%v) is inherited by a release build", where, env)
		return
	}
	for _, k := range sortedMapKeys(m) {
		switch {
		case !envNameRe.MatchString(k):
			s.issue("%s: env name %q is not a plain variable name: the checker cannot read what a release build inherits", where, k)
		case buildEnv[k]:
			s.issue("%s sets %s=%v, which a release build inherits: the checker loads only the registered variants (variants.go), "+
				"so a build variable may not be set around the release action", where, k, m[k])
		}
	}
}

// envExports refuses a step of a release job that writes $GITHUB_ENV, or a
// local action that does: what it exports reaches the release build.
func (s *releaseScan) envExports(repo, where string, st map[string]any) {
	if run, _ := st["run"].(string); strings.Contains(run, "GITHUB_ENV") {
		s.issue("%s: a step writes $GITHUB_ENV, which the release build inherits and the checker cannot read", where)
	}
	uses, _ := st["uses"].(string)
	if !strings.HasPrefix(uses, "./") || uses == releaseAction {
		return
	}
	for _, n := range []string{"action.yml", "action.yaml"} {
		if b, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(strings.TrimPrefix(uses, "./")), n)); err == nil && bytes.Contains(b, []byte("GITHUB_ENV")) { // #nosec G304 -- a local action of the analysed tree
			s.issue("%s: local action %s writes $GITHUB_ENV, which the release build inherits and the checker cannot read", where, uses)
		}
	}
}

// matrixLegs records the platforms one release-action step builds on.
func (s *releaseScan) matrixLegs(where string, matrix any, with map[string]any) {
	legs := []map[string]any{{}}
	if matrix != nil {
		m, ok := matrix.(map[string]any)
		inc, incOK := m["include"].([]any)
		if !ok || !incOK || len(m) != 1 || len(inc) == 0 {
			s.issue("%s: the release matrix is not a plain include list, which is the only form the checker reads", where)
			return
		}
		legs = legs[:0]
		for _, x := range inc {
			leg, ok := x.(map[string]any)
			if !ok {
				s.issue("%s: a release matrix entry is not a mapping", where)
				return
			}
			legs = append(legs, leg)
		}
	}
	for _, leg := range legs {
		goos, ok1 := matrixValue(with["goos"], leg)
		goarch, ok2 := matrixValue(with["goarch"], leg)
		if !ok1 || !ok2 {
			s.issue("%s: the release build's goos/goarch (%v/%v) is not a literal or a matrix value", where, with["goos"], with["goarch"])
			continue
		}
		comps := []string{"proxy"}
		if includeMaint(with["include-maint"], leg) {
			comps = append(comps, "maint")
		}
		s.ship(comps, goos, goarch, where)
	}
}

func matrixValue(v any, leg map[string]any) (string, bool) {
	sv := strings.TrimSpace(fmt.Sprint(v))
	if m := matrixRefRe.FindStringSubmatch(sv); m != nil {
		sv = strings.TrimSpace(fmt.Sprint(leg[m[1]]))
	}
	return sv, literalRe.MatchString(sv)
}

// includeMaint evaluates the action's include-maint input for one leg: a
// literal, or matrix.<key> == '<value>'. Anything else counts as true, so
// an unreadable condition can only demand more variants.
func includeMaint(v any, leg map[string]any) bool {
	sv := strings.TrimSpace(fmt.Sprint(v))
	switch {
	case v == nil || sv == "false":
		return false
	case sv == "true":
		return true
	}
	if m := matrixEqRe.FindStringSubmatch(sv); m != nil {
		return fmt.Sprint(leg[m[1]]) == m[2]
	}
	return true
}

// imagePlatforms records the platforms an image build targets.
func (s *releaseScan) imagePlatforms(where string, with map[string]any) {
	p, _ := with["platforms"].(string)
	if strings.TrimSpace(p) == "" || strings.Contains(p, "${{") {
		s.issue("%s: the image build's platforms (%q) are not a literal list: the checker cannot read which platforms ship", where, p)
		return
	}
	for _, pl := range strings.Split(p, ",") {
		parts := strings.Split(strings.TrimSpace(pl), "/")
		if len(parts) < 2 || !literalRe.MatchString(parts[0]) || !literalRe.MatchString(parts[1]) {
			s.issue("%s: image platform %q is not os/arch", where, pl)
			continue
		}
		s.ship(imageProducts, parts[0], parts[1], where)
	}
}
