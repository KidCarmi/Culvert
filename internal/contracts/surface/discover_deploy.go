package surface

// Deployment channels (ADR-0066 §16.7; status §11 "Discovery channels still to
// bring into scope", item 1): the settings that shipped deployment artifacts
// hand the product binaries. A flag in a Compose `command:`, a Dockerfile CMD
// or a unit's ExecStart, and an environment variable in `environment:`, ENV or
// Environment=, is a real management surface: a deployment can carry it
// whether or not the contract sees it.
//
// A deployment occurrence is EVIDENCE of where a known surface is set, not a
// new surface. Each one is resolved against what Go discovery found in the
// product it starts:
//
//   - a flag the product defines adds the artifact position to that flag's
//     declaration (flag:<component>:default:-<name>), which the manifest
//     already has to claim;
//   - an environment variable the product reads adds it to that variable's
//     declaration (env:<component>:<NAME>); one that an entrypoint script
//     only passes on as a flag value adds it to that flag's declaration;
//   - a flag the product does not define is a discovery issue: Go's flag
//     package refuses it at start-up, so no classification can make the
//     artifact correct;
//   - an environment variable no product declaration covers, and an
//     environment file whose content is not in the checkout, are new
//     declarations of kind "deploy" (deploy:<component>:env:<NAME>,
//     deploy:<component>:env_file:<path>) that must be classified like any
//     other.
//
// Anything the analyser reads but cannot read with certainty (a malformed
// artifact, a command line or script outside the modelled subset, a product
// image whose Dockerfile is unknown, a stage built FROM a product image, a
// symlinked artifact) is a discovery issue: it fails the contract instead of
// being skipped.
//
// Scope: Compose files and Dockerfiles at the repository root; Compose
// files, Dockerfiles and systemd .service and .socket units anywhere under
// packaging/ and deploy/; and any Dockerfile a scanned Compose service
// builds. Every stage a container runs is analysed with its FROM chain, its
// health probe included. Test fixtures (test/, testdata/) are not shipped
// and not scanned. Documented bounds, which are not issues: Compose files
// elsewhere, an image-only service whose image is neither in productImages
// nor named after the product, .timer and .path units (no command line),
// and Compose interpolation variables (the host-side ${VAR} an operator sets
// in .env). Installer scripts are the installer channel's
// (discover_installer.go).

import (
	"bytes"
	"errors"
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

// KindDeploy is a setting a shipped deployment artifact passes to a product
// that no declaration of the product covers (key: env:<NAME> or
// env_file:<path>).
const KindDeploy = "deploy"

// DeployOccurrence is one setting a shipped deployment artifact passes to a
// product, and what discovery resolved it to.
type DeployOccurrence struct {
	Pos        string // file:line, repository-relative
	Context    string // "service proxy", "stage runtime", "[Service]"
	Component  string
	Setting    string // flag, env, env_file, mount, service
	Name       string
	Value      string
	Resolution string
}

// productImages maps an image repository a shipped Compose file runs without
// building it to the Dockerfile that builds it: culvert/proxy is the fixed
// local tag scripts/install.sh gives the published image
// (.github/workflows/_build-image.yml builds it from the root Dockerfile).
var productImages = map[string]string{"culvert/proxy": "Dockerfile"}

// deployRoots are the directories scanned recursively for artifacts.
var deployRoots = []string{"packaging", "deploy"}

var composeName = regexp.MustCompile(`^(docker-)?compose([.-][^/]*)?\.ya?ml$`)

const maxArtifactBytes = 1 << 20

func isDockerfileName(b string) bool {
	return b == "Dockerfile" || strings.HasPrefix(b, "Dockerfile.") || strings.HasSuffix(b, ".Dockerfile")
}

// deployScan is one pass over the deployment artifacts.
type deployScan struct {
	repo    string
	prod    *productIndex
	flags   map[string]bool     // "component:name" of every default-set flag (prod.flags)
	env     map[string]bool     // "component:NAME" of every constant env read
	dynamic map[string][]string // component -> its dynamic env and flag sites
	images  map[string]*dockerImage
	imgErrs map[string]error
	// analysed holds every stage a container runs that has been analysed;
	// runtime holds those stages and every stage of their FROM chains.
	analysed map[*dockerStage]bool
	runtime  map[*dockerStage]bool
	occ      []DeployOccurrence
	decls    []Decl
	issues   []string
}

// deployments scans the shipped deployment artifacts and resolves every
// occurrence against the declarations Go discovery found (design §16.7).
func (d *discoverer) deployments(products []Product) {
	decls, bools := d.deployView()
	s := newDeployScan(d.repo, products, decls, bools)
	s.run()
	d.decls = append(d.decls, s.decls...)
	d.issues = append(d.issues, s.issues...)
	d.deploy = s.occ
}

func newDeployScan(repo string, products []Product, decls []Decl, bools map[string]bool) *deployScan {
	flags := map[string]bool{}
	s := &deployScan{repo: repo, prod: &productIndex{bins: binaries(products), flags: flags, bools: bools}, flags: flags, env: map[string]bool{},
		dynamic: map[string][]string{}, images: map[string]*dockerImage{}, imgErrs: map[string]error{},
		analysed: map[*dockerStage]bool{}, runtime: map[*dockerStage]bool{}}
	for i := range decls {
		x := &decls[i]
		switch {
		case x.Dynamic && (x.Kind == KindEnv || x.Kind == KindFlag):
			s.dynamic[x.Component] = append(s.dynamic[x.Component], x.ID())
		case x.Kind == KindEnv:
			s.env[x.Component+":"+x.Key] = true
		case x.Kind == KindFlag && strings.HasPrefix(x.Key, "default:-"):
			s.flags[x.Component+":"+strings.TrimPrefix(x.Key, "default:-")] = true
		}
	}
	return s
}

func (s *deployScan) issue(format string, a ...any) {
	s.issues = append(s.issues, "deployment artifact "+fmt.Sprintf(format, a...))
}

func (s *deployScan) run() {
	composeFiles, dockerfiles, units := s.artifacts()
	for _, f := range dockerfiles {
		s.dockerfile(f)
	}
	var services []*composeService
	for _, f := range composeFiles {
		src, err := s.read(f)
		if err == nil {
			var svcs []*composeService
			if svcs, err = parseCompose(s.exists, f, src); err == nil {
				services = append(services, svcs...)
			}
		}
		if err != nil {
			s.issue("%v", err)
		}
	}
	for _, cs := range services {
		s.service(cs, services)
	}
	for _, f := range units {
		s.unit(f)
	}
	s.buildOnly()
}

// artifactSet is the artifacts in scope, by type.
type artifactSet struct{ compose, docker, units []string }

// artifacts lists the artifacts in scope, sorted.
func (s *deployScan) artifacts() (composeFiles, dockerfiles, units []string) {
	var set artifactSet
	entries, err := os.ReadDir(s.repo)
	if err != nil {
		s.issue("the repository root cannot be read, so its artifacts are not checked: %v", err)
	}
	for _, e := range entries {
		s.classify(&set, e.Name(), e.Type(), false)
	}
	for _, root := range deployRoots {
		if fi, err := os.Lstat(filepath.Join(s.repo, root)); err == nil && !fi.IsDir() {
			s.issue("%s is not a directory (a symlink is not followed), so the artifacts under it cannot be read", root)
			continue
		}
		top := filepath.Join(s.repo, root)
		_ = filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
			s.walkEntry(&set, top, p, e, err)
			return nil
		})
	}
	sort.Strings(set.compose)
	sort.Strings(set.docker)
	sort.Strings(set.units)
	return set.compose, set.docker, set.units
}

// walkEntry files one entry under packaging/ or deploy/. An unreadable
// directory and every symlink are issues: WalkDir does not descend into a
// linked directory, and a linked file's name says nothing about its target.
func (s *deployScan) walkEntry(set *artifactSet, top, p string, e fs.DirEntry, err error) {
	rel, _ := filepath.Rel(s.repo, p)
	rel = filepath.ToSlash(rel)
	switch {
	case err != nil && p == top && errors.Is(err, fs.ErrNotExist):
		// an absent root is simply not in scope
	case err != nil:
		s.issue("%s cannot be read, so the artifacts under it are not checked: %v", rel, err)
	case e.Type()&fs.ModeSymlink != 0:
		s.issue("%s is a symlink: it is not followed, so what it points to is not checked", rel)
	case e.IsDir() && (strings.HasSuffix(e.Name(), ".service.d") || strings.HasSuffix(e.Name(), ".socket.d")):
		s.issue("%s: systemd drop-in directories are not modelled", rel)
	case !e.IsDir():
		s.classify(set, rel, e.Type(), true)
	}
}

// classify files an entry by name; nested is true under packaging/ and
// deploy/, the only places a systemd unit is in scope.
func (s *deployScan) classify(set *artifactSet, rel string, typ fs.FileMode, nested bool) {
	b := path.Base(rel)
	isUnit := nested && (strings.HasSuffix(b, ".service") || strings.HasSuffix(b, ".socket"))
	isCompose, isDocker := composeName.MatchString(b), isDockerfileName(b)
	if !isCompose && !isDocker && !isUnit {
		return
	}
	if !typ.IsRegular() {
		s.issue("%s is not a regular file (a symlink is not followed)", rel)
		return
	}
	switch {
	case isCompose:
		set.compose = append(set.compose, rel)
	case isDocker:
		set.docker = append(set.docker, rel)
	default:
		set.units = append(set.units, rel)
	}
}

// exists reports whether a repository-relative path is a regular file
// reached without a symlink anywhere on the way: the trusted job reads the
// pull request's tree as data and must not be led outside it.
func (s *deployScan) exists(rel string) bool {
	full := filepath.Join(s.repo, filepath.FromSlash(rel))
	fi, err := os.Lstat(full)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(full)
	return err == nil && resolved == full
}

// read returns an artifact's text. Control characters other than tab, CR
// and LF are refused: the analyser's word markers are control bytes.
func (s *deployScan) read(rel string) ([]byte, error) {
	if !s.exists(rel) {
		return nil, fmt.Errorf("%s is not a regular file in the checkout", rel)
	}
	b, err := os.ReadFile(filepath.Join(s.repo, filepath.FromSlash(rel))) // #nosec G304 -- a path inside the checkout, listed by the scan
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rel, err)
	}
	if len(b) > maxArtifactBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", rel, maxArtifactBytes)
	}
	if i := bytes.IndexFunc(b, func(r rune) bool { return r < 0x20 && r != '\t' && r != '\n' && r != '\r' }); i >= 0 {
		return nil, fmt.Errorf("%s:%d: control character in the artifact", rel, 1+bytes.Count(b[:i], []byte("\n")))
	}
	return b, nil
}

// image returns a parsed Dockerfile, parsing it once.
func (s *deployScan) image(rel string) (*dockerImage, error) {
	if img, ok := s.images[rel]; ok {
		return img, nil
	}
	if err, ok := s.imgErrs[rel]; ok {
		return nil, err
	}
	src, err := s.read(rel)
	var img *dockerImage
	if err == nil {
		img, err = parseDockerfile(rel, string(src))
	}
	if err != nil {
		s.imgErrs[rel] = err
		return nil, err
	}
	s.images[rel] = img
	return img, nil
}

// dockerfile reports a shipped Dockerfile's runtime image (its final
// stage). A stage a Compose build.target selects is analysed when the
// service is (runtimeStage).
func (s *deployScan) dockerfile(rel string) {
	img, err := s.image(rel)
	if err != nil {
		s.issue("%v", err)
		return
	}
	s.runtimeStage(img, img.stages[len(img.stages)-1])
}

// runtimeStage analyses, once, a stage a container runs: the product start
// and its default flags, and the ENV defaults and VOLUMEs of the stage and
// its FROM chain inside the Dockerfile. A stage that starts no product is an
// issue: what that container runs is not known.
func (s *deployScan) runtimeStage(img *dockerImage, st *dockerStage) {
	if s.analysed[st] {
		return
	}
	s.analysed[st] = true
	cfg := img.config(st)
	for c := range cfg.chain {
		s.runtime[c] = true
	}
	ctx := "stage " + stageName(st, img.index(st))
	if root := img.root(st); productBase(root.base) {
		s.issue("%s:%d (%s): the stage is built FROM %q, a product image or one known only at build time: "+
			"the ENTRYPOINT, CMD and ENV it inherits from that image are not modelled", img.file, root.line, ctx, root.base)
		return
	}
	res, err := analyseArgv(cfg.argv(), s.prod)
	if err != nil {
		s.issue("%s:%d (%s): %v", img.file, st.line, ctx, err)
		return
	}
	comp, ok := s.component(img.file, st.line, ctx, res)
	if !ok {
		return
	}
	values := s.invocations(img.file, ctx, res.invocations)
	s.probe(img.file, ctx+" HEALTHCHECK", cfg.health.argv)
	for _, e := range cfg.env {
		s.resolveEnv(img.file, ctx, comp, e, res.script)
		values = append(values, e.value)
	}
	s.mounts(img.file, ctx, comp, cfg.volumes, values)
}

// buildOnly lists the ENV of every stage no analysed container runs, once
// all of them are known.
func (s *deployScan) buildOnly() {
	for _, rel := range sortedMapKeys(s.images) {
		img := s.images[rel]
		for i, st := range img.stages {
			if s.runtime[st] {
				continue
			}
			for _, e := range st.env {
				s.record(rel, e.line, "stage "+stageName(st, i), "", "env", e.name, e.value, "build stage only: not part of a runtime image")
			}
		}
	}
}

// productBase reports whether a FROM image reference can be a product image:
// one productImages lists, one in the product's namespace, or one written
// with a build argument.
func productBase(ref string) bool {
	repo := imageRepo(ref)
	_, listed := productImages[repo]
	return listed || strings.Contains(repo, "culvert") || strings.Contains(ref, "$")
}

func stageName(st *dockerStage, i int) string {
	if st.name != "" {
		return st.name
	}
	return "#" + strconv.Itoa(i)
}

// component returns the one product an argv starts, or reports why there is
// none.
func (s *deployScan) component(file string, line int, ctx string, res *argvResult) (string, bool) {
	comps := map[string]bool{}
	for _, inv := range res.invocations {
		comps[inv.component] = true
	}
	switch len(comps) {
	case 1:
		return res.invocations[0].component, true
	case 0:
		s.issue("%s:%d (%s) starts %q, which is not a product binary (%s) or a modelled shell", file, line, ctx, res.other, strings.Join(sortedMapKeys(s.prod.bins), ", "))
	default:
		s.issue("%s:%d (%s) starts more than one product (%s)", file, line, ctx, strings.Join(sortedMapKeys(comps), ", "))
	}
	return "", false
}

// invocations resolves every flag of each product start and returns the flag
// values (for the mount cross-reference).
func (s *deployScan) invocations(file, ctx string, invs []invocation) []string {
	var values []string
	for _, inv := range invs {
		for _, f := range inv.flags {
			s.resolveFlag(file, ctx, inv.component, f)
			values = append(values, f.value)
		}
		for _, e := range inv.env {
			s.resolveEnv(file, ctx, inv.component, e, nil)
			values = append(values, e.value)
		}
	}
	return values
}

func (s *deployScan) record(file string, line int, ctx, comp, setting, name, value, resolution string) {
	s.occ = append(s.occ, DeployOccurrence{Pos: file + ":" + strconv.Itoa(line), Context: ctx, Component: comp,
		Setting: setting, Name: name, Value: displayValue(value), Resolution: resolution})
}

func displayValue(v string) string {
	r := strings.NewReplacer(markOpaque, "${…}", markEnvOpen, "$", markEnvClose, "", markVarOpen, "$", markVarClose, "")
	return r.Replace(v)
}

func (s *deployScan) resolveFlag(file, ctx, comp string, f flagUse) {
	pos := file + ":" + strconv.Itoa(f.line)
	key := "default:-" + f.name
	switch {
	case s.flags[comp+":"+f.name]:
		s.decls = append(s.decls, Decl{Kind: KindFlag, Component: comp, Key: key, Pos: pos})
		s.record(file, f.line, ctx, comp, "flag", "-"+f.name, f.value, KindFlag+":"+comp+":"+key)
	case builtinHelp[f.name]:
		s.record(file, f.line, ctx, comp, "flag", "-"+f.name, f.value, "flag package built-in: prints the usage and exits")
	default:
		s.issue("%s (%s) passes flag -%s to %s, which defines no such flag: Go's flag package refuses it at start-up%s",
			pos, ctx, f.name, comp, s.dynamicNote(comp))
		s.record(file, f.line, ctx, comp, "flag", "-"+f.name, f.value, "ISSUE: the product defines no such flag")
	}
}

// resolveEnv resolves one environment variable a deployment sets for comp.
// sr is the entrypoint script that starts the product, if any.
func (s *deployScan) resolveEnv(file, ctx, comp string, e envSet, sr *scriptResult) {
	pos := file + ":" + strconv.Itoa(e.line)
	if s.env[comp+":"+e.name] {
		s.decls = append(s.decls, Decl{Kind: KindEnv, Component: comp, Key: e.name, Pos: pos})
		s.record(file, e.line, ctx, comp, "env", e.name, e.value, KindEnv+":"+comp+":"+e.name)
		return
	}
	if sr != nil && len(sr.feeds[e.name]) > 0 {
		var ids []string
		for _, f := range uniqSorted(append([]string{}, sr.feeds[e.name]...)) {
			if s.flags[comp+":"+f] {
				s.decls = append(s.decls, Decl{Kind: KindFlag, Component: comp, Key: "default:-" + f, Pos: pos})
				ids = append(ids, KindFlag+":"+comp+":default:-"+f)
			}
		}
		if len(ids) > 0 {
			s.record(file, e.line, ctx, comp, "env", e.name, e.value, "entrypoint script passes it as "+strings.Join(ids, ", "))
			return
		}
	}
	reason := "the product reads no such variable"
	if sr != nil {
		if _, read := sr.refs[e.name]; read {
			reason = "read only by the entrypoint script, which passes it to no product flag"
		}
	}
	reason += s.dynamicNote(comp)
	key := "env:" + e.name
	s.decls = append(s.decls, Decl{Kind: KindDeploy, Component: comp, Key: key, Pos: pos, Detail: reason})
	s.record(file, e.line, ctx, comp, "env", e.name, e.value, KindDeploy+":"+comp+":"+key+" (NEW: "+reason+")")
}

func (s *deployScan) dynamicNote(comp string) string {
	if len(s.dynamic[comp]) == 0 {
		return ""
	}
	return " (it also has dynamic sites whose names discovery cannot know: " + strings.Join(uniqSorted(append([]string{}, s.dynamic[comp]...)), ", ") + ")"
}

// envFile resolves an environment file: one in the checkout is read like
// `environment:`; one outside it (a host file) is a declaration of its own,
// because whatever it sets reaches the product unseen.
func (s *deployScan) envFile(file, ctx, comp string, u mountUse, sr *scriptResult) {
	if u.source == "" {
		key := "env_file:" + u.target
		reason := "an environment file outside the checkout: the variables it sets are not visible to discovery"
		s.decls = append(s.decls, Decl{Kind: KindDeploy, Component: comp, Key: key, Pos: file + ":" + strconv.Itoa(u.line), Detail: reason})
		s.record(file, u.line, ctx, comp, "env_file", u.target, "", KindDeploy+":"+comp+":"+key+" (NEW: "+reason+")")
		return
	}
	src, err := s.read(u.source)
	if err != nil {
		s.issue("%v", err)
		return
	}
	for i, l := range strings.Split(string(src), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(t, "export "), "=")
		if !ok || checkEnvName(k, i+1) != nil {
			s.issue("%s:%d: %q is not KEY=VALUE", u.source, i+1, t)
			continue
		}
		s.resolveEnv(u.source, ctx+" (env_file of "+file+")", comp, envSet{name: k, value: v, line: i + 1}, sr)
	}
}

// mounts records each path a deployment mounts into a product container and
// the settings of the same context whose values lie under it.
func (s *deployScan) mounts(file, ctx, comp string, mounts []mountUse, values []string) {
	for _, m := range mounts {
		var under []string
		for _, v := range values {
			if pathUnder(displayValue(v), m.target) {
				under = append(under, displayValue(v))
			}
		}
		res := "no setting of this " + strings.SplitN(ctx, " ", 2)[0] + " names a path under it"
		if len(under) > 0 {
			res = "holds " + strings.Join(uniqSorted(under), ", ")
		}
		s.record(file, m.line, ctx, comp, "mount", m.target, m.source, res)
	}
}

// pathUnder reports whether v names target or a path below it. A URL counts
// by its path (unix:///run/x/y.sock is under /run/x).
func pathUnder(v, target string) bool {
	target = strings.TrimSuffix(target, "/")
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
		if j := strings.IndexByte(v, '/'); j > 0 {
			v = v[j:]
		}
	}
	return target != "" && strings.HasPrefix(v, target) && (len(v) == len(target) || v[len(target)] == '/')
}
