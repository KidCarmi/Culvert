package surface

// Resolution of Compose services and systemd units to the product they start
// (deployment channels, discover_deploy.go).

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// service resolves one Compose service: a third-party image is listed and
// skipped; a product service's own entrypoint/command flags, environment,
// env files and mounts are resolved against the product it starts.
func (s *deployScan) service(cs *composeService, all []*composeService) {
	ctx := "service " + cs.name
	img, st, product, err := s.serviceImage(cs, all)
	if err != nil {
		s.issue("%s:%d (%s): %v", cs.file, cs.line, ctx, err)
		return
	}
	if !product {
		s.record(cs.file, cs.imageLine, ctx, "", "service", cs.name, cs.image, "third-party image: not a product, not analysed")
		return
	}
	// The image's own start, ENV and VOLUMEs for the stage this service runs
	// (a build.target can select a non-final stage, and a built Dockerfile
	// can be outside the scanned roots): without a command override the
	// service relies on them.
	s.runtimeStage(img, st)
	if len(cs.unsupported) > 0 {
		s.issue("%s:%d (%s): %s not modelled for a product service", cs.file, cs.line, ctx, strings.Join(cs.unsupported, ", "))
		return
	}
	if msg := overrideMerge(cs, all); msg != "" {
		s.issue("%s:%d (%s): %s", cs.file, cs.line, ctx, msg)
		return
	}
	s.probe(cs.file, ctx+" healthcheck", cs.health.argv)
	argv, own := serviceArgv(cs, img.config(st))
	res, err := analyseArgv(argv, s.prod)
	if err != nil {
		s.issue("%s:%d (%s): %v", cs.file, cs.line, ctx, err)
		return
	}
	comp, ok := s.component(cs.file, cs.line, ctx, res)
	if !ok {
		return
	}
	var values []string
	if own {
		values = s.invocations(cs.file, ctx, res.invocations)
	} else {
		values = flagValues(res.invocations) // the image's defaults, reported with the Dockerfile
	}
	for _, e := range cs.env {
		s.resolveEnv(cs.file, ctx, comp, e, res.script)
		values = append(values, e.value)
	}
	for _, f := range cs.envFiles {
		s.envFile(cs.file, ctx, comp, f, res.script)
	}
	s.mounts(cs.file, ctx, comp, cs.mounts, values)
}

// probe resolves a health probe a product container runs: a product start
// is resolved like the container's own start; a shell script that names a
// product binary, and any other command handed one, is refused (analyseArgv
// refuses the latter); a probe that names no product (wget, curl) starts
// none and is not analysed.
func (s *deployScan) probe(file, ctx string, argv []argTok) {
	if len(argv) == 0 {
		return
	}
	line := argv[0].line
	if isShellC(argv) {
		if bin, _, ok := namesProduct(argv[2:], s.prod); ok {
			s.issue("%s:%d (%s): the probe's shell script names product binary %q: a probe script is not modelled", file, line, ctx, bin)
		}
		return
	}
	res, err := analyseArgv(argv, s.prod)
	if err != nil {
		s.issue("%s:%d (%s): %v", file, line, ctx, err)
		return
	}
	s.invocations(file, ctx, res.invocations)
}

func flagValues(invs []invocation) []string {
	var out []string
	for _, inv := range invs {
		for _, f := range inv.flags {
			out = append(out, f.value)
		}
	}
	return out
}

// serviceArgv is what the container runs: Compose's entrypoint replaces the
// image's ENTRYPOINT and drops its CMD; command replaces CMD. own reports
// whether the service itself wrote any of it.
func serviceArgv(cs *composeService, cfg imageConfig) ([]argTok, bool) {
	switch {
	case cs.entrypoint.set:
		return append(append([]argTok{}, cs.entrypoint.argv...), cs.command.argv...), true
	case cs.command.set:
		return append(append([]argTok{}, cfg.entrypoint.argv...), cs.command.argv...), true
	}
	return cfg.argv(), false
}

// overrideMerge refuses an override service whose start Compose merges with
// its base service's: a command without an entrypoint (the base's
// entrypoint runs it), and an entrypoint without a command over a base that
// sets one (Compose keeps the base command after the new entrypoint).
func overrideMerge(cs *composeService, all []*composeService) string {
	if cs.build != nil || cs.image != "" || cs.command.set == cs.entrypoint.set {
		return ""
	}
	if cs.command.set {
		return "an override service that sets command without entrypoint is not modelled"
	}
	for _, o := range all {
		if o.name == cs.name && o.file != cs.file && path.Dir(o.file) == path.Dir(cs.file) && o.command.set {
			return fmt.Sprintf("an override service that sets entrypoint without command is not modelled: its base service in %s sets command, which Compose appends to it", o.file)
		}
	}
	return ""
}

// serviceImage returns the image a service runs and whether it is a product
// image.
func (s *deployScan) serviceImage(cs *composeService, all []*composeService) (*dockerImage, *dockerStage, bool, error) {
	switch {
	case cs.build != nil:
		img, err := s.image(cs.build.dockerfile)
		if err != nil {
			return nil, nil, false, err
		}
		st, err := img.stage(cs.build.target)
		return img, st, err == nil, err
	case cs.image != "":
		return s.imageByName(cs.image)
	}
	return s.overrideImage(cs, all)
}

func (s *deployScan) imageByName(name string) (*dockerImage, *dockerStage, bool, error) {
	if strings.Contains(name, markOpaque) {
		return nil, nil, false, fmt.Errorf("image %s is interpolated: which image runs is known only when the stack starts", showTok(name))
	}
	repo := imageRepo(name)
	df, ok := productImages[repo]
	if !ok {
		if strings.Contains(strings.ToLower(repo), "culvert") {
			return nil, nil, false, fmt.Errorf("image %q is in the product's namespace but no Dockerfile is known to build it", name)
		}
		return nil, nil, false, nil
	}
	img, err := s.image(df)
	if err != nil {
		return nil, nil, false, err
	}
	st, err := img.stage("")
	return img, st, err == nil, err
}

// imageRepo strips the registry host, digest and tag of an image reference.
func imageRepo(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	parts := strings.Split(ref, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	if len(parts) > 1 && parts[0] == "library" {
		parts = parts[1:]
	}
	return strings.Join(parts, "/")
}

// overrideImage resolves a service with neither image nor build (an override
// file such as docker-compose.maint-agent.yml) through the services of the
// same name in the sibling Compose files that define one.
func (s *deployScan) overrideImage(cs *composeService, all []*composeService) (*dockerImage, *dockerStage, bool, error) {
	var bases []*composeService
	for _, o := range all {
		if o.name == cs.name && o.file != cs.file && path.Dir(o.file) == path.Dir(cs.file) && (o.build != nil || o.image != "") {
			bases = append(bases, o)
		}
	}
	sort.Slice(bases, func(i, j int) bool { return bases[i].file < bases[j].file })
	if len(bases) == 0 {
		return nil, nil, false, fmt.Errorf("neither image nor build, and no service %q in a sibling Compose file defines one", cs.name)
	}
	var img *dockerImage
	var st *dockerStage
	for _, b := range bases {
		bi, bs, product, err := s.serviceImage(b, nil)
		if err != nil || !product {
			return nil, nil, false, fmt.Errorf("its base service in %s is not a resolvable product image", b.file)
		}
		if img == nil {
			img, st = bi, bs
		}
	}
	return img, st, true, nil
}

// unit resolves one systemd unit: the product its ExecStart starts, the
// flags of every Exec*= line that starts a product, and its environment. A
// .socket unit has no ExecStart; the product its Exec*= lines start, if
// any, is the one its environment reaches.
func (s *deployScan) unit(rel string) {
	src, err := s.read(rel)
	var u *systemdUnit
	if err == nil {
		u, err = parseSystemdUnit(rel, string(src))
	}
	if err != nil {
		s.issue("%v", err)
		return
	}
	socket := strings.HasSuffix(rel, ".socket")
	section := "[Service]"
	if socket {
		section = "[Socket]"
	}
	main, mainLine, mainKey, failed := s.unitExecs(rel, section, socket, u.execs)
	if main == nil {
		if !failed && !socket {
			s.issue("%s: no ExecStart", rel)
		}
		return
	}
	comp, ok := s.component(rel, mainLine, section+" "+mainKey, main)
	if !ok {
		return
	}
	for _, e := range u.env {
		s.resolveEnv(rel, section, comp, e, main.script)
	}
	for _, f := range u.envFiles {
		s.envFile(rel, section, comp, f, main.script)
	}
}

// unitExecs resolves every Exec*= line of a unit and returns the main start:
// ExecStart for a service, the first line that starts a product for a
// socket. failed reports a main start that could not be read.
func (s *deployScan) unitExecs(rel, section string, socket bool, execs []unitExec) (main *argvResult, line int, key string, failed bool) {
	for _, ex := range execs {
		res, err := analyseArgv(ex.argv, s.prod)
		isMain := ex.key == "ExecStart" && !socket
		if err != nil {
			s.issue("%s:%d (%s): %v", rel, ex.line, ex.key, err)
			failed = failed || isMain
			continue
		}
		if isMain || (socket && main == nil && len(res.invocations) > 0) {
			main, line, key = res, ex.line, ex.key
		}
		s.invocations(rel, section+" "+ex.key, res.invocations)
	}
	return main, line, key, failed
}
