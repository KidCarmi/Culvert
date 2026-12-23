package surface

import (
	"go/ast"

	"golang.org/x/tools/go/packages"
)

// Registry tables discovery READS from their initialisers. Whatever the gate
// extracts must be what the program uses, so every use of them must also pass
// the read-only proof (readonly.go).
const (
	registryUIRoutes       = "uiRoutes"
	registryConfigSurfaces = "configSurfaces"
)

var registryNames = map[string]bool{registryUIRoutes: true, registryConfigSurfaces: true}

// registryRows extracts uiRoutes method rows and configSurfaces row ids from a
// package-level declaration.
func (d *discoverer) registryRows(comp string, p *packages.Package, gd *ast.GenDecl) {
	for _, s := range gd.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if !registryNames[name.Name] || p.Types.Scope().Lookup(name.Name) != p.TypesInfo.Defs[name] {
				continue
			}
			if i >= len(vs.Values) {
				d.issue("%s: registry %s has no initialiser the gate can read", d.pos(name.Pos()), name.Name)
				continue
			}
			cl, ok := ast.Unparen(vs.Values[i]).(*ast.CompositeLit)
			if !ok {
				d.issue("%s: registry %s is not initialised by a composite literal the gate can read", d.pos(name.Pos()), name.Name)
				continue
			}
			if name.Name == registryUIRoutes {
				d.uiRouteRows(comp, p, cl)
			} else {
				d.surfaceRows(comp, p, cl)
			}
		}
	}
}

// keyed returns the value of each key: value element of a composite literal.
func keyed(cl *ast.CompositeLit) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok {
			out[k.Name] = kv.Value
		}
	}
	return out
}

func (d *discoverer) uiRouteRows(comp string, p *packages.Package, cl *ast.CompositeLit) {
	for _, el := range cl.Elts {
		row, ok := el.(*ast.CompositeLit)
		if !ok {
			d.issue("%s: uiRoutes element is not a literal row", d.pos(el.Pos()))
			continue
		}
		fields := keyed(row)
		path, ok := constString(p.TypesInfo, fields["Path"])
		if !ok {
			d.issue("%s: uiRoutes row has no constant Path", d.pos(row.Pos()))
			continue
		}
		if h, ok := constString(p.TypesInfo, fields["Handler"]); ok {
			d.handlers = append(d.handlers, routeHandler{comp: comp, path: path, name: h, pkg: p})
		}
		for _, m := range d.routeMethods(p, row, fields["Methods"]) {
			d.add(Decl{Kind: KindRoute, Component: comp, Key: m + " " + path, Pos: d.pos(row.Pos()), Detail: detailUIRoutes})
		}
	}
}

func (d *discoverer) routeMethods(p *packages.Package, row *ast.CompositeLit, e ast.Expr) []string {
	ml, ok := e.(*ast.CompositeLit)
	if !ok {
		d.issue("%s: uiRoutes row has no literal Methods list", d.pos(row.Pos()))
		return nil
	}
	var out []string
	for _, m := range ml.Elts {
		mcl, ok := m.(*ast.CompositeLit)
		if !ok {
			d.issue("%s: uiRoutes method is not a literal", d.pos(m.Pos()))
			continue
		}
		method, ok := constString(p.TypesInfo, keyed(mcl)["Method"])
		if !ok {
			d.issue("%s: uiRoutes method has no constant Method", d.pos(m.Pos()))
			continue
		}
		out = append(out, method)
	}
	if len(out) == 0 {
		d.issue("%s: uiRoutes row declares no method", d.pos(row.Pos()))
	}
	return out
}

func (d *discoverer) surfaceRows(comp string, p *packages.Package, cl *ast.CompositeLit) {
	for _, el := range cl.Elts {
		row, ok := el.(*ast.CompositeLit)
		if !ok {
			d.issue("%s: configSurfaces element is not a literal row", d.pos(el.Pos()))
			continue
		}
		fields := keyed(row)
		id, ok := constString(p.TypesInfo, fields["ID"])
		if !ok {
			d.issue("%s: configSurfaces row has no constant ID", d.pos(row.Pos()))
			continue
		}
		kind := ""
		if k, ok := fields["Kind"].(*ast.Ident); ok {
			kind = k.Name
		}
		d.add(Decl{Kind: KindSurface, Component: comp, Key: id, Pos: d.pos(row.Pos()), Detail: kind, Doors: surfaceDoors(p, row, fields)})
	}
}
