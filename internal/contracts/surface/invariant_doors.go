package surface

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/packages"
)

// The internal_invariant door guard (ADR-0066 §11 T3). An internal invariant
// is a value only code writes. The configSurfaces registry already records,
// per row, whether a setting is operator-facing (Kind) and which admin and
// backup doors reach it (Export, Import, Rollback, ClusterSynced, and a
// binding on the configBackup document). The gate reads those row fields
// statically, from the same literal it discovers the row from, and refuses an
// internal_invariant claim on a row that declares any of them. Without it,
// only the owner's signature kept an admin-written setting (require_commit)
// out of the class.
//
// It applies to internal_invariant only. A secret is routinely an operator
// setting with a write path (a rotated key), so kindConfig and the doors are
// legitimate there; bootstrap, break_glass and dependency cannot claim a
// configSurfaces row at all (their claim kinds are env/flag/file, env/flag
// and module); the managed classes are expected to have doors.
//
// Unreadable is refused: a row whose kind, door flag or binding struct is not
// a constant the gate can evaluate cannot be shown to have no door. So is a
// registry whose schema no longer declares a name the guard reads (a renamed
// flag, the kindConfig constant or the configBackup type): a product rename
// must not make the guard stop seeing a door.

// Row field and product names the guard reads (config_surfaces.go).
const (
	surfaceKindField    = "Kind"
	surfaceKindConfig   = "kindConfig" // fieldKind: an operator-facing setting (the zero value)
	surfaceBindingsKey  = "Bindings"
	surfaceStructKey    = "Struct"
	surfaceBackupStruct = "configBackup" // the export/import/rollback document

	doorKindConfig   = "kindConfig"
	doorConfigBackup = "configBackup"
	doorUnreadable   = "unreadable: "
)

// surfaceDoorFlags are the row flags that mean an admin or backup door
// carries the value, with what each says.
var surfaceDoorFlags = []struct{ field, says string }{
	{"Export", "config export carries it (Export)"},
	{"Import", "config import writes it (Import)"},
	{"Rollback", "config-version rollback restores it (Rollback)"},
	{"Diffed", "config diff reports it (Diffed)"},
	{"ClusterSynced", "control-plane sync pushes it to data planes (ClusterSynced)"},
}

// surfaceDoors lists the doors a configSurfaces row literal declares. A
// schema the guard cannot fully read is one unreadable door: a renamed field
// fails closed instead of silently hiding a door.
func surfaceDoors(p *packages.Package, row *ast.CompositeLit, fields map[string]ast.Expr) []string {
	if gaps := surfaceSchemaGaps(p, row); len(gaps) > 0 {
		return []string{doorUnreadable + "the configSurfaces schema the guard reads is not the one it knows: " + describeGaps(gaps) +
			"; a renamed or new name could hide a door"}
	}
	var doors []string
	if door := surfaceKindDoor(p, fields[surfaceKindField]); door != "" {
		doors = append(doors, door)
	}
	for _, f := range surfaceDoorFlags {
		e, ok := fields[f.field]
		if !ok {
			continue
		}
		tv := p.TypesInfo.Types[e]
		switch {
		case tv.Value == nil || tv.Value.Kind() != constant.Bool:
			doors = append(doors, doorUnreadable+f.field+" is not a constant the gate can read")
		case constant.BoolVal(tv.Value):
			doors = append(doors, f.field)
		}
	}
	return append(doors, surfaceBindingDoors(p, fields[surfaceBindingsKey])...)
}

// The row and binding field sets are EXACT: every field of the product's
// configSurfaceRow and surfaceBinding structs is either a door the guard reads
// (above) or a known non-door below, with why it opens nothing. A field in
// neither list makes the registry unreadable, so a new field cannot open a
// door the guard silently ignores: adding one forces a governed checker
// change (classify it here).
var surfaceRowNonDoors = map[string]string{
	"ID":                "the row's identity",
	"Owner":             "names the owning store or global; documentation",
	"DiffKey":           "the name config diff emits; only meaningful with Diffed, which is the door",
	"DiffNilGuarded":    "diff empty-value semantics; only meaningful with Diffed, which is the door",
	"AdminDurable":      "restart persistence in admin_settings.json, written by code; persistence, not a door",
	"Sensitive":         "marks secret material; it narrows surfaces, it opens none",
	"SnapshotCap":       "a size bound for a synced slice; only meaningful with ClusterSynced, which is the door",
	"WireWipeCapable":   "wire semantics of a synced slice; only meaningful with ClusterSynced, which is the door",
	"Note":              "engineering prose",
	"RollbackExclusion": "the reason text GET /api/config/rollback-scope serves, not the value",
	"Authority":         "who may change the value on a managed data plane (CFG-001); it closes local doors there, it opens none",
}

// surfaceBindingNonDoors are the known non-door fields of a binding; Struct is
// the door the guard reads.
var surfaceBindingNonDoors = map[string]string{
	"Field":       "the Go field name in the bound struct; the struct is the door",
	"Apply":       "empty-value semantics of that struct's apply path; the struct and the row flags are the doors",
	"Redacted":    "the export accessor strips secret material; it narrows a door, it opens none",
	"AppliesOnDP": "a data plane consumes the snapshot field as a fence, machine to machine; no operator door",
}

// surfaceRowDoorFields are the row fields the guard reads as doors.
func surfaceRowDoorFields() map[string]bool {
	m := map[string]bool{surfaceKindField: true, surfaceBindingsKey: true}
	for _, f := range surfaceDoorFlags {
		m[f.field] = true
	}
	return m
}

// unknownFields names every field of fields that is neither a door nor a
// known non-door.
func unknownFields(what string, fields map[string]*types.Var, doors map[string]bool, nonDoors map[string]string) []string {
	var out []string
	for _, name := range sortedMapKeys(fields) {
		if _, known := nonDoors[name]; !known && !doors[name] {
			out = append(out, unknownFieldPrefix+what+" "+name+" is neither a known door nor a known non-door; classify it in the checker")
		}
	}
	return out
}

const unknownFieldPrefix = "a new configSurfaces "

// describeGaps renders schema gaps: a missing name as "it is missing …", an
// unknown field as its own sentence.
func describeGaps(gaps []string) string {
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		if !strings.HasPrefix(g, unknownFieldPrefix) {
			g = "it is missing " + g
		}
		out = append(out, g)
	}
	return strings.Join(out, "; ")
}

// surfaceSchemaGaps lists every name the guard relies on that the package or
// the row's type no longer declares with the expected type: the kindConfig
// constant, the configBackup type, the row fields Kind (of kindConfig's
// type), the four door flags (bool) and Bindings (a slice of structs with a
// string Struct field).
func surfaceSchemaGaps(p *packages.Package, row *ast.CompositeLit) []string {
	scope := p.Types.Scope()
	var gaps []string
	cfg, _ := scope.Lookup(surfaceKindConfig).(*types.Const)
	if cfg == nil {
		gaps = append(gaps, "constant "+surfaceKindConfig)
	}
	if tn, _ := scope.Lookup(surfaceBackupStruct).(*types.TypeName); tn == nil {
		gaps = append(gaps, "type "+surfaceBackupStruct)
	}
	fields := structFields(p.TypesInfo.TypeOf(row))
	if fields == nil {
		return append(gaps, "a struct row type")
	}
	if k := fields[surfaceKindField]; k == nil || (cfg != nil && !types.Identical(k.Type(), cfg.Type())) {
		gaps = append(gaps, "row field "+surfaceKindField+" of "+surfaceKindConfig+"'s type")
	}
	for _, f := range surfaceDoorFlags {
		if v := fields[f.field]; v == nil || !hasBasicKind(v.Type(), types.Bool) {
			gaps = append(gaps, "row field "+f.field+" of type bool")
		}
	}
	gaps = append(gaps, unknownFields("field", fields, surfaceRowDoorFields(), surfaceRowNonDoors)...)
	return append(gaps, bindingSchemaGaps(fields[surfaceBindingsKey])...)
}

// bindingSchemaGaps checks that Bindings is a slice of structs whose Struct
// field is a string.
func bindingSchemaGaps(v *types.Var) []string {
	if v == nil {
		return []string{"row field " + surfaceBindingsKey}
	}
	sl, ok := v.Type().Underlying().(*types.Slice)
	if !ok {
		return []string{"row field " + surfaceBindingsKey + " of a slice type"}
	}
	bf := structFields(sl.Elem())
	var gaps []string
	if b := bf[surfaceStructKey]; b == nil || !hasBasicKind(b.Type(), types.String) {
		gaps = append(gaps, "binding field "+surfaceStructKey+" of type string")
	}
	return append(gaps, unknownFields("binding field", bf, map[string]bool{surfaceStructKey: true}, surfaceBindingNonDoors)...)
}

// structFields maps the field names of t's underlying struct (nil when t is
// not a struct).
func structFields(t types.Type) map[string]*types.Var {
	if t == nil {
		return nil
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	out := make(map[string]*types.Var, st.NumFields())
	for i := range st.NumFields() {
		out[st.Field(i).Name()] = st.Field(i)
	}
	return out
}

// hasBasicKind reports whether t's underlying type is the basic kind k.
func hasBasicKind(t types.Type, k types.BasicKind) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == k
}

// surfaceKindDoor reports the row's kind as a door when it is kindConfig,
// which is also the zero value of an omitted Kind.
func surfaceKindDoor(p *packages.Package, e ast.Expr) string {
	cfg, _ := p.Types.Scope().Lookup(surfaceKindConfig).(*types.Const)
	if cfg == nil {
		return doorUnreadable + "the package declares no " + surfaceKindConfig + " constant, so the row's kind is unknown"
	}
	var v constant.Value
	if e == nil {
		basic, ok := cfg.Type().Underlying().(*types.Basic)
		if !ok || basic.Info()&types.IsInteger == 0 {
			return doorUnreadable + "Kind is omitted and its zero value is unknown"
		}
		v = constant.MakeInt64(0)
	} else if tv := p.TypesInfo.Types[e]; tv.Value != nil {
		v = tv.Value
	} else {
		return doorUnreadable + "Kind is not a constant the gate can read"
	}
	if v.Kind() != cfg.Val().Kind() {
		return doorUnreadable + "Kind is not a value of " + surfaceKindConfig + "'s type"
	}
	if constant.Compare(v, token.EQL, cfg.Val()) {
		return doorKindConfig
	}
	return ""
}

// surfaceBindingDoors reports a binding on the configBackup document.
func surfaceBindingDoors(p *packages.Package, e ast.Expr) []string {
	if e == nil {
		return nil
	}
	cl, ok := ast.Unparen(e).(*ast.CompositeLit)
	if !ok {
		return []string{doorUnreadable + "Bindings is not a literal the gate can read"}
	}
	var out []string
	for _, el := range cl.Elts {
		b, ok := ast.Unparen(el).(*ast.CompositeLit)
		if !ok {
			out = append(out, doorUnreadable+"a binding is not a literal the gate can read")
			continue
		}
		s, ok := constString(p.TypesInfo, keyed(b)[surfaceStructKey])
		switch {
		case !ok:
			out = append(out, doorUnreadable+"a binding's Struct is not a constant the gate can read")
		case s == surfaceBackupStruct:
			out = append(out, doorConfigBackup)
		}
	}
	return out
}

// mergeDoors is the union of two door lists, in first-seen order: a
// duplicated row keeps every door either copy declares.
func mergeDoors(a, b []string) []string {
	out := append([]string{}, a...)
	for _, d := range b {
		if !contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// internalNotReachedByDoors: an internal_invariant cannot claim a
// configSurfaces row that the registry declares an operator setting or that
// an admin or backup door reaches.
func (c *checker) internalNotReachedByDoors() {
	for i := range c.in.Head.Capabilities {
		cp := &c.in.Head.Capabilities[i]
		if cp.Class != ClassInternalInvariant {
			continue
		}
		for _, cl := range cp.Claims {
			d, ok := c.declByID[cl]
			if !ok || d.Kind != KindSurface || len(d.Doors) == 0 {
				continue
			}
			c.bad("%s: %s is not an internal invariant: an operator, admin or backup door reaches it, as its configSurfaces row (%s) declares: %s",
				cp.ID, cl, d.Pos, describeDoors(d.Doors))
		}
	}
}

// describeDoors renders the doors as one clause.
func describeDoors(doors []string) string {
	says := make([]string, 0, len(doors))
	for _, d := range doors {
		says = append(says, describeDoor(d))
	}
	return strings.Join(says, "; ")
}

func describeDoor(d string) string {
	switch {
	case d == doorKindConfig:
		return "it is an operator setting (kindConfig)"
	case d == doorConfigBackup:
		return "it is a field of the configBackup export/import/rollback document"
	case strings.HasPrefix(d, doorUnreadable):
		return strings.TrimPrefix(d, doorUnreadable) + " (unreadable is refused)"
	}
	for _, f := range surfaceDoorFlags {
		if f.field == d {
			return f.says
		}
	}
	return d
}
