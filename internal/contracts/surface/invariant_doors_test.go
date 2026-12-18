package surface

// The internal_invariant door guard (ADR-0066 §11 T3, NC2 of the T3
// proposal): a configSurfaces row that the registry itself declares an
// operator setting, or that an admin or backup door reaches (export, import,
// rollback, control-plane sync, or a field of the configBackup document),
// cannot be filed as an internal invariant. Before the guard only the owner's
// signature stood between `require_commit` (an admin-written setting) and
// internal_invariant.
//
// Each control runs the full gate (discovery + Evaluate) on the ncrepo
// fixture with a configSurfaces row nc_marker claimed by a SIGNED
// internal_invariant capability, so the approval is never what refuses it.

import (
	"strings"
	"testing"
)

// doorRowTypes replaces the fixture's minimal registry with the product's
// shape: the row kinds, the door flags and the bindings.
const doorRowTypes = `type fieldKind int

const (
	kindConfig fieldKind = iota
	kindMeta
)

type configBackup struct{}

type surfaceBinding struct {
	Struct string
	Field  string
}

type configSurfaceRow struct {
	ID            string
	Kind          fieldKind
	Export        bool
	Import        bool
	Rollback      bool
	Diffed        bool
	ClusterSynced bool
	AdminDurable  bool
	Bindings      []surfaceBinding
}

var exportOn = false

var configSurfaces = []configSurfaceRow{
	{ID: "rate_limit_rpm", Kind: kindConfig},
	{ID: "nc_marker", %s},
}
`

const fixtureRowTypes = "type configSurfaceRow struct {\n\tID   string\n\tKind int\n}\n\nvar configSurfaces = []configSurfaceRow{\n\t{ID: \"rate_limit_rpm\"},\n}\n"

// metaMarker is the row of a genuine internal marker: kindMeta, persisted in
// admin settings only (AdminDurable is persistence, not a door).
const metaMarker = `Kind: kindMeta, AdminDurable: true, Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "Marker"}}`

const ncMarkerInvariant = "  - id: proxy.internal.nc_marker\n    class: internal_invariant\n    owner: platform\n" +
	"    claims: [\"surface:proxy:nc_marker\"]\n    rationale: \"fixture schema marker written only by code\"\n    approval_expires: \"2027-03-01\"\n"

const doorRefusal = "is not an internal invariant: an operator, admin or backup door reaches it, as its configSurfaces row"

// doorControl claims nc_marker (declared by row fields) as a signed
// internal_invariant.
func doorControl(t *testing.T, id, defect, want, row string) control {
	t.Helper()
	return schemaControl(t, id, defect, want, "", "", row)
}

// schemaControl is doorControl on a registry schema with oldDecl replaced by
// newDecl (a product rename), when oldDecl is not empty.
func schemaControl(t *testing.T, id, defect, want, oldDecl, newDecl, row string) control {
	t.Helper()
	rowTypes := doorRowTypes
	if oldDecl != "" {
		rowTypes = edit(t, rowTypes, oldDecl, newDecl)
	}
	return control{id: id, defect: defect, want: want,
		code: map[string]func(string) string{"main.go": func(s string) string {
			return edit(t, s, fixtureRowTypes, strings.Replace(rowTypes, "%s", row, 1))
		}},
		manifest: withCapability(t, ncMarkerInvariant),
		approve:  signedInvariant,
	}
}

// signedInvariant approves exactly the head's nc_marker capability, as the
// owner's signature would.
func signedInvariant(h *Manifest) []string {
	for i := range h.Capabilities {
		if h.Capabilities[i].ID == "proxy.internal.nc_marker" {
			return []string{CapabilityDigest(&h.Capabilities[i])}
		}
	}
	return nil
}

func doorControls(t *testing.T) []control {
	t.Helper()
	cases := []doorCase{
		{id: "positive", defect: "POSITIVE CONTROL: kindMeta marker persisted only in admin settings", want: "", row: metaMarker},
		{id: "kindConfig", defect: "operator setting (kindConfig) filed as an internal invariant", want: "it is an operator setting (kindConfig)",
			row: `Kind: kindConfig, AdminDurable: true`},
		{id: "kindOmitted", defect: "row with no Kind: the zero value is kindConfig", want: "it is an operator setting (kindConfig)",
			row: `AdminDurable: true`},
		{id: "Export", defect: "meta row the config export serializes", want: "config export carries it (Export)", row: metaMarker + `, Export: true`},
		{id: "Import", defect: "meta row the config import applies", want: "config import writes it (Import)", row: metaMarker + `, Import: true`},
		{id: "Rollback", defect: "meta row the version rollback restores", want: "config-version rollback restores it (Rollback)", row: metaMarker + `, Rollback: true`},
		{id: "Diffed", defect: "meta row the config diff route reports", want: "config diff reports it (Diffed)", row: metaMarker + `, Diffed: true`},
		{id: "ClusterSynced", defect: "meta row the control plane pushes to data planes", want: "control-plane sync pushes it to data planes (ClusterSynced)",
			row: metaMarker + `, ClusterSynced: true`},
		{id: "configBackup", defect: "meta field of the export/import/rollback document", want: "it is a field of the configBackup export/import/rollback document",
			row: `Kind: kindMeta, Bindings: []surfaceBinding{{Struct: "configBackup", Field: "Marker"}}`},
		{id: "unreadableFlag", defect: "door flag the gate cannot evaluate statically (fail closed)", want: "Export is not a constant the gate can read",
			row: metaMarker + `, Export: exportOn`},
		{id: "explicitFalse", defect: "POSITIVE CONTROL: door flags explicitly false", want: "",
			row: metaMarker + `, Export: false, Import: false, Rollback: false, ClusterSynced: false`},
	}
	out := make([]control, 0, len(cases)+4)
	for _, c := range cases {
		out = append(out, doorControl(t, "DOOR-"+c.id, c.defect, c.want, c.row))
	}
	// A product rename must not silently hide a door: the guard checks the
	// registry schema it reads and refuses when a name it relies on is gone.
	return append(out,
		schemaControl(t, "DOOR-renamedClusterSynced", "row flag ClusterSynced renamed: the sync door would go unseen",
			"is missing row field ClusterSynced of type bool", "\tClusterSynced bool\n", "\tSynced        bool\n", metaMarker+`, Synced: true`),
		schemaControl(t, "DOOR-renamedConfigBackup", "configBackup document type renamed: the backup door would go unseen",
			"is missing type configBackup", "type configBackup struct{}", "type configExport struct{}",
			`Kind: kindMeta, Bindings: []surfaceBinding{{Struct: "configExport", Field: "Marker"}}`),
		// A NEW field must not open a door silently either: the row and
		// binding field sets are exact, so the checker must classify it.
		schemaControl(t, "DOOR-newRowField", "new row field Mirrored (set) the checker does not know",
			"a new configSurfaces field Mirrored is neither a known door nor a known non-door; classify it in the checker",
			"\tClusterSynced bool\n", "\tClusterSynced bool\n\tMirrored      bool\n", metaMarker+`, Mirrored: true`),
		schemaControl(t, "DOOR-newBindingField", "new binding field Mirror (set) the checker does not know",
			"a new configSurfaces binding field Mirror is neither a known door nor a known non-door; classify it in the checker",
			"\tField  string\n}", "\tField  string\n\tMirror bool\n}",
			`Kind: kindMeta, AdminDurable: true, Bindings: []surfaceBinding{{Struct: "AdminSettings", Field: "Marker", Mirror: true}}`),
	)
}

type doorCase struct{ id, defect, want, row string }

func TestInternalInvariantDoorGuard(t *testing.T) {
	t.Parallel()
	for _, c := range doorControls(t) {
		t.Run(c.id, func(t *testing.T) {
			t.Parallel()
			r := c.run(t)
			if c.want == "" {
				if !r.Sound() {
					t.Fatalf("%s (%s): positive control rejected: %v", c.id, c.defect, r.Problems)
				}
				return
			}
			if !hasProblem(r.Problems, c.want) || !hasProblem(r.Problems, doorRefusal) {
				t.Fatalf("%s MISSED (%s): want a problem containing %q, got %v", c.id, c.defect, c.want, r.Problems)
			}
			// The signature is valid: the refusal is the guard's, not a
			// missing approval.
			if hasProblem(r.Problems, "needs an owner approval") {
				t.Fatalf("%s: the approval was not accepted, so the control proves nothing: %v", c.id, r.Problems)
			}
		})
	}
}

// TestInternalInvariantDoorGuard_SecretNotGuarded: a secret is routinely an
// operator setting with a write path (a rotated key), so the guard does not
// apply to it; it applies to internal_invariant only.
func TestInternalInvariantDoorGuard_SecretNotGuarded(t *testing.T) {
	t.Parallel()
	c := control{id: "DOOR-secret", defect: "kindConfig row claimed as a secret",
		code: map[string]func(string) string{"main.go": func(s string) string {
			return edit(t, s, fixtureRowTypes, strings.Replace(doorRowTypes, "%s", `Kind: kindConfig, Export: true`, 1))
		}},
		manifest: withCapability(t, "  - id: proxy.secret.nc_marker\n    class: secret\n    owner: security\n"+
			"    claims: [\"surface:proxy:nc_marker\"]\n    doc: \"docs/OPERATIONS.md\"\n    approval_expires: \"2027-03-01\"\n"),
	}
	r := c.run(t)
	if hasProblem(r.Problems, doorRefusal) {
		t.Fatalf("the door guard refused a secret: %v", r.Problems)
	}
	// Non-vacuity: the secret capability was evaluated (it lacks its redacted
	// test and its approval).
	if !hasProblem(r.Problems, "proxy.secret.nc_marker") {
		t.Fatalf("the secret capability was not evaluated: %v", r.Problems)
	}
}
