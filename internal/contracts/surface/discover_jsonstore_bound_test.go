package surface

import (
	"slices"
	"strings"
	"testing"
)

// A configSurfaces row names the struct it binds as the registry's package
// spells it. When that name is an alias, the bound struct is the type it
// stands for: moving a persisted schema into an internal owner and leaving an
// alias behind must neither unbind its fields nor bind anything else.

// jsonBoundOwner is the internal owner: a schema, and a generic one.
const jsonBoundOwner = `package owner

type Admin struct {
	Name string ` + "`json:\"name\"`" + `
}

type Settings struct {
	Theme string   ` + "`json:\"theme\"`" + `
	Admin Admin    ` + "`json:\"admin\"`" + `
	Hosts []string ` + "`json:\"hosts\"`" + `
}

type Box[T any] struct {
	Theme string ` + "`json:\"theme\"`" + `
	Admin T      ` + "`json:\"admin\"`" + `
	Hosts []string ` + "`json:\"hosts\"`" + `
}
`

// jsonBoundMain decodes settings.json into the type decoded, with the
// registry of jsonSurfacesMain (it binds Settings.Theme and Settings.Admin)
// and decl as the package's own meaning of the name Settings.
func jsonBoundMain(decl, decoded string) string {
	return `package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"example.com/fx/internal/owner"
)

var dataDir = "/data"

` + decl + `

func handler(w http.ResponseWriter, r *http.Request) {}

func main() {
	_ = rows()
	http.HandleFunc("/x", handler)
	data, err := os.ReadFile(filepath.Join(dataDir, "settings.json"))
	if err != nil {
		return
	}
	var s ` + decoded + `
	_ = json.Unmarshal(data, &s)
}
` + jsonSurfacesMain
}

func TestJSONStore_BoundStructReachedThroughAlias(t *testing.T) {
	governed := map[string]string{"theme": "surface:fx:theme", "admin.name": "surface:fx:admin_account", "hosts[]": ""}
	ungoverned := map[string]string{"theme": "", "admin.name": "", "hosts[]": ""}
	const ownStruct = "type Settings struct {\n\tTheme string\n\tAdmin string\n}\n\nvar _ Settings"
	for _, tc := range []struct {
		name, decl, decoded string
		want                map[string]string
	}{
		{"alias of an internal owner's struct", "type Settings = owner.Settings", "Settings", governed},
		{"the same struct decoded under its own name", "type Settings = owner.Settings\n\nvar _ Settings", "owner.Settings", governed},
		{"alias of an alias", "type inner = owner.Settings\n\ntype Settings = inner", "Settings", governed},
		// Negative controls: the row binds the name in the registry's package,
		// so an unrelated type that only shares the name stays unbound.
		{"same name in another package, no alias", ownStruct, "owner.Settings", ungoverned},
		// One alias to an instance must not bind every other instance.
		{"alias of a generic instance", "type Settings = owner.Box[owner.Admin]", "Settings", ungoverned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fxModule(t, map[string]string{"main.go": jsonBoundMain(tc.decl, tc.decoded), "internal/owner/owner.go": jsonBoundOwner})
			inv := deployDiscover(t, dir)
			requireNoIssues(t, inv)
			for key, gov := range tc.want {
				d, ok := declByID(inv, settingsStore+key)
				if !ok || d.Governor != gov {
					t.Errorf("%s: governor %q, want %q (found %v)", key, d.Governor, gov, ok)
				}
			}
			bound := tc.want["theme"] != ""
			if d, _ := declByID(inv, settingsStore+"admin.name"); d.Secret != bound {
				t.Errorf("admin.name secret = %v, want %v (its row is Sensitive)", d.Secret, bound)
			}
			// The report names a binding as the registry spells it.
			unread := slices.ContainsFunc(inv.JSONUnread, func(u string) bool { return strings.HasPrefix(u, "Settings.Theme (row theme)") })
			if unread == bound {
				t.Errorf("Settings.Theme reported unread = %v, want %v: %v", unread, !bound, inv.JSONUnread)
			}
		})
	}
}
