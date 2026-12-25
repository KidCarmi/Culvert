package compliance

import (
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tree tests are the fast level of the Legal Compliance Gate: they hold
// the registry under compliance/ to the checked-out tree. They read files
// only (no go tool, no network), so they run wherever the suite runs.

const repoRoot = "../.."

func loadTree(t *testing.T) *Registry {
	t.Helper()
	r, err := Load(os.DirFS(repoRoot + "/compliance"))
	if err != nil {
		t.Fatalf("load the registry: %v", err)
	}
	return r
}

func failOn(t *testing.T, what string, problems []string) {
	t.Helper()
	if len(problems) > 0 {
		t.Fatalf("%s: %d problem(s):\n  - %s\n\nSee compliance/README.md.", what, len(problems), strings.Join(problems, "\n  - "))
	}
}

func TestTree_RegistryIsSound(t *testing.T) {
	failOn(t, "compliance registry", Validate(loadTree(t), time.Now().UTC()))
}

func TestTree_DashboardCountsAreCurrent(t *testing.T) {
	page, err := os.ReadFile(repoRoot + "/compliance/DASHBOARD.md")
	if err != nil {
		t.Fatal(err)
	}
	failOn(t, "compliance dashboard", CheckDashboard(loadTree(t), string(page)))
}

func TestTree_ModulesAreDeclared(t *testing.T) {
	problems, err := CheckModules(loadTree(t), os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	failOn(t, "Go module declarations", problems)
}

// treeScan walks the repository once for all the tests that need the
// sightings: parsing every shipped Go file is the only slow step here.
var treeScan = sync.OnceValues(func() ([]Sighting, error) {
	r, err := Load(os.DirFS(repoRoot + "/compliance"))
	if err != nil {
		return nil, err
	}
	return ScanEgress(&r.Policy.Egress, os.DirFS(repoRoot))
})

func TestTree_EgressIsDeclared(t *testing.T) {
	r := loadTree(t)
	root := os.DirFS(repoRoot)
	sightings, err := treeScan()
	if err != nil {
		t.Fatal(err)
	}
	if len(sightings) == 0 {
		t.Fatal("the endpoint scan saw no host at all: it is not reading the tree")
	}
	failOn(t, "egress declarations", CheckEgress(r, sightings, root))
}

func TestTree_ComposeImagesAreDeclared(t *testing.T) {
	problems, err := CheckImages(loadTree(t), os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	failOn(t, "container image declarations", problems)
}

// The scan must actually see the endpoints this register exists for. If an
// exclusion or a regex change blinded it, the declarations would go stale
// silently; the stale-entry check alone cannot tell "removed from the code"
// from "no longer scanned" for a host declared with seen_in.
func TestTree_ScanSeesKnownEndpoints(t *testing.T) {
	sightings, err := treeScan()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, s := range sightings {
		seen[s.Host] = true
	}
	for _, h := range []string{"openphish.com", "urlhaus.abuse.ch", "checkip.amazonaws.com", "download.db-ip.com", "catalog.culvertlabs.com"} {
		if !seen[h] {
			t.Errorf("the endpoint scan no longer sees %s; if the code stopped naming it, drop it from this list and from egress.yaml", h)
		}
	}
}

func treeInventory(t *testing.T) *BundleInventory {
	t.Helper()
	inv, err := ReadBundleInventory(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// The admin UI the proxy embeds is held to the build's own inventory of it:
// the inventory describes exactly the committed bundle, and every npm package
// in it is declared, allowed and carries a license text that reads as its
// declaration.
func TestTree_FrontendBundleIsDeclared(t *testing.T) {
	problems, err := CheckBundle(loadTree(t), treeInventory(t), os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	failOn(t, "admin UI bundle declarations", problems)
}

// The inventory must actually see the bundle. If the build plugin went blind
// (a bundler upgrade that stops reporting modules), the declarations would
// all read as stale at once, which looks like a cleanup; these are the
// packages and the bundler-injected helpers the bundle is known to contain.
func TestTree_BundleInventorySeesKnownPackages(t *testing.T) {
	inv := treeInventory(t)
	seen := map[string]*BundlePackage{}
	for i := range inv.Packages {
		seen[inv.Packages[i].Name] = &inv.Packages[i]
	}
	for _, name := range []string{"react", "react-dom"} {
		if seen[name] == nil || seen[name].Bytes == 0 {
			t.Errorf("the bundle inventory no longer sees %s; if the UI stopped using it, drop it from this list", name)
		}
	}
	if v := seen["vite"]; v == nil || len(v.Virtual) == 0 {
		t.Error("the bundle inventory no longer attributes the build tool's injected helpers; they are code in the shipped chunk that no dependency list names")
	}
	if inv.AppModules == 0 || len(inv.Files) == 0 {
		t.Error("the bundle inventory records no first-party module or no file: it is not reading the build")
	}
}

func TestTree_EmbeddedFilesAreRecorded(t *testing.T) {
	problems, err := CheckAssets(loadTree(t), os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	failOn(t, "embedded file records", problems)
}

// The embed scan must see the directives this register exists for.
func TestTree_EmbedScanSeesKnownDirectives(t *testing.T) {
	r := loadTree(t)
	embeds, err := ScanEmbeds(&r.Policy, os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	shipped := shippedFiles(r, embeds)
	for _, f := range []string{"static/index.html", "static/chart.umd.js", BundleDistDir + "/index.html", "trusted_root.json"} {
		if _, ok := shipped[f]; !ok {
			t.Errorf("the embed scan no longer sees %s; if the product stopped embedding it, drop it from this list and from %s", f, AssetsFile)
		}
	}
}
