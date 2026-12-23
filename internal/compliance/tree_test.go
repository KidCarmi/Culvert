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

// Every strict profile is refused today, and the refusal names the suppliers
// whose rights are not established. The test pins the property that matters:
// a baseline record never reads as release eligibility. When a supplier is
// resolved, its record changes and this list shrinks with it.
func TestTree_UnresolvedSuppliersBlockStrictProfiles(t *testing.T) {
	r := loadTree(t)
	for _, prof := range r.Policy.Profiles {
		blockers, err := ReleaseBlockers(r, prof.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !prof.Strict {
			if len(blockers) != 0 {
				t.Errorf("profile %s is not strict and must not be blocked: %v", prof.ID, blockers)
			}
			continue
		}
		blocked := map[string]bool{}
		for _, b := range blockers {
			blocked[b.Supplier] = true
		}
		for i := range r.Suppliers.Suppliers {
			s := &r.Suppliers.Suppliers[i]
			reaches := false
			for _, c := range s.Channels {
				for _, pc := range prof.Channels {
					reaches = reaches || c == pc
				}
			}
			unresolved := !establishedRights[s.CommercialUse] || (s.conditional() && !s.ConditionsMet)
			if reaches && s.DefaultEnabled && unresolved && !blocked[s.ID] {
				t.Errorf("profile %s: %s is default-on with an unresolved right and does not block the release", prof.ID, s.ID)
			}
		}
	}
}
