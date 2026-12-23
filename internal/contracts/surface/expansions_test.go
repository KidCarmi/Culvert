package surface

import (
	"strings"
	"testing"
)

// Inventory expansions (expansions.go). Every rule has a failing case and a
// control that differs from it only in the rule's subject.

const (
	tzID         = "deploy:fx:env:TZ"
	tzReason     = "TZ=UTC is a pinned deployment constant; the owner classifies it"
	liveExpiry   = "2027-03-01" // inside the horizon from testToday (2026-11-30)
	unclassTZ    = `unclassified deploy "fx:env:TZ"`
	expansionMsg = ExpansionsPath + ": " + tzID
)

// expansionFixture is the deployment fixture with TZ set in the Compose file:
// discovery finds deploy:fx:env:TZ, which no capability claims.
func expansionFixture(t *testing.T) (string, *Inventory) {
	t.Helper()
	compose := strings.Replace(deployCompose, "- FX_SECRET=${FX_SECRET:-}", "- FX_SECRET=${FX_SECRET:-}\n      - TZ=UTC", 1)
	dir := deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": compose})
	inv := deployDiscover(t, dir)
	if _, ok := declByID(inv, tzID); !ok {
		t.Fatalf("fixture: %s not discovered", tzID)
	}
	return dir, inv
}

func expansionEntry(id, owner, reason, expires string) string {
	return "  - id: \"" + id + "\"\n    owner: \"" + owner + "\"\n    reason: \"" + reason + "\"\n    expires: \"" + expires + "\"\n"
}

func expansionsDoc(entries ...string) []byte {
	if len(entries) == 0 {
		return []byte("version: 1\nexpansions: []\n")
	}
	return []byte("version: 1\nexpansions:\n" + strings.Join(entries, ""))
}

var tzEntry = expansionEntry(tzID, "platform", tzReason, liveExpiry)

func evalExpansions(t *testing.T, dir string, inv *Inventory, manifest string, x *ExpansionsInput) *Report {
	t.Helper()
	return Evaluate(RunInput{Repo: dir, Head: []byte(manifest), Today: testToday, Expansions: x}, inv)
}

// The mechanism: a listed deployment declaration is not unclassified, and the
// report shows it as an inventory expansion, apart from debt and baseline.
// Negative control: without the file the same declaration is unclassified.
func TestExpansions_ListedDeployDeclarationIsAnExpansionNotDebt(t *testing.T) {
	dir, inv := expansionFixture(t)
	without := evalExpansions(t, dir, inv, deployManifest, nil)
	if !hasProblem(without.Problems, unclassTZ) {
		t.Fatalf("negative control: TZ without an expansion must be unclassified, got %v", without.Problems)
	}
	with := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: expansionsDoc(tzEntry)})
	if len(with.Problems) != 0 {
		t.Fatalf("want sound with TZ listed as an expansion, got %v", with.Problems)
	}
	if len(with.Expansions) != 1 || !strings.HasPrefix(with.Expansions[0], tzID+" (owner platform, expires "+liveExpiry+"): ") {
		t.Fatalf("report expansions = %q", with.Expansions)
	}
	// Rule 5: never counted as debt or as an unclassified baseline claim.
	if with.Debt != without.Debt || with.BaselineClaims != without.BaselineClaims {
		t.Fatalf("an expansion changed the debt (%d -> %d) or baseline (%d -> %d) totals",
			without.Debt, with.Debt, without.BaselineClaims, with.BaselineClaims)
	}
	var out strings.Builder
	if err := with.Write(&out, true); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"inventory expansions (not debt): 1\n", "inventory expansion (not debt): " + tzID + " (owner platform",
		"debt entries: 0; unclassified baseline claims: 5\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, out.String())
		}
	}
	// No file, no line: the summary of every existing tree is unchanged.
	out.Reset()
	if err := without.Write(&out, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "inventory expansion") {
		t.Fatalf("a report without expansions mentions them:\n%s", out.String())
	}
}

// Rule 2a: only the kinds in expansionKinds. An env declaration listed as an
// expansion stays unclassified and is reported; the deploy entry beside it
// (the control) is valid.
func TestExpansions_OnlyExpansionKinds(t *testing.T) {
	dir, inv := expansionFixture(t)
	manifest := strings.Replace(deployManifest, "      - \"env:fx:FX_SECRET\"\n", "", 1)
	x := &ExpansionsInput{Head: expansionsDoc(tzEntry, expansionEntry("env:fx:FX_SECRET", "platform", "r", liveExpiry))}
	r := evalExpansions(t, dir, inv, manifest, x)
	if !hasProblem(r.Problems, ExpansionsPath+": env:fx:FX_SECRET: kind \"env\" cannot be an inventory expansion (only deploy, installer, json_store, legacy-gui)") {
		t.Fatalf("an env expansion was accepted: %v", r.Problems)
	}
	if !hasProblem(r.Problems, `unclassified env "fx:FX_SECRET"`) {
		t.Fatalf("an invalid expansion hid an unclassified declaration: %v", r.Problems)
	}
	if hasProblem(r.Problems, tzID) || hasProblem(r.Problems, unclassTZ) {
		t.Fatalf("control: the deploy entry must stay valid: %v", r.Problems)
	}
}

// Rule 2b: an entry for a declaration discovery does not find is a stale
// claim. Control: the discovered TZ entry beside it is valid.
func TestExpansions_UndiscoveredIDIsStale(t *testing.T) {
	dir, inv := expansionFixture(t)
	x := &ExpansionsInput{Head: expansionsDoc(tzEntry, expansionEntry("deploy:fx:env:GONE", "platform", "r", liveExpiry))}
	r := evalExpansions(t, dir, inv, deployManifest, x)
	if !hasProblem(r.Problems, ExpansionsPath+": deploy:fx:env:GONE: discovery no longer finds this declaration (stale claim)") {
		t.Fatalf("a stale expansion was accepted: %v", r.Problems)
	}
	if len(r.Problems) != 1 {
		t.Fatalf("control: only the stale entry may be reported: %v", r.Problems)
	}
}

// Rule 3: owner from the reference manifest, a reason, and an expiry inside
// the horizon against the trusted clock. Each case breaks one field of the
// valid entry; the valid entry is the control.
func TestExpansions_OwnerReasonAndExpiry(t *testing.T) {
	dir, inv := expansionFixture(t)
	cases := []struct {
		name, owner, reason, expires, want string
	}{
		{"valid (control)", "platform", tzReason, liveExpiry, ""},
		{"last day of the horizon (control)", "platform", tzReason, "2027-05-29", ""},
		{"unknown owner", "nobody", tzReason, liveExpiry, "an inventory expansion needs a reason and an accountable owner from the base manifest"},
		{"empty reason", "platform", "  ", liveExpiry, "an inventory expansion needs a reason and an accountable owner from the base manifest"},
		{"expires today", "platform", tzReason, testToday, "inventory expansion expired on " + testToday},
		{"expired", "platform", tzReason, "2026-06-01", "inventory expansion expired on 2026-06-01"},
		{"beyond the horizon", "platform", tzReason, "2027-05-30", "inventory expansion expiry beyond the 180-day horizon"},
		{"not a date", "platform", tzReason, "soon", "inventory expansion expiry \"soon\" is not a date"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := &ExpansionsInput{Head: expansionsDoc(expansionEntry(tzID, tc.owner, tc.reason, tc.expires))}
			r := evalExpansions(t, dir, inv, deployManifest, x)
			if tc.want == "" {
				if len(r.Problems) != 0 || len(r.Expansions) != 1 {
					t.Fatalf("want a valid expansion, got problems %v expansions %v", r.Problems, r.Expansions)
				}
				return
			}
			if !hasProblem(r.Problems, expansionMsg+": "+tc.want) {
				t.Fatalf("want %q, got %v", tc.want, r.Problems)
			}
			// An invalid entry expands nothing.
			if !hasProblem(r.Problems, unclassTZ) || len(r.Expansions) != 0 {
				t.Fatalf("an invalid entry still expanded TZ: problems %v expansions %v", r.Problems, r.Expansions)
			}
		})
	}
	// The owner comes from the BASE manifest when there is one.
	base := strings.Replace(deployManifest, `owners: ["platform"]`, `owners: ["security"]`, 1)
	r := Evaluate(RunInput{Repo: dir, Head: []byte(deployManifest), Base: []byte(base), Today: testToday,
		Expansions: &ExpansionsInput{Head: expansionsDoc(tzEntry)}}, inv)
	if !hasProblem(r.Problems, expansionMsg+": an inventory expansion needs a reason and an accountable owner from the base manifest") {
		t.Fatalf("an owner only the head manifest lists was accepted: %v", r.Problems)
	}
}

// Rule 4: shrink-only against the base. With no base file entries may be
// introduced (under the governance signature); once the base has the file an
// added or changed entry is a problem; removal and an unchanged entry are not.
func TestExpansions_ShrinkOnlyAgainstTheBase(t *testing.T) {
	dir, inv := expansionFixture(t)
	other := expansionEntry("deploy:fx:env:GONE", "platform", "r", liveExpiry)
	cases := []struct {
		name string
		x    ExpansionsInput
		want string
	}{
		{"no base file: introduced (control)", ExpansionsInput{Head: expansionsDoc(tzEntry)}, ""},
		{"unchanged (control)", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: expansionsDoc(tzEntry), BasePresent: true}, ""},
		{"one removed (control)", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: expansionsDoc(tzEntry, other), BasePresent: true}, ""},
		{"added to an empty base file", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: expansionsDoc(), BasePresent: true},
			"added to an inventory-expansion file the base already has"},
		{"added to a zero-byte base file", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: nil, BasePresent: true},
			"added to an inventory-expansion file the base already has"},
		{"added beside an existing entry", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: expansionsDoc(other), BasePresent: true},
			"added to an inventory-expansion file the base already has"},
		{"base does not parse", ExpansionsInput{Head: expansionsDoc(tzEntry), Base: []byte("version: [\n"), BasePresent: true},
			"added to an inventory-expansion file the base already has"},
		{"expiry extended", ExpansionsInput{Head: expansionsDoc(tzEntry),
			Base: expansionsDoc(expansionEntry(tzID, "platform", tzReason, "2027-01-01")), BasePresent: true},
			"changed from the base entry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := evalExpansions(t, dir, inv, deployManifest, &tc.x)
			if tc.want == "" {
				if len(r.Problems) != 0 {
					t.Fatalf("want sound, got %v", r.Problems)
				}
				return
			}
			if !hasProblem(r.Problems, expansionMsg+": "+tc.want) || !hasProblem(r.Problems, unclassTZ) {
				t.Fatalf("want %q and TZ unclassified, got %v", tc.want, r.Problems)
			}
		})
	}
	// An owner approval does not lift it: the rule ignores approvals.
	r := Evaluate(RunInput{Repo: dir, Head: []byte(deployManifest), Today: testToday, Approved: []string{"0123456789abcdef0123456789abcdef"},
		Expansions: &ExpansionsInput{Head: expansionsDoc(tzEntry), Base: expansionsDoc(), BasePresent: true}}, inv)
	if !hasProblem(r.Problems, "added to an inventory-expansion file the base already has") {
		t.Fatalf("an addition passed with an approval present: %v", r.Problems)
	}
}

// Rule 6: a declaration a capability (or an exemption) claims cannot also be
// an expansion. Control: the same manifest without the expansion is sound.
func TestExpansions_ClaimedDeclarationIsDoubleAccounting(t *testing.T) {
	dir, inv := expansionFixture(t)
	claimed := strings.Replace(deployManifest, "      - \"env:fx:FX_SECRET\"\n", "      - \"env:fx:FX_SECRET\"\n      - \""+tzID+"\"\n", 1)
	if r := evalExpansions(t, dir, inv, claimed, nil); len(r.Problems) != 0 {
		t.Fatalf("control: the claimed manifest alone must be sound, got %v", r.Problems)
	}
	r := evalExpansions(t, dir, inv, claimed, &ExpansionsInput{Head: expansionsDoc(tzEntry)})
	if !hasProblem(r.Problems, expansionMsg+": also claimed by baseline.fx: a declaration is classified or an inventory expansion, never both") {
		t.Fatalf("double accounting accepted: %v", r.Problems)
	}
	if len(r.Expansions) != 0 {
		t.Fatalf("a double-counted entry is listed as an expansion: %v", r.Expansions)
	}
}

// The file parses strictly; a malformed file expands nothing.
func TestExpansions_StrictParse(t *testing.T) {
	dir, inv := expansionFixture(t)
	cases := map[string]struct{ file, want string }{
		"unknown field":      {"version: 1\nexpansions:\n" + tzEntry + "    approved: true\n", "does not parse strictly"},
		"misspelled section": {"version: 1\nexpansion:\n" + tzEntry, "does not parse strictly"},
		"duplicate key":      {"version: 1\nversion: 1\nexpansions:\n" + tzEntry, "does not parse strictly"},
		"second document":    {string(expansionsDoc(tzEntry)) + "---\nversion: 1\n", "more than one YAML document"},
		"wrong version":      {"version: 2\nexpansions:\n" + tzEntry, "version 2 is not supported (want 1)"},
		"empty file":         {"", "does not parse strictly"},
		"duplicate entry":    {string(expansionsDoc(tzEntry, tzEntry)), tzID + ": duplicate inventory expansion"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: []byte(tc.file)})
			if !hasProblem(r.Problems, ExpansionsPath) || !hasProblem(r.Problems, tc.want) {
				t.Fatalf("want %q, got %v", tc.want, r.Problems)
			}
			if !hasProblem(r.Problems, unclassTZ) || len(r.Expansions) != 0 {
				t.Fatalf("a malformed file expanded TZ: problems %v expansions %v", r.Problems, r.Expansions)
			}
		})
	}
}

// Rule 1 at the package level: the file is on the governance surface, so a
// change to it is a governance entry. Control: a neighbouring contracts file
// is not.
func TestExpansions_FileIsGoverned(t *testing.T) {
	view := &mapBase{commit: "c0ffee", files: map[string]string{SignersPath: "k ssh-ed25519 AAAA\n"}}
	tree := copyTree(t, fixtureDir)
	writeFile(t, tree+"/"+ExpansionsPath, string(expansionsDoc(tzEntry)))
	writeFile(t, tree+"/contracts/notes.txt", "not governed\n")
	gs, _ := deriveSurface(tree, &GovernanceInput{Base: view})
	if !gs.covers(ExpansionsPath) {
		t.Fatalf("%s is not on the governance surface", ExpansionsPath)
	}
	if gs.covers("contracts/notes.txt") {
		t.Fatal("control: an unrelated contracts file must not be governed")
	}
	g := &GovernanceInput{Base: view, Changed: []string{ExpansionsPath, "contracts/notes.txt"}}
	entries, refused := governanceEntries(tree, g, gs)
	if len(refused) != 0 || len(entries) != 1 || entries[0].Path != ExpansionsPath || entries[0].Before != "absent" {
		t.Fatalf("governance entries: %+v refused %v", entries, refused)
	}
}

// Rule 4, permanence (#2331 review MED-3): deleting the file in one signed
// pull request and re-creating it with a new entry in the next would make it
// a bucket for new settings. Once the base has it, deleting it is a problem;
// shrinking it to an empty list is not.
func TestExpansions_FileIsPermanentOnceMerged(t *testing.T) {
	dir, inv := expansionFixture(t)
	gone := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Base: expansionsDoc(tzEntry), BasePresent: true})
	if !hasProblem(gone.Problems, ExpansionsPath+": deleted, but the base has it") {
		t.Fatalf("deleting a merged expansion file passed: %v", gone.Problems)
	}
	// Control: the same shrink, to an empty list, is allowed (TZ is then
	// unclassified, which is the point of shrinking).
	empty := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: expansionsDoc(), Base: expansionsDoc(tzEntry), BasePresent: true})
	if hasProblem(empty.Problems, ExpansionsPath) || !hasProblem(empty.Problems, unclassTZ) {
		t.Fatalf("shrinking to an empty list: %v", empty.Problems)
	}
	// Control: a tree that never had the file has nothing to delete.
	if r := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{}); hasProblem(r.Problems, ExpansionsPath) {
		t.Fatalf("no file at either revision is reported: %v", r.Problems)
	}
}

// Rule 4, introduction: a file the base lacks may only be introduced by the
// pull request that adds the kind's channel. Once the base has the channel,
// a re-created file is refused even when signed.
func TestExpansions_IntroducedOnlyWithItsChannel(t *testing.T) {
	dir, inv := expansionFixture(t)
	later := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: expansionsDoc(tzEntry),
		BaseChannels: map[string]bool{KindDeploy: true}})
	if !hasProblem(later.Problems, expansionMsg+": the base already discovers deploy declarations (it has "+expansionChannels[KindDeploy]+")") ||
		!hasProblem(later.Problems, unclassTZ) || len(later.Expansions) != 0 {
		t.Fatalf("a file introduced after its channel was accepted: problems %v expansions %v", later.Problems, later.Expansions)
	}
	// Control: the pull request that adds the channel introduces it.
	first := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: expansionsDoc(tzEntry),
		BaseChannels: map[string]bool{KindDeploy: false}})
	if len(first.Problems) != 0 || len(first.Expansions) != 1 {
		t.Fatalf("the channel's own pull request cannot introduce the file: %v", first.Problems)
	}
}

// An env_file declaration names a file the checker cannot see into, so it is
// never an expansion. Control: the env entry beside it is valid.
func TestExpansions_EnvFileDeclarationIsRefused(t *testing.T) {
	compose := strings.Replace(deployCompose, "- FX_SECRET=${FX_SECRET:-}", "- FX_SECRET=${FX_SECRET:-}\n      - TZ=UTC", 1)
	compose = strings.Replace(compose, "    volumes:\n      - data:/data\n", "    env_file: /etc/fx/env\n    volumes:\n      - data:/data\n", 1)
	dir := deployFixture(t, map[string]string{"Dockerfile": deployDockerfile, "docker-compose.yml": compose})
	inv := deployDiscover(t, dir)
	const id = "deploy:fx:env_file:/etc/fx/env"
	if _, ok := declByID(inv, id); !ok {
		t.Fatalf("fixture: %s not discovered: %v", id, inv.Decls)
	}
	r := evalExpansions(t, dir, inv, deployManifest, &ExpansionsInput{Head: expansionsDoc(tzEntry, expansionEntry(id, "platform", "r", liveExpiry))})
	if !hasProblem(r.Problems, ExpansionsPath+": "+id+": an env_file declaration names a file whose contents the checker cannot see") {
		t.Fatalf("an env_file expansion was accepted: %v", r.Problems)
	}
	if hasProblem(r.Problems, unclassTZ) {
		t.Fatalf("control: the TZ entry must stay valid: %v", r.Problems)
	}
}
