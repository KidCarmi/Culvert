package surface

import (
	"context"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// Security hardening of the standing-policy parser (design §16.2; W-PR2b).
// The command-level reproductions are TestPolicySec_* in cmd/contractcheck.

// Gap 2, malformed duplicates. A duplicated id disables every policy that
// carries it. A twin that fails strict decoding (an unknown field, a wrong
// type, a duplicate key, a second document) must still take part: otherwise a
// broken copy of a policy silently leaves the original authorizing, a grant
// the duplicate rule exists to refuse.
func TestStandingPolicySec_MalformedTwinStillDisablesItsID(t *testing.T) {
	twins := map[string]string{
		"unknown top-level field":  unitPolicy + "exemptions: [EX-1]\n",
		"unknown authorizes field": strings.Replace(unitPolicy, "  class: secret\n", "  class: secret\n  debt: true\n", 1),
		"wrong type":               strings.Replace(unitPolicy, "requires: [doc, tests.redacted]", "requires: {doc: 1}", 1),
		"wrong type date":          strings.Replace(unitPolicy, "issued: 2026-11-01", "issued: [2026-11-01]", 1),
		"duplicate key":            strings.Replace(unitPolicy, "id: SP-001\n", "id: SP-001\nid: SP-001\n", 1),
		"id in a second document":  strings.Replace(unitPolicy, "id: SP-001", "id: SP-OTHER", 1) + "---\nid: SP-001\n",
		"tagged id":                strings.Replace(unitPolicy, "id: SP-001", "id: !!str SP-001", 1) + "bogus: 1\n",
		"quoted id":                strings.Replace(unitPolicy, "id: SP-001", "id: \"SP-001\"", 1) + "bogus: 1\n",
	}
	for name, twin := range twins {
		t.Run(name, func(t *testing.T) {
			valid, unusable := LoadPolicies(ownerSigned(&PolicyInput{Files: []PolicyFile{
				{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)},
				{Path: "contracts/standing-policies/b.yaml", Mode: "100644", Data: []byte(twin)},
			}, BaseDate: "2026-12-01"}), "2026-12-01", []string{"proxy", "maint"})
			if len(valid) != 0 {
				t.Fatalf("a policy whose id a malformed twin also asserts still authorizes: %+v\n%v", valid[0], unusable)
			}
			var dupNamed bool
			for _, u := range unusable {
				if strings.Contains(u.Message, "a.yaml") && strings.Contains(u.Message, "duplicate id") {
					dupNamed = true
				}
			}
			if !dupNamed {
				t.Fatalf("the usable twin is not reported as a duplicate: %v", unusable)
			}
		})
	}
}

// The decision for a file whose asserted id cannot be read (not YAML at all,
// a non-scalar id, a merge key): no id is provably unique, so EVERY policy
// authorizes nothing (fail closed on authority; NOTEs only, so no unrelated
// pull request is blocked). A malformed file that asserts another id, or no
// id, disables nothing else.
func TestStandingPolicySec_UnreadableIDDisablesEveryPolicy(t *testing.T) {
	other := strings.Replace(unitPolicy, "id: SP-001", "id: SP-777", 1)
	load := func(twin string) ([]*StandingPolicy, []UnusablePolicy) {
		return LoadPolicies(ownerSigned(&PolicyInput{Files: []PolicyFile{
			{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)},
			{Path: "contracts/standing-policies/b.yaml", Mode: "100644", Data: []byte(twin)},
		}, BaseDate: "2026-12-01"}), "2026-12-01", []string{"proxy", "maint"})
	}
	for name, twin := range map[string]string{
		"not YAML":           "id: SP-001\nauthorizes: [1, 2\n",
		"alias id":           "x: &a SP-001\nid: *a\n",
		"collection id":      "id: [SP-001]\n",
		"merge key":          "<<: {id: SP-001}\nbogus: 1\n",
		"complex key":        "? [id]\n: SP-001\n",
		"not YAML, other id": strings.Replace(other, "requires: [doc, tests.redacted]", "requires: [doc", 1),
	} {
		t.Run("negative/"+name, func(t *testing.T) {
			valid, unusable := load(twin)
			if len(valid) != 0 {
				t.Fatalf("a policy authorizes although another file's id cannot be read: %v", unusable)
			}
			var named bool
			for _, u := range unusable {
				named = named || (strings.Contains(u.Message, "a.yaml") && strings.Contains(u.Message, "b.yaml cannot be read"))
			}
			if !named {
				t.Fatalf("the reason is not reported: %v", unusable)
			}
		})
	}
	for name, twin := range map[string]string{
		"malformed, another id": other + "bogus: 1\n",
		"no id at all":          strings.Replace(unitPolicy, "id: SP-001\n", "", 1),
		"not a mapping":         "- id: SP-001\n",
	} {
		t.Run("positive/"+name, func(t *testing.T) {
			if valid, unusable := load(twin); len(valid) != 1 || valid[0].ID != "SP-001" {
				t.Fatalf("a file that asserts no SP-001 disabled it: %v", unusable)
			}
		})
	}
}

// Gap 3, regex scope: claim_template's scope is decided from its text alone.
// Every broad shape is refused; narrow ones are accepted.
func TestStandingPolicySec_ClaimTemplateScopeIsBounded(t *testing.T) {
	comps := []string{"proxy", "maint"}
	refused := map[string]string{
		"env:proxy:*":                   "too broad",
		"env:proxy:CULVERT_*":           "too broad", // a product-wide prefix, no trailing word
		"env:proxy:*_TOKEN":             "too broad", // a family word alone: every token of every subsystem
		"env:proxy:GAT*_TOKEN":          "too broad", // 3 characters before the *
		"env:proxy:GATE_*_ID":           "too broad", // 3 characters after the *
		"env:proxy:GATE_*_*_TOKEN":      "more than one *",
		"env:proxy:GATE_.*_TOKEN":       "alphabet",
		"env:proxy:GATE_[A-Z]+_TOKEN":   "alphabet",
		"env:proxy:gate_*_token":        "alphabet", // env names are upper case
		"(?i)env:proxy:GATE_*_TOKEN":    "kind",
		"route:proxy:GET /api/*_secret": "kind",
		"module:proxy:example.com/*_m":  "kind",
		"surface:proxy:*_password":      "kind",
		"env:other:GATE_*_TOKEN":        "base product",
		"env:proxy:":                    "names no declaration",
		"env:proxy":                     "not <kind>:<component>:<name>",
		"":                              "required",
	}
	for tmpl, why := range refused {
		_, problem := parseClaimTemplate(tmpl, comps)
		if !strings.Contains(problem, why) {
			t.Errorf("template %q: problem %q does not say %q", tmpl, problem, why)
		}
	}
	for _, tmpl := range []string{
		"env:proxy:GATE_DB_TOKEN", "env:proxy:GATE_*_TOKEN", "env:maint:CULVERT_*_PASSPHRASE",
		"file:proxy:toml:*_password", "flag:proxy:main:-*_secret_file",
	} {
		if _, problem := parseClaimTemplate(tmpl, comps); problem != "" {
			t.Errorf("narrow template %q refused: %s", tmpl, problem)
		}
	}
}

// matches is checked against an independent oracle: the anchored regular
// expression the template's documented set denotes, over generated claims
// that mix every alphabet's edge characters.
func TestStandingPolicySec_ClaimTemplateMatchesItsDocumentedSet(t *testing.T) {
	comps := []string{"proxy", "maint"}
	oracle := func(tm *claimTemplate) *regexp.Regexp {
		head := regexp.QuoteMeta(tm.kind + ":" + tm.component + ":")
		if !tm.wild {
			return regexp.MustCompile("^" + head + regexp.QuoteMeta(tm.prefix) + "$")
		}
		return regexp.MustCompile("^" + head + regexp.QuoteMeta(tm.prefix) + templateKinds[tm.kind].class + "+" + regexp.QuoteMeta(tm.suffix) + "$")
	}
	pieces := []string{"GATE_", "_TOKEN", "DB", "db", "X", "_", ":", ".", "-", "@", "/", "*", "toml:", "main:-", "_password", "\n", "é", ""}
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- deterministic test input
	for _, text := range []string{"env:proxy:GATE_*_TOKEN", "env:proxy:GATE_DB_TOKEN", "file:proxy:toml:*_password", "flag:maint:main:-*_password"} {
		tm, problem := parseClaimTemplate(text, comps)
		if problem != "" {
			t.Fatalf("%q: %s", text, problem)
		}
		re := oracle(tm)
		var hits int
		for i := 0; i < 20000; i++ {
			var b strings.Builder
			b.WriteString([]string{"env:proxy:", "env:maint:", "file:proxy:", "flag:maint:", "env:proxy:GATE_", "file:proxy:toml:", "flag:maint:main:-"}[rng.IntN(7)])
			for n := rng.IntN(5); n > 0; n-- {
				b.WriteString(pieces[rng.IntN(len(pieces))])
			}
			claim := b.String()
			got, want := tm.matches(claim), re.MatchString(claim)
			if got != want {
				t.Fatalf("template %q on %q: matches = %v, documented set says %v", text, claim, got, want)
			}
			if got {
				hits++
			}
		}
		if hits == 0 {
			t.Errorf("template %q: no generated claim is in its set, so the comparison proves little", text)
		}
	}
}

// Gap 4, report-only laundering: a base policy authorizes only with a
// verified owner signature over its own content digest, checked at use.
func TestStandingPolicySec_AuthorityNeedsAVerifiedSignature(t *testing.T) {
	file := PolicyFile{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(unitPolicy)}
	sig := PolicyFile{Path: "contracts/standing-policies/" + StandingPolicyDigest(file.Data) + ".sig", Mode: "100644", Data: []byte("-----BEGIN SSH SIGNATURE-----\n")}
	load := func(signed map[string]bool, files ...PolicyFile) ([]*StandingPolicy, []UnusablePolicy) {
		return LoadPolicies(&PolicyInput{Files: files, BaseDate: "2026-12-01", Signed: signed}, "2026-12-01", []string{"proxy"})
	}
	cases := map[string]struct {
		signed map[string]bool
		why    string
	}{
		"no signatures supplied":     {nil, "no verified standing-policy signatures were supplied"},
		"none verified":              {map[string]bool{}, "no owner signature over its digest " + StandingPolicyDigest(file.Data)},
		"another policy's signature": {map[string]bool{StandingPolicyDigest([]byte(unitPolicy + "\n")): true}, "no owner signature"},
	}
	for name, c := range cases {
		t.Run("negative/"+name, func(t *testing.T) {
			valid, unusable := load(c.signed, file, sig)
			if len(valid) != 0 || len(unusable) != 1 || !strings.Contains(unusable[0].Message, c.why) {
				t.Fatalf("valid %d, unusable %v; want one NOTE saying %q", len(valid), unusable, c.why)
			}
			if unusable[0].grant == nil {
				t.Fatal("an unsigned policy's grant is not kept, so a classification it would cover cannot name it")
			}
		})
	}
	t.Run("positive/verified signature; the .sig file is not a policy", func(t *testing.T) {
		valid, unusable := load(map[string]bool{StandingPolicyDigest(file.Data): true}, file, sig)
		if len(valid) != 1 || len(unusable) != 0 {
			t.Fatalf("valid %d, unusable %v", len(valid), unusable)
		}
	})
	t.Run("any byte change voids the signature", func(t *testing.T) {
		edited := file
		edited.Data = []byte(strings.Replace(unitPolicy, "expires: 2027-11-01", "expires: 2027-10-31", 1))
		if valid, _ := load(map[string]bool{StandingPolicyDigest(file.Data): true}, edited); len(valid) != 0 {
			t.Fatal("a signature over the original bytes authorized an edited policy")
		}
	})
	t.Run("domain separated from approval digests", func(t *testing.T) {
		d := StandingPolicyDigest(file.Data)
		if d == digestOf(struct{ Kind, Content string }{"capability", string(file.Data)}) || !digestRe32.MatchString(d) {
			t.Fatalf("policy digest %q is not a domain-separated 32-hex digest", d)
		}
	})
}

var digestRe32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// The signature layer for policies: verify-approvals.sh in the
// standing-policy namespace accepts only a BASE-listed key's signature made
// in that namespace over the digest the file is named after; an approval
// signature (the other namespace) never stands in for it, nor the reverse.
func TestStandingPolicySec_SignatureNamespaceIsSeparate(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed: the signature layer cannot be exercised here")
	}
	keys := t.TempDir()
	sshKeygen(t, "", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", filepath.Join(keys, "owner"))
	sshKeygen(t, "", "-q", "-t", "ed25519", "-N", "", "-C", "attacker", "-f", filepath.Join(keys, "attacker"))
	pub, err := os.ReadFile(filepath.Join(keys, "owner.pub"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(pub))
	signers := filepath.Join(keys, "allowed_signers")
	writeFile(t, signers, "owner@culvert namespaces=\""+ApprovalNamespace+","+StandingPolicyNamespace+"\" "+f[0]+" "+f[1]+"\n")
	good := StandingPolicyDigest([]byte(unitPolicy))
	asApproval := StandingPolicyDigest([]byte(unitPolicy + "# 2\n"))
	byAttacker := StandingPolicyDigest([]byte(unitPolicy + "# 3\n"))
	dir := t.TempDir()
	sign := func(key, ns, digest string) {
		msg := filepath.Join(dir, digest)
		writeFile(t, msg, digest)
		sshKeygen(t, "", "-q", "-Y", "sign", "-f", filepath.Join(keys, key), "-n", ns, msg)
		if err := os.Remove(msg); err != nil {
			t.Fatal(err)
		}
	}
	sign("owner", StandingPolicyNamespace, good)
	sign("owner", ApprovalNamespace, asApproval)
	sign("attacker", StandingPolicyNamespace, byAttacker)
	verified := func(ns ...string) []string {
		out, err := exec.CommandContext(context.Background(), "sh", append([]string{"verify-approvals.sh", signers, dir}, ns...)...).Output() // #nosec G204 -- fixed script, test-written arguments
		if err != nil {
			t.Fatalf("verify-approvals.sh %v: %v", ns, err)
		}
		return strings.Fields(string(out))
	}
	if got := verified(StandingPolicyNamespace); len(got) != 1 || got[0] != good {
		t.Fatalf("policy namespace verified %v, want only %s", got, good)
	}
	if got := verified(); len(got) != 1 || got[0] != asApproval {
		t.Fatalf("approval namespace verified %v, want only %s", got, asApproval)
	}
	if err := exec.CommandContext(context.Background(), "sh", "verify-approvals.sh", signers, dir, "culvert-anything").Run(); err == nil { // #nosec G204 -- as above
		t.Fatal("an unknown namespace was accepted")
	}
}

// Gap 5, rule B: a policy-authorized classification may skip its own
// approval_expires ONLY when the authorizing policy provides an effective,
// enforceable expiration boundary: its expiry validated against the live
// clock of THIS check, and a span of at most 12 months. Check trusts the
// policies it is handed, so the skip must be decided at use, not assumed
// from how the policy was loaded.
func TestStandingPolicySec_ApprovalExpiresSkipNeedsALiveEnforceableExpiry(t *testing.T) {
	const loadClock = "2026-12-01"
	policy := strings.Replace(unitPolicy, "  requires: [doc, tests.redacted]\n", "", 1)
	valid, unusable := LoadPolicies(ownerSigned(&PolicyInput{Files: []PolicyFile{
		{Path: "contracts/standing-policies/a.yaml", Mode: "100644", Data: []byte(policy)},
	}, BaseDate: loadClock}), loadClock, []string{"proxy"})
	if len(valid) != 1 {
		t.Fatalf("control: %v", unusable)
	}
	loaded := valid[0]
	products := []Product{{Component: "proxy", ModuleDir: ".", Main: "example.com/p"}}
	base := &Manifest{Version: 1, Owners: []string{"security"}, Products: products}
	head := &Manifest{Version: 1, Owners: []string{"security"}, Products: products, Capabilities: []Capability{{
		ID: "proxy.db.token", Class: ClassSecret, Owner: "security", Claims: []string{"env:proxy:CULVERT_DB_TOKEN"},
	}}}
	decls := []Decl{{Kind: KindEnv, Component: "proxy", Key: "CULVERT_DB_TOKEN"}}
	check := func(p *StandingPolicy, today string) []string {
		var uses []string
		ps := Check(CheckInput{Head: head, Base: base, Decls: decls, Tree: fstest.MapFS{}, Today: today,
			Policies: []*StandingPolicy{p}, PolicyUses: &uses})
		if len(uses) != 1 {
			t.Fatalf("control: the policy does not cover the classification (uses %v, problems %v)", uses, ps)
		}
		return ps
	}
	const needs = "proxy.db.token: entering low-requirement class secret: approval_expires"
	t.Run("positive/loaded at this clock, within its window", func(t *testing.T) {
		if ps := check(loaded, loadClock); hasProblem(ps, needs) {
			t.Fatalf("a live-validated policy did not replace approval_expires: %v", ps)
		}
	})
	t.Run("negative/past its expiry at this check's clock", func(t *testing.T) {
		if ps := check(loaded, "2028-01-01"); !hasProblem(ps, needs) {
			t.Fatalf("a policy past its expiry let the classification skip approval_expires: %v", ps)
		}
	})
	t.Run("negative/validated at another clock", func(t *testing.T) {
		if ps := check(loaded, "2027-01-01"); !hasProblem(ps, needs) {
			t.Fatalf("a policy validated at another clock let the classification skip approval_expires: %v", ps)
		}
	})
	hand := func(issued, expires string) *StandingPolicy {
		return &StandingPolicy{ID: "SP-HAND", Issued: issued, Expires: expires, Authorizes: loaded.Authorizes, tmpl: loaded.tmpl}
	}
	for name, p := range map[string]*StandingPolicy{
		"no expiry":            hand("", ""),
		"span over 12 months":  hand("2026-01-01", "2028-01-01"),
		"never live-validated": hand("2026-11-01", "2027-06-01"),
		"unparseable expiry":   hand("2026-11-01", "soon"),
	} {
		t.Run("negative/hand-built policy, "+name, func(t *testing.T) {
			if ps := check(p, loadClock); !hasProblem(ps, needs) {
				t.Fatalf("a policy without an enforceable expiry let the classification skip approval_expires: %v", ps)
			}
		})
	}
	t.Run("positive/its own live approval_expires satisfies the other side", func(t *testing.T) {
		head.Capabilities[0].ApprovalExpires = "2027-01-15"
		defer func() { head.Capabilities[0].ApprovalExpires = "" }()
		if ps := check(hand("", ""), loadClock); hasProblem(ps, needs) {
			t.Fatalf("a live approval_expires was not accepted: %v", ps)
		}
	})
}
