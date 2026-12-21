package main

// cluster_unproven_empty_capture_test.go — W-RC2b (CLU-010), the capture
// half of the empty-authority signal. wireList sends an EMPTY list as an
// authoritative clear ([]) only when the owner reports its empty state
// proven. That decision is sound only if the contents and the authority it
// is made from describe the SAME store state: reading the contents in one
// critical section and the authority in another lets a concurrent mutation
// interleave, and a failed first create (contents [] → [x] → [], authority
// false → true → false) can then be captured as "empty and proven" — a []
// published to every data plane for a change that never happened, which no
// later publish corrects (the restored state is an unproven empty, sent as
// absent, so data planes keep the wiped copy).
//
// A deterministic interleaving would need a hook inside the capture or the
// owners, which production code does not carry. The wall below pins the
// structure instead (every wireList input comes from ONE combined accessor),
// and the stress test runs real failed first writes against capture loops.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/KidCarmi/Culvert/internal/catgroup"
	"github.com/KidCarmi/Culvert/internal/catoverride"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/urlcat"
)

// cucAuthorityReaders are the owners' bare authority accessors. The capture
// must not call them: each is a separate critical section from the contents.
var cucAuthorityReaders = map[string]bool{
	"EmptyAuthoritative":         true,
	"ProfilesEmptyAuthoritative": true,
	"PoolsEmptyAuthoritative":    true,
}

// cucCombinedSuffix names the combined accessors: one call returns a list's
// contents and its authority from a single critical section.
const cucCombinedSuffix = "ForPublish"

// cucRootIdent strips selectors (ps.Rules → ps) down to the bound identifier.
func cucRootIdent(e ast.Expr) string {
	for {
		switch v := e.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			e = v.X
		case *ast.ParenExpr:
			e = v.X
		default:
			return ""
		}
	}
}

// cucCaptureFindings walks the capture source. It returns every violation
// (an authority reader called anywhere in the file; a wireList or
// wireCategoryOverrides whose contents and authority are not bound by the
// same combined-accessor call) and the ConfigSnapshot fields assigned from
// wireList / wireCategoryOverrides in CurrentConfigSnapshot or a function of
// the file it calls directly (captureOwnedLists).
func cucCaptureFindings(fset *token.FileSet, file *ast.File) (violations []string, wired map[string]bool) {
	wired = map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && cucAuthorityReaders[sel.Sel.Name] {
			violations = append(violations, fmt.Sprintf("line %d calls %s: the capture reads authority apart from the contents",
				fset.Position(sel.Pos()).Line, sel.Sel.Name))
		}
		return true
	})
	funcs := map[string]*ast.FuncDecl{}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil {
			funcs[fd.Name.Name] = fd
		}
	}
	capture := funcs["CurrentConfigSnapshot"]
	if capture == nil {
		return append(violations, "CurrentConfigSnapshot not found"), wired
	}
	scan := []*ast.FuncDecl{capture}
	ast.Inspect(capture.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && funcs[id.Name] != nil && id.Name != "wireList" && id.Name != "wireCategoryOverrides" {
				scan = append(scan, funcs[id.Name])
			}
		}
		return true
	})
	for _, fd := range scan {
		violations = append(violations, cucScanCapture(fset, fd.Body, wired)...)
	}
	return violations, wired
}

// cucCombinedBindings maps each identifier bound by a combined-accessor call
// in body (`l, auth := owner.ListForPublish()`) to that call.
func cucCombinedBindings(body *ast.BlockStmt) map[string]*ast.CallExpr {
	bound := map[string]*ast.CallExpr{}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 2 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && strings.HasSuffix(sel.Sel.Name, cucCombinedSuffix) {
			for _, l := range as.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
					bound[id.Name] = call
				}
			}
		}
		return true
	})
	return bound
}

// cucScanCapture checks every `snap.Field = wireList(...)` /
// wireCategoryOverrides(...) in body and records the wired fields.
func cucScanCapture(fset *token.FileSet, body *ast.BlockStmt, wired map[string]bool) (violations []string) {
	bound := cucCombinedBindings(body)
	check := func(call *ast.CallExpr, field string, contents, auth ast.Expr) {
		c, a := cucRootIdent(contents), cucRootIdent(auth)
		if cb, ab := bound[c], bound[a]; cb == nil || cb != ab {
			violations = append(violations, fmt.Sprintf("line %d: %s takes its contents (%s) and authority (%s) from different reads; "+
				"bind both from one %s accessor", fset.Position(call.Pos()).Line, field,
				types.ExprString(contents), types.ExprString(auth), cucCombinedSuffix))
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		fn, ok := call.Fun.(*ast.Ident)
		if !ok {
			return true
		}
		switch {
		case fn.Name == "wireList" && len(call.Args) == 3:
			field := "?"
			if lit, ok := call.Args[0].(*ast.BasicLit); ok {
				field = strings.Trim(lit.Value, `"`)
			}
			check(call, field, call.Args[1], call.Args[2])
		case fn.Name == "wireCategoryOverrides" && len(call.Args) == 2:
			check(call, "category_overrides", call.Args[0], call.Args[1])
		case fn.Name == "wireList" || fn.Name == "wireCategoryOverrides":
			violations = append(violations, fmt.Sprintf("line %d: %s with %d args", fset.Position(call.Pos()).Line, fn.Name, len(call.Args)))
			return true
		default:
			return true
		}
		if lhs, ok := as.Lhs[0].(*ast.SelectorExpr); ok {
			wired[lhs.Sel.Name] = true
		}
		return true
	})
	return violations
}

// cucWireWipeExceptions are the WireWipeCapable fields CLU-010 keeps outside
// the owner-authority capture: rate-limit exemptions and identity-provider
// profiles (recorded exceptions, published empty whatever the load outcome).
// The threat-domain allowlist is no longer one: it seeds defaults, and a
// seed-only allowlist is unproven content (CLU-010), so it is captured with
// its authority like every other owner list. The threat-feed maps (presence
// amendment) are feed DATA refreshed from third-party feeds, not an
// owner-authority list: the capture sends {} only beside a non-empty partner
// (the clear the pair import always made) and an empty feed as absent, so an
// unproven empty feed never reaches the wire as a clear
// (TestSnapshotPresenceExplicit_EmptyEnabledFeedIsNotAClear).
var cucWireWipeExceptions = map[string]bool{
	"RateLimitExempt": true, "IdPProfiles": true,
	"ThreatFeedURLs": true, "ThreatFeedDomains": true,
}

// TestClusterUnprovenEmpty_Wall_CaptureReadsContentsAndAuthorityTogether
// pins the capture's structure: CurrentConfigSnapshot never calls an owner's
// bare authority accessor, every wireList / wireCategoryOverrides input is
// bound by ONE combined accessor call (contents and authority from the same
// critical section), and every WireWipeCapable ConfigSnapshot field outside
// the recorded exceptions is captured that way.
func TestClusterUnprovenEmpty_Wall_CaptureReadsContentsAndAuthorityTogether(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "controlplane_snapshot.go", nil, 0)
	if err != nil {
		t.Fatalf("parse controlplane_snapshot.go: %v", err)
	}
	violations, wired := cucCaptureFindings(fset, file)
	for _, v := range violations {
		t.Errorf("capture: %s", v)
	}
	var want []string
	for i := range configSurfaces {
		row := &configSurfaces[i]
		if !row.WireWipeCapable {
			continue
		}
		for _, b := range row.Bindings {
			if b.Struct == "ConfigSnapshot" && !cucWireWipeExceptions[b.Field] {
				want = append(want, b.Field)
			}
		}
	}
	sort.Strings(want)
	if len(want) < 10 {
		t.Fatalf("only %d WireWipeCapable ConfigSnapshot fields found (%v); the registry selector has gone stale", len(want), want)
	}
	for _, f := range want {
		if !wired[f] {
			t.Errorf("ConfigSnapshot.%s is WireWipeCapable but CurrentConfigSnapshot does not assign it from wireList/wireCategoryOverrides", f)
		}
	}
	cucWallControls(t)
}

// cucWallControls proves the predicate rejects the split shapes and accepts
// the combined ones, so a selector that matches nothing cannot pass forever.
func cucWallControls(t *testing.T) {
	t.Helper()
	const src = `package main
func CurrentConfigSnapshot() ConfigSnapshot {
	var snap ConfigSnapshot
	ps, pAuth := policyStore.SnapshotForPublish()
	snap.PolicyRules = wireList("policy_rules", ps.Rules, pAuth)
	snap.SSLBypassPatterns = wireList("ssl_bypass_patterns", sslBypass.List(), sslBypass.EmptyAuthoritative())
	a, aAuth := one.ListForPublish()
	b, bAuth := two.ListForPublish()
	snap.NodeGroups = wireList("node_groups", a, bAuth)
	snap.BandwidthPolicies = wireList("bandwidth_policies", b, bAuth)
	l := three.List()
	snap.CategoryGroups = wireList("category_groups", l, aAuth)
	ov, ovAuth := globalCategoryOverrides.GetForPublish()
	snap.CategoryOverrides = wireCategoryOverrides(ov, ovAuth)
	captureMore(&snap)
	return snap
}
func captureMore(snap *ConfigSnapshot) {
	cfg, exclAuth := pacStore.GetForPublish()
	snap.PACExclusions = wireList("pac_exclusions", cfg.Exclusions, exclAuth)
	d := globalDecryptionProfiles.List()
	snap.DecryptionProfiles = wireList("decryption_profiles", d, exclAuth)
}
func notCalled(snap *ConfigSnapshot) { snap.NodeGroups = wireList("unreached", x, y) }
func elsewhere() bool { return pacProfiles.PoolsEmptyAuthoritative() }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "control.go", src, 0)
	if err != nil {
		t.Fatalf("parse control: %v", err)
	}
	violations, wired := cucCaptureFindings(fset, file)
	got := strings.Join(violations, "\n")
	for _, want := range []string{
		"calls EmptyAuthoritative",
		"calls PoolsEmptyAuthoritative",
		"ssl_bypass_patterns takes its contents",
		"node_groups takes its contents (a) and authority (bAuth)",
		"category_groups takes its contents (l)",
		"decryption_profiles takes its contents (d)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("control: the wall missed %q; it reported:\n%s", want, got)
		}
	}
	for _, ok := range []string{"policy_rules", "bandwidth_policies", "category_overrides", "pac_exclusions", "unreached"} {
		if strings.Contains(got, ok+" takes") {
			t.Errorf("control: the wall rejected the combined shape for %s:\n%s", ok, got)
		}
	}
	for _, f := range []string{"PolicyRules", "BandwidthPolicies", "CategoryOverrides", "PACExclusions"} {
		if !wired[f] {
			t.Errorf("control: %s not recorded as wired", f)
		}
	}
	if len(violations) != 6 {
		t.Errorf("control: %d violations, want 6:\n%s", len(violations), got)
	}
}

// cucStressOwner is one owner whose first durable write over an unproven
// empty store fails its persist and rolls back.
type cucStressOwner struct {
	wire        string
	failedWrite func() // one first write whose persist fails (rolled back)
	clear       func(ConfigSnapshot) bool
	auth        func() bool
}

// TestClusterUnprovenEmpty_ConcurrentFailedFirstWriteNeverPublishesClear
// runs failed first writes (a create over an unproven empty store whose
// persist fails and rolls back, authority included) against capture loops.
// Every write fails, so no list is ever proven: a capture that publishes any
// of these lists as an explicit [] read the contents before the write and
// the authority during it (or a rollback restored the contents before the
// authority), and every data plane would wipe its copy for a change that
// never happened.
func TestClusterUnprovenEmpty_ConcurrentFailedFirstWriteNeverPublishesClear(t *testing.T) {
	cspControlPlane(t)
	owners := cucStressOwners(t)
	for _, o := range owners {
		o.failedWrite()
		if o.auth() {
			t.Fatalf("control: a failed first write left %s authoritative; the stress would measure the wrong thing", o.wire)
		}
		if snap := CurrentConfigSnapshot(); o.clear(snap) {
			t.Fatalf("control: an unproven empty %s is captured as [] with no concurrency at all", o.wire)
		}
	}

	const writes = 3000
	captures, hits := cucRunStress(owners, writes)
	total := int64(0)
	for i, o := range owners {
		total += hits[i]
		if hits[i] > 0 {
			t.Errorf("%s: %d of %d captures published an unproven empty list as [] while failed first writes ran "+
				"(contents and authority read from different critical sections)", o.wire, hits[i], captures)
		}
		if o.auth() {
			t.Errorf("%s: authoritative after %d failed writes", o.wire, writes)
		}
	}
	t.Logf("%d captures against %d failed first writes per owner; %d published an unproven clear", captures, writes, total)
}

// cucStressOwners installs fresh, unproven empty owners whose persistence
// directory does not exist, so each first write fails before the replacement
// and rolls back. The originals are restored at cleanup.
func cucStressOwners(t *testing.T) []cucStressOwner {
	t.Helper()
	gone := filepath.Join(t.TempDir(), "gone")
	at := func(name string) string { return filepath.Join(gone, name) }
	cuwUnprovenPolicyStore(t, at("policy.json"))

	origDP, origCG, origOV, origCat := globalDecryptionProfiles, globalCategoryGroups, globalCategoryOverrides, catStore
	t.Cleanup(func() {
		globalDecryptionProfiles, globalCategoryGroups, globalCategoryOverrides, catStore = origDP, origCG, origOV, origCat
	})
	globalDecryptionProfiles = decryptprofile.New()
	ccpMust(t, globalDecryptionProfiles.Load(at("decryption_profiles.json")))
	globalCategoryGroups = catgroup.New()
	ccpMust(t, globalCategoryGroups.Load(at("category_groups.json")))
	globalCategoryOverrides = catoverride.New()
	ccpMust(t, globalCategoryOverrides.Load(at("category_overrides.json")))
	catStore = urlcat.New(nil)
	catStore.SetPathForTest(at("url_categories.json"))
	dp, cg, ov, cat := globalDecryptionProfiles, globalCategoryGroups, globalCategoryOverrides, catStore

	rule := PolicyRule{Name: "cuc-stress", Action: ActionAllow, DestFQDN: "*"}
	return []cucStressOwner{
		{"policy_rules", func() {
			policyDraft.fencedRunningMutate(nil, func(ps *PolicyStore) bool { ps.Add(rule); return true })
		}, func(s ConfigSnapshot) bool { return s.PolicyRules != nil && len(s.PolicyRules) == 0 },
			func() bool { return policyStore.EmptyAuthoritative() }},
		{"decryption_profiles", func() {
			_ = dp.MutateDurable(nil, func() error { _, err := dp.Add(DecryptionProfile{Name: "cuc-stress"}); return err })
		}, func(s ConfigSnapshot) bool { return s.DecryptionProfiles != nil && len(s.DecryptionProfiles) == 0 },
			dp.EmptyAuthoritative},
		{"category_groups", func() {
			_ = cg.MutateDurable(nil, func() error { _, err := cg.Add("cuc-stress", []string{"news"}); return err })
		}, func(s ConfigSnapshot) bool { return s.CategoryGroups != nil && len(s.CategoryGroups) == 0 },
			cg.EmptyAuthoritative},
		{"category_overrides", func() {
			_, _ = ov.ReplaceAllDurable(nil, CategoryOverrides{Tombstones: []string{"cuc-stress.example"}}, nil)
		}, func(s ConfigSnapshot) bool {
			return s.CategoryOverrides != nil && categoryOverrideHostCount(*s.CategoryOverrides) == 0
		}, ov.EmptyAuthoritative},
		{"url_categories", func() {
			_ = cat.CreateDurable(nil, "cuc-stress", []string{"cuc-stress.example"})
		}, func(s ConfigSnapshot) bool { return s.URLCategories != nil && len(s.URLCategories) == 0 },
			cat.EmptyAuthoritative},
	}
}

// cucRunStress runs writes failed first writes per owner, each owner on its
// own goroutine, against four capture loops, and returns the number of
// captures and, per owner (by index), how many captured it as [].
func cucRunStress(owners []cucStressOwner, writes int) (captures int64, hits []int64) {
	var (
		done             atomic.Bool
		nCaptures        atomic.Int64
		writers, readers sync.WaitGroup
	)
	counts := make([]atomic.Int64, len(owners))
	for _, o := range owners {
		writers.Add(1)
		go func(o cucStressOwner) {
			defer writers.Done()
			for i := 0; i < writes; i++ {
				o.failedWrite()
			}
		}(o)
	}
	for r := 0; r < 4; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for !done.Load() {
				snap := CurrentConfigSnapshot()
				nCaptures.Add(1)
				for i := range owners {
					if owners[i].clear(snap) {
						counts[i].Add(1)
					}
				}
			}
		}()
	}
	writers.Wait()
	done.Store(true)
	readers.Wait()
	hits = make([]int64, len(owners))
	for i := range counts {
		hits[i] = counts[i].Load()
	}
	return nCaptures.Load(), hits
}
