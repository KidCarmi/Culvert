package main

// category_host_normalisation_test.go — the store tier and the armed effective
// view must canonicalise category host patterns the same way the request host
// is canonicalised (verification matrix: "the armed effective view and the
// store tier normalise hosts identically (IDN, whitespace)").
//
// The request host reaches every category matcher as hostutil.NormalizeHost
// (IDNA → A-label, lower-cased, trailing dot dropped). The effective view keys
// its baseline through hostutil.NormalizeHost(strings.TrimSpace(pattern))
// (urlcat.BuiltInHostMemberships), and its matcher documents EXACTLY the
// semantics of urlcat.Store.MatchesHost. The store's own index keyed patterns
// by ToLower(TrimSuffix(pattern, ".")) only, so a pattern written in Unicode
// ("bücher.example") or carrying surrounding whitespace (a pasted list) was
// never matched by the store tier: a category Block rule over it enforced
// nothing while the view, when armed, enforced it. POST /api/urlcat, config
// import/rollback and the legacy SaaS merge all store hosts verbatim, so the
// shape is reachable from the operator's doors.
//
// The oracle is the owner's stated semantics (the operator's pattern names the
// destination; the two tiers agree), not either tier's current output.

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/hostutil"
)

const hnCatName = "Host Norm Cat"

// hnPatterns are typed as an operator would: a Unicode IDN, an upper-case
// Unicode IDN, and two whitespace-padded ASCII names (a pasted list).
var hnPatterns = []string{"bücher-hn.example", "ÜBER-HN.example", "  padded-hn.example  ", "\ttabbed-hn.example\n"}

func hnInstall(t *testing.T, armed bool) {
	t.Helper()
	snapshotCatStore(t)
	snapshotConfigVersionsDir(t)
	w := httptest.NewRecorder()
	apiURLCat(w, jsonReq("POST", "/api/urlcat", map[string]any{"name": hnCatName, "hosts": hnPatterns}))
	if w.Code != 200 {
		t.Fatalf("POST /api/urlcat = %d %s", w.Code, w.Body.String())
	}
	if armed {
		swapSaaSView(t, embeddedBaselineView())
	} else {
		swapSaaSView(t, nil)
	}
}

// TestCategoryRule_IDNAndPaddedPatternsAreEnforced: a Block rule over an
// admin category whose patterns are a Unicode IDN or whitespace-padded blocks
// those destinations in every spelling the request can take, with the
// signed-feed view disarmed and armed.
func TestCategoryRule_IDNAndPaddedPatternsAreEnforced(t *testing.T) {
	aLabel := hostutil.NormalizeHost("bücher-hn.example")
	if !strings.HasPrefix(aLabel, "xn--") {
		t.Fatalf("precondition: %q did not IDNA-encode (got %q)", "bücher-hn.example", aLabel)
	}
	for _, armed := range []bool{false, true} {
		t.Run(map[bool]string{false: "store", true: "armed-view"}[armed], func(t *testing.T) {
			hnInstall(t, armed)
			ps := tdStore(PolicyRule{DestCategory: URLCategory(hnCatName)})
			for _, c := range []struct{ host, want string }{
				{"bücher-hn.example", "deny"},
				{aLabel, "deny"},
				{"www." + aLabel, "deny"},
				{"BÜCHER-HN.example.", "deny"},
				{"über-hn.example", "deny"},
				{hostutil.NormalizeHost("über-hn.example"), "deny"},
				{"padded-hn.example", "deny"},
				{"sub.padded-hn.example", "deny"},
				{"tabbed-hn.example", "deny"},
				{"bucher-hn.example", "allow-all"},     // control: the ASCII look-alike is a different name
				{"not-padded-hn.example", "allow-all"}, // control: suffix boundary
				{"unrelated-hn.example", "allow-all"},  // control: unrelated host
			} {
				if got := tdDecide(ps, c.host); got != c.want {
					t.Errorf("%s: decided %q, want %q (a Block rule over the category must name the destination the operator typed)", c.host, got, c.want)
				}
			}
		})
	}
}

// TestCategoryTiers_BuiltInStoreAgreesWithArmedView is the cross-tier
// differential: for built-in categories (the taxonomy the view takes over when
// armed), catStore's membership and classification equal the armed view's for
// every probe, over patterns that differ only by IDN form, case, a trailing
// dot or surrounding whitespace.
func TestCategoryTiers_BuiltInStoreAgreesWithArmedView(t *testing.T) {
	snapshotCatStore(t)
	const cat = "HN Builtin"
	patterns := []string{"bücher-tier.example", "  Padded-Tier.example ", "trail-tier.example.", "XN--BCHER-TIER2-KVA.example", "plain-tier.example"}
	if err := catStore.Set(cat, patterns, true); err != nil {
		t.Fatalf("Set built-in: %v", err)
	}
	view := embeddedBaselineView()
	var probes []string
	for _, p := range patterns {
		bare := strings.TrimSuffix(strings.TrimSpace(p), ".")
		n := hostutil.NormalizeHost(strings.TrimSpace(p))
		probes = append(probes, bare, n, "www."+n, strings.ToUpper(bare)+".", "x"+n)
	}
	for _, h := range probes {
		store := catStore.MatchesHost(cat, h)
		armed := view.MatchesCategory(cat, h)
		if store != armed {
			t.Errorf("%q member of %q: store tier %v, armed view %v (the view documents MatchesHost's exact semantics)", h, cat, store, armed)
		}
		sc, _, sok := catStore.LookupHost(h)
		vc, vok := view.LookupHost(h)
		if sok != vok || (sok && !strings.EqualFold(sc, vc)) {
			t.Errorf("%q classification: store tier (%q, %v), armed view (%q, %v)", h, sc, sok, vc, vok)
		}
	}
}
