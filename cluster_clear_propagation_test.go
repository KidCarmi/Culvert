package main

// cluster_clear_propagation_test.go — W-RC2b (CLU-010): an admin door that
// removes the LAST entry of a cluster-synced setting on a control plane must
// clear that setting on every data plane, through the REAL data-plane poll.
//
// The snapshot's apply is nil-skip / non-nil-replace: an absent field means
// "an older control plane did not send it, keep yours", a present `[]` is an
// authoritative wipe. A field serialized with `omitempty` cannot carry `[]`, so
// its clear was published and served but never reached a data plane: the wire
// dropped it, the data plane read nil and kept its stale copy (the "wire-dead
// clear" CLU-010 recorded as an exception).
//
// Each case drives the real admin handler on the control plane, puts the
// data-plane side of the shared process back to what a SEPARATE data plane
// still holds (control plane and data plane share these globals in a test),
// then runs the real DataPlaneClient poll (fetchAndApply → GetConfigDelta or
// GetConfig → the snapshot apply) and requires the enforcing store to be
// empty, at the committed version, on both the delta and the full path. It
// then models a data-plane restart: the stale value is put back once more and
// the persisted last-known-good snapshot is replayed, which must wipe it again.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/scanner"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// ccpField is one cluster-synced setting and the admin door that clears it.
type ccpField struct {
	wire  string // ConfigSnapshot JSON field
	door  string
	slice bool               // a slice field: the last-good snapshot must carry `[]`
	seed  func(t *testing.T) // leaves exactly one entry on the control plane
	clear func(t *testing.T) *httptest.ResponseRecorder
	stale func(t *testing.T) // what a separate data plane still holds
	count func() int         // entries the enforcing store holds
}

// ccpIsolateExtra gives the test its own owner for the stores
// cspIsolateSettingStores does not isolate, and a persistence path for the
// ones it isolates without one.
func ccpIsolateExtra(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	origDPI := dpiScanner
	dpiScanner = scanner.New(1 << 20)
	dpiScanner.SetPath(filepath.Join(dir, "content_scan.json"))
	t.Cleanup(func() { dpiScanner = origDPI })
	sslBypass.SetPathForTest(filepath.Join(dir, "ssl_bypass.json"))
	fileBlocker.SetPath(filepath.Join(dir, "fileblock.json"))
	dcProfileStoreIsolate(t)
	if err := globalProfileStore.ReplaceAll(nil); err != nil {
		t.Fatalf("empty file profiles: %v", err)
	}
}

func ccpMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ccpFields is every cluster-synced setting with an admin door that can
// remove its last entry. Built per subtest: the closures share the seeded
// value the stale step restores.
func ccpFields() []ccpField {
	return []ccpField{
		ccpSSLBypass(),
		ccpRewrite(),
		ccpFileBlock(),
		ccpNodeGroups(),
		ccpBandwidth(),
		ccpCategoryGroups(),
		ccpURLCategories(),
		ccpFileProfiles(),
		ccpDPI(),
		ccpPolicyRules(),
		ccpOTLP(),
	}
}

func ccpSSLBypass() ccpField {
	const p = "*.ccp-ssl.example"
	return ccpField{wire: "ssl_bypass_patterns", door: "DELETE /api/ssl-bypass", slice: true,
		seed: func(t *testing.T) { ccpMust(t, sslBypass.Add(p)) },
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiSSLBypass, "DELETE", "/api/ssl-bypass?pattern="+url.QueryEscape(p), nil)
		},
		stale: func(t *testing.T) { ccpMust(t, sslBypass.Set([]string{p})) },
		count: func() int { return len(sslBypass.List()) },
	}
}

// ccpForceFullPath makes the data plane's delta poll fail, so the cycle falls
// through to the full GetConfig path.
func ccpForceFullPath(dp *DataPlaneClient) {
	inner := dp.callForTest
	dp.callForTest = func(ctx context.Context, method string, req json.RawMessage) (json.RawMessage, error) {
		if method == methodGetConfigDelta {
			return nil, errors.New("delta unavailable")
		}
		return inner(ctx, method, req)
	}
}

// ccpWantLastGoodCarriesWipe requires the persisted last-known-good snapshot to
// carry the field as an explicit `[]`: a restarted data plane replays it.
func ccpWantLastGoodCarriesWipe(t *testing.T, f ccpField) {
	t.Helper()
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	if err != nil {
		t.Fatalf("read last-known-good snapshot: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode last-known-good snapshot: %v", err)
	}
	if got, ok := m[f.wire]; !ok || string(got) != "[]" {
		t.Errorf("%s: the data plane's last-known-good snapshot carries %s=%q (present=%v), want an explicit []: "+
			"a restarted data plane would not replay the clear", f.door, f.wire, got, ok)
	}
}

func ccpRun(t *testing.T, f ccpField, full bool) {
	cspControlPlane(t)
	ccpIsolateExtra(t)
	f.seed(t)
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("seed publish: %v", err)
	}
	dp, poll := cspDataPlane(t)
	poll()
	if n := f.count(); n != 1 || dp.lastVersion.Load() != globalConfigStore.Version() {
		t.Fatalf("control: after the first poll the data plane holds %d entr(y/ies) at v%d (committed v%d), want 1",
			n, dp.lastVersion.Load(), globalConfigStore.Version())
	}

	if w := f.clear(t); w.Code >= 300 {
		t.Fatalf("%s: handler answered %d: %s", f.door, w.Code, w.Body.String())
	}
	if n := f.count(); n != 0 {
		t.Fatalf("control: %s left %d entr(y/ies) on the control plane", f.door, n)
	}
	committed := globalConfigStore.Version()
	f.stale(t)
	if n := f.count(); n != 1 {
		t.Fatalf("control: the stale data-plane value was not restored (%d entries)", n)
	}
	if full {
		ccpForceFullPath(dp)
	}
	poll()
	if got := dp.lastVersion.Load(); got != committed {
		t.Fatalf("%s: the data plane is at v%d after the poll, the control plane committed v%d", f.door, got, committed)
	}
	if n := f.count(); n != 0 {
		t.Fatalf("%s cleared the last %s entry on the control plane, but a data plane that applied v%d still enforces "+
			"%d stale entr(y/ies): the clear never reached it", f.door, f.wire, committed, n)
	}

	// Restart: the data plane's own copy comes back, the last-good replay wipes it.
	if f.slice {
		ccpWantLastGoodCarriesWipe(t, f)
	}
	f.stale(t)
	if _, err := applyDPLastGoodConfigSnapshot(); err != nil {
		t.Fatalf("replay last-known-good snapshot: %v", err)
	}
	if n := f.count(); n != 0 {
		t.Errorf("%s: a restarted data plane replaying its last-known-good v%d still enforces %d stale entr(y/ies)",
			f.door, committed, n)
	}
}

// TestClusterClearPropagation_LastEntryClearReachesDataPlanes: per field, on
// the delta path and the full path.
func TestClusterClearPropagation_LastEntryClearReachesDataPlanes(t *testing.T) {
	for i := range ccpFields() {
		for _, full := range []bool{false, true} {
			path := "delta"
			if full {
				path = "full"
			}
			t.Run(ccpFields()[i].wire+"/"+path, func(t *testing.T) {
				ccpRun(t, ccpFields()[i], full)
			})
		}
	}
}

// TestClusterClearPropagation_ApplyHonoursEmptyAndAbsent pins the apply-side
// semantics every data plane already has, old builds included (the snapshot
// apply is unchanged by making a field wire-wipe capable): the same snapshot
// with the field ABSENT keeps the data plane's copy (an older control plane
// never wipes), and with the field `[]` wipes it (a current control plane's
// clear reaches an older data plane too).
func TestClusterClearPropagation_ApplyHonoursEmptyAndAbsent(t *testing.T) {
	for i := range ccpFields() {
		f := ccpFields()[i]
		if !f.slice {
			continue
		}
		t.Run(f.wire, func(t *testing.T) {
			cspControlPlane(t)
			ccpIsolateExtra(t)
			t.Cleanup(resetDPLastSeenEpochForTest())
			f.seed(t)
			raw, err := json.Marshal(CurrentConfigSnapshot())
			ccpMust(t, err)
			for _, tc := range []struct {
				name  string
				value json.RawMessage // nil: the key is removed
				want  int
			}{{"absent (older control plane)", nil, 1}, {"[] (current control plane)", json.RawMessage("[]"), 0}} {
				var m map[string]json.RawMessage
				ccpMust(t, json.Unmarshal(raw, &m))
				delete(m, f.wire)
				if tc.value != nil {
					m[f.wire] = tc.value
				}
				wire, err := json.Marshal(m)
				ccpMust(t, err)
				var snap ConfigSnapshot
				ccpMust(t, json.Unmarshal(wire, &snap))
				f.stale(t)
				if err := applyConfigSnapshot(snap); err != nil {
					t.Fatalf("%s: apply: %v", tc.name, err)
				}
				if n := f.count(); n != tc.want {
					t.Errorf("%s with %s %s: the data plane holds %d entr(y/ies), want %d", f.wire, f.wire, tc.name, n, tc.want)
				}
			}
		})
	}
}

func ccpRewrite() ccpField {
	var saved []RewriteRule
	return ccpField{wire: "rewrite_rules", door: "DELETE /api/rewrite?stableId=", slice: true,
		seed: func(t *testing.T) {
			w := ppDo(apiRewrite, "POST", "/api/rewrite", map[string]any{"host": "ccp-rw.example", "req_set": map[string]string{"X-Ccp": "1"}})
			if w.Code >= 300 {
				t.Fatalf("seed rewrite: %d %s", w.Code, w.Body.String())
			}
			saved = rewriter.List()
		},
		clear: func(t *testing.T) *httptest.ResponseRecorder {
			if len(saved) != 1 {
				t.Fatalf("control: %d seeded rewrite rules, want 1", len(saved))
			}
			return ppDo(apiRewrite, "DELETE", "/api/rewrite?stableId="+url.QueryEscape(saved[0].StableID), nil)
		},
		stale: func(*testing.T) { rewriter.SetRules(saved) },
		count: func() int { return len(rewriter.List()) },
	}
}

func ccpFileBlock() ccpField {
	const ext = ".ccpx"
	return ccpField{wire: "file_block_extensions", door: "DELETE /api/fileblock?ext=", slice: true,
		seed: func(*testing.T) { fileBlocker.Add(ext) },
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiFileblock, "DELETE", "/api/fileblock?ext="+ext, nil)
		},
		stale: func(*testing.T) { fileBlocker.Add(ext) },
		count: func() int { return fileBlocker.Count() },
	}
}

func ccpNodeGroups() ccpField {
	var saved []NodeGroup
	return ccpField{wire: "node_groups", door: "DELETE /api/node-groups?name=", slice: true,
		seed: func(t *testing.T) {
			_, err := globalNodeGroups.Add(NodeGroup{Name: "ccp-group", LabelSelector: map[string]string{"site": "a"}})
			ccpMust(t, err)
			saved = globalNodeGroups.List()
		},
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiNodeGroups, "DELETE", "/api/node-groups?name=ccp-group", nil)
		},
		stale: func(*testing.T) { globalNodeGroups.ReplaceAll(saved) },
		count: func() int { return len(globalNodeGroups.List()) },
	}
}

func ccpBandwidth() ccpField {
	var saved []BandwidthPolicy
	return ccpField{wire: "bandwidth_policies", door: "DELETE /api/cluster/bandwidth?name=", slice: true,
		seed: func(t *testing.T) {
			_, err := globalBandwidth.Add(BandwidthPolicy{Name: "ccp-bw", MaxBytesPerSec: 1 << 20, LabelSelector: map[string]string{"site": "a"}})
			ccpMust(t, err)
			saved = globalBandwidth.List()
		},
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiBandwidthPolicies, "DELETE", "/api/cluster/bandwidth?name=ccp-bw", nil)
		},
		stale: func(*testing.T) { globalBandwidth.ReplaceAll(saved) },
		count: func() int { return len(globalBandwidth.List()) },
	}
}

// ccpCategoryGroups: the fixture (refGateSetup) holds exactly one group,
// gate-group, which no rule references.
func ccpCategoryGroups() ccpField {
	var saved []CategoryGroup
	return ccpField{wire: "category_groups", door: "DELETE /api/category-groups?name=", slice: true,
		seed: func(*testing.T) { saved = globalCategoryGroups.List() },
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiCategoryGroups, "DELETE", "/api/category-groups?name=gate-group", nil)
		},
		stale: func(*testing.T) { globalCategoryGroups.ReplaceAll(saved) },
		count: func() int { return len(globalCategoryGroups.List()) },
	}
}

// ccpURLCategories: the fixture holds exactly one category, gate-cat; the group
// that references it is removed first so the delete is not refused.
func ccpURLCategories() ccpField {
	var saved []CategoryEntry
	return ccpField{wire: "url_categories", door: "DELETE /api/urlcat?name=", slice: true,
		seed: func(*testing.T) {
			globalCategoryGroups.ReplaceAll(nil)
			saved = catStore.All()
		},
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiURLCat, "DELETE", "/api/urlcat?name=gate-cat", nil)
		},
		stale: func(*testing.T) { catStore.ReplaceAll(saved) },
		count: func() int { return len(catStore.All()) },
	}
}

func ccpFileProfiles() ccpField {
	var saved []FileExtProfile
	return ccpField{wire: "file_profiles", door: "DELETE /api/fileblock/profiles?id=", slice: true,
		seed: func(t *testing.T) {
			p, err := globalProfileStore.Create("ccp-fp", []string{".exe"})
			ccpMust(t, err)
			saved = []FileExtProfile{*p}
		},
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiFileblockProfiles, "DELETE", "/api/fileblock/profiles?id="+url.QueryEscape(saved[0].ID), nil)
		},
		stale: func(t *testing.T) { ccpMust(t, globalProfileStore.ReplaceAll(saved)) },
		count: func() int { return len(globalProfileStore.List()) },
	}
}

func ccpDPI() ccpField {
	const p = "ccp-dpi-[0-9]+"
	return ccpField{wire: "dpi_patterns", door: "DELETE /api/dpi?pattern=", slice: true,
		seed: func(t *testing.T) { ccpMust(t, dpiScanner.Add(p)) },
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiContentScan, "DELETE", "/api/dpi?pattern="+url.QueryEscape(p), nil)
		},
		stale: func(t *testing.T) { ccpMust(t, dpiScanner.Set([]string{p})) },
		count: func() int { return len(dpiScanner.List()) },
	}
}

// ccpPolicyRules: deleting the last running policy rule. CLU-003's doors
// publish it; this is whether the published clear reaches the fleet.
func ccpPolicyRules() ccpField {
	var saved []PolicyRule
	return ccpField{wire: "policy_rules", door: "DELETE /api/policy?id=", slice: true,
		seed: func(t *testing.T) {
			ppCreate(t, "ccp-rule")
			saved = policyStore.List()
		},
		clear: func(t *testing.T) *httptest.ResponseRecorder {
			if len(saved) != 1 {
				t.Fatalf("control: %d seeded rules, want 1", len(saved))
			}
			return ppDo(apiPolicyDelete, "DELETE", "/api/policy?id="+url.QueryEscape(saved[0].ID), nil)
		},
		stale: func(*testing.T) { policyStore.ReplaceAll(saved) },
		count: func() int { return len(policyStore.List()) },
	}
}

// ccpOTLP: a presence scalar. Disabling publishes an explicit "" under the
// presence_explicit marker, and the data plane's apply treats an empty
// endpoint as an active stop (config_surfaces.go otlp_endpoint).
func ccpOTLP() ccpField {
	const ep = "http://127.0.0.1:1/ccp"
	return ccpField{wire: "otlp_endpoint", door: "POST /api/otlp (disable)",
		seed: func(t *testing.T) {
			t.Cleanup(ssrf.AllowLoopbackForTest())
			globalOTLP.Configure(ep, nil)
		},
		clear: func(*testing.T) *httptest.ResponseRecorder {
			return ppDo(apiOTLPConfig, "POST", "/api/otlp", map[string]any{"endpoint": ""})
		},
		stale: func(*testing.T) { globalOTLP.Configure(ep, nil) },
		count: func() int {
			if globalOTLP.Enabled() {
				return 1
			}
			return 0
		},
	}
}
