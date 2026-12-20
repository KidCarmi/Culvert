package main

// cluster_setting_publish_test.go — RC2 (CLU-010): an admin-accepted change to
// a CLUSTER-SYNCED setting on a control plane is published to the fleet at
// commit, the same way a policy edit is (policy_edits_publish_test.go, CLU-003).
//
// Data planes receive only the COMMITTED snapshot (GetConfig serves
// globalConfigStore), so a handler that changes a setting the snapshot carries
// and does not publish leaves the control plane enforcing the new value while
// every data plane keeps the old one until some unrelated publish happens.
//
// Every test drives the REAL admin handler and reads what a data plane is
// served (cspServed: the GetConfig RPC handler's unenrolled path AND the
// enrolled marshal cache), never the handler's own response. The DP tests run
// the real DataPlaneClient poll (fetchAndApply → GetConfigDelta / GetConfig →
// the snapshot apply) against the real CP RPC handlers.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/scanner"
	"github.com/KidCarmi/Culvert/internal/session"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// ── fixture ──────────────────────────────────────────────────────────────────

// cspControlPlane isolates every store a cluster-synced settings door writes,
// then makes this node a control plane with its starting configuration
// published (ppControlPlane: own committed-snapshot store, CP role). Returns
// the blocklist's persistence path.
func cspControlPlane(t *testing.T) string {
	t.Helper()
	setupProxyTest(t)
	blPath := cspIsolateSettingStores(t)
	ppControlPlane(t)
	return blPath
}

// cspIsolateSettingStores gives the test its own owner for every store the
// doors under test mutate, each persisting under a temp dir, and restores the
// originals (setupProxyTest resets at START only). Returns the blocklist's
// persistence path.
func cspIsolateSettingStores(t *testing.T) string {
	t.Helper()
	snapshotPolicyStoreForTest(t)
	bindFreshAdmissionOwners(t)
	snapshotConfigVersionsDir(t)
	swapAdminSettingsPath(t, filepath.Join(t.TempDir(), "admin_settings.json"))
	swapOTLPGlobalsForTest(t)
	t.Cleanup(rewriter.Snapshot())
	t.Cleanup(clearRewriteIdentityDegraded)

	origAction, origRequireCommit := defaultPolicyAction(), requireCommitEnabled()
	origBL, origSSL, origFB, origCL := bl, sslBypass, fileBlocker, connLimiter
	origDPI := dpiScanner
	origNG, origBW := globalNodeGroups, globalBandwidth
	origKill := authExemptDisabledRuntimeState()
	t.Cleanup(func() {
		setDefaultPolicyAction(origAction)
		setRequireCommit(origRequireCommit)
		bl, sslBypass, fileBlocker, connLimiter = origBL, origSSL, origFB, origCL
		dpiScanner = origDPI
		globalNodeGroups, globalBandwidth = origNG, origBW
		setAuthExemptDisabled(origKill)
	})
	// Runs FIRST at cleanup: no detached admin-settings save may read a
	// global after it was restored.
	t.Cleanup(adminSettingsSaveWG.Wait)

	dir := t.TempDir()
	blPath := filepath.Join(dir, "blocklist.txt")
	bl = blocklist.New()
	_ = bl.Load(blPath) // binds the path; no file yet
	sslBypass = &SSLBypassMatcher{}
	dpiScanner = scanner.New(1 << 20)
	_ = dpiScanner.Load(filepath.Join(dir, "content_scan.json")) // binds the path; no file yet
	fileBlocker = fileblock.NewBlocker()
	connLimiter = newConnLimiter()
	globalNodeGroups = NewNodeGroupStore(filepath.Join(dir, "node_groups.json"))
	globalBandwidth = NewBandwidthManager(filepath.Join(dir, "bandwidth.json"))
	// An authoritative empty rule set, as every other store here starts:
	// SetRules(nil) over an empty set keeps whatever authority an earlier
	// test left (CLU-010 R1), RestoreRules does not.
	rewriter.RestoreRules(nil)
	return blPath
}

// cspServed is the snapshot a full poll is answered with, read both ways a
// data plane can get it (the unenrolled GetConfig path and the enrolled
// marshal cache); the two must agree on the version. Returns the ENROLLED
// view: the unenrolled one redacts the session secret.
func cspServed(t *testing.T) ConfigSnapshot {
	t.Helper()
	raw, err := (&controlPlaneServer{}).GetConfig(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	cached, err := gcMarshalCache.serve(globalClusterCA.CACertFingerprint())
	if err != nil {
		t.Fatalf("enrolled marshal cache: %v", err)
	}
	var snap, enrolled ConfigSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("decode served snapshot: %v", err)
	}
	if err := json.Unmarshal(cached, &enrolled); err != nil {
		t.Fatalf("decode cached snapshot: %v", err)
	}
	if enrolled.Version != snap.Version {
		t.Errorf("an enrolled poller is served v%d, an unenrolled one v%d", enrolled.Version, snap.Version)
	}
	return enrolled
}

// cspAppliedOver is what a data plane that was serving prev holds after it
// applies the snapshot the control plane serves now. A data plane decodes each
// poll into a fresh snapshot (fetchAndApply) and then applies it field by field
// with the empty-value semantics config_surfaces.go records for the field's
// ConfigSnapshot binding; this models exactly that. A field the apply SKIPS
// when it is zero (semNilSkipEmptyWipe: a nil slice, map or presence pointer,
// i.e. absent or omitted from the wire; semSkipIfZero / semValidatedSkip: ""
// or 0) keeps prev's value; a non-nil empty slice, map or pointer to "" is an
// authoritative wipe ("" stops the OTLP exporter); a semAlwaysReplace field
// takes the served value even when the wire omitted it. Decoding into a zero value alone made an omitted field
// indistinguishable from an authoritative empty one, so a door whose clear
// never reaches the fleet passed (Codex review of #2187); decoding over prev
// alone kept an omitted always-replace scalar the data plane actually clears.
func cspAppliedOver(t *testing.T, prev ConfigSnapshot) ConfigSnapshot {
	t.Helper()
	cached, err := gcMarshalCache.serve(globalClusterCA.CACertFingerprint())
	if err != nil {
		t.Fatalf("enrolled marshal cache: %v", err)
	}
	var dp ConfigSnapshot
	if err := json.Unmarshal(cached, &dp); err != nil {
		t.Fatalf("decode served snapshot: %v", err)
	}
	prevV, dpV := reflect.ValueOf(prev), reflect.ValueOf(&dp).Elem()
	for i := range configSurfaces {
		bindings := configSurfaces[i].Bindings
		for j := range bindings {
			b := &bindings[j]
			if b.Struct != "ConfigSnapshot" || b.Apply == semNA || b.Apply == semAlwaysReplace {
				continue
			}
			if f := dpV.FieldByName(b.Field); f.IsZero() {
				f.Set(prevV.FieldByName(b.Field))
			}
		}
	}
	return dp
}

// cspDoor is one admin door onto one cluster-synced setting.
type cspDoor struct {
	name string
	seed func(t *testing.T) // optional state the edit needs (published before the edit)
	edit func() *httptest.ResponseRecorder
	view func(ConfigSnapshot) string // the setting as data planes are served it
	live func() string               // the setting as this control plane enforces it
}

func cspSorted(in []string) string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return strings.Join(out, ",")
}

// cspWantPublished runs d.edit and requires: it succeeded, it changed what
// this control plane enforces, the committed version advanced by EXACTLY one
// (one publish per request), and data planes are now served exactly what the
// control plane enforces.
func cspWantPublished(t *testing.T, d cspDoor) {
	t.Helper()
	live0, v0 := d.live(), globalConfigStore.Version()
	dpBefore := cspServed(t) // the fleet agrees with the control plane before the edit (cspSeed)
	w := d.edit()
	if w.Code >= 300 {
		t.Fatalf("%s: handler answered %d: %s", d.name, w.Code, w.Body.String())
	}
	live := d.live()
	if live == live0 {
		t.Fatalf("%s: control — the edit did not change what the control plane enforces (%q)", d.name, live)
	}
	if got := globalConfigStore.Version() - v0; got != 1 {
		t.Errorf("%s: committed version advanced by %d, want exactly 1", d.name, got)
	}
	if served := d.view(cspServed(t)); served != live {
		t.Errorf("%s: the admin API accepted the change and the control plane enforces %q, but data planes are served %q",
			d.name, live, served)
	}
	// No exceptions: every door's clear reaches data planes (W-RC2b removed the
	// recorded wire-dead clears; CLU-010 forbids recording a new one).
	if applied := d.view(cspAppliedOver(t, dpBefore)); applied != live {
		t.Errorf("%s: the control plane enforces %q, but a data plane that applies the served snapshot holds %q "+
			"(an omitted field keeps the data plane's previous value)", d.name, live, applied)
	}
	if strings.Contains(w.Body.String(), "cluster_publish_rejected") {
		t.Errorf("%s: an accepted publish was reported as rejected: %s", d.name, w.Body.String())
	}
}

// cspSeed applies setup state and publishes it, so the edit under test starts
// from a fleet that already agrees with the control plane.
func cspSeed(t *testing.T, fn func()) {
	t.Helper()
	fn()
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("seed publish: %v", err)
	}
}

// ── views ────────────────────────────────────────────────────────────────────

func cspViewDefault(s ConfigSnapshot) string { return s.DefaultAction }
func cspLiveDefault() string                 { return defaultPolicyAction() }
func cspViewBlocklist(s ConfigSnapshot) string {
	return cspSorted(s.BlockedHosts)
}
func cspLiveBlocklist() string                 { return cspSorted(bl.List()) }
func cspViewSSL(s ConfigSnapshot) string       { return cspSorted(s.SSLBypassPatterns) }
func cspLiveSSL() string                       { return cspSorted(sslBypass.List()) }
func cspViewFileBlock(s ConfigSnapshot) string { return cspSorted(s.FileBlockExtensions) }
func cspLiveFileBlock() string                 { return cspSorted(fileBlocker.List()) }
func cspViewSecurity(s ConfigSnapshot) string {
	return fmt.Sprintf("mode=%s ips=[%s] rpm=%d exempt=[%s]", s.IPFilterMode, cspSorted(s.IPList), s.RateLimitRPM, cspSorted(s.RateLimitExempt))
}
func cspLiveSecurity() string {
	return fmt.Sprintf("mode=%s ips=[%s] rpm=%d exempt=[%s]", ipf.Mode(), cspSorted(ipf.List()), rl.Limit(), cspSorted(rl.ListExemptions()))
}
func cspViewConnCap(s ConfigSnapshot) string { return fmt.Sprint(s.MaxConnsPerIP) }
func cspLiveConnCap() string                 { return fmt.Sprint(connLimiter.MaxPerIP()) }
func cspViewOTLP(s ConfigSnapshot) string    { return derefOr(s.OTLPEndpoint, "") }
func cspLiveOTLP() string                    { return globalOTLP.Endpoint() }
func cspViewRewrite(s ConfigSnapshot) string { return cspRewriteSummary(s.RewriteRules) }
func cspLiveRewrite() string                 { return cspRewriteSummary(rewriter.List()) }
func cspRewriteSummary(rules []RewriteRule) string {
	out := make([]string, 0, len(rules))
	for i := range rules {
		out = append(out, rules[i].StableID+"@"+rules[i].Host)
	}
	return cspSorted(out)
}
func cspViewURLCat(s ConfigSnapshot) string { return cspCatSummary(s.URLCategories) }
func cspLiveURLCat() string                 { return cspCatSummary(catStore.All()) }
func cspCatSummary(cats []CategoryEntry) string {
	out := make([]string, 0, len(cats))
	for i := range cats {
		out = append(out, cats[i].Name+"="+cspSorted(cats[i].Hosts))
	}
	return cspSorted(out)
}
func cspViewNodeGroups(s ConfigSnapshot) string {
	out := make([]string, 0, len(s.NodeGroups))
	for _, g := range s.NodeGroups {
		out = append(out, g.Name)
	}
	return cspSorted(out)
}
func cspLiveNodeGroups() string {
	return cspViewNodeGroups(ConfigSnapshot{NodeGroups: globalNodeGroups.List()})
}
func cspViewBandwidth(s ConfigSnapshot) string {
	out := make([]string, 0, len(s.BandwidthPolicies))
	for _, p := range s.BandwidthPolicies {
		out = append(out, fmt.Sprintf("%s:%d", p.Name, p.MaxBytesPerSec))
	}
	return cspSorted(out)
}
func cspLiveBandwidth() string {
	return cspViewBandwidth(ConfigSnapshot{BandwidthPolicies: globalBandwidth.List()})
}
func cspViewAuthOutcome(s ConfigSnapshot) string { return s.DefaultAuthOutcome }
func cspLiveAuthOutcome() string                 { return string(cfg.DefaultAuthOutcome()) }

// ── every cluster-synced settings door publishes ─────────────────────────────

// cspDoors is every admin door onto a setting ConfigSnapshot carries that,
// before RC2, did not publish. Grouped by handler.
func cspDoors() []cspDoor {
	blocklistDoors := []cspDoor{
		{name: "POST /api/blocklist", view: cspViewBlocklist, live: cspLiveBlocklist,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"hosts": []string{"csp-add.example"}})
			}},
		{name: "DELETE /api/blocklist?host=", view: cspViewBlocklist, live: cspLiveBlocklist,
			seed: func(t *testing.T) { cspSeed(t, func() { bl.AddManualBulk([]string{"csp-del.example"}) }) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklist, "DELETE", "/api/blocklist?host=csp-del.example", nil)
			}},
		{name: "DELETE /api/blocklist (bulk body)", view: cspViewBlocklist, live: cspLiveBlocklist,
			seed: func(t *testing.T) {
				cspSeed(t, func() { bl.AddManualBulk([]string{"csp-b1.example", "csp-b2.example"}) })
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklist, "DELETE", "/api/blocklist", map[string]any{"hosts": []string{"csp-b1.example", "csp-b2.example"}})
			}},
		{name: "DELETE /api/blocklist?scope=unattributed", view: cspViewBlocklist, live: cspLiveBlocklist,
			seed: func(t *testing.T) {
				swapFeedSyncer(t, newTestBlocklistSyncer(t))
				blFeedSyncer.SetFeed("https://feeds.example/csp.txt", 0)
				cspSeed(t, func() { bl.Add("csp-unattributed.example") })
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklist, "DELETE", "/api/blocklist?scope=unattributed", nil)
			}},
		// The mode gives the synced list its meaning (F13): ConfigSnapshot
		// carries it since blocklist_mode gained its binding.
		{name: "POST /api/blocklist/mode",
			view: func(s ConfigSnapshot) string { return s.BlocklistMode },
			live: func() string { return bl.Mode() },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistMode, "POST", "/api/blocklist/mode", map[string]any{"mode": "allow"})
			}},
		// The exceptions override the list in either mode: ConfigSnapshot
		// carries them (blocklist_always_allowed) since the CFG-001 owner
		// decision of 2026-12-19 made them control-plane owned.
		{name: "POST /api/blocklist/exceptions", view: cspViewExceptions, live: cspLiveExceptions,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistExceptions, "POST", "/api/blocklist/exceptions", map[string]any{"host": "csp-exc.example"})
			}},
		{name: "DELETE /api/blocklist/exceptions", view: cspViewExceptions, live: cspLiveExceptions,
			seed: func(t *testing.T) { cspSeed(t, func() { bl.AddException("csp-exc-del.example") }) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistExceptions, "DELETE", "/api/blocklist/exceptions?host=csp-exc-del.example", nil)
			}},
		// The DPI bypass hosts exempt hosts from the synced DPI patterns:
		// ConfigSnapshot carries them (dpi_bypass_hosts) since the same
		// CFG-001 owner decision made them control-plane owned.
		{name: "PUT /api/dpi/bypass (add)", view: cspViewDPIBypass, live: cspLiveDPIBypass,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiContentScanBypass, "PUT", "/api/dpi/bypass", map[string]any{"hosts": []string{"csp-byp.example"}})
			}},
		{name: "PUT /api/dpi/bypass (clear)", view: cspViewDPIBypass, live: cspLiveDPIBypass,
			seed: func(t *testing.T) { cspSeed(t, func() { dpiScanner.SetBypassHosts([]string{"csp-byp-del.example"}) }) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiContentScanBypass, "PUT", "/api/content-scan/bypass", map[string]any{"hosts": []string{}})
			}},
	}
	policyDoors := []cspDoor{
		{name: "POST /api/default-action", view: cspViewDefault, live: cspLiveDefault,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"})
			}},
		{name: "POST /api/ssl-bypass", view: cspViewSSL, live: cspLiveSSL,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiSSLBypass, "POST", "/api/ssl-bypass", map[string]any{"pattern": "*.csp-ssl.example"})
			}},
		{name: "DELETE /api/ssl-bypass", view: cspViewSSL, live: cspLiveSSL,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					if err := sslBypass.Add("*.csp-ssl-del.example"); err != nil {
						t.Fatal(err)
					}
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiSSLBypass, "DELETE", "/api/ssl-bypass?pattern="+url.QueryEscape("*.csp-ssl-del.example"), nil)
			}},
		{name: "POST /api/rewrite", view: cspViewRewrite, live: cspLiveRewrite,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiRewrite, "POST", "/api/rewrite", map[string]any{"host": "csp-rw.example", "req_set": map[string]string{"X-Csp": "1"}})
			}},
		{name: "DELETE /api/rewrite?stableId=", view: cspViewRewrite, live: cspLiveRewrite,
			seed: func(t *testing.T) {
				w := ppDo(apiRewrite, "POST", "/api/rewrite", map[string]any{"host": "csp-rw-del.example", "req_set": map[string]string{"X-Csp": "1"}})
				if w.Code >= 300 {
					t.Fatalf("seed rewrite: %d %s", w.Code, w.Body.String())
				}
				cspSeed(t, func() {})
			},
			edit: func() *httptest.ResponseRecorder {
				id := ""
				for _, r := range rewriter.List() {
					if r.Host == "csp-rw-del.example" {
						id = r.StableID
					}
				}
				return ppDo(apiRewrite, "DELETE", "/api/rewrite?stableId="+url.QueryEscape(id), nil)
			}},
	}
	urlcatDoors := []cspDoor{
		{name: "POST /api/urlcat", view: cspViewURLCat, live: cspLiveURLCat,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCat, "POST", "/api/urlcat", map[string]any{"name": "csp-cat", "hosts": []string{"a.csp-cat.example"}})
			}},
		{name: "POST /api/urlcat?ifRevision=", view: cspViewURLCat, live: cspLiveURLCat,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCat, "POST", "/api/urlcat?ifRevision="+url.QueryEscape(catStore.ContentFingerprint()),
					map[string]any{"name": "csp-cat-v2", "hosts": []string{"a.csp-cat.example"}})
			}},
		{name: "PUT /api/urlcat?name=", view: cspViewURLCat, live: cspLiveURLCat,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCat, "PUT", "/api/urlcat?name=gate-cat", map[string]any{"hosts": []string{"new.csp-cat.example"}})
			}},
		{name: "DELETE /api/urlcat?name=", view: cspViewURLCat, live: cspLiveURLCat,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					if err := catStore.Set("csp-cat-del", []string{"d.csp-cat.example"}, false); err != nil {
						t.Fatal(err)
					}
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCat, "DELETE", "/api/urlcat?name=csp-cat-del", nil)
			}},
		{name: "POST /api/urlcat/host", view: cspViewURLCat, live: cspLiveURLCat,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCatHost, "POST", "/api/urlcat/host", map[string]any{"category": "gate-cat", "host": "h.csp-cat.example"})
			}},
		{name: "DELETE /api/urlcat/host", view: cspViewURLCat, live: cspLiveURLCat,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiURLCatHost, "DELETE", "/api/urlcat/host?category=gate-cat&host=gc.example.com", nil)
			}},
	}
	securityDoor := func(name string, body map[string]any, seed func(t *testing.T)) cspDoor {
		return cspDoor{name: "POST /api/security " + name, view: cspViewSecurity, live: cspLiveSecurity, seed: seed,
			edit: func() *httptest.ResponseRecorder { return ppDo(apiSecurity, "POST", "/api/security", body) }}
	}
	securityDoors := []cspDoor{
		securityDoor("ipFilterMode", map[string]any{"ipFilterMode": "allow"}, nil),
		securityDoor("ipAdd", map[string]any{"ipAdd": "198.51.100.7"}, nil),
		securityDoor("ipRemove", map[string]any{"ipRemove": "198.51.100.8"}, func(t *testing.T) {
			cspSeed(t, func() {
				if err := ipf.Add("198.51.100.8"); err != nil {
					t.Fatal(err)
				}
			})
		}),
		securityDoor("rateLimitRPM", map[string]any{"rateLimitRPM": 321}, nil),
		securityDoor("rateLimitExemptAdd", map[string]any{"rateLimitExemptAdd": "203.0.113.0/24"}, nil),
		securityDoor("rateLimitExemptDel", map[string]any{"rateLimitExemptDel": "203.0.113.9"}, func(t *testing.T) {
			cspSeed(t, func() {
				if err := rl.AddExemption("203.0.113.9"); err != nil {
					t.Fatal(err)
				}
			})
		}),
	}
	configDoors := []cspDoor{
		{name: "POST /api/fileblock", view: cspViewFileBlock, live: cspLiveFileBlock,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiFileblock, "POST", "/api/fileblock", map[string]any{"extension": ".cspx"})
			}},
		{name: "DELETE /api/fileblock?ext=", view: cspViewFileBlock, live: cspLiveFileBlock,
			seed: func(t *testing.T) { cspSeed(t, func() { fileBlocker.Add(".cspdel") }) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiFileblock, "DELETE", "/api/fileblock?ext=.cspdel", nil)
			}},
		{name: "POST /api/connlimit (cap)", view: cspViewConnCap, live: cspLiveConnCap,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiConnLimit, "POST", "/api/connlimit", map[string]any{"maxPerIP": 77})
			}},
		{name: "POST /api/otlp (configure)", view: cspViewOTLP, live: cspLiveOTLP,
			seed: func(t *testing.T) { t.Cleanup(ssrf.AllowLoopbackForTest()) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiOTLPConfig, "POST", "/api/otlp", map[string]any{"endpoint": "http://127.0.0.1:1/csp"})
			}},
		{name: "POST /api/otlp (disable)", view: cspViewOTLP, live: cspLiveOTLP,
			seed: func(t *testing.T) {
				cspSeed(t, func() { globalOTLP.Configure("http://127.0.0.1:1/csp-off", nil) })
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiOTLPConfig, "POST", "/api/otlp", map[string]any{"endpoint": ""})
			}},
		{name: "PUT /api/settings/default-auth-outcome", view: cspViewAuthOutcome, live: cspLiveAuthOutcome,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDefaultAuthOutcome, "PUT", "/api/settings/default-auth-outcome", map[string]any{"defaultAuthOutcome": "Exempt"})
			}},
	}
	clusterDoors := []cspDoor{
		{name: "POST /api/node-groups", view: cspViewNodeGroups, live: cspLiveNodeGroups,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiNodeGroups, "POST", "/api/node-groups", map[string]any{"name": "csp-group", "label_selector": map[string]string{"site": "a"}})
			}},
		{name: "DELETE /api/node-groups?name=", view: cspViewNodeGroups, live: cspLiveNodeGroups,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					if _, err := globalNodeGroups.Add(NodeGroup{Name: "csp-group-del", LabelSelector: map[string]string{"site": "b"}}); err != nil {
						t.Fatal(err)
					}
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiNodeGroups, "DELETE", "/api/node-groups?name=csp-group-del", nil)
			}},
		{name: "POST /api/cluster/bandwidth", view: cspViewBandwidth, live: cspLiveBandwidth,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBandwidthPolicies, "POST", "/api/cluster/bandwidth", map[string]any{"name": "csp-bw", "max_bytes_per_sec": 1 << 20, "label_selector": map[string]string{"site": "a"}})
			}},
		{name: "DELETE /api/cluster/bandwidth?name=", view: cspViewBandwidth, live: cspLiveBandwidth,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					if _, err := globalBandwidth.Add(BandwidthPolicy{Name: "csp-bw-del", MaxBytesPerSec: 1 << 20, LabelSelector: map[string]string{"site": "b"}}); err != nil {
						t.Fatal(err)
					}
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBandwidthPolicies, "DELETE", "/api/cluster/bandwidth?name=csp-bw-del", nil)
			}},
	}
	return slices.Concat(blocklistDoors, policyDoors, urlcatDoors, securityDoors, configDoors, clusterDoors,
		cspFeedDoors(), cspObjectDoors(), cspSecretDoors())
}

// cspFeedSyncer binds a fresh blocklist feed syncer to the live blocklist.
func cspFeedSyncer(t *testing.T) {
	t.Helper()
	ensureBlocklistStartupTestLogger(t)
	swapFeedSyncer(t, newBlocklistSyncer(bl))
	t.Cleanup(adminSettingsSaveWG.Wait) // runs before the restore above: a detached save reads blFeedSyncer
}

// cspFeedDoors: the blocklist-feed doors that change the blocklist itself
// (the feed CONFIGURATION is node-local: TestClusterSettingPublish_NodeLocalSettingsDoNotPublish).
func cspFeedDoors() []cspDoor {
	const feed = "https://feeds.example/csp-purge.txt"
	return []cspDoor{
		{name: "DELETE /api/blocklist/feed?purge=entries", view: cspViewBlocklist, live: cspLiveBlocklist,
			seed: func(t *testing.T) {
				cspFeedSyncer(t)
				blFeedSyncer.SetFeed(feed, 0)
				cspSeed(t, func() { bl.MergeFromLines([]string{"csp-feed-a.example"}, feed) })
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistFeed, "DELETE", "/api/blocklist/feed?purge=entries&url="+url.QueryEscape(feed), nil)
			}},
		{name: "POST /api/blocklist/feed/sync", view: cspViewBlocklist, live: cspLiveBlocklist,
			seed: func(t *testing.T) {
				cspFeedSyncer(t)
				allowLoopbackSSRF(t)
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte("csp-sync-a.example\ncsp-sync-b.example\n"))
				}))
				t.Cleanup(srv.Close)
				blFeedSyncer.SetFeed(srv.URL, 0)
				cspSyncURL = srv.URL
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistFeedSync, "POST", "/api/blocklist/feed/sync?url="+url.QueryEscape(cspSyncURL), nil)
			}},
	}
}

// cspSyncURL is the loopback feed the sync door's seed started (doors run
// sequentially, one subtest at a time).
var cspSyncURL string

func cspViewGroups(s ConfigSnapshot) string { return cspGroupSummary(s.CategoryGroups) }
func cspLiveGroups() string                 { return cspGroupSummary(globalCategoryGroups.List()) }
func cspGroupSummary(gs []CategoryGroup) string {
	out := make([]string, 0, len(gs))
	for i := range gs {
		out = append(out, gs[i].Name+"="+cspSorted(gs[i].Categories))
	}
	return cspSorted(out)
}
func cspViewDecrypt(s ConfigSnapshot) string { return cspDecryptSummary(s.DecryptionProfiles) }
func cspLiveDecrypt() string                 { return cspDecryptSummary(globalDecryptionProfiles.List()) }
func cspDecryptSummary(ps []DecryptionProfile) string {
	out := make([]string, 0, len(ps))
	for i := range ps {
		out = append(out, ps[i].Name+"="+ps[i].CertVerification)
	}
	return cspSorted(out)
}
func cspViewFileProfiles(s ConfigSnapshot) string { return cspFileProfileSummary(s.FileProfiles) }
func cspLiveFileProfiles() string {
	ps := globalProfileStore.List()
	out := make([]FileExtProfile, len(ps))
	for i, p := range ps {
		out[i] = *p
	}
	return cspFileProfileSummary(out)
}
func cspFileProfileSummary(ps []FileExtProfile) string {
	out := make([]string, 0, len(ps))
	for i := range ps {
		out = append(out, ps[i].Name+"="+cspSorted(ps[i].Extensions))
	}
	return cspSorted(out)
}

// cspObjectDoors: the shared policy objects the snapshot carries (category
// groups, decryption profiles, file profiles). Edits that rename an object
// rules reference already published (CLU-003); every other object edit did not.
func cspObjectDoors() []cspDoor {
	groupID := func(name string) string {
		if g := globalCategoryGroups.GetByName(name); g != nil {
			return g.ID
		}
		return "missing"
	}
	profID := func(name string) string {
		if p := globalDecryptionProfiles.GetByName(name); p != nil {
			return p.ID
		}
		return "missing"
	}
	seedFP := func(t *testing.T) {
		dcProfileStoreIsolate(t)
		cspSeed(t, func() {
			if _, err := globalProfileStore.Create("csp-fp", []string{".exe"}); err != nil {
				t.Fatal(err)
			}
		})
	}
	fpID := func() string {
		for _, p := range globalProfileStore.List() {
			if p.Name == "csp-fp" {
				return p.ID
			}
		}
		return "missing"
	}
	return []cspDoor{
		{name: "POST /api/category-groups", view: cspViewGroups, live: cspLiveGroups,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiCategoryGroups, "POST", "/api/category-groups", map[string]any{"name": "csp-group", "categories": []string{"gate-cat"}})
			}},
		{name: "PUT /api/category-groups (by name)", view: cspViewGroups, live: cspLiveGroups,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					catStore.ReplaceAll(append(catStore.All(), CategoryEntry{Name: "csp-cat2", Hosts: []string{"c2.example"}}))
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiCategoryGroups, "PUT", "/api/category-groups", map[string]any{"name": "gate-group", "categories": []string{"gate-cat", "csp-cat2"}})
			}},
		{name: "PUT /api/category-groups?id= (content, no rule rewritten)", view: cspViewGroups, live: cspLiveGroups,
			seed: func(t *testing.T) {
				cspSeed(t, func() {
					catStore.ReplaceAll(append(catStore.All(), CategoryEntry{Name: "csp-cat2", Hosts: []string{"c2.example"}}))
				})
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiCategoryGroups, "PUT", "/api/category-groups?id="+groupID("gate-group"), map[string]any{"name": "gate-group", "categories": []string{"csp-cat2"}})
			}},
		{name: "DELETE /api/category-groups?id=", view: cspViewGroups, live: cspLiveGroups,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiCategoryGroups, "DELETE", "/api/category-groups?id="+groupID("gate-group"), nil)
			}},
		{name: "DELETE /api/category-groups?name=", view: cspViewGroups, live: cspLiveGroups,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiCategoryGroups, "DELETE", "/api/category-groups?name=gate-group", nil)
			}},
		{name: "POST /api/decryption-profiles", view: cspViewDecrypt, live: cspLiveDecrypt,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDecryptionProfiles, "POST", "/api/decryption-profiles", map[string]any{"name": "csp-prof", "certVerification": "strict"})
			}},
		{name: "PUT /api/decryption-profiles (by name)", view: cspViewDecrypt, live: cspLiveDecrypt,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDecryptionProfiles, "PUT", "/api/decryption-profiles", map[string]any{"name": "gate-prof", "certVerification": "skip"})
			}},
		{name: "PUT /api/decryption-profiles?id= (content, no rule rewritten)", view: cspViewDecrypt, live: cspLiveDecrypt,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDecryptionProfiles, "PUT", "/api/decryption-profiles?id="+profID("gate-prof"), map[string]any{"name": "gate-prof", "certVerification": "strict"})
			}},
		{name: "DELETE /api/decryption-profiles?id=", view: cspViewDecrypt, live: cspLiveDecrypt,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDecryptionProfiles, "DELETE", "/api/decryption-profiles?id="+profID("gate-prof"), nil)
			}},
		{name: "DELETE /api/decryption-profiles?name=", view: cspViewDecrypt, live: cspLiveDecrypt,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiDecryptionProfiles, "DELETE", "/api/decryption-profiles?name=gate-prof", nil)
			}},
		{name: "POST /api/fileblock/profiles", view: cspViewFileProfiles, live: cspLiveFileProfiles,
			seed: func(t *testing.T) { dcProfileStoreIsolate(t); cspSeed(t, func() {}) },
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiFileblockProfiles, "POST", "/api/fileblock/profiles", map[string]any{"name": "csp-fp-new", "extensions": []string{".js"}})
			}},
		{name: "PUT /api/fileblock/profiles?id= (content, no rule rewritten)", view: cspViewFileProfiles, live: cspLiveFileProfiles,
			seed: seedFP,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiFileblockProfiles, "PUT", "/api/fileblock/profiles?id="+fpID(), map[string]any{"name": "csp-fp", "extensions": []string{".exe", ".msi"}})
			}},
		{name: "DELETE /api/fileblock/profiles?id=", view: cspViewFileProfiles, live: cspLiveFileProfiles,
			seed: seedFP,
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiFileblockProfiles, "DELETE", "/api/fileblock/profiles?id="+fpID(), nil)
			}},
	}
}

// cspSecretDoors: the shared session secret (ConfigSnapshot.SessionHMAC,
// served to enrolled data planes only).
func cspSecretDoors() []cspDoor {
	return []cspDoor{
		{name: "POST /api/session-secret", view: func(s ConfigSnapshot) string { return s.SessionHMAC },
			live: func() string { return hex.EncodeToString(session.SigningKey()) },
			seed: func(t *testing.T) {
				origDir, origKey := dataDir, session.SigningKey()
				dataDir = t.TempDir()
				t.Cleanup(func() { dataDir = origDir; session.SetSigningKey(origKey) })
				t.Cleanup(adminSettingsSaveWG.Wait) // drain detached saves before the restore
				cspSeed(t, func() { session.SetSigningKey(bytes.Repeat([]byte{0x11}, 32)) })
			},
			edit: func() *httptest.ResponseRecorder {
				return ppDo(apiSessionSecret, "POST", "/api/session-secret", map[string]any{"secret": strings.Repeat("ab", 32)})
			}},
	}
}

// TestClusterSettingPublish_EveryDoorPublishes: each door, through the real
// handler, on a control plane.
// cspViewExceptions / cspLiveExceptions compare the published exception set
// with the control plane's own.
func cspViewExceptions(s ConfigSnapshot) string {
	if s.BlocklistAlwaysAllowed == nil {
		return "<absent>"
	}
	return strings.Join(s.BlocklistAlwaysAllowed, ",")
}

func cspLiveExceptions() string { return strings.Join(bl.ListExceptions(), ",") }

// cspViewDPIBypass / cspLiveDPIBypass compare the published DPI bypass list
// with the control plane's own.
func cspViewDPIBypass(s ConfigSnapshot) string {
	if s.DPIBypassHosts == nil {
		return "<absent>"
	}
	return cspSorted(s.DPIBypassHosts)
}

func cspLiveDPIBypass() string { return cspSorted(dpiScanner.BypassHosts()) }

func TestClusterSettingPublish_EveryDoorPublishes(t *testing.T) {
	for _, d := range cspDoors() {
		t.Run(d.name, func(t *testing.T) {
			cspControlPlane(t)
			if d.seed != nil {
				d.seed(t)
			}
			cspWantPublished(t, d)
		})
	}
}

// ── node-local settings are NOT published (no invented sync) ─────────────────

// TestClusterSettingPublish_NodeLocalSettingsDoNotPublish pins the settings
// the registry records as node-local: ConfigSnapshot carries no field for
// them, so a change publishes nothing and data planes keep their own value.
//   - the Auth Exempt runtime kill switch (in-memory, authpolicy.go)
//
// The blocklist mode was listed here until F13: it is now carried by
// ConfigSnapshot.BlocklistMode and its door is in cspDoors. The blocklist
// exceptions were listed here until the CFG-001 owner decision of 2026-12-19
// made them control-plane owned: ConfigSnapshot.BlocklistAlwaysAllowed carries
// them and their doors are in cspDoors.
func TestClusterSettingPublish_NodeLocalSettingsDoNotPublish(t *testing.T) {
	const feed = "http://127.0.0.1:1/csp-feed.txt"
	feedSeed := func(t *testing.T) {
		cspFeedSyncer(t)
		allowLoopbackSSRF(t) // the upsert's inline SSRF guard
	}
	hasFeed := func() bool {
		for _, f := range blFeedSyncer.Feeds() {
			if f.URL == feed {
				return true
			}
		}
		return false
	}
	cases := []struct {
		name    string
		seed    func(t *testing.T)
		edit    func() *httptest.ResponseRecorder
		changed func() bool
	}{
		// The feed CONFIGURATION (blocklist_feeds row: admin-durable, not
		// cluster-synced). The entries a sync imports are snapshot-bound and
		// published by the sync and purge doors (cspFeedDoors).
		{"POST /api/blocklist/feed (feed config)", feedSeed,
			func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistFeed, "POST", "/api/blocklist/feed", map[string]any{"url": feed, "interval": "off"})
			},
			hasFeed},
		{"DELETE /api/blocklist/feed (config only, no purge)",
			func(t *testing.T) { feedSeed(t); blFeedSyncer.SetFeed(feed, 0) },
			func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklistFeed, "DELETE", "/api/blocklist/feed?url="+url.QueryEscape(feed), nil)
			},
			func() bool { return !hasFeed() }},
		{"PUT /api/authpolicy/killswitch", nil,
			func() *httptest.ResponseRecorder {
				return ppDo(apiAuthPolicyKillSwitch, "PUT", "/api/authpolicy/killswitch", map[string]any{"disabled": true})
			},
			authExemptDisabledRuntimeState},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cspControlPlane(t)
			if tc.seed != nil {
				tc.seed(t)
			}
			v0 := globalConfigStore.Version()
			if w := tc.edit(); w.Code >= 300 {
				t.Fatalf("handler answered %d: %s", w.Code, w.Body.String())
			}
			if !tc.changed() {
				t.Fatal("control: the node-local change did not apply")
			}
			if got := globalConfigStore.Version(); got != v0 {
				t.Errorf("a node-local setting published a snapshot (version %d → %d); it has no ConfigSnapshot field", v0, got)
			}
		})
	}
}

// ── only a control plane publishes ───────────────────────────────────────────

func TestClusterSettingPublish_OnlyOnAControlPlane(t *testing.T) {
	for _, role := range []string{"standalone", "data-plane"} {
		t.Run(role, func(t *testing.T) {
			cspControlPlane(t)
			ppSetRole(t, role)
			v0 := globalConfigStore.Version()
			w := ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"})
			if w.Code >= 300 || defaultPolicyAction() != "allow" {
				t.Fatalf("control: the local edit did not apply: %d %s", w.Code, w.Body.String())
			}
			if got := globalConfigStore.Version(); got != v0 {
				t.Errorf("a %s node published a settings change (version %d → %d)", role, v0, got)
			}
		})
	}
}

// ── durable consistency across a control-plane restart ───────────────────────

// cspArmStore gives the control plane a committed-snapshot store whose version
// counter persists at versionPath (CLU-002), and publishes its starting
// configuration, as activation does.
func cspArmStore(t *testing.T, versionPath string) {
	t.Helper()
	s := &ConfigStore{}
	s.armVersionPersistence(versionPath)
	globalConfigStore = s // ppControlPlane restores the original
	gcMarshalCache.reset()
	gcDeltaRemainderCache.reset()
	if err := publishCurrentConfigSnapshot(); err != nil {
		t.Fatalf("activation publish: %v", err)
	}
}

// cspRestart models a control-plane process restart: fresh in-memory owners at
// their boot defaults, the persisted state replayed by the boot loaders
// (blocklist file, applyAdminSecurity — LoadAdminSettings' own step for the
// default action and IP filter), then a fresh committed-snapshot store re-armed
// from the version file and the activation publish.
func cspRestart(t *testing.T, versionPath, blPath string) {
	t.Helper()
	adminSettingsSaveWG.Wait()
	setDefaultPolicyAction("deny")
	bindFreshAdmissionOwners(t)
	bl = blocklist.New()
	_ = bl.Load(blPath)
	raw, err := os.ReadFile(adminSettingsPath)
	if err != nil {
		t.Fatalf("read persisted admin settings: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode persisted admin settings: %v", err)
	}
	durRestoreRewriteLoadState(t) // applyAdminSecurity writes boot-time rewrite globals
	applyAdminSecurity(&s)
	cspArmStore(t, versionPath)
}

// cspPersisted reads the settings under test from disk.
func cspPersisted(t *testing.T, blPath string) (action, ips, hosts string) {
	t.Helper()
	adminSettingsSaveWG.Wait()
	raw, err := os.ReadFile(adminSettingsPath)
	if err != nil {
		t.Fatalf("read persisted admin settings: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("decode persisted admin settings: %v", err)
	}
	onDisk := blocklist.New()
	_ = onDisk.Load(blPath)
	return s.DefaultAction, cspSorted(s.IPFilterList), cspSorted(onDisk.List())
}

// cspAgree requires each setting to be the same persisted, enforced and
// published.
func cspAgree(t *testing.T, when, blPath string) {
	t.Helper()
	pAction, pIPs, pHosts := cspPersisted(t, blPath)
	served := cspServed(t)
	rows := []struct{ name, persisted, live, served string }{
		{"default action", pAction, defaultPolicyAction(), served.DefaultAction},
		{"IP list", pIPs, cspSorted(ipf.List()), cspSorted(served.IPList)},
		{"blocklist", pHosts, cspSorted(bl.List()), cspSorted(served.BlockedHosts)},
	}
	for _, r := range rows {
		if r.persisted != r.live || r.live != r.served {
			t.Errorf("%s: %s persisted=%q enforced=%q published=%q; all three must agree", when, r.name, r.persisted, r.live, r.served)
		}
	}
}

// TestClusterSettingPublish_DurableAcrossRestartAndCrash proves (a) and (c):
//
//  1. after accepted changes, each setting is the same persisted, enforced and
//     published — and again after a control-plane restart, at a version above
//     every earlier one (CLU-002);
//  2. a change applied and persisted whose publish never happened (refused
//     here: the process is about to die) is carried by the restarted control
//     plane's activation publish.
func TestClusterSettingPublish_DurableAcrossRestartAndCrash(t *testing.T) {
	blPath := cspControlPlane(t)
	versionPath := filepath.Join(t.TempDir(), cpConfigVersionFile)
	cspArmStore(t, versionPath)

	for _, w := range []*httptest.ResponseRecorder{
		ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"}),
		ppDo(apiSecurity, "POST", "/api/security", map[string]any{"ipFilterMode": "block", "ipAdd": "198.51.100.21"}),
		ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": "csp-restart.example"}),
	} {
		if w.Code >= 300 {
			t.Fatalf("edit: %d %s", w.Code, w.Body.String())
		}
	}
	cspAgree(t, "after the accepted changes", blPath)
	vBefore := globalConfigStore.Version()
	cspRestart(t, versionPath, blPath)
	if v := globalConfigStore.Version(); v <= vBefore {
		t.Errorf("restarted control plane published v%d, not above v%d it published before (CLU-002)", v, vBefore)
	}
	cspAgree(t, "after a control-plane restart", blPath)
	if defaultPolicyAction() != "allow" || !slices.Contains(bl.List(), "csp-restart.example") {
		t.Errorf("control: the restart did not replay the persisted change (default=%s)", defaultPolicyAction())
	}

	// The crash window: persisted, never published.
	vBefore = globalConfigStore.Version()
	prev := nodeLeadershipHeld
	nodeLeadershipHeld = func() bool { return false }
	w := ppDo(apiSecurity, "POST", "/api/security", map[string]any{"ipAdd": "198.51.100.22"})
	nodeLeadershipHeld = prev
	if w.Code >= 300 {
		t.Fatalf("crash-window edit: %d %s", w.Code, w.Body.String())
	}
	if got := cspServed(t).IPList; slices.Contains(got, "198.51.100.22") {
		t.Fatalf("control: the crash window must leave the fleet on the old value, served %v", got)
	}
	cspRestart(t, versionPath, blPath)
	if v := globalConfigStore.Version(); v <= vBefore {
		t.Errorf("restarted control plane published v%d, not above v%d", v, vBefore)
	}
	cspAgree(t, "after the crash and restart", blPath)
	if !slices.Contains(cspServed(t).IPList, "198.51.100.22") {
		t.Error("the restarted control plane did not publish the change persisted before the crash")
	}
}

// ── publication refused ──────────────────────────────────────────────────────

// cspCaptureAlerts records fired alert event names.
func cspCaptureAlerts(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	prev := fireAlert
	fireAlert = func(event string, _ AlertPayload) {
		mu.Lock()
		got = append(got, event)
		mu.Unlock()
	}
	t.Cleanup(func() { fireAlert = prev })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// cspWantRefusedSurfaced runs an accepted edit whose publish is refused and
// requires the documented outcome: the request is answered 2xx (the local,
// durable change stands, as for every other publisher), the answer carries the
// established cluster_publish_rejected fact, nothing is committed (the fleet
// stays on the last valid snapshot), and the split is never silent.
// cspRefusal is how a refused publish must be surfaced beyond the caller.
type cspRefusal int

const (
	// cspNotLatched: a start-up ordering refusal, not a rejected configuration.
	cspNotLatched cspRefusal = iota
	// cspLatchedNoPage: kept as LastPublishError but paging nothing, because
	// nothing is wrong with the configuration (refusePublishWithoutLeadership:
	// config_snapshot_rejected would send the operator to "reduce the
	// oversized collection").
	cspLatchedNoPage
	// cspLatchedPaged: a commit-time rejection, latched and paged.
	cspLatchedPaged
)

func cspWantRefusedSurfaced(t *testing.T, door string, edit func() *httptest.ResponseRecorder, want cspRefusal) {
	t.Helper()
	alerts := cspCaptureAlerts(t)
	v0, served0 := globalConfigStore.Version(), cspServed(t)
	w := edit()
	if w.Code >= 300 {
		t.Fatalf("%s: the local edit must stand when the publish is refused: %d %s", door, w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "cluster_publish_rejected") {
		t.Errorf("%s: a refused publish was not reported to the caller (%d %q)", door, w.Code, w.Body.String())
	}
	if got := globalConfigStore.Version(); got != v0 {
		t.Errorf("%s: a refused publish committed (version %d → %d)", door, v0, got)
	}
	if got := cspServed(t); got.Version != served0.Version {
		t.Errorf("%s: served version moved %d → %d", door, served0.Version, got.Version)
	}
	msg, _ := globalConfigStore.LastPublishError()
	if want != cspNotLatched && msg == "" {
		t.Errorf("%s: a refused publish left no LastPublishError for Diagnostics", door)
	}
	paged := slices.Contains(alerts(), "config_snapshot_rejected")
	switch {
	case want == cspLatchedPaged && !paged:
		t.Errorf("%s: a refused publish fired no config_snapshot_rejected alert (got %v)", door, alerts())
	case want != cspLatchedPaged && paged:
		t.Errorf("%s: a refusal that is not a rejected configuration paged config_snapshot_rejected", door)
	}
}

func TestClusterSettingPublish_RefusedPublishIsSurfacedAndConverges(t *testing.T) {
	t.Run("no leadership", func(t *testing.T) {
		blPath := cspControlPlane(t)
		prev := nodeLeadershipHeld
		nodeLeadershipHeld = func() bool { return false }
		t.Cleanup(func() { nodeLeadershipHeld = prev })
		cspWantRefusedSurfaced(t, "default action", func() *httptest.ResponseRecorder {
			return ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"})
		}, cspLatchedNoPage)
		if msg, _ := globalConfigStore.LastPublishError(); !strings.Contains(msg, "leadership") {
			t.Errorf("LastPublishError = %q, want the leadership refusal", msg)
		}
		if pAction, _, _ := cspPersisted(t, blPath); pAction != "allow" || defaultPolicyAction() != "allow" {
			t.Errorf("persisted=%q enforced=%q; the accepted change must stand locally", pAction, defaultPolicyAction())
		}
		// Leadership regained: the next publish converges the fleet and
		// clears the latch.
		nodeLeadershipHeld = prev
		if w := ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": "csp-next.example"}); w.Code >= 300 {
			t.Fatalf("next edit: %d %s", w.Code, w.Body.String())
		}
		if got := cspServed(t).DefaultAction; got != "allow" {
			t.Errorf("after leadership returned the next publish serves default %q, want allow", got)
		}
		if msg, _ := globalConfigStore.LastPublishError(); msg != "" {
			t.Errorf("a successful publish left LastPublishError=%q", msg)
		}
	})

	t.Run("over the wire budget", func(t *testing.T) {
		cspControlPlane(t)
		cspSeed(t, func() { bl.AddManualBulk([]string{"csp-cap.example"}) })
		prev := snapshotWireBudget
		snapshotWireBudget = 1
		t.Cleanup(func() { snapshotWireBudget = prev })
		// A 204 door: the refusal must still reach the caller.
		cspWantRefusedSurfaced(t, "blocklist delete", func() *httptest.ResponseRecorder {
			return ppDo(apiBlocklist, "DELETE", "/api/blocklist?host=csp-cap.example", nil)
		}, cspLatchedPaged)
		if slices.Contains(bl.List(), "csp-cap.example") {
			t.Error("the accepted removal must stand locally")
		}
		snapshotWireBudget = prev
		if err := publishCurrentConfigSnapshot(); err != nil {
			t.Fatalf("publish after the cap was lifted: %v", err)
		}
		if got := cspServed(t).BlockedHosts; slices.Contains(got, "csp-cap.example") {
			t.Errorf("after the cap was lifted the fleet is still served the removed host: %v", got)
		}
	})

	t.Run("before the stores have loaded", func(t *testing.T) {
		cspControlPlane(t)
		nlSetPhase(t, nodePhaseLoadingStores)
		// Not latched: a start-up ordering refusal, not a rejected
		// configuration (TestNodeLifecycle_PublishIsRefusedBeforeStoresLoadAndWithoutLeadership).
		cspWantRefusedSurfaced(t, "default action", func() *httptest.ResponseRecorder {
			return ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"})
		}, cspNotLatched)
		// The activation publish that follows the store load carries it.
		nodeLifecyclePhase.Store(int32(nodePhaseActivating))
		if err := publishCurrentConfigSnapshot(); err != nil {
			t.Fatalf("activation publish: %v", err)
		}
		if got := cspServed(t).DefaultAction; got != "allow" {
			t.Errorf("the activation publish serves default %q, want allow", got)
		}
	})
}

// ── concurrency ──────────────────────────────────────────────────────────────

// TestClusterSettingPublish_OverlappingEditCannotBeOverwritten: request A is
// about to commit its publish when request B changes another setting and
// publishes. A's commit loses the race and re-captures: the fleet is served
// both changes, never A's older capture at the higher version.
func TestClusterSettingPublish_OverlappingEditCannotBeOverwritten(t *testing.T) {
	cspControlPlane(t)
	ppDuringNextCommit(t, func() {
		if w := ppDo(apiSecurity, "POST", "/api/security", map[string]any{"ipAdd": "198.51.100.33"}); w.Code >= 300 {
			t.Errorf("second admin's edit: %d %s", w.Code, w.Body.String())
		}
	})
	if w := ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"}); w.Code >= 300 {
		t.Fatalf("first admin's edit: %d %s", w.Code, w.Body.String())
	}
	served := cspServed(t)
	if served.DefaultAction != "allow" || !slices.Contains(served.IPList, "198.51.100.33") {
		t.Errorf("after two overlapping edits data planes are served default=%q ips=%v; want allow and 198.51.100.33",
			served.DefaultAction, served.IPList)
	}
}

// TestClusterSettingPublish_ParallelEditsConverge: concurrent admins on
// different settings through the real handlers. When all have returned the
// fleet is served exactly what the control plane enforces, every request
// published exactly once, and none was rejected. Run under -race. Eight
// writers: a commit retries only when another writer committed, so at most
// seven retries — within the store's bounded attempts.
func TestClusterSettingPublish_ParallelEditsConverge(t *testing.T) {
	cspControlPlane(t)
	const n = 8
	v0 := globalConfigStore.Version()
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var w *httptest.ResponseRecorder
			switch i % 4 {
			case 0:
				w = ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": fmt.Sprintf("csp-par-%d.example", i)})
			case 1:
				w = ppDo(apiSecurity, "POST", "/api/security", map[string]any{"ipAdd": fmt.Sprintf("198.51.100.%d", 100+i)})
			case 2:
				w = ppDo(apiFileblock, "POST", "/api/fileblock", map[string]any{"extension": fmt.Sprintf(".par%d", i)})
			default:
				w = ppDo(apiSSLBypass, "POST", "/api/ssl-bypass", map[string]any{"pattern": fmt.Sprintf("*.par%d.example", i)})
			}
			codes[i] = w.Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c >= 300 {
			t.Fatalf("edit %d answered %d", i, c)
		}
	}
	if msg, _ := globalConfigStore.LastPublishError(); msg != "" {
		t.Fatalf("a publish was rejected under contention: %s", msg)
	}
	if got := globalConfigStore.Version() - v0; got != n {
		t.Errorf("%d edits advanced the committed version by %d, want %d", n, got, n)
	}
	served := cspServed(t)
	for _, d := range []struct{ name, served, live string }{
		{"blocklist", cspViewBlocklist(served), cspLiveBlocklist()},
		{"security", cspViewSecurity(served), cspLiveSecurity()},
		{"file block", cspViewFileBlock(served), cspLiveFileBlock()},
		{"ssl bypass", cspViewSSL(served), cspLiveSSL()},
	} {
		if d.served != d.live {
			t.Errorf("after %d parallel edits %s: data planes are served %q, the control plane enforces %q", n, d.name, d.served, d.live)
		}
	}
}

// ── data-plane convergence and ordering ──────────────────────────────────────

// cspDataPlane is a DataPlaneClient whose RPCs are answered by the real
// control-plane handlers (GetConfigDelta, GetConfig) in this process, and the
// poll that drives it. Call it before the first admin edit: it binds fresh
// admission owners (the apply mutates ipf/rl in place, RISK-030), which still
// equal the starting snapshot's empty IP filter and limiter.
//
// poll drains the control plane's detached admin-settings saves first: they
// read process globals the snapshot apply writes, and in this single-process
// model the two halves share them (on a real fleet they are two processes).
func cspDataPlane(t *testing.T) (dp *DataPlaneClient, poll func()) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	withDPLastGoodConfigTestGlobals(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	dp = &DataPlaneClient{}
	dp.callForTest = func(ctx context.Context, method string, req json.RawMessage) (json.RawMessage, error) {
		switch method {
		case methodGetConfigDelta:
			return (&controlPlaneServer{}).GetConfigDelta(ctx, req)
		case methodGetConfig:
			return (&controlPlaneServer{}).GetConfig(ctx, req)
		}
		return nil, fmt.Errorf("unexpected method %s", method)
	}
	poll = func() {
		adminSettingsSaveWG.Wait()
		dp.fetchAndApply(context.Background())
	}
	return dp, poll
}

// TestClusterSettingPublish_DataPlaneConvergesInOrder proves (e) and (f) on
// the real DP poll. The control plane and the "data plane" share this process,
// so after each admin edit the DP-side value is put back to what a separate
// data plane would still hold; the poll must then install the control plane's
// new value at a strictly higher version. Finally a stale answer carrying the
// first snapshot (a lagging standby, a replayed response) is not applied over
// the newer one.
func TestClusterSettingPublish_DataPlaneConvergesInOrder(t *testing.T) {
	cspControlPlane(t)
	dp, poll := cspDataPlane(t)
	poll()
	if dp.lastVersion.Load() != globalConfigStore.Version() {
		t.Fatalf("control: first poll applied v%d, committed v%d", dp.lastVersion.Load(), globalConfigStore.Version())
	}
	staleRaw, err := json.Marshal(globalConfigStore.Get())
	if err != nil {
		t.Fatal(err)
	}
	staleVersion := globalConfigStore.Version()
	steps := []struct {
		name    string
		edit    func() *httptest.ResponseRecorder
		dpLocal func() // the value a separate data plane still holds
		applied func() bool
	}{
		{"default action deny→allow",
			func() *httptest.ResponseRecorder {
				return ppDo(apiDefaultAction, "POST", "/api/default-action", map[string]any{"action": "allow"})
			},
			func() { setDefaultPolicyAction("deny") },
			func() bool { return defaultPolicyAction() == "allow" }},
		{"blocklist add",
			func() *httptest.ResponseRecorder {
				return ppDo(apiBlocklist, "POST", "/api/blocklist", map[string]any{"host": "csp-dp.example"})
			},
			func() { bl.Remove("csp-dp.example") },
			func() bool { return bl.IsBlocked("csp-dp.example") }},
		{"IP filter add",
			func() *httptest.ResponseRecorder {
				return ppDo(apiSecurity, "POST", "/api/security", map[string]any{"ipAdd": "198.51.100.55"})
			},
			func() { ipf.Remove("198.51.100.55") },
			func() bool { return slices.Contains(ipf.List(), "198.51.100.55") }},
		{"file block add",
			func() *httptest.ResponseRecorder {
				return ppDo(apiFileblock, "POST", "/api/fileblock", map[string]any{"extension": ".cspdp"})
			},
			func() { fileBlocker.Remove(".cspdp") },
			func() bool { return slices.Contains(fileBlocker.List(), ".cspdp") }},
	}
	for _, s := range steps {
		before := dp.lastVersion.Load()
		if w := s.edit(); w.Code >= 300 {
			t.Fatalf("%s: %d %s", s.name, w.Code, w.Body.String())
		}
		s.dpLocal()
		if s.applied() {
			t.Fatalf("%s: control — the data-plane value was not reset", s.name)
		}
		poll()
		if !s.applied() || dp.lastVersion.Load() <= before {
			t.Errorf("%s: after the admin change and a data-plane poll the data plane still enforces the old value (applied v%d, was v%d, committed v%d)",
				s.name, dp.lastVersion.Load(), before, globalConfigStore.Version())
			s.edit() // put the CP back on the new value for the next step's precondition
		}
	}

	newest := dp.lastVersion.Load()
	dp.callForTest = func(_ context.Context, method string, _ json.RawMessage) (json.RawMessage, error) {
		if method == methodGetConfigDelta {
			return nil, errors.New("delta unavailable")
		}
		return staleRaw, nil
	}
	poll()
	if dp.lastVersion.Load() != newest || defaultPolicyAction() != "allow" {
		t.Errorf("a stale v%d answer was applied over v%d (lastVersion v%d, default %q)", staleVersion, newest, dp.lastVersion.Load(), defaultPolicyAction())
	}
}
