package main

import (
	"encoding/json"
	"github.com/KidCarmi/Culvert/internal/ssrf"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// Independent-review finding: re-adding a control-plane entry as a manual block, then deleting it,
// removes the CP entry from enforcement on a managed DP.
func TestCFG001_BlocklistManualReAddCannotRemoveControlPlaneEntry(t *testing.T) {
	mdpIsolate(t, "data-plane")
	orig := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = orig })
	bl.ReplaceFeedEntries([]string{"cp-entry.example.com"})

	add := httptest.NewRecorder()
	apiBlocklist(add, mdpReq(t, http.MethodPost, "/api/blocklist", map[string]any{"host": "cp-entry.example.com"}))
	t.Logf("POST manual re-add of CP entry = %d %s", add.Code, strings.TrimSpace(add.Body.String()))

	del := httptest.NewRecorder()
	apiBlocklist(del, mdpReq(t, http.MethodDelete, "/api/blocklist?host=cp-entry.example.com", nil))
	t.Logf("DELETE CP entry after manual re-add = %d %s", del.Code, strings.TrimSpace(del.Body.String()))
	if !bl.IsBlocked("cp-entry.example.com") {
		t.Errorf("control-plane-supplied blocklist entry removed locally on a managed DP (DELETE=%d)", del.Code)
	}
}

// Independent-review finding: an import whose SaaS feed section would turn the feed off is accepted
// with 200 and silently not applied on a managed DP (base: 409).
func TestCFG001_ImportOnManagedDPRefusesFeedDisable(t *testing.T) {
	csrIsolateRollbackStores(t)
	mdpIsolate(t, "data-plane")
	origFeed := getSaaSFeedDurable()
	t.Cleanup(func() { setSaaSFeedDurable(origFeed) })
	setSaaSFeedDurable(saasFeedDurable{Managed: true, Enabled: true, URL: builtinSaaSFeedURL, Protocol: saasFeedProtocolV1, RefreshSeconds: 86400, SchemaVersion: saasStoreSchemaVersion})
	cur := captureConfigBackup()
	t.Logf("current capture: managed=%v enabled=%v url=%q proto=%q refresh=%d", cur.SaaSFeedManaged, cur.SaaSFeedEnabled, cur.SaaSFeedURL, cur.SaaSFeedProtocol, cur.SaaSFeedRefreshSeconds)

	file := map[string]any{
		"version":                configBackupVersion,
		"saasFeedManaged":        true,
		"saasFeedEnabled":        false,
		"saasFeedURL":            cur.SaaSFeedURL,
		"saasFeedProtocol":       cur.SaaSFeedProtocol,
		"saasFeedRefreshSeconds": cur.SaaSFeedRefreshSeconds,
	}
	rec := cfg001ImportOn(t, "?mode=merge", file)
	t.Logf("import = %d %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	if rec.Code != http.StatusConflict {
		t.Errorf("import that would disable the CP-governed feed on a managed DP = %d, want 409 (feed now enabled=%v)", rec.Code, getSaaSFeedDurable().Enabled)
	}
}

// Independent-review finding: a control-plane-published exclusion list in non-canonical form (as a CP
// config import stores it) makes every host/port change on the DP's
// /api/pac-config a 409, even when the operator re-sends the list unchanged.
func TestCFG001_PACHostChangeAcceptedForNonCanonicalPublishedExclusions(t *testing.T) {
	csrIsolateRollbackStores(t)
	mdpIsolate(t, "data-plane")
	// What SetFromPeer installs from a CP that imported this list raw.
	if err := pacStore.SetFromPeer(PACConfig{ProxyHost: "dp.example.com", ProxyPort: 3128, Exclusions: []string{"Intranet.Example.COM", "10.1.2.3/8"}}); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	apiPACConfig(get, mdpReq(t, http.MethodGet, "/api/pac-config", nil))
	var shown PACConfig
	_ = json.Unmarshal(get.Body.Bytes(), &shown)
	t.Logf("GET exclusions shown to the operator: %v", shown.Exclusions)

	shown.ProxyHost = "dp-new.example.com"
	rec := httptest.NewRecorder()
	apiPACConfig(rec, mdpReq(t, http.MethodPost, "/api/pac-config", shown))
	t.Logf("POST host-only change = %d %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	if rec.Code == http.StatusConflict {
		t.Errorf("host-only PAC change refused on a managed DP because the published exclusions are not in canonical form")
	}
}

// The conflict check follows import's own apply rule per section, both ways:
// a section import ignores (a non-canonical default action, POL-007; a feed
// section without a protocol; a non-positive rate limit) is not a conflict,
// and is not applied either.
func TestCFG001_ImportConflictFollowsImportsApplyRule(t *testing.T) {
	csrIsolateRollbackStores(t)
	csrSeedStateA()
	mdpIsolate(t, "data-plane")
	before := captureConfigBackup()
	origFeed := getSaaSFeedDurable()
	t.Cleanup(func() { setSaaSFeedDurable(origFeed) })

	file := map[string]any{
		"version":         configBackupVersion,
		"defaultAction":   "block",
		"saasFeedEnabled": true,
		"rateLimitRPM":    -5,
		"pacProxyHost":    "cfg001-rule-proxy.example.com",
	}
	rec := cfg001ImportOn(t, "?mode=merge", file)
	if rec.Code != http.StatusOK {
		t.Fatalf("import of sections import ignores = %d %q, want 200", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	after := captureConfigBackup()
	if after.DefaultAction != before.DefaultAction || after.RateLimitRPM != before.RateLimitRPM {
		t.Errorf("ignored sections changed: default action %q→%q, rate limit %d→%d",
			before.DefaultAction, after.DefaultAction, before.RateLimitRPM, after.RateLimitRPM)
	}
	if getSaaSFeedDurable() != origFeed {
		t.Errorf("a feed section without a protocol changed the feed: %+v", getSaaSFeedDurable())
	}
	if got := pacStore.Get().ProxyHost; got != "cfg001-rule-proxy.example.com" {
		t.Errorf("node-owned PAC host not imported: %q", got)
	}
}

// Independent-review finding: re-sending the published OTLP endpoint with a
// trailing "/" (Configure strips it) to change only the node's own export
// headers was refused as an endpoint change.
func TestCFG001_OTLPHeaderOnlyChangeAcceptedWithTrailingSlash(t *testing.T) {
	mdpIsolate(t, "data-plane")
	t.Cleanup(ssrf.AllowLoopbackForTest())
	prev, prevHeaders := globalOTLP.Endpoint(), globalOTLP.Headers()
	t.Cleanup(func() {
		globalOTLP.Configure(prev, prevHeaders)
		globalOTLPTraces.Configure(prev, prevHeaders)
		if prev == "" {
			globalOTLP.Stop()
			globalOTLPTraces.Stop()
		}
	})
	globalOTLP.Configure("http://127.0.0.1:1/cfg001", nil)
	rec := httptest.NewRecorder()
	apiOTLPConfig(rec, mdpReq(t, http.MethodPost, "/api/otlp", map[string]any{
		"endpoint": "http://127.0.0.1:1/cfg001/", "authHeaderName": "X-Cfg001", "authHeaderValue": "v",
	}))
	if rec.Code == http.StatusConflict {
		t.Errorf("header-only OTLP change with the published endpoint re-sent as %q refused: %q",
			"http://127.0.0.1:1/cfg001/", strings.TrimSpace(rec.Body.String()))
	}
}
