package main

// managed_dp_local_write_refusal_test.go — an enrolled (managed) Data Plane
// refuses a local admin write of state the Control Plane distributes in
// ConfigSnapshot, with the established 409 BEFORE any change (the F3a-2 /
// 2E-A-2 §4 posture of the DPI, domain-allowlist, SaaS-feed and PAC doors).
//
// The DP applies a snapshot only when its version is newer than the last one
// it applied, so a local edit of a CP-owned field used to persist on the node
// (admin_settings.json or the owner's store) and silently diverge from the
// fleet until the CP next published — then vanish without trace. Each door
// below is driven through its real handler on a managed DP (409, state and
// files unchanged, no audit entry, no configuration version) and, as a
// control, on a standalone node (accepted). Fields the snapshot does NOT
// carry stay editable on a DP: the network door's ui_sans and
// trusted_proxy_cidrs, and the connection limiter's on/off flag (CHAOS-112).
//
// Enrollment is faked the established way (swapClusterRole sets the cluster
// role isManagedDataPlane reads); the audit ring is swapped per test, so "no
// audit entry" is an exact check rather than a bounded-ring length delta.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/audit"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/fileblock"
)

// mdpReq builds an admin-role request; body nil sends no body.
func mdpReq(t *testing.T, method, target string, body any) *http.Request {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, rd)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.18.231.7:4711"
	return adminCtx(r)
}

// mdpIsolate binds the cluster role, a fresh audit ring, a private
// configuration-version store and a private admin-settings path (not yet
// created). It returns that path.
func mdpIsolate(t *testing.T, role string) (settingsPath string) {
	t.Helper()
	swapClusterRole(t, role)
	t.Cleanup(audit.SwapRingForTest())
	snapshotConfigVersionsDir(t)
	settingsPath = filepath.Join(t.TempDir(), "admin_settings.json")
	swapAdminSettingsPath(t, settingsPath)
	return settingsPath
}

// mdpFileBytes returns the file's content, or nil when it does not exist.
func mdpFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp file
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return raw
}

// mdpAssertRefused checks the established refusal and that nothing reached
// the audit ring, the version store or the given file (whose content before
// the request was before; nil = absent).
func mdpAssertRefused(t *testing.T, rec *httptest.ResponseRecorder, file string, before []byte) {
	t.Helper()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "control-plane managed") {
		t.Errorf("managed-DP local write = %d %q, want the established 409 control-plane-managed refusal",
			rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	adminSettingsSaveWG.Wait()
	if got := auditGet(); len(got) != 0 {
		t.Errorf("a refused write must leave no audit entry; got %d, first action %q", len(got), got[0].Action)
	}
	if v := configVersions.List(); len(v) != 0 {
		t.Errorf("a refused write must save no configuration version; got %d (%q)", len(v), v[0].Action)
	}
	if file != "" && !bytes.Equal(mdpFileBytes(t, file), before) {
		t.Errorf("a refused write must persist nothing: %s changed", filepath.Base(file))
	}
}

func mdpAuditHasAction(action string) bool {
	entries := auditGet()
	for i := range entries {
		if entries[i].Action == action {
			return true
		}
	}
	return false
}

// ── POST /api/security: ip_filter_mode, ip_list, rate_limit_rpm,
// rate_limit_exempt — every field is ClusterSynced ──────────────────────────

func TestManagedDP_RefusesLocalSecurityWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"disable rate limit", map[string]any{"rateLimitRPM": 0}},
		{"change rate limit", map[string]any{"rateLimitRPM": 5}},
		{"add exemption", map[string]any{"rateLimitExemptAdd": "198.51.100.0/24"}},
		{"flip ip filter mode", map[string]any{"ipFilterMode": "allow"}},
		{"add ip filter entry", map[string]any{"ipAdd": "198.51.100.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			durIsolateCommon(t)
			settings := mdpIsolate(t, "data-plane")
			rl.Configure(600, time.Minute)
			ipf.SetMode("block")

			rec := httptest.NewRecorder()
			apiSecurityRoute(rec, mdpReq(t, http.MethodPost, "/api/security", tc.body))
			mdpAssertRefused(t, rec, settings, nil)
			if !rl.Enabled() || rl.Limit() != 600 || len(rl.ListExemptions()) != 0 {
				t.Errorf("refused write changed the rate limiter: enabled=%v limit=%d exempt=%v",
					rl.Enabled(), rl.Limit(), rl.ListExemptions())
			}
			if ipf.Mode() != "block" || len(ipf.List()) != 0 {
				t.Errorf("refused write changed the IP filter: mode=%q list=%v", ipf.Mode(), ipf.List())
			}
		})
	}
}

// Moved from the admin-access audit reproduction (A4): the rate-limit write
// next to the DPI door that already refused on the same node.
func TestManagedDP_RefusesLocalRateLimitWriteLikeDPIDoor(t *testing.T) {
	durIsolateCommon(t)
	mdpIsolate(t, "data-plane")
	snapshotDPIScanner(t)
	rl.Configure(600, time.Minute)

	rec := httptest.NewRecorder()
	apiSecurityRoute(rec, mdpReq(t, http.MethodPost, "/api/security", map[string]any{"rateLimitRPM": 0}))
	if rec.Code != http.StatusConflict || !rl.Enabled() {
		t.Errorf("managed DP accepted a local rate-limit write: status=%d enabled=%v limit=%d (want 409, limiter untouched, as the DPI door does)",
			rec.Code, rl.Enabled(), rl.Limit())
	}

	// Control: the DPI door on the same node refuses.
	ctl := httptest.NewRecorder()
	apiContentScan(ctl, mdpReq(t, http.MethodPost, "/api/content-scan", map[string]any{"pattern": "mdpdpi[0-9]{6}"}))
	if ctl.Code != http.StatusConflict {
		t.Fatalf("control: DPI door answered %d on a managed DP, want 409", ctl.Code)
	}
}

func TestManagedDP_StandaloneAcceptsSecurityWrite(t *testing.T) {
	durIsolateCommon(t)
	settings := mdpIsolate(t, "standalone")
	rl.Configure(600, time.Minute)

	rec := httptest.NewRecorder()
	apiSecurityRoute(rec, mdpReq(t, http.MethodPost, "/api/security", map[string]any{"rateLimitRPM": 0}))
	if rec.Code != http.StatusOK {
		t.Fatalf("standalone security write = %d %q, want 200", rec.Code, rec.Body.String())
	}
	if rl.Enabled() {
		t.Error("standalone security write did not apply")
	}
	if mdpFileBytes(t, settings) == nil || !mdpAuditHasAction("security.update") {
		t.Error("standalone security write must persist and audit")
	}
}

// ── POST /api/settings/network: base_url and trust_forwarded_headers are
// ClusterSynced; ui_sans and trusted_proxy_cidrs are node-local ────────────

func mdpRestoreNetwork(t *testing.T) {
	t.Helper()
	prevSANs := uiExtraSANs
	prevTP := ListTrustedProxyCIDRs()
	t.Cleanup(func() {
		uiExtraSANs = prevSANs
		_ = SetTrustedProxyCIDRs(prevTP)
	})
}

func mdpNetworkBody(baseURL string, trust bool, sans, proxies []string) map[string]any {
	return map[string]any{"base_url": baseURL, "ui_sans": sans,
		"trust_forwarded_headers": trust, "trusted_proxy_cidrs": proxies}
}

// Moved from the admin-access audit reproduction (A4).
func TestManagedDP_RefusesLocalTrustForwardedWrite(t *testing.T) {
	durIsolateCommon(t)
	mdpRestoreNetwork(t)
	settings := mdpIsolate(t, "data-plane")
	trustForwardedHeaders = false
	proxyExternalBaseURL = ""

	rec := httptest.NewRecorder()
	apiNetworkSettings(rec, mdpReq(t, http.MethodPost, "/api/settings/network",
		mdpNetworkBody("", true, []string{}, []string{})))
	mdpAssertRefused(t, rec, settings, nil)
	if trustForwardedHeaders {
		t.Error("managed DP accepted a local trust_forwarded_headers=true write")
	}
}

func TestManagedDP_RefusesLocalBaseURLWrite(t *testing.T) {
	durIsolateCommon(t)
	mdpRestoreNetwork(t)
	settings := mdpIsolate(t, "data-plane")
	trustForwardedHeaders = false
	proxyExternalBaseURL = "https://fleet.example"
	uiExtraSANs = nil

	rec := httptest.NewRecorder()
	apiNetworkSettings(rec, mdpReq(t, http.MethodPost, "/api/settings/network",
		mdpNetworkBody("https://dp-local.example", false, []string{"dp-ui.example"}, []string{})))
	mdpAssertRefused(t, rec, settings, nil)
	if proxyExternalBaseURL != "https://fleet.example" {
		t.Errorf("refused write changed base_url to %q", proxyExternalBaseURL)
	}
	if len(uiExtraSANs) != 0 {
		t.Errorf("a refused request must apply none of its fields; ui_sans=%v", uiExtraSANs)
	}
}

// Node-local fields stay editable on a managed DP when the CP-owned fields
// are resubmitted unchanged (what the settings panel sends); a trailing slash
// on the base URL is the same stored value.
func TestManagedDP_NetworkNodeLocalFieldsStayEditable(t *testing.T) {
	durIsolateCommon(t)
	mdpRestoreNetwork(t)
	settings := mdpIsolate(t, "data-plane")
	trustForwardedHeaders = true
	proxyExternalBaseURL = "https://fleet.example"

	rec := httptest.NewRecorder()
	apiNetworkSettings(rec, mdpReq(t, http.MethodPost, "/api/settings/network",
		mdpNetworkBody("https://fleet.example/", true, []string{"dp-ui.example"}, []string{"10.231.0.0/16"})))
	if rec.Code != http.StatusOK {
		t.Fatalf("node-local network edit on a managed DP = %d %q, want 200", rec.Code, rec.Body.String())
	}
	if !slices.Equal(uiExtraSANs, []string{"dp-ui.example"}) {
		t.Errorf("ui_sans not applied: %v", uiExtraSANs)
	}
	if got := ListTrustedProxyCIDRs(); !slices.Equal(got, []string{"10.231.0.0/16"}) {
		t.Errorf("trusted_proxy_cidrs not applied: %v", got)
	}
	if proxyExternalBaseURL != "https://fleet.example" || !trustForwardedHeaders {
		t.Errorf("CP-owned fields must be unchanged: base=%q trust=%v", proxyExternalBaseURL, trustForwardedHeaders)
	}
	if mdpFileBytes(t, settings) == nil || !mdpAuditHasAction("settings.network") {
		t.Error("node-local network edit must persist and audit")
	}
}

func TestManagedDP_StandaloneAcceptsNetworkWrite(t *testing.T) {
	durIsolateCommon(t)
	mdpRestoreNetwork(t)
	mdpIsolate(t, "standalone")
	trustForwardedHeaders = false
	proxyExternalBaseURL = ""

	rec := httptest.NewRecorder()
	apiNetworkSettings(rec, mdpReq(t, http.MethodPost, "/api/settings/network",
		mdpNetworkBody("https://standalone.example", true, []string{}, []string{})))
	if rec.Code != http.StatusOK || !trustForwardedHeaders || proxyExternalBaseURL != "https://standalone.example" {
		t.Fatalf("standalone network write = %d (trust=%v base=%q), want 200 and applied",
			rec.Code, trustForwardedHeaders, proxyExternalBaseURL)
	}
}

// ── POST /api/connlimit: the cap (max_conns_per_ip) is ClusterSynced; the
// on/off flag is node-local (CHAOS-112) ──────────────────────────────────────

func TestManagedDP_RefusesLocalConnLimitCapWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"enable at another cap", map[string]any{"enabled": true, "maxPerIP": 10}},
		{"cap only", map[string]any{"maxPerIP": 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshotConnAndRateLimitGlobals(t)
			settings := mdpIsolate(t, "data-plane")
			connLimiter.SetMaxPerIP(50)

			rec := httptest.NewRecorder()
			apiConnLimit(rec, mdpReq(t, http.MethodPost, "/api/connlimit", tc.body))
			mdpAssertRefused(t, rec, settings, nil)
			if connLimiter.MaxPerIP() != 50 || connLimiter.Enabled() {
				t.Errorf("refused write changed the limiter: cap=%d enabled=%v", connLimiter.MaxPerIP(), connLimiter.Enabled())
			}
		})
	}
}

// The node-local flag stays editable on a managed DP: on at the fleet's cap,
// and off (a disable never touches the cap, whatever maxPerIP says).
func TestManagedDP_ConnLimitEnablementStaysEditable(t *testing.T) {
	snapshotConnAndRateLimitGlobals(t)
	mdpIsolate(t, "data-plane")
	connLimiter.SetMaxPerIP(50)

	rec := httptest.NewRecorder()
	apiConnLimit(rec, mdpReq(t, http.MethodPost, "/api/connlimit", map[string]any{"enabled": true, "maxPerIP": 50}))
	if rec.Code != http.StatusOK || !connLimiter.Enabled() || connLimiter.MaxPerIP() != 50 {
		t.Fatalf("enable at the fleet cap on a managed DP = %d (enabled=%v cap=%d), want 200 enabled at 50",
			rec.Code, connLimiter.Enabled(), connLimiter.MaxPerIP())
	}
	rec = httptest.NewRecorder()
	apiConnLimit(rec, mdpReq(t, http.MethodPost, "/api/connlimit", map[string]any{"enabled": false, "maxPerIP": 10}))
	if rec.Code != http.StatusOK || connLimiter.Enabled() || connLimiter.MaxPerIP() != 50 {
		t.Fatalf("disable on a managed DP = %d (enabled=%v cap=%d), want 200 disabled, cap kept",
			rec.Code, connLimiter.Enabled(), connLimiter.MaxPerIP())
	}
}

func TestManagedDP_StandaloneAcceptsConnLimitCapWrite(t *testing.T) {
	snapshotConnAndRateLimitGlobals(t)
	mdpIsolate(t, "standalone")
	connLimiter.SetMaxPerIP(50)

	rec := httptest.NewRecorder()
	apiConnLimit(rec, mdpReq(t, http.MethodPost, "/api/connlimit", map[string]any{"enabled": true, "maxPerIP": 10}))
	if rec.Code != http.StatusOK || connLimiter.MaxPerIP() != 10 || !connLimiter.Enabled() {
		t.Fatalf("standalone cap write = %d (enabled=%v cap=%d), want 200 enabled at 10",
			rec.Code, connLimiter.Enabled(), connLimiter.MaxPerIP())
	}
}

// ── /api/fileblock: file_block_extensions is ClusterSynced ─────────────────

func mdpSwapFileBlocker(t *testing.T) {
	t.Helper()
	orig := fileBlocker
	fileBlocker = fileblock.NewBlocker()
	t.Cleanup(func() { fileBlocker = orig })
	fileBlocker.ReplaceAllFromPeer([]string{".exe"}) // the CP-pushed set
}

// Moved from the traffic-settings audit reproduction (D3): the DP stopped
// blocking .exe while the CP and every other node still blocked it.
func TestManagedDP_RefusesLocalFileBlockRemoval(t *testing.T) {
	mdpIsolate(t, "data-plane")
	mdpSwapFileBlocker(t)

	rec := httptest.NewRecorder()
	apiFileblock(rec, mdpReq(t, http.MethodDelete, "/api/fileblock?ext=.exe", nil))
	mdpAssertRefused(t, rec, "", nil)
	if fileBlocker.CheckExt(".exe") == "" {
		t.Error("managed DP stopped blocking .exe on a local edit; the CP-owned set still blocks it")
	}
}

func TestManagedDP_RefusesLocalFileBlockAdd(t *testing.T) {
	mdpIsolate(t, "data-plane")
	mdpSwapFileBlocker(t)

	rec := httptest.NewRecorder()
	apiFileblock(rec, mdpReq(t, http.MethodPost, "/api/fileblock", map[string]any{"extension": ".mdplocal"}))
	mdpAssertRefused(t, rec, "", nil)
	if fileBlocker.CheckExt(".mdplocal") != "" {
		t.Error("refused write added a local extension")
	}
}

func TestManagedDP_StandaloneAcceptsFileBlockWrite(t *testing.T) {
	mdpIsolate(t, "standalone")
	mdpSwapFileBlocker(t)

	rec := httptest.NewRecorder()
	apiFileblock(rec, mdpReq(t, http.MethodPost, "/api/fileblock", map[string]any{"extension": ".mdpctl"}))
	if rec.Code != http.StatusOK || fileBlocker.CheckExt(".mdpctl") == "" {
		t.Fatalf("standalone file-block add = %d %q, want 200 and applied", rec.Code, rec.Body.String())
	}
}

// ── /api/fileblock/profiles: file_profiles is ClusterSynced ─────────────────

func mdpSwapProfileStore(t *testing.T) (path, id string) {
	t.Helper()
	orig := globalProfileStore
	fresh := &FileProfileStore{}
	path = filepath.Join(t.TempDir(), "profiles.json")
	if err := fresh.Load(path); err != nil {
		t.Fatalf("seed profile store: %v", err)
	}
	globalProfileStore = fresh
	t.Cleanup(func() { globalProfileStore = orig })
	p, err := fresh.CreateFenced("", "mdp-fleet-profile", []string{".exe"})
	if err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	return path, p.ID
}

// mdpProfileView projects the profile set to comparable content.
func mdpProfileView() []string {
	var out []string
	for _, p := range globalProfileStore.List() {
		out = append(out, p.ID+"|"+p.Name+"|"+strings.Join(p.Extensions, ","))
	}
	slices.Sort(out)
	return out
}

func TestManagedDP_RefusesLocalFileProfileWrites(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		body           any
	}{
		{http.MethodPost, "/api/fileblock/profiles", map[string]any{"name": "mdp-local", "extensions": []string{".bat"}}},
		{http.MethodPut, "/api/fileblock/profiles?id=", map[string]any{"name": "mdp-renamed", "extensions": []string{".bat"}}},
		{http.MethodDelete, "/api/fileblock/profiles?id=", nil},
	} {
		t.Run(tc.method, func(t *testing.T) {
			mdpIsolate(t, "data-plane")
			path, id := mdpSwapProfileStore(t)
			before := mdpFileBytes(t, path)
			beforeView := mdpProfileView()
			target := tc.target
			if strings.HasSuffix(target, "=") {
				target += id
			}

			rec := httptest.NewRecorder()
			apiFileblockProfiles(rec, mdpReq(t, tc.method, target, tc.body))
			mdpAssertRefused(t, rec, path, before)
			if got := mdpProfileView(); !slices.Equal(got, beforeView) {
				t.Errorf("refused write changed the profile set: %v, was %v", got, beforeView)
			}
		})
	}
}

func TestManagedDP_StandaloneAcceptsFileProfileWrite(t *testing.T) {
	mdpIsolate(t, "standalone")
	mdpSwapProfileStore(t)
	before := len(globalProfileStore.List())

	rec := httptest.NewRecorder()
	apiFileblockProfiles(rec, mdpReq(t, http.MethodPost, "/api/fileblock/profiles",
		map[string]any{"name": "mdp-standalone", "extensions": []string{".bat"}}))
	if rec.Code != http.StatusOK || len(globalProfileStore.List()) != before+1 {
		t.Fatalf("standalone profile create = %d %q, want 200 and applied", rec.Code, rec.Body.String())
	}
}

// ── /api/rewrite: rewrite_rules is ClusterSynced (follower semantics) ───────

func mdpRewriteEnv(t *testing.T) (stableID string) {
	t.Helper()
	restore := rewriter.Snapshot()
	t.Cleanup(restore)
	t.Cleanup(clearRewriteIdentityDegraded)
	rewriter.SetRules(nil)
	if err := installRewriteRulesDurable([]RewriteRule{{Host: "mdp-fleet.example",
		ReqSet: map[string]string{"X-Fleet": "1"}}}); err != nil {
		t.Fatalf("seed rewrite set: %v", err)
	}
	rules := rewriter.List()
	if len(rules) != 1 {
		t.Fatalf("seed: %d rule(s)", len(rules))
	}
	return rules[0].StableID
}

func TestManagedDP_RefusesLocalRewriteWrites(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		body           any
	}{
		{http.MethodPost, "/api/rewrite", map[string]any{"host": "mdp-local.example", "req_set": map[string]string{"X-L": "1"}}},
		{http.MethodDelete, "/api/rewrite?stableId=", nil},
	} {
		t.Run(tc.method, func(t *testing.T) {
			settings := mdpIsolate(t, "standalone") // seed as a writer, then enrol
			id := mdpRewriteEnv(t)
			swapClusterRole(t, "data-plane")
			before := mdpFileBytes(t, settings)
			target := tc.target
			if strings.HasSuffix(target, "=") {
				target += id
			}

			rec := httptest.NewRecorder()
			apiRewrite(rec, mdpReq(t, tc.method, target, tc.body))
			mdpAssertRefused(t, rec, settings, before)
			if got := rewriter.List(); len(got) != 1 || got[0].StableID != id {
				t.Errorf("refused write changed the rewrite set: %+v", got)
			}
		})
	}
}

func TestManagedDP_StandaloneAcceptsRewriteWrite(t *testing.T) {
	mdpIsolate(t, "standalone")
	mdpRewriteEnv(t)

	rec := httptest.NewRecorder()
	apiRewrite(rec, mdpReq(t, http.MethodPost, "/api/rewrite",
		map[string]any{"host": "mdp-standalone.example", "req_set": map[string]string{"X-S": "1"}}))
	if rec.Code != http.StatusOK || len(rewriter.List()) != 2 {
		t.Fatalf("standalone rewrite add = %d %q, want 200 and applied", rec.Code, rec.Body.String())
	}
}

// ── /api/decryption-profiles: decryption_profiles is ClusterSynced ─────────

func mdpSwapDecryptionProfiles(t *testing.T) (id string) {
	t.Helper()
	prev := globalDecryptionProfiles
	globalDecryptionProfiles = decryptprofile.New()
	t.Cleanup(func() { globalDecryptionProfiles = prev })
	p, err := globalDecryptionProfiles.Add(DecryptionProfile{Name: "mdp-fleet-dec", CertVerification: "strict"})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return p.ID
}

func TestManagedDP_RefusesLocalDecryptionProfileWrites(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		body           any
	}{
		{http.MethodPost, "/api/decryption-profiles", map[string]any{"name": "mdp-local-dec"}},
		{http.MethodPut, "/api/decryption-profiles?id=", map[string]any{"name": "mdp-fleet-dec", "certVerification": "skip"}},
		{http.MethodDelete, "/api/decryption-profiles?id=", nil},
	} {
		t.Run(tc.method, func(t *testing.T) {
			mdpIsolate(t, "data-plane")
			id := mdpSwapDecryptionProfiles(t)
			target := tc.target
			if strings.HasSuffix(target, "=") {
				target += id
			}

			rec := httptest.NewRecorder()
			apiDecryptionProfiles(rec, mdpReq(t, tc.method, target, tc.body))
			mdpAssertRefused(t, rec, "", nil)
			got := globalDecryptionProfiles.List()
			if len(got) != 1 || got[0].Name != "mdp-fleet-dec" || got[0].CertVerification != "strict" {
				t.Errorf("refused write changed the decryption profile set: %+v", got)
			}
		})
	}
}

func TestManagedDP_StandaloneAcceptsDecryptionProfileWrite(t *testing.T) {
	mdpIsolate(t, "standalone")
	mdpSwapDecryptionProfiles(t)

	rec := httptest.NewRecorder()
	apiDecryptionProfiles(rec, mdpReq(t, http.MethodPost, "/api/decryption-profiles",
		map[string]any{"name": "mdp-standalone-dec"}))
	if rec.Code != http.StatusOK || len(globalDecryptionProfiles.List()) != 2 {
		t.Fatalf("standalone decryption profile create = %d %q, want 200 and applied", rec.Code, rec.Body.String())
	}
}

// ── /api/idp, /api/idp/{id}: idp_profiles is ClusterSynced (the DP apply
// replaces the whole registry) ──────────────────────────────────────────────

// mdpLDAPProfile is a valid, DISABLED LDAP profile: installing it compiles no
// live provider, so it neither establishes the process-wide proxy
// authentication posture nor audits.
func mdpLDAPProfile(id, name string) *IdPProfile {
	p := ldapTestProfile(id, name)
	p.Enabled = false
	return p
}

func TestManagedDP_RefusesLocalIdPProfileWrites(t *testing.T) {
	const id = "mdp-fleet-ldap"
	for _, tc := range []struct {
		method, target string
		body           any
	}{
		{http.MethodPost, "/api/idp", mdpLDAPProfile("mdp-local-ldap", "DP local")},
		{http.MethodPut, "/api/idp/" + id, mdpLDAPProfile(id, "DP renamed")},
		{http.MethodDelete, "/api/idp/" + id, nil},
	} {
		t.Run(tc.method, func(t *testing.T) {
			mdpIsolate(t, "data-plane")
			reg := swapIdPRegistry(t, mdpLDAPProfile(id, "Fleet LDAP"))

			rec := httptest.NewRecorder()
			req := mdpReq(t, tc.method, tc.target, tc.body)
			if tc.target == "/api/idp" {
				apiIdPList(rec, req)
			} else {
				apiIdPRouter(rec, req)
			}
			mdpAssertRefused(t, rec, "", nil)
			all := reg.All()
			if len(all) != 1 || all[0].ID != id || all[0].Name != "Fleet LDAP" {
				t.Errorf("refused write changed the IdP registry: %d profile(s)", len(all))
			}
		})
	}
}

func TestManagedDP_StandaloneAcceptsIdPProfileWrite(t *testing.T) {
	const id = "mdp-standalone-ldap"
	mdpIsolate(t, "standalone")
	reg := swapIdPRegistry(t, mdpLDAPProfile(id, "Standalone LDAP"))

	rec := httptest.NewRecorder()
	apiIdPRouter(rec, mdpReq(t, http.MethodDelete, "/api/idp/"+id, nil))
	if rec.Code != http.StatusNoContent || reg.Get(id) != nil {
		t.Fatalf("standalone IdP delete = %d %q, want 204 and applied", rec.Code, rec.Body.String())
	}
}

// The production route reaches the guard: /api/security is served by
// apiSecurityRoute through registerSecurityRoutes, so a managed data plane
// refuses the POST however the request arrives at the mux.
func TestManagedDP_SecurityRouteIsWiredThroughTheMux(t *testing.T) {
	durIsolateCommon(t)
	settings := mdpIsolate(t, "data-plane")
	rl.Configure(600, time.Minute)

	mux := http.NewServeMux()
	registerSecurityRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, mdpReq(t, http.MethodPost, "/api/security", map[string]any{"rateLimitRPM": 0}))
	mdpAssertRefused(t, rec, settings, nil)
	if !rl.Enabled() || rl.Limit() != 600 {
		t.Errorf("the mux's /api/security changed the rate limiter on a managed DP: enabled=%v limit=%d", rl.Enabled(), rl.Limit())
	}
}

// The role check comes before the data-plane refusal: a viewer gets 403, not
// a 409 that would describe the node's cluster role to a caller who may not
// write. GET is never refused.
func TestManagedDP_SecurityRouteChecksRoleFirstAndServesGET(t *testing.T) {
	durIsolateCommon(t)
	mdpIsolate(t, "data-plane")

	rec := httptest.NewRecorder()
	apiSecurityRoute(rec, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/security", strings.NewReader(`{"rateLimitRPM":0}`))))
	if rec.Code != http.StatusForbidden {
		t.Errorf("viewer POST on a managed DP answered %d, want 403", rec.Code)
	}
	get := httptest.NewRecorder()
	apiSecurityRoute(get, viewerCtx(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/security", http.NoBody)))
	if get.Code != http.StatusOK {
		t.Errorf("viewer GET on a managed DP answered %d, want 200", get.Code)
	}
}

// The legacy-LDAP import creates an IdP profile, so it is an IdP create door
// like POST /api/idp: refused on a managed data plane before the registry,
// the audit or a publish changes.
func TestManagedDP_RefusesLegacyLDAPImport(t *testing.T) {
	mdpIsolate(t, "data-plane")
	reg := swapIdPRegistry(t)
	withLegacyLDAPYAML(t, &LDAPConfig{URL: "ldaps://legacy.corp.example:636", BaseDN: "DC=legacy,DC=example", UserFilter: "(uid=%s)"})

	rec := httptest.NewRecorder()
	apiIdPLegacyLDAPImport(rec, mdpReq(t, http.MethodPost, "/api/idp/legacy-ldap/import", nil))
	mdpAssertRefused(t, rec, "", nil)
	if n := len(reg.All()); n != 0 {
		t.Errorf("refused import changed the IdP registry: %d profile(s)", n)
	}
}
