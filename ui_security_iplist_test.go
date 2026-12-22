package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// POST /api/security {"ipList": [...]} — the published "full replace" field
// (api/openapi SecurityUpdate) that the handler decoded and never read, so an
// IaC client shrinking an allowlist got 200 {"ok":true} with the revoked IPs
// still admitted (security review 2026-10-17 R3; management-surface finding
// F4). And the all-or-nothing property of the whole update: a request refused
// with 400 must leave NO field applied (the handler applied ipFilterMode
// before validating ipAdd, and rateLimitRPM before validating
// rateLimitExemptAdd, and those changes then stayed live unaudited,
// unpersisted and unversioned).

const (
	secListA = "203.0.113.10"
	secListB = "203.0.113.11"
	// secListRPM is an unusual limit so the audit Detail this file asserts on
	// is unique in the shared ring (conventions: assert unique content, not
	// ring length).
	secListRPM = 4127
)

// secListEnv binds fresh admission owners (restored on cleanup), seeds an
// allowlist {A, B} with an enabled limiter, and isolates the config-version
// store and admin_settings.json into temp locations. It returns the settings
// path and the version directory.
func secListEnv(t *testing.T) (settingsPath, versionsDir string) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	versionsDir = snapshotConfigVersionsDir(t)
	snapshotAdminSettingsPath(t)
	settingsPath = filepath.Join(t.TempDir(), "admin_settings.json")
	adminSettingsMu.Lock()
	adminSettingsPath = settingsPath
	adminSettingsMu.Unlock()

	ipf.Replace("allow", []string{secListA, secListB})
	rl.Configure(secListRPM, time.Minute)
	return settingsPath, versionsDir
}

func sortedIPList() []string {
	l := ipf.List()
	sort.Strings(l)
	return l
}

// secState is everything a refused request must leave untouched.
type secState struct {
	mode   string
	list   string
	rpm    int
	exempt string
}

func captureSecState() secState {
	ex := rl.ListExemptions()
	sort.Strings(ex)
	return secState{ipf.Mode(), strings.Join(sortedIPList(), ","), rl.Limit(), strings.Join(ex, ",")}
}

func versionCount(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read versions dir: %v", err)
	}
	return len(ents)
}

// assertNothingApplied checks a refused request against the state captured
// before it: live owners unchanged, no settings write, no version, no
// security.update audit row since start.
func assertNothingApplied(t *testing.T, label string, before secState, settingsPath, versionsDir string, sinceTS int64) {
	t.Helper()
	if after := captureSecState(); after != before {
		t.Errorf("%s: a refused request changed live state:\n before %+v\n after  %+v", label, before, after)
	}
	if _, err := os.Stat(settingsPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: a refused request wrote admin_settings.json (stat err %v)", label, err)
	}
	if n := versionCount(t, versionsDir); n != 0 {
		t.Errorf("%s: a refused request created %d config version(s)", label, n)
	}
	entries := auditGet()
	for i := range entries {
		if entries[i].TS >= sinceTS && strings.HasPrefix(entries[i].Action, "security.update") {
			t.Errorf("%s: a refused request audited %q %q", label, entries[i].Action, entries[i].Detail)
		}
	}
}

func readSavedAdminSettings(t *testing.T, path string) AdminSettings {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatalf("admin_settings.json not written: %v", err)
	}
	var s AdminSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("admin_settings.json: %v", err)
	}
	return s
}

func getSecurityList(t *testing.T) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	apiSecurity(rec, getReq("/api/security"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/security = %d", rec.Code)
	}
	var body struct {
		IPList []string `json:"ipList"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	sort.Strings(body.IPList)
	return body.IPList
}

// TestSecurityIPList_ReplaceTakesEffectAndIsDurable is the DEFECT GATE for
// R3/F4. Pre-fix: 200, and A still admitted.
func TestSecurityIPList_ReplaceTakesEffectAndIsDurable(t *testing.T) {
	settingsPath, versionsDir := secListEnv(t)

	rec := postSecurity(t, map[string]any{"ipList": []string{"198.51.100.0/24", secListB}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	want := []string{"198.51.100.0/24", secListB}
	sort.Strings(want)

	// Enforced.
	if ipf.Allowed(secListA) {
		t.Errorf("DEFECT: %s was removed by ipList but is still admitted", secListA)
	}
	if !ipf.Allowed(secListB) || !ipf.Allowed("198.51.100.7") {
		t.Error("an ipList entry is not admitted")
	}
	if ipf.Mode() != "allow" {
		t.Errorf("ipList without ipFilterMode changed the mode to %q", ipf.Mode())
	}
	// Served.
	if got := getSecurityList(t); !slices.Equal(got, want) {
		t.Errorf("GET /api/security ipList = %v, want %v", got, want)
	}
	// Persisted: a restart restores the replaced list.
	saved := readSavedAdminSettings(t, settingsPath)
	sort.Strings(saved.IPFilterList)
	if !slices.Equal(saved.IPFilterList, want) || saved.IPFilterMode != "allow" {
		t.Errorf("persisted mode=%q list=%v, want allow %v", saved.IPFilterMode, saved.IPFilterList, want)
	}
	// Audited with the replacement and its size.
	wantDetail := fmt.Sprintf("mode=allow rpm=%d ipList=replaced entries=2", secListRPM)
	if !auditHas("security.update", wantDetail) {
		t.Errorf("no security.update audit entry with detail %q", wantDetail)
	}
	// Versioned, and the version holds the replaced list.
	assertSecurityVersionHoldsList(t, versionsDir, want)
}

func assertSecurityVersionHoldsList(t *testing.T, versionsDir string, want []string) {
	t.Helper()
	if n := versionCount(t, versionsDir); n != 1 {
		t.Fatalf("config versions = %d, want 1", n)
	}
	metas := configVersions.List()
	if len(metas) == 0 || metas[0].Action != "security.update" {
		t.Fatalf("config version metas = %+v, want one security.update", metas)
	}
	_, raw, err := configVersions.Load(metas[0].Version)
	if err != nil {
		t.Fatal(err)
	}
	var b configBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	sort.Strings(b.IPList)
	if !slices.Equal(b.IPList, want) {
		t.Errorf("config version ipList = %v, want %v", b.IPList, want)
	}
}

// TestSecurityIPList_EmptyClearsNullIsUnchanged: [] clears every entry (in
// "allow" mode that denies all traffic — the documented consequence, the same
// as restore/rollback installing an empty list); JSON null and an omitted
// field leave the list alone.
func TestSecurityIPList_EmptyClearsNullIsUnchanged(t *testing.T) {
	t.Run("null", func(t *testing.T) {
		secListEnv(t)
		if rec := postSecurity(t, map[string]any{"ipList": nil}); rec.Code != http.StatusOK {
			t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
		}
		if got := sortedIPList(); !slices.Equal(got, []string{secListA, secListB}) {
			t.Errorf("ipList null changed the list to %v", got)
		}
	})
	t.Run("omitted", func(t *testing.T) {
		secListEnv(t)
		if rec := postSecurity(t, map[string]any{"rateLimitRPM": secListRPM}); rec.Code != http.StatusOK {
			t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
		}
		if got := sortedIPList(); !slices.Equal(got, []string{secListA, secListB}) {
			t.Errorf("an omitted ipList changed the list to %v", got)
		}
	})
	t.Run("empty clears", func(t *testing.T) {
		settingsPath, _ := secListEnv(t)
		if rec := postSecurity(t, map[string]any{"ipList": []string{}}); rec.Code != http.StatusOK {
			t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
		}
		if got := ipf.List(); len(got) != 0 {
			t.Errorf("DEFECT: ipList [] left %v", got)
		}
		if ipf.Mode() != "allow" || ipf.Allowed(secListA) {
			t.Errorf("an emptied allowlist must keep mode allow and deny: mode=%q allowed=%v", ipf.Mode(), ipf.Allowed(secListA))
		}
		if saved := readSavedAdminSettings(t, settingsPath); len(saved.IPFilterList) != 0 {
			t.Errorf("persisted list %v, want empty", saved.IPFilterList)
		}
		if !auditHas("security.update", fmt.Sprintf("mode=allow rpm=%d ipList=replaced entries=0", secListRPM)) {
			t.Error("the clear was not audited as a replacement with 0 entries")
		}
	})
}

// TestSecurityIPList_WithModeIsOneUpdate: ipFilterMode and ipList in one body
// install both.
func TestSecurityIPList_WithModeIsOneUpdate(t *testing.T) {
	secListEnv(t)
	if rec := postSecurity(t, map[string]any{"ipFilterMode": "block", "ipList": []string{secListA}}); rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	if ipf.Mode() != "block" || !slices.Equal(sortedIPList(), []string{secListA}) {
		t.Fatalf("mode=%q list=%v, want block [%s]", ipf.Mode(), sortedIPList(), secListA)
	}
	if ipf.Allowed(secListA) || !ipf.Allowed(secListB) {
		t.Error("the new blocklist is not enforced")
	}
}

// TestSecurityIPList_InvalidEntryRefusesWholeRequest: one bad entry refuses
// the request, names the entry, and applies nothing — not the other entries,
// not the mode, not the limit sent alongside.
func TestSecurityIPList_InvalidEntryRefusesWholeRequest(t *testing.T) {
	settingsPath, versionsDir := secListEnv(t)
	before := captureSecState()
	since := time.Now().UnixMilli()

	rec := postSecurity(t, map[string]any{
		"ipFilterMode": "block",
		"rateLimitRPM": 77,
		"ipList":       []string{"198.51.100.0/24", "not-an-ip"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not-an-ip") {
		t.Errorf("the 400 must name the invalid entry; body=%q", rec.Body.String())
	}
	assertNothingApplied(t, "invalid ipList entry", before, settingsPath, versionsDir, since)
}

// TestSecurityIPList_MixedWithAddOrRemoveRefused: a full replace combined with
// an incremental edit has no defined order, so it is refused and nothing is
// applied.
func TestSecurityIPList_MixedWithAddOrRemoveRefused(t *testing.T) {
	for _, extra := range []map[string]any{
		{"ipAdd": "198.51.100.9"},
		{"ipRemove": secListB},
	} {
		settingsPath, versionsDir := secListEnv(t)
		before := captureSecState()
		since := time.Now().UnixMilli()
		body := map[string]any{"ipList": []string{"192.0.2.0/24"}, "ipFilterMode": "block"}
		for k, v := range extra {
			body[k] = v
		}
		rec := postSecurity(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: status = %d, want 400; body=%s", extra, rec.Code, rec.Body.String())
		}
		assertNothingApplied(t, fmt.Sprint(extra), before, settingsPath, versionsDir, since)
	}
}

// TestSecurityUpdate_RejectedBodyAppliesNothing is the gate for the second
// defect: the handler applied earlier fields before validating later ones, so
// a 400 left them LIVE but unaudited, unpersisted (reverting on restart) and
// unversioned. Pre-fix every row but the last failed.
func TestSecurityUpdate_RejectedBodyAppliesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"mode then invalid ipAdd", map[string]any{"ipFilterMode": "block", "ipAdd": "bogus"}},
		{"rpm then invalid exemption", map[string]any{"rateLimitRPM": 77, "rateLimitExemptAdd": "bogus"}},
		{"ipAdd then invalid exemption", map[string]any{"ipAdd": "198.51.100.9", "rateLimitExemptAdd": "bogus"}},
		{"ipRemove then invalid exemption", map[string]any{"ipRemove": secListB, "rateLimitExemptAdd": "bogus"}},
		{"exemptDel with invalid exemption", map[string]any{"rateLimitExemptDel": "192.0.2.0/24", "rateLimitExemptAdd": "bogus"}},
		{"invalid mode with valid ipAdd", map[string]any{"ipFilterMode": "deny", "ipAdd": "198.51.100.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settingsPath, versionsDir := secListEnv(t)
			if err := rl.AddExemption("192.0.2.0/24"); err != nil {
				t.Fatal(err)
			}
			before := captureSecState()
			since := time.Now().UnixMilli()
			rec := postSecurity(t, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			assertNothingApplied(t, tc.name, before, settingsPath, versionsDir, since)
		})
	}
}

// TestSecurityIPList_RequiresAdmin: viewer and operator are refused with 403
// at the handler, and the list is untouched.
func TestSecurityIPList_RequiresAdmin(t *testing.T) {
	secListEnv(t)
	for _, role := range []UIRole{RoleViewer, RoleOperator} {
		r := jsonReq(http.MethodPost, "/api/security", map[string]any{"ipList": []string{}})
		r = r.WithContext(context.WithValue(r.Context(), uiRoleKey{}, role))
		rec := httptest.NewRecorder()
		apiSecurity(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Errorf("role %s: status = %d, want 403", role, rec.Code)
		}
		if got := sortedIPList(); !slices.Equal(got, []string{secListA, secListB}) {
			t.Errorf("role %s: list changed to %v", role, got)
		}
	}
}

// TestSecurityIPList_ReadersNeverSeeAnIntermediateAllowlist: an entry kept
// across a replacement is admitted throughout. A ClearAll + AddAll
// replacement publishes an empty allowlist (deny-all) for as long as AddAll
// takes to parse the new list under the lock, which with this list size is
// milliseconds — far longer than the readers' sampling interval.
func TestSecurityIPList_ReadersNeverSeeAnIntermediateAllowlist(t *testing.T) {
	secListEnv(t)
	big := make([]string, 0, 20001)
	for i := 0; i < 20000; i++ {
		big = append(big, fmt.Sprintf("10.%d.%d.1", i/256, i%256))
	}
	big = append(big, secListB)
	small := []string{secListA, secListB}

	f := ipf // the bound fresh owner; never read the handle from the goroutines
	var stop atomic.Bool
	var denials atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if !f.Allowed(secListB) {
					denials.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		list := small
		if i%2 == 0 {
			list = big
		}
		if rec := postSecurity(t, map[string]any{"ipList": list}); rec.Code != http.StatusOK {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("iteration %d: status = %d; body=%s", i, rec.Code, rec.Body.String())
		}
		if got := len(f.List()); got != len(list) {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("iteration %d: list has %d entries, want the %d sent", i, got, len(list))
		}
	}
	stop.Store(true)
	wg.Wait()
	if n := denials.Load(); n != 0 {
		t.Fatalf("readers saw a kept allowlist entry denied %d time(s) during an ipList replace", n)
	}
	if got := sortedIPList(); !slices.Equal(got, small) {
		t.Fatalf("final list %v, want %v", got, small)
	}
}
