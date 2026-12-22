package main

import (
	"net/http"
	"testing"
)

// ADR-0066 RC4 — POST /api/security {ipFilterMode:""} must turn the IP filter
// OFF.
//
// "" is the documented disabled mode: IPFilter.SetMode (internal/admission)
// defines "" as disabled, GET /api/security reports "" for a disabled filter,
// and the published request schema (api/openapi SecurityUpdate) enumerates
// ipFilterMode as ["", allow, block]. The legacy panel's "Off" radio
// (static/index.html id ip-mode-off, value="") posts exactly that. The handler
// decoded the field as a plain string and acted only on a non-empty value, so
// "Off" was indistinguishable from "field omitted": the request returned 200,
// wrote a security.update audit entry and a configuration version, the toast
// said "set to: off" — and the allow-list or block-list stayed enforced. No
// other admin API path could disable the filter.
//
// An OMITTED (or null) field must still leave the mode alone: the body is a
// partial update and three legacy buttons send bodies without it.

func ipFilterModeEnv(t *testing.T, mode string) {
	t.Helper()
	prev := ipf.Mode()
	t.Cleanup(func() { ipf.SetMode(prev) })
	ipf.SetMode(mode)
}

func TestSecurityIPFilterOff_EmptyModeDisablesTheFilter(t *testing.T) {
	for _, from := range []string{"allow", "block"} {
		t.Run("from "+from, func(t *testing.T) {
			ipFilterModeEnv(t, from)
			rec := postSecurity(t, map[string]any{"ipFilterMode": ""})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if got := ipf.Mode(); got != "" {
				t.Errorf("DEFECT: ipFilterMode \"\" (the Off radio) returned 200 but left the filter in %q mode", got)
			}
		})
	}
}

func TestSecurityIPFilterOff_AbsentModeLeavesTheFilterAlone(t *testing.T) {
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"empty object", map[string]any{}},
		{"explicit null", map[string]any{"ipFilterMode": nil}},
		{"other field only", map[string]any{"rateLimitExemptDel": "198.51.100.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipFilterModeEnv(t, "block")
			rec := postSecurity(t, tc.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
			}
			if got := ipf.Mode(); got != "block" {
				t.Errorf("a body without ipFilterMode changed the mode: %q, want \"block\"", got)
			}
		})
	}
}

func TestSecurityIPFilterOff_UnknownModeIsRefusedAndChangesNothing(t *testing.T) {
	for _, bad := range []any{"off", "ALLOW", " ", "disabled", 0, false} {
		ipFilterModeEnv(t, "allow")
		rec := postSecurity(t, map[string]any{"ipFilterMode": bad})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("ipFilterMode=%#v: status = %d, want 400", bad, rec.Code)
		}
		if got := ipf.Mode(); got != "allow" {
			t.Errorf("ipFilterMode=%#v: a refused request changed the mode to %q", bad, got)
		}
	}
}

func TestSecurityIPFilterOff_ExplicitModesStillApply(t *testing.T) {
	for _, mode := range []string{"allow", "block"} {
		ipFilterModeEnv(t, "")
		if rec := postSecurity(t, map[string]any{"ipFilterMode": mode}); rec.Code != http.StatusOK {
			t.Fatalf("ipFilterMode=%q: status = %d; body=%s", mode, rec.Code, rec.Body.String())
		}
		if got := ipf.Mode(); got != mode {
			t.Errorf("ipFilterMode=%q not applied: mode = %q", mode, got)
		}
	}
}

// TestSecurityIPFilterOff_CombinesWithAListReplace: "Off" and a list
// replacement in one body both apply (one Replace call), so the new entries
// are stored but not enforced.
func TestSecurityIPFilterOff_CombinesWithAListReplace(t *testing.T) {
	ipFilterModeEnv(t, "allow")
	prev := ipf.List()
	t.Cleanup(func() { ipf.ReplaceEntries(prev) })
	rec := postSecurity(t, map[string]any{"ipFilterMode": "", "ipList": []string{"192.0.2.44"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := ipf.Mode(); got != "" {
		t.Errorf("mode = %q, want off", got)
	}
	if got := ipf.List(); len(got) != 1 || got[0] != "192.0.2.44" {
		t.Errorf("list = %v, want only 192.0.2.44", got)
	}
}
