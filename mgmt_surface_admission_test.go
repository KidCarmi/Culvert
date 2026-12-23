package main

// mgmt_surface_admission_test.go — the engines and data-path probes of
// the Management Surface Contract binding rows proxy.security.ip_filter_mode
// and proxy.security.rate_limit_rpm (ADR-0066, product contract MGT-001). The
// harness that drives them is mgmt_surface_harness_test.go; the proxy the
// probes send requests through is in mgmt_surface_datapath_test.go.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/adminsettings"
	"github.com/KidCarmi/Culvert/internal/admission"
	"github.com/KidCarmi/Culvert/internal/reqlog"
)

// ── Engines: IP filter mode and per-IP rate limit (internal/admission) ─────
//
// Both capabilities are written by POST /api/security and persisted in
// admin_settings.json. A fresh owner is restored from that file by the
// admission owner's own restore decision (IPFilter.ApplySaved,
// RateLimiter.ApplySaved), the one LoadAdminSettings → applyAdminSecurity
// makes at boot, so the persists phase proves the product's decision rather
// than a mapping restated here.

// mgmtAdminSettingsFile is the admission owners' state file.
const mgmtAdminSettingsFile = "admin_settings.json"

// The IP filter engine's list holds mgmtIPListed only; its mode is read with
// the request-path verdicts for a listed and an unlisted address, which must
// agree with it. Both are loopback addresses, so the data-path probe can send
// real requests from them (Linux routes all of 127.0.0.0/8 to lo).
const (
	mgmtIPListed   = "127.0.0.10"
	mgmtIPUnlisted = "127.0.0.20"
)

// mgmtIPModeEnforced returns mode when the request path's verdicts for
// mgmtIPListed (listed, its entry present or not as inList says) and
// mgmtIPUnlisted (never an entry) are the ones mode prescribes: an allowlist
// admits exactly its entries, a blocklist everything but its entries, a
// disabled filter everything, an unknown mode nothing. Otherwise it returns
// mode marked as not enforced.
func mgmtIPModeEnforced(mode string, inList, listed, unlisted bool) string {
	known := mode == "allow" || mode == "block" || mode == ""
	if (mode == "allow" && listed == inList && !unlisted) || (mode == "block" && listed != inList && unlisted) ||
		(mode == "" && listed && unlisted) || (!known && !listed && !unlisted) {
		return mode
	}
	return mode + " (not enforced)"
}

// mgmtRatePerMinute is a limit in probe form: the requests-per-minute count,
// suffixed with the window when the window is not one minute.
func mgmtRatePerMinute(limit int, window string) string {
	if window == "1m0s" {
		return strconv.Itoa(limit)
	}
	return strconv.Itoa(limit) + "/" + window
}

// mgmtInstallAdmission binds fresh admission owners into ipf and rl, points
// the admin settings writer at dir, restores the owners from the file there
// through their own restore decision, and registers the restoration of all
// three. The per-setting saved claims every settings save reads (ADR-0066
// RC3) are the ones that file holds, as after LoadAdminSettings.
func mgmtInstallAdmission(t *testing.T, dir string) []string {
	t.Helper()
	withAdminSettingsDurableState(t) // the settings path and the saved claims
	path := filepath.Join(dir, mgmtAdminSettingsFile)
	withAdminSettingsPathForTest(t, path)
	filter, limiter := bindFreshAdmissionOwners(t)
	s, err := adminsettings.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		t.Fatalf("load admin settings: %v", err)
	default:
		adminSettingClaims.Store(uint32(claimsFromAdminSettings(&s)))
		_ = filter.ApplySaved(admission.SavedIPFilter{Saved: s.IPFilterSaved, Mode: s.IPFilterMode, Entries: s.IPFilterList})
		_ = limiter.ApplySaved(admission.SavedRateLimit{Saved: s.RateLimitSaved, RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
	}
	return []string{path}
}

// mgmtHoldAdmission captures the installed owners, settings path and claims.
func mgmtHoldAdmission() func() {
	filter, limiter, path, claims := ipf, rl, currentAdminSettingsPath(), adminSettingClaims.Load()
	return func() {
		ipf, rl = filter, limiter
		adminSettingClaims.Store(claims)
		adminSettingsMu.Lock()
		adminSettingsPath = path
		adminSettingsMu.Unlock()
	}
}

// mgmtPersistAdmission writes s as the admin settings file.
func mgmtPersistAdmission(t *testing.T, path string, s adminsettings.Settings) {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("persist admin settings: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("persist admin settings: %v", err)
	}
}

func mgmtIPFilterModeEngine() mgmtEngine {
	return mgmtEngine{
		Install:   mgmtInstallAdmission,
		Boot:      mgmtBootAdmission,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Body: func(_ *testing.T, _ *mgmtSession, v string) any {
			// The mode with the list it applies to, so the restarts phase,
			// which starts from an empty deployment, also has a listed and
			// an unlisted address to tell the modes apart by.
			return map[string]any{"ipFilterMode": v, "ipList": []string{mgmtIPListed}}
		},
		Effective: func(string) string {
			return mgmtIPModeEnforced(ipf.Mode(), slices.Contains(ipf.List(), mgmtIPListed), ipf.Allowed(mgmtIPListed), ipf.Allowed(mgmtIPUnlisted))
		},
		Fingerprint: func() string {
			return ipf.Mode() + "|" + strings.Join(slices.Sorted(slices.Values(ipf.List())), ",")
		},
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewIPFilter()
			fresh.ApplySaved(admission.SavedIPFilter{Saved: s.IPFilterSaved, Mode: s.IPFilterMode, Entries: s.IPFilterList})
			// Every state this engine persists lists mgmtIPListed (Persist
			// seeds it and every write sends it), so the fresh owner is judged
			// with it listed: a restore that drops the entries fails here, not
			// only one that drops the mode.
			return mgmtIPModeEnforced(fresh.Mode(), true, fresh.Allowed(mgmtIPListed), fresh.Allowed(mgmtIPUnlisted))
		},
		Audited: func(e *AuditEntry, v string) bool {
			return e.Action == "security.update" && strings.HasPrefix(e.Detail, "mode="+v+" rpm=")
		},
		Shadow: func() func() {
			engine := ipf
			shadow := newIPFilter()
			shadow.Replace(engine.Mode(), engine.List())
			ipf = shadow
			return func() { ipf = engine }
		},
		Hold: mgmtHoldAdmission,
		// The mode has two writable values, so the seed is the second probe:
		// the first write moves away from it and the second back, each a
		// change the phases can see.
		Seed:  []string{"block"},
		State: func() []string { return []string{ipf.Mode()} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewIPFilter()
			fresh.ApplySaved(admission.SavedIPFilter{Saved: s.IPFilterSaved, Mode: s.IPFilterMode, Entries: s.IPFilterList})
			return []string{fresh.Mode()}
		},
		Wipe: func() { ipf.Replace("", nil) },
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			s := adminsettings.Settings{IPFilterSaved: true, IPFilterList: []string{mgmtIPListed}}
			if len(values) > 0 {
				s.IPFilterMode = values[len(values)-1]
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
		Probe:  mgmtIPFilterModeProbe,
	}
}

func mgmtRateLimitRPMEngine() mgmtEngine {
	return mgmtEngine{
		Install:   mgmtInstallAdmission,
		Boot:      mgmtBootAdmission,
		Durable:   func() []string { return mgmtNonEmpty(currentAdminSettingsPath()) },
		Artifacts: []string{mgmtAdminSettingsFile},
		Body: func(t *testing.T, _ *mgmtSession, v string) any {
			t.Helper()
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("rate limit probe %q: %v", v, err)
			}
			return map[string]any{"rateLimitRPM": n} // the request the GUI rate-limit control sends
		},
		Effective: func(string) string { return mgmtRatePerMinute(rl.Limit(), rl.Window().String()) },
		Fingerprint: func() string {
			return fmt.Sprintf("%d/%s/%t", rl.Limit(), rl.Window(), rl.Enabled())
		},
		Reload: func(t *testing.T, files []string, _ string) string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewRateLimiter()
			fresh.ApplySaved(admission.SavedRateLimit{Saved: s.RateLimitSaved, RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
			return mgmtRatePerMinute(fresh.Limit(), fresh.Window().String())
		},
		Audited: func(e *AuditEntry, v string) bool {
			return e.Action == "security.update" && strings.HasSuffix(e.Detail, " rpm="+v)
		},
		Shadow: func() func() {
			engine := rl
			shadow := newRateLimiter()
			shadow.Configure(engine.Limit(), engine.Window())
			shadow.ReplaceExemptions(engine.ListExemptions())
			rl = shadow
			return func() { rl = engine }
		},
		Hold:  mgmtHoldAdmission,
		Seed:  []string{"9"}, // above every probe value: the data-path probe stops one request past its value
		State: func() []string { return []string{mgmtRatePerMinute(rl.Limit(), rl.Window().String())} },
		ReloadState: func(t *testing.T, files []string) []string {
			t.Helper()
			s, err := adminsettings.Load(files[0])
			if err != nil {
				t.Fatalf("reload admin settings: %v", err)
			}
			fresh := admission.NewRateLimiter()
			fresh.ApplySaved(admission.SavedRateLimit{Saved: s.RateLimitSaved, RPM: s.RateLimitRPM, Exemptions: s.RateLimitExemptions})
			return []string{mgmtRatePerMinute(fresh.Limit(), fresh.Window().String())}
		},
		Wipe: func() { rl.Configure(0, rl.Window()) },
		Persist: func(t *testing.T, files []string, values []string) {
			t.Helper()
			s := adminsettings.Settings{RateLimitSaved: true}
			if len(values) > 0 {
				n, err := strconv.Atoi(values[len(values)-1])
				if err != nil {
					t.Fatalf("persist rate limit %q: %v", values[len(values)-1], err)
				}
				s.RateLimitRPM = n
			}
			mgmtPersistAdmission(t, files[0], s)
		},
		Synced: true,
		Probe:  mgmtRateLimitRPMProbe,
	}
}

// mgmtBootAdmission boots the admission owners as a fresh process of
// deployment s does: fresh owners, the start-up slice that applies the
// config.yaml and flag values, then the persistent-admin-state slice's
// resolver and LoadAdminSettings (applyAdminSecurity → ApplySaved).
func mgmtBootAdmission(t *testing.T, s *startupState) {
	t.Helper()
	bindFreshAdmissionOwners(t)
	withAdminSettingsDurableState(t)
	durRestoreRewriteLoadState(t)
	origCommit, origAction := requireCommitEnabled(), defaultPolicyAction()
	t.Cleanup(func() { setRequireCommit(origCommit); setDefaultPolicyAction(origAction) })
	// initConnAndRateLimit's two calls, with a context that ends with the test
	// (the shim's is the process lifecycle context, which a test has none of).
	stop := loadConnAndRateLimit(resolveConnAndRateLimitStartupConfig(s.fc, s.ipModeVal, s.rlRPM), t.Context())
	t.Cleanup(stop)
	LoadAdminSettings(resolvePersistentAdminStateStartupConfig(dataDir).AdminSettingsPath)
}

// ── Data-path probes ────────────────────────────────────────────────────────

// mgmtDialFrom connects to addr from loopback source address src. Closing the
// connection resets it. An ordinary close can leave the port in TIME_WAIT for a
// minute, where it still looks free on 127.0.0.1 but fails the wildcard bind of
// any listener test that picks it, in this process or another one on the host.
func mgmtDialFrom(ctx context.Context, src, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("reset on close: %w", err)
	}
	return conn, nil
}

// mgmtConnectFrom sends one CONNECT for a probe origin through the proxy from
// loopback source address src and returns the proxy's answer.
func mgmtConnectFrom(t *testing.T, p *mgmtProxy, src string) (int, error) {
	t.Helper()
	conn, err := mgmtDialFrom(t.Context(), src, p.addr)
	if err != nil {
		return 0, fmt.Errorf("dial the proxy from %s: %w", src, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	target := p.origins[mgmtProbeOrigins[0]].Listener.Addr().String()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return 0, fmt.Errorf("write CONNECT: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return 0, fmt.Errorf("read CONNECT reply: %w", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// mgmtAdmitted reports whether the proxy admitted a CONNECT from src. A
// refusal counts only when it is the gate's own: its status, and a request-log
// entry for src with the gate's verdict. Anything else is an error.
func mgmtAdmitted(t *testing.T, p *mgmtProxy, src string, refusal int, verdict string) (bool, error) {
	t.Helper()
	code, err := mgmtConnectFrom(t, p, src)
	switch {
	case err != nil:
		return false, err
	case code == http.StatusOK:
		return true, nil
	case code != refusal:
		return false, fmt.Errorf("unexpected status %d from %s", code, src)
	}
	if _, ok := mgmtLogEntry(func(e *LogEntry) bool { return e.Status == verdict && e.IP == src }); !ok {
		return false, fmt.Errorf("status %d from %s without a %s request-log entry", code, src, verdict)
	}
	return false, nil
}

// mgmtIPFilterModeProbe requests the same destination from a listed and an
// unlisted client address and returns the mode the proxy's two answers show:
// an allowlist admits only the listed one, a blocklist only the unlisted one,
// a filter that is off both.
func mgmtIPFilterModeProbe(t *testing.T, p *mgmtProxy, _ string) string {
	t.Helper()
	defer reqlog.SwapRingForTest()()
	listed, err := mgmtAdmitted(t, p, mgmtIPListed, http.StatusForbidden, "IP_BLOCKED")
	if err != nil {
		return "probe failed: " + err.Error()
	}
	unlisted, err := mgmtAdmitted(t, p, mgmtIPUnlisted, http.StatusForbidden, "IP_BLOCKED")
	if err != nil {
		return "probe failed: " + err.Error()
	}
	switch {
	case listed && unlisted:
		return ""
	case listed:
		return "allow"
	case unlisted:
		return "block"
	}
	return "neither address admitted"
}

// mgmtRateProbeSources numbers the rate-limit probes' client addresses.
var mgmtRateProbeSources atomic.Uint32

// mgmtRateLimitRPMProbe sends v+1 requests from a client address no earlier
// probe used (the limiter counts per address) and returns how many the proxy
// admitted before it refused one: v when exactly v are admitted.
func mgmtRateLimitRPMProbe(t *testing.T, p *mgmtProxy, v string) string {
	t.Helper()
	defer reqlog.SwapRingForTest()()
	limit, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("rate limit probe %q: %v", v, err)
	}
	n := mgmtRateProbeSources.Add(1)
	src := fmt.Sprintf("127.1.%d.%d", n/250%250, n%250+1)
	for admitted := 0; admitted <= limit; admitted++ {
		ok, err := mgmtAdmitted(t, p, src, http.StatusTooManyRequests, "RATE_LIMITED")
		if err != nil {
			return "probe failed: " + err.Error()
		}
		if !ok {
			return strconv.Itoa(admitted)
		}
	}
	return fmt.Sprintf("more than %d requests admitted", limit)
}

// TestManagementSurfaceProbe_ReleasesItsPort pins that a closed probe
// connection leaves its port bindable on every address, even when the client
// closes first.
func TestManagementSurfaceProbe_ReleasesItsPort(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	for _, src := range []string{mgmtIPListed, mgmtIPUnlisted, "127.1.250.250"} {
		conn, err := mgmtDialFrom(t.Context(), src, ln.Addr().String())
		if err != nil {
			t.Fatalf("dial from %s: %v", src, err)
		}
		peer, err := ln.Accept()
		if err != nil {
			t.Fatalf("accept from %s: %v", src, err)
		}
		port := conn.LocalAddr().(*net.TCPAddr).Port
		_ = conn.Close()
		// The peer sees the close before its own, so the client closed first.
		_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = peer.Read(make([]byte, 1))
		_ = peer.Close()
		again, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Errorf("port %d used from %s is still held after the close: %v", port, src, err)
			continue
		}
		_ = again.Close()
	}
}
