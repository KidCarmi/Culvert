package main

// snapshot_presence_explicit_test.go — the presence_explicit capability marker
// (owner decision on absent snapshot fields, CLU-010 amendment): absent is no
// authoritative update, not a delegation of ownership; explicit empty,
// unsupported (an older control plane) and disabled are distinct.
//
// A current control plane stamps presence_explicit and always sends
// proxy_base_url, trust_forwarded_headers and otlp_endpoint (their explicit
// value, "" and false included). Under the marker a data plane keeps its
// last-known value for an absent field and applies a present one exactly
// ("" clears the base URL, false disables forwarded-header trust, "" stops
// the OTLP exporters). The threat-feed maps are applied one by one: an absent
// map keeps that map, a present one replaces it ({} clears it).
//
// Without the marker the snapshot is from an older control plane, whose
// omitempty wire said "disabled/empty" by omission: the legacy apply is kept
// exactly (omitted base URL clears, omitted trust disables, omitted OTLP
// endpoint stops the exporters, the threat maps are applied as one pair).
// Otherwise a mixed-version rollout would leave data planes trusting
// forwarded headers after an older control plane disabled that.
//
// Every case runs through the real data-plane entry points: the full poll
// (fetchAndApply), the delta remainder (applyBlocklistDeltaSnapshot) and the
// last-known-good replay (applyDPLastGoodConfigSnapshot).

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/KidCarmi/Culvert/internal/ssrf"
)

const (
	spxSeedBaseURL = "https://spx-dp.example"
	spxSeedOTLP    = "http://127.0.0.1:1/spx-dp"
)

// spxIsolate gives every store a snapshot apply writes its own owner for the
// test (the peer-authority fixture binds fresh admission owners and a fresh
// threat feed; chaos79IsolateSnapshotApply restores the external-auth
// settings and the last-good file; cspControlPlane swaps the OTLP exporters),
// each restored on cleanup, and makes this node a managed data plane.
func spxIsolate(t *testing.T) {
	t.Helper()
	cspControlPlane(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	cpaIsolateUnprovenStandby(t, t.TempDir())
	chaos79IsolateSnapshotApply(t)
	f3a2ResetFeedDurable(t)
	swapIdPRegistry(t)
	t.Cleanup(ssrf.AllowLoopbackForTest())
	origDP := activeDPClient.Load()
	activeDPClient.Store(&DataPlaneClient{nodeID: "spx-dp"})
	t.Cleanup(func() { activeDPClient.Store(origDP) })
	setClusterRoleForTest(t, "data-plane")
}

// spxPath applies one wire snapshot through one real data-plane entry point.
type spxPath struct {
	name  string
	apply func(t *testing.T, raw []byte)
}

// spxPathNames names spxIsolatedPaths' paths, in order.
var spxPathNames = []string{"full poll", "delta remainder", "last-known-good replay"}

// spxIsolatedPaths isolates the stores (spxIsolate) and returns the
// data-plane apply entry points, which are only reachable through it
// (TestSnapshotApplyFixture_Wall_EveryApplyCallerBindsFreshOwners).
func spxIsolatedPaths(t *testing.T) []spxPath {
	t.Helper()
	spxIsolate(t)
	return []spxPath{
		{"full poll", func(t *testing.T, raw []byte) {
			t.Helper()
			dp := &DataPlaneClient{}
			dp.callForTest = func(_ context.Context, method string, _ json.RawMessage) (json.RawMessage, error) {
				if method == methodGetConfig {
					return raw, nil
				}
				return nil, errors.New("delta unavailable")
			}
			adminSettingsSaveWG.Wait()
			dp.fetchAndApply(context.Background())
			var snap ConfigSnapshot
			ccpMust(t, json.Unmarshal(raw, &snap))
			if got := dp.lastVersion.Load(); got != snap.Version {
				t.Fatalf("full poll did not apply v%d (data plane at v%d)", snap.Version, got)
			}
		}},
		{"delta remainder", func(t *testing.T, raw []byte) {
			t.Helper()
			var rem ConfigSnapshot
			ccpMust(t, json.Unmarshal(raw, &rem))
			ccpMust(t, validateConfigSnapshot(rem))
			if !dpObserveEpoch("spx delta", rem.Epoch) {
				t.Fatalf("delta remainder epoch %d refused", rem.Epoch)
			}
			ccpMust(t, applyBlocklistDeltaSnapshot(rem, nil, bl.SyncedFingerprint()))
		}},
		{"last-known-good replay", func(t *testing.T, raw []byte) {
			t.Helper()
			ccpMust(t, atomicWriteFile(dpLastGoodConfigSnapshotPath(), raw, 0o600))
			if _, err := applyDPLastGoodConfigSnapshot(); err != nil {
				t.Fatalf("replay last-known-good: %v", err)
			}
		}},
	}
}

// presencePtr returns a pointer to v: a present presence field
// (ConfigSnapshot.ProxyBaseURL / TrustForwardedHeaders / OTLPEndpoint).
func presencePtr[T any](v T) *T { return &v }

var spxVersion int64 = 2_000_000

func spxNextVersion() int64 { spxVersion++; return spxVersion }

// spxWire renders a snapshot as raw JSON keyed by wire name, so the test
// controls presence exactly (absent = key missing). Version and epoch are
// added; presence_explicit only when current is true.
func spxWire(t *testing.T, current bool, fields map[string]any) []byte {
	t.Helper()
	m := map[string]any{"version": spxNextVersion(), "epoch": 1}
	if current {
		m["presence_explicit"] = true
	}
	for k, v := range fields {
		m[k] = v
	}
	raw, err := json.Marshal(m)
	ccpMust(t, err)
	return raw
}

// spxSeedDP gives the data plane a last-known value for every field.
func spxSeedDP(t *testing.T) {
	t.Helper()
	SetProxyBaseURL(spxSeedBaseURL)
	trustForwardedHeaders = true
	globalOTLP.Configure(spxSeedOTLP, nil)
	globalOTLPTraces.Configure(spxSeedOTLP, nil)
	globalThreatFeed.ImportFeedData(
		map[string]int64{"http://spx-old.example/payload": 1},
		map[string]int64{"spx-old.example": 1})
}

// spxState is the data plane's value of each field under test.
type spxState struct {
	baseURL string
	trust   bool
	otlp    string // "" when the exporter is stopped
	traces  bool   // span exporter enabled
	urls    string
	domains string
}

func spxKeys(m map[string]int64) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func spxRead() spxState {
	ep := ""
	if globalOTLP.Enabled() {
		ep = globalOTLP.Endpoint()
	}
	return spxState{
		baseURL: cfg.ProxyBaseURL(),
		trust:   trustForwardedHeaders,
		otlp:    ep,
		traces:  globalOTLPTraces.Enabled(),
		urls:    spxKeys(globalThreatFeed.ExportURLs()),
		domains: spxKeys(globalThreatFeed.ExportDomains()),
	}
}

func spxSeeded() spxState {
	return spxState{baseURL: spxSeedBaseURL, trust: true, otlp: spxSeedOTLP, traces: true,
		urls: "http://spx-old.example/payload", domains: "spx-old.example"}
}

// spxCase is one snapshot (as wire fields) and the data-plane state it must
// leave, starting from spxSeeded.
type spxCase struct {
	name    string
	current bool
	fields  map[string]any
	want    func(s *spxState)
}

func spxRun(t *testing.T, cases []spxCase) {
	t.Helper()
	for _, c := range cases {
		for i, name := range spxPathNames {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				p := spxIsolatedPaths(t)[i]
				spxSeedDP(t)
				if got := spxRead(); got != spxSeeded() {
					t.Fatalf("control: seeded state %+v, want %+v", got, spxSeeded())
				}
				want := spxSeeded()
				c.want(&want)
				p.apply(t, spxWire(t, c.current, c.fields))
				if got := spxRead(); got != want {
					t.Errorf("%s via %s:\n got %+v\nwant %+v", c.name, p.name, got, want)
				}
			})
		}
	}
}

func spxKeep(*spxState) {}

// TestSnapshotPresenceExplicit_CurrentCPAbsentKeepsLastKnown: a current
// control plane that leaves a field absent makes no authoritative update.
func TestSnapshotPresenceExplicit_CurrentCPAbsentKeepsLastKnown(t *testing.T) {
	spxRun(t, []spxCase{
		{"every scalar absent", true, map[string]any{}, spxKeep},
		{"proxy_base_url absent", true, map[string]any{"trust_forwarded_headers": true, "otlp_endpoint": spxSeedOTLP}, spxKeep},
		{"trust_forwarded_headers absent", true, map[string]any{"proxy_base_url": spxSeedBaseURL, "otlp_endpoint": spxSeedOTLP}, spxKeep},
		{"otlp_endpoint absent", true, map[string]any{"proxy_base_url": spxSeedBaseURL, "trust_forwarded_headers": true}, spxKeep},
	})
}

// TestSnapshotPresenceExplicit_CurrentCPThreatMapAbsentBesidePartnerKeeps:
// each threat map is applied on its own under the marker.
func TestSnapshotPresenceExplicit_CurrentCPThreatMapAbsentBesidePartnerKeeps(t *testing.T) {
	spxRun(t, []spxCase{
		{"urls absent, domains present", true, map[string]any{
			"threat_feed_domains": map[string]int64{"spx-new.example": 2},
		}, func(s *spxState) { s.domains = "spx-new.example" }},
		{"domains absent, urls present", true, map[string]any{
			"threat_feed_urls": map[string]int64{"http://spx-new.example/x": 2},
		}, func(s *spxState) { s.urls = "http://spx-new.example/x" }},
		{"both null", true, map[string]any{"threat_feed_urls": nil, "threat_feed_domains": nil}, spxKeep},
	})
}

// TestSnapshotPresenceExplicit_CurrentCPExplicitEmptyClears: a present value
// is applied exactly — "" clears, false disables, "" stops OTLP, {} clears.
func TestSnapshotPresenceExplicit_CurrentCPExplicitEmptyClears(t *testing.T) {
	spxRun(t, []spxCase{
		{"explicit empty scalars", true, map[string]any{
			"proxy_base_url": "", "trust_forwarded_headers": false, "otlp_endpoint": "",
		}, func(s *spxState) { s.baseURL, s.trust, s.otlp, s.traces = "", false, "", false }},
		{"explicit values", true, map[string]any{
			"proxy_base_url": "https://spx-cp.example", "trust_forwarded_headers": false, "otlp_endpoint": "http://127.0.0.1:1/spx-cp",
		}, func(s *spxState) {
			s.baseURL, s.trust, s.otlp = "https://spx-cp.example", false, "http://127.0.0.1:1/spx-cp"
		}},
		{"explicit empty urls beside domains", true, map[string]any{
			"threat_feed_urls": map[string]int64{}, "threat_feed_domains": map[string]int64{"spx-new.example": 2},
		}, func(s *spxState) { s.urls, s.domains = "", "spx-new.example" }},
		{"explicit empty threat maps", true, map[string]any{
			"threat_feed_urls": map[string]int64{}, "threat_feed_domains": map[string]int64{},
		}, func(s *spxState) { s.urls, s.domains = "", "" }},
	})
}

// TestSnapshotPresenceExplicit_OlderCPKeepsLegacySemantics: negative controls.
// A snapshot without the marker is applied exactly as before the marker
// existed: an older control plane's omission meant disabled/empty.
func TestSnapshotPresenceExplicit_OlderCPKeepsLegacySemantics(t *testing.T) {
	spxRun(t, []spxCase{
		{"legacy every scalar omitted", false, map[string]any{},
			func(s *spxState) { s.baseURL, s.trust, s.otlp, s.traces = "", false, "", false }},
		{"legacy scalars present", false, map[string]any{
			"proxy_base_url": "https://spx-cp.example", "trust_forwarded_headers": true, "otlp_endpoint": spxSeedOTLP,
		}, func(s *spxState) { s.baseURL = "https://spx-cp.example" }},
		{"legacy urls omitted beside domains", false, map[string]any{
			"proxy_base_url": spxSeedBaseURL, "trust_forwarded_headers": true, "otlp_endpoint": spxSeedOTLP,
			"threat_feed_domains": map[string]int64{"spx-new.example": 2},
		}, func(s *spxState) { s.urls, s.domains = "", "spx-new.example" }},
		{"legacy threat maps omitted", false, map[string]any{
			"proxy_base_url": spxSeedBaseURL, "trust_forwarded_headers": true, "otlp_endpoint": spxSeedOTLP,
		}, spxKeep},
	})
}

// spxCaptureWire captures this node's live state as a current control plane
// publishes it, ready to apply as a newer snapshot.
func spxCaptureWire(t *testing.T) (raw []byte, keys map[string]json.RawMessage) {
	t.Helper()
	snap := CurrentConfigSnapshot()
	snap.Version, snap.Epoch = spxNextVersion(), 1
	raw, err := json.Marshal(snap)
	ccpMust(t, err)
	ccpMust(t, json.Unmarshal(raw, &keys))
	return raw, keys
}

// TestSnapshotPresenceExplicit_CaptureStampsMarkerAndExplicitValues: a
// current control plane always stamps the marker and sends each scalar, even
// when it is empty or false, so the explicit disable is on the wire.
func TestSnapshotPresenceExplicit_CaptureStampsMarkerAndExplicitValues(t *testing.T) {
	spxIsolate(t)
	SetProxyBaseURL("")
	trustForwardedHeaders = false
	globalOTLP.Stop()
	globalOTLPTraces.Stop()
	_, keys := spxCaptureWire(t)
	for k, want := range map[string]string{
		"presence_explicit": "true", "proxy_base_url": `""`, "trust_forwarded_headers": "false", "otlp_endpoint": `""`,
	} {
		if got, ok := keys[k]; !ok || string(got) != want {
			t.Errorf("captured %s = %s (present=%v), want %s", k, got, ok, want)
		}
	}
}

// TestSnapshotPresenceExplicit_RoundTripDisablesOnDataPlane: a control plane
// with forwarded-header trust off, no base URL and OTLP disabled publishes a
// snapshot that, applied to a data plane holding true / a URL / an enabled
// exporter, leaves it false / "" / disabled. And the enabled values reach it.
func TestSnapshotPresenceExplicit_RoundTripDisablesOnDataPlane(t *testing.T) {
	for i, name := range spxPathNames {
		t.Run("disable/"+name, func(t *testing.T) {
			p := spxIsolatedPaths(t)[i]
			SetProxyBaseURL("")
			trustForwardedHeaders = false
			globalOTLP.Stop()
			globalOTLPTraces.Stop()
			raw, _ := spxCaptureWire(t)
			spxSeedDP(t)
			p.apply(t, raw)
			got := spxRead()
			if got.baseURL != "" || got.trust || got.otlp != "" || got.traces {
				t.Errorf("data plane after the control plane's disable: %+v, want base URL \"\", trust false, OTLP disabled", got)
			}
		})
		t.Run("enable/"+name, func(t *testing.T) {
			p := spxIsolatedPaths(t)[i]
			SetProxyBaseURL("https://spx-cp.example")
			trustForwardedHeaders = true
			globalOTLP.Configure("http://127.0.0.1:1/spx-cp", nil)
			raw, _ := spxCaptureWire(t)
			SetProxyBaseURL("")
			trustForwardedHeaders = false
			globalOTLP.Stop()
			globalOTLPTraces.Stop()
			p.apply(t, raw)
			got := spxRead()
			if got.baseURL != "https://spx-cp.example" || !got.trust || got.otlp != "http://127.0.0.1:1/spx-cp" || !got.traces {
				t.Errorf("data plane after the control plane's enable: %+v", got)
			}
		})
	}
}

// TestSnapshotPresenceExplicit_EmptyEnabledFeedIsNotAClear: a control plane
// whose threat feed is enabled but holds nothing (never synced: a fresh or
// re-imaged node) publishes both maps absent, never as an explicit clear, so
// data planes keep their threat intelligence — what they did before the
// marker (an empty pair was never imported).
func TestSnapshotPresenceExplicit_EmptyEnabledFeedIsNotAClear(t *testing.T) {
	poll := spxIsolatedPaths(t)[0]
	globalThreatFeed.ImportFeedData(nil, nil)
	if !globalThreatFeed.Enabled() {
		t.Fatal("control: the isolated threat feed is not enabled")
	}
	raw, keys := spxCaptureWire(t)
	for _, k := range []string{"threat_feed_urls", "threat_feed_domains"} {
		if v, ok := keys[k]; ok && string(v) != "null" {
			t.Errorf("an empty, enabled feed captured %s = %s; want absent (null)", k, v)
		}
	}
	spxSeedDP(t)
	before := spxRead()
	poll.apply(t, raw)
	if got := spxRead(); got.urls != before.urls || got.domains != before.domains {
		t.Errorf("an empty, enabled control-plane feed changed the data plane's threat maps: %+v -> %+v", before, got)
	}
}
