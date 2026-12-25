package secscan

// F-018: ScanBody's nil cannot say what happened to a body — it is the answer
// for "scanned, clean", for "never scanned" and for "forwarded because the
// engine was down". These tests pin ScanBodyOutcome, which names the branch,
// against every outcome the two back ends really produce, and pin that naming
// it changes nothing: the Result is ScanBody's, value for value.

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/hashcache"
)

// localOutcomeCase builds a fresh scanner and body for one local outcome.
type localOutcomeCase struct {
	name      string
	build     func(t *testing.T) (*Scanner, []byte)
	want      Outcome
	wantBlock bool
}

func localOutcomeCases() []localOutcomeCase {
	deps := func(clam ClamScanner, yara *fakeYARA, excluded bool) Deps {
		d := Deps{Yara: yara, Excl: fakeExcl{excluded: excluded}, Feed: fakeFeed{}}
		if clam != nil {
			d.Clam = clam
		}
		return d
	}
	body := []byte("F-018 local outcome body")
	return []localOutcomeCase{
		{
			name: "no engine configured",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(nil, &fakeYARA{}, false)), body
			},
			want: OutcomeSkippedDisabled,
		},
		{
			name: "empty body",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(&fakeClam{}, &fakeYARA{}, false)), nil
			},
			want: OutcomeNotApplicable,
		},
		{
			name: "hash on the admin allowlist",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(&fakeClam{name: "EICAR", found: true}, &fakeYARA{}, true)), body
			},
			want: OutcomeSkippedExcluded,
		},
		{
			name: "clamav scanned clean",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(&fakeClam{}, &fakeYARA{}, false)), body
			},
			want: OutcomeScannedClean,
		},
		{
			name: "yara only scanned clean",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(nil, &fakeYARA{loaded: true, enabled: true}, false)), body
			},
			want: OutcomeScannedClean,
		},
		{
			// BodyScanEnabled keys on rules being LOADED; the YARA leg honours
			// the runtime toggle. With no ClamAV client nothing reads the body,
			// and the row must not call that a scan.
			name: "yara loaded but switched off and no clamav",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(nil, &fakeYARA{loaded: true, enabled: false}, false)), body
			},
			want: OutcomeSkippedDisabled,
		},
		{
			name: "clamav finding",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(&fakeClam{name: "EICAR", found: true}, &fakeYARA{}, false)), body
			},
			want: OutcomeBlocked, wantBlock: true,
		},
		{
			name: "yara finding",
			build: func(*testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(nil, &fakeYARA{loaded: true, enabled: true, matches: []string{"rule_a"}}, false)), body
			},
			want: OutcomeBlocked, wantBlock: true,
		},
		{
			// CHAOS-10 posture: a ClamAV engine error forwards the body. YARA
			// answering clean does not make that a clean scan.
			name: "clamav engine error fails open",
			build: func(t *testing.T) (*Scanner, []byte) {
				return newEnabledTestScanner(deps(&fakeClam{scanErr: uniqueClamErr(t)}, &fakeYARA{loaded: true, enabled: true}, false)), body
			},
			want: OutcomeFailedOpen,
		},
		{
			name: "scan budget exhausted fails closed",
			build: func(t *testing.T) (*Scanner, []byte) {
				withScanBudget(t, 20*time.Millisecond)
				clam := newGatedClam()
				t.Cleanup(func() { close(clam.release) })
				return newSlowScanner(t, clam, time.Hour), body
			},
			want: OutcomeFailedClosed, wantBlock: true,
		},
	}
}

func TestScanBodyOutcome_Local(t *testing.T) {
	for _, tc := range localOutcomeCases() {
		t.Run(tc.name, func(t *testing.T) {
			ss, data := tc.build(t)
			res, got := ss.ScanBodyOutcome(data)
			if got != tc.want {
				t.Fatalf("outcome = %q, want %q (result %+v)", got, tc.want, res)
			}
			if (res != nil) != tc.wantBlock {
				t.Fatalf("blocked = %v, want %v (result %+v)", res != nil, tc.wantBlock, res)
			}
		})
	}
}

// A verdict replayed from the hash cache is the earlier answer for the same
// bytes, so it reports what that answer was — including the short fail-closed
// cooldown, which is an infrastructure refusal, not a finding.
func TestScanBodyOutcome_LocalCacheReplay(t *testing.T) {
	data := []byte("F-018 cached body")
	hash := hashcache.SHA256Hex(data)
	for _, tc := range []struct {
		name   string
		cached hashcache.ScanCacheResult
		want   Outcome
	}{
		{"cached clean", hashcache.ScanCacheResult{Clean: true, Source: "clean"}, OutcomeScannedClean},
		{"cached finding", hashcache.ScanCacheResult{Reason: "EICAR", Source: "clamav"}, OutcomeBlocked},
		{"cached timeout cooldown", hashcache.ScanCacheResult{Reason: "scan timeout", Source: "timeout"}, OutcomeFailedClosed},
		{"cached allow with no engine", hashcache.ScanCacheResult{Clean: true, Source: "unscanned"}, OutcomeSkippedDisabled},
		{"cached allow after a fail-open", hashcache.ScanCacheResult{Clean: true, Source: "failed_open"}, OutcomeFailedOpen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clam := &fakeClam{}
			ss := newSlowScanner(t, clam, time.Hour)
			ss.CacheSet(hash, tc.cached)
			res, got := ss.ScanBodyOutcome(data)
			if got != tc.want {
				t.Fatalf("outcome = %q, want %q", got, tc.want)
			}
			if (res != nil) == tc.cached.Clean {
				t.Fatalf("result %+v disagrees with the cached verdict %+v", res, tc.cached)
			}
			if clam.calls != 0 {
				t.Fatalf("a cache hit must not rescan; clam ran %d times", clam.calls)
			}
		})
	}
}

// Reporting the outcome must not change the verdict: for every local case the
// Result of ScanBodyOutcome equals ScanBody's on an identically built scanner.
func TestScanBodyOutcome_LocalResultIsScanBodys(t *testing.T) {
	for _, tc := range localOutcomeCases() {
		t.Run(tc.name, func(t *testing.T) {
			ssA, data := tc.build(t)
			viaOutcome, _ := ssA.ScanBodyOutcome(data)
			ssB, _ := tc.build(t)
			plain := ssB.ScanBody(data)
			if !reflect.DeepEqual(viaOutcome, plain) {
				t.Fatalf("ScanBodyOutcome result %+v != ScanBody result %+v", viaOutcome, plain)
			}
		})
	}
}

func TestScanBodyOutcome_Remote(t *testing.T) {
	refused := func(t *testing.T) *RemoteScanner {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		url := srv.URL
		srv.Close() // nothing is listening: the dial is refused
		return newRemoteAt(t, url)
	}
	status := func(code int) func(t *testing.T) *RemoteScanner {
		return func(t *testing.T) *RemoteScanner {
			return newRemoteAt(t, sidecar(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }).URL)
		}
	}
	reply := func(resp ScanResponse) func(t *testing.T) *RemoteScanner {
		return func(t *testing.T) *RemoteScanner { return newRemoteAt(t, jsonSidecar(t, resp).URL) }
	}
	for _, tc := range []struct {
		name      string
		build     func(t *testing.T) *RemoteScanner
		want      Outcome
		wantBlock bool
	}{
		{"scan service refuses the connection: fail open", refused, OutcomeFailedOpen, false},
		{"scan service answers 500: fail open", status(http.StatusInternalServerError), OutcomeFailedOpen, false},
		{"200 with no verdict: fail open", reply(ScanResponse{}), OutcomeFailedOpen, false},
		{"scan service at capacity (429): fail closed", status(http.StatusTooManyRequests), OutcomeFailedClosed, true},
		{"scan budget exhausted: fail closed", func(t *testing.T) *RemoteScanner {
			withScanBudget(t, 30*time.Millisecond)
			var release atomic.Bool
			srv := sidecar(t, func(_ http.ResponseWriter, r *http.Request) {
				for !release.Load() && r.Context().Err() == nil {
					time.Sleep(5 * time.Millisecond)
				}
			})
			t.Cleanup(func() { release.Store(true) })
			return newRemoteAt(t, srv.URL)
		}, OutcomeFailedClosed, true},
		{"object over the scan service window (413)", status(http.StatusRequestEntityTooLarge), OutcomeSkippedSize, false},
		{"affirmative clean", reply(ScanResponse{Clean: true}), OutcomeScannedClean, false},
		{"finding", reply(ScanResponse{Blocked: true, Reason: "EICAR", Source: "clamav"}), OutcomeBlocked, true},
		{"the scan service's own budget refusal", reply(ScanResponse{Blocked: true, Reason: "scan timeout", Source: "timeout"}), OutcomeFailedClosed, true},
		{"disabled", func(*testing.T) *RemoteScanner { return &RemoteScanner{} }, OutcomeSkippedDisabled, false},
		{"hash on the admin allowlist", func(t *testing.T) *RemoteScanner {
			rs := reply(ScanResponse{Blocked: true, Reason: "EICAR", Source: "clamav"})(t)
			rs.SetExclusions(fakeExcl{excluded: true})
			return rs
		}, OutcomeSkippedExcluded, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetRemoteLogGates(t)
			data := []byte("F-018 remote outcome body")
			res, got := tc.build(t).ScanBodyOutcome(data, "text/plain")
			if got != tc.want {
				t.Fatalf("outcome = %q, want %q (result %+v)", got, tc.want, res)
			}
			if (res != nil) != tc.wantBlock {
				t.Fatalf("blocked = %v, want %v (result %+v)", res != nil, tc.wantBlock, res)
			}
			// Same back end, same body, through the original entry point.
			if plain := tc.build(t).ScanBody(data, "text/plain"); !reflect.DeepEqual(plain, res) {
				t.Fatalf("ScanBody result %+v != ScanBodyOutcome result %+v", plain, res)
			}
		})
	}
}

// The vocabulary is closed and each value is distinct and non-empty: the
// record, the API description and both consoles enumerate exactly this list.
func TestOutcomes_ClosedVocabulary(t *testing.T) {
	want := []Outcome{
		"scanned_clean", "scanned_partial", "blocked", "failed_closed", "failed_open",
		"skipped_size", "skipped_type", "skipped_disabled", "skipped_excluded", "not_applicable",
	}
	if got := Outcomes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Outcomes() = %v, want %v", got, want)
	}
	if OutcomeNone != "" {
		t.Fatalf("OutcomeNone must be the empty string so the record omits it, got %q", OutcomeNone)
	}
}

// outcomeOfResult is the single place a blocking Result is classified.
func TestOutcomeOfResult(t *testing.T) {
	if got := outcomeOfResult(&Result{Blocked: true, Source: "timeout"}); got != OutcomeFailedClosed {
		t.Fatalf("a timeout-sourced block is a scan that did not finish, got %q", got)
	}
	for _, src := range []string{"clamav", "yara", "dpi", ""} {
		if got := outcomeOfResult(&Result{Blocked: true, Source: src}); got != OutcomeBlocked {
			t.Fatalf("source %q: got %q, want blocked", src, got)
		}
	}
}

// degradedYARA is a matcher whose engine admits the body without finishing
// the match (yara.RuleSet.MatchDegraded under fail_open_with_alert).
type degradedYARA struct{ fakeYARA }

func (d *degradedYARA) MatchDegraded(data []byte) ([]string, bool) {
	return d.Match(data), true
}

// An allow must say what it rested on, on the first request AND on the cache
// replay. Before this, both the replays below read scanned_clean although no
// engine had completed an inspection of the body.
func TestScanBodyOutcome_AllowProvenanceSurvivesCacheReplay(t *testing.T) {
	for _, tc := range []struct {
		name string
		yara YARAMatcher
		want Outcome
	}{
		{"rules loaded, toggle off, no ClamAV", &fakeYARA{loaded: true, enabled: false}, OutcomeSkippedDisabled},
		{"rule engine admitted the body unfinished", &degradedYARA{fakeYARA{loaded: true, enabled: true}}, OutcomeFailedOpen},
		{"rule engine finished clean", &fakeYARA{loaded: true, enabled: true}, OutcomeScannedClean},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ss := newEnabledTestScanner(Deps{Yara: tc.yara})
			data := []byte("F-018 provenance " + tc.name)
			for _, pass := range []string{"first scan", "cache replay"} {
				res, got := ss.ScanBodyOutcome(data)
				if res != nil {
					t.Fatalf("%s: blocked %+v; the forwarding decision must not change", pass, res)
				}
				if got != tc.want {
					t.Fatalf("%s: outcome = %q, want %q", pass, got, tc.want)
				}
			}
			if c, ok := ss.CacheGet(hashcache.SHA256Hex(data)); !ok || !c.Clean {
				t.Fatalf("the allow was not cached as before: %+v ok=%v", c, ok)
			}
		})
	}
}
