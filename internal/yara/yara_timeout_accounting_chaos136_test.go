package yara

// yara_timeout_accounting_chaos136_test.go — CHAOS-136: the degradation cause
// the scanner's own health surface could not see.
//
// The YARA regex engine has exactly three ways to return a verdict it did not
// derive from the rule, and matchRegex enumerates all three: SATURATION
// (yaraSaturationCheck), a contained PANIC (the regexrunner guard, CHAOS-25)
// and a TIMEOUT (yaraTimeoutResult). Two were counted cumulatively and
// published on the scan-status surface as yara_saturation_skips and
// yara_match_panics. The third had NO COUNTER ANYWHERE — and it is the only one
// of the three driven by CONTENT rather than by capacity or by a bug, so it is
// the only one a client can aim.
//
// Measured on the production RuleSet.Match path BEFORE the fix, with every
// match overrunning its budget (one body, 10 regex strings, alerting enabled
// and a subscriber present):
//
//	posture               condition      timeout log lines    alerts   counter
//	fail_closed           any of them            1               0      (none)
//	fail_open_with_alert  any of them           10               0      (none)
//	fail_closed           all of them           10               0      (none)
//	fail_open_with_alert  all of them            1               0      (none)
//
// linear in the string count on the amplifying diagonal (20 strings → 20 lines,
// 50 → 50). Three defects, one per column:
//
//  1. NO MAGNITUDE. The only timeout signal was the yaraInflight GAUGE, handed
//     back the moment the runaway match returns, so an operator reading the
//     surface after the episode saw a healthy zero. The DPI engine scanning the
//     same response bodies counted its own timeouts all along
//     (internal/scanner abandonedWorkers → dpi_abandoned_workers), so the two
//     engines in one gateway disagreed about whether this was worth counting.
//
//  2. NO ALERT, UNDER THE POSTURE NAMED FOR ONE. fireYARADegraded had exactly
//     two callers and both were the saturation path. fail_open_with_alert
//     therefore allowed unscanned content through in silence — the one word in
//     its name promising visibility was the one thing it did not do — and the
//     DEFAULT fail_closed blocked real traffic just as silently.
//
//  3. AN UNGATED LINE ON A BLOCKING SINK. Both sibling producers in yara.go
//     hold a 30 s gate whose written rationale is that matchRegex runs per
//     string definition per scanned body and internal/logsink BLOCKS a producer
//     on a full queue. That applies to the timeout and applies HARDER: a
//     timeout does not abort the scan, so the line repeats per string whenever
//     the posture's verdict is the one that cannot short-circuit the rule's
//     condition. For any rule set one of the two postures is the amplifying
//     one; for the `any of them` shape that dominates the shipped
//     yara/sample_rules.yar it is fail_open_with_alert — the posture an
//     operator picks for AVAILABILITY.
//
// The gates below pin each column, plus CONTROLS: the cheapest ways to pass
// "the line is bounded" and "an alert fires" are to stop timing out, to stop
// logging, or to alert on healthy traffic, and every one of those would be
// worse than the defect.

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// timeoutHarness captures everything the timeout path is supposed to produce
// and restores every process-global it touches — including the THIRD log rate
// gate this change added, which is as process-global as the two the
// degraded-alert harness already saves.
type timeoutHarness struct {
	mu    sync.Mutex
	lines []string

	amu    sync.Mutex
	events []alerts.Payload
	// probes counts SYNCHRONOUS HasSubscriber consultations. Negative
	// assertions must read this rather than the sink: fireYARADegraded defers
	// the Fire to a goroutine that loads the process-global sink when it RUNS,
	// so a straggler from another test in this binary can land in this
	// recorder, and the Detail is a bounded class by design so there is no
	// per-invocation marker to filter on. See yara_degraded_alert_test.go,
	// which learned this from a shuffled run.
	probes atomic.Int64
}

func (h *timeoutHarness) timeoutLines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, l := range h.lines {
		if strings.Contains(l, "regex timeout") {
			out = append(out, l)
		}
	}
	return out
}

func (h *timeoutHarness) timeoutAlerts() []string {
	h.amu.Lock()
	defer h.amu.Unlock()
	var out []string
	for _, p := range h.events {
		if p.Event == "yara_degraded" && p.Detail == yaraReasonTimeout {
			out = append(out, p.Detail)
		}
	}
	return out
}

// waitForTimeoutAlert polls until at least one timeout-class alert lands or the
// deadline passes; the dispatch is asynchronous.
func (h *timeoutHarness) waitForTimeoutAlert() []string {
	deadline := time.Now().Add(2 * time.Second)
	for {
		if a := h.timeoutAlerts(); len(a) > 0 || time.Now().After(deadline) {
			return a
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// withTimeoutHarness makes every regex match overrun its budget, captures the
// log sink and the alert sink, and restores the lot.
func withTimeoutHarness(t *testing.T, posture string, subscribed bool) *timeoutHarness {
	t.Helper()
	h := &timeoutHarness{}

	origFn := yaraMatchFn
	// How the timeout branch is actually reached here, stated precisely because
	// an earlier version of this comment got it wrong. SetTimeoutSecs(0) below
	// means time.NewTimer(0) has already fired by the time matchRegex reaches
	// its select, so the TIMER wins before the worker is scheduled; the worker
	// then dequeues the buffered job, sees abandoned and returns WITHOUT
	// calling this function. Measured: 0 entries across 200 jobs on an ordinary
	// run. It is NOT true that every match overruns its budget — what overruns
	// is the budget itself, which is the same production branch
	// (regexrunner.go's `case <-r.timer.C`) and the same accounting, but not
	// the same worker state.
	//
	// The sleep still matters, and is not dead code: under -race the worker
	// sometimes dequeues before abandon() lands, and then it DOES run this and
	// hold its charge. Measured 2-3 entries per 200 jobs under -race, which is
	// exactly how the seam race below was found. The wedged-worker state a real
	// ReDoS leaves is covered separately, on a real budget, by
	// TestChaos136_WedgedWorkerHoldsItsChargeOnARealBudget.
	yaraMatchFn = func(*regexp.Regexp, []byte) bool { time.Sleep(300 * time.Millisecond); return false }
	// Every timeout here leaves a worker wedged in that sleep, still reading
	// the yaraMatchFn seam, so the baseline below is what cleanup must wait
	// back down to before restoring it. yaraMatchFn is a plain var — safe in
	// production, where it is written once at init and only ever read, but a
	// test that writes it while an abandoned worker reads it is a genuine data
	// race, and -race on a shuffled run found exactly that (seed
	// 1796685708265642639). yaraInflight is the right signal because tracking
	// abandoned match goroutines is precisely what it is for; this is the same
	// polling idiom TestChaos25_MatchPanic_ReleasesTheInflightSlot uses.
	inflightBaseline := Inflight()

	// obs.SetSink is a process global with no getter, so restore the package
	// default on cleanup, as the other internal owners' chaos tests do.
	obs.SetSink(func(l string) { h.mu.Lock(); h.lines = append(h.lines, l); h.mu.Unlock() })

	alerts.SetSink(func(ev string, p alerts.Payload) {
		p.Event = ev
		h.amu.Lock()
		h.events = append(h.events, p)
		h.amu.Unlock()
	})
	alerts.SetSubscriberProbe(func(event string) bool {
		if event == "yara_degraded" {
			h.probes.Add(1)
		}
		return subscribed
	})

	oldTimeout, oldSecs, oldAlert := GetOnTimeout(), GetTimeoutSecs(), GetAlertDegraded()
	oldGate, oldAlertGate := lastYARATimeoutLog.Load(), lastYARATimeoutAlert.Load()
	// The approaching-saturation producer is a process-global this harness would
	// otherwise SPEND without restoring, and worse, its probes are
	// indistinguishable from the timeout path's in a subscriber-consultation
	// count. Pinning the cap far above the charge population keeps
	// yaraDegradedCheck below its 80% threshold, which makes every probe in
	// these tests attributable to the timeout dispatch AND removes the one slot
	// of headroom the 50-string rows otherwise ran against the ambient cap of
	// 50 — one leaked charge from an earlier test used to be enough to saturate
	// the 50th check and fail the row.
	oldMax, oldApproaching := GetMaxInflight(), lastYARAApproachingLog.Load()
	SetMaxInflight(100000)
	lastYARATimeoutLog.Store(0)
	lastYARATimeoutAlert.Store(0)

	t.Cleanup(func() {
		// Drain the abandoned workers before touching the seam they read.
		deadline := time.Now().Add(5 * time.Second)
		for Inflight() > inflightBaseline && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		if got := Inflight(); got > inflightBaseline {
			t.Errorf("inflight = %d after the test (baseline %d) — abandoned match goroutines did not drain, so the seam cannot be restored safely", got, inflightBaseline)
		}
		yaraMatchFn = origFn
		obs.SetSink(func(line string) { fmt.Fprintln(os.Stderr, line) })
		alerts.SetSink(func(string, alerts.Payload) {})
		alerts.SetSubscriberProbe(func(string) bool { return true })
		SetOnTimeout(oldTimeout)
		SetTimeoutSecs(oldSecs)
		SetAlertDegraded(oldAlert)
		lastYARATimeoutLog.Store(oldGate)
		lastYARATimeoutAlert.Store(oldAlertGate)
		SetMaxInflight(oldMax)
		lastYARAApproachingLog.Store(oldApproaching)
	})

	SetOnTimeout(posture)
	SetAlertDegraded(true)
	// A zero-second budget makes the timer branch deterministic against the
	// 300 ms match above; the accounting under test is identical at any budget.
	SetTimeoutSecs(0)
	return h
}

// timeoutRuleSet builds one rule with nStrings regex strings, none of which can
// match, under the given condition.
func timeoutRuleSet(t *testing.T, nStrings int, cond string) *RuleSet {
	t.Helper()
	var b strings.Builder
	b.WriteString("rule SlowRule\n{\n    strings:\n")
	for i := 0; i < nStrings; i++ {
		fmt.Fprintf(&b, "        $r%d = /never_matches_%d[a-z]+/\n", i, i)
	}
	fmt.Fprintf(&b, "    condition:\n        %s\n}\n", cond)
	y := NewRuleSet()
	if warn, err := y.LoadSource(b.String()); err != nil {
		t.Fatalf("LoadSource: %v (warnings %v)", err, warn)
	}
	return y
}

var timeoutBody = []byte(strings.Repeat("harmless body ", 1024))

// TestChaos136_TimeoutsAreCountedLosslessly is the primary gate, and it runs
// the amplifying diagonal: the magnitude the rate-limited log no longer repeats
// must survive in full in the counter. Verified failing against the pre-fix
// shape, where Timeouts() did not exist and no other counter moved at all.
func TestChaos136_TimeoutsAreCountedLosslessly(t *testing.T) {
	for _, tc := range []struct {
		posture, cond string
		strings, want int
	}{
		// The posture whose verdict cannot short-circuit the condition
		// evaluates every string, so every string times out.
		{FailOpenWithAlert, "any of them", 10, 10},
		{FailClosed, "all of them", 10, 10},
		{FailOpenWithAlert, "any of them", 50, 50},
		// The other diagonal short-circuits after the first timeout.
		{FailClosed, "any of them", 10, 1},
		{FailOpenWithAlert, "all of them", 10, 1},
	} {
		name := fmt.Sprintf("%s/%s/%d", tc.posture, strings.ReplaceAll(tc.cond, " ", "_"), tc.strings)
		t.Run(name, func(t *testing.T) {
			h := withTimeoutHarness(t, tc.posture, true)
			y := timeoutRuleSet(t, tc.strings, tc.cond)

			before := Timeouts()
			y.Match(timeoutBody)
			if got := Timeouts() - before; got != int64(tc.want) {
				t.Errorf("yara_timeouts charged %d, want %d — the counter is the only lossless record of how many verdicts came from the posture instead of the rule", got, tc.want)
			}
			// The control: the OTHER two causes must not absorb a timeout.
			if h.probes.Load() == 0 {
				t.Error("no subscriber consultation — the timeout reported nothing at all")
			}
		})
	}
}

// TestChaos136_TimeoutLogIsBoundedPerBody is the amplifier gate. One scanned
// body must cost at most ONE timeout line however many regex strings time out,
// because the sink blocks its producer and this producer sits on the request
// path of an in-line gateway. Verified failing against the pre-fix shape: 10
// strings gave 10 lines and 50 gave 50.
func TestChaos136_TimeoutLogIsBoundedPerBody(t *testing.T) {
	for _, n := range []int{10, 20, 50} {
		t.Run(fmt.Sprintf("strings=%d", n), func(t *testing.T) {
			// fail_open_with_alert + `any of them` is the amplifying diagonal
			// for the shape the shipped sample rules use.
			h := withTimeoutHarness(t, FailOpenWithAlert, true)
			y := timeoutRuleSet(t, n, "any of them")

			before := Timeouts()
			y.Match(timeoutBody)

			if charged := Timeouts() - before; charged != int64(n) {
				t.Fatalf("charged %d timeouts, want %d — the body did not exercise the amplifying path", charged, n)
			}
			if lines := h.timeoutLines(); len(lines) != 1 {
				t.Errorf("%d timeout log lines for one body with %d regex strings, want 1 — an unbounded line here adds blocking-sink latency to every proxied response", len(lines), n)
			}
		})
	}
}

// TestChaos136_TimeoutLineCarriesTheMagnitude pins the other half of the rate
// gate: suppressing the repeats is only safe because the one line that does
// emit says how many there were, exactly as the saturation line does.
func TestChaos136_TimeoutLineCarriesTheMagnitude(t *testing.T) {
	h := withTimeoutHarness(t, FailOpenWithAlert, true)
	y := timeoutRuleSet(t, 10, "any of them")

	y.Match(timeoutBody)

	lines := h.timeoutLines()
	if len(lines) != 1 {
		t.Fatalf("timeout lines = %d, want 1", len(lines))
	}
	if !strings.Contains(lines[0], "timeouts total ") {
		t.Errorf("timeout line %q does not carry the cumulative total — a gated line that drops the magnitude hides the episode it suppressed", lines[0])
	}
}

// TestChaos136_TimeoutFiresTheDegradedAlert is the posture-name gate: a setting
// spelled fail_open_with_alert must actually alert. Verified failing against
// the pre-fix shape, which fired nothing from this path in any posture.
func TestChaos136_TimeoutFiresTheDegradedAlert(t *testing.T) {
	for _, posture := range []string{FailOpenWithAlert, FailClosed} {
		t.Run(posture, func(t *testing.T) {
			h := withTimeoutHarness(t, posture, true)
			y := timeoutRuleSet(t, 3, "any of them")

			y.Match(timeoutBody)

			if got := h.waitForTimeoutAlert(); len(got) == 0 {
				t.Errorf("no yara_degraded alert with the %q class — a timeout is a verdict the posture decided, and under %s it is %s", yaraReasonTimeout, posture,
					map[string]string{FailOpenWithAlert: "unscanned content allowed through", FailClosed: "legitimate traffic blocked"}[posture])
			}
		})
	}
}

// TestChaos136_TimeoutAlertDetailIsABoundedClass keeps this producer inside the
// discipline the saturation producer was fixed into: the Detail is the dedup
// key, so interpolating the pattern or the live count would make every fire a
// distinct key, defeat dedup BY CONSTRUCTION, and land one delivery per regex
// string in the 500-entry retry queue where a scanner's own degradation evicts
// real threat_detected alerts (register rows WK-12/RS-5).
func TestChaos136_TimeoutAlertDetailIsABoundedClass(t *testing.T) {
	h := withTimeoutHarness(t, FailOpenWithAlert, true)
	y := timeoutRuleSet(t, 20, "any of them")

	// Several bodies, each re-opening the gate, so a Detail that embedded the
	// pattern or the count would show up as distinct keys.
	for i := 0; i < 5; i++ {
		lastYARATimeoutLog.Store(0)
		lastYARATimeoutAlert.Store(0)
		y.Match(timeoutBody)
	}

	// The dispatch is asynchronous, so a bare read here races it and the loop
	// below would simply not run — the assertion would pass on an empty map,
	// and would keep passing if the producer stopped firing entirely. Wait for
	// at least one, then require it.
	if got := h.waitForTimeoutAlert(); len(got) == 0 {
		t.Fatal("no yara_degraded alert recorded — the bounded-class assertion below would be vacuous")
	}
	distinct := map[string]bool{}
	h.amu.Lock()
	for _, p := range h.events {
		if p.Event == "yara_degraded" {
			distinct[p.Detail] = true
		}
	}
	h.amu.Unlock()
	if len(distinct) == 0 {
		t.Fatal("no yara_degraded details to check")
	}
	for d := range distinct {
		if !boundedDegradedReasons[d] {
			t.Errorf("yara_degraded Detail %q is not one of the bounded reason classes — the Detail is the dedup key", d)
		}
	}
}

// TestChaos136_TimeoutsAreCountedWithAlertingOff is the separation-of-concerns
// control. The counter and the operator's log record are NOT alert features: an
// operator who turned the degraded alert off must still be able to read the
// magnitude off the status surface, or the fix would have traded one blind spot
// for a setting that creates it.
func TestChaos136_TimeoutsAreCountedWithAlertingOff(t *testing.T) {
	h := withTimeoutHarness(t, FailClosed, true)
	SetAlertDegraded(false)
	y := timeoutRuleSet(t, 10, "all of them")

	before := Timeouts()
	y.Match(timeoutBody)

	if got := Timeouts() - before; got != 10 {
		t.Errorf("yara_timeouts charged %d with alerting off, want 10 — the counter must not be gated on an alert setting", got)
	}
	if lines := h.timeoutLines(); len(lines) != 1 {
		t.Errorf("timeout log lines = %d with alerting off, want 1 — the operator's log record is not an alert feature either", len(lines))
	}
	// The attributable negative: fireYARADegraded short-circuits on
	// GetAlertDegraded() before consulting HasSubscriber, so a straggler from
	// another test cannot add one of these.
	if n := h.probes.Load(); n != 0 {
		t.Errorf("%d subscriber consultations with alert_degraded off, want 0", n)
	}
}

// TestChaos136_PostureVerdictsAreUnchanged is the control that keeps the three
// gates above honest: the cheapest way to bound a log line and stop charging a
// counter is to stop timing out, which would be far worse than the defect. The
// verdict a timeout produces must still be exactly the posture's.
func TestChaos136_PostureVerdictsAreUnchanged(t *testing.T) {
	t.Run("fail_closed blocks", func(t *testing.T) {
		withTimeoutHarness(t, FailClosed, true)
		y := timeoutRuleSet(t, 3, "any of them")
		if got := y.Match(timeoutBody); len(got) != 1 || got[0] != "SlowRule" {
			t.Errorf("matched %v, want [SlowRule] — under the default posture a scanner that cannot decide must not report clean", got)
		}
	})
	t.Run("fail_open_with_alert allows", func(t *testing.T) {
		withTimeoutHarness(t, FailOpenWithAlert, true)
		y := timeoutRuleSet(t, 3, "any of them")
		before := Timeouts()
		got := y.Match(timeoutBody)
		// PRECONDITION, not decoration: these rule strings cannot match
		// anything, so "no rule fired" is ALSO the outcome when no timeout
		// happened at all. Without this the assertion below passes on a
		// healthy scan and proves nothing about the posture.
		if charged := Timeouts() - before; charged != 3 {
			t.Fatalf("charged %d timeouts, want 3 — the posture was never exercised", charged)
		}
		if len(got) != 0 {
			t.Errorf("matched %v, want none — an operator who chose availability still gets availability", got)
		}
	})
}

// TestChaos136_HealthyScanChargesNothing is the false-positive control. A rule
// set that completes must charge no timeout, emit no timeout line and consult
// no subscriber — otherwise the new counter and alert are noise that would
// train an operator to ignore both.
func TestChaos136_HealthyScanChargesNothing(t *testing.T) {
	h := &timeoutHarness{}
	obs.SetSink(func(l string) { h.mu.Lock(); h.lines = append(h.lines, l); h.mu.Unlock() })
	alerts.SetSubscriberProbe(func(event string) bool {
		if event == "yara_degraded" {
			h.probes.Add(1)
		}
		return true
	})
	oldSecs, oldAlert := GetTimeoutSecs(), GetAlertDegraded()
	t.Cleanup(func() {
		obs.SetSink(func(line string) { fmt.Fprintln(os.Stderr, line) })
		alerts.SetSubscriberProbe(func(string) bool { return true })
		SetTimeoutSecs(oldSecs)
		SetAlertDegraded(oldAlert)
	})
	SetTimeoutSecs(5)
	SetAlertDegraded(true)

	y := timeoutRuleSet(t, 10, "any of them")
	before := Timeouts()
	if got := y.Match([]byte("a clean body with nothing of interest in it")); len(got) != 0 {
		t.Errorf("healthy scan matched %v, want none", got)
	}
	if charged := Timeouts() - before; charged != 0 {
		t.Errorf("healthy scan charged %d timeouts, want 0", charged)
	}
	if lines := h.timeoutLines(); len(lines) != 0 {
		t.Errorf("healthy scan emitted %d timeout lines, want 0", len(lines))
	}
	if n := h.probes.Load(); n != 0 {
		t.Errorf("healthy scan made %d subscriber consultations, want 0", n)
	}
}

// TestChaos136_TimeoutGateIsSeparateFromSaturation pins the rule the file
// already states for its other two gates: "two failures must not share a rate
// gate". Saturation and a timeout point at different operator actions — add
// capacity versus fix a rule — so a saturation line inside the window must not
// swallow the timeout line.
func TestChaos136_TimeoutGateIsSeparateFromSaturation(t *testing.T) {
	h := withTimeoutHarness(t, FailClosed, true)

	oldSat := lastYARASaturatedLog.Load()
	t.Cleanup(func() { lastYARASaturatedLog.Store(oldSat) })
	lastYARASaturatedLog.Store(0)

	// Spend the saturation gate first.
	oldMax := GetMaxInflight()
	t.Cleanup(func() { SetMaxInflight(oldMax) })
	SetMaxInflight(0)
	yaraSaturationCheck(0)
	SetMaxInflight(oldMax)

	y := timeoutRuleSet(t, 3, "any of them")
	y.Match(timeoutBody)

	if lines := h.timeoutLines(); len(lines) != 1 {
		t.Errorf("timeout lines = %d after a saturation line in the same window, want 1 — a shared gate lets the milder state swallow the more urgent", len(lines))
	}
}

// TestChaos136_CounterSurvivesARuleReload pins the cumulative contract. LoadDir
// resets the yaraInflight GAUGE so stale timeouts cannot suppress matching
// after a reload; it must NOT reset this counter, which records that earlier
// verdicts came from the posture — a fact the reload does not undo. This is the
// same stance yara_match_panics and yara_saturation_skips already take.
func TestChaos136_CounterSurvivesARuleReload(t *testing.T) {
	withTimeoutHarness(t, FailClosed, true)
	y := timeoutRuleSet(t, 3, "any of them")

	before := Timeouts()
	y.Match(timeoutBody)
	after := Timeouts()
	if after <= before {
		t.Fatalf("no timeout charged (%d → %d)", before, after)
	}

	// Drain the outstanding charges BEFORE reloading. LoadDir ends with an
	// unconditional yaraInflight.Store(0) (yara.go), so a charge still held by
	// an abandoned worker is later given back against a zeroed gauge and drives
	// it NEGATIVE — measured at -1 from this very test. That is a real product
	// defect, recorded as the handover in the dated review's "adjacent domain"
	// section, and it must not be triggered from here: a gauge left at -1
	// leaks into the rest of the package binary, defeats this harness's own
	// drain guard (Inflight() > baseline is false at -1, so the guard can never
	// fire), and can MASK the PR #1067 fail-closed regression gate, which
	// depends on a leaked slot pushing inflight up to the cap.
	deadline := time.Now().Add(5 * time.Second)
	for Inflight() > 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := Inflight(); got != 0 {
		t.Fatalf("inflight = %d before the reload, want 0 — reloading with a charge outstanding corrupts the gauge for every later test", got)
	}

	dir := t.TempDir()
	if err := y.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if got := Inflight(); got != 0 {
		t.Errorf("inflight = %d after the reload, want 0 — this test must not leave the gauge corrupted", got)
	}
	if got := Timeouts(); got != after {
		t.Errorf("yara_timeouts = %d after a rule reload, want %d — the reload changes what will be matched next, not what earlier verdicts were decided by", got, after)
	}
}

// TestChaos136_AlertReachesAWebhookSubscribedMidEpisode is the regression gate
// for the defect an independent review of this change found: the alert dispatch
// must NOT share the log line's rate gate.
//
// The two arm on different events. yaraDegradedLogAllowed arms on the log
// ATTEMPT, while fireYARADegraded returns early when no webhook is subscribed —
// so under a shared gate the very first timeout of an episode arms the window
// with a line that dispatched nothing, and an operator who then reacts to the
// climbing counter by subscribing a webhook hears nothing until the window
// expires. That is up to a full interval of content passing unscanned under
// fail_open_with_alert, or of legitimate traffic blocked under fail_closed,
// while the engine is alerting into a gate armed on nobody's behalf.
//
// Verified failing against the shared-gate shape this commit originally had:
// the post-subscription scan produced no alert at all.
func TestChaos136_AlertReachesAWebhookSubscribedMidEpisode(t *testing.T) {
	// subscribed=false: the episode starts with no webhook configured, which is
	// the default posture and the one that arms the log gate for free.
	h := withTimeoutHarness(t, FailOpenWithAlert, false)
	y := timeoutRuleSet(t, 5, "any of them")

	before := Timeouts()
	y.Match(timeoutBody)
	if charged := Timeouts() - before; charged != 5 {
		t.Fatalf("charged %d timeouts, want 5 — the episode did not start", charged)
	}
	if got := h.timeoutAlerts(); len(got) != 0 {
		t.Fatalf("%d alerts with no subscriber, want 0", len(got))
	}
	if lines := h.timeoutLines(); len(lines) != 1 {
		t.Fatalf("timeout lines = %d, want 1 — the LOG gate should have armed", len(lines))
	}

	// The operator sees yara_timeouts climbing and configures a webhook. The
	// log gate is still armed; the alert gate must not be, because nothing was
	// ever dispatched through it.
	alerts.SetSubscriberProbe(func(event string) bool {
		if event == "yara_degraded" {
			h.probes.Add(1)
		}
		return true
	})

	y.Match(timeoutBody)

	if got := h.waitForTimeoutAlert(); len(got) == 0 {
		t.Error("no yara_degraded alert after a webhook was subscribed mid-episode — the dispatch gate was armed by a line that dispatched nothing, so the operator waits out a window they could not have known about")
	}
}

// TestChaos136_WedgedWorkerHoldsItsChargeOnARealBudget covers the production
// state the zero-budget harness above cannot reach, and which an independent
// review correctly identified as the uncovered half of this failure mode.
//
// With a zero budget the timer wins before the worker is even scheduled, so the
// match never runs and no goroutine is left burning CPU. A real ReDoS timeout
// is the opposite: the match IS running, it cannot be interrupted, and the
// worker keeps its in-flight charge until it finally returns — which is the
// whole reason yaraInflight exists and the reason the cap is sized against it.
//
// This runs on a real one-second budget against a match that overruns it, and
// pins the three properties that state: the timeout is counted, the charge is
// still held while the match runs, and it is given back afterwards so a
// repeatable fault cannot walk the gauge to the cap and resolve every later
// scan by the saturation posture instead of by its rules.
func TestChaos136_WedgedWorkerHoldsItsChargeOnARealBudget(t *testing.T) {
	entered := make(chan struct{}, 1)
	origFn := yaraMatchFn
	yaraMatchFn = func(*regexp.Regexp, []byte) bool {
		select {
		case entered <- struct{}{}:
		default:
		}
		time.Sleep(2 * time.Second) // overruns the 1 s budget below
		return false
	}
	oldSecs, oldPosture, oldMax := GetTimeoutSecs(), GetOnTimeout(), GetMaxInflight()
	t.Cleanup(func() {
		// Wait the wedged worker out before restoring the seam it reads.
		deadline := time.Now().Add(10 * time.Second)
		for Inflight() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		yaraMatchFn = origFn
		SetTimeoutSecs(oldSecs)
		SetOnTimeout(oldPosture)
		SetMaxInflight(oldMax)
	})
	SetTimeoutSecs(1)
	SetOnTimeout(FailClosed)
	SetMaxInflight(100000) // keep the saturation producers out of this test

	// One regex string, so exactly one worker is wedged.
	y := timeoutRuleSet(t, 1, "any of them")

	baseline := Inflight()
	before := Timeouts()
	start := time.Now()
	got := y.Match(timeoutBody)
	elapsed := time.Since(start)

	select {
	case <-entered:
	default:
		t.Fatal("the match never ran — this test exists to cover the case where it does")
	}
	if charged := Timeouts() - before; charged != 1 {
		t.Errorf("charged %d timeouts, want 1", charged)
	}
	if elapsed < 900*time.Millisecond {
		t.Errorf("Match returned in %s — it must wait out the real budget, not short-circuit", elapsed)
	}
	if len(got) != 1 {
		t.Errorf("matched %v, want the rule to fire — fail_closed must block content it could not decide", got)
	}
	// The charge is still held: the match is uninterruptible and still running.
	if held := Inflight() - baseline; held != 1 {
		t.Errorf("inflight delta = %d while the match is still running, want 1 — the cap must count the goroutine it cannot stop", held)
	}
	// And it comes back, so a repeatable fault cannot walk the gauge to the cap.
	deadline := time.Now().Add(10 * time.Second)
	for Inflight() > baseline && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := Inflight(); got > baseline {
		t.Errorf("inflight = %d after the match returned (baseline %d) — the abandoned worker leaked the saturation budget", got, baseline)
	}
}
