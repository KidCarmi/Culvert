package admission

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// legacyInlineRestore is applyAdminSecurity's IP-filter and rate-limit restore
// as it was inline in package main before the decision moved here (main
// 6a2b9bf4c, admin_settings.go), frozen verbatim apart from the receivers.
// It is the oracle of TestApplySaved_DifferentialAgainstInline: do not
// "fix" it.
func legacyInlineRestore(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, exemptions []string) (badIPs, badExempt []InvalidIPEntry) {
	if mode != "" {
		f.SetMode(mode)
		badIPs = f.AddAll(list)
	}
	if rpm > 0 {
		r.Configure(rpm, time.Minute)
		badExempt = r.AddExemptions(exemptions)
	}
	return badIPs, badExempt
}

// ownerRestore is the moved decision, as applyAdminSecurity now calls it.
func ownerRestore(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, exemptions []string) (badIPs, badExempt []InvalidIPEntry) {
	badIPs = f.ApplySaved(SavedIPFilter{Mode: mode, Entries: list})
	badExempt = r.ApplySaved(SavedRateLimit{RPM: rpm, Exemptions: exemptions})
	return badIPs, badExempt
}

type restoreFunc func(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, exemptions []string) (badIPs, badExempt []InvalidIPEntry)

// applySavedPreState is the start-up state a restore lands on: what
// config.yaml, flags or an earlier step installed before admin_settings.json
// is read.
type applySavedPreState struct {
	name       string
	mode       string
	list       []string
	rpm        int
	window     time.Duration
	exemptions []string
}

var applySavedPreStates = []applySavedPreState{
	{name: "fresh"},
	{name: "yaml-block", mode: "block", list: []string{"203.0.113.7", "198.51.100.0/24"}},
	{name: "yaml-allow", mode: "allow", list: []string{"192.0.2.10", "2001:db8::/32"}, rpm: 30, window: time.Second, exemptions: []string{"10.0.0.0/8"}},
	{name: "corrupt-mode", mode: "permit", list: []string{"192.0.2.10"}, rpm: 5, window: time.Minute},
}

var (
	applySavedModes = []string{"", "allow", "block", "permit", "ALLOW", "block "}
	applySavedLists = [][]string{
		nil,
		{},
		{"192.0.2.10"},
		{"192.0.2.10", "192.0.2.10"},
		{"198.51.100.0/24", "203.0.113.7"},
		{"2001:db8::1", "::ffff:192.0.2.20", "10.0.0.0/8"},
		{"not-an-ip", "192.0.2.30", "300.1.1.1", "192.0.2.0/33"},
		{"not-an-ip"},
	}
	applySavedRPMs       = []int{-5, 0, 1, 60, 600}
	applySavedExemptions = [][]string{
		nil,
		{},
		{"10.0.0.0/8"},
		{"192.0.2.10", "2001:db8::/32"},
		{"bogus", "192.0.2.40"},
	}
	// applySavedProbes are the addresses whose Allowed/IsExempt verdicts are
	// compared: listed, unlisted, inside and outside every CIDR above, both
	// families, an IPv4-mapped spelling and garbage.
	applySavedProbes = []string{
		"192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.40", "192.0.2.99",
		"198.51.100.5", "203.0.113.7", "203.0.113.8", "10.1.2.3", "11.0.0.1",
		"2001:db8::1", "2001:db8::2", "2001:db9::1", "::ffff:192.0.2.20", "garbage",
	}
)

func (p applySavedPreState) build() (*IPFilter, *RateLimiter) {
	f, r := NewIPFilter(), NewRateLimiter()
	f.SetMode(p.mode)
	_ = f.AddAll(p.list)
	if p.rpm != 0 {
		r.Configure(p.rpm, p.window)
	}
	_ = r.AddExemptions(p.exemptions)
	return f, r
}

// restoreOutcome is everything a restore can change that a caller or the
// request path can observe.
func restoreOutcome(f *IPFilter, r *RateLimiter, badIPs, badExempt []InvalidIPEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mode=%q list=%q", f.Mode(), slices.Sorted(slices.Values(f.List())))
	fmt.Fprintf(&b, " limit=%d window=%s enabled=%t exempt=%q", r.Limit(), r.Window(), r.Enabled(), slices.Sorted(slices.Values(r.ListExemptions())))
	for _, ip := range applySavedProbes {
		fmt.Fprintf(&b, " %s:allowed=%t,exempt=%t", ip, f.Allowed(ip), r.IsExempt(ip))
	}
	for _, bad := range badIPs {
		fmt.Fprintf(&b, " badIP[%q:%v]", bad.Entry, bad.Err)
	}
	for _, bad := range badExempt {
		fmt.Fprintf(&b, " badExempt[%q:%v]", bad.Entry, bad.Err)
	}
	return b.String()
}

// applySavedDifferences runs got and want over the generated input set and
// returns every input whose outcome differs, and how many inputs ran.
func applySavedDifferences(got, want restoreFunc) (diffs []string, total int) {
	for _, pre := range applySavedPreStates {
		for _, mode := range applySavedModes {
			for _, list := range applySavedLists {
				for _, rpm := range applySavedRPMs {
					for _, ex := range applySavedExemptions {
						total++
						gf, gr := pre.build()
						gIP, gEx := got(gf, gr, mode, list, rpm, ex)
						wf, wr := pre.build()
						wIP, wEx := want(wf, wr, mode, list, rpm, ex)
						g, w := restoreOutcome(gf, gr, gIP, gEx), restoreOutcome(wf, wr, wIP, wEx)
						if g != w {
							diffs = append(diffs, fmt.Sprintf("pre=%s mode=%q list=%q rpm=%d exempt=%q:\n  got  %s\n  want %s", pre.name, mode, list, rpm, ex, g, w))
						}
					}
				}
			}
		}
	}
	return diffs, total
}

// TestApplySaved_DifferentialAgainstInline proves the move changed no
// outcome: over every combination of start-up state, stored mode, list,
// limit and exempt list above, the owner methods leave the filter and the
// limiter exactly as the frozen inline restore did, with the same invalid
// entries reported.
func TestApplySaved_DifferentialAgainstInline(t *testing.T) {
	diffs, total := applySavedDifferences(ownerRestore, legacyInlineRestore)
	if total < 4000 {
		t.Fatalf("the generated input set shrank to %d combinations", total)
	}
	for i, d := range diffs {
		if i == 10 {
			t.Errorf("... and %d more", len(diffs)-10)
			break
		}
		t.Error(d)
	}
	t.Logf("%d combinations, %d differences", total, len(diffs))
}

// TestApplySaved_DifferentialDetectsADifferentDecision is the comparator's
// negative control: plausible wrong decisions (the RC3 saved-authoritative
// Replace applied to a legacy file, a restore that ignores the mode gate, a
// limit restored per second) must each produce differences, so a clean run
// above cannot come from a comparator that sees nothing.
func TestApplySaved_DifferentialDetectsADifferentDecision(t *testing.T) {
	wrong := map[string]restoreFunc{
		"replace instead of append": func(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, ex []string) ([]InvalidIPEntry, []InvalidIPEntry) {
			var bad []InvalidIPEntry
			if mode != "" {
				bad = f.Replace(mode, list)
			}
			return bad, r.ApplySaved(SavedRateLimit{RPM: rpm, Exemptions: ex})
		},
		"no mode gate": func(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, ex []string) ([]InvalidIPEntry, []InvalidIPEntry) {
			f.SetMode(mode)
			return f.AddAll(list), r.ApplySaved(SavedRateLimit{RPM: rpm, Exemptions: ex})
		},
		"per-second window": func(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, ex []string) ([]InvalidIPEntry, []InvalidIPEntry) {
			var bad []InvalidIPEntry
			if rpm > 0 {
				r.Configure(rpm, time.Second)
				bad = r.AddExemptions(ex)
			}
			return f.ApplySaved(SavedIPFilter{Mode: mode, Entries: list}), bad
		},
		"exemptions without a limit": func(f *IPFilter, r *RateLimiter, mode string, list []string, rpm int, ex []string) ([]InvalidIPEntry, []InvalidIPEntry) {
			if rpm > 0 {
				r.Configure(rpm, time.Minute)
			}
			return f.ApplySaved(SavedIPFilter{Mode: mode, Entries: list}), r.AddExemptions(ex)
		},
	}
	for name, fn := range wrong {
		if diffs, _ := applySavedDifferences(fn, legacyInlineRestore); len(diffs) == 0 {
			t.Errorf("%s: the differential found no difference: it cannot tell decisions apart", name)
		}
	}
}

// TestApplySaved_IPFilterSemantics pins the restore decision case by case.
func TestApplySaved_IPFilterSemantics(t *testing.T) {
	t.Run("empty mode restores nothing, entries included", func(t *testing.T) {
		f := NewIPFilter()
		f.SetMode("block")
		_ = f.AddAll([]string{"203.0.113.7"})
		if bad := f.ApplySaved(SavedIPFilter{Entries: []string{"192.0.2.10", "not-an-ip"}}); bad != nil {
			t.Fatalf("an ignored list reported invalid entries: %v", bad)
		}
		if f.Mode() != "block" || !slices.Equal(f.List(), []string{"203.0.113.7"}) {
			t.Fatalf("empty saved mode changed the filter: mode %q list %q", f.Mode(), f.List())
		}
	})
	t.Run("mode installed, entries appended to the seed", func(t *testing.T) {
		f := NewIPFilter()
		f.SetMode("block")
		_ = f.AddAll([]string{"203.0.113.7"})
		bad := f.ApplySaved(SavedIPFilter{Mode: "allow", Entries: []string{"192.0.2.10", "not-an-ip"}})
		if len(bad) != 1 || bad[0].Entry != "not-an-ip" {
			t.Fatalf("invalid entries = %v, want exactly not-an-ip", bad)
		}
		if got := slices.Sorted(slices.Values(f.List())); f.Mode() != "allow" || !slices.Equal(got, []string{"192.0.2.10", "203.0.113.7"}) {
			t.Fatalf("mode %q list %q, want allow with the seed and the saved entry", f.Mode(), got)
		}
		if !f.Allowed("192.0.2.10") || !f.Allowed("203.0.113.7") || f.Allowed("192.0.2.99") {
			t.Fatal("the restored allowlist is not what the request path enforces")
		}
	})
	t.Run("unknown mode stored verbatim and fails closed", func(t *testing.T) {
		f := NewIPFilter()
		_ = f.ApplySaved(SavedIPFilter{Mode: "permit", Entries: []string{"192.0.2.10"}})
		if f.Mode() != "permit" || f.Allowed("192.0.2.10") || f.Allowed("192.0.2.99") {
			t.Fatalf("a corrupt saved mode must deny all: mode %q", f.Mode())
		}
	})
	t.Run("mode with no entries publishes the mode", func(t *testing.T) {
		f := NewIPFilter()
		_ = f.AddAll([]string{"192.0.2.10"})
		_ = f.ApplySaved(SavedIPFilter{Mode: "block"})
		if f.Allowed("192.0.2.10") || !f.Allowed("192.0.2.99") {
			t.Fatal("a saved mode with an empty list was not published")
		}
	})
}

// TestApplySaved_RateLimitSemantics pins the limiter's restore decision.
func TestApplySaved_RateLimitSemantics(t *testing.T) {
	for _, rpm := range []int{0, -1} {
		r := NewRateLimiter()
		r.Configure(30, time.Second)
		_ = r.AddExemptions([]string{"10.0.0.0/8"})
		if bad := r.ApplySaved(SavedRateLimit{RPM: rpm, Exemptions: []string{"192.0.2.10", "bogus"}}); bad != nil {
			t.Fatalf("rpm %d: ignored exemptions reported invalid entries: %v", rpm, bad)
		}
		if r.Limit() != 30 || r.Window() != time.Second || r.IsExempt("192.0.2.10") || !r.IsExempt("10.1.2.3") {
			t.Fatalf("rpm %d changed the limiter: limit %d window %s", rpm, r.Limit(), r.Window())
		}
	}
	r := NewRateLimiter()
	r.Configure(2, time.Minute)
	const ip = "192.0.2.50"
	first, second, third := r.Allow(ip), r.Allow(ip), r.Allow(ip)
	if !first || !second || third {
		t.Fatal("fixture: a limit of 2 did not admit exactly two requests")
	}
	_ = r.AddExemptions([]string{"10.0.0.0/8"})
	bad := r.ApplySaved(SavedRateLimit{RPM: 3, Exemptions: []string{"192.0.2.10", "bogus"}})
	if len(bad) != 1 || bad[0].Entry != "bogus" {
		t.Fatalf("invalid exemptions = %v, want exactly bogus", bad)
	}
	if r.Limit() != 3 || r.Window() != time.Minute || !r.Enabled() {
		t.Fatalf("limit %d window %s enabled %t, want 3 per minute", r.Limit(), r.Window(), r.Enabled())
	}
	if !r.IsExempt("192.0.2.10") || !r.IsExempt("10.1.2.3") {
		t.Fatal("the saved exemption was not appended to the existing ones")
	}
	// Configure retains counts: two requests are already in the window.
	if !r.Allow(ip) || r.Allow(ip) {
		t.Fatal("the restore discarded the retained window: the limit must apply to the requests already counted")
	}
}
