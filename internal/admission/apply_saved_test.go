package admission

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// savedInput is what one admin_settings.json holds for both owners.
type savedInput struct {
	ipSaved    bool
	mode       string
	list       []string
	rlSaved    bool
	rpm        int
	exemptions []string
}

func (in *savedInput) ipFilter() SavedIPFilter {
	return SavedIPFilter{Saved: in.ipSaved, Mode: in.mode, Entries: in.list}
}

func (in *savedInput) rateLimit() SavedRateLimit {
	return SavedRateLimit{Saved: in.rlSaved, RPM: in.rpm, Exemptions: in.exemptions}
}

// inlineRestore is applyAdminIPFilter and applyAdminRateLimit as they were
// inline in package main before the decision moved here (main cc6c4daff,
// admin_settings.go), frozen verbatim apart from the receivers, the returned
// invalid entries and the log line. It is the oracle of
// TestApplySaved_DifferentialAgainstInline: do not "fix" it.
func inlineRestore(f *IPFilter, r *RateLimiter, in *savedInput) (badIPs, badExempt []InvalidIPEntry) {
	if in.ipSaved {
		badIPs = f.Replace(in.mode, in.list)
	} else if in.mode != "" {
		f.SetMode(in.mode)
		badIPs = f.AddAll(in.list)
	}
	switch {
	case in.rlSaved && in.rpm < 0:
	case in.rlSaved && in.rpm == 0:
		r.Configure(0, time.Minute)
	case in.rpm > 0:
		r.Configure(in.rpm, time.Minute)
	}
	badExempt = r.AddExemptions(in.exemptions)
	return badIPs, badExempt
}

// ownerRestore is the moved decision, as applyAdminSecurity now calls it.
func ownerRestore(f *IPFilter, r *RateLimiter, in *savedInput) (badIPs, badExempt []InvalidIPEntry) {
	return f.ApplySaved(in.ipFilter()), r.ApplySaved(in.rateLimit())
}

type restoreFunc func(f *IPFilter, r *RateLimiter, in *savedInput) (badIPs, badExempt []InvalidIPEntry)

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

// applySavedInputs is every combination of saved markers, stored mode, list,
// limit and exempt list above.
func applySavedInputs() []savedInput {
	var out []savedInput
	for _, mode := range applySavedModes {
		for _, list := range applySavedLists {
			for _, rpm := range applySavedRPMs {
				for _, ex := range applySavedExemptions {
					for _, saved := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
						out = append(out, savedInput{ipSaved: saved[0], mode: mode, list: list, rlSaved: saved[1], rpm: rpm, exemptions: ex})
					}
				}
			}
		}
	}
	return out
}

// applySavedDifferences runs got and want over the generated input set and
// returns the inputs whose outcome differs, and how many inputs ran. It stops
// after limit differences (0: runs every input).
func applySavedDifferences(got, want restoreFunc, limit int) (diffs []string, total int) {
	inputs := applySavedInputs()
	for _, pre := range applySavedPreStates {
		for i := range inputs {
			in := &inputs[i]
			total++
			gf, gr := pre.build()
			gIP, gEx := got(gf, gr, in)
			wf, wr := pre.build()
			wIP, wEx := want(wf, wr, in)
			g, w := restoreOutcome(gf, gr, gIP, gEx), restoreOutcome(wf, wr, wIP, wEx)
			if g != w {
				diffs = append(diffs, fmt.Sprintf("pre=%s input=%+v:\n  got  %s\n  want %s", pre.name, *in, g, w))
				if len(diffs) == limit {
					return diffs, total
				}
			}
		}
	}
	return diffs, total
}

// TestApplySaved_DifferentialAgainstInline proves the move changed no
// outcome: over every combination of start-up state, saved markers, stored
// mode, list, limit and exempt list above, the owner methods leave the filter and the
// limiter exactly as the frozen inline restore did, with the same invalid
// entries reported.
func TestApplySaved_DifferentialAgainstInline(t *testing.T) {
	diffs, total := applySavedDifferences(ownerRestore, inlineRestore, 0)
	if total < 19000 {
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
// negative control: plausible wrong decisions must each produce differences,
// so a clean run above cannot come from a comparator that sees nothing.
func TestApplySaved_DifferentialDetectsADifferentDecision(t *testing.T) {
	ipOnly := func(fn func(f *IPFilter, in *savedInput) []InvalidIPEntry) restoreFunc {
		return func(f *IPFilter, r *RateLimiter, in *savedInput) (badIPs, badExempt []InvalidIPEntry) {
			return fn(f, in), r.ApplySaved(in.rateLimit())
		}
	}
	rateOnly := func(fn func(r *RateLimiter, in *savedInput) []InvalidIPEntry) restoreFunc {
		return func(f *IPFilter, r *RateLimiter, in *savedInput) (badIPs, badExempt []InvalidIPEntry) {
			return f.ApplySaved(in.ipFilter()), fn(r, in)
		}
	}
	wrong := map[string]restoreFunc{
		"legacy list replaces the seed": ipOnly(func(f *IPFilter, in *savedInput) []InvalidIPEntry {
			if in.ipSaved || in.mode != "" {
				return f.Replace(in.mode, in.list)
			}
			return nil
		}),
		"no legacy mode gate": ipOnly(func(f *IPFilter, in *savedInput) []InvalidIPEntry {
			if in.ipSaved {
				return f.Replace(in.mode, in.list)
			}
			f.SetMode(in.mode)
			return f.AddAll(in.list)
		}),
		"IP filter saved marker ignored": ipOnly(func(f *IPFilter, in *savedInput) []InvalidIPEntry {
			return f.ApplySaved(SavedIPFilter{Mode: in.mode, Entries: in.list})
		}),
		"rate limit saved marker ignored": rateOnly(func(r *RateLimiter, in *savedInput) []InvalidIPEntry {
			return r.ApplySaved(SavedRateLimit{RPM: in.rpm, Exemptions: in.exemptions})
		}),
		"saved negative limit disables the limiter": rateOnly(func(r *RateLimiter, in *savedInput) []InvalidIPEntry {
			if in.rlSaved || in.rpm > 0 {
				r.Configure(max(in.rpm, 0), time.Minute)
			}
			return r.AddExemptions(in.exemptions)
		}),
		"per-second window": rateOnly(func(r *RateLimiter, in *savedInput) []InvalidIPEntry {
			bad := r.ApplySaved(in.rateLimit())
			if in.rpm > 0 {
				r.Configure(in.rpm, time.Second)
			}
			return bad
		}),
		"exemptions gated on a limit": rateOnly(func(r *RateLimiter, in *savedInput) []InvalidIPEntry {
			s := in.rateLimit()
			if in.rpm <= 0 {
				s.Exemptions = nil
			}
			return r.ApplySaved(s)
		}),
	}
	for name, fn := range wrong {
		if diffs, _ := applySavedDifferences(fn, inlineRestore, 1); len(diffs) == 0 {
			t.Errorf("%s: the differential found no difference: it cannot tell decisions apart", name)
		}
	}
}

// TestApplySaved_IPFilterSavedSemantics pins the restore of a mode and list an
// admin saved (ip_filter_saved).
func TestApplySaved_IPFilterSavedSemantics(t *testing.T) {
	t.Run("saved off and empty list replace the seed", func(t *testing.T) {
		f := NewIPFilter()
		f.SetMode("allow")
		_ = f.AddAll([]string{"203.0.113.7"})
		if bad := f.ApplySaved(SavedIPFilter{Saved: true}); bad != nil {
			t.Fatalf("invalid entries = %v, want none", bad)
		}
		if f.Mode() != "" || len(f.List()) != 0 || !f.Allowed("192.0.2.99") {
			t.Fatalf("a filter the admin turned off came back: mode %q list %q", f.Mode(), f.List())
		}
	})
	t.Run("saved list replaces the seed", func(t *testing.T) {
		f := NewIPFilter()
		f.SetMode("allow")
		_ = f.AddAll([]string{"203.0.113.7"})
		bad := f.ApplySaved(SavedIPFilter{Saved: true, Mode: "allow", Entries: []string{"192.0.2.10", "not-an-ip"}})
		if len(bad) != 1 || bad[0].Entry != "not-an-ip" {
			t.Fatalf("invalid entries = %v, want exactly not-an-ip", bad)
		}
		if !f.Allowed("192.0.2.10") || f.Allowed("203.0.113.7") {
			t.Fatal("an address the admin removed from the saved allowlist is admitted again by the seed")
		}
	})
}

// TestApplySaved_IPFilterLegacySemantics pins the restore of a file written
// before the saved marker existed.
func TestApplySaved_IPFilterLegacySemantics(t *testing.T) {
	t.Run("legacy empty mode restores nothing, entries included", func(t *testing.T) {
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
	for _, tc := range []struct {
		name       string
		saved      bool
		rpm        int
		wantLimit  int
		wantWindow time.Duration
	}{
		{"legacy 0 keeps the start-up limit", false, 0, 30, time.Second},
		{"legacy negative keeps the start-up limit", false, -1, 30, time.Second},
		{"saved 0 turns the limiter off", true, 0, 0, time.Minute},
		{"saved negative is refused", true, -1, 30, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRateLimiter()
			r.Configure(30, time.Second)
			_ = r.AddExemptions([]string{"10.0.0.0/8"})
			s := SavedRateLimit{Saved: tc.saved, RPM: tc.rpm, Exemptions: []string{"192.0.2.10", "bogus"}}
			if got, want := s.Refused(), tc.saved && tc.rpm < 0; got != want {
				t.Errorf("Refused() = %t, want %t", got, want)
			}
			if bad := r.ApplySaved(s); len(bad) != 1 || bad[0].Entry != "bogus" {
				t.Errorf("invalid exemptions = %v, want exactly bogus", bad)
			}
			if r.Limit() != tc.wantLimit || r.Window() != tc.wantWindow || r.Enabled() != (tc.wantLimit > 0) {
				t.Errorf("limit %d window %s enabled %t, want %d per %s", r.Limit(), r.Window(), r.Enabled(), tc.wantLimit, tc.wantWindow)
			}
			// Restored whatever the limit (CLU-010).
			if !r.IsExempt("192.0.2.10") || !r.IsExempt("10.1.2.3") {
				t.Error("the exemptions were not restored next to the start-up ones")
			}
		})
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
