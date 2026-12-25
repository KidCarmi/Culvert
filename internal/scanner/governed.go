package scanner

import (
	"errors"
	"sort"
)

// A managed data plane's DPI bypass hosts are GOVERNED by its control plane
// (CFG-001, owner decision of 2026-12-19: blocklist mode, blocklist
// exceptions and DPI bypass hosts are control-plane owned, and local
// configuration must not neutralize centrally enforced security policy). A
// bypass host skips DPI entirely, so a local one exempts a host from the
// patterns the control plane distributes. The control plane's patterns and
// bypass hosts are installed together by ApplyControlPlane; the store bounds
// the LOCAL writer (SetBypassHostsErr: the admin door, configuration import
// and rollback) to what cannot widen central policy:
//
//   - a local write never adds a bypass host;
//   - a local removal (it only narrows the bypass) is accepted only until a
//     control-plane install has carried the bypass hosts (BypassHostsAsserted):
//     before that, under an older control plane or one whose list is
//     unproven, the list is still the node's own;
//   - after that the list has no local writer.
//
// The control-plane apply path itself never needs the predicate: it is the
// governed path by construction. The patterns' local doors are refused on a
// managed data plane by package main (they were cluster-synced first).

// ErrControlPlaneGoverned is returned by a local write the control plane owns
// on a governed store (a managed data plane): the DPI bypass hosts.
var ErrControlPlaneGoverned = errors.New("DPI bypass hosts are control-plane managed on this data-plane node")

// SetControlPlaneGoverned injects the predicate that says whether a control
// plane governs this store (the application passes its managed-data-plane
// check). nil, the default, governs nothing: a standalone gateway, a control
// plane and an HA pair keep every local write. The predicate is evaluated
// before the store's lock is taken, never under it.
func (s *ContentScanner) SetControlPlaneGoverned(fn func() bool) {
	if fn == nil {
		s.governed.Store(nil)
		return
	}
	s.governed.Store(&fn)
}

// governedNow reports whether a control plane governs this store now.
func (s *ContentScanner) governedNow() bool {
	fn := s.governed.Load()
	return fn != nil && (*fn)()
}

// ControlPlaneState is the DPI policy a peer's configuration snapshot (a
// control plane's, or an HA leader's) carries. Each half is a presence field:
// unset means the snapshot did not carry it (an older control plane, or one
// whose list is unproven), and the node keeps its last-known value; absence
// is not an authoritative update, and never an empty one. A set, empty list
// is an explicit "none".
type ControlPlaneState struct {
	Patterns       []string
	PatternsSet    bool
	BypassHosts    []string
	BypassHostsSet bool
}

// ApplyControlPlane installs the peer's patterns and bypass hosts in ONE
// write-locked section, so the tunnel's gate (IsBypassHost, then Scan) never
// pairs one policy's bypass list with the other's patterns. An invalid
// pattern refuses the whole install before anything changes: the bypass
// hosts exempt hosts from exactly those patterns, so they are never installed
// beside patterns they were not published with. Each carried list is the
// leader's authority (it publishes only proven lists), so it is proven even
// when it equals this node's own; a carried bypass list is also asserted
// (BypassHostsAsserted). The caller persists with Save.
func (s *ContentScanner) ApplyControlPlane(st ControlPlaneState) error {
	var next *patternSet
	if st.PatternsSet {
		compiled, err := compilePatterns(st.Patterns)
		if err != nil {
			return err
		}
		next = &patternSet{raw: append([]string(nil), st.Patterns...), compiled: compiled}
	}
	var bypass map[string]bool
	if st.BypassHostsSet {
		bypass = normalizeBypassHosts(st.BypassHosts)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if next != nil {
		s.set.Store(next)
		s.emptyAuth.Store(true)
		s.rev++
	}
	if bypass != nil {
		s.bypassHosts = bypass
		s.bypassAuth, s.bypassAsserted = true, true
	}
	s.gens.Mutated(s.path)
	return nil
}

// BypassHostsAsserted reports whether a control-plane install carried the
// bypass hosts (see bypassAsserted).
func (s *ContentScanner) BypassHostsAsserted() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bypassAsserted
}

// BypassHostsForPublish is BypassHosts with whether the contents are
// authoritative, read in one critical section (the CLU-010 capture). An
// unproven list is published as absent, so it never clears the fleet's.
// Every write of the authority happens under mu with the contents it
// describes, and no write of it is ever taken back (unlike the patterns'
// adoption, ListForPublish), so the read lock alone pairs them.
func (s *ContentScanner) BypassHostsForPublish() ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.bypassHosts))
	for h := range s.bypassHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, s.bypassAuth
}

// SameBypassHosts reports whether hosts, normalized as SetBypassHosts
// normalizes them, are exactly the current bypass list.
func (s *ContentScanner) SameBypassHosts(hosts []string) bool {
	m := normalizeBypassHosts(hosts)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(m) == len(s.bypassHosts) && subsetOf(m, s.bypassHosts)
}
