package blocklist

import (
	"errors"
	"strings"

	"github.com/KidCarmi/Culvert/internal/hostutil"
)

// A managed data plane's blocklist is GOVERNED by its control plane (CFG-001,
// owner decision of 2026-12-19): the host list, the mode that gives the list
// its meaning, and the exceptions that override both are the control plane's,
// installed together by ApplyControlPlane. The store bounds the local
// ADDITIONS, whose effect only it knows (it depends on the mode), to what
// cannot widen central policy:
//
//   - in block mode an admin's manual block, or a local feed entry, only adds
//     a restriction, so it is enforced beside the control plane's entries;
//   - in allow mode the list names the ONLY reachable hosts, so a local entry
//     would be one more grant: it is recorded (a manual block keeps its
//     attribution and is enforced again when the control plane returns to
//     block mode) but never enforced;
//   - the mode has no local writer; an exception is never added locally,
//     and is removed locally (a removal only restricts) only until a
//     control-plane install has carried the exceptions (ExceptionsAsserted):
//     before that, under an older control plane or one whose exceptions are
//     unproven, they are still the node's own.
//
// Local REMOVALS of the control plane's entries (the blocklist DELETE door,
// its unattributed cleanup, configuration import and rollback) are governed
// by the CFG-001 ownership gate in package main, not here.
//
// The control-plane apply path itself never needs the predicate: it is the
// governed path by construction. The predicate bounds the LOCAL writers.

// ErrControlPlaneGoverned is returned by a local write the control plane owns
// on a governed store (a managed data plane): the mode and the exceptions.
var ErrControlPlaneGoverned = errors.New("blocklist mode and exceptions are control-plane managed on this data-plane node")

// SetControlPlaneGoverned injects the predicate that says whether a control
// plane governs this store (the application passes its managed-data-plane
// check). nil, the default, governs nothing: a standalone gateway, a control
// plane and an HA pair keep every local door. The predicate is evaluated
// before the store's lock is taken, never under it.
func (b *Store) SetControlPlaneGoverned(fn func() bool) {
	if fn == nil {
		b.governed.Store(nil)
		return
	}
	b.governed.Store(&fn)
}

// governedNow reports whether a control plane governs this store now.
func (b *Store) governedNow() bool {
	fn := b.governed.Load()
	return fn != nil && (*fn)()
}

// localAddInertLocked reports whether a LOCAL addition to the enforcement set
// must be withheld: the store is governed and the control plane's mode is
// allow, where an added entry is an added grant. Caller holds mu.
func (b *Store) localAddInertLocked(governed bool) bool {
	return governed && b.mode == "allow"
}

// ControlPlaneState is the blocklist policy a control plane publishes.
type ControlPlaneState struct {
	// Hosts replaces the control plane's entries ("*.x" is a wildcard).
	Hosts []string
	// PolicyAbsent means the control plane published no list (it restored
	// none and nobody changed it): Hosts and Mode are ignored and the node
	// keeps its last-known list and mode, together. The mode is not applied
	// alone because it decides what the kept list means.
	PolicyAbsent bool
	// Mode is "allow" or "block"; "" means the control plane did not say (an
	// older control plane): the node keeps its mode.
	Mode string
	// Exceptions replaces the exceptions when ExceptionsSet; an empty list is
	// an explicit "none". When !ExceptionsSet (an older control plane) the
	// node keeps its last-known exceptions: absence is not an authoritative
	// update, and never an empty one.
	Exceptions    []string
	ExceptionsSet bool
}

// ApplyControlPlane installs the control plane's list, mode and exceptions in
// ONE write-locked section, so IsBlocked judges a request either wholly by the
// old policy or wholly by the new one, then persists the mode and exceptions
// sidecars (the main list is persisted by the caller's Save). An unknown mode
// is refused before anything changes. The policy is applied in memory even
// when a sidecar write fails; the error says which.
func (b *Store) ApplyControlPlane(s ControlPlaneState) error {
	if s.Mode != "" && s.Mode != "allow" && s.Mode != "block" {
		return errors.New("blocklist mode " + s.Mode + `: want "allow" or "block"`)
	}
	if s.PolicyAbsent {
		return b.applyExceptionsOnly(s)
	}
	newExact, newWildcards, fp := feedEntryMaps(s.Hosts)
	var exceptions map[string]bool
	if s.ExceptionsSet {
		exceptions = normalizedExceptions(s.Exceptions)
	}
	governed := b.governedNow() // before the locks (governed.go)
	b.modeMu.Lock()
	defer b.modeMu.Unlock()
	var plan localPlan
	if governed {
		plan = b.planLocalEntries(newExact, newWildcards, s.Mode)
	}
	b.mu.Lock()
	if s.Mode != "" {
		b.mode = s.Mode
	}
	// A snapshot that does not carry the exceptions (absent) proves nothing
	// about the ones this node holds: the install below must not either.
	exceptionsAuth := b.exceptionsAuth
	if exceptions != nil {
		// The control plane's set, an empty one included, is its authority
		// (a peer install of [] over an unproven [] proves the set: CLU-010),
		// and it replaces whatever an unreadable sidecar held.
		b.exceptions = exceptions
		exceptionsAuth, b.exceptionsLoadErr, b.exceptionsAsserted = true, nil, true
	}
	b.installFeedEntriesLocked(newExact, newWildcards, fp, governed, plan)
	b.exceptionsAuth = exceptionsAuth
	path := b.path
	b.mu.Unlock()
	var errs []error
	if s.Mode != "" {
		errs = append(errs, saveModeSidecar(path, s.Mode))
	}
	if exceptions != nil {
		errs = append(errs, b.saveExceptionsErr())
	}
	return errors.Join(errs...)
}

// applyExceptionsOnly installs the exceptions of a state whose list and mode
// are absent. A control plane whose administrator only ever excepted hosts has
// no list file, so its exceptions travel without one.
func (b *Store) applyExceptionsOnly(s ControlPlaneState) error {
	if !s.ExceptionsSet {
		return nil
	}
	exceptions := normalizedExceptions(s.Exceptions)
	b.mu.Lock()
	b.exceptions = exceptions
	b.exceptionsAuth, b.exceptionsLoadErr, b.exceptionsAsserted = true, nil, true
	b.mu.Unlock()
	return b.saveExceptionsErr()
}

// normalizedExceptions normalizes hosts exactly as AddExceptionErr does. The
// result is never nil, so an explicit empty list replaces.
func normalizedExceptions(hosts []string) map[string]bool {
	out := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h = hostutil.NormalizeHost(strings.TrimSpace(h)); h != "" {
			out[h] = true
		}
	}
	return out
}
