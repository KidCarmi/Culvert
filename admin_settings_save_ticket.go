package main

// Durability PR5b: completion tickets for admin-settings saves.
//
// adminSettingsSave runs SaveAdminSettings on a detached goroutine, so a door
// that changes an admin setting and then publishes can commit while its own
// save is still in flight. The storage ledger only learns a save's outcome
// when the write completes, so such a commit used to read a clean ledger and
// be recorded durable even when the save then failed (the "known window" in
// storage_health.go).
//
// Every admin-settings save now holds a ticket from the moment it is requested
// until it returns:
//
//   - A commit is recorded durable only when no ticket is outstanding
//     (noteCommitDurabilityLocked). An outstanding save means memory is ahead
//     of admin_settings.json at that instant, whatever its outcome will be.
//   - publishCurrentConfigSnapshot first waits, bounded, for the tickets
//     issued before it (awaitAdminSettingsSaves). That is a liveness aid so a
//     publish normally commits after the saves it follows; it decides nothing.
//     If the wait times out the commit is simply recorded not durable.
//
// The wait runs before UpdateFrom and outside every ConfigStore lock. It must
// never run under adminSettingsMu: every save it waits for needs that lock, so
// the wait would always time out. No publisher holds adminSettingsMu today
// (durability plan, PR5b lock audit); the bound keeps a future one from
// hanging, at the cost of a commit recorded not durable.

import (
	"sync"
	"time"
)

// adminSaveAwaitBound bounds how long a publish waits for earlier admin
// settings saves. A healthy save is one small atomic write and fsync; the
// bound only matters on a stalled volume, where the publish then proceeds and
// its commit is recorded not durable. A variable so tests can shorten it.
var adminSaveAwaitBound = 2 * time.Second

type adminSaveTicketRegistry struct {
	mu      sync.Mutex
	next    uint64
	pending map[uint64]struct{}
	// changed is closed and replaced whenever a ticket completes, waking
	// every waiter to re-check.
	changed chan struct{}
}

var adminSaveTickets = adminSaveTicketRegistry{
	pending: map[uint64]struct{}{},
	changed: make(chan struct{}),
}

// issueAdminSaveTicket records a save as outstanding and returns its ticket.
func issueAdminSaveTicket() uint64 {
	adminSaveTickets.mu.Lock()
	defer adminSaveTickets.mu.Unlock()
	adminSaveTickets.next++
	t := adminSaveTickets.next
	adminSaveTickets.pending[t] = struct{}{}
	return t
}

// completeAdminSaveTicket records that the save holding t has returned. The
// save's outcome has already reached the storage ledger: fileutil notifies the
// write observers before AtomicWrite returns.
func completeAdminSaveTicket(t uint64) {
	adminSaveTickets.mu.Lock()
	defer adminSaveTickets.mu.Unlock()
	if _, ok := adminSaveTickets.pending[t]; !ok {
		return
	}
	delete(adminSaveTickets.pending, t)
	close(adminSaveTickets.changed)
	adminSaveTickets.changed = make(chan struct{})
}

// adminSettingsSavesInFlight reports whether any admin-settings save has been
// requested and not yet returned. A leaf lock: safe under ConfigStore.mu.
func adminSettingsSavesInFlight() bool {
	adminSaveTickets.mu.Lock()
	defer adminSaveTickets.mu.Unlock()
	return len(adminSaveTickets.pending) > 0
}

// awaitAdminSettingsSaves waits until every save requested before the call has
// returned, or until bound elapses. Saves requested after the call are not
// waited for. Reports whether those saves all returned in time.
func awaitAdminSettingsSaves(bound time.Duration) bool {
	adminSaveTickets.mu.Lock()
	through := adminSaveTickets.next
	adminSaveTickets.mu.Unlock()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	for {
		adminSaveTickets.mu.Lock()
		settled := true
		for t := range adminSaveTickets.pending {
			if t <= through {
				settled = false
				break
			}
		}
		changed := adminSaveTickets.changed
		adminSaveTickets.mu.Unlock()
		if settled {
			return true
		}
		select {
		case <-changed:
		case <-timer.C:
			return false
		}
	}
}
