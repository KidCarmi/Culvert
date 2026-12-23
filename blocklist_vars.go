package main

// blocklist_vars.go — package-main glue for the host blocklist engine, moved
// to internal/blocklist (ADR-0002, store.go decomposition Phase A). The alias
// shim keeps the proxy/SOCKS5 hot path, the admin API handlers, the cluster
// snapshot apply, config versioning/export, and the blocklistfeed Merger
// adapter using the original unqualified names.

import "github.com/KidCarmi/Culvert/internal/blocklist"

// Blocklist and BlocklistEntry are re-exposed unqualified (engine types are
// blocklist.Store / blocklist.Entry).
type (
	Blocklist      = blocklist.Store
	BlocklistEntry = blocklist.Entry
)

// bl is the process-wide blocklist. On a managed data plane its control plane
// governs it (internal/blocklist governed.go): the local doors may only add
// restrictions, never grants, and never touch the mode or the exceptions.
var bl = newProcessBlocklist()

func newProcessBlocklist() *blocklist.Store {
	s := blocklist.New()
	s.SetControlPlaneGoverned(isManagedDataPlane)
	return s
}
