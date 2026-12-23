// Package blocklist is the host blocklist engine: O(labels) exact/wildcard
// matching with a never-block exceptions list, block/allow modes, sidecar
// persistence (.mode/.manual/.exceptions/.sources), per-feed attribution, and
// hosts-format line normalization. Extracted from package main's store.go per
// ADR-0002 (store.go decomposition, Phase A). The matcher (IsBlocked) sits on
// the proxy/SOCKS5 per-request hot path and moved VERBATIM — same RWMutex,
// same probe sequence. package main keeps the process-wide `bl` singleton and
// every admin/cluster surface behind type aliases.
//
// The probe SEQUENCE is still that original one, verdict for verdict; what has
// changed since the extraction is how each probe's lookup key is built. See
// probePrefixed for why the concatenated keys had to go, and
// blocklist_bench_test.go for the differential test that pins the new bodies
// against the pre-fix ones.
package blocklist

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// New returns an empty Store with initialized maps and the default "block"
// mode — the same shape as the pre-extraction package-main literal.
func New() *Store {
	return &Store{
		exact:      map[string]bool{},
		wildcards:  map[string]bool{},
		manual:     map[string]bool{},
		exceptions: map[string]bool{},
	}
}

// Entry is a single blocklist host with its origin.
type Entry struct {
	Host   string `json:"host"`
	Source string `json:"source"`         // "manual" or "feed"
	Feed   string `json:"feed,omitempty"` // feed URL that imported this entry, when known
}

// Store holds two separate maps for O(1) host lookups:
//   - exact:     e.g. "ads.example.com"
//   - wildcards: keyed by dot-prefix, e.g. ".example.com" (from "*.example.com")
//
// IsBlocked walks the host's own dot-labels to probe the wildcards map, so
// lookup cost is O(labels) ≈ O(1) for real-world domain names, regardless of
// how many wildcard rules are loaded. All methods are safe for concurrent use.
type Store struct {
	// mu is a sharded RWMutex: readers on the per-request path take one of 64
	// cache-line-isolated shards, writers take all of them. Mutual exclusion is
	// identical to the sync.RWMutex it replaces — see hotread.go for why the
	// contention had to go and why an atomic.Pointer read view was the wrong
	// instrument for THIS store.
	mu        hotRW
	exact     map[string]bool // exact hostnames
	wildcards map[string]bool // dot-prefixes: ".example.com"
	manual    map[string]bool // subset added by an admin (not the feed)
	// manualSynced is the subset of manual that the control plane ALSO
	// supplies (ReplaceFeedEntries / ApplyDelta, data-plane only; empty on
	// every other role). Removing such an admin block drops the admin's
	// attribution but keeps the control plane's entry enforced (CFG-001).
	// Bounded by the manual set; recomputed by every full apply.
	manualSynced map[string]bool
	exceptions   map[string]bool // hosts that are NEVER blocked, even if listed
	// exceptionsAuth is whether the exceptions' CONTENTS are authoritative
	// (CLU-010): restored by a Load that read the store's state, or changed
	// in this process — directly, or by a change to the blocklist policy they
	// belong to (the list or the mode: the exceptions travel with that policy,
	// so a control plane asserting it asserts them too). Never while
	// exceptionsLoadErr holds: the sidecar then holds exceptions memory does
	// not. ExceptionsForPublish reports it with the contents.
	exceptionsAuth    bool
	exceptionsLoadErr error
	// exceptionsAsserted is whether a control-plane install carried the
	// exceptions (ApplyControlPlane with ExceptionsSet). Until one does, a
	// governed store's exceptions are the node's own (an older control plane,
	// or one whose exceptions are unproven, never sends them): it may remove
	// them — a removal only restricts — but never add one. In memory only: a
	// managed data plane replays its last-known-good snapshot at start-up,
	// which re-asserts the control plane's set.
	exceptionsAsserted bool
	// proven is whether the list and the mode that gives it its meaning are
	// this node's authority (CLU-010) rather than the residue of a load that
	// restored nothing: true once Load restored them, once a control-plane
	// install or delta carried a list (asserted even when it changes nothing,
	// so a promoted standby republishes the leader's), or once this process
	// CHANGED either. A no-op write proves nothing (R1): a replace-mode import
	// that carries no blocklist over an empty one leaves it unproven. Never
	// withdrawn. PolicyForPublish reports it with the contents.
	proven  bool
	feedSrc map[string]string // host → feed URL attribution (lazily initialized)
	path    string
	mode    string // "block" (default) or "allow"
	// manualLoadErr is why the .manual sidecar existed but could not be read
	// at Load (nil when it loaded or did not exist). Memory then holds no
	// manual marks while the file still holds them (ManualLoadErr).
	manualLoadErr error

	// syncedFP is the 256-bit XOR-of-SHA256 fingerprint of the
	// CP-AUTHORITATIVE host set the cluster delta-sync path last applied
	// (T3 P1). It is fed ONLY by CP-supplied data (ReplaceFeedEntries /
	// ApplyDelta) and is deliberately DECOUPLED from DP-local manual blocks
	// and from the enforcement maps, so a DP with its own manual blocks still
	// converges to the exact fingerprint the CP advertises. See delta.go.
	syncedFP [32]byte

	// gens tracks, per tracked file (the main list and the .manual
	// sidecar), whether memory changed after that file's last landed write
	// (internal/storegen). Injected by the application; nil tracks nothing.
	// Read and written under mu.
	gens *storegen.Tracker

	// saveMu serializes SaveErr (main file and .sources) and manualSaveMu
	// saveManualErr, each from the generation capture through the rename.
	// Without them two saves of one file (a feed merge and an admin edit)
	// could rename the older snapshot last: the file would then lack the
	// newer change while the tracker recorded it landed. Lock order:
	// saveMu / manualSaveMu, then mu.
	saveMu       sync.Mutex
	manualSaveMu sync.Mutex
	// modeMu serializes the mode's two read-modify-write paths: an admin
	// change (SetModeErr: set, then write the .mode sidecar) and a reload
	// (Load: read the sidecar, then set). Without it a reload that read the
	// old sidecar between an admin's set and write would put the old mode
	// back, and the admin's write would persist it while the API reported
	// the new one. Lock order: modeMu, then mu.
	modeMu sync.Mutex

	// mutGen counts changes to the enforcement and attribution maps (every
	// markMainLocked, and Load's swap). A governed control-plane install plans
	// its local-attribution work under the read lock and applies the plan
	// only if mutGen has not moved since (planLocalEntries). Guarded by mu.
	mutGen uint64

	// governed is the predicate that says whether a control plane governs
	// this store (governed.go). nil governs nothing.
	governed atomic.Pointer[func() bool]
}

// SetGenerations injects the write-generation tracker.
func (b *Store) SetGenerations(t *storegen.Tracker) {
	b.mu.Lock()
	b.gens = t
	b.mu.Unlock()
}

// markMainLocked records a change to what the main list file holds (the
// enforcement maps and the feed attribution SaveErr writes beside it).
// Caller holds mu for writing.
func (b *Store) markMainLocked() {
	b.mutGen++
	if b.path != "" {
		b.gens.Mutated(b.path)
	}
	b.proveExceptionsLocked()
}

// proveExceptionsLocked records that this process changed the blocklist
// policy the exceptions belong to (see exceptionsAuth). Caller holds mu for
// writing.
func (b *Store) proveExceptionsLocked() {
	if b.exceptionsLoadErr == nil {
		b.exceptionsAuth = true
	}
}

// proveLocked records the list and mode as this node's authority (see
// proven). Caller holds mu for writing.
func (b *Store) proveLocked() { b.proven = true }

// unprovenEmptyLocked reports whether the list is empty and not this node's
// authority: a store that bound a path and restored no file. Caller holds mu.
func (b *Store) unprovenEmptyLocked() bool {
	return !b.proven && len(b.exact) == 0 && len(b.wildcards) == 0
}

// PolicyForPublish returns the list, its mode and whether they are authority,
// from ONE critical section. Read apart, a capture could pair an old list with
// a new mode, or contents read before a change with the authority it set.
func (b *Store) PolicyForPublish() (hosts []string, mode string, authoritative bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.listLocked(), b.mode, b.proven
}

// ContentsAuthoritative reports whether the list and mode are authority. The
// cluster capture must use PolicyForPublish instead.
func (b *Store) ContentsAuthoritative() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.proven
}

// markManualLocked records a change to the .manual sidecar's set. Caller
// holds mu for writing.
func (b *Store) markManualLocked() {
	if b.path != "" {
		b.gens.Mutated(b.path + ".manual")
	}
}

// Mode returns the current list mode: "block" (default) or "allow".
func (b *Store) Mode() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.mode == "allow" {
		return "allow"
	}
	return "block"
}

// SetMode sets the list mode ("allow"; anything else means "block") and
// persists it to the .mode sidecar. Best-effort wrapper over SetModeErr.
func (b *Store) SetMode(mode string) { _ = b.SetModeErr(mode) }

// SetModeErr is SetMode reporting whether the .mode sidecar write landed.
// The mode is applied in memory either way: callers that must not claim a
// durable change (the operator door) report the error.
func (b *Store) SetModeErr(mode string) error {
	if mode != "allow" {
		mode = "block"
	}
	if b.governedNow() {
		return ErrControlPlaneGoverned
	}
	b.modeMu.Lock()
	defer b.modeMu.Unlock()
	b.mu.Lock()
	// A changed mode is a changed policy: it proves the list it governs, an
	// empty one included. The list file is then written too, else a restart
	// would find no file and hold the same policy unproven again.
	provesList := b.mode != mode && !b.proven
	if b.mode != mode {
		b.proveLocked()
	}
	b.mode = mode
	b.proveExceptionsLocked()
	path := b.path
	b.mu.Unlock()
	err := saveModeSidecar(path, mode)
	if provesList {
		err = errors.Join(err, b.SaveErr())
	}
	return err
}

// Path returns the persistence path set by Load ("" when the store does not
// persist). The sidecars live beside it as <path>.manual, <path>.mode,
// <path>.exceptions and <path>.sources.
func (b *Store) Path() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.path
}

// saveModeSidecar persists mode to the sidecar of the list at path
// (<blocklist>.mode); an empty path persists nothing.
func saveModeSidecar(path, mode string) error {
	if path == "" {
		return nil
	}
	if err := fileutil.AtomicWrite(path+".mode", []byte(mode), 0o600); err != nil {
		return fmt.Errorf("blocklist mode sidecar: %w", err)
	}
	return nil
}

// loadHostSidecar reads a one-host-per-line sidecar (".manual" /
// ".exceptions"), warning on lines that don't look like hostnames
// (D1.2-flag-F4) but accepting them anyway. lower controls whether
// lines are lowercased (exceptions yes, manual no — preserving the
// pre-extraction byte-for-byte behavior of each loop).
//
// A missing sidecar is an empty one (existed reports which). Any other read
// error is returned (and logged) with the empty set: the caller decides what
// an unreadable sidecar means; the content in memory is unchanged by the error.
func loadHostSidecar(path, kind string, lower bool) (out map[string]bool, existed bool, err error) {
	out = map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, false, nil
		}
		obs.Printf("Loader: blocklist.%s: could not read %q: %v — starting with no entries from it", kind, obs.Sanitize(path), err)
		return out, true, err
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if lower {
			line = strings.ToLower(line)
		}
		if line == "" {
			continue
		}
		if !looksLikeHostname(line) {
			obs.Printf("Loader: blocklist.%s: line %d at %q does not look like a hostname: %q — accepting anyway (D1.2-flag-F4)", kind, i+1, obs.Sanitize(path), obs.Sanitize(line))
		}
		out[line] = true
	}
	return out, true, nil
}

// loadFeedSources reads the ".sources" attribution sidecar (host → feed URL).
func loadFeedSources(path string) map[string]string {
	feedSrc := map[string]string{}
	if data, err := os.ReadFile(path); err == nil {
		if jerr := json.Unmarshal(data, &feedSrc); jerr != nil {
			obs.Printf("Loader: blocklist.sources: unparseable %q: %v — attribution reset", obs.Sanitize(path), jerr)
			feedSrc = map[string]string{}
		}
	}
	return feedSrc
}

// scanBlocklistEntries reads the main blocklist file, normalizing every line
// (see NormalizeLine). Entries stored verbatim by pre-normalization
// feed imports ("0.0.0.0 ads.example") are repaired into blockable hostnames;
// unblockable junk rows are dropped, with one summary log line.
func scanBlocklistEntries(f io.Reader, path string) (exact, wildcards map[string]bool, err error) {
	exact = map[string]bool{}
	wildcards = map[string]bool{}
	repaired := 0
	dropped := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw := sc.Text()
		line, ok := NormalizeLine(raw)
		if !ok {
			if t := strings.TrimSpace(raw); t != "" && !strings.HasPrefix(t, "#") {
				dropped++ // junk entry from a pre-normalization feed import
			}
			continue
		}
		if line != strings.ToLower(strings.TrimSpace(raw)) {
			repaired++ // e.g. "0.0.0.0 ads.example" stored verbatim by old imports
		}
		if strings.HasPrefix(line, "*.") {
			wildcards[line[1:]] = true
		} else {
			exact[line] = true
		}
	}
	if repaired > 0 || dropped > 0 {
		obs.Printf("Blocklist: normalized %d hosts-format entries and dropped %d unblockable entries from %q (pre-normalization feed import); file rewritten on next save", repaired, dropped, obs.Sanitize(path))
	}
	return exact, wildcards, sc.Err()
}

// loadModeSidecar reads the .mode sidecar as a cold start does, so a reload
// (SIGHUP) runs what a restart would: "allow" is allowlist mode; "block", an
// empty or unrecognized value, or no sidecar is block mode (the default). A
// sidecar that exists but cannot be read says nothing about the mode: ok is
// false and the caller keeps the mode it runs (an allowlist stays one).
func loadModeSidecar(name string) (mode string, ok bool) {
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "block", true
	}
	if err != nil {
		obs.Printf("Loader: blocklist.mode: could not read %q: %v; running mode kept", obs.Sanitize(name), err)
		return "", false
	}
	switch m := strings.TrimSpace(string(data)); m {
	case "allow":
		return "allow", true
	case "block", "":
		return "block", true
	default:
		// D1.1h: an unrecognized value is the default ("block"). Surface
		// it so operators can see typos or case mistakes.
		obs.Printf("Loader: blocklist.mode: unrecognized value %q at %q, mode left at default (D1.2-flag-F3)", obs.Sanitize(m), obs.Sanitize(name))
		return "block", true
	}
}

// Load reads the main blocklist file and its sidecars (.mode, .manual,
// .exceptions, .sources) from path, which becomes the persistence path.
func (b *Store) Load(path string) error {
	// The sidecar is read before mu is taken: a disk read does not hold off
	// every proxied destination's IsBlocked. modeMu keeps an admin change
	// from landing between this read and the set.
	b.modeMu.Lock()
	mode, modeOK := loadModeSidecar(path + ".mode")
	b.mu.Lock()
	b.path = path
	if modeOK {
		b.mode = mode
	}
	b.mu.Unlock()
	b.modeMu.Unlock()
	// Sidecars: admin attribution, never-block exceptions, feed attribution.
	manual, _, manualErr := loadHostSidecar(path+".manual", "manual", false)
	exceptions, exceptionsExisted, exceptionsErr := loadHostSidecar(path+".exceptions", "exceptions", true)
	feedSrc := loadFeedSources(path + ".sources")

	f, err := os.Open(path)
	if err != nil {
		// Recorded on this path too: a missing main file does not make an
		// unreadable .manual sidecar any less behind memory.
		b.mu.Lock()
		b.manualLoadErr = manualErr
		// The exceptions do not depend on the list: a node whose admin only
		// ever excepted hosts has no list file. Installed here too, else the
		// next exception write would overwrite the sidecar with memory, and
		// a list or mode change would prove an empty set over it. Restored
		// only from a sidecar that exists and parsed (no list, no sidecar:
		// nothing restored).
		b.exceptions = exceptions
		b.exceptionsLoadErr = exceptionsErr
		b.exceptionsAuth = exceptionsErr == nil && exceptionsExisted
		// A missing list restored nothing, so it proves nothing: a control
		// plane then publishes it as absent and the fleet keeps its copy.
		// Except in allow mode, which only an administrator's sidecar sets:
		// the list file is written on the first entry, so "allow, no file" is
		// a configured policy (nothing reachable but the exceptions), and
		// withholding it would leave a new data plane open.
		if errors.Is(err, fs.ErrNotExist) && modeOK && mode == "allow" {
			b.proveLocked()
		}
		b.mu.Unlock()
		return err
	}
	defer f.Close()
	exact, wildcards, scanErr := scanBlocklistEntries(f, path)

	b.mu.Lock()
	b.exact = exact
	b.wildcards = wildcards
	b.manual = manual
	b.exceptions = exceptions
	// A parsed sidecar restored the exceptions, and so did a MISSING one:
	// it is written lazily (on the first exception change), so its absence
	// beside a list that opened is this store's documented "no exceptions",
	// not a failed restore. Treating it as unproven would let a control plane
	// that never had an exception publish them as absent forever, and a data
	// plane keep exceptions of its own that exempt hosts the control plane
	// blocks (CFG-001 owner decision). An unreadable sidecar restored nothing.
	b.exceptionsAuth = exceptionsErr == nil
	b.exceptionsLoadErr = exceptionsErr
	b.feedSrc = feedSrc
	b.manualLoadErr = manualErr
	b.mutGen++
	// A file that parsed whole restored the list, an empty one included (its
	// last entry was deleted). A scan error restored only part of it.
	if scanErr == nil {
		b.proveLocked()
	}
	b.mu.Unlock()
	return scanErr
}

// ManualLoadErr reports why the .manual sidecar could not be read at the last
// Load, or nil when it loaded or did not exist.
func (b *Store) ManualLoadErr() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.manualLoadErr
}

// Save persists the main blocklist file and the pruned .sources attribution
// sidecar (fsynced atomic writes). No-op when no path is set. Best-effort
// wrapper over SaveErr for the apply paths, which report durability through
// the storage observer instead.
func (b *Store) Save() { _ = b.SaveErr() }

// SaveErr is Save reporting whether both writes landed. A lost .sources
// sidecar is a failure too: without it a restart strands feed entries as
// unattributed, which the unattributed-cleanup door would then purge.
func (b *Store) SaveErr() error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.RLock()
	if b.path == "" { // read under mu: Load sets it
		b.mu.RUnlock()
		return nil
	}
	// CLU-010 R2: never write an unproven empty list. The next start would
	// parse the empty file as authority and a control plane would clear the
	// fleet with it. Memory holds nothing the disk lacks, so it counts saved.
	if b.unprovenEmptyLocked() {
		b.gens.Saved(b.path, b.gens.Capture(b.path))
		b.mu.RUnlock()
		return nil
	}
	var buf strings.Builder
	for h := range b.exact {
		buf.WriteString(h)
		buf.WriteByte('\n')
	}
	for suffix := range b.wildcards {
		// ".example.com" → "*.example.com"
		buf.WriteByte('*')
		buf.WriteString(suffix)
		buf.WriteByte('\n')
	}
	// Feed-source attribution sidecar, pruned to currently-listed,
	// non-manual entries so removed hosts don't accumulate stale rows.
	sources := map[string]string{}
	for h, src := range b.feedSrc {
		if b.manual[h] {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			if !b.wildcards[h[1:]] {
				continue
			}
		} else if !b.exact[h] {
			continue
		}
		sources[h] = src
	}
	path := b.path
	gen := b.gens.Capture(path)
	gens := b.gens
	b.mu.RUnlock()
	// CL-1 / Bucket-4 durability hardening: atomicWriteFile gives
	// unique tmp + chmod + fsync(file) + rename + best-effort
	// fsync(parent dir) — replaces the previous os.OpenFile+os.Rename
	// path which was atomic-via-rename but NOT fsynced.
	var errs []error
	if err := fileutil.AtomicWrite(path, []byte(buf.String()), 0o600); err != nil {
		errs = append(errs, fmt.Errorf("blocklist file: %w", err))
	}
	if data, err := json.Marshal(sources); err == nil {
		if err := fileutil.AtomicWrite(path+".sources", data, 0o600); err != nil {
			errs = append(errs, fmt.Errorf("blocklist sources sidecar: %w", err))
		}
	}
	// The main file's generation also covers feed attribution, which only
	// .sources holds: the change is saved when BOTH writes landed.
	if len(errs) == 0 {
		gens.Saved(path, gen)
	}
	return errors.Join(errs...)
}

// hostKeyProbeMax bounds the stack scratch buffer probePrefixed uses to build
// a prefixed lookup key. A DNS name is at most 253 bytes (RFC 1035 §2.3.4), so
// this covers every legitimate host plus the two-byte "*." prefix with room to
// spare; a longer host falls back to the plain concatenation, which is equally
// correct and simply allocates as it always did.
const hostKeyProbeMax = 255

// probePrefixed reports whether m contains the key prefix+host, WITHOUT
// building that key on the heap.
//
// The probes it replaces sit on the per-request proxy hot path (IsBlocked runs
// on every HTTP, CONNECT, WebSocket and SOCKS5 destination) and each one built
// a throwaway string only to index a map with it. Go's compiler hands a
// non-escaping concatenation a 32-byte stack buffer, so the cost was invisible
// on a short hostname and a heap allocation on a long one — and long is the
// ordinary shape in real traffic (regional cloud and CDN endpoints such as
// "very-long-subdomain.assets.cdn.example-corporation.com" run well past 30
// bytes). Measured on that host with NO exceptions configured at all — the
// default posture, where every probe misses an EMPTY map:
//
//	before   415 ns/op   176 B/op   3 allocs/op
//	after    181 ns/op     0 B/op   0 allocs/op
//
// The full before/after table across host shapes and both postures lives in
// blocklist_bench_test.go, whose baseline benchmark runs these exact pre-fix
// bodies in the same binary.
//
// Two mechanisms, both behaviour-preserving:
//
//   - len(m) == 0 short-circuits. Indexing an empty map always misses, so the
//     answer is unchanged; this is what erases the whole exception walk on a
//     store with no exceptions.
//   - m[string(buf[:n])] is the compiler's no-copy map-index form: the string
//     conversion of a byte slice used directly as a map key does not allocate,
//     so the key lives on the stack for the length of the lookup and nowhere
//     else. The map itself never sees the buffer — only the bytes are compared.
func probePrefixed(m map[string]bool, prefix, host string) bool {
	if len(m) == 0 {
		return false
	}
	n := len(prefix) + len(host)
	if n > hostKeyProbeMax {
		return m[prefix+host]
	}
	var buf [hostKeyProbeMax]byte
	copy(buf[:], prefix)
	copy(buf[len(prefix):], host)
	return m[string(buf[:n])]
}

// isListed reports whether host matches any entry in the list (mode-agnostic).
//
// The label walk indexes bytes rather than ranging over runes. '.' (0x2E) is
// ASCII, and no byte of a multi-byte UTF-8 sequence can equal it, so the two
// forms visit exactly the same dot positions — the byte form just skips the
// rune decoding on the way.
func (b *Store) isListed(host string) bool {
	if b.exact[host] {
		return true
	}
	if len(b.wildcards) == 0 {
		return false
	}
	for i := 0; i < len(host); i++ {
		if host[i] == '.' && b.wildcards[host[i:]] {
			return true
		}
	}
	return probePrefixed(b.wildcards, ".", host)
}

// isExcepted returns true when host or any of its parent domains is in the
// exceptions list. Supports exact hosts, parent-domain inheritance, and
// wildcard entries (stored as "*.example.com").
// Must be called with b.mu held (at least RLock).
func (b *Store) isExcepted(host string) bool {
	// No exceptions configured — the default posture — so every probe below
	// would miss an empty map. Answer without walking the labels at all.
	if len(b.exceptions) == 0 {
		return false
	}
	if b.exceptions[host] {
		return true
	}
	// Check if a wildcard exception covers this exact host
	// e.g. "*.raw.githubusercontent.com" should match "raw.githubusercontent.com"
	if probePrefixed(b.exceptions, "*.", host) {
		return true
	}
	// Walk parent domains: sub.example.com → example.com → com
	// Each dot boundary is also checked as a wildcard pattern *.parent.
	for i := 0; i < len(host); i++ {
		if host[i] == '.' {
			parent := host[i+1:]
			if b.exceptions[parent] {
				return true
			}
			// e.g. "*.example.com" stored literally in exceptions
			if probePrefixed(b.exceptions, "*.", parent) {
				return true
			}
		}
	}
	return false
}

// AddException marks host as permanently exempt from blocking.
// Feed syncs will still add the host to the blocklist, but IsBlocked will
// always return false for it. Best-effort wrapper over AddExceptionErr.
func (b *Store) AddException(host string) { _ = b.AddExceptionErr(host) }

// AddExceptionErr is AddException reporting whether the .exceptions sidecar
// write landed; the exception is applied in memory either way.
func (b *Store) AddExceptionErr(host string) error {
	host = hostutil.NormalizeHost(strings.TrimSpace(host))
	if host == "" {
		return nil
	}
	if b.governedNow() {
		return ErrControlPlaneGoverned
	}
	// Warn on overly broad exceptions that may exempt many domains.
	bare := strings.TrimPrefix(host, "*.")
	parts := strings.Split(bare, ".")
	if len(parts) <= 1 || (len(parts) == 2 && strings.HasPrefix(host, "*.")) {
		obs.Warnf("Blocklist: broad exception added: %q — may exempt many domains", obs.Sanitize(host))
	}
	b.mu.Lock()
	if !b.exceptions[host] {
		b.exceptions[host] = true
		b.exceptionsAuth = true
	}
	b.mu.Unlock()
	return b.saveExceptionsErr()
}

// RemoveException removes an exception, allowing the host to be blocked again.
// Best-effort wrapper over RemoveExceptionErr.
func (b *Store) RemoveException(host string) { _ = b.RemoveExceptionErr(host) }

// RemoveExceptionErr is RemoveException reporting whether the .exceptions
// sidecar write landed; the removal is applied in memory either way.
func (b *Store) RemoveExceptionErr(host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	governed := b.governedNow()
	b.mu.Lock()
	if governed && b.exceptionsAsserted {
		b.mu.Unlock()
		return ErrControlPlaneGoverned
	}
	if b.exceptions[host] {
		delete(b.exceptions, host)
		b.exceptionsAuth = true
	}
	b.mu.Unlock()
	return b.saveExceptionsErr()
}

// ExceptionsForPublish is ListExceptions with whether the contents are
// authoritative, read in one critical section (the CLU-010 capture). An
// unproven set is published as absent, so it never clears the fleet's.
func (b *Store) ExceptionsForPublish() ([]string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(b.exceptions))
	for h := range b.exceptions {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, b.exceptionsAuth
}

// ExceptionsAsserted reports whether a control-plane install carried the
// exceptions (see exceptionsAsserted).
func (b *Store) ExceptionsAsserted() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.exceptionsAsserted
}

// ListExceptions returns a sorted list of all exception hosts.
func (b *Store) ListExceptions() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]string, 0, len(b.exceptions))
	for h := range b.exceptions {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// saveExceptionsErr persists the exceptions set to a sidecar file.
func (b *Store) saveExceptionsErr() error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.path == "" { // read under mu: Load sets it
		return nil
	}
	var sb strings.Builder
	for h := range b.exceptions {
		fmt.Fprintln(&sb, h)
	}
	if err := fileutil.AtomicWrite(b.path+".exceptions", []byte(sb.String()), 0o600); err != nil {
		return fmt.Errorf("blocklist exceptions sidecar: %w", err)
	}
	return nil
}

// looksLikeHostname returns true if s plausibly resembles a hostname.
// Used only by Blocklist.Load for D1.1h observability logging — the
// loader still accepts arbitrary lines regardless. The check is
// intentionally loose: just enough to flag obviously-not-a-host
// content (whitespace, special chars, control bytes).
func looksLikeHostname(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == '*':
		default:
			return false
		}
	}
	return true
}

// IsBlocked reports whether a request to host should be blocked.
// In "block" mode (default): listed hosts are blocked.
// In "allow" mode:           only listed hosts are allowed; all others blocked.
// Exceptions always pass through regardless of mode or list membership.
func (b *Store) IsBlocked(host string) bool {
	host = hostutil.NormalizeHost(host)
	// The per-request hot path: one sharded read lock instead of the single
	// process-wide one every proxied destination used to serialise on. The
	// probe sequence below is unchanged, verdict for verdict. See hotread.go.
	// An IP-literal entry names an address, and the proxy dials the address
	// whatever its spelling, so the address's canonical spelling is probed as
	// well as the one the client sent ("::ffff:192.0.2.7" for an entry
	// "192.0.2.7", "[2001:db8:0::1]" for "2001:db8::1"). lit == host for every
	// hostname and every already-canonical literal, which probes once as before.
	lit := hostutil.CanonicalIPLiteral(host)
	sh := b.mu.rlockHot()
	defer sh.RUnlock()
	if b.isExcepted(host) || (lit != host && b.isExcepted(lit)) {
		return false
	}
	listed := b.isListed(host) || (lit != host && b.isListed(lit))
	if b.mode == "allow" {
		return !listed
	}
	return listed
}

// Add inserts host ("*.example.com" → wildcard, otherwise exact) without
// persisting — the feed-sync path batches its own Save.
func (b *Store) Add(host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	governed := b.governedNow()
	b.mu.Lock()
	if b.localAddInertLocked(governed) {
		b.mu.Unlock()
		return
	}
	if b.enforceLocked(host) {
		b.proveLocked()
	}
	b.markMainLocked()
	b.mu.Unlock()
}

// ReplaceFeedEntries replaces the feed-pushed entries (exact +
// wildcards) in place, leaving DP-local state (path, mode, manual,
// exceptions) intact. Used by applyConfigSnapshot to avoid the
// wholesale-replacement pattern that previously zeroed those
// local fields and orphaned the persistence path. Per-host parsing
// mirrors Add: "*.example.com" → wildcard, otherwise → exact.
//
// IMPORTANT: AddManual (below) writes admin-added hosts
// to BOTH the metadata map (b.manual) AND the enforcement maps
// (b.exact / b.wildcards). The enforcement maps are what IsBlocked
// consults; b.manual is just the attribution set. We therefore
// re-inject every b.manual host into the new enforcement maps
// before the swap so admin-added blocks survive every cluster
// sync. Without this re-injection (pre-fix and my first-pass
// ReplaceFeedEntries had the same defect; flagged by Codex on
// PR #249), admin manual blocks would silently disappear from
// enforcement on every snapshot apply.
func (b *Store) ReplaceFeedEntries(hosts []string) {
	_ = b.ApplyControlPlane(ControlPlaneState{Hosts: hosts}) // no mode, no exceptions: nothing to persist
}

// ReplaceFeedEntriesAndMode is ReplaceFeedEntries that also installs mode
// ("allow" or "block") in the SAME write-locked section as the entries, then
// persists mode to the .mode sidecar (the file Load restores it from). Used
// when a cluster snapshot carries the mode with the list (F13).
//
// One critical section is the point: the mode is what gives the list its
// meaning, so IsBlocked must see the old list under the old mode or the new
// list under the new mode, never a mix. Either order of two separate writes
// opens traffic across a mode change: the old block-list read as an
// allow-list allows exactly the hosts it blocked, and the new allow-list read
// as a block-list allows every host it does not name.
//
// Any other mode is refused before anything changes. The mode is applied in
// memory even when the sidecar write fails; the error says so.
func (b *Store) ReplaceFeedEntriesAndMode(hosts []string, mode string) error {
	if mode != "allow" && mode != "block" {
		return fmt.Errorf("blocklist mode %q: want \"allow\" or \"block\"", mode)
	}
	return b.ApplyControlPlane(ControlPlaneState{Hosts: hosts, Mode: mode})
}

// feedEntryMaps builds the enforcement maps and the CP-authoritative synced
// fingerprint for a feed host list. Done before any lock is taken so the O(N)
// work never stalls IsBlocked.
func feedEntryMaps(hosts []string) (newExact, newWildcards map[string]bool, fp [32]byte) {
	newExact = map[string]bool{}
	newWildcards = map[string]bool{}
	// Recompute the CP-authoritative synced fingerprint over the incoming set
	// (T3 P1). A full apply is the ground-truth reset for syncedFP — it heals
	// any drift a malformed delta stream could have introduced. The
	// fingerprint is over the CP list ONLY (no manual re-injection) because the
	// synced set the CP advertises does not include DP-local manual blocks.
	fp = feedSetFingerprint(hosts)
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			newWildcards[h[1:]] = true
		} else {
			newExact[h] = true
		}
	}
	return newExact, newWildcards, fp
}

// installFeedEntriesLocked swaps in the feed enforcement maps built by
// feedEntryMaps. Caller holds mu for writing. On a governed store plan is the
// local-attribution work planLocalEntries prepared (its re-injections are
// already in the new maps); ungoverned, it is the zero plan.
func (b *Store) installFeedEntriesLocked(newExact, newWildcards map[string]bool, fp [32]byte, governed bool, plan localPlan) {
	b.proveLocked() // the control plane's list is authority, even unchanged
	b.syncedFP = fp
	if governed {
		if plan.gen != b.mutGen { // a local change landed since the plan: redo it here
			plan = b.replanLocked(newExact, newWildcards, plan)
		}
		for _, h := range plan.claims {
			delete(b.feedSrc, h)
		}
	}
	// Re-inject admin-added manual entries into the enforcement
	// maps. b.manual is the attribution set; the entries are also
	// normalised at AddManual time so no further trim/lowercase is
	// needed here. A manual entry the incoming set also lists is recorded
	// in manualSynced before the re-injection blurs the two, in either mode.
	// A host the plan re-injected for a local feed is not the control plane's
	// (collectLocalLocked claims every host the control plane lists), so it
	// is never an overlap: provenance is not invented (CFG-001 decision 3).
	reinjected := make(map[string]bool, len(plan.reinject))
	for _, h := range plan.reinject {
		reinjected[h] = true
	}
	b.manualSynced = map[string]bool{}
	for h := range b.manual {
		if !reinjected[h] && listedIn(newExact, newWildcards, h) {
			b.manualSynced[h] = true
		}
	}
	// Not in allow mode: there the list names the only reachable hosts, so
	// a re-injected manual block would be a grant the control plane never
	// made (governed.go). This is the control-plane apply path, governed by
	// construction; the caller installs the mode first.
	if b.mode == "allow" {
		b.exact = newExact
		b.wildcards = newWildcards
		b.markMainLocked()
		return
	}
	for h := range b.manual {
		addEntry(newExact, newWildcards, h)
	}
	b.exact = newExact
	b.wildcards = newWildcards
	b.markMainLocked()
}

// addEntry adds host ("*.x" is a wildcard) to the enforcement maps given.
func addEntry(exact, wildcards map[string]bool, host string) {
	if strings.HasPrefix(host, "*.") {
		wildcards[host[1:]] = true
	} else {
		exact[host] = true
	}
}

// inEntries reports whether host ("*.x" is a wildcard) is in the maps given.
func inEntries(exact, wildcards map[string]bool, host string) bool {
	if strings.HasPrefix(host, "*.") {
		return wildcards[host[1:]]
	}
	return exact[host]
}

// localPlan is a governed control-plane install's local-attribution work
// (owner decision 2, CFG-001).
type localPlan struct {
	gen uint64 // mutGen the plan was made at
	// claims are locally attributed entries the control plane now supplies:
	// they become the control plane's (their local attribution is cleared),
	// so removing the local feed never removes them.
	claims []string
	// reinject are enforced, locally attributed entries the control plane
	// does not supply, added to the new maps: the node's own restrictions
	// survive the install. Block mode only; in allow mode one is a grant.
	reinject []string
}

// planLocalEntries prepares a governed install's local-attribution work under
// the READ lock, so the write-locked section IsBlocked waits on stays
// O(overlap) however large the local feeds are. It adds the re-injections to
// the new maps. mode is the mode the install leaves in force ("" keeps the
// current one); the caller holds modeMu, so it cannot change meanwhile.
func (b *Store) planLocalEntries(newExact, newWildcards map[string]bool, mode string) localPlan {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if mode == "" {
		mode = b.mode
	}
	return b.collectLocalLocked(newExact, newWildcards, mode)
}

// replanLocked discards a stale plan's re-injections (none is a control-plane
// entry) and plans again under the write lock, after the mode is installed.
func (b *Store) replanLocked(newExact, newWildcards map[string]bool, stale localPlan) localPlan {
	for _, h := range stale.reinject {
		if strings.HasPrefix(h, "*.") {
			delete(newWildcards, h[1:])
		} else {
			delete(newExact, h)
		}
	}
	return b.collectLocalLocked(newExact, newWildcards, b.mode)
}

// collectLocalLocked is the plan itself, over the local attribution only.
// Caller holds mu (read or write).
func (b *Store) collectLocalLocked(newExact, newWildcards map[string]bool, mode string) localPlan {
	p := localPlan{gen: b.mutGen}
	for h, src := range b.feedSrc {
		switch {
		case inEntries(newExact, newWildcards, h):
			p.claims = append(p.claims, h)
		case mode != "allow" && src != "" && b.enforcedLocked(h):
			addEntry(newExact, newWildcards, h)
			p.reinject = append(p.reinject, h)
		}
	}
	return p
}

// enforcedLocked reports whether host ("*.x" is a wildcard) is in the
// enforcement maps. Caller holds mu.
func (b *Store) enforcedLocked(host string) bool {
	return inEntries(b.exact, b.wildcards, host)
}

// AddManual adds a host and marks it as manually managed by an admin.
// Unlike Add (used by the feed syncer), this persists both the source
// attribution (the .manual sidecar via saveManual) AND the enforcement
// state (the main blocklist file via Save). The dual save makes the call
// self-durable so a caller path that bails before its own deferred Save
// (e.g. the apiBlocklist POST handler returning early on an invalid
// wildcard mid-loop, ui_policy.go) cannot leave manual entries in
// memory + sidecar but missing from the main file — which would not
// survive restart, because Load reads the main file into b.exact /
// b.wildcards (the maps IsBlocked consults) and the .manual sidecar
// only restores attribution metadata.
//
// For bulk admin requests, prefer AddManualBulk: it does one save for
// N hosts instead of N saves, avoiding the O(hosts × blocklist-size)
// rewrite when the main file is large (e.g. a feed-backed blocklist
// with hundreds of thousands of entries). Codex P2 review on PR #283.
func (b *Store) AddManual(host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	governed := b.governedNow()
	b.mu.Lock()
	// attribution only when inert (governed.go)
	if !b.localAddInertLocked(governed) && b.enforceLocked(host) {
		b.proveLocked()
	}
	b.manual[host] = true
	b.markMainLocked()
	b.markManualLocked()
	b.mu.Unlock()
	b.saveManual()
	b.Save()
}

// AddManualBulk adds multiple hosts as manually-managed admin entries
// under a single write lock with a single saveManual + single Save call,
// instead of one save per host. Use this for bulk admin requests; the
// per-host normalization and dedupe match AddManual exactly (lowercase
// + trim, empty hosts skipped, "*." → wildcard, otherwise exact). The
// caller is responsible for any validation (length cap, wildcard
// format) before invoking this method — invalid entries reaching here
// are silently accepted, mirroring AddManual.
//
// Returns the number of unique normalized entries actually stored by
// THIS call — i.e. hosts whose admin attribution (b.manual) went from
// false to true. Within-batch duplicates count once; cross-call repeats
// of an already-attributed host count as 0. This matches the caller's
// expectation that "added: N" in the API response and audit line
// reflects net new admin entries, not raw non-empty input count. A
// zero return means no on-disk write happens, so calling with an empty
// or all-blank slice (or an all-duplicates slice) is a cheap no-op.
//
// Added per the Codex P2 review on PR #283: with per-call Save() inside
// AddManual, a bulk POST of N hosts to a feed-backed blocklist rewrote
// the entire main file N times (O(hosts × blocklist-size) disk work).
// This save-once path preserves the durability guarantee while keeping
// bulk cost O(blocklist-size).
func (b *Store) AddManualBulk(hosts []string) int {
	added, _ := b.AddManualBulkErr(hosts)
	return added
}

// AddManualBulkErr is AddManualBulk reporting whether the .manual sidecar and
// main-file writes landed. The hosts are enforced in memory either way.
func (b *Store) AddManualBulkErr(hosts []string) (int, error) {
	if len(hosts) == 0 {
		return 0, nil
	}
	added := 0
	// dirty tracks whether ANY map (b.exact, b.wildcards, b.manual)
	// flipped a key from false to true during this call. Save() must
	// run on any flip — not only on a b.manual flip — so that recovery
	// paths (e.g. a pre-fix-era stale main file where b.manual still
	// has an entry but b.exact lost it) re-persist the now-corrected
	// enforcement state. added is kept separate because it only counts
	// net new admin attributions (b.manual false→true), which is the
	// honest "stored by this call" number the API response and audit
	// line should report.
	dirty := false
	governed := b.governedNow()
	b.mu.Lock()
	inert := b.localAddInertLocked(governed) // attribution only (governed.go)
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if !inert && b.enforceLocked(host) {
			b.proveLocked()
			dirty = true
		}
		if !b.manual[host] {
			b.manual[host] = true
			dirty = true
			added++
		}
	}
	if dirty {
		b.markMainLocked()
		b.markManualLocked()
	}
	b.mu.Unlock()
	if !dirty {
		return added, nil
	}
	return added, errors.Join(b.saveManualErr(), b.SaveErr())
}

// enforceLocked adds a normalized host ("*.x" is a wildcard) to the
// enforcement maps and reports whether it was new. Caller holds mu.
func (b *Store) enforceLocked(host string) bool {
	if strings.HasPrefix(host, "*.") {
		if b.wildcards[host[1:]] {
			return false
		}
		b.wildcards[host[1:]] = true
		return true
	}
	if b.exact[host] {
		return false
	}
	b.exact[host] = true
	return true
}

// saveManual persists the set of manually-added hosts to a sidecar file.
func (b *Store) saveManual() { _ = b.saveManualErr() }

func (b *Store) saveManualErr() error {
	b.manualSaveMu.Lock()
	defer b.manualSaveMu.Unlock()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.path == "" { // read under mu: Load sets it
		return nil
	}
	var sb strings.Builder
	for h := range b.manual {
		fmt.Fprintln(&sb, h)
	}
	gen := b.gens.Capture(b.path + ".manual")
	if err := fileutil.AtomicWrite(b.path+".manual", []byte(sb.String()), 0o600); err != nil {
		return fmt.Errorf("blocklist manual sidecar: %w", err)
	}
	b.gens.Saved(b.path+".manual", gen)
	return nil
}

// Remove deletes host from the enforcement maps, the manual set, and the
// feed attribution, persisting the .manual sidecar. Best-effort wrapper over
// RemoveErr.
func (b *Store) Remove(host string) { _ = b.RemoveErr(host) }

// RemoveErr is Remove reporting whether the .manual sidecar write landed. It
// does not rewrite the main file: callers follow it with SaveErr.
func (b *Store) RemoveErr(host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	b.mu.Lock()
	// An admin block of a host the control plane also supplies: drop only
	// the admin's attribution, the control plane's entry stays enforced.
	if !b.manualSynced[host] {
		if b.enforcedLocked(host) {
			b.proveLocked() // removing an unlisted host proves nothing
		}
		if strings.HasPrefix(host, "*.") {
			delete(b.wildcards, host[1:])
		} else {
			delete(b.exact, host)
		}
	}
	delete(b.manualSynced, host)
	delete(b.manual, host)
	delete(b.feedSrc, host)
	b.markMainLocked()
	b.markManualLocked()
	b.mu.Unlock()
	return b.saveManualErr()
}

// List returns all entries; wildcards are rendered as "*.example.com".
func (b *Store) List() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.listLocked()
}

// listLocked is List; caller holds mu.
func (b *Store) listLocked() []string {
	out := make([]string, 0, len(b.exact)+len(b.wildcards))
	for h := range b.exact {
		out = append(out, h)
	}
	for suffix := range b.wildcards {
		out = append(out, "*"+suffix)
	}
	return out
}

// FeedList returns the CP-authoritative (non-manual) entries — the synced set —
// with wildcards rendered as "*.example.com". The delta path persists this as the
// last-good BlockedHosts so a cold restart reconstructs a fingerprint-consistent
// synced set: List() would fold in DP-local manual blocks the CP set never had,
// which on reload would poison syncedFP relative to the CP's feed-only target.
// (Enforcement of manual blocks is unaffected — ReplaceFeedEntries re-injects
// b.manual on every apply.)
func (b *Store) FeedList() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.feedListLocked()
}

// ControlPlaneEntries is the control plane's list as this store enforces it,
// for a data plane's reconstructed last-known-good snapshot. In block mode it
// is FeedList (manual blocks are re-injected on the replay). In allow mode no
// manual entry is enforced (it would be a grant), so every entry is the
// control plane's, a host that also carries a manual mark included: FeedList
// would drop it, and a restart without the control plane would block a host
// it allows. An entry attributed to a local feed is the node's own (owner
// decision 2, CFG-001) and is left out in either mode, so a replay never makes
// it the control plane's; the block-mode replay re-injects it.
func (b *Store) ControlPlaneEntries() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []string
	if b.mode != "allow" {
		out = b.feedListLocked()
	} else {
		out = make([]string, 0, len(b.exact)+len(b.wildcards))
		for h := range b.exact {
			out = append(out, h)
		}
		for suffix := range b.wildcards {
			out = append(out, "*"+suffix)
		}
	}
	kept := out[:0]
	for _, h := range out {
		if b.feedSrc[h] == "" {
			kept = append(kept, h)
		}
	}
	return kept
}

// feedListLocked is FeedList; caller holds mu.
func (b *Store) feedListLocked() []string {
	out := make([]string, 0, len(b.exact)+len(b.wildcards))
	for h := range b.exact {
		if !b.manual[h] {
			out = append(out, h)
		}
	}
	for suffix := range b.wildcards {
		if h := "*" + suffix; !b.manual[h] {
			out = append(out, h)
		}
	}
	return out
}

// listedIn reports whether a normalised host ("*.x" or "x") is in the given
// enforcement maps.
func listedIn(exact, wildcards map[string]bool, host string) bool {
	if strings.HasPrefix(host, "*.") {
		return wildcards[host[1:]]
	}
	return exact[host]
}

// HasNonManual reports whether host (normalised as Add does) is listed and
// NOT an admin-added manual entry — on a managed data plane, an entry the
// control plane supplied (or a feed added).
func (b *Store) HasNonManual(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	b.mu.RLock()
	defer b.mu.RUnlock()
	var listed bool
	if strings.HasPrefix(host, "*.") {
		listed = b.wildcards[host[1:]]
	} else {
		listed = b.exact[host]
	}
	return listed && !b.manual[host]
}

// ListWithSource returns all blocklist entries annotated with their origin:
// "manual" if added by an admin via the UI/API, "feed" if imported from a feed.
func (b *Store) ListWithSource() []Entry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Entry, 0, len(b.exact)+len(b.wildcards))
	for h := range b.exact {
		src, feed := "feed", b.feedSrc[h]
		if b.manual[h] {
			src, feed = "manual", ""
		}
		out = append(out, Entry{Host: h, Source: src, Feed: feed})
	}
	for suffix := range b.wildcards {
		h := "*" + suffix
		src, feed := "feed", b.feedSrc[h]
		if b.manual[h] {
			src, feed = "manual", ""
		}
		out = append(out, Entry{Host: h, Source: src, Feed: feed})
	}
	return out
}

// Count returns the number of entries (exact + wildcard).
func (b *Store) Count() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.exact) + len(b.wildcards)
}

// ClearAll removes all blocklist entries (exact, wildcard, manual) but preserves
// exceptions and mode. Used by config import "replace" mode.
func (b *Store) ClearAll() {
	b.mu.Lock()
	if len(b.exact)+len(b.wildcards) > 0 {
		b.proveLocked() // clearing an empty list proves nothing (see proven)
	}
	b.exact = map[string]bool{}
	b.wildcards = map[string]bool{}
	b.manual = map[string]bool{}
	b.manualSynced = nil
	b.feedSrc = map[string]string{}
	b.markMainLocked()
	b.markManualLocked()
	b.mu.Unlock()
}

// RemoveByFeedSource removes every entry attributed to feedURL (cascade
// delete when the admin removes a feed AND opts to purge its imports).
// Admin-added (manual) entries always survive. Returns the removed count.
func (b *Store) RemoveByFeedSource(feedURL string) int {
	removed, _ := b.RemoveByFeedSourceErr(feedURL)
	return removed
}

// RemoveByFeedSourceErr is RemoveByFeedSource reporting whether the save of a
// non-empty removal landed; the removal is applied in memory either way.
func (b *Store) RemoveByFeedSourceErr(feedURL string) (int, error) {
	b.mu.Lock()
	removed := 0
	for h, src := range b.feedSrc {
		if src != feedURL || b.manual[h] {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			if b.wildcards[h[1:]] {
				delete(b.wildcards, h[1:])
				removed++
			}
		} else if b.exact[h] {
			delete(b.exact, h)
			removed++
		}
		delete(b.feedSrc, h)
	}
	if removed > 0 {
		b.proveLocked()
		b.markMainLocked()
	}
	b.mu.Unlock()
	if removed == 0 {
		return 0, nil
	}
	return removed, b.SaveErr()
}

// CountByFeedSource reports how many currently-listed, non-manual entries
// are attributed to feedURL (the number a cascade delete would remove).
func (b *Store) CountByFeedSource(feedURL string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := 0
	for h, src := range b.feedSrc {
		if src != feedURL || b.manual[h] {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			if b.wildcards[h[1:]] {
				n++
			}
		} else if b.exact[h] {
			n++
		}
	}
	return n
}

// SnapshotFeedSources returns a copy of the per-entry feed attribution map.
// Taken before a wholesale rebuild (config rollback / import-replace) so
// RestoreFeedSources can re-stamp surviving entries afterwards.
func (b *Store) SnapshotFeedSources() map[string]string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	snap := make(map[string]string, len(b.feedSrc))
	for h, src := range b.feedSrc {
		snap[h] = src
	}
	return snap
}

// RestoreFeedSources re-stamps feed attribution onto currently-listed,
// non-manual entries after a wholesale rebuild. Config rollback and
// import-replace go through Remove/ClearAll + Add, which would otherwise
// strand every feed entry as "unknown origin" — making them prey for the
// unattributed-cleanup operation (Codex P1, PR #447). Attribution already
// present (e.g. re-stamped by a sync mid-rebuild) is not overwritten.
func (b *Store) RestoreFeedSources(snap map[string]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.feedSrc == nil {
		b.feedSrc = map[string]string{}
	}
	for h, src := range snap {
		if b.manual[h] {
			continue
		}
		if strings.HasPrefix(h, "*.") {
			if !b.wildcards[h[1:]] {
				continue
			}
		} else if !b.exact[h] {
			continue
		}
		if _, exists := b.feedSrc[h]; !exists {
			b.feedSrc[h] = src
			b.markMainLocked()
		}
	}
}

// RemoveUnattributedFeedEntries removes every feed-owned entry with no
// recorded source — the legacy cohort imported before per-feed attribution
// existed and no longer present in any current feed (a host still carried
// by a configured feed is re-stamped on every sync, so it never stays
// unattributed for long). Admin-added entries always survive. Returns the
// removed count.
func (b *Store) RemoveUnattributedFeedEntries() int {
	removed, _ := b.RemoveUnattributedFeedEntriesErr()
	return removed
}

// RemoveUnattributedFeedEntriesErr is RemoveUnattributedFeedEntries reporting
// whether the save of a non-empty removal landed; the removal is applied in
// memory either way.
func (b *Store) RemoveUnattributedFeedEntriesErr() (int, error) {
	if b.governedNow() {
		// On a governed store an unattributed entry is the control plane's
		// (a control-plane install or delta clears local attribution), or a
		// legacy entry whose origin is unknown: never a local feed's to purge
		// (owner decisions 2 and 3, CFG-001). No provenance is invented.
		return 0, nil
	}
	b.mu.Lock()
	removed := 0
	for h := range b.exact {
		if b.manual[h] || b.feedSrc[h] != "" {
			continue
		}
		delete(b.exact, h)
		removed++
	}
	for suffix := range b.wildcards {
		h := "*" + suffix
		if b.manual[h] || b.feedSrc[h] != "" {
			continue
		}
		delete(b.wildcards, suffix)
		removed++
	}
	if removed > 0 {
		b.proveLocked()
		b.markMainLocked()
	}
	b.mu.Unlock()
	if removed == 0 {
		return 0, nil
	}
	return removed, b.SaveErr()
}

// hostsFileBoilerplate lists names that appear in the standard header of
// /etc/hosts-format feeds (e.g. StevenBlack). They are never legitimately
// blockable upstream hosts, so hosts-format lines naming them are skipped.
var hostsFileBoilerplate = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true,
	"broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true,
	"ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true,
	"ip6-allrouters": true, "ip6-allhosts": true,
}

// NormalizeLine extracts the blockable host from one feed or
// blocklist-file line. It handles plain domain lists, /etc/hosts format
// ("0.0.0.0 domain" / "127.0.0.1 domain"), inline comments, accidental
// schemes, and trailing paths/ports. Returns ok=false for lines that carry
// no blockable host (comments, hosts-file boilerplate, unspecified/loopback
// IPs). Wildcard entries ("*.example.com") pass through untouched.
func NormalizeLine(raw string) (string, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	// Inline comment: "0.0.0.0 ads.example # comment".
	if i := strings.Index(line, "#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	// /etc/hosts format: "<ip> <host> [aliases…]" — take the first host.
	hostsFormat := false
	if fields := strings.Fields(line); len(fields) == 0 {
		return "", false
	} else if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
		line = fields[1]
		hostsFormat = true
	} else {
		line = fields[0]
	}
	// Strip scheme if someone accidentally includes it.
	if i := strings.Index(line, "://"); i >= 0 {
		line = line[i+3:]
	}
	// Strip path/query/port.
	if i := strings.IndexAny(line, "/:?"); i >= 0 {
		line = line[:i]
	}
	line = strings.ToLower(line)
	// Canonicalize FQDN trailing dot ("example.com." ≡ "example.com") so
	// both spellings can't coexist as near-duplicate entries.
	line = strings.TrimSuffix(line, ".")
	if line == "" {
		return "", false
	}
	// "0.0.0.0 0.0.0.0" and friends: an unspecified/loopback IP is not a
	// blockable upstream host.
	if ip := net.ParseIP(line); ip != nil && (ip.IsUnspecified() || ip.IsLoopback()) {
		return "", false
	}
	if hostsFormat && hostsFileBoilerplate[line] {
		return "", false
	}
	return line, true
}

// mergeChunk bounds how many entries MergeFromLines examines or applies per
// lock acquisition. The write lock excludes every IsBlocked, so its hold time
// is a stall paid by every request in flight; at this size one hold is a few
// hundred microseconds instead of growing with the feed (PERF-BLOCKLIST-MERGE-1).
const mergeChunk = 1024

// MergeFromLines adds all valid host entries from lines to the blocklist and
// saves it. Existing entries are NOT removed — safe to call on a live
// blocklist. Lines starting with '#' or empty are skipped; /etc/hosts-format
// lines are normalized to their hostname (see NormalizeLine). source is the
// feed URL recorded as per-entry attribution ("" = none). Returns the number
// of newly-added entries.
//
// The feed syncer calls this on every successful sync with up to a million
// lines, while IsBlocked runs on every proxied destination, so the write lock
// is held only for work that needs it (PERF-BLOCKLIST-MERGE-1):
//
//  1. Parsing (NormalizeLine is pure) runs under no lock.
//  2. Entries the store already holds with the right attribution are dropped
//     under the COLD read lock, which no request-path reader waits on. An
//     unchanged feed, the steady state, therefore never takes the write lock.
//  3. What is left is applied under the write lock in mergeChunk-sized holds,
//     so readers run between chunks.
//
// The merge is consequently not one atomic step: a concurrent reader can see
// part of a feed listed before the rest. That is safe because the merge only
// ever ADDS entries and attribution, each entry is independent of the others,
// and step 3 re-checks every entry under the write lock, so a writer that
// interleaves (Remove, AddManual, ReplaceFeedEntries) is never overwritten by
// a stale decision from step 2.
func (b *Store) MergeFromLines(lines []string, source string) int {
	entries := normalizeMergeLines(lines)
	entries = b.mergePending(entries, source)
	added := 0
	attributed := false
	for len(entries) > 0 {
		n := min(len(entries), mergeChunk)
		a, attr := b.mergeApply(entries[:n], source)
		added += a
		attributed = attributed || attr
		entries = entries[n:]
	}
	// attributed alone must also save: a re-sync that only stamps
	// attribution on already-listed hosts (e.g. entries repaired by Load
	// or imported before the .sources sidecar existed) would otherwise
	// hold the attribution in memory only and lose it on restart
	// (Codex P2, PR #438).
	if added > 0 || attributed {
		b.Save()
	}
	return added
}

// normalizeMergeLines returns the blockable host of every line that has one,
// in input order. It never modifies lines.
func normalizeMergeLines(lines []string) []string {
	entries := make([]string, 0, len(lines))
	for _, raw := range lines {
		if line, ok := NormalizeLine(raw); ok {
			entries = append(entries, line)
		}
	}
	return entries
}

// mergePending filters entries, in place, down to those a merge from source
// would change. It holds only the cold read lock, re-taken every mergeChunk
// entries so a waiting writer is never queued behind the whole feed. The
// answer is advisory: mergeApply decides again under the write lock.
func (b *Store) mergePending(entries []string, source string) []string {
	pending := entries[:0]
	governed := b.governedNow()
	for len(entries) > 0 {
		n := min(len(entries), mergeChunk)
		b.mu.RLock()
		for _, line := range entries[:n] {
			if b.mergeWouldChangeLocked(line, source, governed) {
				pending = append(pending, line)
			}
		}
		b.mu.RUnlock()
		entries = entries[n:]
	}
	return pending
}

// mergeWouldChangeLocked reports whether merging line from source would add
// the entry or restamp its attribution. Callers MUST hold b.mu (read or write).
// It is the read-only mirror of mergeApply's loop body; the two must agree.
func (b *Store) mergeWouldChangeLocked(line, source string, governed bool) bool {
	if !b.enforcedLocked(line) {
		return true
	}
	return b.wouldStampLocked(line, source, true, governed)
}

// wouldStampLocked reports whether a merge from source restamps line's
// attribution. Admin-added entries keep their "manual" badge. On a governed
// store an entry already listed with no attribution is the control plane's
// (or of unknown origin): a local feed that also lists it does not take it,
// or removing that feed would remove the control plane's entry (owner
// decision 2, CFG-001). Caller holds mu.
func (b *Store) wouldStampLocked(line, source string, existed, governed bool) bool {
	if source == "" || b.manual[line] {
		return false
	}
	cur := b.feedSrc[line]
	if governed && existed && cur == "" {
		return false
	}
	return cur != source
}

// mergeApply merges one chunk of normalized entries under the write lock and
// reports how many were newly added and whether any attribution changed.
func (b *Store) mergeApply(entries []string, source string) (added int, attributed bool) {
	governed := b.governedNow() // before the lock (governed.go)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.localAddInertLocked(governed) { // a feed entry in allow mode is a grant (governed.go)
		return 0, false
	}
	for _, line := range entries {
		existed := b.enforcedLocked(line)
		if !existed {
			addEntry(b.exact, b.wildcards, line)
			added++
		}
		// Stamp attribution on feed-owned entries (also retroactively on
		// re-sync, so pre-attribution entries converge on a store no control
		// plane governs). attributed only flips on an actual change so
		// steady-state re-syncs (already attributed, nothing new) don't
		// trigger a full-file rewrite.
		if b.wouldStampLocked(line, source, existed, governed) {
			if b.feedSrc == nil {
				b.feedSrc = map[string]string{}
			}
			b.feedSrc[line] = source
			attributed = true
		}
	}
	if added > 0 {
		b.proveLocked()
	}
	if added > 0 || attributed {
		b.markMainLocked()
	}
	return added, attributed
}
