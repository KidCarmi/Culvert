// Package sslbypass is the SSL-inspection bypass matcher: a runtime-managed
// list of host patterns (FQDN globs via hostutil.MatchFQDN semantics, or
// "~"-prefixed regexes) that must always bypass SSL inspection regardless of
// what the PBAC policy says, with pre-compiled matching and JSON file
// persistence. Extracted from package main's policy.go per ADR-0002
// (policy.go decomposition Phase B).
//
// package main keeps the surfaces: the `sslBypass` singleton, the
// /api/ssl-bypass handlers, the inspection-rules startup slice, cluster
// sync, and config-version rollback — all through aliases. Matches sits on
// the per-CONNECT hot path (resolveSSLAction).
package sslbypass

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// writeFile is the persistence primitive, swappable ONLY for fault injection
// and ordering in package-internal tests. Production is always
// fileutil.AtomicWrite.
var writeFile = fileutil.AtomicWrite

// readFile is Load's read, swappable ONLY in package-internal tests (to run a
// racing change inside a reload's read).
var readFile = os.ReadFile

// pattern holds one compiled bypass entry.
// Glob patterns (e.g. "*.co.il") use hostutil.MatchFQDN semantics.
// Regex patterns are prefixed with "~" (e.g. "~^.*\.gov\.il$").
type pattern struct {
	raw  string
	norm string // hostutil.NormalizeHost(raw), precomputed for glob patterns ("" for regex)
	isRE bool
	re   *regexp.Regexp
}

// Matcher holds a list of host patterns that must always bypass SSL
// inspection, regardless of what the PBAC policy says. Patterns are managed
// at runtime via /api/ssl-bypass and persisted to a JSON file so they
// survive restarts without modifying config.yaml. The zero value is a valid
// empty matcher.
type Matcher struct {
	mu       sync.RWMutex
	raw      []string  // raw strings for persistence and API listing
	compiled []pattern // pre-compiled for fast matching
	path     string    // optional JSON file path for persistence
	// emptyAuth: the current contents, EMPTY included, came from a parsed
	// file or a mutation in this process (EmptyAuthoritative). A start-up
	// seed from the node's configuration (Seed) is not authority, and an
	// explicit adoption (AdoptSeed) asserts it.
	emptyAuth atomic.Bool

	// rev counts content changes (every install that changed the patterns,
	// a seed and a load included), under mu. AdoptSeed rolls its authority
	// back after a failed save only when nothing changed the list since it
	// asserted it: a change in between proved the list on its own.
	rev uint64

	// gens tracks whether the patterns changed after the file's last landed
	// write (internal/storegen; generations.go). Injected by the application;
	// nil tracks nothing. Read and written under mu.
	gens *storegen.Tracker

	// saveMu serializes SaveErr's snapshot and write, so saves land in
	// snapshot order. Before, two saves could overlap and the older snapshot
	// be renamed last, silently dropping the newer change from disk.
	saveMu sync.Mutex
}

func compilePattern(p string) (pattern, error) {
	bp := pattern{raw: p}
	if strings.HasPrefix(p, "~") {
		re, err := regexp.Compile(p[1:])
		if err != nil {
			return pattern{}, fmt.Errorf("ssl bypass pattern %q: %w", p, err)
		}
		bp.isRE = true
		bp.re = re
		return bp, nil
	}
	// Normalize the glob pattern ONCE at compile time so Matches can use
	// MatchFQDNNorm — the same precompute the policy engine applies to rule
	// FQDNs (PolicyRule.normFQDN). NormalizeHost is pure/deterministic, so
	// this is byte-identical to normalizing per call inside MatchFQDN.
	bp.norm = hostutil.NormalizeHost(p)
	return bp, nil
}

// Set atomically replaces all bypass patterns. Only a change asserts
// authority (CLU-010 R1): a list installed over an identical one (an empty
// list over an empty one, or the configuration seed over itself — a
// config-version rollback or import of a list that was never restored or
// changed) keeps the authority the list had.
func (m *Matcher) Set(patterns []string) error { return m.set(patterns, false) }

// SetFromPeer is Set for a list received in a peer's configuration snapshot.
// A non-nil list in a peer's configuration snapshot (the cluster leader's,
// or an HA peer's) IS the leader's authority: the leader publishes only
// proven lists and sends an unproven one as absent. So this install asserts
// authority even when the contents equal this node's own unproven seed — an
// HA standby holding the same seed as a list the leader adopted must, once
// promoted, publish it. Only the snapshot-apply path calls it; a local
// rollback or import keeps the "only a change proves" rule (CLU-010 R1).
func (m *Matcher) SetFromPeer(patterns []string) error { return m.set(patterns, true) }

// set is Set's body; peer asserts authority whatever the contents.
func (m *Matcher) set(patterns []string, peer bool) error {
	compiled, err := compileAll(patterns)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if peer || !slices.Equal(m.raw, patterns) {
		m.emptyAuth.Store(true)
		m.rev++
	}
	m.installLocked(patterns, compiled)
	m.gens.Mutated(m.path)
	m.mu.Unlock()
	return nil
}

// Seed installs patterns as the start-up seed from this node's own
// configuration (CLU-010, owner decision: YAML-seeded configuration is not
// fleet authority). It replaces the list the caller found empty — a missing
// file, or a parsed empty one, which the configuration has always replaced
// at start-up — and leaves it unproven: it is never written (R2) and a
// control plane captures it as absent, until an operator changes or
// explicitly adopts it (AdoptSeed). Every start seeds the same list from the
// same configuration, so a matcher that was not ahead of its file stays not
// ahead (the generation ledger).
func (m *Matcher) Seed(patterns []string) error {
	compiled, err := compileAll(patterns)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := !m.gens.IsAhead(m.path)
	m.installLocked(patterns, compiled)
	m.emptyAuth.Store(false)
	m.rev++
	m.gens.Mutated(m.path)
	if clean {
		m.gens.Saved(m.path, m.gens.Capture(m.path))
	}
	return nil
}

// AdoptSeed makes the current, unproven list authority as it stands
// (CLU-010 seeded-configuration adoption) and persists it through the
// ordinary save. check runs under the matcher's lock with the current
// patterns; its error refuses the adoption unchanged (the caller's content
// fence). It reports false, with no error, when the list is already
// authority (nothing to adopt). A failed save takes the authority back,
// unless the list changed in the meantime (that change proved it), and
// returns the save's error; ErrReplacedNotSynced landed the content and is
// success. With no file configured the adoption holds in memory.
func (m *Matcher) AdoptSeed(check func(current []string) error) (bool, error) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	if m.emptyAuth.Load() {
		m.mu.Unlock()
		return false, nil
	}
	if err := check(append([]string(nil), m.raw...)); err != nil {
		m.mu.Unlock()
		return false, err
	}
	clean := !m.gens.IsAhead(m.path)
	m.emptyAuth.Store(true)
	rev := m.rev
	m.gens.Mutated(m.path) // the file is behind memory until the save lands
	m.mu.Unlock()
	err := m.saveLocked()
	if err == nil || errors.Is(err, fileutil.ErrReplacedNotSynced) {
		return true, nil
	}
	m.mu.Lock()
	if m.rev == rev {
		m.emptyAuth.Store(false)
		if clean {
			m.gens.Saved(m.path, m.gens.Capture(m.path))
		}
	}
	m.mu.Unlock()
	return false, err
}

// compileAll compiles every pattern, or returns the first error.
func compileAll(patterns []string) ([]pattern, error) {
	compiled := make([]pattern, 0, len(patterns))
	for _, p := range patterns {
		bp, err := compilePattern(p)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, bp)
	}
	return compiled, nil
}

// installLocked replaces the live patterns. Caller holds mu for writing.
func (m *Matcher) installLocked(patterns []string, compiled []pattern) {
	m.raw = append([]string(nil), patterns...)
	m.compiled = compiled
}

// Load reads bypass patterns from a JSON file (array of strings).
// A missing file is treated as an empty list (not an error).
// Sets the persistence path so subsequent Save() calls write to this file.
func (m *Matcher) Load(path string) error {
	m.mu.Lock()
	m.path = path
	m.mu.Unlock()
	base := m.loadBaseline()    // before the read: a reload may race a save
	data, err := readFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var patterns []string
	if err := json.Unmarshal(data, &patterns); err != nil {
		return err
	}
	compiled, err := compileAll(patterns)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.installLocked(patterns, compiled)
	m.emptyAuth.Store(true) // a parsed existing file proves the list, empty included
	m.rev++
	m.markLoadedLocked(base)
	m.mu.Unlock()
	return nil
}

// Save atomically persists the current patterns to the configured JSON file.
// A temporary file + rename ensures a crash mid-write never corrupts the list.
// Best-effort wrapper over SaveErr for the apply, rollback and seed paths.
func (m *Matcher) Save() { _ = m.SaveErr() }

// SaveErr is Save reporting whether the write landed. Callers that must not
// claim a durable change (the operator door) report the error.
func (m *Matcher) SaveErr() error {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	return m.saveLocked()
}

// saveLocked is SaveErr's body. Caller holds saveMu (never mu).
func (m *Matcher) saveLocked() error {
	m.mu.RLock()
	path := m.path
	raw := make([]string, len(m.raw))
	copy(raw, m.raw)
	unproven := !m.emptyAuth.Load()
	gens, gen := m.gens, m.gens.Capture(path)
	m.mu.RUnlock()
	// An unproven list (empty, or only the configuration seed) is never
	// written (CLU-010 R2): the file would parse as a restored list and the
	// next restart would publish it to data planes as authority. A no-op
	// delete, an empty POST or an import that did not carry the list leaves
	// the file as it was.
	if path == "" || unproven {
		gens.Saved(path, gen) // skipped: memory is what a restart rebuilds from the file as it stands (generations.go)
		return nil
	}

	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return fmt.Errorf("ssl bypass: encode: %w", err)
	}
	// Bucket-4 durability hardening: fileutil.AtomicWrite gives unique
	// tmp + chmod + fsync(file) + rename + best-effort fsync(parent
	// dir) — replaces the previous os.WriteFile+os.Rename which was
	// atomic-via-rename but NOT fsynced.
	werr := writeFile(path, data, 0o600)
	if werr == nil || errors.Is(werr, fileutil.ErrReplacedNotSynced) {
		gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
	}
	if werr != nil {
		return fmt.Errorf("ssl bypass: %w", werr)
	}
	return nil
}

// Add appends a single pattern. No-ops if the pattern is already present.
func (m *Matcher) Add(p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.raw {
		if existing == p {
			return nil // already present
		}
	}
	bp, err := compilePattern(p)
	if err != nil {
		return err
	}
	m.raw = append(m.raw, p)
	m.compiled = append(m.compiled, bp)
	m.emptyAuth.Store(true)
	m.rev++
	m.gens.Mutated(m.path)
	return nil
}

// ValidatePatterns reports whether every pattern in the list compiles, without
// installing anything and without touching the matcher. It is the pre-apply
// validator a DOOR uses to judge a candidate list before it commits to it —
// the counterpart of catoverride.Normalize and urlcat.ValidateEntries, which
// exist so a control-plane snapshot carrying one bad entry is refused WHOLE
// rather than applying every other slice around the one that failed
// (CHAOS-153). Pure: safe to call on any list, from any goroutine.
//
// An empty or nil list is valid: "the operator cleared it" and "the leader
// proved nothing" are both decisions the caller owns, not compile errors.
func ValidatePatterns(patterns []string) error {
	_, err := compileAll(patterns)
	return err
}

// AddAll appends every pattern that is not already present, as ONE
// all-or-nothing change: if ANY of them fails to compile, nothing is installed
// and the matcher is exactly as it was.
//
// This exists because Add is per-pattern, and a door that loops over a batch
// calling Add leaves the patterns before the first bad one LIVE while it
// reports the batch as rejected — a decryption bypass the operator was told
// did not happen, with no audit entry, no config version and no cluster
// publication behind it (CHAOS-153). set() already holds the all-or-nothing
// contract for a wholesale replace; AddAll is that contract for an append.
//
// Returns the number of patterns actually appended (already-present patterns
// are no-ops, as in Add).
func (m *Matcher) AddAll(patterns []string) (int, error) {
	// Compile OUTSIDE the lock and BEFORE any mutation: the whole batch has to
	// be judged before the first byte of it can take effect.
	if _, err := compileAll(patterns); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	added := 0
	for _, p := range patterns {
		if slices.Contains(m.raw, p) {
			continue
		}
		bp, err := compilePattern(p)
		if err != nil {
			// Unreachable: compileAll above accepted every pattern, and
			// compilePattern is pure. Kept so a future change to either cannot
			// install a half-applied batch without failing this branch first.
			return added, err
		}
		m.raw = append(m.raw, p)
		m.compiled = append(m.compiled, bp)
		added++
	}
	if added > 0 {
		m.emptyAuth.Store(true)
		m.rev++
		m.gens.Mutated(m.path)
	}
	return added, nil
}

// Remove deletes a pattern by exact string match. Returns true if removed.
func (m *Matcher) Remove(p string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, existing := range m.raw {
		if existing != p {
			continue
		}
		m.raw = append(m.raw[:i], m.raw[i+1:]...)
		m.compiled = append(m.compiled[:i], m.compiled[i+1:]...)
		m.emptyAuth.Store(true)
		m.rev++
		m.gens.Mutated(m.path)
		return true
	}
	return false
}

// EmptyAuthoritative reports whether an EMPTY pattern list is a real state
// rather than a failed or missing restore: true once Load parsed an existing file, or once any
// mutation has changed the contents in this process (an empty list written
// over an empty one is not a change, CLU-010 R1). A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (m *Matcher) EmptyAuthoritative() bool { return m.emptyAuth.Load() }

// List returns a snapshot of all raw patterns.
func (m *Matcher) List() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.raw))
	copy(out, m.raw)
	return out
}

// ListForPublish returns List and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
//
// It also observes only COMPLETED adoptions: it takes saveMu, which AdoptSeed
// holds across assert → save → rollback, so a capture can never publish a
// seed as authority whose save then fails and is taken back (the fleet would
// keep a snapshot the rollback cannot retract). A capture may therefore wait
// behind a concurrent save of this matcher. Lock order saveMu → mu, as
// AdoptSeed and SaveErr. Never call it while holding saveMu.
func (m *Matcher) ListForPublish() ([]string, bool) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, len(m.raw))
	copy(out, m.raw)
	return out, m.emptyAuth.Load()
}

// Matches reports whether host matches any configured bypass pattern.
// Glob patterns follow hostutil.MatchFQDN semantics ("*.co.il" matches
// "www.co.il"). Regex patterns (prefix "~") are matched against the
// lower-cased bare host.
func (m *Matcher) Matches(host string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Fast path: no patterns configured (the default) — skip the IDNA
	// normalization entirely.
	if len(m.compiled) == 0 {
		return false
	}
	// Normalize the host ONCE; each glob compares against the pattern's
	// precomputed normalized form (MatchFQDNNorm). The previous per-pattern
	// MatchFQDN re-normalized BOTH arguments on every iteration — ~735 ns +
	// 4 allocs per pattern per inspected CONNECT.
	h := hostutil.NormalizeHost(host)
	// NormalizeHost is not idempotent for a host carrying an empty trailing
	// DNS label ("example.com.." — TrimSuffix strips one dot, IDNA keeps the
	// other), and such hosts pass the request path's NormalizeHostStrict gate.
	// The pre-optimization code re-normalized the host inside per-pattern
	// MatchFQDN — for GLOB patterns only — so "example.com.." matched the
	// bypass pattern "example.com" while regexes matched against the
	// single-pass form. Preserve those exact semantics: globs compare against
	// hg (a second pass paid ONLY on the pathological trailing-dot shape),
	// regexes keep h. The common path stays single-pass with hg == h
	// (Codex + Copilot reviews, PR #918).
	hg := h
	if strings.HasSuffix(hg, ".") {
		hg = hostutil.NormalizeHost(hg)
	}
	for _, p := range m.compiled {
		if p.isRE {
			if p.re.MatchString(h) {
				return true
			}
		} else {
			if hostutil.MatchFQDNNorm(p.norm, hg) {
				return true
			}
		}
	}
	return false
}

// Path reports the persistence path ("" = persistence disabled).
func (m *Matcher) Path() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.path
}

// SetPathForTest points persistence at path without loading.
func (m *Matcher) SetPathForTest(path string) {
	m.mu.Lock()
	m.path = path
	m.mu.Unlock()
}
