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
	// file or a mutation in this process (EmptyAuthoritative).
	emptyAuth atomic.Bool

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

// Set atomically replaces all bypass patterns. Only a change asserts empty
// authority (CLU-010 R1): an empty list installed over an empty one (a
// config-version rollback or import of a list that was never restored) keeps
// the authority the list had.
func (m *Matcher) Set(patterns []string) error {
	compiled, err := compileAll(patterns)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if len(m.raw) > 0 || len(patterns) > 0 {
		m.emptyAuth.Store(true)
	}
	m.installLocked(patterns, compiled)
	m.gens.Mutated(m.path)
	m.mu.Unlock()
	return nil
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
	m.mu.RLock()
	path := m.path
	raw := make([]string, len(m.raw))
	copy(raw, m.raw)
	unproven := len(raw) == 0 && !m.emptyAuth.Load()
	gens, gen := m.gens, m.gens.Capture(path)
	m.mu.RUnlock()
	// An unproven empty list is never written (CLU-010 R2): the file would
	// parse as an existing empty list and the next restart would publish it
	// to data planes as a clear. A no-op delete, an empty POST or an import
	// that did not carry the list leaves the file as it was.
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
	m.gens.Mutated(m.path)
	return nil
}

// Remove deletes a pattern by exact string match. Returns true if removed.
func (m *Matcher) Remove(p string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, existing := range m.raw {
		if existing == p {
			m.raw = append(m.raw[:i], m.raw[i+1:]...)
			m.compiled = append(m.compiled[:i], m.compiled[i+1:]...)
			m.emptyAuth.Store(true)
			m.gens.Mutated(m.path)
			return true
		}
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
func (m *Matcher) ListForPublish() ([]string, bool) {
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
