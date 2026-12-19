// Package scanner is the DPI content scanner: a set of pre-compiled regex
// signatures applied to HTTP response bodies flowing through SSL-Inspect
// tunnels, with a per-host bypass list and atomic persistence. It is extracted
// from the flat package main per ADR-0002; its only Culvert dependencies are
// the obs / fileutil / hostutil seams.
//
// Patterns are standard Go regex strings. Matching is byte-level. Each match is
// bounded by a timeout to prevent ReDoS from pathological patterns or input.
package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// ContentScanner holds pre-compiled DPI regex patterns and applies them to
// HTTP response bodies.
type ContentScanner struct {
	mu sync.RWMutex
	// set is the immutable, atomically-published pattern set. Readers (Scan,
	// Enabled, List, Save) load the pointer and never take mu for it; the config
	// mutators (Set/Add/Remove) still serialize their read-modify-write under mu
	// and publish a REPLACEMENT set rather than mutating the one in place.
	//
	// Immutability is load-bearing, not stylistic: Scan's timeout-bounded worker
	// can outlive the Scan call (a match that blows the ReDoS budget is abandoned,
	// never killed — re.Match is not interruptible). Such a worker keeps reading
	// its own snapshot indefinitely, so the slices it walks must never be written
	// again. The pre-snapshot code mutated the shared backing array in place
	// (Remove's append-shift), which an abandoned worker would have raced.
	set      atomic.Pointer[patternSet]
	path     string // optional JSON file path for persistence
	maxBytes int64  // max bytes buffered per response (default 1 MiB)
	// emptyAuth: the current contents, EMPTY included, came from a parsed
	// file or a mutation in this process (EmptyAuthoritative). A start-up
	// seed from the node's configuration (Seed) is not authority, and an
	// explicit adoption (AdoptSeed) asserts it.
	emptyAuth atomic.Bool

	// rev counts pattern changes (every install that changed the list, a
	// seed and a load included), under mu. AdoptSeed rolls its authority back
	// after a failed save only when nothing changed the list since it
	// asserted it: a change in between proved the list on its own.
	rev uint64

	// writeFile overrides Save's durable-publication step (nil ⇒
	// fileutil.AtomicWrite). Test-only seam so the publication boundary can be
	// paused/observed deterministically; production never sets it. Read under
	// mu alongside the snapshot so the race detector sees the handoff.
	writeFile func(path string, data []byte) error

	// saveMu serializes Save's snapshot→publication sequence (2E-A-2 §2): the
	// patterns and bypass hosts share ONE durable envelope, and with the
	// snapshot taken under mu.RLock but the AtomicWrite issued after release,
	// two successful mutation+Save sequences could publish in REVERSE order —
	// both callers told success while the file (what a restart trusts) holds
	// the STALE envelope. Holding saveMu across snapshot AND write makes
	// publication order equal snapshot order, so the last publication contains
	// every mutation that happened-before its Save. Deliberately NOT mu: the
	// hot path (Scan/IsBypassHost) and the mutators never touch it, and a slow
	// volume stalls only concurrent Saves — exactly the pre-change behavior of
	// fileutil.RotatingFile-style serialization at the write itself.
	saveMu sync.Mutex

	// Tier 3.4: per-host DPI bypass list. Hosts in this map skip DPI regex
	// scanning entirely even when the scanner has patterns loaded. Used for
	// internal content mirrors, CI artifact servers, etc. where DPI false
	// positives would otherwise block legitimate traffic.
	bypassHosts map[string]bool
	// bypassAuth is whether the bypass hosts' CONTENTS, empty included, are
	// authoritative (CLU-010; BypassHostsForPublish reports it with them):
	// restored by a Load that parsed the file's bypass list (a legacy array,
	// which carries none, or an envelope with the bypass_hosts key), changed
	// in this process, or installed by a peer. An operator change to the
	// patterns proves them too: the bypass list exempts hosts from exactly
	// those patterns, so an operator who configures DPI asserts its bypass
	// list as it stands (a seed, an adoption or a peer pattern install proves
	// nothing about it). Save writes the bypass_hosts key exactly when this
	// holds (or hosts are present), so a restart restores the same answer.
	// Under mu.
	bypassAuth bool
	// bypassAsserted is whether a control-plane install carried the bypass
	// hosts (ApplyControlPlane with BypassHostsSet; governed.go). In memory
	// only: a managed data plane replays its last-known-good snapshot at
	// start-up, which re-asserts the control plane's list. Under mu.
	bypassAsserted bool
	// governed is the predicate that says whether a control plane governs
	// this store (governed.go). nil governs nothing.
	governed atomic.Pointer[func() bool]

	// gens tracks whether the patterns or bypass hosts changed after the
	// file's last landed write (internal/storegen; generations.go). Injected
	// by the application; nil tracks nothing. Read and written under mu.
	gens *storegen.Tracker
}

// readFile is Load's read, swappable ONLY in package-internal tests (to run a
// racing change inside a reload's read).
var readFile = os.ReadFile

// patternSet is an immutable snapshot of the compiled pattern list: raw[i] is
// the source string for compiled[i]. Never mutated after publication — see the
// ContentScanner.set field comment for why that is a correctness requirement.
type patternSet struct {
	raw      []string
	compiled []*regexp.Regexp

	// matcher overrides the match step. nil in production (⇒ re.Match); set only
	// by tests, so the timeout branch can be driven by a genuinely-blocking match.
	// re.Match always terminates, so exercising the timeout with a real regex means
	// racing it against a short timer — and on a loaded machine the parent can be
	// descheduled past the match, leaving BOTH select cases ready and the outcome
	// decided by Go's random pick. That is a ~50% flake, and it is the same one
	// runWithTimeout's test was restructured to avoid (see its comment below).
	matcher func(*regexp.Regexp, []byte) bool
}

// matchOne runs a single pattern against data, honouring the test seam.
func (ps *patternSet) matchOne(re *regexp.Regexp, data []byte) bool {
	if ps.matcher != nil {
		return ps.matcher(re, data)
	}
	return re.Match(data)
}

// New returns a ContentScanner with the given per-response buffer cap and an
// empty bypass-host set.
func New(maxBytes int64) *ContentScanner {
	s := &ContentScanner{maxBytes: maxBytes, bypassHosts: map[string]bool{}}
	s.set.Store(&patternSet{})
	return s
}

// patterns returns the live pattern set, never nil (New seeds it, but a
// zero-value ContentScanner is constructed directly by some tests).
func (s *ContentScanner) patterns() *patternSet {
	if ps := s.set.Load(); ps != nil {
		return ps
	}
	return &patternSet{}
}

// MaxBytes returns the per-response buffering cap.
func (s *ContentScanner) MaxBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxBytes
}

// Path returns the configured persistence file path ("" when unset).
func (s *ContentScanner) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// SetPath sets the persistence file path without loading from it. Used by the
// test suite (and any caller wanting Save to target a specific file) in place
// of reaching into the unexported field after the ADR-0002 extraction.
func (s *ContentScanner) SetPath(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
}

// dpiContentFile is the on-disk JSON envelope supporting both legacy
// (array-of-patterns) and new ({patterns, bypass_hosts}) formats.
//
// Patterns is a pointer so the file keeps the list's provenance (CLU-010): an
// explicit [] is a parsed empty list, while a null or absent list restored
// nothing. The patterns share this file with the bypass hosts, so a
// bypass-host save must not write never-restored patterns as a parsed empty
// list that the next restart would publish to data planes as a clear.
//
// BypassHosts is a pointer for the same reason (CLU-010): the key is written
// whenever the bypass list is authoritative, [] included, and left out while
// it is unproven, so a restart restores the same authority. A legacy array
// carries no bypass list: it is written only when the list is a proven empty
// one, and earlier builds wrote it only when they held no bypass host.
type dpiContentFile struct {
	Patterns    *[]string `json:"patterns,omitempty"`
	BypassHosts *[]string `json:"bypass_hosts,omitempty"`
}

// Enabled returns true when at least one pattern is loaded.
func (s *ContentScanner) Enabled() bool {
	return len(s.patterns().compiled) > 0
}

// Set atomically replaces the full pattern list.  Returns an error if any
// pattern fails to compile; on error the existing patterns are unchanged.
// Only a change asserts authority (CLU-010 R1): a list installed over an
// identical one (an empty list over an empty one, or the configuration seed
// over itself) keeps the authority the list had.
func (s *ContentScanner) Set(patterns []string) error { return s.setPatterns(patterns, false) }

// SetFromPeer is Set for a list received in a peer's configuration snapshot.
// A non-nil list in a peer's configuration snapshot (the cluster leader's,
// or an HA peer's) IS the leader's authority: the leader publishes only
// proven lists and sends an unproven one as absent. So this install asserts
// authority even when the contents equal this node's own unproven seed — an
// HA standby holding the same seed as a list the leader adopted must, once
// promoted, publish it. Only the snapshot-apply path calls it; a local
// rollback or import keeps the "only a change proves" rule (CLU-010 R1).
func (s *ContentScanner) SetFromPeer(patterns []string) error { return s.setPatterns(patterns, true) }

// setPatterns is Set's body; peer asserts authority whatever the contents.
func (s *ContentScanner) setPatterns(patterns []string, peer bool) error {
	compiled, err := compilePatterns(patterns)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if peer || !slices.Equal(s.patterns().raw, patterns) {
		s.emptyAuth.Store(true)
		s.rev++
		if !peer {
			s.bypassAuth = true // an operator change asserts the DPI policy (see bypassAuth)
		}
	}
	s.set.Store(&patternSet{raw: append([]string(nil), patterns...), compiled: compiled})
	s.gens.Mutated(s.path)
	s.mu.Unlock()
	return nil
}

// Seed installs patterns as the start-up seed from this node's own
// configuration (CLU-010, owner decision: YAML-seeded configuration is not
// fleet authority). It replaces the list the caller found empty — no file, or
// a file with no patterns, which the configuration has always replaced at
// start-up — and leaves it unproven: Save leaves it out of the file (R2) and
// a control plane captures it as absent, until an operator changes or
// explicitly adopts it (AdoptSeed). Every start seeds the same list from the
// same configuration, so a scanner that was not ahead of its file stays not
// ahead (the generation ledger).
func (s *ContentScanner) Seed(patterns []string) error {
	compiled, err := compilePatterns(patterns)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := !s.gens.IsAhead(s.path)
	s.set.Store(&patternSet{raw: append([]string(nil), patterns...), compiled: compiled})
	s.emptyAuth.Store(false)
	s.rev++
	s.gens.Mutated(s.path)
	if clean {
		s.gens.Saved(s.path, s.gens.Capture(s.path))
	}
	return nil
}

// AdoptSeed makes the current, unproven pattern list authority as it stands
// (CLU-010 seeded-configuration adoption) and persists it through the
// ordinary save. check runs under the scanner's lock with the current
// patterns; its error refuses the adoption unchanged (the caller's content
// fence). It reports false, with no error, when the list is already
// authority (nothing to adopt). A failed save takes the authority back,
// unless the list changed in the meantime (that change proved it), and
// returns the save's error; ErrReplacedNotSynced landed the content and is
// success. With no file configured the adoption holds in memory.
func (s *ContentScanner) AdoptSeed(check func(current []string) error) (bool, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	if s.emptyAuth.Load() {
		s.mu.Unlock()
		return false, nil
	}
	if err := check(append([]string(nil), s.patterns().raw...)); err != nil {
		s.mu.Unlock()
		return false, err
	}
	clean := !s.gens.IsAhead(s.path)
	s.emptyAuth.Store(true)
	rev := s.rev
	s.gens.Mutated(s.path) // the file is behind memory until the save lands
	s.mu.Unlock()
	err := s.saveLocked()
	if err == nil || errors.Is(err, fileutil.ErrReplacedNotSynced) {
		return true, nil
	}
	s.mu.Lock()
	if s.rev == rev {
		s.emptyAuth.Store(false)
		if clean {
			s.gens.Saved(s.path, s.gens.Capture(s.path))
		}
	}
	s.mu.Unlock()
	return false, err
}

// compilePatterns compiles every pattern, or returns the first error.
func compilePatterns(patterns []string) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("invalid DPI pattern %q: %w", p, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

// Load reads a JSON array of regex strings (legacy format) or a dpiContentFile
// envelope ({patterns, bypass_hosts}) from path. If the file does not exist,
// Load succeeds (empty scanner — no patterns active).
//
// A null or absent pattern list restored nothing, so the empty result is not
// authoritative (CLU-010): earlier builds wrote null both for a clear and for
// patterns that were never restored, and the two cannot be told apart.
// Failing toward "unproven" keeps data planes' DPI patterns; the next
// deliberate pattern change proves the list again. An explicit list read
// from the file proves it, empty included, whatever it held before.
func (s *ContentScanner) Load(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	base := s.loadBaseline() // before the read: a reload may race a save

	data, err := readFile(path) // #nosec G304 -- operator-configured path
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("content-scan file read error: %w", err)
	}
	patterns, bypass, bypassAuth, err := decodeContentFile(data)
	if err != nil {
		return err
	}
	var raw []string
	if patterns != nil {
		raw = *patterns
	}
	compiled, err := compilePatterns(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.set.Store(&patternSet{raw: append([]string(nil), raw...), compiled: compiled})
	s.emptyAuth.Store(patterns != nil)
	s.rev++
	if bypass != nil {
		s.bypassHosts = normalizeBypassHosts(*bypass)
	}
	s.bypassAuth = bypassAuth
	s.markLoadedLocked(base)
	s.mu.Unlock()
	return nil
}

// decodeContentFile parses the envelope ({patterns, bypass_hosts}) or the
// legacy array. bypass is non-nil for the envelope, whose bypass list
// replaces the live one; the legacy array leaves it untouched. patterns is
// nil when the file holds a null or absent list (see Load). bypassAuth is
// whether the file restored the bypass list (see dpiContentFile): a legacy
// array (no bypass host) or an envelope carrying the key; an envelope
// without it was written while the list was unproven.
func decodeContentFile(data []byte) (patterns, bypass *[]string, bypassAuth bool, err error) {
	trimmed := strings.TrimLeft(string(data), " \t\r\n")
	if strings.HasPrefix(trimmed, "{") {
		var env dpiContentFile
		if err := json.Unmarshal(data, &env); err != nil {
			return nil, nil, false, fmt.Errorf("content-scan JSON parse error: %w", err)
		}
		hosts := []string{}
		if env.BypassHosts != nil {
			hosts = *env.BypassHosts
		}
		return env.Patterns, &hosts, env.BypassHosts != nil, nil
	}
	if err := json.Unmarshal(data, &patterns); err != nil {
		return nil, nil, false, fmt.Errorf("content-scan JSON parse error: %w", err)
	}
	return patterns, nil, true, nil
}

// Save persists the current pattern list and bypass host list to the
// configured file path. Uses an atomic write (tmp + rename) so a crash never
// leaves a partial file. No-op if no path is configured. Writes the envelope
// format when bypass hosts are present or the patterns are an unproven empty
// list, otherwise the legacy array format so existing tooling keeps working.
// Tier 3.4.
//
// Returns the write error (2E-A durability truth): the admin handlers must
// not report a durable configuration change that never reached disk. Callers
// on bulk/best-effort paths may keep ignoring it (statement call).
//
// Snapshot and publication run as ONE serialized critical section (saveMu —
// see the field comment): every writer of the shared envelope (interactive
// handlers, config-version rollback, CP→DP snapshot apply, inspection-rules
// seed, config import) funnels through Save, so serializing here is the
// single writer domain the envelope needs — no caller-side protocol.
func (s *ContentScanner) Save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	return s.saveLocked()
}

// saveLocked is Save's body. Caller holds saveMu (never mu).
func (s *ContentScanner) saveLocked() error {
	s.mu.RLock()
	// Loaded inside the RLock purely to keep the persisted (patterns, bypassHosts)
	// pair as close to a single instant as it was before the snapshot change.
	// patterns() takes no lock of its own, so this cannot deadlock.
	raw := s.patterns().raw
	path := s.path
	bypass := make([]string, 0, len(s.bypassHosts))
	for h := range s.bypassHosts {
		bypass = append(bypass, h)
	}
	// An unproven pattern list (empty, or only the configuration seed) is
	// left out of the file (CLU-010): this save may be for the bypass hosts
	// alone, and writing the never-restored or seeded patterns would make the
	// next restart read them as a parsed, authoritative list. A proven list,
	// empty included, is written explicitly.
	var patterns *[]string
	if s.emptyAuth.Load() {
		p := append([]string{}, raw...)
		patterns = &p
	}
	// The bypass list is written, [] included, whenever it is authoritative
	// (or holds hosts), and left out while unproven, for the same reason.
	var bypassOut *[]string
	if s.bypassAuth || len(bypass) > 0 {
		bypassOut = &bypass
	}
	var data []byte
	if len(bypass) > 0 || patterns == nil || bypassOut == nil {
		env := dpiContentFile{
			Patterns:    patterns,
			BypassHosts: bypassOut,
		}
		data, _ = json.MarshalIndent(env, "", "  ")
	} else {
		data, _ = json.MarshalIndent(*patterns, "", "  ")
	}
	write := s.writeFile
	gens, gen := s.gens, s.gens.Capture(path)
	s.mu.RUnlock()

	if path == "" || data == nil {
		return nil
	}
	if write == nil {
		// Bucket-4 durability hardening: AtomicWrite gives unique tmp + chmod +
		// fsync(file) + rename + best-effort fsync(parent dir).
		write = func(p string, d []byte) error { return fileutil.AtomicWrite(p, d, 0o600) }
	}
	werr := write(path, data)
	if werr == nil || errors.Is(werr, fileutil.ErrReplacedNotSynced) {
		gens.Saved(path, gen) // the content landed (an unsynced directory is the ledger's)
	}
	return werr
}

// SetWriteFileForTest installs a durable-publication seam (nil restores the
// default fileutil.AtomicWrite). Test-only: lets a test pause Save at the
// exact write boundary so writer interleavings are deterministic, never
// sleep-based.
func (s *ContentScanner) SetWriteFileForTest(fn func(path string, data []byte) error) {
	s.mu.Lock()
	s.writeFile = fn
	s.mu.Unlock()
}

// SetBypassHosts is SetBypassHostsErr for callers with nowhere to report a
// refusal: on a governed store (a managed data plane) a refused write leaves
// the list unchanged. Tier 3.4.
func (s *ContentScanner) SetBypassHosts(hosts []string) { _ = s.SetBypassHostsErr(hosts) }

// SetBypassHostsErr atomically replaces the DPI bypass host list, the local
// writer (the admin door, configuration import and rollback). Hosts are
// lower-cased and trimmed. On a governed store (governed.go) a write that
// would add a host, or change the list once a control-plane install has
// carried it, is refused with ErrControlPlaneGoverned before anything
// changes. Only a change proves the list (CLU-010 R1).
func (s *ContentScanner) SetBypassHostsErr(hosts []string) error {
	m := normalizeBypassHosts(hosts)
	governed := s.governedNow() // before the lock (governed.go)
	s.mu.Lock()
	defer s.mu.Unlock()
	same := maps.Equal(m, s.bypassHosts)
	if governed && !same && (s.bypassAsserted || !subsetOf(m, s.bypassHosts)) {
		return ErrControlPlaneGoverned
	}
	if !same {
		s.bypassAuth = true
	}
	s.bypassHosts = m
	s.gens.Mutated(s.path)
	return nil
}

// subsetOf reports whether every host in a is in b.
func subsetOf(a, b map[string]bool) bool {
	for h := range a {
		if !b[h] {
			return false
		}
	}
	return true
}

// normalizeBypassHosts lowercases, trims and strips ports, dropping empties.
func normalizeBypassHosts(hosts []string) map[string]bool {
	m := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		h = hostutil.StripHostPort(strings.TrimSpace(strings.ToLower(h)))
		if h != "" {
			m[h] = true
		}
	}
	return m
}

// BypassHosts returns a sorted copy of the current DPI bypass host list.
// Tier 3.4.
func (s *ContentScanner) BypassHosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.bypassHosts))
	for h := range s.bypassHosts {
		out = append(out, h)
	}
	// tiny insertion sort — list is short
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// IsBypassHost reports whether the given host is on the DPI bypass list.
// Hot path: called once per inspected tunnel response. Tier 3.4.
func (s *ContentScanner) IsBypassHost(host string) bool {
	if s == nil || host == "" {
		return false
	}
	host = hostutil.StripHostPort(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bypassHosts[strings.ToLower(host)]
}

// Add compiles and appends a single pattern. Copy-on-write: the existing set is
// never appended to in place, so a Scan worker already walking it is unaffected.
func (s *ContentScanner) Add(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid DPI pattern %q: %w", pattern, err)
	}
	s.mu.Lock()
	cur := s.patterns()
	s.set.Store(&patternSet{
		raw:      append(append([]string(nil), cur.raw...), pattern),
		compiled: append(append([]*regexp.Regexp(nil), cur.compiled...), re),
	})
	s.emptyAuth.Store(true)
	s.bypassAuth = true // an operator change asserts the DPI policy (see bypassAuth)
	s.rev++
	s.gens.Mutated(s.path)
	s.mu.Unlock()
	return nil
}

// Remove deletes the first occurrence of pattern from the list.
// Returns true if a pattern was removed. Copy-on-write, for the same reason as
// Add: the pre-snapshot version shifted the shared backing array in place, which
// an abandoned (timed-out) Scan worker still reading that array would have raced.
func (s *ContentScanner) Remove(pattern string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.patterns()
	for i, p := range cur.raw {
		if p != pattern {
			continue
		}
		next := &patternSet{
			raw:      make([]string, 0, len(cur.raw)-1),
			compiled: make([]*regexp.Regexp, 0, len(cur.compiled)-1),
		}
		next.raw = append(append(next.raw, cur.raw[:i]...), cur.raw[i+1:]...)
		next.compiled = append(append(next.compiled, cur.compiled[:i]...), cur.compiled[i+1:]...)
		s.set.Store(next)
		s.emptyAuth.Store(true)
		s.bypassAuth = true // an operator change asserts the DPI policy (see bypassAuth)
		s.rev++
		s.gens.Mutated(s.path)
		return true
	}
	return false
}

// EmptyAuthoritative reports whether an EMPTY pattern list is a real state
// rather than a failed or missing restore: true once Load parsed an existing file, or once any
// mutation has changed the contents in this process. A cluster control plane
// publishes an empty list as an explicit clear only when this is true
// (CLU-010); otherwise it is sent as absent and data planes keep their copy.
func (s *ContentScanner) EmptyAuthoritative() bool { return s.emptyAuth.Load() }

// List returns a snapshot of all raw pattern strings.
func (s *ContentScanner) List() []string {
	raw := s.patterns().raw
	out := make([]string, len(raw))
	copy(out, raw)
	return out
}

// ListForPublish returns List and the empty authority read under ONE
// lock (CLU-010): the control plane's capture decides whether an empty list
// is a clear from the authority of exactly the contents it publishes. Every
// write of the authority happens under the same lock, in the critical
// section that writes the contents it describes; reading the two with
// separate calls would let a failed first write interleave and publish [] for
// a change that was rolled back.
// The pattern view is published lock-free for the scan hot path, but every
// view store happens under s.mu together with the authority, so the read
// lock here pairs them.
//
// It also observes only COMPLETED adoptions: it takes saveMu, which AdoptSeed
// holds across assert → save → rollback, so a capture can never publish a
// seed as authority whose save then fails and is taken back (the fleet would
// keep a snapshot the rollback cannot retract). A capture may therefore wait
// behind a concurrent Save of this scanner. Lock order saveMu → mu, as
// AdoptSeed and Save. Never call it while holding saveMu.
func (s *ContentScanner) ListForPublish() ([]string, bool) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw := s.patterns().raw
	out := make([]string, len(raw))
	copy(out, raw)
	return out, s.emptyAuth.Load()
}

// dpiRegexTimeout limits how long a single DPI regex match may run.
// Prevents ReDoS from pathological patterns or crafted input.
const dpiRegexTimeout = 5 * time.Second

// Scan checks data against all compiled patterns.
// Returns the first matching raw pattern string and true, or ("", false).
// Each regex match is bounded by dpiRegexTimeout to prevent ReDoS hangs.
func (s *ContentScanner) Scan(data []byte) (string, bool) {
	ps := s.patterns()
	if len(ps.compiled) == 0 {
		return "", false
	}
	return ps.scan(data, dpiRegexTimeout)
}

// scan walks the whole pattern list inside ONE timeout-bounded worker goroutine
// instead of spawning one per pattern.
//
// Why: re.Match is not interruptible, so a hard per-match deadline needs a
// goroutine to abandon. Paying for that goroutine + channel + timer PER PATTERN
// made the fixed overhead scale with the pattern count — 60 allocs/4.6 KB for 10
// patterns, 120 allocs/9.1 KB for 20 — on the SSL-inspect response path, where it
// is charged to every inspected body. Most operator patterns carry a literal
// prefix and match in a few hundred nanoseconds, so for them the timeout harness
// cost more than the work it guarded (measured 26–35% of total Scan time on small
// bodies). Hoisting it makes the overhead CONSTANT in pattern count: 7 allocs /
// 480 B at 1, 10, 20 and 50 patterns, pinned by TestBenchGate_DPIScanAllocs*.
//
// The PER-PATTERN budget is preserved exactly — this is a cost change, not a
// policy change. The worker stamps a start time before each match; when the timer
// fires, the parent charges the elapsed time against the pattern that is actually
// running and, if that pattern still has budget left, extends the timer by the
// remainder rather than declaring a timeout. So a scan of P patterns still
// tolerates up to P*dpiRegexTimeout in total, exactly as it did when each pattern
// carried its own timer. (A whole-scan budget would have been simpler and equally
// fast, but it would fail closed — block legitimate traffic — on a large body with
// many patterns that are each individually well inside the budget.)
//
// On timeout the verdict is unchanged: fail closed (S17 / Zero Trust), reporting
// the pattern that overran. The abandoned worker cannot be killed, but it checks
// the abandoned flag between patterns so it stops burning CPU on the REMAINING
// patterns — strictly less waste than the per-pattern version, which left the
// overrunning match running and then continued the loop on the calling goroutine.
func (ps *patternSet) scan(data []byte, budget time.Duration) (string, bool) {
	// CHAOS-110: book an in-flight slot before spawning the worker. The worker
	// releases it on the way out, so a worker this scan ABANDONS keeps holding
	// its slot — and therefore stays visible to the cap — until its
	// uninterruptible match actually returns. See inflight.go for why the gate
	// waits here rather than deciding immediately as internal/yara does.
	slot, admitted := acquireSlot(budget)
	if !admitted {
		blocks := saturationBlocks.Add(1)
		if logAllowed(&lastSaturatedLog) {
			obs.Warnf("DPI: scan refused: in-flight cap reached (%d/%d) after waiting %s; refused total %d",
				Inflight(), MaxInflight(), budget, blocks)
		}
		// S17: the content was never inspected, so it is not known clean. Same
		// verdict, for the same reason, as the timeout branch below.
		return SaturatedReason, true
	}

	// One allocation for all shared state: the fields are captured by the
	// worker closure, so as separate locals they would escape as separate
	// heap objects and give back part of the win at low pattern counts.
	st := &scanState{done: make(chan scanVerdict, 1), slot: slot}
	st.startedAt.Store(time.Now().UnixNano())
	go ps.match(data, st, budget)

	timer := time.NewTimer(budget)
	defer timer.Stop()
	for {
		select {
		case v := <-st.done:
			if v.timedOut {
				// The worker caught its own overrun (see match): a match that blew the
				// budget but finished before this goroutine got scheduled. Same verdict
				// as the timer branch below.
				obs.Warnf("DPI: regex timeout after %s on pattern %q", budget, obs.Sanitize(v.pattern))
			}
			return v.pattern, v.hit
		case <-timer.C:
			// The timer is armed against the whole scan, but the budget belongs to
			// the individual match. Charge only the time the CURRENT pattern has
			// been running; if it still has budget, re-arm for the remainder.
			if remaining, exhausted := budgetRemaining(budget, st.startedAt.Load(), time.Now().UnixNano()); !exhausted {
				timer.Reset(remaining)
				continue
			}
			st.abandoned.Store(true)
			abandonedWorkers.Add(1)
			pattern := ""
			if i := int(st.current.Load()); i >= 0 && i < len(ps.raw) {
				pattern = ps.raw[i]
			}
			obs.Warnf("DPI: regex timeout after %s on pattern %q", budget, obs.Sanitize(pattern))
			return pattern, true // S17: fail-closed — a timeout is a suspicious match
		}
	}
}

// budgetRemaining converts the whole-scan timer firing into a per-pattern
// verdict. startedAt is when the currently-running match began (Unix nanos) and
// now is the current time; the returned duration is how much of budget that match
// still has, and exhausted reports that it has overrun and must be failed closed.
//
// This is what keeps the single hoisted timer equivalent to one timer per
// pattern: the timer fires on total scan time, but the budget is only ever
// charged against one match at a time.
func budgetRemaining(budget time.Duration, startedAt, now int64) (remaining time.Duration, exhausted bool) {
	elapsed := time.Duration(now - startedAt)
	if elapsed >= budget {
		return 0, true
	}
	if elapsed < 0 {
		return budget, false // clock stepped backwards — re-arm for a full budget
	}
	return budget - elapsed, false
}

// match is the worker half of scan: walk every pattern, publishing progress so
// the parent can attribute the budget to the pattern actually running. It may
// outlive its scan (re.Match cannot be interrupted), which is why it reads only
// the immutable patternSet and its own scanState.
//
// The worker also enforces the budget on matches it has ALREADY finished, which
// the parent structurally cannot. The parent decides "did this overrun" by
// inspecting the currently-running match; if it is descheduled (GC pause, CPU
// contention) past the moment the overrunning match completes and the worker
// advances, startedAt now belongs to the NEXT pattern, budgetRemaining re-arms,
// and the overrun is forgotten — suspicious input would be admitted instead of
// failing closed. Timing each match here removes that window: whether a match
// stayed inside its budget is decided by the goroutine that ran it, and so does
// not depend on when the parent happens to be scheduled. The two halves are
// complementary — the parent catches a match still RUNNING past budget (the
// genuine-hang case, where the worker never gets to report anything), the worker
// catches one that FINISHED past budget.
func (ps *patternSet) match(data []byte, st *scanState, budget time.Duration) {
	// The slot is released HERE, by the worker, and not by the parent: an
	// abandoned worker still holds its goroutine and still keeps data
	// reachable, so it must keep occupying the cap until the match it is stuck
	// inside returns (CHAOS-110, inflight.go).
	defer st.slot.release()

	// CHAOS-110, and the same class CHAOS-25 closed for internal/yara: this
	// goroutine runs attacker-supplied bytes through a compiled regexp on the
	// response-scanning path, and an unrecovered panic here terminates an
	// in-line gateway. Root's safeDPIScan LOOKS like the guard for that and is
	// not — its recover() runs on the CALLING goroutine, which cannot see a
	// panic in this one.
	//
	// The guard wraps the WHOLE pattern walk, where internal/yara's wraps each
	// individual match. That is not a weaker choice, it is the granularity this
	// verdict has: yara charges a verdict per rule STRING, so killing its
	// worker would fail the remaining strings closed and turn one bad match
	// into a whole-scan block. A DPI scan produces ONE hit/no-hit over the
	// whole list, and a contained panic already forces that one verdict to
	// "block", so there is nothing left for a surviving loop to decide. Wrapping
	// once also keeps the cost O(1) in pattern count, which is the contract
	// TestBenchGate_DPIScanAllocsConstantInPatternCount exists to hold.
	//
	// A contained panic yields NO verdict about the content — the same
	// epistemic state a timeout leaves — so it fails closed (S17), and it
	// answers the parent IMMEDIATELY rather than making it wait out a budget
	// that will never be met.
	var v scanVerdict
	if obs.SafeCall(dpiMatchComponent, func() { v = ps.matchLoop(data, st, budget) }) {
		matchPanics.Add(1)
		st.done <- scanVerdict{pattern: PanicReason, hit: true}
		return
	}
	st.done <- v
}

// matchLoop is the pattern walk itself, split out so the panic guard above can
// wrap it in one closure per scan rather than one per pattern. It RETURNS the
// verdict instead of publishing it, so there is exactly one send on st.done.
func (ps *patternSet) matchLoop(data []byte, st *scanState, budget time.Duration) scanVerdict {
	// One clock read per pattern, not two: a match ends where the next one begins,
	// so the reading that closes pattern i also opens pattern i+1. The sliver of
	// loop overhead this folds into the next pattern's elapsed time is charged
	// AGAINST that pattern, i.e. conservatively (toward failing closed), never in
	// favour of admitting an overrun.
	started := time.Now()
	for i, re := range ps.compiled {
		if st.abandoned.Load() {
			// Parent already failed closed; don't scan the rest. The verdict is
			// discarded (st.done is buffered and nobody is reading it).
			return scanVerdict{}
		}
		st.current.Store(int64(i))
		st.startedAt.Store(started.UnixNano())
		if ps.matchOne(re, data) {
			return scanVerdict{pattern: ps.raw[i], hit: true}
		}
		finished := time.Now()
		if finished.Sub(started) >= budget {
			return scanVerdict{pattern: ps.raw[i], hit: true, timedOut: true}
		}
		started = finished
	}
	return scanVerdict{}
}

// scanState is the shared state between a scan and its worker goroutine.
type scanState struct {
	done chan scanVerdict
	// slot is the in-flight gate slot this scan booked; the worker returns it
	// (CHAOS-110). nil only when the gate is uninitialised.
	slot *slotGate
	// startedAt is wall-clock UnixNano, not a monotonic reading: it is written by
	// the worker and read by the parent, and Go's monotonic clock rides on
	// time.Time values rather than on a plain int64 that can be stored atomically.
	// A backwards clock step therefore only costs one extra budget extension —
	// budgetRemaining treats negative elapsed time as "re-arm for a full budget",
	// which errs toward NOT failing closed on legitimate traffic.
	startedAt atomic.Int64
	current   atomic.Int64 // index of the pattern currently being matched
	abandoned atomic.Bool  // set when the parent has given up (fail-closed)
}

// scanVerdict is the worker → parent result for patternSet.scan. timedOut marks
// a hit the worker produced because the match overran its budget rather than
// because the pattern actually matched; the verdict is identical (fail closed),
// it only changes the log line.
type scanVerdict struct {
	pattern  string
	hit      bool
	timedOut bool
}

// MatchRegexWithTimeout runs re.Match(data) with a deadline.
// Returns false if the match does not complete in time (ReDoS prevention);
// on timeout it fails closed (treats a timeout as a suspicious match).
func MatchRegexWithTimeout(re *regexp.Regexp, data []byte, timeout time.Duration) bool {
	matched, timedOut := runWithTimeout(func() bool { return re.Match(data) }, timeout)
	if timedOut {
		obs.Warnf("DPI: regex timeout after %s on pattern %q", timeout, obs.Sanitize(re.String()))
		return true // S17: fail-closed — treat timeout as suspicious match (Zero Trust)
	}
	return matched
}

// runWithTimeout runs fn in a goroutine and returns (fn's result, false), or
// (false, true) if fn does not finish within timeout. The result channel is
// buffered so the goroutine never leaks on timeout.
//
// Extracted from MatchRegexWithTimeout so the timeout branch can be tested
// DETERMINISTICALLY with a genuinely-blocking fn. The previous test raced Go's
// (fast, RE2, non-backtracking) re.Match goroutine against a near-zero timer:
// under -race both select cases could become ready at once, and Go picks a ready
// case at random — a ~50% flake (observed in CI).
func runWithTimeout(fn func() bool, timeout time.Duration) (result, timedOut bool) {
	ch := make(chan bool, 1)
	go func() { ch <- fn() }()
	select {
	case r := <-ch:
		return r, false
	case <-time.After(timeout):
		return false, true
	}
}
