package yara

// Pure-Go YARA rule engine.
//
// Implements a subset of the YARA rule language without requiring cgo or
// libyara, so the proxy binary compiles and runs on any Go-supported platform
// without additional system dependencies.
//
// Supported:
//   - String types: literal ("…"), case-insensitive ("…" nocase),
//     regex (/pattern/[flags]), hex pattern ({ DE AD BE EF })
//   - Conditions: any of them, all of them (alone or as an operand), $id
//     references, boolean and / or / not expressions, parentheses
//
// Not supported: YARA modules (pe/elf/etc.), filesize, entrypoint,
//   offset operators (@, !), count operators (#), nested rules,
//   include directives, hex wildcards (??), jump patterns.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/alerts"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
)

// ── Data types ────────────────────────────────────────────────────────────────

type yaraStringDef struct {
	id           string         // variable identifier, e.g. "$a"
	literal      []byte         // non-nil for literal / hex patterns
	literalLower []byte         // bytes.ToLower(literal), precomputed when noCase
	re           *regexp.Regexp // non-nil for regex patterns
	noCase       bool           // case-insensitive match for literal strings
}

type yaraCondKind int

const (
	yaraAnyOfThem yaraCondKind = iota
	yaraAllOfThem
	yaraBoolExpr
)

type yaraCompiledRule struct {
	name     string
	strings  []yaraStringDef
	condKind yaraCondKind
	condExpr string // lower-cased raw expression for yaraBoolExpr
}

// ── RuleSet ───────────────────────────────────────────────────────────────

// RuleSet holds compiled YARA rules loaded from a directory.
// All methods are safe for concurrent use.
type RuleSet struct {
	mu       sync.RWMutex
	rules    []yaraCompiledRule
	dir      string
	warnings []string // parse/load warnings from the most recent LoadDir call
}

// NewRuleSet returns an empty RuleSet.
func NewRuleSet() *RuleSet { return &RuleSet{} }

// LoadSource compiles rules from a literal source string and installs them,
// replacing the current rule set; it returns any parser warnings. It is the
// directory-free counterpart to LoadDir, used for programmatic/test rule
// loading (the package-main test suite builds rule sets this way).
func (y *RuleSet) LoadSource(src string) ([]string, error) {
	rules, warnings, err := parseYARASrcWithWarnings(src)
	if err != nil {
		return warnings, err
	}
	y.mu.Lock()
	y.rules = rules
	y.warnings = warnings
	y.mu.Unlock()
	return warnings, nil
}

// Inflight returns the current count of in-flight regex-match goroutines
// (observability; surfaced in the security-scan stats map).
func Inflight() int64 { return yaraInflight.Load() }

// LoadDir loads all *.yar and *.yara files from dir, replacing current rules
// atomically. Errors in individual rule files are logged and captured in
// y.warnings so admins can see which files failed to parse; the remaining
// rules are still loaded.
func (y *RuleSet) LoadDir(dir string) error {
	var files []string
	for _, pat := range []string{"*.yar", "*.yara"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		files = append(files, m...)
	}

	var loaded []yaraCompiledRule
	var warnings []string
	for _, f := range files {
		rules, err := loadYARAFile(f)
		if err != nil {
			msg := fmt.Sprintf("%s: %v", filepath.Base(f), err)
			obs.Printf("YARA: skipping %s", msg)
			warnings = append(warnings, msg)
			continue
		}
		loaded = append(loaded, rules...)
	}

	y.mu.Lock()
	y.dir = dir
	y.rules = loaded
	y.warnings = warnings
	y.mu.Unlock()

	// CHAOS-137: a reload does NOT write yaraInflight. It used to end with a
	// blind `yaraInflight.Store(0)`, commented "Reset in-flight counter so stale
	// timeouts from previous rules don't suppress matching after a reload (P8)".
	// That reset was unsound in both directions and it defended against a leak
	// that cannot happen.
	//
	// The gauge is not a high-water mark that needs clearing; it is the live
	// count of booked charges. Every charge is given back exactly once —
	// releaseCharge's CAS makes it whichever side gets there first, and an
	// abandoned worker's deferred releaseCharge guarantees the release even
	// though its match outlived the scan (regexrunner.go). Go's regexp is RE2
	// and always terminates, so "eventually" is bounded. The counter is
	// therefore self-balancing and returns to zero on its own.
	//
	// What the reset did instead:
	//
	//  1. It raced the releases it was pre-empting. A reload landing between a
	//     charge and its release left the gauge NEGATIVE by the number of
	//     outstanding charges, and it STAYED there until the next reload.
	//     yaraSaturationCheck decides with `inflight < limit` and this gauge is
	//     that cap's only backstop, so a gauge at -N admitted N concurrent
	//     abandoned matches beyond the operator's configured cap: a fail-closed
	//     control loosened by an unrelated administrative action. Not a rare
	//     race either — every admin WriteRule and DeleteRule ends in its own
	//     LoadDir (ui_security.go), so editing one rule was enough.
	//  2. At the instant of the reload it discarded the live abandoned workers
	//     still burning CPU on the OLD rules, which are precisely the
	//     population the cap exists to bound. The "stale" charges it set out to
	//     forgive were not stale; a charge exists only while a match is still
	//     running.
	//
	// The sibling engine is the control: internal/scanner keeps the same
	// counter for the same purpose and zeroes it only in resetInflightForTest.
	// Its cap is a channel semaphore with the counter beside it as a gauge, so
	// corrupting the gauge there could not widen the bound; here the counter is
	// gauge and bound at once, which is why the same statement is a test helper
	// on one engine and a security defect on the other.

	obs.Printf("YARA: %d rule(s) loaded from %d file(s) in %s (%d warnings)",
		len(loaded), len(files), dir, len(warnings))
	return nil
}

// Names returns the names of all currently loaded rules.
// Tier 2.1: exposes the rule set so admins can verify which rules are active.
func (y *RuleSet) Names() []string {
	y.mu.RLock()
	defer y.mu.RUnlock()
	out := make([]string, len(y.rules))
	for i := range y.rules {
		out[i] = y.rules[i].name
	}
	return out
}

// Files returns the basenames (without extension) of every *.yar / *.yara file
// in the configured rules directory. Tier 3.2: the GUI rule editor lists
// *files*, not the rule names inside them — otherwise ReadRule fails whenever
// a single file bundles multiple rules (the common case for starter kits). The
// returned list is sorted and de-duplicated across the two extensions.
func (y *RuleSet) Files() []string {
	y.mu.RLock()
	dir := y.dir
	y.mu.RUnlock()
	if dir == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, pat := range []string{"*.yar", "*.yara"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range m {
			base := filepath.Base(f)
			stem := strings.TrimSuffix(base, filepath.Ext(base))
			if stem != "" {
				seen[stem] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	// tiny insertion sort — directory listings are short
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// FileRules returns a map from file stem to the list of rule names defined in
// that file. Tier 3.2: lets the GUI show "sample_rules.yar → [EICAR_Test_File,
// WebShell_…]" without a second round trip. File stems with no parsable rules
// (parse failures, empty files) map to an empty slice.
func (y *RuleSet) FileRules() map[string][]string {
	y.mu.RLock()
	dir := y.dir
	y.mu.RUnlock()
	if dir == "" {
		return nil
	}
	out := map[string][]string{}
	for _, pat := range []string{"*.yar", "*.yara"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range m {
			base := filepath.Base(f)
			stem := strings.TrimSuffix(base, filepath.Ext(base))
			if stem == "" {
				continue
			}
			rules, err := loadYARAFile(f)
			if err != nil {
				if _, ok := out[stem]; !ok {
					out[stem] = []string{}
				}
				continue
			}
			names := make([]string, len(rules))
			for i := range rules {
				names[i] = rules[i].name
			}
			out[stem] = names
		}
	}
	return out
}

// Warnings returns a copy of any parse/load warnings from the most recent
// LoadDir call. Empty when all rule files loaded cleanly.
// Tier 2.1: lets admins surface silently-skipped rules in the UI.
func (y *RuleSet) Warnings() []string {
	y.mu.RLock()
	defer y.mu.RUnlock()
	if len(y.warnings) == 0 {
		return nil
	}
	out := make([]string, len(y.warnings))
	copy(out, y.warnings)
	return out
}

// Dir returns the directory the rule set was loaded from.
func (y *RuleSet) Dir() string {
	y.mu.RLock()
	defer y.mu.RUnlock()
	return y.dir
}

// Enabled reports whether any rules are currently loaded.
func (y *RuleSet) Enabled() bool {
	y.mu.RLock()
	defer y.mu.RUnlock()
	return len(y.rules) > 0
}

// Count returns the number of loaded rules.
func (y *RuleSet) Count() int {
	y.mu.RLock()
	defer y.mu.RUnlock()
	return len(y.rules)
}

// yaraFileNameRe constrains admin-supplied rule file names. Tier 3.2.
// Rejects path traversal, slashes, dots, and anything other than
// [A-Za-z0-9_-]. The ".yar" suffix is always appended by the caller.
var yaraFileNameRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_-]{0,63}$`)

// sanitizeYARAName validates a rule filename (without extension) supplied
// over the admin API and returns an error for any invalid / unsafe input.
// Tier 3.2: defense against path traversal during WriteRule / DeleteRule.
func sanitizeYARAName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("rule name is empty")
	}
	if strings.HasSuffix(name, ".yar") {
		name = strings.TrimSuffix(name, ".yar")
	} else if strings.HasSuffix(name, ".yara") {
		name = strings.TrimSuffix(name, ".yara")
	}
	if !yaraFileNameRe.MatchString(name) {
		return "", fmt.Errorf("rule name must match [A-Za-z0-9_-]{1,64}")
	}
	return name, nil
}

// resolveRulePath builds a cleaned, absolute path for the given rule name and
// verifies the result is still inside the configured rules directory. It is
// the single choke-point for every file operation on YARA rule files so the
// taint analyser (gosec G703) and any future auditor can see a defence-in-
// depth path traversal guard, even though sanitizeYARAName already rejects
// anything outside [A-Za-z0-9_-]{1,64}. Tier 3.2.
//
// New files are always created with the .yar extension. If an existing
// .yara file matches the name, that path is returned instead so Read/Delete
// find the existing file.
func (y *RuleSet) resolveRulePath(name string) (path, dir string, err error) {
	clean, err := sanitizeYARAName(name)
	if err != nil {
		return "", "", err
	}
	y.mu.RLock()
	rawDir := y.dir
	y.mu.RUnlock()
	if rawDir == "" {
		return "", "", fmt.Errorf("no YARA rules directory configured")
	}
	dir = filepath.Clean(rawDir)
	path = filepath.Clean(filepath.Join(dir, clean+".yar"))
	// Reject any path that does not live directly inside dir. This cannot
	// happen given sanitizeYARAName, but the explicit check makes the
	// sanitisation legible to static analysers and is cheap to run.
	if filepath.Dir(path) != dir {
		return "", "", fmt.Errorf("resolved path escapes rules directory")
	}
	// If the .yar variant does not exist but a .yara variant does, prefer
	// the existing file so Read/Delete operate on the real file on disk.
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
		altPath := filepath.Clean(filepath.Join(dir, clean+".yara"))
		if filepath.Dir(altPath) != dir {
			return "", "", fmt.Errorf("resolved alt path escapes rules directory")
		}
		if _, altErr := os.Stat(altPath); altErr == nil {
			path = altPath
		}
	}
	return path, dir, nil
}

// ReadRule returns the raw source of the named rule file. Tier 3.2.
func (y *RuleSet) ReadRule(name string) (string, error) {
	path, _, err := y.resolveRulePath(name)
	if err != nil {
		return "", err
	}
	// #nosec G304,G703 -- name is regex-validated by sanitizeYARAName and
	// the resolved path is verified to live inside the admin-configured
	// rules directory by resolveRulePath.
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// WriteRule validates and persists a YARA rule file, then reloads the rule
// set atomically. Tier 3.2. Uses tmp+rename for crash-safety. Returns the
// parser warnings (if any) so the admin can see what was skipped inside the
// rule file even on success.
func (y *RuleSet) WriteRule(name, src string) ([]string, error) {
	names, warnings, err := ValidateSource(src)
	if err != nil {
		return warnings, err
	}
	if len(names) == 0 {
		return warnings, fmt.Errorf("rule source parsed without errors but defines no rules")
	}
	path, dir, err := y.resolveRulePath(name)
	if err != nil {
		return warnings, err
	}
	// Ensure the directory exists (first-time write in /data/yara).
	// #nosec G703 -- dir is the cleaned, admin-configured rules directory
	// returned by resolveRulePath; no user-controlled component.
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return warnings, fmt.Errorf("create rules dir: %w", err)
	}
	// #nosec G304,G703 -- path is validated by resolveRulePath; no
	// user-controlled component.
	if err := fileutil.AtomicWrite(path, []byte(src), 0o600); err != nil {
		return warnings, err
	}

	// Reload the whole directory so the new rule takes effect immediately.
	if err := y.LoadDir(dir); err != nil {
		return warnings, fmt.Errorf("reload: %w", err)
	}
	return warnings, nil
}

// DeleteRule removes the named rule file from disk and reloads. Tier 3.2.
func (y *RuleSet) DeleteRule(name string) error {
	path, dir, err := y.resolveRulePath(name)
	if err != nil {
		return err
	}
	// #nosec G304,G703 -- path validated by resolveRulePath.
	if err := os.Remove(path); err != nil {
		return err
	}
	return y.LoadDir(dir)
}

// SetDir updates the rules directory without loading. Used on first-time
// startup when /data/yara/ does not yet exist and the admin wants to create
// rules via the API. Tier 3.2.
func (y *RuleSet) SetDir(dir string) {
	y.mu.Lock()
	y.dir = dir
	y.mu.Unlock()
}

// scanCtx carries the per-scan body plus a lazily-computed ASCII/Unicode
// lowercased copy of it, so a nocase-heavy ruleset lowercases the body at most
// ONCE per Match instead of once per nocase string (perf). It is built once in
// Match and threaded by POINTER — passing it by value would drop the lowerSet
// memoization at every call boundary and re-lower the body per string.
type scanCtx struct {
	data     []byte
	lower    []byte
	lowerSet bool
	// admitted records that some regex string could not be matched and its
	// posture let the body through, so an empty match list from this scan is
	// not a completed inspection (MatchDegraded).
	admitted bool
	// runner is this scan's regex worker, created on the first regex string and
	// reused by every later one so the ReDoS timeout harness is paid once per
	// scan rather than once per string. nil until then; see regexrunner.go.
	runner *regexRunner
}

// lowerData returns bytes.ToLower(data), computing it at most once. bytes.ToLower
// is Unicode-aware; it is used deliberately to stay byte-for-byte identical to
// the pre-refactor nocase match — do NOT swap it for an ASCII-only fold.
func (c *scanCtx) lowerData() []byte {
	if !c.lowerSet {
		c.lower = bytes.ToLower(c.data)
		c.lowerSet = true
	}
	return c.lower
}

// Match returns the names of every rule that matches data.
func (y *RuleSet) Match(data []byte) []string {
	matched, _ := y.MatchDegraded(data)
	return matched
}

// MatchDegraded is Match plus whether the scan was degraded: true when at
// least one regex string could not be matched (in-flight cap, timeout,
// contained panic) and its fail_open_with_alert posture let the body through.
// The matches are exactly Match's. With no match and degraded true the body is
// admitted without a completed inspection; a caller reporting what the scan
// did must not call that clean. It can be true when the undetermined string
// could not have changed the result; that errs towards "not fully inspected".
func (y *RuleSet) MatchDegraded(data []byte) (matched []string, degraded bool) {
	y.mu.RLock()
	rules := y.rules
	y.mu.RUnlock()

	ctx := &scanCtx{data: data}
	defer ctx.closeRegexRunner()
	for i := range rules {
		if evalYARARule(&rules[i], ctx) {
			matched = append(matched, rules[i].name)
		}
	}
	return matched, ctx.admitted
}

// ── Rule evaluation ───────────────────────────────────────────────────────────

// evalYARARule reports whether r fires on ctx.data.
//
// A regex string whose match could not be completed (in-flight cap, timeout,
// contained panic) is UNDETERMINED, and its posture decides which value it
// takes: fail_closed assumes the value that makes the rule fire, and
// fail_open_with_alert the value that lets the body through. The posture is a
// verdict about the RULE. It used to be applied per string before the
// condition was evaluated, which inverts under negation: for
// `$a and not $re`, a timed-out $re forced to "hit" made the rule NOT fire, so
// fail_closed admitted the body.
//
// "any of them" and "all of them" cannot contain `not`, so resolving each
// string by its own posture is already exact there and is kept. Boolean
// conditions are resolved exactly by resolveUndetermined.
func evalYARARule(r *yaraCompiledRule, ctx *scanCtx) bool {
	switch r.condKind {
	case yaraAnyOfThem:
		// True iff ANY string matches — short-circuit, no per-rule map alloc.
		for i := range r.strings {
			if v, closed := matchYARAString(&r.strings[i], ctx); resolveTri(v, closed) {
				return true
			}
		}
		return false
	case yaraAllOfThem:
		// True iff EVERY string matches (and there is at least one).
		if len(r.strings) == 0 {
			return false
		}
		for i := range r.strings {
			if v, closed := matchYARAString(&r.strings[i], ctx); !resolveTri(v, closed) {
				return false
			}
		}
		return true
	default: // yaraBoolExpr — needs id→value lookup, so build the hit map here only
		hit := make(map[string]tri, len(r.strings))
		var unk []undeterminedString
		for i := range r.strings {
			v, closed := matchYARAString(&r.strings[i], ctx)
			hit[r.strings[i].id] = v
			if v == triUnknown {
				unk = append(unk, undeterminedString{id: r.strings[i].id, closed: closed})
			}
		}
		if len(unk) == 0 {
			return evalTriCondition(r.condExpr, hit) == triTrue
		}
		return resolveUndetermined(r.condExpr, hit, unk)
	}
}

// undeterminedString is a regex string whose match could not be completed,
// with whether its cause's posture is fail_closed.
type undeterminedString struct {
	id     string
	closed bool
}

// maxExactUndetermined bounds resolveUndetermined's exact search, which costs
// up to 2^k condition evaluations. It only runs while the engine is degraded,
// so the bound keeps a rule with many regex strings from adding real CPU to an
// engine that is already saturated.
const maxExactUndetermined = 8

// resolveUndetermined decides a boolean condition with undetermined strings.
// The rule fires iff, for EVERY value of its fail-open strings, SOME value of
// its fail-closed strings makes the condition true: each posture assumes its
// own side's worst case. For a condition without `not` this is exactly the
// per-string substitution the engine always used; with `not` it no longer
// inverts. A tautology still fires under fail-open, and a contradiction still
// does not under fail-closed.
//
// Past maxExactUndetermined strings it falls back to three-valued (Kleene)
// evaluation, which is sound but not exact: a definite result decides, and an
// unknown one fires when any undetermined string is under fail_closed (the
// conservative choice).
func resolveUndetermined(expr string, hit map[string]tri, unk []undeterminedString) bool {
	if len(unk) > maxExactUndetermined {
		closedAny := false
		for _, u := range unk {
			closedAny = closedAny || u.closed
		}
		return resolveTri(evalTriCondition(expr, hit), closedAny)
	}
	var open, closed []string
	for _, u := range unk {
		if u.closed {
			closed = append(closed, u.id)
		} else {
			open = append(open, u.id)
		}
	}
	trial := maps.Clone(hit)
	for om := 0; om < 1<<len(open); om++ {
		assignTri(trial, open, om)
		if !someAssignmentFires(expr, trial, closed) {
			return false
		}
	}
	return true
}

// someAssignmentFires reports whether some value of the ids makes expr true.
func someAssignmentFires(expr string, trial map[string]tri, ids []string) bool {
	for m := 0; m < 1<<len(ids); m++ {
		assignTri(trial, ids, m)
		if evalTriCondition(expr, trial) == triTrue {
			return true
		}
	}
	return false
}

// assignTri sets ids[i] to true when bit i of mask is set, false otherwise.
func assignTri(trial map[string]tri, ids []string, mask int) {
	for i, id := range ids {
		trial[id] = boolTri(mask&(1<<i) != 0)
	}
}

// FailClosed / FailOpenWithAlert are the two posture strings for the
// on_timeout and on_saturation policies.
const (
	FailClosed        = "fail_closed"
	FailOpenWithAlert = "fail_open_with_alert"
)

// Runtime-configurable YARA engine parameters. Defaults match the original
// hardcoded constants; all access goes through the typed getters below.
// Set via Admin GUI under Security Scanning → YARA Engine Settings.
var (
	yaraEngineEnabledVar atomic.Bool  // admin on/off toggle; default true
	yaraMaxInflightVar   atomic.Int64 // default 50
	yaraTimeoutSecsVar   atomic.Int64 // default 5 seconds
	yaraOnTimeoutVar     atomic.Value // "fail_closed" | "fail_open_with_alert"
	yaraOnSaturationVar  atomic.Value // "fail_closed" | "fail_open_with_alert"
	yaraAlertDegradedVar atomic.Bool  // default true
)

func init() {
	yaraEngineEnabledVar.Store(true)
	yaraMaxInflightVar.Store(int64(50))
	yaraTimeoutSecsVar.Store(int64(5))
	yaraOnTimeoutVar.Store(FailClosed)
	yaraOnSaturationVar.Store(FailClosed)
	yaraAlertDegradedVar.Store(true)
}

// Getters — called from the scan hot-path; must not block.

// GetEnabled reports whether the YARA engine is enabled.
func GetEnabled() bool { return yaraEngineEnabledVar.Load() }

// GetMaxInflight returns the in-flight regex-goroutine cap.
func GetMaxInflight() int64 { return yaraMaxInflightVar.Load() }

// GetTimeoutSecs returns the per-regex match timeout in seconds.
func GetTimeoutSecs() int64 { return yaraTimeoutSecsVar.Load() }

// GetAlertDegraded reports whether degraded-mode alerts are enabled.
func GetAlertDegraded() bool { return yaraAlertDegradedVar.Load() }

// GetOnTimeout returns the on-timeout posture (FailClosed | FailOpenWithAlert).
func GetOnTimeout() string {
	if v, ok := yaraOnTimeoutVar.Load().(string); ok && v != "" {
		return v
	}
	return FailClosed
}

// GetOnSaturation returns the on-saturation posture (FailClosed | FailOpenWithAlert).
func GetOnSaturation() string {
	if v, ok := yaraOnSaturationVar.Load().(string); ok && v != "" {
		return v
	}
	return FailClosed
}

// Setters — called from the Admin API handler and LoadAdminSettings.

// SetEnabled toggles the YARA engine on/off.
func SetEnabled(v bool) { yaraEngineEnabledVar.Store(v) }

// SetMaxInflight sets the in-flight regex-goroutine cap.
func SetMaxInflight(n int64) { yaraMaxInflightVar.Store(n) }

// SetTimeoutSecs sets the per-regex match timeout in seconds.
func SetTimeoutSecs(n int64) { yaraTimeoutSecsVar.Store(n) }

// SetOnTimeout sets the on-timeout posture (FailClosed | FailOpenWithAlert).
func SetOnTimeout(v string) { yaraOnTimeoutVar.Store(v) }

// SetOnSaturation sets the on-saturation posture (FailClosed | FailOpenWithAlert).
func SetOnSaturation(v string) { yaraOnSaturationVar.Store(v) }

// SetAlertDegraded toggles degraded-mode alerting.
func SetAlertDegraded(v bool) { yaraAlertDegradedVar.Store(v) }

// yaraStringIDExists reports whether defs already contains a string with id.
// Used to skip duplicate ids at parse time so evaluation is deterministic.
func yaraStringIDExists(defs []yaraStringDef, id string) bool {
	for i := range defs {
		if defs[i].id == id {
			return true
		}
	}
	return false
}

// matchYARAString reports one string's value in its rule's condition. Only a
// regex string can be undetermined; closed is meaningful only for triUnknown.
func matchYARAString(s *yaraStringDef, ctx *scanCtx) (v tri, closed bool) {
	if s.re != nil {
		timeout := time.Duration(GetTimeoutSecs()) * time.Second
		v, closed = ctx.matchRegexVerdict(s.re, ctx.data, timeout)
		if v == triUnknown && !closed {
			ctx.admitted = true
		}
		return v, closed
	}
	if s.noCase {
		// Body lowercased at most once per scan (ctx.lowerData); literalLower
		// precomputed at parse time. Equivalent to the former
		// bytes.Contains(bytes.ToLower(data), bytes.ToLower(literal)).
		return boolTri(bytes.Contains(ctx.lowerData(), s.literalLower)), false
	}
	return boolTri(bytes.Contains(ctx.data, s.literal)), false
}

// yaraInflight tracks abandoned regex goroutines to prevent unbounded accumulation.
var yaraInflight atomic.Int64

// yaraMatchComponent labels contained per-match panics in the crash plane;
// yaraMatchPanics is the local counter (MatchPanics()).
const yaraMatchComponent = "yara-match"

var yaraMatchPanics atomic.Int64

// yaraMatchFn is the regex-match call itself, indirected so the CHAOS-25
// fault-injection test can make a match panic — a real *regexp.Regexp cannot be
// coerced into panicking, so without this seam the guard below would be
// unpinnable. Production never replaces it.
var yaraMatchFn = func(re *regexp.Regexp, data []byte) bool { return re.Match(data) }

// MatchPanics reports how many regex-match rounds were contained by the
// CHAOS-25 guard. Non-zero means some scan verdicts were decided by the
// on-timeout posture rather than by the rule itself, so it is a correctness
// signal, not only a liveness one.
func MatchPanics() int64 { return yaraMatchPanics.Load() }

// The BOUNDED reason classes a yara_degraded alert may carry in its Detail. The alert store dedups on "event:detail" within a 30 s window
// (internal/alerts, Q17/CHAOS-27), so a Detail that embeds the live in-flight
// COUNT is a distinct key on essentially every call — not occasionally, but BY
// CONSTRUCTION, since the number the message reports is the one that changes.
// Dedup could therefore not suppress this producer at all, and because
// matchRegex evaluates saturation once per STRING DEFINITION per scanned body,
// one saturated scan fanned one dispatch out per regex. Each distinct key also
// lands in the 500-entry retry queue when the delivery semaphore is full —
// where a scanner's own degradation evicts real threat_detected alerts
// (register rows WK-12/RS-5; the same defect internal/secscan's remoteScanFail
// documents and fixed for the sidecar leg).
//
// The magnitude belongs to the counter and the cause to the rate-limited log;
// the alert carries only the class.
const (
	yaraReasonSaturated   = "saturated"
	yaraReasonApproaching = "approaching_saturation"
	// yaraReasonTimeout is the CONTENT-driven class, and the only one of the
	// three an attacker can aim: saturation reports capacity and a contained
	// panic reports a bug, but a timeout reports a body that outran a rule.
	// CHAOS-136 added it; before that the timeout path fired nothing at all,
	// which made the posture spelled fail_open_with_alert allow unscanned
	// content through in silence.
	yaraReasonTimeout = "timeout"
	// yaraReasonMatchPanic fires only when the posture ADMITS the unmatched
	// content (fail_open_with_alert): the alert that posture promises. Under
	// fail_closed the panic counter records it.
	yaraReasonMatchPanic = "match_panic"
)

// yaraDegradedLogInterval bounds each degraded log line. matchRegex runs per
// string definition per scanned body, so an unbounded line here is a
// request-path amplifier in its own right: internal/logsink BLOCKS a producer
// on a full queue, so logging every skipped match adds latency to every
// proxied response precisely while the engine is already saturated (the
// CHAOS-54 shape, one subsystem over).
const yaraDegradedLogInterval = 30 * time.Second

var (
	// yaraSaturationSkips counts matches skipped at the in-flight cap. It
	// carries the magnitude the rate-limited log no longer repeats, and is
	// surfaced on the scan-status surface beside yara_match_panics.
	yaraSaturationSkips atomic.Int64
	// yaraTimeouts counts matches that did not finish inside the per-string
	// budget. CHAOS-136: this was the one degradation cause with no cumulative
	// record at all. The only timeout signal was yaraInflight, a GAUGE handed
	// back the moment the runaway match returns, so an operator reading the
	// scan-status surface after the episode saw a healthy zero — while the DPI
	// engine scanning the same response bodies counted its own timeouts all
	// along (internal/scanner abandonedWorkers, published as
	// dpi_abandoned_workers).
	yaraTimeouts atomic.Int64
	// Saturation, approaching-saturation and timeout keep SEPARATE rate gates:
	// they are different states pointing at different operator actions, and a
	// shared gate would let the milder one swallow the more urgent
	// (storage_health.go's "two failures must not share a rate gate" rule).
	lastYARASaturatedLog   atomic.Int64
	lastYARAApproachingLog atomic.Int64
	lastYARATimeoutLog     atomic.Int64
	// lastYARATimeoutAlert gates the timeout DISPATCH, SEPARATELY from the log
	// line above it, because the two arm on different events and sharing one
	// gate between them loses alerts. See fireYARADegradedRateLimited.
	lastYARATimeoutAlert atomic.Int64
	// lastYARAMatchPanicAlert gates the contained-panic dispatch.
	lastYARAMatchPanicAlert atomic.Int64
)

// SaturationSkips reports how many regex matches were skipped because the
// in-flight cap was reached.
func SaturationSkips() int64 { return yaraSaturationSkips.Load() }

// Timeouts reports how many regex matches did not finish inside the per-string
// budget. Like MatchPanics it is a CORRECTNESS signal, not only a liveness one:
// every one of them is a verdict the on_timeout posture decided instead of the
// rule — a block of content that was never shown to be bad under the default
// fail_closed, or a pass of content that was never shown to be good under
// fail_open_with_alert. It is cumulative for the life of the process and is
// deliberately NOT reset by a rule reload, which resets only the yaraInflight
// gauge (LoadDir): the reload changes what will be matched next, not the fact
// that earlier verdicts came from the posture.
func Timeouts() int64 { return yaraTimeouts.Load() }

// yaraDegradedLogAllowed reports whether this degraded line may be emitted,
// at most one per yaraDegradedLogInterval per gate.
func yaraDegradedLogAllowed(last *atomic.Int64) bool {
	now := time.Now().UnixNano()
	prev := last.Load()
	// CHAOS-84: MAGNITUDE, not sign — see internal/secscan degradedLogAllowed,
	// the sibling gate for the other scanner producer. A backward clock step
	// would otherwise suppress the degraded line for the whole step.
	if prev != 0 && time.Duration(now-prev).Abs() < yaraDegradedLogInterval {
		return false
	}
	return last.CompareAndSwap(prev, now)
}

// fireYARADegraded dispatches one bounded-class yara_degraded alert.
//
// The HasSubscriber gate is the contract package main's fireDNSFailureAlert
// documents and internal/secscan's remoteScanFail already applies to the other
// scanner producer whose rate is set by a fault rather than by the operator:
// in the default posture (no webhooks configured) it removes a goroutine, a
// payload build, an RFC3339 format and a round trip through the process-wide
// dedup mutex from every regex match of a node that is already degraded. The
// seam reports true when no probe is installed, so a missing wire-up can never
// silence a real alert.
func fireYARADegraded(reason string) {
	if !GetAlertDegraded() || !alerts.HasSubscriber("yara_degraded") {
		return
	}
	go alerts.Fire("yara_degraded", alerts.Payload{
		Source: "yara",
		Detail: reason,
	})
}

// fireYARADegradedRateLimited dispatches at most one yara_degraded alert per
// gate interval for a producer whose trigger repeats on the request path.
//
// It differs from fireYARADegraded in WHERE the gate sits, and that placement is
// the whole point. The subscription checks run FIRST, and the gate is consulted
// only once a dispatch would really be made, so the gate is armed EXACTLY when
// an alert is sent.
//
// Gating the caller's log line instead — one `if` around both the Warnf and the
// fire — looks equivalent and is not, because the log attempt and the dispatch
// are different events:
//
//   - yaraDegradedLogAllowed arms on the ATTEMPT (its CAS runs before the
//     dispatch is even considered), while the alert store records its
//     event+Detail dedup key only on an ADMITTED dispatch (internal/alerts).
//   - fireYARADegraded returns early when alert_degraded is off or no webhook is
//     subscribed. In exactly that state a shared gate is armed by a line that
//     dispatched NOTHING.
//
// So an operator who sees the counter climbing and subscribes a webhook mid
// episode would wait out the rest of a window that was armed while nobody was
// listening — up to a full interval of unscanned content under
// fail_open_with_alert, or blocked traffic under fail_closed, with no alert.
// With the gate here, that window was never armed, and the next timeout
// dispatches at once. (Reported by an independent review of the CHAOS-136
// change, which also disproved the simpler "just let the alert store's dedup
// collapse them": its key map is capped at maxDedupEntries and evicts, so dedup
// alone can re-admit a key mid-episode, and an ungated dispatch would still pay
// a goroutine and a dedup-mutex round trip per regex string per scanned body —
// the per-string storm this producer exists to avoid.)
func fireYARADegradedRateLimited(reason string, gate *atomic.Int64) {
	if !GetAlertDegraded() || !alerts.HasSubscriber("yara_degraded") {
		return
	}
	if !yaraDegradedLogAllowed(gate) {
		return
	}
	go alerts.Fire("yara_degraded", alerts.Payload{
		Source: "yara",
		Detail: reason,
	})
}

// yaraInflightUnderflows counts capacity decisions that had to correct a
// negative gauge. It should stay at zero forever: the counter is self-balancing
// (see charge/releaseCharge) and CHAOS-137 removed the one statement that could
// drive it below zero. A non-zero value means some code is writing yaraInflight
// without owning a charge, and it is a SECURITY signal rather than a curiosity,
// because a negative gauge is headroom past the operator's cap.
var yaraInflightUnderflows atomic.Int64

// InflightUnderflows reports how many capacity decisions were made against a
// negative in-flight gauge (clamped to zero at the decision). Surfaced on the
// scan-status surface beside yara_match_panics.
func InflightUnderflows() int64 { return yaraInflightUnderflows.Load() }

// inflightForDecision reads the gauge for a CAPACITY decision. It never returns
// a negative value, and it counts any underflow it had to correct.
//
// This is defence in depth for the cap, not a substitute for the accounting
// being right: the clamp can only ever TIGHTEN (a negative gauge is extra
// headroom), it costs one comparison on a path that already does an atomic
// load, and it means no future writer of this counter can silently widen a
// fail-closed security control the way CHAOS-137's reload reset did. The
// correction is counted rather than swallowed, so the bug it conceals is
// reportable instead of invisible — the failure class the guard exists to
// remove, not to relocate.
//
// Inflight() deliberately still reports the RAW value: the operator surface
// must not launder a counter that has gone wrong, and the underflow count is
// what explains it.
func inflightForDecision() int64 {
	n := yaraInflight.Load()
	if n < 0 {
		yaraInflightUnderflows.Add(1)
		return 0
	}
	return n
}

// yaraSaturationCheck returns (saturated, result). When saturated is true, the
// caller must return result immediately without attempting the regex match.
// Posture is controlled by yaraOnSaturationVar: fail_closed returns true (block),
// fail_open_with_alert returns false (allow) and fires a degraded alert.
func yaraSaturationCheck(inflight int64) (saturated, result bool) {
	limit := GetMaxInflight()
	if inflight < limit {
		return false, false
	}
	skips := yaraSaturationSkips.Add(1)
	if yaraDegradedLogAllowed(&lastYARASaturatedLog) {
		obs.Warnf("YARA: regex skipped: too many in-flight goroutines (%d/%d); skipped total %d", inflight, limit, skips)
	}
	fireYARADegraded(yaraReasonSaturated)
	return true, GetOnSaturation() != FailOpenWithAlert
}

// yaraDegradedCheck fires a degraded alert when inflight is approaching the cap.
// Tier 1.3: visibility into approaching saturation before matches start dropping.
func yaraDegradedCheck(inflight int64) {
	if !GetAlertDegraded() {
		return
	}
	limit := GetMaxInflight()
	if inflight >= (limit*80)/100 {
		if yaraDegradedLogAllowed(&lastYARAApproachingLog) {
			obs.Warnf("YARA: approaching saturation: %d of %d in-flight regex goroutines", inflight, limit)
		}
		fireYARADegraded(yaraReasonApproaching)
	}
}

// yaraTimeoutResult counts the timeout, reports it under a rate gate, and
// returns the posture-controlled decision. Posture is controlled by
// yaraOnTimeoutVar: fail_closed returns true (block), fail_open_with_alert
// returns false (allow).
//
// CHAOS-136. This path used to do exactly one thing: emit an ungated log line.
// It had no counter, so the magnitude survived nowhere; it fired no alert, so
// the posture whose NAME is fail_open_with_alert let unscanned content through
// in silence; and the line was unbounded on a sink documented to BLOCK its
// producer (internal/logsink: "A full queue therefore BLOCKS the caller"),
// which is the one amplifier the two sibling producers in this file each hold a
// 30 s gate against.
//
// The amplification is not hypothetical and it is not one line per body. A
// timeout does NOT abort the scan — the wedged worker is dropped, the next
// regex string starts a fresh one — so the line repeats per STRING DEFINITION
// per scanned body whenever the posture's verdict is the one that cannot
// short-circuit the rule's condition. Measured on the production RuleSet.Match
// path with every match overrunning its budget (10 regex strings, one body):
//
//	posture               condition      timeout log lines    alerts
//	fail_closed           any of them            1               0
//	fail_open_with_alert  any of them           10               0
//	fail_closed           all of them           10               0
//	fail_open_with_alert  all of them            1               0
//
// and linear in the string count on the amplifying diagonal — 20 strings gave
// 20 lines, 50 gave 50. So for ANY rule set one of the two postures is the
// amplifying one, and for the `any of them` shape that dominates the shipped
// yara/sample_rules.yar it is fail_open_with_alert: the posture an operator
// picks for AVAILABILITY is the one that puts a blocking log line on the
// request path for every regex string in the rule set, and the one whose name
// promises an alert it never sent.
//
// The line and the dispatch are each rate limited, on SEPARATE gates. The
// dispatch's gate lives inside fireYARADegradedRateLimited, which arms it only
// when an alert is actually sent; read that function's comment for why sharing
// the line's gate loses alerts outright. The divergence from the saturation
// producer beside it is that this one rate limits the dispatch at all: that
// producer calls fireYARADegraded per match, paying a goroutine, a payload build
// and a round trip through the process-wide dedup mutex each time, and
// reproducing it here would have put a per-string goroutine storm on the very
// path whose per-string amplification is the defect. (The alert store's own
// event+Detail dedup does collapse the saturation producer's deliveries, so the
// cost there is the dispatch attempt rather than queue pressure — the retry
// queue and its eviction of real threat_detected alerts, register rows
// WK-12/RS-5, is what an UNBOUNDED Detail would reach, which is why the class
// below stays bounded.) The magnitude lives in the counter, which is lossless.
func yaraTimeoutResult(timeout time.Duration, pattern string) bool {
	total := yaraTimeouts.Add(1)
	if yaraDegradedLogAllowed(&lastYARATimeoutLog) {
		obs.Warnf("YARA: regex timeout after %s on pattern %q (inflight: %d); timeouts total %d",
			timeout, obs.Sanitize(pattern), yaraInflight.Load(), total)
	}
	fireYARADegradedRateLimited(yaraReasonTimeout, &lastYARATimeoutAlert)
	return GetOnTimeout() != FailOpenWithAlert
}

// yaraMatchPanicResult resolves a contained match panic through the on_timeout
// posture (a panic leaves the same "no verdict" state a timeout does) and
// alerts when that posture admits the match. Rate limited like the timeout
// alert, on its own gate: a pattern that panics does so for every body.
func yaraMatchPanicResult() bool {
	closed := GetOnTimeout() != FailOpenWithAlert
	if !closed {
		fireYARADegradedRateLimited(yaraReasonMatchPanic, &lastYARAMatchPanicAlert)
	}
	return closed
}

// matchRegexWithTimeout runs re.Match(data) under a deadline. Returns true
// (fail-closed / suspicious) when the match does not complete within timeout
// or when the inflight cap is reached, unless the admin has explicitly chosen
// fail_open_with_alert for that posture.
// Abandoned goroutines are tracked via yaraInflight to prevent unbounded leaks.
//
// This is the standalone single-match form, for callers with no scan to
// amortize a worker across; it sets up a scanCtx worker and tears it down again
// (regexrunner.go). The scan path instead threads one scanCtx through every
// string, so the worker is shared. Both go through the SAME scanCtx.matchRegex,
// which is the single implementation of the timeout, saturation and posture
// policy — there is deliberately no second copy to drift out of sync.
func matchRegexWithTimeout(re *regexp.Regexp, data []byte, timeout time.Duration) bool {
	ctx := &scanCtx{}
	defer ctx.closeRegexRunner()
	return ctx.matchRegex(re, data, timeout)
}

// ── Boolean condition evaluator ───────────────────────────────────────────────
//
// Grammar:
//
//	expr   = term  ('or'  term)*
//	term   = factor ('and' factor)*
//	factor = 'not' factor | '(' expr ')' | '$id' | 'true' | 'false'

// tri is a string's or a condition's value in three-valued (Kleene) logic.
// The zero value is triFalse, so an id absent from the hit map is a miss.
type tri uint8

const (
	triFalse tri = iota
	triTrue
	triUnknown // the match could not be completed; see matchRegexVerdict
)

func boolTri(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

// resolveTri turns a three-valued result into fire / do not fire: an unknown
// result fires only under a fail_closed posture.
func resolveTri(v tri, closed bool) bool {
	return v == triTrue || (v == triUnknown && closed)
}

func triNot(v tri) tri {
	switch v {
	case triTrue:
		return triFalse
	case triFalse:
		return triTrue
	default:
		return triUnknown
	}
}

func triAnd(a, b tri) tri {
	switch {
	case a == triFalse || b == triFalse:
		return triFalse
	case a == triTrue && b == triTrue:
		return triTrue
	default:
		return triUnknown
	}
}

func triOr(a, b tri) tri {
	switch {
	case a == triTrue || b == triTrue:
		return triTrue
	case a == triFalse && b == triFalse:
		return triFalse
	default:
		return triUnknown
	}
}

// evalBoolCondition evaluates expr over fully determined string values.
func evalBoolCondition(expr string, hit map[string]bool) bool {
	t := make(map[string]tri, len(hit))
	for k, v := range hit {
		t[k] = boolTri(v)
	}
	return evalTriCondition(expr, t) == triTrue
}

func evalTriCondition(expr string, hit map[string]tri) tri {
	ts := newYARATokenStream(tokeniseYARAExpr(expr))
	return parseYARAOr(ts, hit)
}

// quantifyThem evaluates `any of them` or `all of them` over every string of
// the rule. `all of them` over a rule with no strings is false, as in the
// whole-condition fast path.
func quantifyThem(all bool, hit map[string]tri) tri {
	if !all {
		res := triFalse
		for _, v := range hit {
			res = triOr(res, v)
		}
		return res
	}
	if len(hit) == 0 {
		return triFalse
	}
	res := triTrue
	for _, v := range hit {
		res = triAnd(res, v)
	}
	return res
}

func tokeniseYARAExpr(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

type yaraTokenStream struct {
	tokens []string
	pos    int
}

func newYARATokenStream(t []string) *yaraTokenStream { return &yaraTokenStream{tokens: t} }
func (ts *yaraTokenStream) peek() string {
	if ts.pos >= len(ts.tokens) {
		return ""
	}
	return ts.tokens[ts.pos]
}
func (ts *yaraTokenStream) next() string { t := ts.peek(); ts.pos++; return t }

func parseYARAOr(ts *yaraTokenStream, hit map[string]tri) tri {
	v := parseYARAAnd(ts, hit)
	for ts.peek() == "or" {
		ts.next()
		v = triOr(parseYARAAnd(ts, hit), v)
	}
	return v
}

func parseYARAAnd(ts *yaraTokenStream, hit map[string]tri) tri {
	v := parseYARANot(ts, hit)
	for ts.peek() == "and" {
		ts.next()
		v = triAnd(parseYARANot(ts, hit), v)
	}
	return v
}

func parseYARANot(ts *yaraTokenStream, hit map[string]tri) tri {
	if ts.peek() == "not" {
		ts.next()
		return triNot(parseYARANot(ts, hit))
	}
	return parseYARAAtom(ts, hit)
}

func parseYARAAtom(ts *yaraTokenStream, hit map[string]tri) tri {
	tok := ts.next()
	switch tok {
	case "(":
		v := parseYARAOr(ts, hit)
		if ts.peek() == ")" {
			ts.next()
		}
		return v
	case "true":
		return triTrue
	case "false", "":
		return triFalse
	case "any", "all":
		// A quantifier is one operand, so `any of them and not $x` keeps
		// its exclusion. Other quantifier sets stay unsupported (false).
		if ts.peek() == "of" && ts.pos+1 < len(ts.tokens) && ts.tokens[ts.pos+1] == "them" {
			ts.next()
			ts.next()
			return quantifyThem(tok == "all", hit)
		}
		return triFalse
	default:
		if strings.HasPrefix(tok, "$") {
			return hit[tok]
		}
		return triFalse
	}
}

// ── YARA file / source parser ─────────────────────────────────────────────────

func loadYARAFile(path string) ([]yaraCompiledRule, error) {
	// #nosec G304,G703 -- path comes from filepath.Glob over the admin-
	// configured rules directory (see LoadDir) or from resolveRulePath which
	// validates containment; no user-controlled component reaches this call.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseYARASrc(string(data))
}

func parseYARASrc(src string) ([]yaraCompiledRule, error) {
	rules, warnings, err := parseYARASrcWithWarnings(src)
	for _, w := range warnings {
		obs.Printf("YARA: %s", w)
	}
	return rules, err
}

// parseYARASrcWithWarnings is the internal parser used by both parseYARASrc
// (which forwards warnings to the logger) and ValidateSource (which
// returns them to the caller so the admin UI can display them).
//
//nolint:unparam // error is always nil today but is part of the parser's forward-compatible contract (ValidateSource / parseYARASrc propagate it)
func parseYARASrcWithWarnings(src string) ([]yaraCompiledRule, []string, error) {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(src))
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}

	var rules []yaraCompiledRule
	var warnings []string
	i := 0
	for i < len(lines) {
		line := strings.TrimSpace(stripYARAComment(lines[i]))
		if strings.HasPrefix(line, "rule ") {
			rule, end, err := parseYARARule(lines, i)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("parse error near line %d: %v (skipping rule)", i+1, err))
				// Skip to the closing brace of this broken rule.
				i++
				for i < len(lines) && strings.TrimSpace(lines[i]) != "}" {
					i++
				}
				i++
				continue
			}
			rules = append(rules, rule)
			i = end
			continue
		}
		i++
	}
	return rules, warnings, nil
}

// ValidateSource parses a YARA rule source string without loading it into
// the global rule set. Used by the admin UI's "validate" feature so operators
// can check a rule before persisting it. Tier 3.1.
//
// Returns the list of rule names successfully parsed and any parser warnings.
// Returns an error only when the source contains no valid rules at all; a
// non-empty warnings slice with a non-empty names slice indicates a source
// that loaded some rules but skipped others.
func ValidateSource(src string) (names []string, warnings []string, err error) {
	rules, warnings, perr := parseYARASrcWithWarnings(src)
	if perr != nil {
		return nil, warnings, perr
	}
	names = make([]string, len(rules))
	for i := range rules {
		names[i] = rules[i].name
	}
	if len(rules) == 0 {
		if len(warnings) > 0 {
			return nil, warnings, fmt.Errorf("no valid rules parsed (%d warning(s))", len(warnings))
		}
		return nil, warnings, fmt.Errorf("no rules defined in source")
	}
	return names, warnings, nil
}

// stripYARAComment removes a trailing // comment from a line.
func stripYARAComment(s string) string {
	if idx := strings.Index(s, "//"); idx >= 0 {
		return s[:idx]
	}
	return s
}

//nolint:cyclop,funlen // pre-existing single-pass YARA rule parser moved verbatim during the internal/yara split (ADR-0002); decomposition is a separate, out-of-scope change
func parseYARARule(lines []string, start int) (yaraCompiledRule, int, error) {
	header := strings.TrimSpace(lines[start])
	parts := strings.Fields(header)
	if len(parts) < 2 {
		return yaraCompiledRule{}, start + 1, fmt.Errorf("missing rule name on line %d", start+1)
	}
	// Strip trailing colon-separated tags or opening brace from the name.
	name := parts[1]
	if idx := strings.IndexAny(name, ":{}"); idx >= 0 {
		name = name[:idx]
	}
	if name == "" {
		return yaraCompiledRule{}, start + 1, fmt.Errorf("empty rule name on line %d", start+1)
	}

	rule := yaraCompiledRule{name: name}

	// Advance past the opening '{'.
	i := start + 1
	for i < len(lines) {
		if strings.Contains(lines[i], "{") {
			i++
			break
		}
		i++
	}

	section := ""
	var condParts []string

	for i < len(lines) {
		raw := strings.TrimSpace(stripYARAComment(lines[i]))
		if raw == "}" {
			i++
			break
		}
		if raw == "" {
			i++
			continue
		}
		switch {
		case raw == "meta:" || strings.HasSuffix(raw, " meta:"):
			section = "meta"
		case raw == "strings:" || strings.HasSuffix(raw, " strings:"):
			section = "strings"
		case raw == "condition:" || strings.HasSuffix(raw, " condition:"):
			section = "condition"
		default:
			switch section {
			case "strings":
				if sd, err := parseYARAStringDef(raw); err == nil {
					if yaraStringIDExists(rule.strings, sd.id) {
						// Real YARA rejects duplicate string identifiers; this
						// lenient parser skips the dup (first wins) so evaluation
						// is deterministic and identical across all condition
						// kinds. CWE-117: sanitize admin-supplied name/id inline.
						safeName := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(name, "\n", "_"), "\r", "_"), "\t", "_")
						safeID := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(sd.id, "\n", "_"), "\r", "_"), "\t", "_")
						obs.Printf("YARA: rule %q: duplicate string id %q ignored", safeName, safeID)
					} else {
						rule.strings = append(rule.strings, sd)
					}
				} else {
					// CWE-117: rule name and error text may contain admin-
					// supplied content via WriteRule; strip CR/LF/TAB and
					// quote with %q so CodeQL sees the sanitiser inline.
					safeName := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(name, "\n", "_"), "\r", "_"), "\t", "_")
					safeErr := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\n", "_"), "\r", "_"), "\t", "_")
					obs.Printf("YARA: rule %q: string parse error: %q", safeName, safeErr)
				}
			case "condition":
				condParts = append(condParts, raw)
			}
		}
		i++
	}

	// Compile condition.
	condText := strings.ToLower(strings.TrimSpace(strings.Join(condParts, " ")))
	rule.condKind, rule.condExpr = classifyYARACondition(rule.name, condText)

	return rule, i, nil
}

// classifyYARACondition picks how a lower-cased condition is evaluated.
//
// Only a bare quantifier (outer parentheses allowed) takes the
// allocation-free fast path. A condition that merely CONTAINS one is an
// expression whose other operands must still be evaluated, so that
// `any of them and not $benign` keeps its exclusion (see quantifyThem).
//
// That holds only while every token is in the supported grammar. The
// expression parser reads an unsupported operand (filesize, uint16(0), #a,
// module calls) as false and stops there, so evaluating
// `filesize < 1MB and any of them` as an expression would never fire. Such a
// quantifier condition keeps the whole-condition quantifier approximation
// it has always had, and every condition with unsupported operands is
// logged at load, because the engine does not evaluate it as written.
func classifyYARACondition(name, condText string) (kind yaraCondKind, expr string) {
	tokens := tokeniseYARAExpr(condText)
	if bare, ok := bareQuantifier(tokens); ok {
		return bare, ""
	}
	unsupported := firstUnsupportedYARAToken(tokens)
	if unsupported == "" {
		return yaraBoolExpr, condText
	}
	// Rule names and conditions are operator-supplied content (WriteRule):
	// strip CR/LF/TAB and quote with %q so CodeQL sees the sanitiser inline.
	safeName := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(name, "\n", "_"), "\r", "_"), "\t", "_")
	safeTok := strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(unsupported, "\n", "_"), "\r", "_"), "\t", "_")
	switch {
	case strings.Contains(condText, "any of them"):
		obs.Printf("YARA: rule %q: unsupported condition operand %q; evaluated as \"any of them\" (other operands ignored)", safeName, safeTok)
		return yaraAnyOfThem, ""
	case strings.Contains(condText, "all of them"):
		obs.Printf("YARA: rule %q: unsupported condition operand %q; evaluated as \"all of them\" (other operands ignored)", safeName, safeTok)
		return yaraAllOfThem, ""
	}
	obs.Printf("YARA: rule %q: unsupported condition operand %q evaluates as false; the rule may never match", safeName, safeTok)
	return yaraBoolExpr, condText
}

// bareQuantifier reports whether tokens are exactly `any of them` or
// `all of them`, possibly wrapped in parentheses. Stripping a matching outer
// pair is safe here: only a three-token remainder is accepted, and k opening
// tokens before it and k closing tokens after it are balanced by construction.
func bareQuantifier(tokens []string) (yaraCondKind, bool) {
	for len(tokens) > 3 && tokens[0] == "(" && tokens[len(tokens)-1] == ")" {
		tokens = tokens[1 : len(tokens)-1]
	}
	if len(tokens) != 3 || tokens[1] != "of" || tokens[2] != "them" {
		return 0, false
	}
	switch tokens[0] {
	case "any":
		return yaraAnyOfThem, true
	case "all":
		return yaraAllOfThem, true
	}
	return 0, false
}

// firstUnsupportedYARAToken returns the first token outside the grammar
// parseYARAOr evaluates, or "" when every token is supported.
func firstUnsupportedYARAToken(tokens []string) string {
	for _, tok := range tokens {
		switch tok {
		case "and", "or", "not", "(", ")", "true", "false", "any", "all", "of", "them":
			continue
		}
		if strings.HasPrefix(tok, "$") {
			continue
		}
		return tok
	}
	return ""
}

// parseYARAStringDef parses a single YARA string definition line.
//
//	$s1 = "literal"
//	$s2 = "Case Insensitive" nocase
//	$re = /malware_\w+/i
//	$hex = { 4D 5A 90 00 }
func parseYARAStringDef(line string) (yaraStringDef, error) {
	eqIdx := strings.Index(line, "=")
	if eqIdx < 0 {
		return yaraStringDef{}, fmt.Errorf("no '=' in string definition: %s", line)
	}
	id := strings.TrimSpace(line[:eqIdx])
	rest := strings.TrimSpace(line[eqIdx+1:])

	if !strings.HasPrefix(id, "$") {
		return yaraStringDef{}, fmt.Errorf("string identifier must start with '$': %q", id)
	}

	sd := yaraStringDef{id: id}
	switch {
	case strings.HasPrefix(rest, "\""):
		val, mods, err := parseYARALiteralString(rest)
		if err != nil {
			return yaraStringDef{}, err
		}
		sd.literal = []byte(val)
		sd.noCase = strings.Contains(mods, "nocase")
		if sd.noCase {
			sd.literalLower = bytes.ToLower(sd.literal)
		}

	case strings.HasPrefix(rest, "/"):
		re, err := parseYARARegex(rest)
		if err != nil {
			return yaraStringDef{}, fmt.Errorf("regex compile error in %s: %w", id, err)
		}
		sd.re = re

	case strings.HasPrefix(rest, "{"):
		b, err := parseYARAHexPattern(rest)
		if err != nil {
			return yaraStringDef{}, fmt.Errorf("hex pattern error in %s: %w", id, err)
		}
		sd.literal = b

	default:
		return yaraStringDef{}, fmt.Errorf("unknown string type in: %s", rest)
	}
	return sd, nil
}

// parseYARALiteralString extracts the string value and modifier keywords.
// Input:  `"hello world" nocase`
// Output: ("hello world", "nocase", nil)
//
//nolint:gocritic // results are (value, mods, error) as documented above
func parseYARALiteralString(s string) (string, string, error) {
	if !strings.HasPrefix(s, "\"") {
		return "", "", fmt.Errorf("expected opening quote")
	}
	// Scan for the closing unescaped double-quote.
	i := 1
	for i < len(s) {
		if s[i] == '\\' {
			i += 2
			continue
		}
		if s[i] == '"' {
			break
		}
		i++
	}
	if i >= len(s) {
		return "", "", fmt.Errorf("unterminated string literal")
	}
	raw := s[1:i]
	mods := strings.ToLower(strings.TrimSpace(s[i+1:]))

	// Unescape common escape sequences.
	raw = strings.ReplaceAll(raw, `\n`, "\n")
	raw = strings.ReplaceAll(raw, `\t`, "\t")
	raw = strings.ReplaceAll(raw, `\r`, "\r")
	raw = strings.ReplaceAll(raw, `\\`, "\\")
	raw = strings.ReplaceAll(raw, `\"`, "\"")
	return raw, mods, nil
}

// parseYARARegex compiles a YARA regex definition.
// Input:  `/pattern/i`
func parseYARARegex(s string) (*regexp.Regexp, error) {
	if !strings.HasPrefix(s, "/") {
		return nil, fmt.Errorf("expected opening '/'")
	}
	// Locate the closing slash after position 0.
	end := strings.LastIndex(s[1:], "/")
	if end < 0 {
		return nil, fmt.Errorf("unterminated regex")
	}
	end++ // adjust for the skipped leading character

	pattern := s[1:end]
	flagStr := s[end+1:]

	// Extract alphabetic flag characters (e.g. "i", "is", "nocase").
	var flagChars strings.Builder
	for _, ch := range flagStr {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			flagChars.WriteRune(ch)
		} else {
			break
		}
	}
	flags := strings.ToLower(flagChars.String())

	prefix := ""
	if strings.ContainsRune(flags, 'i') {
		prefix += "(?i)"
	}
	if strings.ContainsRune(flags, 's') {
		prefix += "(?s)"
	}
	return regexp.Compile(prefix + pattern)
}

// parseYARAHexPattern converts a YARA hex pattern { DE AD BE EF } to bytes.
// Hex wildcards (??) are not supported and return an error so the string is
// gracefully skipped rather than causing a compile error.
func parseYARAHexPattern(s string) ([]byte, error) {
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return nil, fmt.Errorf("invalid hex block: %s", s)
	}
	inner := s[start+1 : end]
	// Strip block comments /* … */ within hex definitions.
	inner = regexp.MustCompile(`/\*[^*]*\*/`).ReplaceAllString(inner, "")
	inner = strings.TrimSpace(inner)

	if strings.ContainsAny(inner, "?") {
		return nil, fmt.Errorf("wildcard hex patterns (??) not supported in this implementation")
	}

	tokens := strings.Fields(inner)
	var result []byte
	for _, t := range tokens {
		b, err := hex.DecodeString(t)
		if err != nil {
			return nil, fmt.Errorf("invalid hex token %q: %w", t, err)
		}
		result = append(result, b...)
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("empty hex pattern")
	}
	return result, nil
}
