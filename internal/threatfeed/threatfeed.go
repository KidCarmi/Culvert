// Package threatfeed is the local threat-feed manager: it downloads,
// persists, and provides instant offline lookups for known-malicious
// URL/domain lists. Zero external API dependency — all feeds are freely
// available without registration or rate limits.
//
// Feeds:
//   - URLhaus (abuse.ch): malware distribution URLs
//     https://urlhaus.abuse.ch/downloads/text/
//   - OpenPhish: phishing URLs
//     https://openphish.com/feed.txt
//
// The feed data is stored in a JSON file so the proxy survives restarts
// without waiting for a fresh download. A background goroutine re-syncs on
// the configured interval (default: 6 hours).
//
// Extracted from package main per ADR-0002. The package is a pure leaf: the
// SSRF private-IP table comes from internal/ssrf, durable writes from
// internal/fileutil, and logging from the obs facade (including the new
// obs.Debugf for the sync-start debug line). package main keeps the
// globalThreatFeed singleton and the admin/cluster surfaces behind a type
// alias.
package threatfeed

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/feedsched"
	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/hostutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/ssrf"
	"github.com/KidCarmi/Culvert/internal/storegen"
)

// entry records the threat intel source for a URL or domain.
type entry struct {
	Source  string    `json:"source"`   // "urlhaus" | "openphish"
	AddedAt time.Time `json:"added_at"` // time the entry was ingested
}

// feedDB is the on-disk persistence format.
type feedDB struct {
	LastSync time.Time `json:"last_sync"`
	// LastSuccess and LastSyncErr persist the SyncStatus fields across
	// restarts. Both are omitempty so a DB written before these fields
	// existed loads as zero/"" — loadFromDisk treats that legacy shape as
	// "LastSync was itself a success" (matching the pre-SyncStatus
	// behavior, where a successful sync was the only thing ever recorded).
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastSyncErr string    `json:"last_sync_err,omitempty"`
	// Sources is each list's sync history (sources.go). Absent in a database
	// written before it existed; the lists then read as never synced until
	// their next fetch. It never holds a URL or a credential.
	Sources map[string]sourceRecord `json:"sources,omitempty"`
	URLs    map[string]entry        `json:"urls"`
	Domains map[string]entry        `json:"domains"`
	// DomainAllowlist persists the admin-managed allowlist. Tag has NO
	// `omitempty` so an admin-cleared (zero-entry) allowlist serializes
	// as `"domain_allowlist": []` and round-trips through loadFromDisk
	// as an explicit wipe — not as "field absent" which loadFromDisk
	// treats as "keep the seeded defaults". Pre-fix this combination
	// silently reverted explicit clears on every restart; see
	// roadmap/DOMAIN-ALLOWLIST-ROLLBACK-CLASSIFICATION.md §3.3.
	DomainAllowlist []string `json:"domain_allowlist"`
	// DomainAllowlistProven is the allowlist's provenance marker (CLU-010):
	// true when the persisted allowlist was set by an operator or a control
	// plane, never for the seeded defaults (an unproven allowlist is written
	// as null). Older binaries ignore it. A database without it was written
	// by an earlier build, which persisted the seeded defaults with every
	// sync: its allowlist is treated as the seed when it holds exactly the
	// defaults, and as an operator's list otherwise.
	DomainAllowlistProven bool `json:"domain_allowlist_proven,omitempty"`
}

// Feed manages local copies of public threat intelligence lists.
// All methods are safe for concurrent use.
type Feed struct {
	mu              sync.RWMutex
	urls            map[string]entry // normalised URL  → entry
	domains         map[string]entry // lowercase hostname → entry
	domainAllowlist map[string]bool  // domains exempt from domain-level blocking
	// allowlistAuth (CLU-010): the allowlist was restored from a database
	// that recorded it as set, or changed by an operator or an applied
	// control-plane snapshot in this process. The seeded defaults are not
	// authority: a control plane publishes an unproven allowlist as absent
	// and never persists it. Guarded by mu, written with the allowlist.
	allowlistAuth bool
	// allowlistRev counts allowlist changes (a seed, a restore, a mutation
	// that changed it), under mu. AdoptAllowlistSeed takes its authority back
	// after a failed save only when nothing changed the allowlist since it
	// asserted it: a change in between proved it on its own.
	allowlistRev uint64
	dbPath       string
	syncInterval time.Duration
	lastSync     time.Time // time of the most recent sync attempt, success or failure
	lastSuccess  time.Time // time of the most recent sync where every feed fetched cleanly
	lastSyncErr  string    // summary of the most recent failure(s); empty when the last sync fully succeeded
	totalEntries atomic.Int64
	maskedHits   atomic.Int64 // domain hits suppressed by the allowlist (security-bypass observability)
	enabled      bool

	// loadErr is why an existing persisted DB could not be read or parsed at
	// Init (nil when it loaded or did not exist): the feed then starts empty
	// until the first sync rewrites the file (LoadErr).
	loadErr error

	// failedSources is the BOUNDED classification of the most recent failure:
	// the names of the feeds that did not fetch cleanly, sorted and joined
	// ("urlhaus", "openphish", "urlhaus+openphish", "" when all fetched).
	//
	// It exists because lastSyncErr must NOT reach an alert. Alert dispatch
	// dedups on event+Detail, and lastSyncErr embeds an error string carrying
	// the feed URL and, for a transport failure, the ephemeral local port — so
	// a per-attempt-unique Detail defeats the dedup window by construction and
	// the fan-out evicts real threat alerts from the retry queue. The verbose
	// text stays on the role-gated admin API and in the log; the alert and the
	// metrics carry this three-valued class.
	failedSources string

	// sources is the operator's choice of lists and the URLhaus credential;
	// sourceRecords is each list's sync history (sources.go). testURLs
	// replaces the supplier URLs in tests only.
	sources       Sources
	sourceRecords map[string]sourceRecord
	testURLs      map[string]string
	// sourcesReady is closed once the operator's saved choice is installed.
	// A scheduled round waits for it, so a node restarting with a list turned
	// off never sends that supplier one request from the defaults. Closed
	// from New, so only a caller that asks for the hold (HoldSources) gets it.
	sourcesReady   chan struct{}
	sourcesRelease sync.Once
	// sourcesUnconfirmed: the saved choice could not be READ, which is not
	// the same fact as there being none (RefuseSources). The gate stays shut
	// while it is set, so no round contacts a supplier from the compiled
	// defaults, and every list's status reports why it is not updating.
	// Guarded by mu.
	sourcesUnconfirmed bool

	// consecutiveFailures counts sync rounds since the last fully-clean one.
	// Reset to zero by the first success. Drives the health plane's degraded
	// determination and is reported to the sync observer.
	consecutiveFailures int

	// totalFailures is the cumulative count of failed sync rounds since
	// process start — the MAGNITUDE that the rate-limited log line omits.
	totalFailures atomic.Int64

	// view is the lock-free read side of the three per-request lookups
	// (Enabled / CheckDomain / CheckURL). See readView.
	view atomic.Pointer[readView]

	// gens tracks whether the URLs, domains or allowlist changed after the
	// DB file's last landed write (internal/storegen). Injected by the
	// application; nil tracks nothing. Read and written under mu.
	gens *storegen.Tracker

	// saveMu serializes saveToDisk from the generation capture through the
	// rename, so a slower save of an older snapshot (the sync loop) can never
	// land after a newer one (an admin allowlist edit) that the tracker
	// already recorded. Lock order: saveMu, then mu.
	saveMu sync.Mutex

	// adoptMu fences the allowlist adoption transaction (CLU-010):
	// AdoptAllowlistSeed holds it for its whole body (check → assert
	// authority → its database write → rollback), and both publication
	// (DomainAllowlistForPublish) and every other database write (saveToDisk)
	// take it. So neither a capture nor an ordinary save (the sync loop, an
	// import, an allowlist edit) can observe an adoption whose write then
	// fails and is taken back: the rollback clears the authority only in
	// memory, so a save that landed it first would make a restart restore the
	// rejected adoption. Saves wait behind an adoption (rare, bounded by one
	// write). Publication deliberately does NOT take saveMu, which also covers
	// the large feed-database write of every sync and would stall each
	// snapshot capture behind it. Lock order: adoptMu → saveMu → mu.
	adoptMu sync.Mutex
}

// SetGenerations injects the write-generation tracker.
func (tf *Feed) SetGenerations(t *storegen.Tracker) {
	tf.mu.Lock()
	tf.gens = t
	tf.mu.Unlock()
}

// markLocked records a change to what the DB file holds (URLs, domains,
// allowlist). Caller holds mu for writing.
func (tf *Feed) markLocked() {
	if tf.dbPath != "" {
		tf.gens.Mutated(tf.dbPath)
	}
}

// readView is the immutable read-side projection of the feed, published under
// tf.mu and consumed WITHOUT any lock by Enabled, CheckDomain and CheckURL.
//
// Why it exists: CheckDomain runs on EVERY proxied request and CheckURL
// additionally on every plain-HTTP one, and both used to take tf.mu.RLock twice
// — once inside Enabled(), once for the map probe. sync.RWMutex.RLock is an
// atomic read-modify-write on a single shared word, so on a multi-core gateway
// every request was writing the same cache line three times (Enabled, plus the
// probe, plus secscan's own gate) purely to read tables that in steady state
// never change. That is not a constant cost, it is a THROUGHPUT CEILING:
// measured on a 4-core Xeon with 100k entries, CheckDomain cost 100 ns/op
// serial but 218 ns/op at 4x parallel — it got 2.2x SLOWER as cores were added,
// exactly when a gateway is busiest. Off the view it is 87 ns/op serial and
// 21 ns/op at 4x parallel: ~4x linear scaling, and 10x the old parallel figure.
//
// The contract that makes the lock-free read safe is simple and load-bearing:
//
//	A map reachable from a PUBLISHED readView is never mutated in place.
//
// Every writer that changes enabled / urls / domains / domainAllowlist installs
// a REPLACEMENT map (or a copy — see AddDomainAllowlist / RemoveDomainAllowlist
// / SeedForTest, which used to edit the live allowlist and now copy-then-swap)
// and calls publishLocked before releasing tf.mu. Readers therefore observe one
// self-consistent generation; the previous shape could straddle two, because it
// dropped the lock between the Enabled() check and the probe.
//
// The view ALIASES the maps rather than cloning them, so publishing is O(1) —
// a sync that replaces 500k entries pays one pointer store, not a second copy.
type readView struct {
	enabled   bool
	urls      map[string]entry
	domains   map[string]entry
	allowlist map[string]bool
}

// publishLocked republishes the read view from the current fields. Callers MUST
// hold tf.mu for WRITING; every mutator of enabled/urls/domains/domainAllowlist
// ends with this call, and TestReadView_EveryMutatorRepublishes pins that.
func (tf *Feed) publishLocked() {
	tf.view.Store(&readView{
		enabled:   tf.enabled,
		urls:      tf.urls,
		domains:   tf.domains,
		allowlist: tf.domainAllowlist,
	})
}

// readState returns the current read view. The nil branch materialises it on
// first use so a Feed assembled as a struct literal — the shape the package's
// whitebox tests build — still resolves; New() and every mutator publish
// eagerly, so production never reaches it after startup.
//
// That branch takes tf.mu, so readState (and therefore Enabled / CheckDomain /
// CheckURL) must not be called by in-package code that already holds the lock.
// Nothing does today; the lookups are called only from outside the package,
// where tf.mu is unreachable.
func (tf *Feed) readState() *readView {
	if v := tf.view.Load(); v != nil {
		return v
	}
	tf.mu.Lock()
	defer tf.mu.Unlock()
	if v := tf.view.Load(); v == nil {
		tf.publishLocked()
	}
	return tf.view.Load()
}

// New returns an idle Feed with the same shape as the pre-extraction
// package-main literal: initialised maps and the 6-hour default sync
// interval. Init configures and enables it.
func New() *Feed {
	tf := &Feed{
		urls:            make(map[string]entry),
		domains:         make(map[string]entry),
		domainAllowlist: make(map[string]bool),
		syncInterval:    6 * time.Hour,
		sources:         DefaultSources(),
		sourcesReady:    make(chan struct{}),
	}
	close(tf.sourcesReady)
	tf.publishLocked() // no other reference exists yet; no lock needed
	return tf
}

const (
	urlHausTextFeed = "https://urlhaus.abuse.ch/downloads/text/"
	openPhishFeed   = "https://openphish.com/feed.txt"
	feedUserAgent   = "Culvert/1.0 (+https://github.com/KidCarmi/Culvert)"
	feedHTTPTimeout = 60 * time.Second
	maxFeedLines    = 500_000 // safety cap per feed to limit memory usage

	// Source names stamped on entries. Each feed's name appears in exactly
	// two places (the fetch call and the replacedSources bookkeeping in
	// Sync), both via these constants — carryForward's keep-by-exclusion
	// depends on the strings matching exactly, so they must never be
	// spelled inline. "cluster-sync" (sourceClusterSync, the Control Plane
	// import) is deliberately NOT here: it is never a local fetch source,
	// which is what makes those entries survive local syncs.
	sourceURLhaus   = "urlhaus"
	sourceOpenPhish = "openphish"
)

// Init configures the feed manager and loads any persisted DB from disk.
// dbPath may be "" to disable persistence (feed data lives in-memory only).
func (tf *Feed) Init(dbPath string, syncInterval time.Duration) {
	tf.mu.Lock()
	tf.dbPath = dbPath
	if syncInterval > 0 {
		tf.syncInterval = syncInterval
	}
	tf.enabled = true
	// Seed domain allowlist with defaults if empty (first run). The seed is
	// not authority (allowlistAuth stays false): loadFromDisk below replaces
	// it with a persisted list, and only a change proves it.
	if len(tf.domainAllowlist) == 0 && !tf.allowlistAuth {
		tf.domainAllowlist = defaultAllowlistSet()
		tf.allowlistRev++
	}
	tf.publishLocked()
	tf.mu.Unlock()

	if dbPath != "" {
		if err := tf.loadFromDisk(dbPath); err != nil {
			obs.Printf("ThreatFeed: could not load persisted DB (%v) — will sync fresh", err)
			tf.mu.Lock()
			tf.loadErr = err
			tf.mu.Unlock()
		}
	}
}

// LoadErr reports why the persisted DB existed but could not be read or
// parsed at Init, or nil.
func (tf *Feed) LoadErr() error {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.loadErr
}

// Backoff bounds for a failed sync round. See feedRetryRationale.
const (
	// syncRetryMin is the first retry delay after a failed round.
	syncRetryMin = 5 * time.Minute
	// syncRetryMax caps it. feedsched additionally clamps this to the
	// configured interval, so retrying can only tighten the cadence.
	syncRetryMax = 1 * time.Hour
)

// Start launches the background sync goroutine.
// An immediate sync is performed when the cache is empty or has never synced.
//
// The loop is a feedsched.Scheduler rather than a bare time.Ticker, and both
// halves of that change are load-bearing:
//
//   - BACKOFF. A ticker retried a failed round only after the FULL interval
//     (six hours by default). One transient fault on the customer's egress
//     path — a DNS blip, a 503 from the provider, a restarted upstream proxy —
//     therefore froze threat intelligence for six hours. The severe shape is
//     the cold start: needSync is true when the on-disk DB is empty, so a
//     fresh or re-imaged node whose FIRST sync fails serves with NO threat
//     intelligence at all (not stale — none) until that tick, while /health,
//     /ready and every metric report a completely healthy node. Retries are
//     now 5 min doubling to 1 h, reset on the first success.
//   - JITTER. A ticker fires at a fixed offset from process start, so nodes
//     that boot together stay in phase forever. The two feed origins are
//     public third-party endpoints shared by every Culvert deployment, and a
//     fleet syncing in lockstep is answered with rate-limiting of the
//     customer's egress IP — which then causes the very failure the absent
//     backoff would hold the fleet at for six hours.
func (tf *Feed) Start(ctx context.Context) {
	go feedsched.New(tf.schedulerConfig()).Run(ctx)
}

// schedulerConfig builds the feed's cadence configuration. Split out of Start
// so the cadence contract (backoff bounds below the interval, cold-start
// arming) is asserted directly instead of by driving a live loop against two
// third-party origins.
func (tf *Feed) schedulerConfig() feedsched.Config {
	return feedsched.Config{
		Name:       "threatfeed",
		Interval:   tf.SyncInterval,
		BackoffMin: syncRetryMin,
		BackoffMax: syncRetryMax,
		RunNow: func() bool {
			tf.mu.RLock()
			defer tf.mu.RUnlock()
			return tf.lastSync.IsZero() || tf.totalEntries.Load() == 0
		},
		// CHAOS-24: Sync parses third-party feed bodies (URLhaus/OpenPhish), so
		// its panic surface is attacker-adjacent input this operator does not
		// control. Guard the ROUND, not the goroutine: a bad feed pass costs
		// one sync, not the whole gateway, and the loop keeps running so the
		// next window can recover on its own. A panicked round is charged as a
		// FAILURE by the scheduler, so a systematically panicking body backs
		// off rather than retrying at speed.
		Run: func(ctx context.Context) bool {
			var ok bool
			// CHAOS-93 RT-4: the scheduler's ctx reaches the round. It used to
			// be dropped here, so the fetches ran on context.Background() and
			// a stalled feed origin could not be interrupted by SIGTERM.
			if !tf.waitSources(ctx) {
				return false
			}
			if obs.SafeCall("threatfeed", func() { ok = tf.syncRound(ctx) }) {
				return false
			}
			return ok
		},
	}
}

// SyncInterval reports the configured cadence between successful syncs.
func (tf *Feed) SyncInterval() time.Duration {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.syncInterval
}

// Sync downloads all configured feeds and atomically replaces the in-memory
// lookup tables. Safe to call concurrently; calls run sequentially.
//
// Retained as the void-returning entry point for the admin API's manual sync
// and for callers that do not schedule; syncRound carries the outcome the
// scheduler and the health plane need.
//
// Deliberately NOT bound to an admin request's context: an operator who clicks
// "sync now" and closes the tab wants the sync, not a cancelled one. The
// scheduler's rounds are the ones that must be interruptible, and they come
// through syncRound directly.
//
// A node whose saved choice of lists could not be read contacts no supplier
// here either (RefuseSources): "sync now" is not the operator naming a list.
func (tf *Feed) Sync() {
	if tf.SourcesUnconfirmed() {
		obs.Printf("ThreatFeed: manual sync refused — the saved choice of threat lists is unknown")
		return
	}
	tf.syncRound(context.Background())
}

// syncRound performs one sync and reports whether EVERY configured feed
// fetched cleanly. A partial success is a failure for scheduling purposes: the
// sources that did fetch are installed (see applySync), but the round is
// retried on the backoff schedule because one source's coverage is now frozen.
func (tf *Feed) syncRound(ctx context.Context) bool {
	obs.Debugf("ThreatFeed: starting sync")
	newURLs := make(map[string]entry, 50_000)
	newDomains := make(map[string]entry, 20_000)
	var failures []string
	var failedSources []string
	replacedSources := make(map[string]bool, 2)

	for _, f := range tf.plan() {
		if !f.enabled {
			// Off by the operator's choice: not a failure, and the list's
			// entries leave with this round's table replacement.
			replacedSources[f.source] = true
			obs.Printf("ThreatFeed: %s is turned off; its entries are removed", f.label)
			continue
		}
		if !tf.sourceEnabled(f.source) {
			// Turned off after this round was planned (an earlier list was
			// still downloading): do not contact the supplier at all.
			replacedSources[f.source] = true
			continue
		}
		if ok, fail := tf.fetchFeedInto(ctx, f, newURLs, newDomains); ok {
			replacedSources[f.source] = true
		} else {
			failures = append(failures, fail)
			failedSources = append(failedSources, f.source)
		}
	}

	outcome := tf.applySync(newURLs, newDomains, failures, replacedSources, time.Now(), failedSources...)

	obs.Printf("ThreatFeed: sync complete — %d unique URLs, %d unique domains", len(newURLs), len(newDomains))

	tf.mu.RLock()
	dbPath := tf.dbPath
	tf.mu.RUnlock()
	if dbPath != "" {
		if err := tf.saveToDisk(); err != nil {
			obs.Printf("ThreatFeed: save to disk failed: %v", err)
		}
	}

	notifySyncObserver(outcome)
	return outcome.OK
}

// applySync installs freshly-fetched feed tables. Only entries owned by a
// feed that fetched CLEANLY this sync (replacedSources) are replaced; every
// other previous entry is carried forward. That covers two failure classes:
//   - a feed whose fetch failed keeps its last-known-good entries — otherwise
//     one sync with both feeds unreachable would wipe the entire threat DB in
//     memory AND on disk (Sync persists right after), silently disabling
//     threat-feed blocking until the next successful sync;
//   - entries a local fetch never owns — the DP's "cluster-sync" import
//     (ApplyControlPlaneFeed, or ImportFeedData for an older control plane) —
//     survive local syncs instead of being wiped until the next CP snapshot
//     re-imports them.
//
// A feed that fetched cleanly is always fully replaced, so its stale entries
// still age out; cluster-sync entries are refreshed wholesale by a snapshot
// that carries the control plane's feed (a CP whose feed is empty sends none,
// so they are kept until one that holds entries arrives).
// The variadic failedSources carries the BOUNDED per-source classification
// (see Feed.failedSources). It is variadic purely so the package's existing
// whitebox tests, which call applySync with the original five arguments, keep
// compiling and keep asserting the carry-forward contract unchanged.
func (tf *Feed) applySync(newURLs, newDomains map[string]entry, failures []string, replacedSources map[string]bool, now time.Time, failedSources ...string) SyncOutcome {
	tf.mu.Lock()
	carryForward(newURLs, tf.urls, replacedSources)
	carryForward(newDomains, tf.domains, replacedSources)
	// AFTER carryForward: the carried-forward entries of a source that failed
	// this round are part of what the feed now serves, so counting before the
	// merge would under-report a partially-failed sync as an emptied feed.
	// A list turned off while this round was downloading it must not come
	// back with the round's results: the operator's choice is read here,
	// under the lock that publishes, not when the round was planned.
	if off := tf.offSourcesLocked(); len(off) > 0 {
		dropSources(newURLs, off)
		dropSources(newDomains, off)
	}
	entries := int64(len(newURLs))
	tf.urls = newURLs
	tf.domains = newDomains
	tf.markLocked()
	tf.lastSync = now
	if len(failures) == 0 {
		tf.lastSuccess = now
		tf.lastSyncErr = ""
		tf.failedSources = ""
		tf.consecutiveFailures = 0
	} else {
		tf.lastSyncErr = strings.Join(failures, "; ")
		tf.failedSources = classifyFailedSources(failedSources)
		tf.consecutiveFailures++
		tf.totalFailures.Add(1)
	}
	outcome := SyncOutcome{
		OK:                  len(failures) == 0,
		FailedSources:       tf.failedSources,
		ConsecutiveFailures: tf.consecutiveFailures,
		LastSuccess:         tf.lastSuccess,
		SyncInterval:        tf.syncInterval,
		Entries:             entries,
	}
	tf.publishLocked()
	tf.mu.Unlock()
	tf.totalEntries.Store(entries)
	return outcome
}

// classifyFailedSources renders the bounded reason class. Sorted so the value
// is stable regardless of fetch order — an alert Detail that flipped between
// "urlhaus+openphish" and "openphish+urlhaus" would defeat its own dedup.
func classifyFailedSources(sources []string) string {
	if len(sources) == 0 {
		return ""
	}
	out := append([]string(nil), sources...)
	sort.Strings(out)
	return strings.Join(out, "+")
}

// fetchFeedInto fetches one feed into the fresh maps and reports whether the
// result should REPLACE that source's previous entries. A fetch error keeps
// last-known-good via carryForward — and so does a ZERO-entry "success": an
// HTTP 200 maintenance page or empty/truncated-at-a-line-boundary body
// returns (0, nil) from fetchTextFeed, and these public feeds are never
// legitimately empty, so treating it as clean would wipe the feed the same
// way a hard error used to (caught by review on PR #587).
func (tf *Feed) fetchFeedInto(ctx context.Context, f plannedFetch, urls, domains map[string]entry) (replaced bool, failure string) {
	now := time.Now()
	n, status, err := tf.fetchTextFeed(ctx, f.url, f.source, urls, domains)
	if err != nil {
		// The URL of an authenticated export embeds the key, and net/http
		// quotes the URL in its errors: redact before the text goes anywhere.
		msg := redactSecret(err.Error(), f.secret)
		class, st := classOf(err)
		tf.recordAttempt(f.source, now, class, st, 0)
		obs.Printf("ThreatFeed: %s sync failed: %s", f.label, msg)
		return false, fmt.Sprintf("%s: %s", f.label, msg)
	}
	if n == 0 {
		tf.recordAttempt(f.source, now, classEmpty, status, 0)
		obs.Printf("ThreatFeed: %s returned 0 entries — keeping previous data", f.label)
		return false, f.label + ": returned 0 entries"
	}
	tf.recordAttempt(f.source, now, classOK, status, n)
	obs.Printf("ThreatFeed: %s %d entries", f.label, n)
	return true, ""
}

// carryForward copies into dst the entries of old whose Source is NOT in
// replaced (feeds that fetched cleanly this sync). Fresh entries win on key
// collision, except over a control-plane entry: a local fetch that lists the
// same key must not take it, or the next clean fetch that no longer lists it
// would remove the control plane's intelligence (owner decision 2, CFG-001).
func carryForward(dst, old map[string]entry, replaced map[string]bool) {
	for k, e := range old {
		if replaced[e.Source] {
			continue
		}
		if _, ok := dst[k]; !ok || e.Source == sourceClusterSync {
			dst[k] = e
		}
	}
}

// CheckURL looks up a full URL against the threat feed.
// Returns (isMalicious, sourceName).
func (tf *Feed) CheckURL(rawURL string) (malicious bool, source string) {
	// One lock-free read view for the whole lookup — see readView. Taking it
	// once also makes the verdict self-consistent: the previous shape released
	// the lock between the Enabled() probe and the table probe, so a concurrent
	// Sync could be observed half-applied.
	v := tf.readState()
	if !v.enabled {
		return false, ""
	}
	normURL, host := NormaliseURL(rawURL)
	return tf.lookup(v, normURL, host)
}

// CheckRequestURL is CheckURL for a URL the caller has ALREADY parsed. The
// verdict is identical; only the derivation of the lookup keys differs.
//
// WHY IT EXISTS. The proxy's sole CheckURL call site (preDispatchBlocked, one
// per forwarded plain-HTTP request — the CONNECT and WebSocket paths are
// excluded by the guard above it) used to pass r.URL.String() — so a *url.URL net/http had just parsed was serialised, and
// this package immediately parsed it back. Measured on a 4-core Xeon against a
// 100k-entry feed for an ordinary destination that MISSES, which is what every
// ALLOWED request pays (medians of n=5, BenchmarkFeedCheckRequestURL_*):
//
//	                            serial        4x parallel   B/op   allocs/op
//	CheckURL(u.String())        887 ns/op     330 ns/op     336    4
//	CheckRequestURL(u)          376 ns/op     162 ns/op     112    2
//	                            2.36x         2.04x         -67%   -2
//
// CheckDomain is the CONTROL and it is the whole argument: it does the same
// amount of real work — canonicalise a host, probe one map — for 109 ns and
// 0 allocations, so the ~8x gap between the two checks was almost entirely a
// round trip through a string, paid on the request goroutine before the policy
// engine had run. Of the 511 ns removed, url.String() was ~120 (1 alloc) and
// url.Parse ~370 (2 allocs).
//
// EQUIVALENCE IS BY CONSTRUCTION, NOT BY INSPECTION. normaliseParsedURL takes
// the fast path only for the URL shape on which String() followed by Parse()
// is provably the identity for the three fields NormaliseURL reads (Scheme,
// Hostname, Path); every other shape — opaque, relative, a non-HTTP scheme,
// a bracketed IPv6 or otherwise non-plain authority — falls through to the
// verbatim string derivation, where the round trip IS the definition. So the
// fast path can only ever be an optimisation of a case it already agrees on.
// Pinned by TestCheckRequestURL_MatchesCheckURL (hand-picked divergence
// shapes) and FuzzCheckRequestURL (differential against the string path).
func (tf *Feed) CheckRequestURL(u *url.URL) (malicious bool, source string) {
	v := tf.readState()
	if !v.enabled || u == nil {
		return false, ""
	}
	// The key is rendered into a stack buffer and probed with the compiler's
	// no-copy map-index form, so a request whose destination MISSES the feed —
	// which is every allowed request — leaves nothing behind for the collector.
	// See urlKeyScratch and appendParsedURLKey for why that is worth a scratch
	// array, and what it costs when the key does not fit.
	var scratch [urlKeyScratch]byte
	key, host, handled := appendParsedURLKey(scratch[:0], u)
	if !handled {
		normURL, strHost := NormaliseURL(u.String())
		return tf.lookup(v, normURL, strHost)
	}
	if len(key) > 0 {
		// m[string(b)] is the one shape Go hashes in place: the conversion is
		// the map-index expression itself, so the bytes are never copied to the
		// heap. Handing `key` to tf.lookup instead would force the conversion
		// this whole function is arranged to avoid — which is why the URL probe
		// is spelled out here and only the domain half is shared.
		if e, ok := v.urls[string(key)]; ok {
			return true, e.Source
		}
		// Checked on the stack bytes first, so the conversion below is paid
		// only by a path that actually has a segment to resolve.
		if hasUnresolvedSegment(key, urlKeyPathStart(key)) {
			if e, ok := v.resolvedURLEntry(string(key)); ok {
				return true, e.Source
			}
		}
	}
	return tf.lookupDomain(v, host)
}

// lookup is the verdict body for a STRING key: the URL probe, then the domain
// probe via lookupDomain. CheckURL always arrives here; CheckRequestURL does so
// only on its fallback, where the string derivation is the definition — its
// fast path probes v.urls from stack bytes and joins at lookupDomain, because a
// string parameter would force the allocation it exists to avoid.
//
// The URL probe is therefore spelled twice, four lines each, and the domain
// probe — the half that carries the allowlist-masking counter — exactly once.
// That is the split that matters: a duplicated domain probe which forgot
// tf.maskedHits.Add(1) would blind the operator to an exemption overriding live
// threat intel, while a duplicated map index cannot diverge in a way a verdict
// can see. TestCheckRequestURL_AllowlistMaskingIsStillCounted pins it.
func (tf *Feed) lookup(v *readView, normURL, host string) (malicious bool, source string) {
	if normURL != "" {
		if e, ok := v.urls[normURL]; ok {
			return true, e.Source
		}
		if e, ok := v.resolvedURLEntry(normURL); ok {
			return true, e.Source
		}
	}
	return tf.lookupDomain(v, host)
}

// resolvedURLEntry is the second URL probe: the key with the empty ("//") and
// dot ("/./", "/../") segments of its path resolved. It runs only after the
// verbatim key missed, so it can add a hit and never remove one.
//
// Without it a listed URL stopped matching as soon as the request spelled the
// path differently: "/dl//payload.exe" or "/dl/./payload.exe" for a listed
// "/dl/payload.exe". The dot-segment spellings are the same URL (RFC 3986
// §5.2.4); the empty-segment one is answered with the same resource by origins
// that merge slashes (nginx by default). Whoever writes the link picks the
// spelling, and a browser sends "//" as written.
//
// Lookup side only: a feed row is stored as its publisher wrote it, so a row
// that itself contains "//" still matches only that spelling.
func (v *readView) resolvedURLEntry(key string) (entry, bool) {
	p := urlKeyPathStart(key)
	if !hasUnresolvedSegment(key, p) {
		return entry{}, false
	}
	clean := pathpkg.Clean(key[p:])
	if clean == "/" {
		clean = "" // a key never ends in a slash
	}
	if clean == key[p:] {
		return entry{}, false // e.g. "/.well-known": a dot-prefixed name, not a dot segment
	}
	e, ok := v.urls[key[:p]+clean]
	return e, ok
}

// urlKeyPathStart returns the index of the path in a "scheme://host/path" key
// (len(key) when it has none).
func urlKeyPathStart[K ~string | ~[]byte](key K) int {
	i := 0
	for i+2 < len(key) && (key[i] != ':' || key[i+1] != '/' || key[i+2] != '/') {
		i++
	}
	i += 3
	for i < len(key) && key[i] != '/' {
		i++
	}
	return min(i, len(key))
}

// hasUnresolvedSegment reports whether key[from:] holds a '/' followed by '/'
// or '.', the only shapes path.Clean changes in a key (trailing slashes are
// already trimmed). It is a cheap superset; resolvedURLEntry decides.
func hasUnresolvedSegment[K ~string | ~[]byte](key K, from int) bool {
	for i := from; i+1 < len(key); i++ {
		if key[i] == '/' && (key[i+1] == '/' || key[i+1] == '.') {
			return true
		}
	}
	return false
}

// lookupDomain is the DOMAIN half of lookup, split out so the allocation-free
// request path can share it verbatim.
//
// CheckRequestURL probes v.urls from a stack-rendered key and therefore cannot
// hand this package a string without the heap copy it exists to avoid, so it
// spells its URL probe out and joins here. The domain half is the half that
// carries the allowlist-masking accounting, which is the part that MUST NOT be
// duplicated: TestCheckRequestURL_AllowlistMaskingIsStillCounted pins that the
// fast path reaches this body rather than a copy of it, because a copy that
// forgot tf.maskedHits.Add(1) would silently blind the operator to an
// exemption overriding live threat intel.
func (tf *Feed) lookupDomain(v *readView, host string) (malicious bool, source string) {
	if host == "" {
		return false, ""
	}
	e, ok := v.domains[host]
	if !ok {
		return false, ""
	}
	if v.allowlist[host] {
		// A real domain-level threat entry suppressed by the allowlist — a
		// security-control bypass, counted so an operator can see the
		// allowlist overriding live intel.
		tf.maskedHits.Add(1)
		return false, ""
	}
	return true, e.Source
}

// normaliseParsedURL derives NormaliseURL's two outputs from an already-parsed
// URL, without the serialise-and-reparse round trip.
//
// handled=false means "this URL is not a shape the round trip is provably the
// identity for" — the caller must then run the string path. It is NOT an error
// and NOT a verdict: a handled=true result of ("", "") is NormaliseURL's own
// answer for a host that cannot be canonicalised or resolves to a private IP,
// and is returned as such rather than pushed down the slow path to be
// recomputed identically.
//
// The gate below is deliberately conservative. Each condition names a shape
// where String()+Parse() is NOT the identity for the fields read here:
//
//   - a non-http/https scheme: NormaliseURL prepends "http://" to the WHOLE
//     serialised string, which changes what the host even is;
//   - an opaque URL or one with no authority: String() emits no "//", so the
//     re-parse yields Host == "" and NormaliseURL bails;
//   - a Path that does not start with '/': String() INSERTS a leading '/'
//     when there is a host, so the re-parsed Path differs from u.Path;
//   - a non-plain authority: String() percent-escapes the host and Parse()
//     re-validates it, and a bracketed-IPv6 or otherwise unusual authority can
//     fail that validation (giving NormaliseURL's ("", "")) where reading
//     u.Hostname() directly would not.
//
// Everything that survives the gate round-trips exactly: Parse lower-cases the
// scheme and this one is already lower-case; the authority is plain ASCII that
// escape/unescape leave alone; and EscapedPath() followed by Parse's unescape
// returns u.Path verbatim for ANY path, including one carrying '%', '?' or '#'.
func normaliseParsedURL(u *url.URL) (norm, host string, handled bool) {
	key, host, handled := appendParsedURLKey(nil, u)
	// string(nil) is "", so the ("", "", true) and ("", "", false) results
	// below are reproduced exactly. The conversion here is the SAME allocation
	// the concatenated form always charged; it is now paid only by a caller
	// that genuinely wants a string, which the request path does not.
	return string(key), host, handled
}

// urlKeyScratch is the stack budget CheckRequestURL renders its lookup key
// into. The key is "scheme://host/path" with the query, the fragment and any
// trailing slashes removed.
//
// 320 is chosen so that the shapes a forward proxy actually sees fit. The
// theoretical maximum is far larger — a 253-byte FQDN plus a path net/http
// will accept up to its 1 MiB header budget — and sizing for it would be the
// wrong trade in BOTH directions: the array is zeroed on every call, so a
// larger one taxes every allowed request to spare the rare long one, and the
// long one is not harmed anyway. An overlong key simply spills: append grows
// to the heap for ONE allocation, which is exactly what the pre-change
// concatenation charged EVERY request. The uncommon case is therefore never
// worse than the status quo, and the common case pays nothing.
//
// Truncating instead of spilling would be a security defect, not a trade: two
// distinct URLs sharing a truncated key would make one of them inherit the
// other's verdict.
const urlKeyScratch = 320

// appendParsedURLKey is normaliseParsedURL's core, APPENDING the lookup key to
// dst rather than returning a freshly allocated string. The gate, the
// canonicalisation and the key bytes are unchanged — see normaliseParsedURL
// above for why each gate condition is there, and the contract on
// CheckRequestURL for the equivalence claim this preserves.
//
// handled=false means the caller must use the string derivation; key is then
// nil. A handled=true result with a nil key is NormaliseURL's own ("", "")
// answer for a host that cannot be canonicalised or resolves to a private IP.
//
// The returned key ALIASES dst when it fits, so a caller must finish probing
// with it before reusing the buffer. CheckRequestURL's scratch is a local
// array used once, so that is structural there rather than a rule to remember.
func appendParsedURLKey(dst []byte, u *url.URL) (key []byte, host string, handled bool) {
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", false
	}
	if u.Opaque != "" || u.Host == "" || !hostRoundTripsPlainly(u.Host) {
		return nil, "", false
	}
	if u.Path != "" && u.Path[0] != '/' {
		return nil, "", false
	}
	host = canonicalHost(u.Hostname())
	if host == "" {
		return nil, "", true
	}
	// Exclude private / loopback IPs — verbatim from NormaliseURL, because a
	// lookup that skipped it would probe keys the feed never inserts and could
	// only ever start blocking traffic this check exists to leave alone.
	//
	// couldBeIPLiteral gates the call because net.ParseIP ALLOCATES on its
	// failure path, and an ordinary hostname is a failure — see its contract.
	if couldBeIPLiteral(host) {
		if ip := net.ParseIP(host); ip != nil && ssrf.PrivateIP(ip) {
			return nil, "", true
		}
	}
	// Byte-for-byte the concatenation this replaces:
	//
	//	strings.ToLower(u.Scheme) + "://" + host + strings.ToLower(u.Path)
	//
	// then strings.TrimRight(norm, "/"). strings.ToLower is kept rather than
	// folded into an ASCII byte loop: a path may carry non-ASCII UTF-8, for
	// which Unicode lowering is NOT the ASCII fold, and a key that disagreed
	// with the ingest side's spelling would silently stop matching a real feed
	// entry. ToLower returns its input unchanged — with no allocation — for the
	// already-lowercase case that dominates, so keeping the exact semantics
	// costs nothing on the common path.
	key = dst
	key = append(key, strings.ToLower(u.Scheme)...)
	key = append(key, "://"...)
	key = append(key, host...)
	key = append(key, strings.ToLower(u.Path)...)
	// TrimRight's trailing-slash strip. It cannot run past the host: host is
	// non-empty here and "://" precedes it, so the loop always halts inside the
	// path or at the authority's last byte.
	for len(key) > 0 && key[len(key)-1] == '/' {
		key = key[:len(key)-1]
	}
	return key, host, true
}

// couldBeIPLiteral reports whether s could possibly parse as an IP address. It
// exists because net.ParseIP allocates on its FAILURE path — netip.ParseAddr
// builds a parseAddrError for every string that is not an address — and the
// request path calls it to ask "is this destination an IP literal?" about a
// value that is almost always an ordinary hostname. Measured on a 4-core Xeon
// @ 2.10GHz: 45 ns and one 48-byte allocation per ordinary hostname, which
// this one byte scan takes to 1.5 ns and none.
//
// The same reasoning is already recorded one layer down, in
// internal/hostutil's NormalizeHostStrict fast path, which notes that
// "net.ParseIP allocates on its FAILURE path (it builds a netip parse error
// for every non-IP string)". This is that observation applied to the two call
// sites in this package.
//
// IT IS A SUPERSET, NEVER A FILTER. A false result means ParseIP would have
// returned nil, so skipping the call cannot change a verdict. Refusing a real
// address would be the opposite of an optimisation: a private-IP destination
// would stop being recognised as one and would start being probed against the
// feed, which is precisely what the exclusion above exists to prevent.
//
// The loop below therefore MIRRORS netip.ParseAddr's own dispatch loop,
// byte for byte, rather than reformulating it. ParseAddr scans for the first
// of '.', ':' and '%' and dispatches on which it finds; this function makes
// the same three decisions and answers "could the parser it picks succeed?":
//
//   - ':' first → ParseAddr calls parseIPv6. Admit, without judging the bytes
//     before it.
//   - '%' first → ParseAddr returns "missing IPv6 address". Refuse.
//   - '.' first → ParseAddr calls parseIPv4, whose parseIPv4Fields rejects
//     ("unexpected character") any byte that is not a digit or '.'. Admit iff
//     every byte is one of those.
//   - none of the three → ParseAddr falls out of its scan into "unable to
//     parse IP". Refuse.
//
// net.ParseIP is strictly narrower still (it also rejects a zone), which only
// widens the margin.
//
// A FIRST DRAFT OF THIS FUNCTION GOT IT WRONG, and in the dangerous direction:
// it refused at the first byte that was not a digit, a dot or a colon, on the
// reasoning that an IPv6 literal "contains a colon". It does — but its leading
// bytes are HEX digits, so "fe80::1" was refused and a link-local destination
// would have been handed to the feed. TestCouldBeIPLiteral_IsSupersetOfParseIP
// caught it before it shipped; that test, and FuzzCouldBeIPLiteral beside it,
// run against the real net.ParseIP, so a future toolchain that WIDENS the
// accepted syntax fails CI instead of silently making this a filter.
func couldBeIPLiteral(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ':':
			return true
		case '%':
			return false
		case '.':
			return allDigitsOrDots(s)
		}
	}
	return false
}

// allDigitsOrDots reports whether every byte of s is a decimal digit or '.' —
// the exact byte set netip's parseIPv4Fields accepts. Empty is vacuously true;
// couldBeIPLiteral only reaches it having already seen a '.'.
func allDigitsOrDots(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// hostRoundTripsPlainly reports whether an authority survives URL.String()'s
// percent-escaping and url.Parse's host re-validation unchanged: an ASCII
// reg-name of letters, digits, '.', '-' and '_', optionally followed by ":"
// and digits. None of those bytes is escaped by url's encodeHost, so the
// escape/unescape pair is the identity on them, and the port shape is exactly
// what url.parseHost accepts — so Parse cannot reject what String emitted.
//
// A bracketed IPv6 literal, a percent escape and any non-ASCII byte are
// deliberately excluded: not because they are wrong, but because proving the
// round trip for them costs more than the string path they fall back to.
//
// The port rule is load-bearing rather than cosmetic. An authority carrying a
// second colon ("a:b:c") passes a naive character scan, but url.parseHost
// REJECTS it — so the string path answers ("", "") while reading u.Hostname()
// directly would answer "a:b". url.Parse cannot produce such a Host, so the
// case is unreachable from the request path; the check is here so the
// equivalence claim holds for ANY *url.URL a caller hands in, not just one
// this process happened to parse.
func hostRoundTripsPlainly(h string) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_':
		case c == ':':
			// Everything after the first colon must be the port.
			for j := i + 1; j < len(h); j++ {
				if h[j] < '0' || h[j] > '9' {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return true
}

// CheckDomain looks up a bare hostname against the threat feed.
// Returns (isMalicious, sourceName).
func (tf *Feed) CheckDomain(domain string) (malicious bool, source string) {
	// Lock-free read view — see readView and the note in CheckURL.
	v := tf.readState()
	if !v.enabled {
		return false, ""
	}
	domain = normaliseDomain(domain)
	if domain == "" {
		return false, ""
	}

	e, ok := v.domains[domain]
	if !ok {
		return false, ""
	}
	if v.allowlist[domain] {
		// Suppressed by the allowlist — count the bypass (see CheckURL).
		tf.maskedHits.Add(1)
		return false, ""
	}
	return true, e.Source
}

// AllowlistMaskedTotal returns the cumulative count of domain-level threat
// hits suppressed by the domain allowlist since process start. A rising
// value means the allowlist is actively overriding live threat intel —
// worth an operator's attention (the exemption may be too broad, or an
// allowlisted platform is now hosting malware at the domain level).
func (tf *Feed) AllowlistMaskedTotal() int64 {
	return tf.maskedHits.Load()
}

// Enabled reports whether the feed is active. Lock-free: secscan calls it as a
// gate before CheckDomain/CheckURL, so it is on the same per-request path.
func (tf *Feed) Enabled() bool {
	return tf.readState().enabled
}

// Stats returns (totalEntries, lastSync, syncInterval) for monitoring.
func (tf *Feed) Stats() (int64, time.Time, time.Duration) {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.totalEntries.Load(), tf.lastSync, tf.syncInterval
}

// SyncStatus reports whether the most recent sync fetched every feed
// cleanly, the time of the last fully-successful sync (which may lag
// lastSync from Stats if recent attempts have been failing), and a
// summary of the most recent failure (empty when the last sync succeeded).
// lastSync updates on every attempt regardless of outcome, so relying on
// Stats alone lets a persistently-failing feed hide behind a
// perpetually-fresh timestamp.
func (tf *Feed) SyncStatus() (ok bool, lastSuccess time.Time, errSummary string) {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.lastSyncErr == "", tf.lastSuccess, tf.lastSyncErr
}

// ── Sync health ───────────────────────────────────────────────────────────────

// SyncOutcome is the result of one sync round, delivered to the observer
// registered by SetSyncObserver.
//
// FailedSources is the BOUNDED reason class — never a raw error string. See
// Feed.failedSources for why that distinction is load-bearing for the alert
// plane.
type SyncOutcome struct {
	OK                  bool
	FailedSources       string
	ConsecutiveFailures int
	LastSuccess         time.Time
	SyncInterval        time.Duration
	Entries             int64
}

// Health is a consistent snapshot of the feed's sync state, read by package
// main's health plane at scrape/diagnostics time.
type Health struct {
	// Configured is false until Init runs. Every surface reports "not
	// configured" rather than a zero in that case: a last-success of zero on a
	// node that never had the feed is indistinguishable from a node whose feed
	// has never once succeeded, and the two demand opposite operator actions.
	Configured  bool
	LastAttempt time.Time
	LastSuccess time.Time

	// LastRoundOK is the AUTHORITATIVE "is the feed syncing cleanly" signal:
	// it derives from the persisted lastSyncErr, so it survives a restart. Do
	// not substitute ConsecutiveFailures == 0 for it — that count is not
	// persisted, so after a restart from a failed-sync DB it reads zero while
	// the feed is known to be failing (PR #1305 review). It is the same value
	// SyncStatus() reports to the admin API, so the two surfaces agree.
	LastRoundOK bool

	ConsecutiveFailures int
	TotalFailures       int64
	FailedSources       string
	ErrSummary          string
	SyncInterval        time.Duration
	Entries             int64
}

// Health returns the current sync-health snapshot.
func (tf *Feed) Health() Health {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return Health{
		Configured:          tf.enabled,
		LastAttempt:         tf.lastSync,
		LastSuccess:         tf.lastSuccess,
		LastRoundOK:         tf.lastSyncErr == "",
		ConsecutiveFailures: tf.consecutiveFailures,
		TotalFailures:       tf.totalFailures.Load(),
		FailedSources:       tf.failedSources,
		ErrSummary:          tf.lastSyncErr,
		SyncInterval:        tf.syncInterval,
		Entries:             tf.totalEntries.Load(),
	}
}

// syncObserver receives every completed sync round. Published once at startup
// by package main (threatfeed_health.go), which owns the alert/metric plane —
// internal/* cannot import package main (ADR-0003), so this is the seam.
//
// A round is reported whether it succeeded or failed, because the RECOVERY
// edge matters as much as the failure edge: the health plane clears its
// degraded state on OBSERVED evidence (a clean round), never on elapsed time.
var syncObserver atomic.Pointer[func(SyncOutcome)]

// writeFile is saveToDisk's durable write, swappable ONLY for fault injection
// and ordering in package-internal tests. Production is always
// fileutil.AtomicWrite.
var writeFile = fileutil.AtomicWrite

// SetSyncObserver publishes the sync observer. A nil fn clears it.
func SetSyncObserver(fn func(SyncOutcome)) {
	if fn == nil {
		syncObserver.Store(nil)
		return
	}
	syncObserver.Store(&fn)
}

// notifySyncObserver delivers an outcome, panic-contained.
//
// Containment here is not decoration: the observer is package main's alert and
// metric plane, and a panic in it would otherwise be charged to the feed round
// by the scheduler's own recover — turning an observability bug into a feed
// that backs off and reports itself unhealthy. The observability plane must
// never be able to break the thing it observes.
//
// The observer MUST NOT call back into Sync (directly or transitively); the
// production observer only records state and fires an alert.
func notifySyncObserver(outcome SyncOutcome) {
	fn := syncObserver.Load()
	if fn == nil {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			obs.Warnf("ThreatFeed: sync observer panicked (recovered): %s", obs.Sanitize(fmt.Sprint(v)))
		}
	}()
	(*fn)(outcome)
}

// defaultDomainAllowlist seeds the threat-feed domain allowlist with popular
// hosting platforms where user-uploaded content is common. A single malicious
// file on these domains must NOT block the entire domain; only the specific
// URL is recorded. Admins can add/remove entries at runtime via the API.
var defaultDomainAllowlist = []string{
	"github.com", "raw.githubusercontent.com", "gist.githubusercontent.com",
	"objects.githubusercontent.com", "gitlab.com", "bitbucket.org",
	"drive.google.com", "docs.google.com", "storage.googleapis.com",
	"s3.amazonaws.com", "dropbox.com", "dl.dropboxusercontent.com",
	"onedrive.live.com", "1drv.ms", "cdn.discordapp.com", "discord.com",
	"mediafire.com", "mega.nz", "transfer.sh", "pastebin.com",
	"catbox.moe", "files.catbox.moe", "archive.org", "web.archive.org",
	"cdn.jsdelivr.net", "unpkg.com",
}

// cloneAllowlist returns a mutable copy of src (never nil), so an allowlist
// edit can be applied to a fresh map and swapped in rather than written into
// the map a published readView is already serving. See readView.
func cloneAllowlist(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src)+1)
	for d, on := range src {
		out[d] = on
	}
	return out
}

// DomainAllowlisted reports whether a domain is on the threat-feed allowlist
// (domain-level blocking skipped; URL-level blocking still applies).
func (tf *Feed) DomainAllowlisted(domain string) bool {
	domain = normaliseDomain(domain)
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.domainAllowlist[domain]
}

// DomainAllowlist returns the current allowlist entries sorted.
func (tf *Feed) DomainAllowlist() []string {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.sortedAllowlistLocked()
}

// DomainAllowlistForPublish returns the sorted allowlist and whether it is
// authoritative, read under ONE lock (CLU-010): restored from a database
// that recorded it as set, or changed in this process. The seeded defaults
// are not: a control plane publishes them as absent, so data planes keep
// their own allowlist (a fresh one seeds the same defaults).
//
// It also observes only COMPLETED adoptions: it takes adoptMu, which
// AdoptAllowlistSeed holds across assert → save → rollback, so a capture can
// never publish the seeded defaults as authority whose save then fails and is
// taken back. Lock order adoptMu → mu. Never call it while holding adoptMu.
func (tf *Feed) DomainAllowlistForPublish() ([]string, bool) {
	tf.adoptMu.Lock()
	defer tf.adoptMu.Unlock()
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.sortedAllowlistLocked(), tf.allowlistAuth
}

func (tf *Feed) sortedAllowlistLocked() []string {
	out := make([]string, 0, len(tf.domainAllowlist))
	for d := range tf.domainAllowlist {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// defaultAllowlistSet is the seeded default allowlist as a fresh set.
func defaultAllowlistSet() map[string]bool {
	out := make(map[string]bool, len(defaultDomainAllowlist))
	for _, d := range defaultDomainAllowlist {
		out[d] = true
	}
	return out
}

// sameAllowlist reports whether a and b hold the same domains.
func sameAllowlist(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for d, on := range a {
		if on != b[d] {
			return false
		}
	}
	return true
}

// normalisedAllowlist is domains as an allowlist set (normalised, blanks dropped).
func normalisedAllowlist(domains []string) map[string]bool {
	next := make(map[string]bool, len(domains))
	for _, d := range domains {
		d = normaliseDomain(d)
		if d != "" {
			next[d] = true
		}
	}
	return next
}

// SetDomainAllowlist replaces the entire allowlist and persists to disk.
func (tf *Feed) SetDomainAllowlist(domains []string) error {
	next := normalisedAllowlist(domains)
	return tf.mutateAllowlist(func(map[string]bool) map[string]bool { return next }, false)
}

// SetDomainAllowlistFromPeer is SetDomainAllowlist for an allowlist received
// in a peer's configuration snapshot.
// A non-nil list in a peer's configuration snapshot (the cluster leader's,
// or an HA peer's) IS the leader's authority: the leader publishes only
// proven lists and sends an unproven one as absent. So this install asserts
// authority even when the contents equal this node's own unproven seed — an
// HA standby holding the same seed as a list the leader adopted must, once
// promoted, publish it. Only the snapshot-apply path calls it; a local
// rollback or import keeps the "only a change proves" rule (CLU-010 R1).
func (tf *Feed) SetDomainAllowlistFromPeer(domains []string) error {
	next := normalisedAllowlist(domains)
	return tf.mutateAllowlist(func(map[string]bool) map[string]bool { return next }, true)
}

// AddDomainAllowlist adds a domain to the allowlist and persists.
func (tf *Feed) AddDomainAllowlist(domain string) error {
	domain = normaliseDomain(domain)
	if domain == "" {
		return nil
	}
	return tf.mutateAllowlist(func(next map[string]bool) map[string]bool {
		next[domain] = true
		return next
	}, false)
}

// RemoveDomainAllowlist removes a domain from the allowlist and persists.
func (tf *Feed) RemoveDomainAllowlist(domain string) error {
	domain = normaliseDomain(domain)
	return tf.mutateAllowlist(func(next map[string]bool) map[string]bool {
		delete(next, domain)
		return next
	}, false)
}

// mutateAllowlist is the ONE mutation path of the domain allowlist
// (SetDomainAllowlist, AddDomainAllowlist, RemoveDomainAllowlist) and the one
// place it is proven (CLU-010): change gets a private copy of the current
// allowlist and returns the new one, and the authority is asserted only when
// it differs (R1: the seed set to itself, adding a present domain or
// removing an absent one leaves an unproven allowlist unproven, so it is
// still written as null and published as absent), in the critical section
// that installs it, before the save.
//
// Copy-then-swap, NOT an in-place edit: the live map is aliased by the
// published readView that CheckDomain/CheckURL read without a lock, so
// writing into it would be a data race against every in-flight request.
// Allowlist edits are admin-rate, the map is tens of entries.
//
// peer (SetDomainAllowlistFromPeer) asserts the authority whatever the
// contents: a peer's allowlist is the leader's authority as sent.
func (tf *Feed) mutateAllowlist(change func(next map[string]bool) map[string]bool, peer bool) error {
	tf.mu.Lock()
	next := change(cloneAllowlist(tf.domainAllowlist))
	if peer || !sameAllowlist(tf.domainAllowlist, next) {
		tf.allowlistAuth = true
		tf.allowlistRev++
	}
	tf.domainAllowlist = next
	tf.markLocked()
	tf.publishLocked()
	tf.mu.Unlock()
	if tf.dbPath != "" {
		if err := tf.saveToDisk(); err != nil {
			obs.Printf("ThreatFeed: save allowlist failed: %v", err)
			return err
		}
	}
	return nil
}

// AdoptAllowlistSeed makes the current, unproven allowlist (the seeded
// defaults) authority as it stands (CLU-010 seeded-configuration adoption)
// and persists it through the ordinary database save, which then writes it
// with domain_allowlist_proven. check runs under the feed's lock with the
// sorted allowlist; its error refuses the adoption unchanged (the caller's
// content fence). It reports false, with no error, when the allowlist is
// already authority (nothing to adopt). A failed save takes the authority
// back, unless the allowlist changed in the meantime (that change proved
// it), and returns the save's error; the database stays marked ahead until
// a later save lands (errs toward "not durable"). With no database the
// adoption holds in memory. The whole transaction runs under adoptMu, so a
// capture (DomainAllowlistForPublish) sees only its outcome.
func (tf *Feed) AdoptAllowlistSeed(check func(current []string) error) (bool, error) {
	tf.adoptMu.Lock()
	defer tf.adoptMu.Unlock()
	tf.mu.Lock()
	if tf.allowlistAuth {
		tf.mu.Unlock()
		return false, nil
	}
	if err := check(tf.sortedAllowlistLocked()); err != nil {
		tf.mu.Unlock()
		return false, err
	}
	tf.allowlistAuth = true
	rev := tf.allowlistRev
	tf.markLocked()
	dbPath := tf.dbPath
	tf.mu.Unlock()
	if dbPath == "" {
		return true, nil
	}
	err := tf.saveToDiskLocked()
	if err == nil || errors.Is(err, fileutil.ErrReplacedNotSynced) {
		return true, nil
	}
	tf.mu.Lock()
	if tf.allowlistRev == rev {
		tf.allowlistAuth = false
	}
	tf.mu.Unlock()
	return false, err
}

// ── Feed fetching ─────────────────────────────────────────────────────────────

// fetchTextFeed downloads a plain-text URL list (one URL per line; lines
// beginning with '#' are comments) and populates the urls and domains maps.
// Allowlisted domains are still recorded as threat intel; the allowlist only
// masks domain-level blocking at lookup time so removal re-enables the block
// immediately without waiting for another sync.
//
// A method (pre-extraction it was a package function reading the
// globalThreatFeed singleton for the allowlist check): the only caller is
// Sync on the same instance, so behavior is unchanged.
func (tf *Feed) fetchTextFeed(ctx context.Context, feedURL, source string, urls, domains map[string]entry) (count, status int, err error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, &fetchError{class: classNetwork, detail: "HTTP GET", cause: err}
	}
	if refusedInTest(feedURL) {
		return 0, 0, &fetchError{class: classNetwork, detail: "requests to a supplier are refused in a test binary"}
	}
	client := &http.Client{Timeout: feedHTTPTimeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, http.NoBody)
	if err != nil {
		return 0, 0, &fetchError{class: classInvalid, detail: "build request", cause: err}
	}
	req.Header.Set("User-Agent", feedUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, &fetchError{class: classNetwork, detail: "HTTP GET", cause: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// The host only: the path of an authenticated export is the key.
		return 0, resp.StatusCode, &fetchError{class: classifyStatus(resp.StatusCode), status: resp.StatusCode,
			detail: fmt.Sprintf("HTTP %d from %s", resp.StatusCode, req.URL.Host)}
	}

	now := time.Now()
	sc := bufio.NewScanner(&boundedReader{r: resp.Body, what: "feed body", limit: maxFeedBodyBytes})
	for sc.Scan() && count < maxFeedLines {
		// One URL per line, or a CSV row in which one field is the URL.
		line := feedLineURL(sc.Text())
		if line == "" {
			continue
		}
		normURL, host := NormaliseURL(line)
		if normURL == "" || host == "" {
			continue
		}
		e := entry{Source: source, AddedAt: now}
		urls[normURL] = e
		domains[host] = e
		count++
	}
	if err := sc.Err(); err != nil {
		return count, resp.StatusCode, &fetchError{class: classInvalid, status: resp.StatusCode, detail: "read body", cause: err}
	}
	return count, resp.StatusCode, nil
}

// NormaliseURL parses a raw URL string into a canonical lookup key
// (scheme + host + path, no query or fragment) and the bare hostname.
// Returns ("", "") for invalid, private-IP, or non-HTTP(S) entries.
func NormaliseURL(raw string) (norm, host string) {
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		// Some feeds omit the scheme; default to http.
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = canonicalHost(u.Hostname())
	if host == "" {
		return "", ""
	}
	// Exclude private / loopback IPs (likely scanner artefacts in the feed).
	// Gated by couldBeIPLiteral for the same reason as in appendParsedURLKey:
	// ParseIP allocates to report that an ordinary hostname is not an address.
	// This site is BOTH the fallback for a URL shape the fast path declines and
	// the ingest path, which runs it once per feed row — ~100k times per sync
	// round for urlhaus alone.
	if couldBeIPLiteral(host) {
		if ip := net.ParseIP(host); ip != nil && ssrf.PrivateIP(ip) {
			return "", ""
		}
	}
	// Canonical form: scheme://host/path  (query and fragment stripped)
	norm = strings.ToLower(u.Scheme) + "://" + host + strings.ToLower(u.Path)
	norm = strings.TrimRight(norm, "/")
	return norm, host
}

func normaliseDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		u, err := url.Parse(domain)
		if err != nil || u.Host == "" {
			return ""
		}
		domain = u.Host
	} else if strings.Contains(domain, "/") {
		// URL- or path-shaped input MUST yield a host. Falling through
		// to canonicalHost with the raw string would mint an unmatchable
		// key like "10.0.0.1/24" — a silent no-op security exception
		// that persists, syncs to DPs, and is counted in the audit.
		_, host := NormaliseURL(domain)
		if host == "" {
			return ""
		}
		domain = host
	}
	return canonicalHost(domain)
}

func canonicalHost(host string) string {
	host = hostutil.StripHostPort(strings.ToLower(strings.TrimSpace(host)))
	return hostutil.NormalizeHost(host)
}

// ── Persistence ───────────────────────────────────────────────────────────────

func (tf *Feed) loadFromDisk(path string) error {
	data, err := os.ReadFile(path) // #nosec G304 -- admin-configured path
	if os.IsNotExist(err) {
		return nil // no DB yet; normal on first run
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var db feedDB
	if err := json.Unmarshal(data, &db); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if db.URLs == nil {
		db.URLs = make(map[string]entry)
	}
	if db.Domains == nil {
		db.Domains = make(map[string]entry)
	}
	// Re-canonicalize legacy keys (one-time upgrade cost, load only). DBs
	// written before host canonicalization (IDNA/punycode, trailing dots)
	// carry keys the canonicalized lookups in CheckURL/CheckDomain would
	// no longer match — without this rekey those entries silently stop
	// blocking until the next feed sync rewrites the maps. A key that
	// fails canonicalization keeps its original form (fail-safe: the
	// entry is retained and matches exactly as it did before).
	urls := make(map[string]entry, len(db.URLs))
	for k, v := range db.URLs {
		if nk, _ := NormaliseURL(k); nk != "" {
			urls[nk] = v
		} else {
			urls[k] = v
		}
	}
	domains := make(map[string]entry, len(db.Domains))
	for k, v := range db.Domains {
		if nk := normaliseDomain(k); nk != "" {
			domains[nk] = v
		} else {
			domains[k] = v
		}
	}

	tf.mu.Lock()
	tf.urls = urls
	tf.domains = domains
	tf.lastSync = db.LastSync
	tf.lastSyncErr = db.LastSyncErr
	tf.sourceRecords = db.Sources
	// A DB written by a FAILED sync persists lastSyncErr but carries no failure
	// COUNT (consecutiveFailures is deliberately not persisted — the true run
	// length across restarts is unknowable). Restoring zero would report the
	// node as syncing cleanly until the next scheduled round, which on a 6 h
	// cadence is hours of a green gauge over a feed we know last failed. One is
	// the honest lower bound: at least one round failed, and that is exactly
	// what the persisted error says. Caught in review on PR #1305.
	if db.LastSyncErr != "" {
		tf.consecutiveFailures = 1
	}
	switch {
	case !db.LastSuccess.IsZero():
		tf.lastSuccess = db.LastSuccess
	case db.LastSyncErr == "":
		// Legacy DB (saved before LastSuccess existed) or a DB saved by a
		// clean sync before this field was ever set: LastSync IS the last
		// success, so back-fill it rather than reporting "never synced".
		tf.lastSuccess = db.LastSync
	}
	tf.restoreAllowlistLocked(&db)
	tf.publishLocked()
	tf.mu.Unlock()
	// Count the post-rekey map, not db.URLs — rekey collisions (a legacy
	// Unicode key alongside its punycode twin) shrink the map.
	tf.totalEntries.Store(int64(len(urls)))

	obs.Printf("ThreatFeed: loaded %d URLs from %s (last sync: %s)",
		len(urls), path, db.LastSync.Format(time.RFC3339))
	return nil
}

// restoreAllowlistLocked restores the persisted allowlist (tf.mu held for
// writing). The guard keys on nil, not len()==0, so an admin-cleared
// explicit-empty `[]` (saved as
// `"domain_allowlist": []` per the no-omitempty tag) replaces the
// seeded defaults — i.e. the admin's clear survives restart. A nil
// value (field absent: legacy save from before the omitempty fix, or
// any pre-allowlist DB shape) is treated as "keep the seeded
// defaults", preserving backward compatibility. Mirrors the
// nil-vs-empty contract used by the rollback-surface stores
// (CategoryGroups / URLCategories / RateLimitExempt).
//
// Provenance (CLU-010): a list this build wrote is proven by its marker
// (an unproven allowlist is written as null and keeps the seed). A list
// an earlier build wrote carries no marker; those builds persisted the
// seeded defaults with every sync, so a list holding exactly the
// defaults is the seed and stays unproven, any other list is an
// operator's.
func (tf *Feed) restoreAllowlistLocked(db *feedDB) {
	if db.DomainAllowlist == nil {
		return
	}
	tf.domainAllowlist = make(map[string]bool, len(db.DomainAllowlist))
	for _, d := range db.DomainAllowlist {
		if d = normaliseDomain(d); d != "" {
			tf.domainAllowlist[d] = true
		}
	}
	tf.allowlistAuth = db.DomainAllowlistProven || !sameAllowlist(tf.domainAllowlist, defaultAllowlistSet())
	tf.allowlistRev++
}

// saveToDisk writes the feed database. It takes adoptMu first, so no
// ordinary save lands while an allowlist adoption's outcome is pending (see
// adoptMu). Callers hold none of the feed's locks.
func (tf *Feed) saveToDisk() error {
	tf.adoptMu.Lock()
	defer tf.adoptMu.Unlock()
	return tf.saveToDiskLocked()
}

// saveToDiskLocked is saveToDisk's body. The caller holds adoptMu (never
// saveMu or mu): AdoptAllowlistSeed calls it directly.
func (tf *Feed) saveToDiskLocked() error {
	tf.saveMu.Lock()
	defer tf.saveMu.Unlock()
	tf.mu.RLock()
	allowlist := make([]string, 0, len(tf.domainAllowlist))
	for d := range tf.domainAllowlist {
		allowlist = append(allowlist, d)
	}
	sort.Strings(allowlist)
	// The persisted `domains` key keeps its pre-masking meaning — "hosts
	// a lookup may block" — so currently-allowlisted hosts are filtered
	// OUT on disk. Older binaries have no lookup-time allowlist mask;
	// persisting masked hosts would make a binary rollback hard-block
	// allowlisted platforms (github.com etc. routinely appear in
	// URLhaus). The in-memory map retains them, so while this process
	// lives, removing an allowlist entry re-blocks immediately; across a
	// restart the masked intel is rebuilt by the next sync/import.
	domains := make(map[string]entry, len(tf.domains))
	for d, e := range tf.domains {
		if !tf.domainAllowlist[d] {
			domains[d] = e
		}
	}
	db := feedDB{
		LastSync:    tf.lastSync,
		LastSuccess: tf.lastSuccess,
		LastSyncErr: tf.lastSyncErr,
		// A private copy: the document is marshalled after the lock is
		// released, and recordAttempt writes this map under the lock.
		Sources: maps.Clone(tf.sourceRecords),
		URLs:    tf.urls,
		Domains: domains,
	}
	// An unproven (seeded) allowlist is never persisted (CLU-010): null keeps
	// the seed on the next start, in this build and in older ones alike.
	if tf.allowlistAuth {
		db.DomainAllowlist, db.DomainAllowlistProven = allowlist, true
	}
	path, gens := tf.dbPath, tf.gens
	gen := gens.Capture(path)
	tf.mu.RUnlock()

	data, err := json.Marshal(db)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	// Bucket-4 durability hardening: fileutil.AtomicWrite gives unique
	// tmp + chmod + fsync(file) + rename + best-effort fsync(parent
	// dir) — replaces the previous os.WriteFile+os.Rename which was
	// atomic-via-rename but NOT fsynced (P6.2 SC-4).
	if err := writeFile(path, data, 0o600); err != nil {
		return err
	}
	gens.Saved(path, gen)
	return nil
}

// Save is the caller-facing wrapper around saveToDisk. Used by paths
// like applyConfigSnapshot that mutate via ImportFeedData — which
// does NOT auto-persist (unlike SetDomainAllowlist /
// AddDomainAllowlist / RemoveDomainAllowlist which call saveToDisk
// internally). Errors are logged, not returned, to match the
// void-Save convention of the other Bucket-1 snapshot stores
// (policyStore, globalProfileStore, etc.).
func (tf *Feed) Save() {
	if tf.dbPath == "" {
		return
	}
	if err := tf.saveToDisk(); err != nil {
		obs.Printf("ThreatFeed: Save failed: %v", err)
	}
}

// ExportURLs returns a copy of the URL threat map as url→unix-timestamp.
// Used by the Control Plane to include feed data in config sync.
func (tf *Feed) ExportURLs() map[string]int64 {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	out := make(map[string]int64, len(tf.urls))
	for u, e := range tf.urls {
		out[u] = e.AddedAt.Unix()
	}
	return out
}

// ExportDomains returns a copy of the domain threat map as domain→unix-timestamp.
// Used by the Control Plane to include feed data in config sync.
//
// Currently-allowlisted hosts are excluded: the ThreatFeedDomains wire field
// keeps its pre-masking meaning ("hosts a lookup may block") because DP nodes
// running an older binary have no lookup-time allowlist mask — exporting
// masked hosts would make a mixed-version rolling upgrade (new CP, old DPs)
// hard-block allowlisted platforms fleet-wide. New DPs lose nothing: their
// own allowlist (synced separately) masks these hosts at lookup anyway.
func (tf *Feed) ExportDomains() map[string]int64 {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	out := make(map[string]int64, len(tf.domains))
	for d, e := range tf.domains {
		if tf.domainAllowlist[d] {
			continue
		}
		out[d] = e.AddedAt.Unix()
	}
	return out
}

// sourceClusterSync stamps entries received from the Control Plane config
// sync. It is deliberately NOT a local fetch source (see sourceURLhaus):
// that is what makes those entries survive local syncs (carryForward).
const sourceClusterSync = "cluster-sync"

// importURLs builds a URL table from a Control Plane map (url → unix added_at).
func importURLs(urls map[string]int64) map[string]entry {
	out := make(map[string]entry, len(urls))
	for u, ts := range urls {
		// Re-canonicalize keys from an older CP (Unicode hosts, trailing
		// dots) so exact-URL entries stay reachable by the canonicalized
		// CheckURL lookup; keep the original key when canonicalization
		// fails (fail-safe, mirrors loadFromDisk).
		if nu, _ := NormaliseURL(u); nu != "" {
			u = nu
		}
		out[u] = entry{Source: sourceClusterSync, AddedAt: time.Unix(ts, 0)}
	}
	return out
}

// importDomains builds a domain table from a Control Plane map.
func importDomains(domains map[string]int64) map[string]entry {
	out := make(map[string]entry, len(domains))
	for d, ts := range domains {
		d = normaliseDomain(d)
		if d == "" {
			continue
		}
		out[d] = entry{Source: sourceClusterSync, AddedAt: time.Unix(ts, 0)}
	}
	return out
}

// ImportFeedData replaces the in-memory URL and domain maps with data received
// from the Control Plane config sync. Each value is a unix timestamp (added_at).
// The source is set to "cluster-sync" to distinguish from direct feed downloads.
// Both maps are replaced; a nil map is an empty one (ImportFeedData(nil, nil)
// clears the feed). Snapshots from a CP without the presence marker use this.
func (tf *Feed) ImportFeedData(urls map[string]int64, domains map[string]int64) {
	tf.installClusterFeed(importURLs(urls), importDomains(domains))
}

// ApplyControlPlaneFeed installs the threat maps of a presence-explicit
// Control Plane snapshot (CLU-010 amendment): each map is applied on its
// own. A nil map is absent — that map keeps its current entries; a non-nil
// map replaces it, and an empty one clears it. Entries are stamped
// "cluster-sync" like ImportFeedData's. Both nil changes nothing.
func (tf *Feed) ApplyControlPlaneFeed(urls, domains map[string]int64) {
	if urls == nil && domains == nil {
		return
	}
	var newURLs, newDomains map[string]entry
	if urls != nil {
		newURLs = importURLs(urls)
	}
	if domains != nil {
		newDomains = importDomains(domains)
	}
	tf.installClusterFeed(newURLs, newDomains)
}

// installClusterFeed swaps in the given replacement tables (a nil one keeps
// the current table) and republishes the read view. The replacements are
// fresh maps no published view references (copy-then-swap; see readView).
func (tf *Feed) installClusterFeed(newURLs, newDomains map[string]entry) {
	tf.mu.Lock()
	if newURLs != nil {
		tf.urls = newURLs
	}
	if newDomains != nil {
		tf.domains = newDomains
	}
	entries := int64(len(tf.urls))
	tf.markLocked()
	tf.lastSync = time.Now()
	tf.publishLocked()
	tf.mu.Unlock()
	tf.totalEntries.Store(entries)
}

// ── Test support ──────────────────────────────────────────────────────────────

// SeedForTest inserts URL and domain entries directly (value = source name),
// replacing the whitebox map pokes package main's integration tests used
// pre-extraction. AddedAt is stamped now; totalEntries tracks the URL count.
func (tf *Feed) SeedForTest(urls, domains map[string]string) {
	now := time.Now()
	tf.mu.Lock()
	// Copy-then-swap, matching the readView contract the production writers
	// obey — an in-place insert into the map a published view already serves
	// would race any concurrent lookup (and the race detector would say so).
	newURLs := make(map[string]entry, len(tf.urls)+len(urls))
	for u, e := range tf.urls {
		newURLs[u] = e
	}
	for u, src := range urls {
		newURLs[u] = entry{Source: src, AddedAt: now}
	}
	newDomains := make(map[string]entry, len(tf.domains)+len(domains))
	for d, e := range tf.domains {
		newDomains[d] = e
	}
	for d, src := range domains {
		newDomains[d] = entry{Source: src, AddedAt: now}
	}
	tf.urls = newURLs
	tf.domains = newDomains
	total := int64(len(tf.urls))
	tf.publishLocked()
	tf.mu.Unlock()
	tf.totalEntries.Store(total)
}

// SeedSyncSuccessForTest records a clean sync round at t, without performing
// any fetch. Test support for package main's staleness plane, which reads this
// feed's Health() snapshot: driving it through a real Sync would require two
// reachable third-party origins and a 60-second-per-feed timeout budget.
func (tf *Feed) SeedSyncSuccessForTest(t time.Time) {
	tf.mu.Lock()
	tf.lastSync = t
	tf.lastSuccess = t
	tf.lastSyncErr = ""
	tf.failedSources = ""
	tf.consecutiveFailures = 0
	tf.mu.Unlock()
}

// SeedSyncFailureForTest records a failed sync round with the given bounded
// source class. Counterpart to SeedSyncSuccessForTest.
func (tf *Feed) SeedSyncFailureForTest(failedSources string) {
	tf.mu.Lock()
	tf.lastSyncErr = "seeded test failure"
	tf.failedSources = failedSources
	tf.consecutiveFailures++
	tf.totalFailures.Add(1)
	tf.mu.Unlock()
}

// republishForTest re-publishes the read view after a whitebox field poke —
// an in-package test assigning tf.urls / tf.domains / tf.enabled directly
// instead of going through a mutator. Production code never needs it: every
// mutator publishes for itself before releasing tf.mu.
func (tf *Feed) republishForTest() {
	tf.mu.Lock()
	tf.publishLocked()
	tf.mu.Unlock()
}

// DBPath returns the persistence path ("" = feed data lives in memory only).
func (tf *Feed) DBPath() string {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.dbPath
}

// SetDBPathForTest swaps the persistence path and returns the previous one.
// Test support for main-side durability tests that point the process-wide
// feed at a temp dir; pair the restore with ImportFeedData(nil, nil) to
// clear seeded data.
func (tf *Feed) SetDBPathForTest(path string) (old string) {
	tf.mu.Lock()
	old = tf.dbPath
	tf.dbPath = path
	tf.mu.Unlock()
	return old
}

// SetEnabledForTest toggles the feed's enabled flag and returns the previous
// value. Test support for main-side tests that assert CheckURL/CheckDomain
// verdicts on the process-wide feed: outside tests the flag is only set by
// Init, so a test that needs positive verdicts must enable the feed itself
// (and restore the old value in cleanup) instead of depending on whether an
// earlier test happened to run Init — that ordering dependence is exactly
// what the shuffle/determinism gate flags.
func (tf *Feed) SetEnabledForTest(enabled bool) (old bool) {
	tf.mu.Lock()
	old = tf.enabled
	tf.enabled = enabled
	tf.publishLocked()
	tf.mu.Unlock()
	return old
}

// boundedReader fails the read once more than limit bytes have been consumed,
// naming which budget was spent. io.LimitReader is deliberately not used: it
// reports a spent budget as a clean io.EOF, which bufio.Scanner reports as a
// complete body — so an overrun would be recorded as a successful short feed
// and would reset this feed's retry ladder.
// errBudgetExceeded marks a spent byte budget, so a caller can tell an origin
// that overran its budget from a transport that simply ended.
var errBudgetExceeded = errors.New("feed byte budget exceeded")

type boundedReader struct {
	r     io.Reader
	what  string
	limit int64
	read  int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.read > b.limit {
		return 0, b.exceeded()
	}
	if b.read == b.limit {
		return b.probeBoundary()
	}
	if over := b.read + int64(len(p)) - b.limit; over > 0 {
		p = p[:int64(len(p))-over]
	}
	n, err := b.r.Read(p)
	b.read += int64(n)
	return n, err
}

// probeBoundary decides a spent budget by evidence rather than by position. A
// body of EXACTLY limit bytes is within budget, but its final read need not
// carry io.EOF: a chunked response that flushes its last payload before the
// terminating chunk returns the data with a nil error and io.EOF only on the
// next call. Treating that next call as an overrun rejected a valid feed at
// the boundary on every round (Codex review, PR #1796). So read ONE more byte:
// a clean io.EOF is a complete body, a real byte is the overrun, and any other
// outcome (a transport error, or a no-progress (0, nil)) is passed through.
func (b *boundedReader) probeBoundary() (int, error) {
	var one [1]byte
	n, err := b.r.Read(one[:])
	if n > 0 {
		b.read += int64(n)
		return 0, b.exceeded()
	}
	return 0, err
}

func (b *boundedReader) exceeded() error {
	return fmt.Errorf("%s exceeded its %d-byte budget: %w", b.what, b.limit, errBudgetExceeded)
}

// maxFeedBodyBytes bounds the BYTES, which maxFeedLines does not. maxFeedLines
// is a real retention bound and this loop was never the memory risk its
// siblings were (CHAOS-109 corrects CHAOS-108 §8.3, which lumped all three
// loops together as unbounded) — but the accept loop `continue`s on blank and
// '#' lines WITHOUT charging the counter, so a body of nothing but comments is
// scanned for the full feedHTTPTimeout while the cap never advances. That costs
// CPU and bandwidth, not heap, so this budget is a work bound rather than a
// memory bound. 64 MiB is ~20x the largest published URLhaus/OpenPhish export.
//
// var, not const, so the bound gate can lower it; production never assigns it.
var maxFeedBodyBytes int64 = 64 << 20
