package threatfeed

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/obs"
)

// Sources is the operator's choice of which third-party lists this node
// fetches, and the credential one of them requires.
//
// The zero value is NOT the default: DefaultSources is. Both lists default to
// on because that is what every existing installation runs today, and a
// software update must not silently remove a protection. Turning a list off is
// the operator's explicit act.
type Sources struct {
	URLhaus   bool
	OpenPhish bool
	// URLhausAuthKey is the operator's own abuse.ch Auth-Key. Empty means the
	// node requests the legacy credential-less export, as it always has.
	URLhausAuthKey string
}

// DefaultSources is the behaviour of a node on which nobody chose.
func DefaultSources() Sources { return Sources{URLhaus: true, OpenPhish: true} }

// urlHausAuthExport is the authenticated export abuse.ch documents publicly
// (urlhaus.abuse.ch/api, "you must include your Auth-Key in the URL"). The
// key is a path segment, so every string derived from this URL is a secret
// until redactSecret has been applied to it.
const (
	urlHausAuthExportPrefix = "https://urlhaus-api.abuse.ch/v2/files/exports/"
	urlHausAuthExportSuffix = "/recent.csv"
	redactedMark            = "[auth-key]"
)

// Source states reported by SourceStatuses.
const (
	StateDisabled      = "disabled"       // the operator turned the list off
	StateNeverSynced   = "never_synced"   // on, and no fetch has succeeded in this node's records
	StateHealthy       = "healthy"        // the last fetch succeeded and is within the staleness bound
	StateStale         = "stale"          // the last success is older than the staleness bound
	StateAccessRefused = "access_refused" // the supplier refused the request (credential missing, wrong or expired)
	StateFailing       = "failing"        // the last fetch failed for another reason
)

// Failure classes: a bounded vocabulary, safe for alerts and metrics.
const (
	classOK            = ""
	classAccessRefused = "access_refused" // HTTP 401, 403, 410
	classRateLimited   = "rate_limited"   // HTTP 429
	classHTTP          = "http_error"     // any other non-200
	classNetwork       = "network"        // DNS, connect, TLS, timeout
	classEmpty         = "empty"          // HTTP 200 with no usable entry
	classInvalid       = "invalid"        // a body that could not be read to the end
	// classChoiceUnreadable is not a fetch outcome: it is why this node made
	// no attempt at all. The saved choice of lists could not be read, so it
	// requests none of them (see RefuseSources).
	classChoiceUnreadable = "choice_unreadable"
)

// staleFactor matches the health plane: a list is stale once its last success
// is this many sync intervals old.
const staleFactor = 2

// sourceRecord is one list's sync history. Guarded by Feed.mu.
type sourceRecord struct {
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	// Class is the failure class of the most recent attempt ("" = clean).
	Class string `json:"class,omitempty"`
	// HTTPStatus is the status of the most recent attempt (0 = no response).
	HTTPStatus int `json:"http_status,omitempty"`
	// Entries is how many entries the last clean fetch delivered.
	Entries int `json:"entries,omitempty"`
}

// SourceStatus is one list's state as the admin API reports it. It carries no
// URL and no error text: the URL of an authenticated export embeds the key.
type SourceStatus struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	HTTPStatus  int       `json:"http_status,omitempty"`
	LastAttempt time.Time `json:"last_attempt"`
	LastSuccess time.Time `json:"last_success"`
	// Entries is what the node holds from this list right now, which after a
	// failed fetch is the last-known-good copy.
	Entries       int  `json:"entries"`
	Authenticated bool `json:"authenticated"`
}

// fetchError is a classified fetch failure. Its text never contains a URL.
type fetchError struct {
	class  string
	status int
	detail string
	cause  error
}

func (e *fetchError) Error() string {
	if e.cause != nil {
		return e.detail + ": " + e.cause.Error()
	}
	return e.detail
}

func (e *fetchError) Unwrap() error { return e.cause }

func classifyStatus(status int) string {
	switch status {
	case 401, 403, 410:
		return classAccessRefused
	case 429:
		return classRateLimited
	}
	return classHTTP
}

func classOf(err error) (class string, status int) {
	var fe *fetchError
	if errors.As(err, &fe) {
		return fe.class, fe.status
	}
	return classInvalid, 0
}

// redactSecret removes every form of the secret from s: verbatim and
// URL-escaped. net/http's errors quote the request URL, so every error and
// log line built from an authenticated request passes through here.
func redactSecret(s, secret string) string {
	if secret == "" {
		return s
	}
	s = strings.ReplaceAll(s, secret, redactedMark)
	if esc := url.PathEscape(secret); esc != secret {
		s = strings.ReplaceAll(s, esc, redactedMark)
	}
	if esc := url.QueryEscape(secret); esc != secret {
		s = strings.ReplaceAll(s, esc, redactedMark)
	}
	return s
}

// ValidAuthKey reports whether key is usable as a URL path segment as-is.
// abuse.ch keys are hexadecimal; anything outside this alphabet is refused so
// a pasted value can never change the request's path or host.
func ValidAuthKey(key string) bool {
	if len(key) < 16 || len(key) > 128 {
		return false
	}
	for _, c := range key {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// SetSources installs the operator's choice. It takes effect at the next
// sync: a list that was turned off has its entries removed by that sync, not
// before, so the change is one atomic table replacement like any other.
func (tf *Feed) SetSources(s Sources) {
	tf.mu.Lock()
	tf.sources = s
	tf.mu.Unlock()
}

// ApplySources installs the operator's choice and removes, now and without
// any network request, the entries of every list that is turned off. It
// reports how many domain entries were removed.
func (tf *Feed) ApplySources(s Sources) (removed int) {
	var changed bool
	tf.mu.Lock()
	tf.sources = s
	off := tf.offSourcesLocked()
	if len(off) > 0 {
		urls := make(map[string]entry, len(tf.urls))
		domains := make(map[string]entry, len(tf.domains))
		carryForward(urls, tf.urls, off)
		carryForward(domains, tf.domains, off)
		removed = len(tf.domains) - len(domains)
		// The URL table is the one the request path matches a full URL
		// against, and a list can own entries there whose HOST the other
		// list owns in the domain table. Persist on a change to EITHER
		// table: gating the write on the domain count alone left a removal
		// that touched only the URL table published to the request path and
		// absent from the file.
		if removed > 0 || len(urls) != len(tf.urls) {
			tf.urls, tf.domains = urls, domains
			// The generation ledger must see memory move BEFORE the save is
			// attempted (config_store_generations.go, G1): without this the
			// feed DB is never listed ahead of its file, so a configuration
			// version committed in the window below is recorded durable over
			// a change the file does not hold, and a failed save leaves that
			// divergence with no surface at all.
			tf.markLocked()
			changed = true
			tf.publishLocked()
		}
	}
	// The operator has stated the choice, so scheduled rounds may run: this
	// also lifts a RefuseSources hold, which is the runtime recovery path for
	// a node that booted without a readable choice.
	tf.sourcesUnconfirmed = false
	entries := int64(len(tf.urls))
	dbPath := tf.dbPath
	tf.mu.Unlock()
	tf.totalEntries.Store(entries)
	tf.ReleaseSources()
	if changed && dbPath != "" {
		if err := tf.saveToDisk(); err != nil {
			obs.Printf("ThreatFeed: save to disk failed: %v", err)
		}
	}
	return removed
}

// offSourcesLocked names the lists the operator has turned off. Caller holds tf.mu.
func (tf *Feed) offSourcesLocked() map[string]bool {
	off := map[string]bool{}
	if !tf.sources.URLhaus {
		off[sourceURLhaus] = true
	}
	if !tf.sources.OpenPhish {
		off[sourceOpenPhish] = true
	}
	return off
}

// sourceEnabled reports the operator's current choice for one list.
func (tf *Feed) sourceEnabled(source string) bool {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return !tf.offSourcesLocked()[source]
}

// dropSources deletes the entries owned by the named lists.
func dropSources(table map[string]entry, off map[string]bool) {
	for k, e := range table {
		if off[e.Source] {
			delete(table, k)
		}
	}
}

// HoldSources makes scheduled sync rounds wait until ReleaseSources. Package
// main calls it before Start, because the saved choice is restored later in
// startup than the feed is started.
func (tf *Feed) HoldSources() {
	tf.mu.Lock()
	tf.sourcesReady = make(chan struct{})
	tf.sourcesRelease = sync.Once{}
	tf.mu.Unlock()
}

// RefuseSources records that the operator's saved choice of lists could NOT be
// read — a present-but-unreadable or quarantined settings file — and keeps the
// gate HoldSources closed.
//
// It is the third state the gate needs and did not have. "No saved choice" and
// "the saved choice could not be read" are different facts: the first means
// the compiled defaults ARE the operator's position, the second means this node
// does not know it. Releasing the gate on the second fetches every list from
// the defaults, which is the one request the gate was built to prevent — a
// supplier whose terms the operator does not hold is contacted anyway, and a
// node that had configured an Auth-Key silently asks for the credential-less
// export instead.
//
// Refusing costs freshness, never coverage: the published tables are not
// touched, so the last-known-good copy loaded from the feed DB keeps being
// enforced on the request path, and every list's status says why it is not
// updating. ApplySources lifts the refusal, so an operator who re-states the
// choice through the API recovers without a restart.
func (tf *Feed) RefuseSources(reason string) {
	tf.mu.Lock()
	tf.sourcesUnconfirmed = true
	tf.mu.Unlock()
	obs.Printf("ThreatFeed: the saved choice of threat lists could not be read (%s) — this node is requesting NO list "+
		"rather than every list from the defaults; it keeps enforcing its last downloaded copy", reason)
}

// SourcesUnconfirmed reports whether the saved choice of lists could not be
// read (RefuseSources), so no scheduled round will contact a supplier.
func (tf *Feed) SourcesUnconfirmed() bool {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.sourcesUnconfirmed
}

// ReleaseSources lets scheduled rounds run. Safe to call more than once, and
// without a preceding HoldSources.
func (tf *Feed) ReleaseSources() {
	tf.mu.RLock()
	ch := tf.sourcesReady
	tf.mu.RUnlock()
	tf.sourcesRelease.Do(func() {
		select {
		case <-ch:
		default:
			close(ch)
		}
	})
}

// waitSources blocks a scheduled round until the choice is installed, or
// reports false when ctx ends first.
func (tf *Feed) waitSources(ctx context.Context) bool {
	tf.mu.RLock()
	ch := tf.sourcesReady
	tf.mu.RUnlock()
	// An open gate wins over a finished context: the round then runs and
	// reports the cancellation itself, as it did before the gate existed.
	select {
	case <-ch:
		return true
	default:
	}
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

// Sources returns the current choice, INCLUDING the key: only package main's
// persistence reads it. Nothing that reaches a client, a log or a support
// bundle may carry the returned key.
func (tf *Feed) Sources() Sources {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	return tf.sources
}

// supplierRequestsRefused is set by test binaries (RefuseSupplierRequestsForTest).
var supplierRequestsRefused atomic.Bool

// RefuseSupplierRequestsForTest makes this process refuse every feed request
// that does not go to a loopback address. A test binary calls it from
// TestMain: the suppliers' terms restrict use by a commercial developer, and
// a test suite must not send them requests from the developer's machines or
// CI. Production code never calls it.
func RefuseSupplierRequestsForTest() { supplierRequestsRefused.Store(true) }

// refusedInTest reports whether a request to feedURL is refused here.
func refusedInTest(feedURL string) bool {
	if !supplierRequestsRefused.Load() {
		return false
	}
	u, err := url.Parse(feedURL)
	if err != nil {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip == nil || !ip.IsLoopback()
}

// SetSourceURLsForTest points the two lists at test servers. Production code
// never calls it: the supplier URLs are constants.
func (tf *Feed) SetSourceURLsForTest(urlhaus, openphish string) {
	tf.mu.Lock()
	tf.testURLs = map[string]string{sourceURLhaus: urlhaus, sourceOpenPhish: openphish}
	tf.mu.Unlock()
}

// plannedFetch is one list's part in a sync round.
type plannedFetch struct {
	source  string
	label   string
	enabled bool
	url     string
	secret  string
}

// plan snapshots what this round fetches.
func (tf *Feed) plan() []plannedFetch {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	s := tf.sources
	uh := plannedFetch{source: sourceURLhaus, label: "URLhaus", enabled: s.URLhaus, url: urlHausTextFeed}
	if s.URLhausAuthKey != "" {
		uh.url = urlHausAuthExportPrefix + s.URLhausAuthKey + urlHausAuthExportSuffix
		uh.secret = s.URLhausAuthKey
	}
	op := plannedFetch{source: sourceOpenPhish, label: "OpenPhish", enabled: s.OpenPhish, url: openPhishFeed}
	if tf.testURLs != nil {
		uh.url, op.url = tf.testURLs[sourceURLhaus], tf.testURLs[sourceOpenPhish]
		if uh.secret != "" {
			uh.url += "/" + uh.secret + urlHausAuthExportSuffix
		}
	}
	return []plannedFetch{uh, op}
}

// recordAttempt stores one list's outcome. Called with tf.mu NOT held.
func (tf *Feed) recordAttempt(source string, now time.Time, class string, status, entries int) {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	if tf.sourceRecords == nil {
		tf.sourceRecords = make(map[string]sourceRecord, 2)
	}
	rec := tf.sourceRecords[source]
	rec.LastAttempt, rec.Class, rec.HTTPStatus = now, class, status
	if class == classOK {
		rec.LastSuccess, rec.Entries = now, entries
	}
	tf.sourceRecords[source] = rec
}

// SourceStatuses reports each list's state. now is passed in so the caller's
// clock (and a test's) decides staleness.
func (tf *Feed) SourceStatuses(now time.Time) []SourceStatus {
	tf.mu.RLock()
	defer tf.mu.RUnlock()
	held := map[string]int{}
	for _, e := range tf.domains {
		held[e.Source]++
	}
	out := []SourceStatus{
		tf.statusLocked(sourceURLhaus, "URLhaus (abuse.ch)", tf.sources.URLhaus, held, now),
		tf.statusLocked(sourceOpenPhish, "OpenPhish", tf.sources.OpenPhish, held, now),
	}
	out[0].Authenticated = tf.sources.URLhausAuthKey != ""
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (tf *Feed) statusLocked(id, name string, enabled bool, held map[string]int, now time.Time) SourceStatus {
	rec := tf.sourceRecords[id]
	st := SourceStatus{ID: id, Name: name, Enabled: enabled, HTTPStatus: rec.HTTPStatus,
		LastAttempt: rec.LastAttempt, LastSuccess: rec.LastSuccess, Entries: held[id]}
	switch {
	case tf.sourcesUnconfirmed:
		// Enabled still shows what this node HOLDS (the compiled default),
		// because that is the honest answer to "what is stored"; the state
		// says no attempt is being made and why, so the default is never
		// presented as the operator's own choice with a healthy list beside it.
		st.State, st.HTTPStatus = StateFailing, 0
		st.Reason = "this node could not read its saved choice of threat lists, so it requests none of them; " +
			"choose the lists again, or restore the admin settings file and restart (" + classChoiceUnreadable + ")"
	case !enabled:
		st.State, st.HTTPStatus = StateDisabled, 0
	case rec.Class == classAccessRefused:
		st.State, st.Reason = StateAccessRefused, "the supplier refused the request; it requires a credential this node does not have or no longer accepts the one configured"
	case rec.Class != classOK:
		st.State, st.Reason = StateFailing, rec.Class
	case rec.LastSuccess.IsZero():
		st.State = StateNeverSynced
	case tf.syncInterval > 0 && now.Sub(rec.LastSuccess) >= staleFactor*tf.syncInterval:
		st.State = StateStale
	default:
		st.State = StateHealthy
	}
	if st.State != StateHealthy && st.State != StateDisabled && st.Entries > 0 {
		st.Reason = strings.TrimSpace(st.Reason + fmt.Sprintf(" (enforcing the last good copy: %d domains)", st.Entries))
	}
	return st
}

// feedLineURL extracts the listed URL from one line of a feed body. The
// lists arrive in two shapes: one URL per line (OpenPhish, the legacy URLhaus
// text export) and CSV rows in which one field is the URL (the authenticated
// URLhaus export). For a CSV row the FIRST http(s) field is taken: in the
// URLhaus layout that is the listed URL, and the later urlhaus.abuse.ch
// reference link must never be ingested as a threat.
func feedLineURL(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	plain := strings.Trim(line, `"`)
	// A line that IS a URL stays whole: URLs may contain commas, and splitting
	// one as CSV would truncate it. Only a row that starts with another field
	// is read as CSV.
	if !strings.Contains(line, ",") || strings.HasPrefix(plain, "http://") || strings.HasPrefix(plain, "https://") {
		return plain
	}
	r := csv.NewReader(strings.NewReader(line))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	fields, err := r.Read()
	if err != nil {
		return plain
	}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://") {
			return f
		}
	}
	// No URL field: leave the line to NormaliseURL, as before.
	return plain
}
