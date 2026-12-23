package alerts

// store.go — the webhook alert delivery engine, moved from package main's
// alerts.go (ADR-0002). The seam in alerts.go (Payload / Sink / SetSink /
// Fire) is unchanged: producers still fire through the installed sink, and
// package main still installs its fireAlert wrapper (which dispatches on the
// process-wide store) at init. What moved here is the implementation that
// wrapper delegates to: the Store (webhook CRUD + delivery history), the
// Dispatch fan-out (dedup + bounded concurrency + retry enqueue), the
// SSRF-guarded HTTP delivery with HMAC signing, and the persistent retry
// queue.
//
// Supported events:
//   "threat_detected"       — a request was blocked by ClamAV, YARA, or the DPI/threat-feed
//                             scanner (log status THREAT_BLOCKED/SCAN_BLOCKED/DPI_BLOCKED;
//                             metrics culvert_{clamav,yara,dpi,threat_feed}_blocked_total).
//                             Event name kept as "detected" rather than renamed to "blocked"
//                             to preserve existing webhook subscriptions.
//   "policy_block"          — PBAC policy blocked a request
//   "auth_lockout"          — admin UI brute-force lockout
//   "cert_expiry"           — CA certificate nearing expiry (fired on startup if ≤30 days)
//   "ca_load_failed"        — Root CA load/init failed at startup: SSL inspection disabled (fail-open)
//   "scan_timeout"          — ClamAV / YARA scan timeout (infrastructure issue)
//   "scan_clam_error"       — ClamAV scan error mid-request: content forwarded unscanned (fail-open, CHAOS-10)
//   "scan_skipped"          — response body exceeds scan size limit, forwarded unscanned
//   "scan_svc_down"         — the scan SIDECAR this node calls is unreachable, erroring or
//                             unintelligible: bodies are forwarded UNSCANNED (fail-open, WK-2b).
//                             Detail carries a BOUNDED outcome class, never the transport error —
//                             that text embeds the ephemeral local port, which made the dedup key
//                             unique per request (internal/secscan remote.go remoteScanFail).
//   "scan_svc_listener_down" — this node was asked to RUN a scan sidecar (-scan-svc-listen) and its
//                             listener has never bound, or has been unable to serve for longer than
//                             30 s (CHAOS-113). Every caller pointed at this address is forwarding
//                             bodies unscanned, because the far end's fault posture is fail-open.
//                             This node's own proxy keeps serving. Fired once per episode, never
//                             per rebind attempt; detail carries a BOUNDED bind class.
//   "upstream_pool_down"    — all parent proxies down: egress failing open to DIRECT (chain bypassed, CHAOS-11)
//   "storage_write_failed"  — a durable write to the data directory failed: persisted state is being lost (CHAOS-45)
//   "identity_backend_unreachable" — external identity backend (LDAP/OIDC) unreachable: authentication failing closed (CHAOS-47).
//                             Deliberately not "idp_unreachable" — Culvert's "IdP" vocabulary is reserved for the
//                             federated Identity Provider registry (auth_idp.go, the "Identity Providers" GUI panel),
//                             a distinct, uncached subsystem (CHAOS-49) this alert does not cover.
//   "state_file_corrupt"    — corrupt state file quarantined at startup (CHAOS-05/07)
//   "cluster_node_reenrolled" — expired-but-registered node re-enrolled with a fresh token (CHAOS-12)
//   "ha_sync_panic"         — a standby HA sync round panicked and was contained: state replication
//                             is stalled and this node's automatic failover is suppressed (CHAOS-25)
//   "auth_verify_saturated" — the credential-verification cost governor has been refusing
//                             authentication attempts for a sustained period: proxy auth is
//                             failing CLOSED and valid credentials may be denied (CHAOS-57).
//                             bcrypt costs ~80 ms of a core, so verification is bounded on
//                             purpose; this fires when that bound is being hit, which means
//                             either a credential flood or a genuinely undersized node.
//                             Fired once per episode, never per denied request.
//   "socks5_listener_down"  — the SOCKS5 accept loop has been unable to accept connections for a
//                             sustained period, or has stopped entirely: SOCKS5 clients cannot
//                             connect (CHAOS-54). Fired once per episode, never per retry.
//   "cp_grpc_listener_down" — this node was asked to be a Control Plane but its gRPC listener has been
//                             unable to bind/serve for a sustained period (30 s), or its supervisor has
//                             stopped: config distribution, enrollment and certificate renewal are
//                             unavailable fleet-wide (CHAOS-71). This node's own proxy keeps serving.
//                             Fired once per episode, never per retry.
//   "threat_feed_stale"     — threat intelligence has not synced successfully for over 2x the sync
//                             interval, or has NEVER synced on this node (CHAOS-59). The gateway
//                             keeps enforcing last-known-good entries — nothing is wiped — so this
//                             is degraded FRESHNESS, not a failing control; the never-synced case
//                             means no threat-feed coverage at all and says so. Fired once per
//                             episode, never per failed round; cleared only by an observed clean
//                             sync. Detail carries a BOUNDED source class, never the fetch error.
//   "blocklist_feed_stale"  — an operator-configured remote blocklist feed with auto-sync enabled has
//                             not synced successfully for over 2x its configured interval, or has never
//                             synced on this node (CHAOS-123). blocklist.MergeFromLines never deletes
//                             and the store is persisted, so the already-imported entries keep being
//                             enforced — this is degraded FRESHNESS on a deny control, and the
//                             destinations added to the origin since the last good sync are the ones
//                             not being blocked. A feed with auto-sync turned OFF is deliberately NOT
//                             alerted on (the operator disabled the schedule); it gets a diagnostics
//                             row and a gauge instead. Fired once per episode, never per failed round;
//                             cleared only when every auto-synced feed is observed fresh again. Detail
//                             carries counts, an age and an interval — never a feed URL (which
//                             routinely embeds a token) or the fetch error.
//   "clamav_signature_stale" — the ClamAV virus-definition database the local daemon reports is more
//                             than 48h old (CHAOS-124). Culvert does not fetch definitions: freshclam
//                             does, out of process, so this is an OBSERVATION of the build date clamd
//                             reports in its VERSION reply, not the outcome of a sync this process
//                             ran. The daemon stays reachable and keeps returning CLEAN verdicts, so
//                             no other surface moves — malware published since the database was built
//                             is simply not detected. An UNREADABLE or future-dated build date is
//                             deliberately NOT paged (it is an inability to measure, not evidence of
//                             staleness); it gets a diagnostics row and a gauge instead. Fired once
//                             per episode; cleared only by an observed newer database, never by
//                             elapsed time. Detail carries an age and a build date, never the engine
//                             string or the raw reply (both change on every upgrade and would weaken
//                             the event+Detail dedup window).
//   "syslog_feed_down"      — the remote syslog/SIEM feed has lost events and delivered nothing for
//                             the degradation window (CHAOS-66): audit and request events are not
//                             reaching the collector and are NOT replayed. The node keeps proxying
//                             normally and the LOCAL audit JSONL is unaffected, so this is a
//                             compliance-record gap, not a traffic fault. Fired once per episode,
//                             never per dropped event; cleared only by an event that actually
//                             reaches the collector. Detail carries a BOUNDED reason class, never
//                             the collector address or a transport error.
//   "mcp_gateway_down"      — MCP enablement was requested but the capability is not serving:
//                             activation failed, the listener degraded, or it stopped while still
//                             configured (RISK-027). Fired once per episode, never per request.
//                             MCP is REPORT-ONLY for SWG readiness — this alert says the MCP
//                             capability is down, never that the proxy is.
//   "panic_contained"       — a panic was recovered and CONTAINED somewhere in the process: the
//                             proxy plane, the admin plane, or any detached background round
//                             (CHAOS-120). The round that panicked did not complete; a background
//                             one may stay degraded until the node is restarted, which is the
//                             recovery path for several of them. Fired by the crash sink itself
//                             (crashguard.go), so it covers every component that funnels into
//                             culvert_crash_records_total{component} rather than one plane.
//                             Payload carries the component and the crash id and NOTHING else —
//                             a recovered panic value can embed a credential and a webhook is an
//                             egress. Latched to one alert per component per hour; the counter
//                             carries the repeat rate. The alert-delivery plane itself is
//                             excluded, because it cannot deliver news of its own failure.
//
// Each webhook is stored in an in-memory list backed by a JSON file.
// Delivery is async, never blocks the request path.
// F16: Failed deliveries are retried with exponential backoff (3 attempts,
// 5s/15s/45s). Retry queue persists to disk for restart survival.
// If a signing secret is configured, a HMAC-SHA256 signature is added as
// X-Culvert-Signature: sha256=<hex>.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/obs"
	"github.com/KidCarmi/Culvert/internal/ssrf"
)

// webhookSem bounds concurrent webhook delivery goroutines to prevent
// unbounded goroutine accumulation under heavy alert load (P4).
var webhookSem = make(chan struct{}, 10)

// dedupTTL is the window within which duplicate event+detail alerts are
// suppressed (Q17).
const dedupTTL = 30 * time.Second

const (
	// maxDedupEntries hard-caps the Q17 dedup map (CHAOS-27). The key embeds
	// the alert Detail, which on the request path carries the attacker-chosen
	// host, so the key space is attacker-controlled — the same reason topHosts
	// is capped. 4096 keys × 30s covers any realistic legitimate alert rate.
	maxDedupEntries = 4096
	// dedupPruneEvery amortises the O(len) expiry scan: it used to run on
	// every dispatch while holding the process-wide dedup mutex.
	dedupPruneEvery = 256
	// dedupPruneMinInterval bounds how often the over-cap path may fall back
	// to that scan. The insert-counted schedule above cannot see a QUIET
	// period — entries expire with time, not with inserts — so the cap check
	// needs a time-based trigger too, rate-limited so a sustained flood does
	// not pay the scan per alert. One O(cap) scan per second is ~40µs.
	dedupPruneMinInterval = time.Second
)

// dedupKeySep joins the two halves of a dedup key. Event names are validated to
// [a-z0-9_] plus the "*" catch-all (ValidateEventNames), so ':' cannot appear in
// the left half and the encoding is unambiguous: one (event, detail) pair maps to
// exactly one key and vice versa. The joined form is load-bearing beyond this
// file — the CHAOS-27 regression tests index dedupMap by it — so it is a named
// constant rather than an inline literal.
const dedupKeySep = ':'

// dedupKeyScratch sizes the frame-local buffer dedupSuppressed renders the key
// into, so the SUPPRESSED answer costs no heap allocation at all (see that
// function).
//
// Chosen on measurement, not on the worst case. The buffer is a frame-local
// array, so the compiler zeroes it on every call and the cost is linear in its
// size — measured on this machine at 6.7ns (64B), 8.1ns (128B), 11.8ns (320B)
// and 26.4ns (1024B) for the same three appends. Sizing it for the theoretical
// maximum (maxEventNameLen + separator + a 253-byte FQDN detail = 318) would
// therefore tax EVERY dispatch to spare the rare one.
//
// 128 covers every key the request-rate producers actually build — an event name
// is ~15 bytes and their Details are rule names, bounded reason classes and scan
// sources, all well inside it. A longer key is not wrong and not truncated
// (TestDedupSuppressedKeyLongerThanScratch): append spills to the heap for ONE
// allocation, which is exactly what the unconditional concatenation charged
// every dispatch. So the uncommon case is never worse than the status quo and
// the common case is free.
const dedupKeyScratch = 128

// dedupEvicted counts dedup keys dropped by the cap, so a flooded alert key
// space is visible to operators instead of silently degrading suppression.
var dedupEvicted atomic.Int64

// ValidateURL checks that a webhook URL is well-formed (http/https with a
// non-empty host). Unlike main's validateExternalURL, it does not perform DNS
// resolution at config time — the SSRF check is deferred to delivery time via
// the ssrf-guarded dialer. That dialer refuses every private address, so a URL
// that passes here can still be undeliverable (docs/operator/alert-webhooks.md).
func ValidateURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("malformed URL: %w", err)
	}
	if !u.IsAbs() || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("URL must use http:// or https:// scheme")
	}
	if u.Host == "" {
		return fmt.Errorf("URL must include a host")
	}
	return nil
}

// URLOrigin reduces a webhook URL to scheme://host — where alerts go, without
// the part that authorises posting there. Slack/Teams/PagerDuty-style receivers
// authenticate by a token in the path or query (and some by userinfo), so the
// full URL is a credential: it is shown only to the role that manages webhooks
// (operator) and never written to the viewer-readable audit log or delivery
// history. Unparseable input yields "" rather than being echoed back.
func URLOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// deliveryErrText renders a delivery error without the request URL. net/http
// wraps transport failures in *url.Error, whose text quotes the full URL (only
// a userinfo password is masked), and that text reaches the delivery history
// and the process log. The operation and the underlying cause are kept.
func deliveryErrText(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		return uerr.Op + ": " + uerr.Err.Error()
	}
	return err.Error()
}

// maxEventNameLen bounds one subscribed event name. The longest name in the
// catalog is well under this; the bound exists so a client cannot persist an
// unbounded string into the webhook file (CWE-770).
const maxEventNameLen = 64

// MaxWebhooks bounds how many webhooks the store accepts through its write
// ingresses: the admin API's create arm and `POST /api/config/import` (CWE-770).
//
// Real deployments configure a handful (chat, paging, a SIEM or two), so 100 is
// ample headroom and sits alongside the PAC caps of 64 profiles and 64 pools.
// The upper bound matters because delivery fans out per webhook: at 500 hooks,
// one alert to a dead endpoint fills the whole retry queue (retryQueueMax), and
// every Add rewrites and fsyncs the whole file, so an unbounded import cost
// O(N²) I/O.
//
// Callers enforce it before Add; the store itself does not. A file already over
// the limit is grandfathered: Init loads every webhook and warns, and updates and
// deletes keep working, but new webhooks are refused until the count drops below
// the limit.
const MaxWebhooks = 100

// catchAllEvent is the subscription that matches every event, including ones
// added after the webhook was created (HasSubscriber and the dispatch walk both
// treat it specially).
const catchAllEvent = "*"

// ValidateEventNames checks the shape of a webhook's subscribed event names.
//
// SEC-ALERTS-EVENTNAME-1. Nothing used to constrain these: the admin API
// accepted any JSON string, normalizeEventNames only maps retired names and
// de-dupes, and Add/Update persist what they are given. The admin UI then
// rendered the stored names into the webhook table, so an operator-role client
// could persist markup that executed in the browser of every viewer, operator
// and ADMIN who opened the Alerts panel — a privilege escalation out of the
// operator role (CWE-79). The render sink is escaped now; this is the other
// half, so the value never reaches the file, the support bundle or any other
// consumer in the first place.
//
// The check is a CHARACTER CLASS, not an allowlist of known events, on
// purpose. The catalog grows as rounds add alerts and is discovered by a
// differential oracle rather than declared in one list, so an allowlist here
// would reject a legitimate new event the moment it shipped — a silent
// subscription loss, which is the one failure normalizeEventNames exists to
// prevent. Every name in the catalog (and every legacy alias) is lowercase
// ASCII with underscores, so the class admits all of them and no markup,
// quote, angle bracket, control byte or newline.
//
// Applied at the ADMIN API ingress only. Init (disk) deliberately does not
// validate: a name already persisted must keep dispatching rather than be
// dropped on load, and the escaped render sink is what makes that safe.
//
// The "*" catch-all is admitted as a WHOLE name. It is a real subscription
// shape, matched by HasSubscriber and the dispatch walk, and it is how an
// operator subscribes to everything including events added later — refusing it
// would cause exactly the silent detection loss this package warns about. It
// is allowed only as the entire name, never as a character inside one, so it
// cannot smuggle a glob or markup into a longer string.
func ValidateEventNames(events []string) error {
	for _, ev := range events {
		if ev == "" {
			return fmt.Errorf("event name must not be empty")
		}
		if ev == catchAllEvent {
			continue
		}
		if len(ev) > maxEventNameLen {
			return fmt.Errorf("event name %q is longer than %d characters", ev, maxEventNameLen)
		}
		for _, r := range ev {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
				continue
			}
			return fmt.Errorf("event name %q must use only lowercase letters, digits and underscores", ev)
		}
	}
	return nil
}

// ── Data types ────────────────────────────────────────────────────────────────

// Webhook describes a single webhook endpoint.
type Webhook struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Events  []string `json:"events"` // e.g. ["threat_detected","policy_block"]
	Enabled bool     `json:"enabled"`
	Secret  string   `json:"secret,omitempty"` // HMAC-SHA256 signing secret (never returned in list)

	// SigningDegraded is a READ-ONLY status field, set only on the redacted
	// copies List returns: this webhook was configured WITH a signing secret,
	// but the stored secret could not be decrypted (a lost or unreadable
	// .alert_webhook_key), so deliveries carry no X-Culvert-Signature.
	//
	// It exists because Secret is blanked in List — which makes "no secret was
	// ever configured" and "the configured secret is gone and deliveries are
	// now UNSIGNED" render identically in the admin UI. An operator who cannot
	// see the second case has no reason to re-enter the secret, and a receiver
	// that verifies the HMAC silently stops accepting this node's alerts.
	//
	// Never persisted: save() clears it before marshalling (and a hook loaded
	// from disk derives it from sealedSecret, never from the file).
	SigningDegraded bool `json:"signing_degraded,omitempty"`

	// sealedSecret holds the on-disk value for a secret that failed to decrypt
	// at load. Unexported, so it never reaches the wire or the file as a field
	// of its own — save() writes it back verbatim into Secret's slot.
	//
	// Keeping it is what makes the failure RECOVERABLE. The in-memory Secret is
	// blanked (never sign with garbage), but blanking it on disk as well would
	// destroy key material that is merely un-unwrappable right now: restore the
	// key file and the secret works again. Without this field, the next save of
	// ANY webhook — an unrelated add, edit, delete or enable-toggle, since
	// save() rewrites the whole list — overwrote the ciphertext with "" and the
	// secret was gone for good.
	sealedSecret string
}

// ── Delivery History (Finding 8.1) ────────────────────────────────────────────

// Delivery records a single webhook delivery attempt.
type Delivery struct {
	Timestamp   string `json:"timestamp"`
	WebhookID   string `json:"webhookId"`
	WebhookName string `json:"webhookName"`
	Event       string `json:"event"`
	StatusCode  int    `json:"statusCode,omitempty"` // 0 if delivery failed before HTTP
	Success     bool   `json:"success"`
	Error       string `json:"error,omitempty"`
	Attempt     int    `json:"attempt"` // 1-based
}

const maxDeliveryHistory = 200

// ── Store ─────────────────────────────────────────────────────────────────────

// Store holds the configured webhooks and the delivery-attempt history. The
// zero value is usable (main's process-wide singleton and several tests
// construct it as &Store{} / &AlertStore{}); Init sets the persistence path.
type Store struct {
	mu       sync.RWMutex
	hooks    []Webhook
	filePath string

	// subs is the atomically published subscription index that HasSubscriber
	// reads INSTEAD of taking mu. mu still owns hooks and is still the only way
	// to mutate it; every site that writes hooks must call
	// publishSubscriptionsLocked before releasing mu. See subscriptions.go for
	// the contention measurements that made this necessary.
	subs atomic.Pointer[subscriptions]

	// saveMu serializes persistence so that disk I/O happens with mu RELEASED.
	// save() fsyncs both the file and its directory, so holding mu across it
	// would stall every concurrent reader for the duration of a disk write —
	// unbounded on a degraded volume. saveMu is taken only AFTER mu is released,
	// so a mutation never waits on an in-flight fsync while holding the lock
	// readers need either.
	//
	// This split used to be stated in terms of HasSubscriber, which is no longer
	// one of those readers: it answers from the published subs index and takes no
	// lock at all (subscriptions.go). The split still matters, because Dispatch
	// DOES read the hook set under mu.RLock on the fire path, and so do List,
	// GetByID and SigningDegradedCount on the admin path.
	//
	// Letting writers reach the disk out of order is the price of that: each
	// snapshot carries a monotonic sequence number (saveSeq, guarded by mu) and
	// the writer drops any snapshot older than the last one persisted (savedSeq,
	// guarded by saveMu). The newest snapshot always wins, so disk converges to
	// the latest state rather than to whichever writer happened to finish last.
	saveMu   sync.Mutex
	saveSeq  uint64 // guarded by mu
	savedSeq uint64 // guarded by saveMu

	histMu  sync.Mutex
	history []Delivery // ring buffer, newest last

	// dedup prevents duplicate deliveries for the same event+detail within
	// dedupTTL (Q17). Key = "event:detail", value = last fire time. Per-store
	// (pre-extraction it was package-global in main; production has a single
	// store, so behavior is unchanged — and tests that swap in a fresh store
	// automatically get a fresh dedup window).
	//
	// CHAOS-27: the key embeds Detail, which for the request-path producers
	// (threat_detected / policy_block) carries the attacker-supplied host, so
	// the key space is attacker-controlled and the map is bounded by
	// maxDedupEntries. dedupSincePrune amortises the O(len) expiry scan.
	dedupMu         sync.Mutex
	dedupMap        map[string]time.Time
	dedupSincePrune int
	dedupLastPrune  time.Time
	// dedupPruneRuns counts O(len) expiry scans. It exists so the amortisation
	// contract is testable: a regression that restores the scan-every-dispatch
	// behaviour is a memory-safe change that silently reintroduces the CPU
	// failure mode, and only this counter distinguishes the two.
	dedupPruneRuns int
}

// RecordDelivery appends a delivery record to the in-memory history ring.
func (as *Store) RecordDelivery(d Delivery) {
	as.histMu.Lock()
	as.history = append(as.history, d)
	if len(as.history) > maxDeliveryHistory {
		as.history = as.history[len(as.history)-maxDeliveryHistory:]
	}
	as.histMu.Unlock()
}

// DeliveryHistory returns the most recent delivery records (newest first).
func (as *Store) DeliveryHistory() []Delivery {
	as.histMu.Lock()
	cp := make([]Delivery, len(as.history))
	copy(cp, as.history)
	as.histMu.Unlock()
	// Reverse so newest is first.
	for i, j := 0, len(cp)-1; i < j; i, j = i+1, j-1 {
		cp[i], cp[j] = cp[j], cp[i]
	}
	return cp
}

// legacyEventNames maps a retired event name to its current replacement, so a
// webhook subscribed under the old name keeps firing after the rename instead
// of silently losing its subscription (see the "threat_detected" precedent in
// the event catalog above, which chose to keep an outdated name rather than
// break subscriptions — this achieves the same non-breaking outcome while
// still letting the wire name read correctly).
var legacyEventNames = map[string]string{
	"idp_unreachable": "identity_backend_unreachable",
}

// normalizeEventNames rewrites retired event names to their current
// replacements. It is applied at EVERY ingress into the store — Init (disk),
// Add and Update (admin API, config import) — because a subscription that
// misses the rename is not a cosmetic defect: HasSubscriber compares names
// exactly, so the webhook stops firing, the admin UI stops recognizing the
// checked box, and the failure mode is a security alert that silently never
// arrives. Detection loss is the one kind of loss an operator cannot notice.
//
// Migrating only on load is not enough, because disk is not the only ingress:
//
//   - `POST /api/config/import` reconstructs webhooks through Add. A config
//     exported before the rename — the exact artifact a disaster-recovery
//     restore or an upgrade rehearsal replays — carries the retired name, and
//     without normalization here it is written straight back into the live
//     store, permanently unsubscribed.
//   - `POST/PUT /api/alerts/webhooks` accepts whatever event list the caller
//     sends. Operator automation written against the documented pre-rename
//     name would silently unsubscribe itself on its next apply.
//
// The mapping is one-way and closed: it can only carry a subscription forward
// to the SAME event under its current name. It never adds an event the caller
// did not ask for and never removes one, so it cannot widen or narrow what a
// webhook receives.
//
// Duplicates that the migration itself creates (a hook listing both the
// retired and the current name) are collapsed, order-preserving, so List and
// the admin UI show one checkbox rather than two aliases of one event.
// Dispatch already stops at the first match, so this changes no delivery
// behaviour — only what the operator sees.
func normalizeEventNames(events []string) []string {
	if len(events) == 0 {
		return events
	}
	out := make([]string, 0, len(events))
	seen := make(map[string]struct{}, len(events))
	for _, ev := range events {
		if renamed, ok := legacyEventNames[ev]; ok {
			ev = renamed
		}
		if _, dup := seen[ev]; dup {
			continue
		}
		seen[ev] = struct{}{}
		out = append(out, ev)
	}
	return out
}

// Init sets the persistence path and loads any persisted webhooks.
//
// It publishes the subscription index on EVERY exit, including the two that load
// nothing. Those are not the uninteresting cases: "no alert_webhooks.json on
// disk" is the DEFAULT posture of a fresh install and the state of every test
// binary, so it is the one that most needs HasSubscriber's fast path armed rather
// than left to the first blocked request to derive. Disk I/O stays off mu — the
// read happens before the lock is taken, exactly as before.
func (as *Store) Init(path string) {
	as.filePath = path
	if path == "" {
		as.publishSubscriptions()
		return
	}
	data, err := os.ReadFile(path) // #nosec G304 -- operator-configured path
	if err != nil {
		if !os.IsNotExist(err) {
			obs.Printf("AlertStore: load %s: %v", path, err)
		}
		as.publishSubscriptions()
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	// Deferred (LIFO: runs before the Unlock above) so EVERY exit from here on
	// republishes — including the Unmarshal failure below, which can leave
	// as.hooks partially written, and the decrypt loop's continue branches.
	defer as.publishSubscriptionsLocked()
	if err := json.Unmarshal(data, &as.hooks); err != nil {
		obs.Printf("AlertStore: parse %s: %v", path, err)
		return
	}
	// Event-name migration: a webhook persisted before an alert event was
	// renamed must keep firing under its new name (see normalizeEventNames).
	// Migrated in memory on every load — like the legacy-cleartext-secret
	// migration below, this does not force an immediate resave; the next
	// legitimate mutation persists the new name.
	for i := range as.hooks {
		as.hooks[i].Events = normalizeEventNames(as.hooks[i].Events)
	}
	warnOverCap(len(as.hooks))
	// RISK-003: secrets are AES-GCM encrypted at rest. Decrypt into the
	// in-memory cleartext form used for HMAC signing. Legacy cleartext (no
	// enc prefix) passes through unchanged and is migrated on the next save.
	dir := filepath.Dir(path)
	for i := range as.hooks {
		// SigningDegraded is DERIVED, never read from the file: a hand-edited
		// or imported document must not be able to assert a status the store
		// has not observed for itself.
		as.hooks[i].SigningDegraded = false
		pt, err := decryptWebhookSecret(as.hooks[i].Secret, dir)
		if err != nil {
			// Undecryptable (corrupt blob, or — the reachable case — a key
			// file that is missing or unreadable): drop the CLEARTEXT so
			// deliveries continue UNSIGNED rather than signing with garbage,
			// but KEEP the stored ciphertext in sealedSecret so the next save
			// writes it back untouched. Blanking it on disk too would turn a
			// recoverable state (restore .alert_webhook_key ⇒ signing works
			// again) into permanent destruction of key material, triggered by
			// an unrelated admin edit.
			//
			// The state is no longer log-only: List() reports SigningDegraded,
			// the admin UI badges it, and /api/diagnostics carries the
			// alert_webhook_signing operator-contract row. Unsigned delivery
			// from a webhook the operator believes is signed is a silent
			// authenticity failure — it must be visible where the webhook is.
			obs.Printf("AlertStore: webhook %q secret decrypt failed, disabling signing (ciphertext preserved for recovery): %v", obs.Sanitize(as.hooks[i].ID), err)
			as.hooks[i].sealedSecret = as.hooks[i].Secret
			as.hooks[i].Secret = ""
			continue
		}
		as.hooks[i].sealedSecret = ""
		as.hooks[i].Secret = pt
	}
}

// warnOverCap logs, once per load, that a persisted store holds more than
// MaxWebhooks. Nothing is dropped or refused: the file predates the limit (or
// was hand-edited), and losing a configured webhook would silently lose alerts.
func warnOverCap(n int) {
	if n <= MaxWebhooks {
		return
	}
	obs.Warnf("AlertStore: %d webhooks loaded, over the limit of %d; all are kept, but new webhooks will be refused until fewer than %d remain", n, MaxWebhooks, MaxWebhooks)
}

// noopSave is the persistence step for a mutation that had nothing to write
// (no configured file path, or no matching webhook).
var noopSave = func() {}

// beginSaveLocked snapshots the state persistence needs and returns the closure
// that performs the actual disk I/O. Callers hold mu on entry and MUST release
// it before invoking the returned closure.
//
// This split is what keeps fsync off the read path. save() encrypts each secret
// (which may read a key file) and calls fileutil.AtomicWrite, which fsyncs the
// temp file AND the parent directory. Previously that ran under mu, so an
// operator adding a webhook blocked every concurrent reader — including
// HasSubscriber, which the proxy now consults synchronously on the block and
// DNS-failure paths. The returned closure touches no shared state until mu is
// released, so neither the write nor the wait for a preceding write can stall a
// reader. Ordering is restored by sequence number rather than by lock order (see
// the saveMu/saveSeq comment on Store).
func (as *Store) beginSaveLocked() func() {
	if as.filePath == "" {
		return noopSave
	}
	as.saveSeq++
	seq := as.saveSeq
	path := as.filePath
	hooks := make([]Webhook, len(as.hooks))
	copy(hooks, as.hooks)
	return func() {
		if saveBarrier != nil {
			saveBarrier()
		}
		as.saveMu.Lock()
		defer as.saveMu.Unlock()
		if seq < as.savedSeq {
			return // a newer snapshot already reached disk; this one is stale
		}
		as.savedSeq = seq
		as.save(path, hooks)
	}
}

// saveBarrier is a test-only seam invoked at the very start of the persist
// closure — that is, at the first instant persistence runs. Production leaves it
// nil (a nil check, no behavior). It exists because the mu-is-released invariant
// is otherwise untestable without a scheduling race: a test cannot otherwise know
// when a mutation has reached persistence, so a reader might complete before the
// writer ever took the lock and pass a broken implementation. Mirrors the
// existing retryFile test seam in this file.
var saveBarrier func()

// save encrypts and writes the given hook snapshot. It must be called with mu
// RELEASED and saveMu held (see beginSaveLocked) — it performs fsync-backed
// disk I/O and must never block a reader.
func (as *Store) save(path string, hooks []Webhook) {
	if path == "" {
		return
	}
	// RISK-003: encrypt each secret before it touches disk. The in-memory
	// as.hooks keeps the cleartext (needed for HMAC signing), so encrypt a copy.
	dir := filepath.Dir(path)
	encHooks := make([]Webhook, len(hooks))
	copy(encHooks, hooks)
	for i := range encHooks {
		// Status field, never persisted (it is derived at load).
		encHooks[i].SigningDegraded = false
		if encHooks[i].Secret == "" && encHooks[i].sealedSecret != "" {
			// This hook's stored secret could not be decrypted at load. Write
			// the ORIGINAL ciphertext back byte-for-byte: re-encrypting the
			// blanked cleartext would persist an empty secret and destroy key
			// material that is still recoverable (see Webhook.sealedSecret).
			encHooks[i].Secret = encHooks[i].sealedSecret
			continue
		}
		enc, err := encryptWebhookSecret(encHooks[i].Secret, dir)
		if err != nil {
			// Fail closed: never fall back to writing the cleartext secret.
			obs.Printf("AlertStore: webhook secret encrypt failed, not persisting: %v", err)
			return
		}
		encHooks[i].Secret = enc
	}
	data, _ := json.MarshalIndent(encHooks, "", "  ") // #nosec G117 -- Secret holds AES-GCM ciphertext at rest (RISK-003), not the cleartext key
	// RISK-017 closure made this path live in production for the first time,
	// so it was upgraded from the pre-Bucket-4 WriteFile+Rename to the
	// fsynced atomic writer in the same change.
	if err := fileutil.AtomicWrite(path, data, 0o600); err != nil {
		obs.Printf("AlertStore: write %s: %v", path, err)
	}
}

// List returns the webhooks with secrets redacted.
//
// SigningDegraded is the one status bit that travels with the redacted copy:
// with Secret blanked, it is the ONLY way an operator can tell a webhook that
// never had a signing secret from one whose secret is unusable and whose
// deliveries are therefore unsigned. It carries no key material — just the
// fact that the configured one could not be unwrapped.
func (as *Store) List() []Webhook {
	as.mu.RLock()
	defer as.mu.RUnlock()
	out := make([]Webhook, len(as.hooks))
	for i, h := range as.hooks {
		h.SigningDegraded = h.sealedSecret != ""
		h.Secret = "" // never expose secret in list
		h.sealedSecret = ""
		out[i] = h
	}
	return out
}

// Len returns how many webhooks the store holds, for the MaxWebhooks checks at
// the write ingresses (cheaper than len(List()), which copies every hook).
func (as *Store) Len() int {
	as.mu.RLock()
	defer as.mu.RUnlock()
	return len(as.hooks)
}

// SigningDegradedCount returns how many webhooks were configured with a signing
// secret that could not be decrypted at load, so their deliveries go out
// UNSIGNED. Zero on every healthy node; non-zero means either the node-local
// key file (.alert_webhook_key) was lost — the reachable case is restoring a
// backup onto a fresh volume, since the key is deliberately never archived —
// or it was unreadable when the store loaded.
//
// Feeds the alert_webhook_signing operator-contract row; carries no secret.
func (as *Store) SigningDegradedCount() int {
	as.mu.RLock()
	defer as.mu.RUnlock()
	n := 0
	for i := range as.hooks {
		if as.hooks[i].sealedSecret != "" {
			n++
		}
	}
	return n
}

// HasSubscriber reports whether any ENABLED webhook is subscribed to event
// (directly or via the "*" catch-all). Answered from the atomically published
// subscription index: one atomic pointer load, no lock, no allocation, and — the
// property that matters on the block path — no read-modify-write on any shared
// word, so the check scales WITH core count instead of against it. It used to
// take mu.RLock; subscriptions.go records what that cost and why.
//
// It lets a producer skip the work of firing an alert nobody will receive —
// including, for producers that dispatch asynchronously, skipping the
// goroutine spawn entirely. That matters beyond efficiency: a producer driven
// by an external fault (a failing disk) would otherwise inject goroutine churn
// into every process that has no webhooks configured at all, which is the
// default posture and the state of every test binary.
func (as *Store) HasSubscriber(event string) bool {
	s := as.subs.Load()
	if s == nil {
		s = as.armSubscriptions()
	}
	return s.has(event)
}

// Add stores a new webhook and returns it (secret redacted).
//
// Retired event names are migrated on the way in (normalizeEventNames): this
// is the ingress used by both the admin API and `POST /api/config/import`, so
// a pre-rename config export replayed by a restore keeps its subscription
// instead of coming back permanently unsubscribed.
func (as *Store) Add(h Webhook) Webhook {
	h.Events = normalizeEventNames(h.Events)
	h.SigningDegraded = false // status is derived, never accepted from a caller
	h.ID = fmt.Sprintf("%d", time.Now().UnixNano())
	as.mu.Lock()
	as.hooks = append(as.hooks, h)
	as.publishSubscriptionsLocked()
	persist := as.beginSaveLocked()
	as.mu.Unlock()
	persist() // fsync-backed disk I/O, deliberately outside mu
	sanitised := h
	sanitised.Secret = ""
	return sanitised
}

// Update replaces the webhook with the given ID. An empty Secret in upd
// preserves the existing secret.
//
// Retired event names are migrated on the way in (normalizeEventNames), so an
// API client still sending a pre-rename name does not silently unsubscribe the
// hook it is editing.
func (as *Store) Update(id string, upd Webhook) bool {
	upd.Events = normalizeEventNames(upd.Events)
	as.mu.Lock()
	persist, ok := noopSave, false
	for i := range as.hooks {
		if as.hooks[i].ID != id {
			continue
		}
		upd.ID = id
		upd.SigningDegraded = false // status is derived, never accepted from a caller
		if upd.URL == "" {
			// Preserve the stored destination. The admin API's shared payload
			// gate admits a URL-less PUT on exactly this promise
			// (webhookPayloadRejected's urlRequired=false arm, ui_security.go),
			// and without it the promise was false: `as.hooks[i] = upd` below
			// took URL wholesale from the payload, so a partial update that
			// only toggled Enabled or renamed the hook BLANKED the URL while
			// leaving the subscription in place. HasSubscriber then still
			// reported true, every matching alert was still dispatched, and
			// each delivery died at the validWebhookURL barrier — silent loss
			// of security-alert delivery, which is the one kind of loss an
			// operator cannot notice. An empty URL is never a valid stored
			// state (ValidateURL rejects it and create requires it), so
			// carrying it forward cannot mask a legitimate intent to clear.
			upd.URL = as.hooks[i].URL
		}
		if upd.Secret == "" {
			upd.Secret = as.hooks[i].Secret // preserve existing secret if not updated
			// Carry the un-unwrappable ciphertext across too: an edit that does
			// not touch the secret must not be the thing that destroys it.
			upd.sealedSecret = as.hooks[i].sealedSecret
		} else {
			// A caller-supplied secret REPLACES the degraded one. Cleared
			// explicitly rather than relying on the caller's zero value, so the
			// invariant "sealedSecret != \"\" implies Secret == \"\"" holds even
			// for an in-package caller that round-trips a GetByID copy.
			upd.sealedSecret = ""
		}
		as.hooks[i] = upd
		as.publishSubscriptionsLocked()
		persist, ok = as.beginSaveLocked(), true
		break
	}
	as.mu.Unlock()
	persist() // fsync-backed disk I/O, deliberately outside mu
	return ok
}

// Delete removes the webhook with the given ID.
func (as *Store) Delete(id string) bool {
	as.mu.Lock()
	persist, ok := noopSave, false
	for i := range as.hooks {
		if as.hooks[i].ID == id {
			as.hooks = append(as.hooks[:i], as.hooks[i+1:]...)
			as.publishSubscriptionsLocked()
			persist, ok = as.beginSaveLocked(), true
			break
		}
	}
	as.mu.Unlock()
	persist() // fsync-backed disk I/O, deliberately outside mu
	return ok
}

// GetByID returns the webhook with the given ID (secret included — callers
// use it for delivery/signing, never for display).
func (as *Store) GetByID(id string) (Webhook, bool) {
	as.mu.RLock()
	defer as.mu.RUnlock()
	for _, h := range as.hooks {
		if h.ID == id {
			return h, true
		}
	}
	return Webhook{}, false
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

// Dispatch fans payload out to all enabled webhooks matching event.
// Always non-blocking: delivery happens in background goroutines.
// Q17: Duplicate events with the same event+detail are suppressed within
// dedupTTL. package main's fireAlert wrapper (installed as the alerts.Fire
// sink) calls this on the process-wide store.
func (as *Store) Dispatch(event string, payload Payload) {
	payload.Event = event

	// Q17: Dedup — skip if same event+detail fired recently.
	//
	// Deliberately AHEAD of the Timestamp default below, which it used to sit
	// behind. Suppression is the COMMON answer on this path, not the rare one:
	// every producer that reaches Dispatch at request rate is fault-driven (a
	// block flood, a resolver outage, a scanner outage), and those producers put
	// a LOW-cardinality value in Detail — a rule name, a bounded reason class —
	// so a flood against one rule collapses onto one key that the 30s window
	// suppresses by construction. Formatting a timestamp for a payload that is
	// then dropped cost ~121ns and one 24-byte allocation per blocked request,
	// on the one path where the node has least headroom. Nothing observes
	// payload.Timestamp on the suppressed return — payload is a by-value copy
	// and Dispatch is the only writer — so this is reordering, not a behavior
	// change; a delivered payload is stamped exactly as before.
	if as.dedupSuppressed(event, payload.Detail) {
		return
	}
	if payload.Timestamp == "" {
		payload.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	as.mu.RLock()
	hooks := make([]Webhook, len(as.hooks))
	copy(hooks, as.hooks)
	as.mu.RUnlock()

	for _, h := range hooks {
		if !h.Enabled {
			continue
		}
		matched := false
		for _, ev := range h.Events {
			if ev == event || ev == "*" {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		// Use semaphore to bound concurrent deliveries (P4).
		hookCopy := h
		pCopy := payload
		select {
		case webhookSem <- struct{}{}:
			go func() {
				defer func() { <-webhookSem }()
				if ok := as.Deliver(hookCopy, pCopy); !ok {
					enqueueRetry(hookCopy.ID, pCopy, 1) // F16: retry on failure
				}
			}()
		default:
			enqueueRetry(hookCopy.ID, pCopy, 0) // F16: queue when semaphore full
		}
	}
}

// dedupSuppressed records the dedup key and reports whether an identical
// event+detail fired within dedupTTL (Q17).
//
// CHAOS-27: the dedup key is "event:detail", and the request-path producers
// put the requested host in Detail — so a scanning flood against thousands of
// distinct hosts produces thousands of DISTINCT keys that the window cannot
// suppress by construction. Two properties therefore have to hold under that
// load, and neither did:
//
//   - Bounded memory. Growth was limited only by (alert rate × dedupTTL), on
//     the same attacker-controlled key space that topHosts (store.go) is
//     already hard-capped for.
//   - Bounded CPU. The expiry scan ran on EVERY dispatch, O(len(map)) under a
//     process-wide mutex — quadratic in the flood, with every other alert
//     producer blocked behind the lock.
//
// The scan is now amortised (at most once per dedupPruneEvery inserts) and
// the map is hard-capped by a separate O(over-cap) eviction. Eviction fails
// toward MORE deliveries, never fewer: dropping a live key can only cost one
// extra delivery of a duplicate, and that fan-out is still bounded by the
// 10-slot delivery semaphore and the 500-cap retry queue. Silencing a real
// alert to save memory would be the wrong trade for a security control.
//
// It takes the two halves SEPARATELY rather than a joined string, and that is
// the allocation contract rather than a style choice. The caller used to hand it
// `event + ":" + Detail`, so every dispatch — including the suppressed majority
// — paid a 32-byte heap allocation to build a key that was then only LOOKED UP
// and thrown away. Rendering the key into a frame-local scratch instead lets the
// read go through `as.dedupMap[string(key)]`, which the compiler hashes in place
// without materialising a string, so a suppressed dispatch is allocation-free.
// Only an ADMITTED dispatch converts, because only then does the map have to own
// the key — and an admitted dispatch is about to do an HTTP delivery, next to
// which one 32-byte string is nothing.
//
// The key BYTES are unchanged (event + dedupKeySep + detail), so the on-map
// encoding every CHAOS-27 assertion indexes by still holds verbatim.
func (as *Store) dedupSuppressed(event, detail string) bool {
	// Rendered before the lock: the lock hold must not grow to pay for this.
	var scratch [dedupKeyScratch]byte
	key := append(scratch[:0], event...)
	key = append(key, dedupKeySep)
	key = append(key, detail...)

	as.dedupMu.Lock()
	defer as.dedupMu.Unlock()
	if as.dedupMap == nil {
		as.dedupMap = map[string]time.Time{}
	}
	now := time.Now()
	// No allocation: a map index on string(byteSlice) hashes the bytes in place.
	// This is the common answer under any flood, so it is the one that must be
	// free. A regression that reintroduces a string conversion here is caught by
	// TestDedupSuppressedHitIsAllocationFree, not by review.
	if last, ok := as.dedupMap[string(key)]; ok && now.Sub(last) < dedupTTL {
		return true
	}
	// Admitted. The map must own its key, so this is the one conversion that
	// allocates — exactly what the old unconditional concatenation cost, now
	// charged only to a dispatch that will actually be delivered.
	dedupKey := string(key)
	as.dedupMap[dedupKey] = now
	as.dedupSincePrune++
	// Two different costs, deliberately kept apart. The expiry scan is O(len)
	// and runs on a schedule; the cap is enforced every insert but costs only
	// O(number over cap) — which, once the map is full, is one deletion. A
	// single check of `len > cap` calling the O(len) scan would have made a
	// sustained flood pay a full scan PER alert: bounded memory, but the same
	// quadratic CPU under the same process-wide mutex.
	if as.dedupSincePrune >= dedupPruneEvery {
		as.pruneExpiredLocked(now)
	}
	if len(as.dedupMap) > maxDedupEntries {
		// Over cap. Before charging an eviction, make sure the excess is LIVE.
		// The prune schedule counts INSERTS but entries expire with TIME, and a
		// quiet period has no inserts — so a map left full by a finished flood
		// sits there entirely stale, and evicting from it would fabricate a
		// saturation signal on a monotonic counter (and could drop the key just
		// inserted). Rate-limited by time so a SUSTAINED flood, where the scan
		// finds nothing to reclaim, still does not pay O(len) per alert.
		if now.Sub(as.dedupLastPrune) >= dedupPruneMinInterval {
			as.pruneExpiredLocked(now)
		}
		as.evictOverCapLocked(now, dedupKey)
	}
	return false
}

// pruneExpiredLocked drops keys older than dedupTTL and re-arms both prune
// triggers. O(len); amortised by the caller. Caller holds dedupMu.
func (as *Store) pruneExpiredLocked(now time.Time) {
	as.dedupPruneRuns++
	as.dedupSincePrune = 0
	as.dedupLastPrune = now
	for k, t := range as.dedupMap {
		if now.Sub(t) > dedupTTL {
			delete(as.dedupMap, k)
		}
	}
}

// evictOverCapLocked enforces maxDedupEntries. Expiry alone is rate-bound,
// not size-bound: a fast enough flood adds keys faster than dedupTTL retires
// them. The caller guarantees the map has been pruned recently, so anything
// evicted here is a LIVE key and the eviction counter means what it says.
//
// keep is the key just inserted, skipped so the alert that triggered this
// call is never the one dropped. Go randomises map iteration order, so the
// rest is a random eviction and not an oldest-first one — under a flood every
// live entry is inside the same 30s window anyway, and the cost of evicting
// the wrong one is one duplicate delivery, never a missed alert.
//
// A key that has already expired is deleted but NOT charged: it was dead, so
// dropping it is reclamation, not saturation. That keeps the counter exact
// even in the window between an entry expiring and the next prune reclaiming
// it, so `dedup_evictions_total` only ever means "live keys arrived faster
// than the window could hold them". Caller holds dedupMu.
func (as *Store) evictOverCapLocked(now time.Time, keep string) {
	as.evictLocked(now, keep, len(as.dedupMap)-maxDedupEntries)
}

// evictLocked drops up to over entries other than keep, charging only the live
// ones (see evictOverCapLocked). Caller holds dedupMu.
//
// keep is set aside BEFORE the scan and restored after it, so it is never a
// candidate and the scan has no branch for it. A skip inside the loop would run
// only when the randomised iteration happened to reach keep before enough
// other keys had gone: about 1 call in 4,097 at the cap. That made coverage of
// the skip differ between identical CI runs (CI-REDESIGN §29). The outcome is
// the same either way: keep survives and the same number of other keys go.
func (as *Store) evictLocked(now time.Time, keep string, over int) {
	if over <= 0 {
		return
	}
	kept, held := as.dedupMap[keep]
	delete(as.dedupMap, keep)
	deleted, charged := 0, 0
	for k, t := range as.dedupMap {
		delete(as.dedupMap, k)
		deleted++
		if now.Sub(t) <= dedupTTL {
			charged++
		}
		if deleted >= over {
			break
		}
	}
	if held {
		as.dedupMap[keep] = kept
	}
	dedupEvicted.Add(int64(charged))
}

// DedupEvictionsTotal reports how many dedup keys were evicted by the
// CHAOS-27 cap. Non-zero means the alert key space is being flooded (a
// scanning/beaconing wave, or a producer emitting unique Detail text per
// request) and that duplicate suppression is degraded — alerts may be
// delivered more than once per window, never fewer.
func DedupEvictionsTotal() int64 { return dedupEvicted.Load() }

// DedupTracked reports how many dedup keys are currently held (≤ the cap).
func (as *Store) DedupTracked() int {
	as.dedupMu.Lock()
	defer as.dedupMu.Unlock()
	return len(as.dedupMap)
}

// ResetDedupForTest clears the Q17 dedup window so a test can fire the same
// event+detail twice and observe both deliveries (needed under -count>1 /
// -shuffle=on where a previous run already fired the pair).
func (as *Store) ResetDedupForTest() {
	as.dedupMu.Lock()
	as.dedupMap = map[string]time.Time{}
	as.dedupMu.Unlock()
}

// ── Delivery ──────────────────────────────────────────────────────────────────

// validWebhookURL matches http:// or https:// followed by at least one host
// character. Used as a CodeQL-recognised RegexpCheck barrier guard for
// go/request-forgery (CodeQL treats regexp.MatchString on the tainted value
// as a sanitiser in both branches).
var validWebhookURL = regexp.MustCompile(`^https?://[^/]`)

// ── Delivery client (CHAOS-27) ────────────────────────────────────────────────
//
// ONE shared, pooled client for every webhook delivery. It used to be built
// per attempt, inside deliverAttempt:
//
//	client := &http.Client{Timeout: 5s, Transport: &http.Transport{DialContext: ...}}
//
// which is the documented net/http footgun. After a successful POST the
// keep-alive connection is returned to that Transport's idle pool — a pool
// nothing holds a reference to any more, whose zero-value IdleConnTimeout
// means "never expire", and which net/http does not finalize. Its persistConn
// read/write goroutines keep the Transport (and the socket) alive until the
// PEER decides to close. So every delivered alert cost one FD and two
// goroutines, held for as long as the receiver tolerated an idle connection.
//
// The P4 semaphore did not bound this: it caps CONCURRENT deliveries (10),
// not CUMULATIVE sockets. Neither did the Q17 dedup window, because its key
// embeds the attacker-supplied host (see dedupSuppressed). A scanning flood
// against a deployment with a webhook configured is therefore a slow FD leak
// in the alerting plane that ends in `accept: too many open files` in the
// PROXY plane — the alert path taking down the data path, and worst exactly
// when alert volume peaks, i.e. while under attack.
//
// Reuse does not weaken the SSRF guard. ssrf.SafeDialContext runs on every
// DIAL, and a pooled connection is a connection to an address that already
// passed the check; reuse cannot reach an address that was never validated.
// IdleConnTimeout bounds how long a validated-then-rebound host stays
// reachable, matching the pooled clients already used for feed and OTLP
// egress (internal/blocklistfeed, internal/otlp).
func newDeliveryTransport(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		DialContext:           dial,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// deliveryTimeout is one delivery attempt's deadline. Named (it was an inline
// 5s literal in two places) because the retry pass's budget and in-flight lease
// are both reasoned about as multiples of it.
const deliveryTimeout = 5 * time.Second

// deliveryClient is the process-wide webhook delivery client. The per-attempt
// deadline is unchanged: deliveryTimeout here plus the caller's request context.
var deliveryClient = &http.Client{
	Timeout:   deliveryTimeout,
	Transport: newDeliveryTransport(ssrf.SafeDialContext),
}

// Deliver performs one delivery attempt (attempt=1) and records the result.
// Exposed for main's webhook-test admin endpoint; Dispatch and the retry
// loop use it internally.
//
// The delivery is bounded by deliveryTimeout but not otherwise cancellable;
// callers that hold a lifecycle context (the retry pass) use
// deliverAttemptContext so a shutdown aborts the in-flight POST instead of
// waiting it out (CHAOS-93 RT-2).
func (as *Store) Deliver(h Webhook, payload Payload) bool {
	return as.deliverAttemptContext(context.Background(), h, payload, 1)
}

// deliverAttemptContext performs the actual HTTP POST and records the result.
// The caller's lifecycle context is the parent of the per-delivery timeout, and
// the attempt number is the one the caller actually knows. `attempt` reaches
// the delivery record, which is what the admin delivery-history surface
// renders — the retry pass used to go through Deliver and therefore recorded
// every re-delivery as attempt 1 (CHAOS-93 RT-5).
func (as *Store) deliverAttemptContext(parent context.Context, h Webhook, payload Payload, attempt int) bool {
	record := Delivery{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		WebhookID:   h.ID,
		WebhookName: h.Name,
		Event:       payload.Event,
		Attempt:     attempt,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		record.Error = "json marshal: " + err.Error()
		as.RecordDelivery(record)
		return false
	}
	// Regexp barrier: CodeQL recognises Regexp.MatchString as an SSRF
	// sanitiser, breaking the taint chain on h.URL.
	if !validWebhookURL.MatchString(h.URL) {
		obs.Printf("Alert webhook %q: invalid URL, skipping delivery", obs.Sanitize(h.Name))
		record.Error = "invalid URL"
		as.RecordDelivery(record)
		return false
	}
	ctx, cancel := context.WithTimeout(parent, deliveryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		obs.Printf("Alert webhook %q: build request error: %s", obs.Sanitize(h.Name), deliveryErrText(err))
		record.Error = deliveryErrText(err)
		as.RecordDelivery(record)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Culvert-Alerts/1.0")
	if h.Secret != "" {
		mac := hmac.New(sha256.New, []byte(h.Secret))
		mac.Write(body)
		req.Header.Set("X-Culvert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	// SSRF defence-in-depth: the shared client dials through
	// ssrf.SafeDialContext, which resolves DNS and rejects connections to
	// private/loopback IPs at the dial level (CHAOS-27: shared, not per
	// attempt — see deliveryClient).
	resp, err := deliveryClient.Do(req)
	if err != nil {
		obs.Printf("Alert webhook %q: delivery error: %s", obs.Sanitize(h.Name), deliveryErrText(err))
		record.Error = deliveryErrText(err)
		as.RecordDelivery(record)
		return false
	}
	resp.Body.Close()
	record.StatusCode = resp.StatusCode
	if resp.StatusCode >= 400 {
		obs.Printf("Alert webhook %q: non-2xx response %d", h.Name, resp.StatusCode)
		record.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		as.RecordDelivery(record)
		return false
	}
	record.Success = true
	as.RecordDelivery(record)
	return true
}

// ── F16: Alert Retry Queue ────────────────────────────────────────────────────

const (
	retryMax      = 3
	retryBaseSec  = 5 // exponential: 5s, 15s, 45s
	retryQueueMax = 500

	// retryLease is how long a CLAIMED entry is held out of the ready set while
	// its delivery is in flight. It is the crash window, not a delay: a pass
	// that completes re-arms the entry on its own backoff, so the lease is only
	// ever observed when the process died between the claim and the resolve
	// (CHAOS-93 RT-1). Comfortably above deliveryTimeout so a slow-but-live
	// delivery is never double-sent by the next pass.
	retryLease = 60 * time.Second
)

// retryPassBudget bounds ONE pass of the retry loop. A pass delivers serially
// and each delivery may burn the full deliveryTimeout, so without a budget a
// full queue against a blackholing webhook occupies the loop for
// retryQueueMax × deliveryTimeout ≈ 42 minutes (CHAOS-93 RT-2). The budget does
// not slow recovery down — the loop re-enters on the next tick and resumes from
// the durable queue — it just stops one pass from becoming an unbounded,
// uncancellable stretch of work.
//
// A var (not a const) so the budget gate can shrink it rather than spending the
// real budget in CI. Production code never reassigns it.
var retryPassBudget = 30 * time.Second

// retryFile is a var (not const) so tests can redirect writes to a temp dir
// and so the appliance can bind it to its persisted-state root at boot
// (SetRetryQueuePath). Production code never reassigns it after boot.
var retryFile = "/data/alert_retry_queue.json"

// SetRetryQueuePath binds the durable webhook retry queue to path. Called
// once at boot, before Init, when the persisted-state root is resolved.
func SetRetryQueuePath(path string) { retryFile = path }

// RetryQueuePath reports the durable webhook retry queue path.
func RetryQueuePath() string { return retryFile }

// retryEntry represents a failed webhook delivery queued for retry.
//
// ID is this node's local identity for the entry, assigned on enqueue and
// persisted. It exists because the retry pass now resolves an entry it claimed
// EARLIER (CHAOS-93 RT-1): the entry stays in the durable queue across its own
// delivery attempt, so the pass needs a way to name the one it is holding that
// does not break when a concurrent enqueue shifts the slice. Matching on
// content would not do — two identical alerts for one webhook are an ordinary
// occurrence, and the queue is allowed to hold both.
//
// `omitempty` plus assignRetryIDsLocked keeps the file backward compatible: a
// queue persisted before this field existed loads with ID 0 everywhere and is
// renumbered at load.
type retryEntry struct {
	ID        uint64    `json:"id,omitempty"`
	WebhookID string    `json:"webhook_id"`
	Payload   Payload   `json:"payload"`
	Attempt   int       `json:"attempt"`
	NextRetry time.Time `json:"next_retry"`
}

var (
	retryMu    sync.Mutex
	retryQueue []retryEntry

	// retryNextID issues retryEntry.ID. Guarded by retryMu; monotonic within a
	// process and re-seeded past the persisted maximum at load.
	retryNextID uint64

	// retryExhaustedTotal / retryDroppedTotal count deliveries that were
	// permanently given up on (all attempts used, or the queue was full) so
	// an admin can see alerting degradation on the delivery-history API
	// instead of only in the log line below.
	retryExhaustedTotal atomic.Int64
	retryDroppedTotal   atomic.Int64
)

// RetryQueueDepth returns the number of failed deliveries currently queued
// for retry.
func RetryQueueDepth() int {
	retryMu.Lock()
	defer retryMu.Unlock()
	return len(retryQueue)
}

// RetryExhaustedTotal returns the count of deliveries that used up all retry
// attempts and were permanently dropped.
func RetryExhaustedTotal() int64 {
	return retryExhaustedTotal.Load()
}

// RetryDroppedTotal returns the count of deliveries dropped because the
// retry queue was at capacity (retryQueueMax).
func RetryDroppedTotal() int64 {
	return retryDroppedTotal.Load()
}

// enqueueRetry adds a failed delivery to the retry queue.
func enqueueRetry(hookID string, payload Payload, attempt int) {
	retryMu.Lock()
	exhausted, dropped := enqueueRetryLocked(hookID, payload, attempt)
	if !exhausted {
		// An exhausted attempt mutates nothing; anything else (queued, or
		// refused by the cap) persists, exactly as before.
		saveRetryQueueLocked()
	}
	retryMu.Unlock()
	noteRetryOutcome(hookID, payload, attempt, exhausted, dropped)
}

// enqueueRetryLocked is enqueueRetry's queue mutation, split out so resolveRetry
// can remove a claimed entry and queue its next attempt in ONE critical section.
// It reports which give-up path was taken, if either, so the counters and the
// log line are emitted by noteRetryOutcome outside retryMu — the lock stays off
// the logging path, as it was before the split.
func enqueueRetryLocked(hookID string, payload Payload, attempt int) (exhausted, dropped bool) {
	if attempt >= retryMax {
		return true, false
	}
	if len(retryQueue) >= retryQueueMax {
		return false, true
	}
	retryNextID++
	retryQueue = append(retryQueue, retryEntry{
		ID:        retryNextID,
		WebhookID: hookID,
		Payload:   payload,
		Attempt:   attempt,
		NextRetry: time.Now().Add(retryBackoff(attempt)),
	})
	return false, false
}

// retryBackoff is the per-attempt delay: retryBaseSec tripling per attempt
// (5s, 15s, 45s).
func retryBackoff(attempt int) time.Duration {
	backoff := time.Duration(retryBaseSec) * time.Second
	for i := 0; i < attempt; i++ {
		backoff *= 3
	}
	return backoff
}

// noteRetryOutcome records a permanently given-up delivery on the counters the
// delivery-history API exports, and logs it. Called with retryMu NOT held.
func noteRetryOutcome(hookID string, payload Payload, attempt int, exhausted, dropped bool) {
	switch {
	case exhausted:
		retryExhaustedTotal.Add(1)
		obs.Printf("Alert retry exhausted for webhook %q event %q after %d attempts",
			obs.Sanitize(hookID), obs.Sanitize(payload.Event), attempt)
	case dropped:
		retryDroppedTotal.Add(1)
		obs.Printf("Alert retry queue full (%d entries), dropping retry for webhook %q event %q",
			retryQueueMax, obs.Sanitize(hookID), obs.Sanitize(payload.Event))
	}
}

// StartRetryLoop runs a background loop that retries failed deliveries.
// current resolves the store on every pass, so package main can pass a
// closure over its process-wide singleton (tolerating test reassignment —
// the pre-extraction loop read the global on each tick the same way).
func StartRetryLoop(ctx context.Context, current func() *Store) {
	// Load persisted retry queue on startup.
	retryMu.Lock()
	if data, err := os.ReadFile(retryFile); err == nil {
		_ = json.Unmarshal(data, &retryQueue)
	}
	assignRetryIDsLocked()
	retryMu.Unlock()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// CHAOS-24: contain the ROUND. This loop is the only thing that
			// re-delivers failed webhooks, so letting a panic kill the process
			// would turn a bad queue entry into a gateway outage; letting it
			// kill the goroutine would silently strand every retry forever.
			obs.SafeCall("alerts_retry", func() { processRetryQueue(ctx, current()) })
		}
	}
}

// processRetryQueue runs ONE pass of the retry queue: it claims a due entry,
// delivers it, resolves it, and repeats until nothing is due, the pass budget
// is spent or ctx is cancelled.
//
// CHAOS-93 RT-1 — why it claims one entry at a time instead of draining the
// ready set up front. The original pass moved EVERY due entry out of
// retryQueue, persisted the truncated queue, and only then started delivering
// them one by one at up to deliveryTimeout each. For the length of that pass
// the not-yet-attempted entries existed solely in a local slice: absent from
// memory's queue and absent from the file. An ordinary restart — SIGTERM on a
// config reload, the lifecycle ctx cancelled at shutdown order 40 while the
// pass runs on, OOM, a node reboot — therefore discarded all of them, and
// discarded them in SILENCE: neither retryExhaustedTotal nor retryDroppedTotal
// covers this path, the delivery history never records an attempt, and no line
// is logged. Against a blackholing webhook the window was the full pass, up to
// retryQueueMax × deliveryTimeout ≈ 42 minutes, and the loss up to
// retryQueueMax-1 alerts. Losing alerts quietly is the worst available failure
// for the plane whose job is to report that something else broke; it is the
// ST-8 shape (§13) in the alert queue.
//
// So an entry stays in the durable queue across its own delivery attempt. A
// claim re-arms NextRetry to now+retryLease, which holds the entry out of the
// ready set for the attempt without removing it, and persists that — so a
// crash mid-attempt leaves the entry queued and it is retried after the lease
// with its attempt count intact (the attempt did not complete, so it is not
// charged). The entry leaves the queue only when its attempt has RESOLVED:
// removed on success, re-armed on its own backoff by enqueueRetry on failure.
// internal/support's upload queue (support_upload_queue.go) already works this
// way — the entry holds an `uploading` state in the durable queue rather than
// being lifted out of it.
func processRetryQueue(ctx context.Context, store *Store) {
	if store == nil {
		return
	}
	deadline := time.Now().Add(retryPassBudget)
	for {
		if ctx.Err() != nil {
			return // shutdown: the unattempted entries are still queued and durable
		}
		if !time.Now().Before(deadline) {
			// CHAOS-93 RT-2: one pass is bounded. The loop re-enters on the
			// next tick and resumes from the durable queue, so this caps a
			// pass's LENGTH without capping recovery.
			return
		}
		claimed, ok := claimNextRetry(time.Now())
		if !ok {
			return // nothing due
		}
		hook, found := store.GetByID(claimed.WebhookID)
		if !found || !hook.Enabled {
			// Pre-existing behaviour: a retry for a webhook the operator
			// deleted or disabled is dropped rather than held. It has to be
			// dropped EXPLICITLY now that the claim leaves it in the queue.
			dropRetry(claimed.ID)
			continue
		}
		delivered := retryDeliver(ctx, store, hook, claimed)
		if !delivered && ctx.Err() != nil {
			// Interrupted, not failed. A cancelled POST returns the same false
			// a badly-answering webhook does, and resolveRetry cannot tell them
			// apart — so charging this one would spend an attempt the webhook
			// never saw, and for an entry already on its last attempt it would
			// REMOVE the alert and count it "exhausted after retryMax
			// attempts". That is the RT-1 loss again, one entry wide: an alert
			// discarded by an ordinary shutdown. Cancellation can also land
			// between this loop's ctx check and the request, so the check has
			// to be here, AFTER the attempt, not only before it.
			//
			// An attempt that did not happen is not charged: the claim already
			// left the entry in the durable queue, so returning now preserves
			// it at its original attempt count, due again after the lease.
			return
		}
		resolveRetry(claimed, delivered)
	}
}

// retryDeliver is the retry pass's delivery seam (the startupAlertFire pattern
// in package main). Production is the store's context-aware delivery; the
// CHAOS-93 gates replace it so they can observe the durable queue WHILE an
// attempt is in flight, which is the whole property under test and is otherwise
// unobservable — the real path needs a reachable webhook origin, and
// ssrf.SafeDialContext correctly refuses the loopback address a test server
// would be on.
var retryDeliver = func(ctx context.Context, store *Store, h Webhook, e retryEntry) bool {
	// retryEntry.Attempt counts the attempts ALREADY made — 1 after a failed
	// first delivery, 0 for an entry queued because the delivery semaphore was
	// full and nothing was tried — so the delivery about to happen is the next
	// one after that.
	return store.deliverAttemptContext(ctx, h, e.Payload, e.Attempt+1)
}

// claimNextRetry takes the earliest entry due at now, re-arms it to
// now+retryLease in the durable queue and returns a copy of it as claimed.
// Reports false when nothing is due.
func claimNextRetry(now time.Time) (retryEntry, bool) {
	retryMu.Lock()
	defer retryMu.Unlock()
	best := -1
	for i := range retryQueue {
		if !now.After(retryQueue[i].NextRetry) {
			continue
		}
		if best < 0 || retryQueue[i].NextRetry.Before(retryQueue[best].NextRetry) {
			best = i
		}
	}
	if best < 0 {
		return retryEntry{}, false
	}
	retryQueue[best].NextRetry = now.Add(retryLease)
	claimed := retryQueue[best]
	saveRetryQueueLocked()
	return claimed, true
}

// resolveRetry closes out a claimed entry: removed from the durable queue on a
// successful delivery, replaced by its next attempt on a failed one.
//
// The removal and the re-arm are one critical section so the entry is never
// absent from the queue with its attempt unresolved — the defect this function
// exists to avoid, one scale down.
func resolveRetry(claimed retryEntry, delivered bool) {
	if delivered {
		dropRetry(claimed.ID)
		return
	}
	retryMu.Lock()
	removeRetryLocked(claimed.ID)
	exhausted, dropped := enqueueRetryLocked(claimed.WebhookID, claimed.Payload, claimed.Attempt+1)
	saveRetryQueueLocked()
	retryMu.Unlock()
	noteRetryOutcome(claimed.WebhookID, claimed.Payload, claimed.Attempt+1, exhausted, dropped)
}

// dropRetry removes one entry by id and persists the queue.
func dropRetry(id uint64) {
	retryMu.Lock()
	defer retryMu.Unlock()
	if removeRetryLocked(id) {
		saveRetryQueueLocked()
	}
}

// removeRetryLocked deletes the entry with the given id, reporting whether it
// was present. An id of 0 matches nothing: 0 is the "never assigned" value, and
// a persisted queue is renumbered off it at load.
func removeRetryLocked(id uint64) bool {
	if id == 0 {
		return false
	}
	for i := range retryQueue {
		if retryQueue[i].ID != id {
			continue
		}
		retryQueue = append(retryQueue[:i], retryQueue[i+1:]...)
		return true
	}
	return false
}

// assignRetryIDsLocked renumbers a queue loaded from disk: entries persisted
// before retryEntry carried an id get one, and retryNextID is seeded past every
// id in the file so a restart cannot reissue one.
func assignRetryIDsLocked() {
	for i := range retryQueue {
		if retryQueue[i].ID > retryNextID {
			retryNextID = retryQueue[i].ID
		}
	}
	for i := range retryQueue {
		if retryQueue[i].ID == 0 {
			retryNextID++
			retryQueue[i].ID = retryNextID
		}
	}
}

func saveRetryQueueLocked() {
	data, err := json.Marshal(retryQueue)
	if err != nil {
		return
	}
	_ = fileutil.AtomicWrite(retryFile, data, 0o600)
}
