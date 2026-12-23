package main

// Sluice CDR instance registry + process-wide client lifecycle.
//
// An "instance" is one enrolled Sluice server.  Phase 1 shipped the client
// primitives (cdr.go); Phase 2a adds:
//
//   - A JSON-backed instance registry so Culvert remembers enrolled Sluice
//     servers across restarts.  Structured for N instances even though
//     Phase 2 only uses the first one — the shape needs to stabilise now
//     so Phase 2b's proxy wiring doesn't churn.
//
//   - A process-wide singleton CDRClient, initialised from config + registry
//     at startup, closed cleanly at shutdown.  handleTunnelInspect (Phase 2b)
//     will call `cdrActiveClient()` to get the live client.
//
// The client is NOT a ConfigSnapshot-syncable field yet.  Phase 2c adds
// that when the Control Plane starts pushing CDR config to Data Planes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/KidCarmi/Culvert/internal/fileutil"
	"github.com/KidCarmi/Culvert/internal/secret"
)

// ─── Instance model ─────────────────────────────────────────────────────────

// CDREnrolledInstance is one Sluice server Culvert has completed enrollment
// against.  The mTLS material lives on disk (paths point at PEM files) so
// keys never enter the JSON registry — leak resistance follows the same
// pattern as Culvert's DataPlane cert storage.
type CDREnrolledInstance struct {
	// Name is a unique operator-chosen label (e.g. "sluice-us-east-01").
	Name string `json:"name"`

	// Endpoint is the gRPC address (host:port) Culvert dials.
	Endpoint string `json:"endpoint"`

	// ServerFingerprint is the TOFU-pinned SHA-256 hex of Sluice's server
	// cert.  "sha256:" prefix stripped on store.
	ServerFingerprint string `json:"serverFingerprint"`

	// On-disk paths for the mTLS bundle returned by Sluice.Enroll.
	// All three MUST be under the same directory (enforced at write time).
	CACertPath     string `json:"caCertPath"`
	ClientCertPath string `json:"clientCertPath"`
	ClientKeyPath  string `json:"clientKeyPath"`

	// ClientCertFingerprint is the SHA-256 fingerprint of OUR client cert
	// as issued by Sluice ("sha256:<hex>", sluiceauth.Fingerprint form).
	// This is the ONLY key Sluice accepts for revocation, so it is
	// recorded durably at enroll time and refreshed on renewal — a local
	// delete shreds the PEMs, and without this field the still-trusted
	// credential on the Sluice side would become unidentifiable (2E-C).
	// Non-secret (a public-cert digest). Empty on pre-2E-C entries.
	ClientCertFingerprint string `json:"clientCertFingerprint,omitempty"`

	// Credentials is the bounded, durable credential LINEAGE (2E-C R7,
	// cdr_lineage.go): every generation Sluice issued for this instance
	// with its own state, so a still-valid predecessor stays identifiable
	// (and revocable) after a renewal, a restart or a local delete.
	// Non-secret. Synthesised from ClientCertFingerprint for pre-lineage
	// entries at load.
	Credentials []CDRCredentialGeneration `json:"credentials,omitempty"`

	// Metadata for the admin GUI (Phase 3); populated from Enroll + Health.
	EnrolledAt time.Time `json:"enrolledAt"`
	Version    string    `json:"version,omitempty"`    // from last Health
	LastHealth time.Time `json:"lastHealth,omitempty"` // zero = never probed

	// Enabled is a soft toggle separate from registration.  Disabled
	// instances are skipped by the client picker but kept in the registry
	// so re-enabling doesn't require re-enrollment.
	Enabled *bool `json:"enabled,omitempty"` // nil or true = active

	// RotatedFingerprint + RotatedFingerprintUntilUnix track an active
	// Sluice server-cert rotation.  Populated by the health poller from
	// HealthResponse.rotated_fingerprint* fields.  Empty / 0 when no
	// rotation is active.  When the window passes, the poller promotes
	// RotatedFingerprint to ServerFingerprint and clears these two
	// fields — the new cert is now the canonical pin.
	RotatedFingerprint          string `json:"rotatedFingerprint,omitempty"`
	RotatedFingerprintUntilUnix int64  `json:"rotatedFingerprintUntilUnix,omitempty"`
}

// IsEnabled mirrors policy.go's ruleIsEnabled — nil pointer = active.
func (i *CDREnrolledInstance) IsEnabled() bool {
	return i == nil || i.Enabled == nil || *i.Enabled
}

// ─── Registry ───────────────────────────────────────────────────────────────

// CDRInstanceRegistry is the persisted list of enrolled Sluice servers.
// Thread-safe; JSON-backed at `path`.
type CDRInstanceRegistry struct {
	mu        sync.RWMutex
	instances []*CDREnrolledInstance
	path      string
	version   int64
	updatedAt string
}

var cdrInstances = &CDRInstanceRegistry{}

// Version reports the monotonic counter + last-updated RFC3339 timestamp.
func (r *CDRInstanceRegistry) Version() (int64, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.version, r.updatedAt
}

// bumpVersion MUST be called under r.mu.Lock().
func (r *CDRInstanceRegistry) bumpVersion() {
	r.version++
	r.updatedAt = time.Now().UTC().Format(time.RFC3339)
}

// Load reads the registry from disk.  Missing file = empty registry.
func (r *CDRInstanceRegistry) Load(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.path = path
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("cdr instances: read %q: %w", sanitizeLog(path), err)
	}
	var list []*CDREnrolledInstance
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("cdr instances: parse %q: %w", sanitizeLog(path), err)
	}
	for i := range list {
		if list[i] != nil {
			normalizeLineageLocked(list[i])
		}
	}
	r.instances = list
	r.bumpVersion()
	return nil
}

// Save atomically persists the registry.  No-op when path is empty
// (in-memory mode for tests).
//
// 2E-C commit boundary: Save takes the WRITE lock and persists while
// holding it, and every mutator persists inside its own critical
// section (saveLocked). The pre-2E-C shape — snapshot under RLock,
// write unlocked — let a concurrent bare Save (the health poller's
// server-cert-rotation path) land a PRE-removal snapshot AFTER
// RemoveByName's own write, resurrecting a deleted (or revoked)
// instance in the durable file for the next boot. Pinned by
// TestCDR2EC_RemovalIsNotResurrectedByConcurrentSave. Do not move the
// write back outside the lock.
func (r *CDRInstanceRegistry) Save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saveLocked()
}

// saveLocked persists the current in-memory list.  MUST be called with
// r.mu held (write mode).  No-op when path is empty.
func (r *CDRInstanceRegistry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(r.instances, "", "  ")
	if err != nil {
		return fmt.Errorf("cdr instances: marshal: %w", err)
	}
	if err := fileutil.AtomicWrite(r.path, data, 0o600); err != nil {
		return fmt.Errorf("cdr instances: %w", err)
	}
	return nil
}

// List returns a shallow snapshot, in registration order.
func (r *CDRInstanceRegistry) List() []*CDREnrolledInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*CDREnrolledInstance, len(r.instances))
	copy(out, r.instances)
	return out
}

// Add registers a new instance.  Name must be unique and non-empty.
// Returns a copy of the stored entry (with normalised fingerprint).
func (r *CDRInstanceRegistry) Add(inst CDREnrolledInstance) (CDREnrolledInstance, error) {
	if strings.TrimSpace(inst.Name) == "" {
		return CDREnrolledInstance{}, fmt.Errorf("cdr instances: name required")
	}
	if strings.TrimSpace(inst.Endpoint) == "" {
		return CDREnrolledInstance{}, fmt.Errorf("cdr instances: endpoint required")
	}
	inst.ServerFingerprint = normaliseFingerprint(inst.ServerFingerprint)
	if inst.EnrolledAt.IsZero() {
		inst.EnrolledAt = time.Now().UTC()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.instances {
		if existing.Name == inst.Name {
			safe := strings.ReplaceAll(strings.ReplaceAll(inst.Name, "\n", "_"), "\r", "_")
			return CDREnrolledInstance{}, fmt.Errorf("cdr instances: %q already enrolled", safe)
		}
	}
	// Durable-or-nothing: persist inside the critical section; a failed
	// write reverts the in-memory append so memory never claims an
	// instance the next boot will not load (2E-C commit boundary).
	prev := r.instances
	entry := inst
	normalizeLineageLocked(&entry)
	r.instances = append(append([]*CDREnrolledInstance(nil), prev...), &entry)
	if err := r.saveLocked(); err != nil {
		r.instances = prev
		return CDREnrolledInstance{}, err
	}
	r.bumpVersion()
	return entry, nil
}

// RemoveByName removes an instance; returns false if no match.
// Callers are responsible for shredding the cert files on disk — this
// store doesn't know the retention policy.
//
// Durable-or-nothing: the removal persists inside the critical section;
// a failed write restores the entry and reports (false, err), so a
// "removed" answer is always durable (never resurrected at next boot).
func (r *CDRInstanceRegistry) RemoveByName(name string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	found := -1
	for i := range r.instances {
		if r.instances[i].Name == name {
			found = i
			break
		}
	}
	if found < 0 {
		return false, nil
	}
	prev := r.instances
	next := make([]*CDREnrolledInstance, 0, len(prev)-1)
	next = append(next, prev[:found]...)
	next = append(next, prev[found+1:]...)
	r.instances = next
	if err := r.saveLocked(); err != nil {
		r.instances = prev
		return false, err
	}
	r.bumpVersion()
	return true, nil
}

// SnapshotView returns VALUE copies of every instance, in registration
// order. This is the render/read path for the admin API and the pool
// builder — the pointers returned by List/Get alias live registry state
// that the health poller mutates through locked mutators, so reading
// their mutable fields without r.mu is a data race (pinned by
// TestCDR2EC_InstanceListDoesNotRaceHealthPoller).
func (r *CDRInstanceRegistry) SnapshotView() []CDREnrolledInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]CDREnrolledInstance, len(r.instances))
	for i := range r.instances {
		out[i] = *r.instances[i]
	}
	return out
}

// GetCopy returns a value copy of the named instance.
func (r *CDRInstanceRegistry) GetCopy(name string) (CDREnrolledInstance, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.instances {
		if r.instances[i].Name == name {
			return *r.instances[i], true
		}
	}
	return CDREnrolledInstance{}, false
}

// SetHealthMeta records runtime telemetry (Sluice version + last-health
// time) under the lock. Deliberately NOT persisted — purely for the
// admin GUI, matching the pre-2E-C behavior.
func (r *CDRInstanceRegistry) SetHealthMeta(name, version string, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.instances {
		if r.instances[i].Name == name {
			r.instances[i].Version = version
			r.instances[i].LastHealth = at
			return true
		}
	}
	return false
}

// StageRotation records an active Sluice server-cert rotation window
// (dual-pin) and persists. Returns whether anything changed. On a
// persist failure the staged window is KEPT in memory (the poller
// retries the save on its next tick; staging is availability-positive,
// not a trust widening — the new pin came from an authenticated Health
// response).
func (r *CDRInstanceRegistry) StageRotation(name, rotatedFP string, untilUnix int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.instances {
		if r.instances[i].Name != name {
			continue
		}
		if r.instances[i].RotatedFingerprint == rotatedFP &&
			r.instances[i].RotatedFingerprintUntilUnix == untilUnix {
			return false, nil
		}
		r.instances[i].RotatedFingerprint = rotatedFP
		r.instances[i].RotatedFingerprintUntilUnix = untilUnix
		r.bumpVersion()
		return true, r.saveLocked()
	}
	return false, nil
}

// PromoteRotation adopts newPrimary as the canonical server pin (when
// non-empty), clears the rotation window, and persists. Returns whether
// anything changed.
func (r *CDRInstanceRegistry) PromoteRotation(name, newPrimary string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.instances {
		if r.instances[i].Name != name {
			continue
		}
		if r.instances[i].RotatedFingerprint == "" &&
			r.instances[i].RotatedFingerprintUntilUnix == 0 {
			return false, nil
		}
		if newPrimary != "" {
			r.instances[i].ServerFingerprint = newPrimary
		}
		r.instances[i].RotatedFingerprint = ""
		r.instances[i].RotatedFingerprintUntilUnix = 0
		r.bumpVersion()
		return true, r.saveLocked()
	}
	return false, nil
}

// SetClientCertFingerprint updates the recorded client-cert fingerprint
// (renewal path — the live credential changed) and persists. The
// in-memory value is kept even when the persist fails: it is the truth
// about the live cert; the error is returned for the caller to log.
func (r *CDRInstanceRegistry) SetClientCertFingerprint(name, fp string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.instances {
		if r.instances[i].Name != name {
			continue
		}
		if r.instances[i].ClientCertFingerprint == fp {
			return nil
		}
		r.instances[i].ClientCertFingerprint = fp
		r.bumpVersion()
		return r.saveLocked()
	}
	return fmt.Errorf("cdr instances: %q not found", strings.ReplaceAll(strings.ReplaceAll(name, "\n", "_"), "\r", "_"))
}

// Get returns a pointer to the stored instance by name, or nil.
// The returned pointer is into the registry's internal slice — do not
// mutate without holding r.mu.
func (r *CDRInstanceRegistry) Get(name string) *CDREnrolledInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.instances {
		if r.instances[i].Name == name {
			return r.instances[i]
		}
	}
	return nil
}

// firstEnabled returns the first enabled instance, or nil.  Phase 2a's
// single-instance client picker uses this; Phase 2b's pool will replace it.
func (r *CDRInstanceRegistry) firstEnabled() *CDREnrolledInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i := range r.instances {
		if r.instances[i].IsEnabled() {
			return r.instances[i]
		}
	}
	return nil
}

// ─── Fingerprint normalisation ──────────────────────────────────────────────

// normaliseFingerprint strips the "sha256:" prefix and any colons,
// lowercasing the result.  Returns "" unchanged.
func normaliseFingerprint(fp string) string {
	s := strings.TrimSpace(fp)
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.ReplaceAll(s, ":", "")
	return strings.ToLower(s)
}

// ─── Process-wide client lifecycle ──────────────────────────────────────────

// cdrClientState wraps the config snapshot so tests can reset it without
// data races.  The pool itself (cdr_pool.go) owns the actual clients.
var (
	cdrClientMu  sync.RWMutex
	cdrActiveCfg CDRConfig

	// cdrPoolLifecycleMu serializes every whole-pool transition: a rebuild
	// (initCDRClient), a teardown (shutdownCDRClient) and the automatic
	// re-dial of a missing member (reconcileCDRPool, cdr_pool_reconcile.go).
	// Without it, a re-dial that read "enabled" could publish clients after
	// a concurrent disable had already torn the pool down. Lock order:
	// cdrPoolLifecycleMu before cdrClientMu, the registry lock and the pool
	// lock; none of those is ever held while taking it.
	cdrPoolLifecycleMu sync.Mutex

	// cdrBootstrapRedialArmed records that the last pool build was the
	// empty-registry bootstrap and it failed. Guarded by cdrPoolLifecycleMu.
	cdrBootstrapRedialArmed bool
)

// cdrRuntimeEnabledPath is the sentinel file whose existence indicates
// CDR is enabled at runtime — written by the admin toggle / first
// enrollment, read at boot.  Separate from YAML/CLI so admins can flip
// CDR on without restarting Culvert (and so the first enrollment via
// the GUI works without ops pre-setting the flag).
//
// A var (not const) so tests can redirect the path to a tmp dir and so
// rebindDataDirPaths can follow CULVERT_DATA_DIR; the default is
// /data/cdr_enabled (the Docker image's persistent volume layout).
// Production code never mutates this after boot.
var cdrRuntimeEnabledPath = defaultDataDir + "/cdr_enabled"

// cdrEnableStateKind is this sentinel's kind on the state-corruption plane
// (state_corruption.go). It names the file in the operator-facing
// state_file_<kind> diagnostics row and in the state_file_corrupt alert.
const cdrEnableStateKind = "cdr_enabled"

// cdrEnableState is the answer to "did the operator enable CDR on this node?".
// It has THREE values on purpose (CHAOS-143): an os.Stat failure is not a
// decision, and collapsing it into "absent" let a read fault on one empty file
// impersonate an operator who never enabled CDR.
type cdrEnableState int

const (
	// cdrEnableAbsent: the sentinel demonstrably does not enable CDR —
	// os.Stat succeeded and found nothing, or found a directory (the
	// pre-existing !IsDir() case: determinable, so not a fault).
	cdrEnableAbsent cdrEnableState = iota
	// cdrEnablePresent: the sentinel exists as a file. CDR is enabled.
	cdrEnablePresent
	// cdrEnableUndetermined: os.Stat failed for a reason OTHER than
	// "does not exist" — EACCES after a remount or a chown that missed the
	// data dir, EIO/ESTALE on a failing or stale-handle mount, ENOTDIR when
	// a bind mount puts a regular file where the data directory belongs.
	// The node CANNOT tell whether the operator enabled CDR. Callers must
	// not silently read this as "disabled"; loadCDR records it on the
	// state-corruption plane so it reaches an operator.
	cdrEnableUndetermined
)

func (s cdrEnableState) String() string {
	switch s {
	case cdrEnablePresent:
		return "present"
	case cdrEnableUndetermined:
		return "undetermined"
	default:
		return "absent"
	}
}

// cdrRuntimeEnableState stats the runtime-enable sentinel and reports which of
// the three states holds, returning the underlying error when the state could
// not be determined. The file is only STATTED — never created, removed or
// renamed — matching the state-corruption posture that a transient permission
// blip must not move a healthy file aside.
func cdrRuntimeEnableState() (cdrEnableState, error) {
	info, err := os.Stat(cdrRuntimeEnabledPath)
	switch {
	case err == nil:
		if info.IsDir() {
			return cdrEnableAbsent, nil
		}
		return cdrEnablePresent, nil
	case os.IsNotExist(err):
		// A fresh install, or an admin who toggled CDR off. The ONLY
		// error class that is a real answer.
		return cdrEnableAbsent, nil
	default:
		return cdrEnableUndetermined, err
	}
}

// cdrRuntimeEnabled reports whether the runtime-enable sentinel enables CDR.
// Called at startup (config merge time) and whenever the toggle handler needs
// to check current state. An UNDETERMINED state answers false here — the
// conservative-availability choice this tree already makes for a disabled
// opt-in feature — but it is no longer SILENT: loadCDR consults
// cdrRuntimeEnableState and records the fault before this answer is used. See
// CHAOS-143 for why the undetermined state is not resolved to "enabled"
// instead (it would let a dormant cdr.fail_mode: closed, which is documented
// as meaningless for a disabled feature, turn a filesystem blip into a refusal
// of every inspected document on deployments that never asked for CDR).
func cdrRuntimeEnabled() bool {
	state, _ := cdrRuntimeEnableState()
	return state == cdrEnablePresent
}

// cdrEnablementUndetermined reports whether THIS boot could not determine the
// runtime-enable sentinel's state. It reads the recorded evidence rather than
// a second latch, so the diagnostics row and the state-corruption plane cannot
// disagree.
func cdrEnablementUndetermined() bool {
	return stateCorruptionRecordsSnapshot()[cdrEnableStateKind].ReadFailed
}

// cdrSentinelAtomicWrite and cdrSentinelSyncDir are the sentinel's two durable
// operations. Seams for this package's tests only — production always uses
// fileutil.AtomicWrite, the durable-write chokepoint, and fileutil.SyncDir, the
// one owner of the directory-fsync rule (internal/fileutil/syncdir.go), which
// already treats a filesystem that cannot fsync a directory at all as success.
// Neither fault is injectable from outside internal/fileutil, whose own seams
// are unexported, and both classifications below are the part of this change
// most worth a gate.
var (
	cdrSentinelAtomicWrite = fileutil.AtomicWrite
	cdrSentinelSyncDir     = fileutil.SyncDir
)

// setCDRRuntimeEnabled creates or removes the runtime-enable sentinel.
// Called by the admin toggle handler and the auto-enable-on-enroll path.
//
// CHAOS-151 — BOTH transitions are made DURABLE, because the caller's contract
// ("setCDREnabledRuntime is durable-or-nothing", cdr_ui.go) was not implemented
// by either of them. The create was a bare os.WriteFile and the unlink a bare
// os.Remove: one openat(O_WRONLY|O_CREAT|O_TRUNC) and one unlinkat, with no
// fsync on the file and none on the parent directory, so the admin toggle and
// the first-enrollment auto-enable both reported success as soon as the change
// reached the PAGE CACHE. On a GUI-enabled deployment this empty file is the
// ONLY durable record of the operator's decision — apiCDRConfigToggle writes no
// config version by design and CDR is absent from the rollback surface — and
// cfg.Enabled is the bit cdrUnavailableFailsClosed is built on
// (cdr_proxy.go), so a power loss, kernel panic or node reboot inside the
// filesystem's writeback window did not DEGRADE the fail-closed posture for an
// unscannable document: it deleted it, and every document was forwarded
// unsanitized under cdr.fail_mode: closed with no log line, no counter and an
// audit trail still saying CDR was enabled. The instance registry and the
// enrollment receipts are both already durable (fileutil.AtomicWrite, above and
// in cdr_enroll_receipts.go), so the crash left the node in exactly the
// "registry has entries but no client dialled" state auto-enable exists to
// prevent, with the one lost file being the one that decides whether the
// control runs at all.
//
// The two directions are NOT symmetric and are not treated so:
//
//   - ENABLE goes through fileutil.AtomicWrite, the durable-write chokepoint.
//     Besides the fsync of the content and of the parent directory, it RENAMES
//     over the target rather than writing through it (os.WriteFile follows a
//     symlink planted at this predictable path and its perm argument applies
//     only on creation), and it reports to the CHAOS-45 write observers, so a
//     data directory that has gone read-only or full now degrades the storage
//     row and fires the same alert it does for every other persisted store
//     instead of reaching only the one admin who clicked.
//   - DISABLE fsyncs the parent directory, because losing an unlink re-enables
//     a control the operator turned off; the toggle's two halves having
//     different durability is an operational surprise of its own, and the fix
//     for one is the fix for both.
//
// WHAT AN ERROR FROM THIS FUNCTION MEANS, and why the distinction is
// load-bearing. Both durable operations CHANGE THE FILE FIRST and confirm the
// change second — a directory entry cannot be fsynced before it exists or after
// it is gone — so a failure of the confirming fsync is NOT "nothing happened".
// fileutil states the rule for its own half: on ErrReplacedNotSynced "callers
// running compensating rollbacks must NOT restore prior in-memory state —
// memory would then contradict the visible file, and a restart would load the
// 'rolled back' content anyway". Reporting such a failure as an error here
// would make setCDREnabledRuntime keep the OLD flag against a disk that already
// holds the new state, and apiCDRConfigToggle answer 500 before auditing — the
// in-memory/on-disk divergence this change exists to remove, reintroduced on
// the failure branch. So a LANDED-but-unconfirmed change reports success and
// logs the unconfirmed durability; only a change that did NOT land is an error.
// On the enable path the operator also has the storage row and its alert,
// because the chokepoint's failure observer has already fired.
func setCDRRuntimeEnabled(on bool) error {
	dir := filepath.Dir(cdrRuntimeEnabledPath)
	if !on {
		switch err := os.Remove(cdrRuntimeEnabledPath); {
		case err == nil:
			// The unlink is in the page cache like any other metadata
			// change; without this fsync a crash can bring the sentinel
			// back and re-enable a control the operator turned off.
			noteCDRSentinelSync(cdrSentinelSyncDir(dir), "removed")
		case os.IsNotExist(err):
			// THIS call unlinked nothing, but an earlier call in this boot
			// may have unlinked without confirming its fsync — the operator
			// is told to retry such a toggle, and a retry must be able to
			// confirm it. Syncing an unchanged directory is harmless and
			// admin-rate; a directory that is not there cannot hold a
			// sentinel, which is the state being asked for.
			if serr := cdrSentinelSyncDir(dir); serr != nil && !os.IsNotExist(serr) {
				noteCDRSentinelSync(serr, "already absent")
			}
		default:
			return fmt.Errorf("cdr toggle: remove sentinel: %w", err)
		}
		return nil
	}
	// Ensure parent dir exists (matches the 0700 perms we use for
	// other CDR state).  Empty file — presence is the signal.
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("cdr toggle: mkdir: %w", err)
		}
	}
	if err := cdrSentinelAtomicWrite(cdrRuntimeEnabledPath, nil, 0o600); err != nil {
		if errors.Is(err, fileutil.ErrReplacedNotSynced) {
			// The rename already put the sentinel at the path: every reader
			// sees CDR enabled and so will the next boot. Rolling the
			// in-memory flag back would contradict the visible file.
			noteCDRSentinelSync(err, "created")
			return nil
		}
		return fmt.Errorf("cdr toggle: write sentinel: %w", err)
	}
	return nil
}

// noteCDRSentinelSync logs a durable-sentinel change whose fsync did not
// confirm. state names what the on-disk sentinel now IS, so the line says which
// posture is unconfirmed rather than which operation was attempted. A nil err
// is the ordinary confirmed case and logs nothing.
func noteCDRSentinelSync(err error, state string) {
	if err == nil {
		return
	}
	logger.Printf("CDR: the runtime-enable sentinel is %s, visible to every reader, but its directory fsync did not confirm, so survival across an immediate crash is not guaranteed: %q",
		state, sanitizeLog(err.Error()))
}

// setCDREnabledRuntime flips the in-memory cfg.Enabled AND the
// on-disk sentinel.  Used by the enroll auto-enable path and the
// admin toggle.  Does NOT call initCDRClient — callers decide
// whether/when to dial.
func setCDREnabledRuntime(on bool) error {
	if err := setCDRRuntimeEnabled(on); err != nil {
		return err
	}
	cdrClientMu.Lock()
	cdrActiveCfg.Enabled = on
	cdrClientMu.Unlock()
	return nil
}

// cdrActiveClient returns any live CDR client from the pool, or nil when
// CDR is disabled / no instance is available.
//
// It NEVER reserves a half-open probe (cdrClientPool.Pick is non-consuming):
// its callers are status, UI and admin-diagnostic paths that do not record a
// sanitize outcome, so a reservation taken here would strand the probe the
// next real document needs.  The proxy hot path uses cdrPickPooledReserved.
func cdrActiveClient() *CDRClient {
	if pc := cdrPool.Pick(); pc != nil {
		return pc.Client
	}
	return nil
}

// cdrActiveConfig returns a snapshot of the effective CDR config as wired
// at the last initCDRClient() call.  Safe to call from hot paths; callers
// receive a value copy — mutating it does not affect live state.
func cdrActiveConfig() CDRConfig {
	cdrClientMu.RLock()
	defer cdrClientMu.RUnlock()
	return cdrActiveCfg
}

// initCDRClient wires up the client pool from CDRConfig + the instance
// registry.  Safe to call when disabled (no-op).  Idempotent: callers
// may reinvoke after hot-config-reload; the old pool is replaced
// atomically and old connections are closed after the swap.
//
// Phase 2d: each enabled instance gets its own pooled client with its
// own circuit breaker.  Phase 2c's single-client behaviour is preserved
// when the registry has exactly one enabled instance.
func initCDRClient(cfg CDRConfig) error {
	cdrPoolLifecycleMu.Lock()
	defer cdrPoolLifecycleMu.Unlock()
	return initCDRClientLocked(cfg)
}

// initCDRClientLocked is initCDRClient's body; the caller holds
// cdrPoolLifecycleMu.
func initCDRClientLocked(cfg CDRConfig) error {
	if !cfg.Enabled {
		shutdownCDRClientLocked()
		return nil
	}

	// The re-dial may retry the empty-registry bootstrap client only when THIS
	// build tried it and failed (cdr_pool_reconcile.go). Any other build, and
	// every teardown, disarms it, so a registry emptied later by an admin
	// delete never turns the bootstrap client on behind the operator.
	cdrBootstrapRedialArmed = false
	bootstrapBuild := len(cdrInstances.SnapshotView()) == 0
	oldPool := cdrPool.List()
	newPool, err := buildCDRPoolFromRegistry(cfg, oldPool)
	if err != nil && len(newPool) == 0 {
		cdrBootstrapRedialArmed = bootstrapBuild
		// Complete failure — every instance failed to dial, or none is
		// enrolled. PUBLISH THE CONFIG ANYWAY, then report the error.
		//
		// The operator's enablement and fail_mode MUST reach the paths that
		// decide what happens to a document nobody can scan. Returning here
		// without publishing left cdrActiveCfg at its zero value — Enabled
		// false — so an appliance configured enabled + fail_mode: closed that
		// booted during a Sluice outage read itself as DISABLED and forwarded
		// every inspected document unsanitized: exactly the state fail-closed
		// exists to refuse (cdrUnavailableOutcome, cdr_proxy.go). It also made
		// checkCDR report "disabled"/OK for a broken appliance instead of
		// enabled-broken, and handed the two recovery re-inits
		// (propagateServerRotation, the RenewCert poller, both calling
		// initCDRClient(cdrActiveConfig())) a disabled config, which
		// shutdownCDRClient'd CDR until restart rather than retrying.
		//
		// Ordering is unchanged for the breakers: nothing is constructed after
		// this publish — buildCDRPoolFromRegistry has already returned and
		// built nothing — so the cdr_breaker.go rule that a breaker is seeded
		// from the config being applied, never from the published one, still
		// holds on this path. Pinned by
		// TestCDRUnavailable_FailClosedSurvivesPoolInitFailure.
		cdrClientMu.Lock()
		cdrActiveCfg = cfg
		cdrClientMu.Unlock()
		return fmt.Errorf("cdr: init pool: %w", err)
	}
	cdrPool.replace(newPool)

	cdrClientMu.Lock()
	cdrActiveCfg = cfg
	cdrClientMu.Unlock()

	names := make([]string, 0, len(newPool))
	for _, pc := range newPool {
		names = append(names, pc.Name)
	}
	logger.Printf("CDR: pool active — %d instance(s): %s",
		len(newPool), sanitizeLog(strings.Join(names, ",")))

	// Fire non-blocking Health probes against every pool member so the
	// first real user request doesn't eat the TLS-handshake latency
	// (and so we detect broken certs / fingerprint mismatches at boot,
	// not under load).
	warmupCDRClient()
	return nil
}

// shutdownCDRClient closes every pooled client and clears the active
// config.  Safe to call when no pool was ever built.  Invoked from
// main.go's graceful shutdown.
func shutdownCDRClient() {
	cdrPoolLifecycleMu.Lock()
	defer cdrPoolLifecycleMu.Unlock()
	shutdownCDRClientLocked()
}

// shutdownCDRClientLocked is shutdownCDRClient's body; the caller holds
// cdrPoolLifecycleMu.
func shutdownCDRClientLocked() {
	cdrBootstrapRedialArmed = false
	cdrClientMu.Lock()
	cdrActiveCfg = CDRConfig{}
	cdrClientMu.Unlock()
	cdrPool.shutdown()
}

// cdrCertBundle is the set of PEM blobs + naming context loaded from a
// loadCDRCertBundle reads the three PEM files from disk, validating that
// none contain path traversal and all exist.
func loadCDRCertBundle(caPath, certPath, keyPath string) (ca, cert []byte, keySealed *secret.Sealed, err error) {
	for _, p := range []string{caPath, certPath, keyPath} {
		if strings.Contains(p, "..") {
			return nil, nil, nil, fmt.Errorf("cdr certs: path traversal: %q", sanitizeLog(p))
		}
	}
	var rerr error
	ca, rerr = os.ReadFile(filepath.Clean(caPath))
	if rerr != nil {
		return nil, nil, nil, fmt.Errorf("cdr certs: read ca: %w", rerr)
	}
	cert, rerr = os.ReadFile(filepath.Clean(certPath))
	if rerr != nil {
		return nil, nil, nil, fmt.Errorf("cdr certs: read client cert: %w", rerr)
	}
	rawKey, rerr := os.ReadFile(filepath.Clean(keyPath))
	if rerr != nil {
		return nil, nil, nil, fmt.Errorf("cdr certs: read client key: %w", rerr)
	}
	// CA-3: opt-in one-time migration of an existing plaintext client key to
	// encrypted-at-rest for THIS instance's key file (no-op when disabled,
	// missing, or already encrypted). Done before decrypt so the returned key
	// is plaintext regardless (rawKey holds the pre-migration bytes).
	if merr := maybeMigrateCDRClientKey(keyPath); merr != nil {
		return nil, nil, nil, fmt.Errorf("cdr certs: client key at-rest: %w", merr)
	}
	// CA-3: decrypt the client key if it is a PSCA envelope (content-driven,
	// fail closed). Plaintext passes through. Cert + CA stay plaintext certs.
	// The returned Sealed keeps the key opaque until the caller assembles the
	// TLS client inside WithPlaintext.
	sealed, _, derr := openCDRClientKey(keyPath, rawKey)
	if derr != nil {
		return nil, nil, nil, fmt.Errorf("cdr certs: %w", derr)
	}
	return ca, cert, sealed, nil
}
