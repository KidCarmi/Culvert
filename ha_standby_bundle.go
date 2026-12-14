package main

// ha_standby_bundle.go — durability PR7: an HA standby persists the leader
// bundle it applied and replays it at boot.
//
// Before this, a standby's memory-only slices (default action, IP filter, rate
// limit, rewrite rules, base URL, OTLP, ...) came from the leader's bundle
// while it ran, and from the node's own boot settings after a restart: the
// apply path deliberately writes no admin_settings.json (a follower's local
// settings are its own). A restarted standby therefore enforced, and if
// promoted before its first sync published, configuration the cluster had
// replaced.
//
// The bundle's config is written as ONE file (option A of the durability
// plan): one atomic write is one generation, so a restart replays a single
// consistent version instead of whatever mix of slices happened to persist.
// It is the standby counterpart of the data plane's last-known-good file.
//
// What the file does NOT do:
//   - it does not mark the node synced (lastSyncOK): an automatic promotion
//     still requires a fresh sync from a live leader;
//   - it is not a storage-ledger target: once the node is promoted it never
//     rewrites the file, so a failed standby write would otherwise degrade
//     every later leader commit. Its state is reported on the HA status;
//   - it is not replayed over this node's own newer configuration: a file at
//     or below the node's own committed version floor (an ex-leader that was
//     demoted) is skipped.
//
// The session signing key is NOT in the file (SessionHMAC is cleared on write
// and on replay). Its at-rest owner is .session_secret, which the same apply
// keeps on the cluster key (adoptReplicatedSessionSecret) and which boot
// resolves before this replay runs. A second copy here would disagree with it
// when one write lands and the other fails, and replaying the older copy
// would roll back a rotation and rewrite .session_secret to the rotated-away
// key; it would also put the key on disk on a node whose
// CULVERT_SESSION_SECRET is set precisely to keep it off disk.
//
// The file carries the IdP secrets, the same exposure as the data plane's
// last-known-good file: 0600 in dataDir.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/KidCarmi/Culvert/internal/fileutil"
)

const (
	haStandbyBundleFile = "ha_standby_config_snapshot.json"
	// haStandbyBundleFormat stamps the file layout. A reader replays only a
	// format it knows, so a file written by a later build with a different
	// layout is ignored rather than misread.
	haStandbyBundleFormat = 1
)

// haStandbyBundleRecord is the on-disk layout.
type haStandbyBundleRecord struct {
	Format     int            `json:"format"`
	Version    int64          `json:"version"`
	Epoch      int64          `json:"epoch,omitempty"`
	LeaderTerm uint64         `json:"leader_term,omitempty"`
	Config     ConfigSnapshot `json:"config"`
}

// haStandbyBundleKey identifies one leader generation. The file is rewritten
// only when it changes: the standby re-applies the bundle on every sync round,
// and a large config would otherwise be rewritten each time.
type haStandbyBundleKey struct {
	version int64
	epoch   int64
	term    uint64
}

// haStandbyBundleStatus is what the HA status reports.
type haStandbyBundleStatus struct {
	// Written: a bundle write has been attempted since boot, or one was
	// replayed (the fields below are then meaningful).
	Written bool
	// Version is the bundle version the file on disk holds (0 when none).
	Version int64
	// Durable: the last write landed and was synced.
	Durable   bool
	SaveError string
	// Replay is the boot outcome: replayed, none, skipped or failed (with
	// the reason in ReplayReason). Empty when this boot did not try.
	Replay        string
	ReplayReason  string
	ReplayVersion int64
}

var haStandbyBundle struct {
	mu      sync.Mutex
	lastKey haStandbyBundleKey
	status  haStandbyBundleStatus
}

// haStandbyBundleWrite writes the file. A variable so a test can fail it.
var haStandbyBundleWrite = atomicWriteFile

func haStandbyBundlePath() string { return filepath.Join(dataDir, haStandbyBundleFile) }

func haStandbyBundleStatusNow() haStandbyBundleStatus {
	haStandbyBundle.mu.Lock()
	defer haStandbyBundle.mu.Unlock()
	return haStandbyBundle.status
}

// persistHAStandbyBundle writes the applied bundle's config when its
// generation changed. Called by applyHABundle after every step succeeded. A
// failed write is logged and reported; it does not fail the sync: the bundle
// is applied and enforcing, and refusing the sync over durability would leave
// the standby unsynced to punish a full disk (the CHAOS-68 precedent).
func persistHAStandbyBundle(b *HAStateBundle) {
	key := haStandbyBundleKey{version: b.Version, epoch: b.Epoch, term: b.LeaderTerm}
	haStandbyBundle.mu.Lock()
	defer haStandbyBundle.mu.Unlock()
	if haStandbyBundle.status.Written && haStandbyBundle.lastKey == key {
		return
	}
	// The key is recorded whatever the outcome: a failed write is retried at
	// the leader's next version, not on every sync round.
	haStandbyBundle.lastKey = key
	st := &haStandbyBundle.status
	st.Written = true
	cfg := b.Config // a copy: the caller's bundle is not modified
	cfg.SessionHMAC = ""
	data, err := json.Marshal(haStandbyBundleRecord{
		Format: haStandbyBundleFormat, Version: b.Version, Epoch: b.Epoch, LeaderTerm: b.LeaderTerm, Config: cfg,
	})
	// No MkdirAll: dataDir exists on a running node (boot takes its
	// single-writer lock there). A missing one is most likely an unmounted
	// volume, and creating it would put this file's secrets on the wrong
	// filesystem and hide the fault, so the write fails and is reported.
	if err == nil {
		err = haStandbyBundleWrite(haStandbyBundlePath(), data, 0o600)
	}
	if err == nil {
		st.Version, st.Durable, st.SaveError = b.Version, true, ""
		return
	}
	st.Durable, st.SaveError = false, err.Error()
	if errors.Is(err, fileutil.ErrReplacedNotSynced) {
		// The rename landed: the file holds this bundle and a restart
		// replays it, but its survival across a crash is not guaranteed.
		st.Version = b.Version
	}
	logger.Printf("HA: standby bundle v%d persist failed (applied in memory; a restart replays bundle v%d): %v",
		b.Version, st.Version, err)
}

// replayHAStandbyBundle applies the persisted bundle at standby boot, before
// the standby starts syncing and before any traffic gate opens (the same
// phase as the data plane's last-known-good replay). It never marks the node
// synced. Every outcome is recorded for the HA status and logged.
func replayHAStandbyBundle() {
	outcome, reason, version := replayHAStandbyBundleOutcome()
	haStandbyBundle.mu.Lock()
	st := &haStandbyBundle.status
	st.Replay, st.ReplayReason, st.ReplayVersion = outcome, reason, version
	haStandbyBundle.mu.Unlock()
	switch outcome {
	case "replayed":
		logger.Printf("HA: standby replayed bundle v%d from %s (not marked synced: automatic promotion still needs a fresh sync)",
			version, haStandbyBundlePath())
	case "none":
		logger.Printf("HA: no persisted standby bundle at %s; the standby boots on its own configuration until its first sync",
			haStandbyBundlePath())
	default:
		logger.Printf("HA: persisted standby bundle not replayed (%s: %q); the standby boots on its own configuration until its first sync",
			outcome, sanitizeLog(reason))
	}
}

func replayHAStandbyBundleOutcome() (outcome, reason string, version int64) {
	data, err := os.ReadFile(haStandbyBundlePath())
	if errors.Is(err, os.ErrNotExist) {
		return "none", "", 0
	}
	if err != nil {
		return "failed", fmt.Sprintf("read: %v", err), 0
	}
	var rec haStandbyBundleRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return "failed", fmt.Sprintf("corrupt: %v", err), 0
	}
	if rec.Format != haStandbyBundleFormat {
		return "skipped", fmt.Sprintf("unknown format %d (this build reads %d)", rec.Format, haStandbyBundleFormat), rec.Version
	}
	if floor := ownConfigVersionFloor(); rec.Version <= floor {
		return "skipped", fmt.Sprintf("bundle v%d is not above this node's own committed version %d", rec.Version, floor), rec.Version
	}
	// Never the key from this file (see the file comment): boot already
	// resolved it from .session_secret / the env override, and an empty
	// SessionHMAC leaves the installed key and its file untouched.
	rec.Config.SessionHMAC = ""
	noteReplicatedLeaderVersion(rec.Version)
	if err := applyConfigSnapshot(rec.Config); err != nil {
		return "failed", fmt.Sprintf("apply: %v", err), rec.Version
	}
	claimAdminSettings(haAdoptedSettingClaims) // ADR-0066 RC3, as applyHABundle
	globalConfigStore.seedReplicatedSnapshot(rec.Config)
	haStandbyBundle.mu.Lock()
	haStandbyBundle.lastKey = haStandbyBundleKey{version: rec.Version, epoch: rec.Epoch, term: rec.LeaderTerm}
	haStandbyBundle.status.Written = true
	haStandbyBundle.status.Version = rec.Version
	haStandbyBundle.status.Durable = true
	haStandbyBundle.mu.Unlock()
	return "replayed", "", rec.Version
}

// ownConfigVersionFloor is the version this node last committed as a control
// plane (cp_config_version.json), 0 when it never did or the record is
// unreadable. Read directly: a standby has not armed version persistence.
func ownConfigVersionFloor() int64 {
	data, err := os.ReadFile(filepath.Join(dataDir, cpConfigVersionFile))
	if err != nil {
		return 0
	}
	var st cpConfigVersionState
	if json.Unmarshal(data, &st) != nil {
		return 0
	}
	return st.Version
}

// addHAStandbyBundleStatus adds the standby-bundle fields to the HA status
// (viewer-gated). Absent until this boot wrote or replayed a bundle.
func addHAStandbyBundleStatus(resp map[string]any) {
	st := haStandbyBundleStatusNow()
	if st.Replay != "" {
		resp["standby_bundle_replay"] = st.Replay
		if st.ReplayReason != "" {
			resp["standby_bundle_replay_reason"] = st.ReplayReason
		}
	}
	if !st.Written {
		return
	}
	resp["standby_bundle_version"] = st.Version
	resp["standby_bundle_durable"] = st.Durable
}
