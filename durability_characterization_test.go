package main

// durability_characterization_test.go — durability workstream PR1: evidence
// only, no production change.
//
// Every row below breaks ONE store's persistence target, drives ONE path that
// writes it, and pins what the code does TODAY:
//
//	(a) the operator door (the admin HTTP handler),
//	(b) applyConfigSnapshot → applySnapshotMutations (the DP / follower apply),
//	(c) applyHABundle (the HA standby resync, which calls (b)).
//
// For each it records the HTTP status or apply refusal, whether a config
// version was committed, the audit action written, whether the change is live
// in memory, what a fresh reload of that store's file returns, and whether the
// CHAOS-45 durable-write observer saw the failure. Each row names the later PR
// that is expected to flip it; when that PR lands, its row's `broken` outcome
// is the red→green edit. A row whose outcome is ALREADY the target (the store
// reports or refuses today) says "none" and is a control that must not
// regress.
//
// Fault injection is the established "path inside a missing subdirectory"
// technique (configversion_rollback_durability_test.go): AtomicWrite fails for
// every uid, root included, with no chmod games.
//
// Assertion discipline (conventions.md, verification.md):
//   - the CHAOS-45 signal is asserted through a storage-write SCOPE that must
//     name the broken file — content, never a global count;
//   - storageDegraded() is asserted only on the apply paths, where no later
//     durable write in the same operation can legitimately clear it. On the
//     doors that capture a config version, the version file's SUCCESSFUL write
//     is recovery evidence for the process-wide flag ("recovery is
//     process-wide, not per-path", storage_health.go), so the flag is already
//     clear when the handler returns: the door rows pin the observer, not the
//     flag;
//   - the config durability ledger (durability PR2) is the per-FILE signal
//     the process-wide flag cannot be: every row registers its stores through
//     the production registry (registerConfigLedgerTargets) after binding them,
//     and the Ledger column pins whether the ledger names the row's file
//     afterwards — on the doors too, where storageDegraded() is masked;
//   - audit is matched by action AND a per-row unique actor address, never by
//     ring length;
//   - every global a row touches is swapped for a fresh owner and restored.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/blocklist"
	"github.com/KidCarmi/Culvert/internal/catgroup"
	"github.com/KidCarmi/Culvert/internal/catoverride"
	"github.com/KidCarmi/Culvert/internal/decryptprofile"
	"github.com/KidCarmi/Culvert/internal/fileblock"
	"github.com/KidCarmi/Culvert/internal/session"
	"github.com/KidCarmi/Culvert/internal/threatfeed"
)

// ── Shared vocabulary ────────────────────────────────────────────────────────

// Disk outcomes after a fresh reload of the store's target file.
const (
	durAbsent   = "absent"    // the target file does not exist: boot falls back
	durMarker   = "marker"    // the file holds this row's change
	durNoMarker = "no-marker" // the file exists but does not hold the change
)

// Flip labels: the later PR in the durability plan expected to change a row.
const (
	flipNone   = "none (already reports or refuses — control)"
	flipPR3a   = "PR3a"
	flipPR3b   = "PR3b"
	flipPR3c   = "PR3c"
	flipPR4    = "PR4"
	flipPR6    = "PR6"
	flipPR7    = "PR7"
	flipPR8    = "PR8"
	flipSecret = "session-secret PR"
	// flipBundle marks the (c) store rows option A of the durability plan
	// deliberately leaves as they are: a standby store whose own write fails
	// is still not written, but PR7's standby bundle file makes the restart
	// independent of it (TestDurabilityCharacterization_StandbyRestartReplaysBundle).
	flipBundle = "none (PR7 covers the restart through the standby bundle, not per store)"
)

// durOutcome is what one run of a door or an apply produced.
type durOutcome struct {
	Status   int    // door: HTTP status (0 on the apply paths)
	Refused  bool   // apply: applyConfigSnapshot error / applyHABundle false
	Version  bool   // door: a config version was committed
	Audit    string // door: the audit action written for this request ("" = none)
	Live     bool   // the change is in memory after the run
	Disk     string // durAbsent | durMarker | durNoMarker, after a fresh reload
	Observed bool   // the CHAOS-45 observer reported THIS store's file failing
	Ledger   bool   // the config durability ledger names THIS store's file afterwards
}

func (o durOutcome) String() string {
	return fmt.Sprintf("{status=%d refused=%v version=%v audit=%q live=%v disk=%s observed=%v ledger=%v}",
		o.Status, o.Refused, o.Version, o.Audit, o.Live, o.Disk, o.Observed, o.Ledger)
}

// durStore is one persisted store slice: how to give it a fresh owner that
// persists at a chosen path, and how to read its marker back from memory and
// from a fresh reload of that path.
type durStore struct {
	file string
	// bind installs a fresh owner persisting at path and restores the
	// previous owner (and anything else it changed) on cleanup.
	bind func(t *testing.T, path string)
	// live reports whether the row's change is in memory.
	live func() bool
	// disk reports whether a FRESH owner loaded from path holds the change.
	// Called only when the file exists.
	disk func(t *testing.T, path string) bool
}

func durBrokenPath(t *testing.T, file string) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "missing-subdir", file)
}

func durHealthyPath(t *testing.T, file string) string {
	t.Helper()
	return filepath.Join(t.TempDir(), file)
}

func durDisk(t *testing.T, s durStore, path string) string {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return durAbsent
		}
		t.Fatalf("stat %s: %v", path, err)
	}
	if s.disk(t, path) {
		return durMarker
	}
	return durNoMarker
}

// durObserved runs fn inside a storage-write scope and reports whether the
// CHAOS-45 observer named file among the failures seen while it ran.
func durObserved(file string, fn func()) bool {
	end := beginStorageWriteScope()
	defer end()
	fn()
	for _, f := range end() {
		if strings.HasPrefix(f, file+":") {
			return true
		}
	}
	return false
}

// durRegisterLedger registers the stores bound so far with the config
// durability ledger through the PRODUCTION registry, exactly as startup does
// once every store is bound, and restores the registration afterwards.
func durRegisterLedger(t *testing.T) {
	t.Helper()
	withConfigLedgerTargetsForTest(t)
	registerConfigLedgerTargets()
}

// durLedgerNames reports whether the ledger names file as failed or unsynced.
func durLedgerNames(file string) bool {
	st := storageLedgerSnapshot()
	return slices.Contains(st.Failed, file) || slices.Contains(st.Unsynced, file)
}

// durActorSeq hands every door request a unique client address so its audit
// entry can be matched by content, never by ring length.
var durActorSeq atomic.Int32

func durActor() string {
	n := durActorSeq.Add(1)
	return fmt.Sprintf("198.18.%d.%d", (n/250)%250, n%250+1)
}

func durReq(t *testing.T, method, target, actor string, body any) *http.Request {
	t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, rd)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = actor + ":4711"
	return adminCtx(r)
}

// durAuditAction returns the action of the newest audit entry written by
// actor since the given millisecond timestamp ("" when there is none).
func durAuditAction(actor string, since int64) string {
	entries := auditGet() // newest first
	for i := range entries {
		if e := &entries[i]; e.TS >= since && strings.Contains(e.Actor, actor) {
			return e.Action
		}
	}
	return ""
}

// durIsolateCommon isolates the process-global state every row reaches:
// storage health, the storage alert seam, config versions, the admission
// owners, the policy store and the default action, and the external-auth
// settings the apply path writes unconditionally.
func durIsolateCommon(t *testing.T) {
	t.Helper()
	withCleanStorageWriteHealth(t)
	captureStorageWriteAlerts(t)
	snapshotConfigVersionsDir(t)
	bindFreshAdmissionOwners(t)
	snapshotPolicyStoreForTest(t)
	t.Cleanup(resetDPLastSeenEpochForTest())

	origAction := defaultPolicyAction()
	t.Cleanup(func() { setDefaultPolicyAction(origAction) })
	setDefaultPolicyAction("deny")

	origBase, origTrust := proxyExternalBaseURL, trustForwardedHeaders
	t.Cleanup(func() { proxyExternalBaseURL, trustForwardedHeaders = origBase, origTrust })

	// The apply path always runs bl.ReplaceFeedEntries + bl.Save: give it a
	// path-less owner so only the row's own store ever writes.
	origBL := bl
	bl = blocklist.New()
	t.Cleanup(func() { bl = origBL })

	swapOTLPGlobalsForTest(t)

	// Admin settings: no persistence unless a row binds a path, and every
	// detached save is drained before the path is restored.
	swapAdminSettingsPath(t, "")
}

// ── Store slices ─────────────────────────────────────────────────────────────

const (
	durBLHost      = "dur-blocklist.example"
	durSSLPattern  = "dur-sslbypass.example"
	durCatName     = "dur-category"
	durCatHost     = "dur-category.example"
	durFPName      = "dur-fileprofile"
	durDPIPattern  = "durdpi[0-9]{4}marker"
	durCGName      = "dur-catgroup"
	durDPName      = "dur-decryptprofile"
	durFBExt       = ".durext"
	durBWName      = "dur-bandwidth"
	durNGName      = "dur-nodegroup"
	durTombstone   = "dur-tombstone.example"
	durAllowDomain = "dur-allowlist.example"
	durPACHost     = "dur-pac.example"
	durIdPID       = "dur-idp"
	durRuleName    = "dur-policy-rule"
	durNodeID      = "dur-cluster-node"
)

func durStoreBlocklist() durStore {
	return durStore{
		file: "blocklist.txt",
		bind: func(t *testing.T, path string) {
			orig := bl
			fresh := blocklist.New()
			_ = fresh.Load(path) // sets the persistence path; the file does not exist yet
			bl = fresh
			t.Cleanup(func() { bl = orig })
		},
		live: func() bool { return bl.IsBlocked(durBLHost) },
		disk: func(t *testing.T, path string) bool {
			fresh := blocklist.New()
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload blocklist: %v", err)
			}
			return fresh.IsBlocked(durBLHost)
		},
	}
}

func durStorePolicy() durStore {
	return durStore{
		file: "policy_rules.json",
		bind: func(_ *testing.T, path string) {
			// durIsolateCommon already snapshots and restores policyStore.
			policyStore.ReplaceAll(nil)
			policyStore.path = path
		},
		live: func() bool {
			return slices.ContainsFunc(policyStore.List(), func(r PolicyRule) bool { return r.Name == durRuleName })
		},
		disk: func(t *testing.T, path string) bool {
			return slices.ContainsFunc(reloadPolicyFile(t, path), func(r PolicyRule) bool { return r.Name == durRuleName })
		},
	}
}

func durStoreSSLBypass() durStore {
	return durStore{
		file: "ssl_bypass.json",
		bind: func(t *testing.T, path string) {
			origList, origPath := sslBypass.List(), sslBypass.Path()
			sslBypass.SetPathForTest("")
			_ = sslBypass.Set(nil)
			sslBypass.SetPathForTest(path)
			t.Cleanup(func() {
				sslBypass.SetPathForTest("")
				_ = sslBypass.Set(origList)
				sslBypass.SetPathForTest(origPath)
			})
		},
		live: func() bool { return slices.Contains(sslBypass.List(), durSSLPattern) },
		disk: func(t *testing.T, path string) bool {
			fresh := &SSLBypassMatcher{}
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload ssl bypass: %v", err)
			}
			return slices.Contains(fresh.List(), durSSLPattern)
		},
	}
}

func durCatHas(entries []CategoryEntry) bool {
	return slices.ContainsFunc(entries, func(e CategoryEntry) bool {
		return strings.EqualFold(e.Name, durCatName) && slices.Contains(e.Hosts, durCatHost)
	})
}

func durStoreURLCategories() durStore {
	return durStore{
		file: "categories.json",
		bind: func(t *testing.T, path string) {
			orig := catStore
			fresh := newCategoryStore(nil)
			fresh.SetPathForTest(path)
			catStore = fresh
			t.Cleanup(func() { catStore = orig })
		},
		live: func() bool { return durCatHas(catStore.All()) },
		disk: func(t *testing.T, path string) bool {
			fresh := newCategoryStore(nil)
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload categories: %v", err)
			}
			return durCatHas(fresh.All())
		},
	}
}

func durStoreFileProfiles() durStore {
	return durStore{
		file: "file_profiles.json",
		bind: func(t *testing.T, path string) {
			orig := globalProfileStore
			fresh := &FileProfileStore{}
			fresh.SetPath(path)
			globalProfileStore = fresh
			t.Cleanup(func() { globalProfileStore = orig })
		},
		live: func() bool { return globalProfileStore.GetByName(durFPName) != nil },
		disk: func(t *testing.T, path string) bool {
			fresh := &FileProfileStore{}
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload file profiles: %v", err)
			}
			return fresh.GetByName(durFPName) != nil
		},
	}
}

func durStoreDPI() durStore {
	return durStore{
		file: "content_scan.json",
		bind: func(t *testing.T, path string) {
			orig := dpiScanner
			fresh := newContentScanner(1 << 20)
			fresh.SetPath(path)
			dpiScanner = fresh
			t.Cleanup(func() { dpiScanner = orig })
		},
		live: func() bool { return slices.Contains(dpiScanner.List(), durDPIPattern) },
		disk: func(t *testing.T, path string) bool {
			fresh := newContentScanner(1 << 20)
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload content scan: %v", err)
			}
			return slices.Contains(fresh.List(), durDPIPattern)
		},
	}
}

func durStoreCategoryGroups() durStore {
	return durStore{
		file: "category_groups.json",
		bind: func(t *testing.T, path string) {
			orig := globalCategoryGroups
			fresh := catgroup.New()
			fresh.SetPathForTest(path)
			globalCategoryGroups = fresh
			t.Cleanup(func() { globalCategoryGroups = orig })
		},
		live: func() bool { return globalCategoryGroups.GetByName(durCGName) != nil },
		disk: func(t *testing.T, path string) bool {
			fresh := catgroup.New()
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload category groups: %v", err)
			}
			return fresh.GetByName(durCGName) != nil
		},
	}
}

func durStoreDecryptProfiles() durStore {
	return durStore{
		file: "decryption_profiles.json",
		bind: func(t *testing.T, path string) {
			orig := globalDecryptionProfiles
			fresh := decryptprofile.New()
			fresh.SetPathForTest(path)
			globalDecryptionProfiles = fresh
			t.Cleanup(func() { globalDecryptionProfiles = orig })
		},
		live: func() bool { return globalDecryptionProfiles.GetByName(durDPName) != nil },
		disk: func(t *testing.T, path string) bool {
			fresh := decryptprofile.New()
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload decryption profiles: %v", err)
			}
			return fresh.GetByName(durDPName) != nil
		},
	}
}

func durStoreFileBlock() durStore {
	return durStore{
		file: "fileblock.json",
		bind: func(t *testing.T, path string) {
			orig := fileBlocker
			fresh := fileblock.NewBlocker()
			fresh.SetPath(path)
			fileBlocker = fresh
			t.Cleanup(func() { fileBlocker = orig })
		},
		live: func() bool { return slices.Contains(fileBlocker.List(), durFBExt) },
		disk: func(_ *testing.T, path string) bool {
			fresh := fileblock.NewBlocker()
			fresh.SetPath(path) // SetPath also loads
			return slices.Contains(fresh.List(), durFBExt)
		},
	}
}

func durStoreBandwidth() durStore {
	return durStore{
		file: "bandwidth.json",
		bind: func(t *testing.T, path string) {
			orig := globalBandwidth
			globalBandwidth = NewBandwidthManager(path)
			t.Cleanup(func() { globalBandwidth = orig })
		},
		live: func() bool {
			return slices.ContainsFunc(globalBandwidth.List(), func(p BandwidthPolicy) bool { return p.Name == durBWName })
		},
		disk: func(_ *testing.T, path string) bool {
			return slices.ContainsFunc(NewBandwidthManager(path).List(), func(p BandwidthPolicy) bool { return p.Name == durBWName })
		},
	}
}

func durStoreNodeGroups() durStore {
	return durStore{
		file: "node_groups.json",
		bind: func(t *testing.T, path string) {
			orig := globalNodeGroups
			globalNodeGroups = NewNodeGroupStore(path)
			t.Cleanup(func() { globalNodeGroups = orig })
		},
		live: func() bool { _, ok := globalNodeGroups.Get(durNGName); return ok },
		disk: func(_ *testing.T, path string) bool { _, ok := NewNodeGroupStore(path).Get(durNGName); return ok },
	}
}

func durStoreCategoryOverrides() durStore {
	return durStore{
		file: "category_overrides.json",
		bind: func(t *testing.T, path string) {
			orig := globalCategoryOverrides
			fresh := catoverride.New()
			fresh.SetPathForTest(path)
			globalCategoryOverrides = fresh
			t.Cleanup(func() { globalCategoryOverrides = orig })
		},
		live: func() bool { return slices.Contains(globalCategoryOverrides.Get().Tombstones, durTombstone) },
		disk: func(t *testing.T, path string) bool {
			fresh := catoverride.New()
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload category overrides: %v", err)
			}
			return slices.Contains(fresh.Get().Tombstones, durTombstone)
		},
	}
}

func durStoreThreatAllowlist() durStore {
	return durStore{
		file: "threatfeed.json",
		bind: func(t *testing.T, path string) {
			orig := globalThreatFeed
			fresh := threatfeed.New()
			fresh.SetDBPathForTest(path)
			globalThreatFeed = fresh
			t.Cleanup(func() { globalThreatFeed = orig })
		},
		live: func() bool { return globalThreatFeed.DomainAllowlisted(durAllowDomain) },
		disk: func(t *testing.T, path string) bool {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read threat feed db: %v", err)
			}
			var db struct {
				DomainAllowlist []string `json:"domain_allowlist"`
			}
			if err := json.Unmarshal(raw, &db); err != nil {
				t.Fatalf("parse threat feed db: %v", err)
			}
			return slices.Contains(db.DomainAllowlist, durAllowDomain)
		},
	}
}

func durStorePACExclusions() durStore {
	return durStore{
		file: "pac.json",
		bind: func(t *testing.T, path string) {
			orig := pacStore
			fresh := &PACStore{}
			_ = fresh.Load(path) // sets the persistence path
			pacStore = fresh
			t.Cleanup(func() { pacStore = orig })
		},
		live: func() bool { return slices.Contains(pacStore.Get().Exclusions, durPACHost) },
		disk: func(t *testing.T, path string) bool {
			fresh := &PACStore{}
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload pac config: %v", err)
			}
			return slices.Contains(fresh.Get().Exclusions, durPACHost)
		},
	}
}

func durStoreIdP() durStore {
	return durStore{
		file: "idp_profiles.json",
		bind: func(t *testing.T, path string) {
			orig := idpRegistry
			idpRegistry = &IdPRegistry{live: make(map[string]IdentityProvider), path: path}
			t.Cleanup(func() { idpRegistry = orig })
		},
		live: func() bool { return idpRegistry.Get(durIdPID) != nil },
		disk: func(t *testing.T, path string) bool {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read idp profiles: %v", err)
			}
			var ps []*IdPProfile
			if err := json.Unmarshal(raw, &ps); err != nil {
				t.Fatalf("parse idp profiles: %v", err)
			}
			return slices.ContainsFunc(ps, func(p *IdPProfile) bool { return p != nil && p.ID == durIdPID })
		},
	}
}

func durStoreClusterState() durStore {
	return durStore{
		file: "cluster.json",
		bind: func(t *testing.T, path string) {
			orig := globalClusterStore
			globalClusterStore = &ClusterStore{path: path, st: ClusterState{
				Nodes:   make(map[string]*EnrolledNode),
				Tokens:  make(map[string]*EnrollToken),
				Revoked: []RevokedCert{},
			}}
			t.Cleanup(func() { globalClusterStore = orig })
		},
		live: func() bool { _, ok := globalClusterStore.GetNode(durNodeID); return ok },
		disk: func(t *testing.T, path string) bool {
			fresh := &ClusterStore{}
			if err := fresh.Load(path); err != nil {
				t.Fatalf("reload cluster state: %v", err)
			}
			_, ok := fresh.GetNode(durNodeID)
			return ok
		},
	}
}

// ── (b) / (c): the snapshot apply paths ──────────────────────────────────────

// durApplyRow is one store slice on the apply paths. fill puts the row's
// change into a snapshot that carries nothing else.
type durApplyRow struct {
	name  string
	store durStore
	fill  func(*ConfigSnapshot)
	// broken is TODAY's outcome on (b) and (c) with the store's target
	// broken. Status/Version/Audit stay zero on the apply paths.
	broken durOutcome
	// healthy is the outcome with a writable target (negative control).
	healthy durOutcome
	flipB   string // later PR expected to flip the (b) row
	flipC   string // later PR expected to flip the (c) row
	haOnly  bool   // the slice exists only in the HA bundle (cluster state)
}

// Outcome shorthands for the apply rows.
var (
	durVoidSave   = durOutcome{Live: true, Disk: durAbsent, Observed: true, Ledger: true}
	durHealthyAll = durOutcome{Live: true, Disk: durMarker}
)

func durApplyRows() []durApplyRow {
	return []durApplyRow{
		{
			// controlplane_snapshot.go applySnapshotBlocklist: bl.Save() is void.
			name: "blocklist feed entries", store: durStoreBlocklist(),
			fill:   func(s *ConfigSnapshot) { s.BlockedHosts = []string{durBLHost} },
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// applySnapshotTrafficExceptBlocklist: policyStore.Save() is void
			// (the operator door uses SaveErr — see the door rows).
			name: "policy rules", store: durStorePolicy(),
			fill: func(s *ConfigSnapshot) {
				s.PolicyRules = ruleList{{Name: durRuleName, Priority: 1, Action: ActionAllow, DestFQDN: "dur-policy.example"}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			name: "SSL bypass patterns", store: durStoreSSLBypass(),
			fill:   func(s *ConfigSnapshot) { s.SSLBypassPatterns = []string{durSSLPattern} },
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			name: "URL categories", store: durStoreURLCategories(),
			fill: func(s *ConfigSnapshot) {
				s.URLCategories = []CategoryEntry{{Name: durCatName, Hosts: []string{durCatHost}}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// FileProfileStore.ReplaceAll: deliberate FOLLOWER posture — memory
			// wins on a wedged disk, the persist error is only logged
			// (internal/fileblock/fileprofile.go). PR6 records it; the
			// follower posture itself stays.
			name: "file profiles", store: durStoreFileProfiles(),
			fill: func(s *ConfigSnapshot) {
				s.FileProfiles = []FileExtProfile{{ID: "dur-fileprofile-id", Name: durFPName, Extensions: []string{".durfp"}}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// dpiScanner.Save()'s error is discarded by the apply.
			name: "DPI patterns", store: durStoreDPI(),
			fill:   func(s *ConfigSnapshot) { s.DPIPatterns = []string{durDPIPattern} },
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			name: "category groups", store: durStoreCategoryGroups(),
			fill: func(s *ConfigSnapshot) {
				s.CategoryGroups = []CategoryGroup{{ID: "durcatgroup1", Name: durCGName, Categories: []string{durCatName}}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			name: "decryption profiles", store: durStoreDecryptProfiles(),
			fill: func(s *ConfigSnapshot) {
				s.DecryptionProfiles = []DecryptionProfile{{ID: "durdecrypt01", Name: durDPName}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			name: "file-block extensions", store: durStoreFileBlock(),
			fill:   func(s *ConfigSnapshot) { s.FileBlockExtensions = []string{durFBExt} },
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// internal/bandwidth saveLocked: logs the write error only.
			name: "bandwidth policies", store: durStoreBandwidth(),
			fill: func(s *ConfigSnapshot) {
				s.BandwidthPolicies = []BandwidthPolicy{{Name: durBWName, LabelSelector: map[string]string{"env": "dur"}, MaxBytesPerSec: 1024}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// internal/nodegroup saveLocked: logs the write error only.
			name: "node groups", store: durStoreNodeGroups(),
			fill: func(s *ConfigSnapshot) {
				s.NodeGroups = []NodeGroup{{Name: durNGName, LabelSelector: map[string]string{"env": "dur"}}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// applySnapshotSaaSFeed: the Save error is logged, the apply goes on.
			name: "category overrides", store: durStoreCategoryOverrides(),
			fill: func(s *ConfigSnapshot) {
				s.CategoryOverrides = &CategoryOverrides{Tombstones: []string{durTombstone}}
			},
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// "applied in memory but failed to persist" is logged; the apply
			// goes on ("fail-safe apply").
			name: "threat-feed domain allowlist", store: durStoreThreatAllowlist(),
			fill:   func(s *ConfigSnapshot) { s.ThreatDomainAllowlist = []string{durAllowDomain} },
			broken: durVoidSave, healthy: durHealthyAll, flipB: flipPR6, flipC: flipBundle,
		},
		{
			// CHAOS-77: Store.Set is persist-before-swap, so the slice is
			// DEFERRED — memory keeps the previous exclusions and the rest of
			// the snapshot applies. Durable-or-nothing already: control.
			name: "PAC exclusions", store: durStorePACExclusions(),
			fill: func(s *ConfigSnapshot) { s.PACExclusions = []string{durPACHost} },
			// Ledger: the deferred write failed, so the file is named even
			// though memory kept the previous exclusions — the ledger
			// over-reports durable-or-nothing stores until their next save.
			broken:  durOutcome{Live: false, Disk: durAbsent, Observed: true, Ledger: true},
			healthy: durHealthyAll, flipB: flipNone, flipC: flipNone,
		},
		{
			// syncSnapshotIdPBeforeApply → IdPRegistry.ReplaceAll persists
			// before the swap: a failed write refuses the WHOLE apply, before
			// any enforcement state is replaced. Control.
			name: "IdP profiles", store: durStoreIdP(),
			fill: func(s *ConfigSnapshot) {
				// Disabled: nothing compiles, so the only refusable step is the
				// persist. Same fixture shape as testOktaProfile.
				s.IdPProfiles = []*IdPProfile{{ID: durIdPID, Name: "Durability IdP", Type: IdPTypeOIDC, Enabled: false,
					OIDC: &OIDCProfileConfig{Issuer: "https://example.com", ClientID: "dur-client"}}}
			},
			// Ledger: named although the refused apply changed nothing in
			// memory (persist-before-swap) — the same over-report.
			broken:  durOutcome{Refused: true, Live: false, Disk: durAbsent, Observed: true, Ledger: true},
			healthy: durHealthyAll, flipB: flipNone, flipC: flipNone,
		},
		{
			// ha.go applyHABundle → ClusterStore.ImportFullState: the save
			// error is discarded (`_ = cs.saveLocked()`), the import stands
			// and the resync reports success.
			name: "cluster state (HA bundle only)", store: durStoreClusterState(), haOnly: true,
			broken: durVoidSave, healthy: durHealthyAll, flipB: "-", flipC: flipBundle,
		},
	}
}

const durHAClusterStateWithNode = `{"nodes":{"` + durNodeID + `":{"node_id":"` + durNodeID + `","status":"connected"}}}`

// durRunApplyB runs path (b) and returns whether the apply refused.
func durRunApplyB(t *testing.T, snap ConfigSnapshot) bool {
	t.Helper()
	bindFreshAdmissionOwners(t) // RISK-030: the apply mutates ipf/rl in place
	return applyConfigSnapshot(snap) != nil
}

// durRunApplyC runs path (c). bindCluster is false when the row itself owns
// the cluster store. It returns whether applyHABundle reported failure.
func durRunApplyC(t *testing.T, snap ConfigSnapshot, row durApplyRow, bindCluster bool) bool {
	t.Helper()
	bindFreshAdmissionOwners(t) // RISK-030: the apply mutates ipf/rl in place
	if bindCluster {
		durStoreClusterState().bind(t, durHealthyPath(t, "cluster.json"))
	}
	resetReplicatedLeaderVersion(t)
	isolateHAStandbyBundle(t) // the resync writes the standby bundle (PR7)
	origCS := globalConfigStore
	globalConfigStore = &ConfigStore{}
	t.Cleanup(func() { globalConfigStore = origCS })

	clusterState := json.RawMessage(`{}`)
	if row.haOnly {
		clusterState = json.RawMessage(durHAClusterStateWithNode)
	}
	const leaderVersion = 4242
	snap.Version = leaderVersion
	ok := applyHABundle(&HAStateBundle{Version: leaderVersion, ClusterState: clusterState, Config: snap}, "dur-token")
	// The replicated leader version is recorded up front on every resync
	// (CHAOS-01), refused or not. PR7's standby bundle carries it across a
	// restart for an accepted bundle.
	if got := replicatedLeaderConfigVersion.Load(); got != leaderVersion {
		t.Errorf("replicated leader version = %d, want %d recorded by the resync", got, leaderVersion)
	}
	return !ok
}

func durRunApplyRow(t *testing.T, row durApplyRow, path string, ha bool) durOutcome {
	t.Helper()
	durIsolateCommon(t)
	row.store.bind(t, path)
	durRegisterLedger(t)
	snap := ConfigSnapshot{Version: 7}
	if row.fill != nil {
		row.fill(&snap)
	}
	var refused bool
	observed := durObserved(row.store.file, func() {
		if ha {
			refused = durRunApplyC(t, snap, row, !row.haOnly)
		} else {
			refused = durRunApplyB(t, snap)
		}
	})
	return durOutcome{
		Refused:  refused,
		Live:     row.store.live(),
		Disk:     durDisk(t, row.store, path),
		Observed: observed,
		Ledger:   durLedgerNames(row.store.file),
	}
}

// TestDurabilityCharacterization_ApplyPaths pins paths (b) and (c) for every
// persisted store slice, broken and healthy.
func TestDurabilityCharacterization_ApplyPaths(t *testing.T) {
	for _, row := range durApplyRows() {
		for _, path := range []struct {
			label string
			ha    bool
			flip  string
		}{
			{"b_applyConfigSnapshot", false, row.flipB},
			{"c_applyHABundle", true, row.flipC},
		} {
			if row.haOnly && !path.ha {
				continue
			}
			t.Run(path.label+"/"+row.name+"/broken", func(t *testing.T) {
				got := durRunApplyRow(t, row, durBrokenPath(t, row.store.file), path.ha)
				if got != row.broken {
					t.Errorf("TODAY's outcome changed (flipped by %s): got %s, want %s", path.flip, got, row.broken)
				}
				// Negative control (CHAOS-45): every failed durable write on
				// the apply path degrades the operator contract. On (c) the
				// standby bundle (PR7) is written last, in dataDir, which this
				// harness leaves healthy; the process-wide flag deliberately
				// clears on any later successful write, so there the failed
				// store stays visible through the per-file ledger (row.broken
				// .Ledger, asserted above) and the flag clears only because
				// that bundle landed.
				if row.broken.Observed {
					bundleLanded := path.ha && haStandbyBundleStatusNow().Durable
					if degraded := storageDegraded(); degraded == bundleLanded {
						t.Errorf("storageDegraded() = %v after %s failed to persist on the apply path (standby bundle landed after it: %v)",
							degraded, row.store.file, bundleLanded)
					}
				}
			})
			t.Run(path.label+"/"+row.name+"/healthy", func(t *testing.T) {
				got := durRunApplyRow(t, row, durHealthyPath(t, row.store.file), path.ha)
				if got != row.healthy {
					t.Errorf("healthy-disk control: got %s, want %s (memory and the reloaded file must agree)", got, row.healthy)
				}
				if got.Live != (got.Disk == durMarker) {
					t.Errorf("healthy-disk control: memory (%v) and reload (%s) disagree", got.Live, got.Disk)
				}
			})
		}
	}
}

// ── (a): the operator doors ──────────────────────────────────────────────────

// durDoorRow is one operator door. call drives the handler once with a
// unique actor and returns the recorder.
type durDoorRow struct {
	name   string
	store  durStore
	setup  func(t *testing.T) // extra isolation the door needs (optional)
	call   func(t *testing.T, actor string) *httptest.ResponseRecorder
	broken durOutcome
	// healthy is the negative control on a writable target.
	healthy durOutcome
	flip    string
}

func durRunDoorRow(t *testing.T, row durDoorRow, path string) durOutcome {
	t.Helper()
	durIsolateCommon(t)
	if row.setup != nil {
		row.setup(t)
	}
	row.store.bind(t, path)
	durRegisterLedger(t)
	actor := durActor()
	since := time.Now().UnixMilli()
	versionsBefore := configVersions.Seq()
	var rec *httptest.ResponseRecorder
	observed := durObserved(row.store.file, func() {
		rec = row.call(t, actor)
	})
	return durOutcome{
		Status:   rec.Code,
		Version:  configVersions.Seq() > versionsBefore,
		Audit:    durAuditAction(actor, since),
		Live:     row.store.live(),
		Disk:     durDisk(t, row.store, path),
		Observed: observed,
		Ledger:   durLedgerNames(row.store.file),
	}
}

func durServe(h http.HandlerFunc, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

// durAdminSettingsStore is the admin_settings.json slice read through field.
func durAdminSettingsStore(live func() bool, field func(AdminSettings) bool) durStore {
	return durStore{
		file: "admin_settings.json",
		bind: func(t *testing.T, path string) { swapAdminSettingsPath(t, path) },
		live: live,
		disk: func(t *testing.T, path string) bool {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read admin settings: %v", err)
			}
			var s AdminSettings
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatalf("parse admin settings: %v", err)
			}
			return field(s)
		},
	}
}

const (
	durIPAdd   = "198.51.100.77"
	durBaseURL = "https://dur-base.example"
	durConnMax = 77
	// durSessionHours differs from the 8h default so the row cannot pass on
	// an untouched TTL.
	durSessionHours = 37
)

func durDoorRows() []durDoorRow { //nolint:funlen // one literal per door; the table is the documentation
	ok := func(version bool, audit string) durOutcome {
		return durOutcome{Status: http.StatusOK, Version: version, Audit: audit, Live: true, Disk: durMarker}
	}
	// unpersisted: the 2E-A target a flipped row now asserts — memory kept,
	// 500, the `.unpersisted` audit, no version (durability_door.go).
	unpersisted := func(audit string, ledger bool) durOutcome {
		return durOutcome{Status: http.StatusInternalServerError, Audit: audit + ".unpersisted",
			Live: true, Disk: durAbsent, Observed: true, Ledger: ledger}
	}
	return []durDoorRow{
		{
			// ui_policy.go blocklistAdd → AddManualBulkErr: flipped by PR3a
			// from a void 200 + version to 2E-A.
			name: "blocklist add", store: durStoreBlocklist(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(blocklistAdd, durReq(t, http.MethodPost, "/api/blocklist", actor, map[string]any{"host": durBLHost}))
			},
			broken: unpersisted("blocklist.add", true), healthy: ok(true, "blocklist.add"), flip: flipPR3a,
		},
		{
			// apiBlocklistMode → SetModeErr (`.mode` sidecar): flipped by PR3a
			// to 2E-A. Node-local: the mode is not in the cluster snapshot.
			name: "blocklist mode", store: durStore{
				file: "blocklist.txt.mode",
				bind: func(t *testing.T, path string) {
					durStoreBlocklist().bind(t, strings.TrimSuffix(path, ".mode"))
				},
				live: func() bool { return bl.Mode() == "allow" },
				disk: func(t *testing.T, path string) bool {
					fresh := blocklist.New()
					_ = fresh.Load(strings.TrimSuffix(path, ".mode")) // the main file is absent; the sidecar is read first
					return fresh.Mode() == "allow"
				},
			},
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiBlocklistMode, durReq(t, http.MethodPost, "/api/blocklist/mode", actor, map[string]any{"mode": "allow"}))
			},
			// Ledger: false — the .mode sidecar is node-local (not in the
			// snapshot), so it is not a registered ledger target.
			broken:  unpersisted("blocklist.mode", false),
			healthy: ok(true, "blocklist.mode"), flip: flipPR3a,
		},
		{
			// ui_policy.go apiSSLBypass POST → sslBypass.SaveErr: flipped by
			// PR3b from a void 200 + version to 2E-A.
			name: "ssl bypass add", store: durStoreSSLBypass(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiSSLBypass, durReq(t, http.MethodPost, "/api/ssl-bypass", actor, map[string]any{"pattern": durSSLPattern}))
			},
			broken: unpersisted("ssl_bypass.add", true), healthy: ok(true, "ssl_bypass.add"), flip: flipPR3b,
		},
		{
			// ui_security.go apiFileblock POST → FileBlocker.AddErr: flipped by
			// PR3b to 2E-A.
			name: "file-block extension add", store: durStoreFileBlock(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiFileblock, durReq(t, http.MethodPost, "/api/fileblock", actor, map[string]any{"extension": durFBExt}))
			},
			broken: unpersisted("fileblock.add", true), healthy: ok(true, "fileblock.add"), flip: flipPR3b,
		},
		{
			// bandwidth.go apiBandwidthPolicies POST → AddErr: flipped by PR3c
			// from a void 200 to 2E-A. This door takes NO config version, even
			// when healthy.
			name: "bandwidth policy create", store: durStoreBandwidth(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiBandwidthPolicies, durReq(t, http.MethodPost, "/api/bandwidth", actor, BandwidthPolicy{
					Name: durBWName, LabelSelector: map[string]string{"env": "dur"}, MaxBytesPerSec: 1024,
				}))
			},
			broken: unpersisted("bandwidth.create", true), healthy: ok(false, "bandwidth.create"), flip: flipPR3c,
		},
		{
			// nodegroup.go createNodeGroupAPI → AddErr: flipped by PR3c to
			// 2E-A. No config version, even when healthy.
			name: "node group create", store: durStoreNodeGroups(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(createNodeGroupAPI, durReq(t, http.MethodPost, "/api/node-groups", actor, NodeGroup{
					Name: durNGName, LabelSelector: map[string]string{"env": "dur"},
				}))
			},
			broken: unpersisted("nodegroup.create", true), healthy: ok(false, "nodegroup.create"), flip: flipPR3c,
		},
		{
			// ui_policy.go apiDefaultAction → saveAdminSettingsForDoor: flipped
			// by PR4 from a detached save (error discarded) + version to 2E-A.
			name: "default action",
			store: durAdminSettingsStore(
				func() bool { return defaultPolicyAction() == "allow" },
				func(s AdminSettings) bool { return s.DefaultAction == "allow" }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiDefaultAction, durReq(t, http.MethodPost, "/api/default-action", actor, map[string]any{"action": "allow"}))
			},
			broken: unpersisted("policy.default_action", true), healthy: ok(true, "policy.default_action"), flip: flipPR4,
		},
		{
			// ui_security.go apiSecurity (IP filter + rate limit) →
			// saveAdminSettingsForDoor: flipped by PR4 to 2E-A.
			name: "security update (IP filter)",
			store: durAdminSettingsStore(
				func() bool { return slices.Contains(ipf.List(), durIPAdd) },
				func(s AdminSettings) bool { return slices.Contains(s.IPFilterList, durIPAdd) }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiSecurity, durReq(t, http.MethodPost, "/api/security", actor, map[string]any{"ipAdd": durIPAdd}))
			},
			broken: unpersisted("security.update", true), healthy: ok(true, "security.update"), flip: flipPR4,
		},
		{
			// ui_config.go apiConnLimit → saveAdminSettingsForDoor: flipped by
			// PR4 to 2E-A; no version, even when healthy.
			name: "connection limit",
			setup: func(t *testing.T) {
				orig := connLimiter
				connLimiter = newConnLimiter()
				t.Cleanup(func() { connLimiter = orig })
			},
			store: durAdminSettingsStore(
				func() bool { return connLimiter.Enabled() && connLimiter.MaxPerIP() == durConnMax },
				func(s AdminSettings) bool { return s.ConnLimitEnabled && s.ConnLimitMaxPerIP == durConnMax }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiConnLimit, durReq(t, http.MethodPost, "/api/connlimit", actor, map[string]any{"maxPerIP": durConnMax}))
			},
			broken: unpersisted("connlimit.update", true), healthy: ok(false, "connlimit.update"), flip: flipPR4,
		},
		{
			// ui_config.go apiNetworkSettings → saveAdminSettingsForDoor:
			// flipped by PR4 to 2E-A; no version on purpose (ui_config.go: not
			// in the rollback surface).
			name: "network settings (base URL)",
			setup: func(t *testing.T) {
				origCIDRs, origSANs := ListTrustedProxyCIDRs(), uiExtraSANs
				t.Cleanup(func() {
					_ = SetTrustedProxyCIDRs(origCIDRs)
					uiExtraSANs = origSANs
				})
			},
			store: durAdminSettingsStore(
				func() bool { return proxyExternalBaseURL == durBaseURL },
				func(s AdminSettings) bool { return s.BaseURL == durBaseURL }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiNetworkSettings, durReq(t, http.MethodPost, "/api/settings/network", actor, map[string]any{"base_url": durBaseURL}))
			},
			broken: unpersisted("settings.network", true), healthy: ok(false, "settings.network"), flip: flipPR4,
		},
		{
			// ui_config.go apiOTLPConfig disable branch →
			// saveAdminSettingsForDoor: flipped by PR4 to 2E-A.
			// The enable branch dials an off-box collector through the SSRF
			// guard, so the door is characterized through the disable branch:
			// the durable claim is "OTLP export is off".
			name: "OTLP export (disable)",
			store: durAdminSettingsStore(
				func() bool { return !globalOTLP.Enabled() },
				func(s AdminSettings) bool { return s.OTLPEndpoint == "" }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiOTLPConfig, durReq(t, http.MethodPost, "/api/otlp", actor, map[string]any{"endpoint": ""}))
			},
			broken: unpersisted("settings.otlp", true), healthy: ok(false, "settings.otlp"), flip: flipPR4,
		},
		{
			// ui_config.go apiSessionTimeout → saveAdminSettingsForDoor: added
			// and flipped by PR4 (it took the same detached save); no version.
			name: "session timeout",
			setup: func(t *testing.T) {
				orig := getSessionTTL()
				t.Cleanup(func() { SetSessionTTL(orig) })
			},
			store: durAdminSettingsStore(
				func() bool { return getSessionTTL() == durSessionHours*time.Hour },
				func(s AdminSettings) bool { return s.SessionTimeoutHours == durSessionHours }),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiSessionTimeout, durReq(t, http.MethodPost, "/api/session-timeout", actor, map[string]any{"hours": durSessionHours}))
			},
			broken: unpersisted("settings.session_timeout", true), healthy: ok(false, "settings.session_timeout"), flip: flipPR4,
		},
		// ── Controls: doors that already report or refuse today. ──
		{
			// policy_mutation.go: running-policy persist via SaveErr,
			// durable-or-nothing — the semantic mutation is rolled back.
			name: "policy rule create (control)", store: durStorePolicy(),
			setup: func(t *testing.T) { draftTestSetup(t) },
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiPolicyCreate, durReq(t, http.MethodPost, "/api/policy", actor,
					map[string]any{"name": durRuleName, "action": "Allow"}))
			},
			// Ledger: named although the mutation was rolled back
			// (durable-or-nothing) — the ledger over-reports until the next
			// successful save of the file.
			broken:  durOutcome{Status: http.StatusInternalServerError, Live: false, Disk: durAbsent, Observed: true, Ledger: true},
			healthy: ok(true, "policy.add"), flip: flipNone,
		},
		{
			// ui_security.go apiContentScan: 2E-A — memory kept, 500, the
			// `.unpersisted` audit, no version, no publish.
			name: "DPI pattern add (control, 2E-A)", store: durStoreDPI(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiContentScan, durReq(t, http.MethodPost, "/api/content-scan", actor, map[string]any{"pattern": durDPIPattern}))
			},
			broken: durOutcome{Status: http.StatusInternalServerError, Audit: "dpi.add.unpersisted",
				Live: true, Disk: durAbsent, Observed: true, Ledger: true},
			healthy: ok(true, "dpi.add"), flip: flipNone,
		},
		{
			// ui_security.go apiDomainAllowlist PUT: 2E-A, distinct audit.
			name: "threat allowlist replace (control, 2E-A)", store: durStoreThreatAllowlist(),
			call: func(t *testing.T, actor string) *httptest.ResponseRecorder {
				return durServe(apiDomainAllowlist, durReq(t, http.MethodPut, "/api/threatfeed/allowlist", actor, map[string]any{"domains": []string{durAllowDomain}}))
			},
			broken: durOutcome{Status: http.StatusInternalServerError, Audit: "threatfeed.allowlist.update_unpersisted",
				Live: true, Disk: durAbsent, Observed: true, Ledger: true},
			healthy: durOutcome{Status: http.StatusOK, Audit: "threatfeed.allowlist.update", Live: true, Disk: durMarker},
			flip:    flipNone,
		},
	}
}

// TestDurabilityCharacterization_OperatorDoors pins path (a).
func TestDurabilityCharacterization_OperatorDoors(t *testing.T) {
	for _, row := range durDoorRows() {
		t.Run(row.name+"/broken", func(t *testing.T) {
			got := durRunDoorRow(t, row, durBrokenPath(t, row.store.file))
			if got != row.broken {
				t.Errorf("TODAY's outcome changed (flipped by %s): got %s, want %s", row.flip, got, row.broken)
			}
			// PR2: on a door that commits a config version synchronously,
			// the version file's successful write has already cleared the
			// process-wide flag — PR1's masking finding. The ledger still
			// names the store file that did not land.
			if row.broken.Version && got.Observed {
				if storageDegraded() {
					t.Errorf("storageDegraded() = true after the version write; PR1 pinned it masked — update this assertion")
				}
				if row.broken.Ledger && !durLedgerNames(row.store.file) {
					t.Errorf("ledger does not name %s although storageDegraded() is masked", row.store.file)
				}
			}
		})
		t.Run(row.name+"/healthy", func(t *testing.T) {
			got := durRunDoorRow(t, row, durHealthyPath(t, row.store.file))
			if got != row.healthy {
				t.Errorf("healthy-disk control: got %s, want %s", got, row.healthy)
			}
			if got.Live != (got.Disk == durMarker) {
				t.Errorf("healthy-disk control: memory (%v) and reload (%s) disagree", got.Live, got.Disk)
			}
		})
	}
}

// ── Commit visibility over a failed save (leader) ───────────────────────────

// TestDurabilityCharacterization_CommitVisibleOverFailedSave pins the leader
// half: the blocklist door returns 200 over a save that never landed, and the
// NEXT publish (any unrelated one — the blocklist door does not publish)
// captures live memory and commits a visible, version-advancing snapshot
// carrying the non-durable host. The committed snapshot itself is never
// persisted; only the version floor is.
//
// Flipped by PR5a: the commit stays visible (decision iv: no refusal) but
// records stores_durable=false in the same write as the floor, and a restart
// reads that record as unverified.
func TestDurabilityCharacterization_CommitVisibleOverFailedSave(t *testing.T) {
	durIsolateCommon(t)
	store := durStoreBlocklist()
	path := durBrokenPath(t, store.file)
	store.bind(t, path)
	durRegisterLedger(t)

	rec := durServe(blocklistAdd, durReq(t, http.MethodPost, "/api/blocklist", durActor(), map[string]any{"host": durBLHost}))
	// PR3a: the door now reports the failed save (2E-A) instead of a 200 —
	// but it keeps the host live in memory, so the commit below still
	// captures it over a file that never landed. That window is what PR5
	// records on the commit.
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("blocklist door status = %d, want the 2E-A 500 over the failed save; body=%s", rec.Code, rec.Body.String())
	}

	// PR2: the input PR5 will read at commit time already knows. The door's
	// failed save is in the ledger, and it stays there across the unrelated
	// commit below.
	if !durLedgerNames(store.file) || storageLedgerClean() {
		t.Fatalf("ledger before the commit = %+v, want %s named", storageLedgerSnapshot(), store.file)
	}

	floor := filepath.Join(t.TempDir(), cpConfigVersionFile)
	cs := &ConfigStore{}
	cs.armVersionPersistence(floor)
	before := cs.Get().Version
	if err := cs.UpdateFrom(CurrentConfigSnapshot); err != nil {
		t.Fatalf("UpdateFrom: %v — the commit records durability, it never refuses (decision iv)", err)
	}
	snap := cs.Get()
	if snap.Version <= before {
		t.Errorf("committed version %d did not advance past %d", snap.Version, before)
	}
	if !slices.Contains(snap.BlockedHosts, durBLHost) {
		t.Errorf("committed snapshot does not carry %q — today's commit captures live memory", durBLHost)
	}
	raw, err := os.ReadFile(floor)
	if err != nil {
		t.Fatalf("version floor not written: %v", err)
	}
	var st cpConfigVersionState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("parse floor: %v", err)
	}
	// PR5a: the record names this commit as not durable, in the same write as
	// the version; no earlier commit on record was durable.
	if st.Version != snap.Version || st.StoresDurable == nil || *st.StoresDurable || st.DurableThrough != 0 {
		t.Errorf("floor record %s, want version=%d stores_durable=false and no durable_through", raw, snap.Version)
	}
	if got := restartTrustOf(floor); got.State != restartTrustUnverified {
		t.Errorf("restart trust over this record = %+v, want unverified", got)
	}
	if got := durDisk(t, store, path); got != durAbsent {
		t.Errorf("blocklist reload = %s, want %s: the committed host is not on disk", got, durAbsent)
	}
	// The commit's own successful floor write (a different, unregistered
	// path) does not clear the store's entry.
	if !durLedgerNames(store.file) {
		t.Errorf("ledger after the commit = %+v: the floor write cleared %s", storageLedgerSnapshot(), store.file)
	}
}

// ── Standby restart replays the bundle ──────────────────────────────────────

// TestDurabilityCharacterization_StandbyRestartReplaysBundle is the flipped
// standby row (it was ...StandbyRestartLosesMemoryOnlySlices). An HA standby
// applies a leader bundle whose memory-only slices differ from the node's own
// boot settings, then "restarts".
//
// The apply path still never writes admin_settings.json (a follower's local
// settings are its own), so the boot settings alone still rebuild the node's
// own values. PR7 then replays the persisted standby bundle at standby boot
// (cluster_startup.go startHAStandby), which brings every slice back to the
// bundle's value. A promoted node keeps the bundle across a restart as leader
// through PR8's handover at promotion, which writes admin_settings.json at the
// promotion only, never on this apply path
// (TestPromotionHandover_LeaderRestartKeepsTheAdoptedConfig). The session HMAC slice was
// already flipped by the session-secret PR: the standby persists it.
func TestDurabilityCharacterization_StandbyRestartReplaysBundle(t *testing.T) {
	durIsolateCommon(t)
	withAdminSettingsDurableState(t)
	origRewrite := rewriter.List()
	t.Cleanup(func() { rewriter.SetRules(origRewrite) })
	rewriter.SetRules(nil)
	origKey := session.SigningKey()
	t.Cleanup(func() { session.SetSigningKey(origKey) })
	origConn := connLimiter
	connLimiter = newConnLimiter()
	t.Cleanup(func() { connLimiter = origConn })

	// The node's own boot settings, as the operator last saved them.
	boot := AdminSettings{
		DefaultAction: "deny",
		IPFilterMode:  "block",
		IPFilterList:  []string{"192.0.2.10"},
		RateLimitRPM:  100,
		BaseURL:       "https://boot.example",
	}
	settingsPath := durHealthyPath(t, "admin_settings.json")
	bootRaw, err := json.Marshal(boot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, bootRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	swapAdminSettingsPath(t, settingsPath)
	prevData := dataDir
	dataDir = filepath.Dir(settingsPath)
	t.Cleanup(func() { dataDir = prevData })

	bundleKey := bytes.Repeat([]byte{0x5a}, 32)
	snap := ConfigSnapshot{
		DefaultAction: "allow",
		IPFilterMode:  "allow",
		IPList:        []string{"198.51.100.9"},
		RateLimitRPM:  555,
		ProxyBaseURL:  presencePtr("https://bundle.example"),
		OTLPEndpoint:  presencePtr("https://otlp.bundle.invalid"),
		RewriteRules:  []RewriteRule{{Host: "dur-rewrite.example", ReqSet: map[string]string{"X-Dur": "1"}}},
		SessionHMAC:   hex.EncodeToString(bundleKey),
	}
	if durRunApplyC(t, snap, durApplyRow{}, true) {
		t.Fatal("applyHABundle refused the bundle")
	}

	// 1. The standby is serving the bundle from memory.
	live := map[string]bool{
		"default action": defaultPolicyAction() == "allow",
		"IP filter":      ipf.Mode() == "allow" && slices.Contains(ipf.List(), "198.51.100.9"),
		"rate limit":     rl.Limit() == 555,
		"base URL":       proxyExternalBaseURL == "https://bundle.example",
		"OTLP":           globalOTLP.Endpoint() == "https://otlp.bundle.invalid",
		"rewrite rules":  slices.ContainsFunc(rewriter.List(), func(r RewriteRule) bool { return r.Host == "dur-rewrite.example" }),
		"session HMAC":   bytes.Equal(session.SigningKey(), bundleKey),
	}
	for slice, ok := range live {
		if !ok {
			t.Errorf("after the bundle apply, %s is not the bundle's value in memory", slice)
		}
	}

	// 2. Nothing on the apply path wrote the node's boot source.
	adminSettingsSaveWG.Wait()
	after, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, bootRaw) {
		t.Fatalf("admin_settings.json changed on the apply path (%s/%s regressed: the handover writes it at promotion only): %s", flipPR7, flipPR8, after)
	}
	if bytes.Contains(after, []byte(snap.SessionHMAC)) {
		t.Error("admin_settings.json carries the bundle's session HMAC")
	}

	// 3. "Restart": fresh owners, then the boot replay of admin_settings.json
	// for the slices it owns (applyAdminSecurity is LoadAdminSettings' own
	// step for default action / IP filter / rate limit / conn limit /
	// rewrite). The broader LoadAdminSettings also restarts syslog, the log
	// store and the upstream pool, so base URL and OTLP are read at the
	// field level, exactly as applyAdminNetwork / applyAdminServices gate
	// them (BaseURL != "", OTLPEndpoint != "").
	bindFreshAdmissionOwners(t)
	setDefaultPolicyAction("deny")
	rewriter.SetRules(nil)
	proxyExternalBaseURL = ""
	globalOTLP.Stop()
	globalOTLPTraces.Stop()
	durRestoreRewriteLoadState(t)
	origRequireCommit := requireCommitEnabled()
	t.Cleanup(func() { setRequireCommit(origRequireCommit) })

	var s AdminSettings
	if err := json.Unmarshal(after, &s); err != nil {
		t.Fatal(err)
	}
	applyAdminSecurity(&s)
	if s.BaseURL != "" {
		SetProxyBaseURL(s.BaseURL)
	}
	if s.OTLPEndpoint != "" {
		t.Errorf("boot settings carry an OTLP endpoint %q; want none", s.OTLPEndpoint)
	}

	restarted := map[string]bool{
		"default action": defaultPolicyAction() == "deny",
		"IP filter":      ipf.Mode() == "block" && slices.Contains(ipf.List(), "192.0.2.10") && !slices.Contains(ipf.List(), "198.51.100.9"),
		"rate limit":     rl.Limit() == 100,
		"base URL":       proxyExternalBaseURL == "https://boot.example",
		"OTLP":           !globalOTLP.Enabled(),
		"rewrite rules":  len(rewriter.List()) == 0,
	}
	for slice, ok := range restarted {
		if !ok {
			t.Errorf("after the boot settings alone, %s is not the BOOT value — admin_settings.json must stay the node's own until a promotion (%s writes it at promotion only)", slice, flipPR8)
		}
	}

	// 4. PR7: the standby boot replays the persisted bundle over them.
	resetReplicatedLeaderVersion(t)
	replayHAStandbyBundle()
	if st := haStandbyBundleStatusNow(); st.Replay != "replayed" || st.ReplayVersion != 4242 {
		t.Fatalf("standby boot did not replay the persisted bundle: %+v", st)
	}
	replayed := map[string]bool{
		"default action": defaultPolicyAction() == "allow",
		"IP filter":      ipf.Mode() == "allow" && slices.Contains(ipf.List(), "198.51.100.9"),
		"rate limit":     rl.Limit() == 555,
		"base URL":       proxyExternalBaseURL == "https://bundle.example",
		"OTLP":           globalOTLP.Endpoint() == "https://otlp.bundle.invalid",
		"rewrite rules":  slices.ContainsFunc(rewriter.List(), func(r RewriteRule) bool { return r.Host == "dur-rewrite.example" }),
	}
	for slice, ok := range replayed {
		if !ok {
			t.Errorf("after the standby replay, %s is not the bundle's value — the %s replay has regressed", slice, flipPR7)
		}
	}
	if got := replicatedLeaderConfigVersion.Load(); got != 4242 {
		t.Errorf("replicated leader version after restart = %d, want 4242: a promotion must publish above the old leader", got)
	}

	// Session HMAC: FLIPPED by the session-secret PR (#2170 F1/F2) — the
	// standby persists the bundle's key (<dataDir>/.session_secret), and boot
	// resolves env > persisted > YAML > random, so a promoted standby comes
	// back on the cluster key, not on its YAML key.
	t.Setenv("CULVERT_SESSION_SECRET", "")
	yamlKey := bytes.Repeat([]byte{0x11}, 32)
	if err := loadSession(resolveSessionStartupConfig(&FileConfig{SessionSecret: hex.EncodeToString(yamlKey)}, "", 0)); err != nil {
		t.Fatalf("loadSession: %v", err)
	}
	if !bytes.Equal(session.SigningKey(), bundleKey) {
		t.Errorf("after restart the signing key is not the bundle's (yaml=%v) — the %s has regressed", bytes.Equal(session.SigningKey(), yamlKey), flipSecret)
	}
}

// durRestoreRewriteLoadState snapshots the boot-time rewrite globals that
// applyAdminSecurity writes, so the simulated boot does not leak them.
func durRestoreRewriteLoadState(t *testing.T) {
	t.Helper()
	backfilled, owned, refused, ledger := rewriteIDsBackfilledAtLoad, rewriteSettingsOwnedAtLoad,
		rewriteSettingsSliceRefusedAtLoad, rewriteSeedLedgerAtLoad
	t.Cleanup(func() {
		rewriteIDsBackfilledAtLoad, rewriteSettingsOwnedAtLoad = backfilled, owned
		rewriteSettingsSliceRefusedAtLoad, rewriteSeedLedgerAtLoad = refused, ledger
	})
}

// ── Session secret: a GUI rotation is durable on the leader ────────────────

// TestDurabilityCharacterization_SessionSecretRotationPersisted is the
// flipped session-secret row (it was ...RotationNotPersisted, which pinned
// the defect: AdminSettings has no session-secret field, so the door's
// omnibus save succeeded WITHOUT the key and a restart resolved env > YAML >
// random, bringing back a key the operator rotated away from).
//
// The session-secret PR persists the rotated key at rest in its own 0600
// file (<dataDir>/.session_secret) and resolves env > persisted > YAML >
// random at boot. The door still commits no config version (credential
// path) and still audits settings.session_secret.
func TestDurabilityCharacterization_SessionSecretRotationPersisted(t *testing.T) {
	durIsolateCommon(t)
	withAdminSettingsDurableState(t)
	origKey := session.SigningKey()
	t.Cleanup(func() { session.SetSigningKey(origKey) })
	t.Setenv("CULVERT_SESSION_SECRET", "")

	settingsPath := durHealthyPath(t, "admin_settings.json")
	swapAdminSettingsPath(t, settingsPath)
	dir := filepath.Dir(settingsPath)
	prevData := dataDir
	dataDir = dir
	t.Cleanup(func() { dataDir = prevData })

	yamlKey := bytes.Repeat([]byte{0x11}, 32) // the session_secret in config.yaml
	rotated := bytes.Repeat([]byte{0x22}, 32) // what the operator rotates to
	rotatedHex := hex.EncodeToString(rotated)
	yamlHex := hex.EncodeToString(yamlKey)

	actor := durActor()
	since := time.Now().UnixMilli()
	versionsBefore := configVersions.Seq()
	rec := durServe(apiSessionSecret, durReq(t, http.MethodPost, "/api/session-secret", actor, map[string]any{"secret": rotatedHex}))
	adminSettingsSaveWG.Wait()
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := durAuditAction(actor, since); got != "settings.session_secret" {
		t.Errorf("audit action = %q, want settings.session_secret", got)
	}
	if configVersions.Seq() != versionsBefore {
		t.Error("the session-secret door committed a config version; it is a credential path and must not")
	}
	if !bytes.Equal(session.SigningKey(), rotated) {
		t.Fatal("rotated key is not live")
	}

	// Exactly one file under the data directory holds the rotated key: its
	// own 0600 file, never admin_settings.json.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var holders []string
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(rotatedHex)) {
			holders = append(holders, e.Name())
		}
	}
	if !slices.Equal(holders, []string{sessionSecretFileName}) {
		t.Fatalf("files holding the rotated key = %v, want only %s — the %s has regressed", holders, sessionSecretFileName, flipSecret)
	}
	fi, err := os.Stat(filepath.Join(dir, sessionSecretFileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("%s mode = %o, want 0600", sessionSecretFileName, fi.Mode().Perm())
	}

	boot := func(yaml string) []byte {
		t.Helper()
		if err := loadSession(resolveSessionStartupConfig(&FileConfig{SessionSecret: yaml}, "", 0)); err != nil {
			t.Fatalf("loadSession: %v", err)
		}
		return session.SigningKey()
	}
	// Restart with a YAML secret configured: the rotation wins over YAML.
	if got := boot(yamlHex); !bytes.Equal(got, rotated) {
		t.Errorf("restart with YAML secret: key is not the rotated key (yaml=%v)", bytes.Equal(got, yamlKey))
	}
	// Restart with neither env nor YAML: the rotation, not a random key.
	if got := boot(""); !bytes.Equal(got, rotated) {
		t.Error("restart without env/YAML did not come back with the rotated key")
	}
	// Restart with the env override: env still wins, and says so.
	envKey := bytes.Repeat([]byte{0x33}, 32)
	t.Setenv("CULVERT_SESSION_SECRET", hex.EncodeToString(envKey))
	var got []byte
	logged := captureLogger(t, func() { got = boot(yamlHex) })
	if !bytes.Equal(got, envKey) {
		t.Error("restart with CULVERT_SESSION_SECRET: env key is not in effect")
	}
	if !strings.Contains(logged, "CULVERT_SESSION_SECRET overrides the session secret rotated via the admin GUI") {
		t.Errorf("env override of a persisted secret was not logged; log:\n%s", logged)
	}
	if strings.Contains(logged, rotatedHex) || strings.Contains(logged, hex.EncodeToString(envKey)) {
		t.Error("a session secret reached the log")
	}

	// YAML and random apply only when no persisted file exists.
	t.Setenv("CULVERT_SESSION_SECRET", "")
	if err := os.Remove(filepath.Join(dir, sessionSecretFileName)); err != nil {
		t.Fatal(err)
	}
	if got := boot(yamlHex); !bytes.Equal(got, yamlKey) {
		t.Error("no persisted file + YAML: key is not the YAML key")
	}
	if got := boot(""); bytes.Equal(got, rotated) || bytes.Equal(got, yamlKey) || len(got) != 32 {
		t.Error("no persisted file, no YAML: key is not a fresh random key")
	}
}
