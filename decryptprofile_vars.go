package main

// decryptprofile_vars.go — package-main glue for named SSL-decryption profiles,
// which live in internal/decryptprofile (mirrors the categorygroup.go shim over
// internal/catgroup). The alias shim keeps the API handlers, cluster sync
// (ConfigSnapshot.DecryptionProfiles), and config-version rollback on the
// original unqualified names.
//
// main owns the hot-path RESOLVERS that turn a matched rule's DecryptionProfile
// reference into a runtime decision (resolveStripALPN and the resolve*TLS/stall
// family in proxy.go / proxy_tunnel_h2.go); the engine exposes only the store.

import (
	"time"

	"github.com/KidCarmi/Culvert/internal/decryptprofile"
)

// init wires the fail-closed certVerification=permissive → strict migration to
// the audit ring so a legacy value corrected on any install path (disk load,
// import, rollback, CP→DP apply) leaves an audit-visible diagnostic in addition
// to the engine's obs.Warnf log line. Runs before the store is loaded at startup
// (package-var init of auditAdd precedes all init funcs), so the startup
// migration is captured. Actor is "system" — the correction is engine-driven,
// not attributable to an admin request.
func init() {
	decryptprofile.SetCertMigrationSink(func(name string) {
		auditAdd(AuditEntry{
			TS:     time.Now().UnixMilli(),
			Time:   time.Now().Format("2006-01-02 15:04:05"),
			Actor:  "system",
			Action: "decryption-profile.cert-verification.migrated",
			Object: name,
			Detail: "unsupported certVerification=permissive migrated to fail-closed strict (permissive contract removed)",
		})
	})
}

// DecryptionProfile is a named decryption profile (engine type
// decryptprofile.Profile).
type DecryptionProfile = decryptprofile.Profile

// DecryptionProfileStore manages persistent decryption profiles (engine type
// decryptprofile.Store).
type DecryptionProfileStore = decryptprofile.Store

// DecryptionProfileSnapshot is one coherent profiles+names+version capture
// (engine type decryptprofile.Snapshot) — the GET /api/decryption-profiles
// list contract.
type DecryptionProfileSnapshot = decryptprofile.Snapshot

// globalDecryptionProfiles is the process-wide decryption-profile store, read on
// the proxy hot path by the profile-aware resolvers and mutated by the admin API,
// config import, and CP→DP snapshot apply.
var globalDecryptionProfiles = decryptprofile.New()

// recommendedH2ProfileID is the seeded on-ramp profile's DETERMINISTIC id.
// The seed is never persisted (CLU-010: a start-up seed is not authority, so
// a control plane publishes a seed-only profile set as absent and data
// planes keep their own), so it is re-created on every start until an
// operator changes the set; a rule bound to it must resolve the same id on
// every start and on every node.
const recommendedH2ProfileID = "builtin-recommended-h2"

// seedDefaultDecryptionProfiles adds the documented, NON-auto-bound "recommended-h2"
// profile as a safe on-ramp. Called only while no profiles file exists, so
// an operator who deletes it keeps it deleted (the deletion is a change and
// writes the file). It is not bound to any rule — enabling native H2 stays a
// deliberate per-rule choice. The seed does not prove the set and is not
// written (CLU-010).
func seedDefaultDecryptionProfiles() {
	h2 := true
	seeded, err := globalDecryptionProfiles.SeedDefault(DecryptionProfile{ID: recommendedH2ProfileID, Name: "recommended-h2", InspectHTTP2: &h2})
	if err != nil {
		logger.Printf("DecryptionProfiles: seed recommended-h2: %v", err)
		return
	}
	if seeded {
		logger.Printf("DecryptionProfiles: seeded 'recommended-h2' on-ramp profile (not bound to any rule; not authoritative until changed)")
	}
}
