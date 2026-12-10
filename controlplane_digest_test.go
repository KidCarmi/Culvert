package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/KidCarmi/Culvert/internal/pac"
	"github.com/KidCarmi/Culvert/internal/provenance"
)

// digestOf is the digest of snap's marshalled bytes. Tests only: production
// never digests a re-encode, but a test may check that the committed digest
// matches the bytes of the snapshot as installed.
func digestOf(t *testing.T, snap ConfigSnapshot) [provenance.DigestSize]byte {
	t.Helper()
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

// Every commit's digest is over the snapshot exactly as it was installed —
// stamped with its version and commit time — not over the candidate before
// the stamp.
func TestCommitDigest_IsOverTheCommittedBytes(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	check := func(step string) {
		t.Helper()
		snap, d := s.committedDigest()
		if snap.Version <= 0 || snap.UpdatedAt == "" {
			t.Fatalf("%s: committed snapshot not stamped (version %d, time %q)", step, snap.Version, snap.UpdatedAt)
		}
		if d != digestOf(t, snap) {
			t.Fatalf("%s: digest %x is not over the committed bytes of v%d", step, d, snap.Version)
		}
	}
	check("full publish")
	before, _ := s.committedDigest()

	epoch = 4
	if err := s.RestampFenceEpoch(); err != nil {
		t.Fatal(err)
	}
	check("epoch restamp")
	if after, _ := s.committedDigest(); after.Version <= before.Version {
		t.Fatal("the restamp did not commit a new version")
	}

	if _, err := s.UpdateCPAddressesFrom(func() []string { return []string{"cp-a:9443"} }); err != nil {
		t.Fatal(err)
	}
	check("address publish")
}

// A commit that lost the race to a concurrent commit rebuilds and re-stamps:
// its digest is over the version it finally took.
func TestCommitDigest_ARetriedCommitDigestsTheVersionItTook(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	raced := false
	_, err := s.commitPublish(publishPlan{
		kind: publishFull,
		build: func(cur committedView) (ConfigSnapshot, publishAct) {
			snap := cur.snap
			snap.RateLimitRPM = 777
			return snap, publishCommit
		},
		beforeCommit: func() {
			if !raced {
				raced = true
				if err := s.Update(cpCommitSnapshot(51)); err != nil {
					t.Error(err)
				}
			}
		},
		exhausted: errCPAddrOwnerChanged,
	})
	if err != nil || !raced {
		t.Fatalf("commit err=%v raced=%v", err, raced)
	}
	snap, d := s.committedDigest()
	if snap.RateLimitRPM != 777 || d != digestOf(t, snap) {
		t.Fatalf("after a retry v%d (rpm %d) carries digest %x, not its own bytes'", snap.Version, snap.RateLimitRPM, d)
	}
}

// A replicated leader snapshot is not this node's commit: no digest.
func TestCommitDigest_ASeededSnapshotHasNone(t *testing.T) {
	var epoch int64 = 3
	s := cpCommitFixture(t, &epoch)
	s.seedReplicatedSnapshot(ConfigSnapshot{Version: 9_000_000_000, DefaultAction: "deny"})
	if _, d := s.committedDigest(); d != ([provenance.DigestSize]byte{}) {
		t.Fatalf("a seeded snapshot carries digest %x", d)
	}
}

// goldenSnapshot is a fixed snapshot. Besides top-level scalars, lists and a
// map, every nested collection holds one zero-valued element: a zero element
// marshals each field of its type that is not omitempty, so a field added to
// a nested type (a policy rule, an IdP or PAC profile, a decryption profile,
// ...) without omitempty changes these bytes and this test sees it. Its bytes
// and digest are pinned in testdata.
func goldenSnapshot() ConfigSnapshot {
	off := false
	return ConfigSnapshot{
		Version:               4_200_000_123,
		Epoch:                 7,
		BlockedHosts:          []string{"blocked.example", "ads.example"},
		IPFilterMode:          "allowlist",
		IPList:                []string{"10.0.0.0/8"},
		RateLimitRPM:          600,
		RateLimitExempt:       []string{},
		AuthEnabled:           true,
		UpdatedAt:             "2026-12-05T10:00:00Z",
		DefaultAction:         "deny",
		PolicyRules:           ruleList{{}},
		PolicyVersion:         12,
		URLCategories:         []CategoryEntry{{}},
		FileProfiles:          []FileExtProfile{{}},
		RewriteRules:          []RewriteRule{{}},
		MaxConnsPerIP:         64,
		CPAddresses:           []string{"cp-a:9443"},
		PACExclusions:         []string{},
		PACProfiles:           []pac.Profile{{}},
		PACPools:              []pac.Pool{{}},
		ThreatFeedURLs:        map[string]int64{"b.example": 2, "a.example": 1},
		ThreatDomainAllowlist: []string{},
		IdPProfiles:           []*IdPProfile{{}},
		BandwidthPolicies:     []BandwidthPolicy{{}},
		NodeGroups:            []NodeGroup{{}},
		CategoryGroups:        []CategoryGroup{{}},
		DecryptionProfiles:    []DecryptionProfile{{}},
		SaaSFeedManaged:       &off,
		CategoryOverrides:     &CategoryOverrides{},
	}
}

// The committed bytes of a fixed snapshot, and so its digest, are the same on
// every build (ADR-0064 part D, test plan 9): a digest stored or echoed by one
// build must match the bytes another build stored. A change here means the
// wire form of ConfigSnapshot changed for a snapshot that does not use the
// new field: make the field omitempty, or treat it as a compatibility change.
// Regenerate (only for a deliberate change) with CULVERT_DIGEST_GOLDEN_WRITE=1.
func TestDigest_GoldenAcrossBuilds(t *testing.T) {
	b, err := json.Marshal(goldenSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", "config_snapshot_golden.json")
	if os.Getenv("CULVERT_DIGEST_GOLDEN_WRITE") == "1" {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("committed bytes of the golden snapshot changed:\n got %s\nwant %s", b, want)
	}
	const wantDigest = "0ca936817438298471f4722927962bfda6c3d3d3f78c303a493f7320a27117ab"
	if got := provenance.Digest(b); hex.EncodeToString(got[:]) != wantDigest {
		t.Fatalf("golden digest %x, want %s", got, wantDigest)
	}
}

// The first-publish preflight measures what the commit will measure (a
// stamped snapshot), never less: a snapshot that fits only unstamped must be
// refused before the listener exists, not by the activation's first commit.
func TestPreflightFirstPublish_MeasuresTheStampedSnapshot(t *testing.T) {
	var epoch int64 = 3
	prevEpoch := publishFenceEpoch
	publishFenceEpoch = func() int64 { return epoch }
	t.Cleanup(func() { publishFenceEpoch = prevEpoch })
	prevBudget := snapshotWireBudget
	t.Cleanup(func() { snapshotWireBudget = prevBudget })

	snap := cpCommitSnapshot(50)
	snap.Epoch = epoch
	unstamped, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	snapshotWireBudget = len(unstamped) + 10 // fits unstamped, not with a version and a time
	if err := preflightFirstPublish(snap); err == nil {
		t.Fatal("the preflight passed a snapshot whose stamped commit exceeds the budget")
	}
	s := &ConfigStore{}
	if err := s.Update(snap); err == nil {
		t.Fatal("fixture: the commit accepted the snapshot the preflight should refuse")
	}

	// The version is the widest a commit can take: an activation's counter is
	// clock-seeded (ten digits and more), so a snapshot that fits only with a
	// short version is refused too.
	short := snap
	short.Version, short.UpdatedAt = 1, "2026-12-05T10:00:00Z"
	shortBytes, err := json.Marshal(short)
	if err != nil {
		t.Fatal(err)
	}
	snapshotWireBudget = len(shortBytes) + 5
	if err := preflightFirstPublish(snap); err == nil {
		t.Fatal("the preflight measured a short version: a clock-seeded first commit would exceed the budget")
	}
}
