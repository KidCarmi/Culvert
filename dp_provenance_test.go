package main

// ADR-0064 part D4b: the data plane's provenance tuple (stored, echoed,
// cleared) and the delta base bound on the lineage a request states.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/KidCarmi/Culvert/internal/blocklist"
)

// tupleSnapshot is a served snapshot at version carrying a tuple (tag "" for
// an untagged one).
func tupleSnapshot(version int64, lineage, digest, tag string) ConfigSnapshot {
	// A current control plane always sends the blocklist mode; a last-good
	// without it is re-fetched rather than seeded (seedAppliedFacts).
	return ConfigSnapshot{Version: version, Lineage: lineage, Digest: digest, ProvenanceTag: tag, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}}
}

// dpProvenanceFixture isolates the data-plane globals the apply paths touch.
func dpProvenanceFixture(t *testing.T) {
	t.Helper()
	restoreBlAndIPF(t)
	t.Cleanup(resetDPLastSeenEpochForTest())
	oldDataDir := dataDir
	dataDir = t.TempDir()
	t.Cleanup(func() { dataDir = oldDataDir })
}

// requestTuple decodes the known_* fields a request body states.
func requestTuple(t *testing.T, body json.RawMessage) knownProvenance {
	t.Helper()
	var k knownProvenance
	if err := json.Unmarshal(body, &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func wantTuple(t *testing.T, where string, got knownProvenance, lineage, digest, tag string) {
	t.Helper()
	if got.KnownLineage != lineage || got.KnownDigest != digest || got.KnownTag != tag {
		t.Fatalf("%s: stated (%q,%q,%q), want (%q,%q,%q)", where,
			got.KnownLineage, got.KnownDigest, got.KnownTag, lineage, digest, tag)
	}
}

// A full apply stores the tuple; the next GetConfig, GetConfigDelta and the
// heartbeat state it; an untagged full apply clears it.
func TestDPProvenance_AFullApplyIsStatedAndAnUntaggedOneClears(t *testing.T) {
	dpProvenanceFixture(t)
	c := &DataPlaneClient{}
	serve := tupleSnapshot(7, "11aa", "22bb", "33cc")
	var sent []json.RawMessage
	c.callForTest = func(_ context.Context, method string, body json.RawMessage) (json.RawMessage, error) {
		sent = append(sent, body)
		switch method {
		case methodGetConfig:
			b, _ := json.Marshal(serve)
			return b, nil
		case methodGetConfigDelta:
			b, _ := json.Marshal(getConfigDeltaReply{Mode: "unchanged", TargetVersion: serve.Version})
			return b, nil
		}
		return nil, fmt.Errorf("unexpected %s", method)
	}
	c.fetchAndApply(context.Background())
	if c.lastVersion.Load() != 7 {
		t.Fatalf("lastVersion=%d, want 7", c.lastVersion.Load())
	}
	wantTuple(t, "heartbeat", c.buildMetricsReport().knownProvenance, "11aa", "22bb", "33cc")

	sent = nil
	c.fetchAndApply(context.Background()) // polls the delta path, holding v7
	if len(sent) == 0 {
		t.Fatal("no request was sent")
	}
	wantTuple(t, "GetConfigDelta", requestTuple(t, sent[0]), "11aa", "22bb", "33cc")
	if got := requestTuple(t, mustJSON(t, getConfigRequest{KnownVersion: 7, knownProvenance: c.knownProvenanceFor(7)})); got.KnownTag != "33cc" {
		t.Fatalf("GetConfig body: %+v", got)
	}

	// An untagged snapshot clears the tuple: nothing is stated for it.
	serve = tupleSnapshot(8, "44dd", "", "")
	c.callForTest = func(_ context.Context, method string, body json.RawMessage) (json.RawMessage, error) {
		sent = append(sent, body)
		if method == methodGetConfigDelta {
			b, _ := json.Marshal(getConfigDeltaReply{Mode: "resync", TargetVersion: 8})
			return b, nil
		}
		b, _ := json.Marshal(serve)
		return b, nil
	}
	sent = nil
	c.fetchAndApply(context.Background())
	if c.lastVersion.Load() != 8 {
		t.Fatalf("lastVersion=%d, want 8", c.lastVersion.Load())
	}
	wantTuple(t, "after an untagged apply", c.buildMetricsReport().knownProvenance, "", "", "")
	sent = nil
	c.fetchAndApply(context.Background()) // the next poll, holding the untagged v8
	if len(sent) == 0 {
		t.Fatal("no request was sent")
	}
	for i, b := range sent {
		wantTuple(t, fmt.Sprintf("request %d after the untagged apply", i), requestTuple(t, b), "", "", "")
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GetConfig states the tuple of the version it reports.
func TestDPProvenance_GetConfigStatesTheTuple(t *testing.T) {
	dpProvenanceFixture(t)
	c := &DataPlaneClient{}
	c.seedAppliedFacts(&ConfigSnapshot{Version: 3, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}, Lineage: "aa", Digest: "bb", ProvenanceTag: "cc"})
	c.deltaUnsupported = true // force the full path
	var body json.RawMessage
	c.callForTest = func(_ context.Context, method string, b json.RawMessage) (json.RawMessage, error) {
		if method == methodGetConfig {
			body = b
			return json.Marshal(configUnchangedReply{ConfigUnchanged: true, Version: 3})
		}
		return nil, fmt.Errorf("unexpected %s", method)
	}
	c.fetchAndApply(context.Background())
	if body == nil {
		t.Fatal("GetConfig was not called")
	}
	wantTuple(t, "GetConfig", requestTuple(t, body), "aa", "bb", "cc")
}

// A delta apply stores the reply's target tuple; an untagged delta clears it.
func TestDPProvenance_ADeltaApplyStoresTheTargetTuple(t *testing.T) {
	dpProvenanceFixture(t)
	v1 := []string{"a.example"}
	v2 := []string{"a.example", "b.example"}
	v3 := []string{"a.example", "b.example", "c.example"}
	bl.ReplaceFeedEntries(v1)
	c := &DataPlaneClient{}
	c.seedAppliedFacts(&ConfigSnapshot{Version: 5, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}, Lineage: "l5", Digest: "d5", ProvenanceTag: "t5"})
	reply := getConfigDeltaReply{Mode: "delta", BaseVersion: 5, TargetVersion: 6,
		Deltas: []blocklistDelta{{Added: []string{"b.example"}}}, TargetFP: blocklist.FeedSetFingerprint(v2),
		TargetLineage: "l6", TargetDigest: "d6", TargetTag: "t6",
		Remainder: mustRemainder(t, tupleSnapshot(0, "l6", "d6", "t6"))}
	c.callForTest = func(_ context.Context, method string, body json.RawMessage) (json.RawMessage, error) {
		if method != methodGetConfigDelta {
			return nil, fmt.Errorf("unexpected %s", method)
		}
		b, _ := json.Marshal(reply)
		return b, nil
	}
	c.fetchAndApply(context.Background())
	if c.lastVersion.Load() != 6 {
		t.Fatalf("lastVersion=%d, want 6", c.lastVersion.Load())
	}
	wantTuple(t, "after a tagged delta", c.knownProvenanceFor(6), "l6", "d6", "t6")

	reply = getConfigDeltaReply{Mode: "delta", BaseVersion: 6, TargetVersion: 7,
		Deltas: []blocklistDelta{{Added: []string{"c.example"}}}, TargetFP: blocklist.FeedSetFingerprint(v3),
		TargetLineage: "l7", Remainder: mustRemainder(t, ConfigSnapshot{})}
	c.fetchAndApply(context.Background())
	if c.lastVersion.Load() != 7 {
		t.Fatalf("lastVersion=%d, want 7", c.lastVersion.Load())
	}
	wantTuple(t, "after an untagged delta", c.knownProvenanceFor(7), "", "", "")
}

// A tuple is stated only for its own version: a heartbeat built while an apply
// moved one fact and not the other states none, never a torn pair.
func TestDPProvenance_ATornPairIsNeverStated(t *testing.T) {
	c := &DataPlaneClient{}
	c.seedAppliedFacts(&ConfigSnapshot{Version: 4, BlocklistMode: "block", BlocklistAlwaysAllowed: []string{}, DPIBypassHosts: []string{}, Lineage: "a", Digest: "b", ProvenanceTag: "c"})
	c.noteAppliedProvenance(dpProvenanceOf(5, "x", "y", "z")) // the next apply, lastVersion not yet advanced
	wantTuple(t, "torn", c.buildMetricsReport().knownProvenance, "", "", "")
	if c.buildMetricsReport().ConfigVersion != 4 {
		t.Fatal("the heartbeat's version moved")
	}
	wantTuple(t, "no version", (&DataPlaneClient{}).knownProvenanceFor(0), "", "", "")
	// known_version 0 means "holds nothing": a tuple seeded at version 0 (a
	// malformed last-good) is never stated beside it.
	zero := &DataPlaneClient{}
	zero.seedAppliedFacts(&ConfigSnapshot{Version: 0, Lineage: "a", Digest: "b", ProvenanceTag: "c"})
	wantTuple(t, "version 0", zero.buildMetricsReport().knownProvenance, "", "", "")
}

// The last-good snapshot is persisted as served, tuple included, and seeds
// the tuple at start: a restarted node states what it enforces.
func TestDPProvenance_TheLastGoodSnapshotCarriesAndSeedsTheTuple(t *testing.T) {
	dpProvenanceFixture(t)
	c := &DataPlaneClient{}
	c.callForTest = func(_ context.Context, method string, _ json.RawMessage) (json.RawMessage, error) {
		b, _ := json.Marshal(tupleSnapshot(9, "l9", "d9", "t9"))
		return b, nil
	}
	c.fetchAndApply(context.Background())
	raw, err := os.ReadFile(dpLastGoodConfigSnapshotPath())
	if err != nil {
		t.Fatal(err)
	}
	var disk ConfigSnapshot
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Lineage != "l9" || disk.Digest != "d9" || disk.ProvenanceTag != "t9" {
		t.Fatalf("last-good carries (%q,%q,%q)", disk.Lineage, disk.Digest, disk.ProvenanceTag)
	}
	restarted := &DataPlaneClient{}
	restarted.seedAppliedFacts(&disk)
	if restarted.lastVersion.Load() != 9 {
		t.Fatalf("seeded version %d", restarted.lastVersion.Load())
	}
	wantTuple(t, "restarted", restarted.buildMetricsReport().knownProvenance, "l9", "d9", "t9")
	(&DataPlaneClient{}).seedAppliedFacts(nil) // no last-good: nothing to seed, no panic
}

// The control plane records each ring entry's base lineage (when the counter
// is the committed snapshot's version) and offers a chain to a request that
// states a lineage only from that base; one that states none binds on the
// version alone.
func TestDeltaBase_BindsOnTheStatedLineage(t *testing.T) {
	ip := "203.0.113.70"
	clearUnenrolledPull(ip)
	t.Cleanup(func() { clearUnenrolledPull(ip) })
	svc := setupDeltaStore(t)
	l := withLineage(globalConfigStore, 0x42)
	for _, hosts := range [][]string{{"a.example"}, {"a.example", "b.example"}, {"a.example", "b.example", "c.example"}} {
		if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: hosts}); err != nil {
			t.Fatal(err)
		}
	}
	committed, _ := globalConfigStore.committedDigest()
	base := committed.Version - 1
	chain, _, ok := globalConfigStore.deltaRing.chain(base)
	if !ok || len(chain) == 0 || chain[0].BaseLineage != l.String() {
		t.Fatalf("ring entry base lineage %q (ok=%v), want %s", firstBaseLineage(chain), ok, l)
	}

	ask := func(lineage string) string {
		t.Helper()
		req := mustJSON(t, getConfigDeltaRequest{KnownVersion: base, knownProvenance: knownProvenance{KnownLineage: lineage}})
		raw, err := svc.GetConfigDelta(deltaCtx(ip), req)
		if err != nil {
			t.Fatal(err)
		}
		var r getConfigDeltaReply
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		return r.Mode
	}
	if m := ask(l.String()); m != "delta" {
		t.Fatalf("the matching lineage got %q, want delta", m)
	}
	if m := ask("0000000000000000000000000000ffff"); m != "resync" {
		t.Fatalf("another lineage at the same version got %q, want resync", m)
	}
	if m := ask(""); m != "delta" {
		t.Fatalf("a request stating no lineage got %q, want delta (version-only)", m)
	}
}

func firstBaseLineage(chain []blocklistDelta) string {
	if len(chain) == 0 {
		return ""
	}
	return chain[0].BaseLineage
}

// The first commit after the counter ran ahead of the committed snapshot
// (a boot seed) records no base lineage: a request stating one gets a resync
// from it, never a chain bound to a version no snapshot had.
func TestDeltaBase_NoLineageWhenTheCounterIsAhead(t *testing.T) {
	setupDeltaStore(t)
	l := withLineage(globalConfigStore, 0x43)
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"a.example"}}); err != nil {
		t.Fatal(err)
	}
	globalConfigStore.mu.Lock()
	globalConfigStore.version += 10 // the counter runs ahead of the committed snapshot
	ahead := globalConfigStore.version
	globalConfigStore.mu.Unlock()
	if err := globalConfigStore.Update(ConfigSnapshot{BlockedHosts: []string{"a.example", "b.example"}}); err != nil {
		t.Fatal(err)
	}
	chain, _, ok := globalConfigStore.deltaRing.chain(ahead)
	if !ok || len(chain) == 0 {
		t.Fatalf("no chain from the counter base %d", ahead)
	}
	if chain[0].BaseLineage != "" {
		t.Fatalf("an entry based on the counter carries lineage %q", chain[0].BaseLineage)
	}
	if deltaBaseMatches(chain, l.String()) {
		t.Fatal("a stated lineage matched a base no snapshot had")
	}
	if !deltaBaseMatches(chain, "") {
		t.Fatal("a request stating no lineage must still bind on the version")
	}
}

// deltaChainFor refuses a chain whose newest entry is not the store version
// the reply would name (a ring lagging a commit), whatever the lineage.
func TestDeltaBase_ALaggingRingIsAResync(t *testing.T) {
	setupDeltaStore(t, []string{"a.example"}, []string{"a.example", "b.example"})
	cur, _, _ := globalConfigStore.committedVersionEpochLineage()
	dreq := getConfigDeltaRequest{KnownVersion: cur - 1}
	if _, ok := deltaChainFor(dreq, cur); !ok {
		t.Fatal("a current ring was refused")
	}
	if _, ok := deltaChainFor(dreq, cur+1); ok {
		t.Fatal("a ring lagging the store version was offered")
	}
}
