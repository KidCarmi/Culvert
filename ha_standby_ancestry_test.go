package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/KidCarmi/Culvert/internal/ancestry"
)

// leaderBundleAncestry is a leader store armed over its own dir that
// committed two versions, and what its bundle states.
func leaderBundleAncestry(t *testing.T) (ConfigSnapshot, ancestry.Lineage, ancestry.Record) {
	t.Helper()
	ld := armedAncestryStore(t, t.TempDir(), true)
	if err := ld.activateLineage("leader", true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ld.Update(ConfigSnapshot{}); err != nil {
			t.Fatal(err)
		}
	}
	snap, lin, enc := ld.leaderAncestryForBundle()
	l, rec, err := bundleAncestry(&HAStateBundle{Lineage: lin, Ancestry: enc})
	if err != nil {
		t.Fatal(err)
	}
	if l != ld.lineage || snap.Version != rec.Segments[len(rec.Segments)-1].Last {
		t.Fatalf("the bundle pairs v%d with lineage %s / last %d: config and record must be one commit", snap.Version, l, rec.Segments[len(rec.Segments)-1].Last)
	}
	return snap, l, rec
}

// standbyStore is a standby store armed (as startHAStandby arms it) over dir,
// with the durability point fixed.
func standbyStore(t *testing.T, dir string, durable bool) *ConfigStore {
	t.Helper()
	stubStandbyDurable(t, durable)
	s := &ConfigStore{}
	s.armAncestry(ancestryPathFor(dir))
	return s
}

// stubStandbyDurable makes both halves of the durability point report durable.
func stubStandbyDurable(t *testing.T, durable bool) {
	t.Helper()
	prevStores, prevFile := standbyStoresDurable, standbyBundleFileHolds
	t.Cleanup(func() { standbyStoresDurable, standbyBundleFileHolds = prevStores, prevFile })
	standbyStoresDurable = func() bool { return durable }
	standbyBundleFileHolds = func(int64) bool { return durable }
}

func countAncestryWrites(t *testing.T) *int {
	t.Helper()
	n := new(int)
	prev := ancestryWriteFile
	t.Cleanup(func() { ancestryWriteFile = prev })
	ancestryWriteFile = func(p string, d []byte, m os.FileMode) error { *n++; return prev(p, d, m) }
	return n
}

func TestStandbyAncestry_ResyncThenFollowTheLeaderCappedAtTheAppliedVersion(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	dir := t.TempDir()
	s := standbyStore(t, dir, true)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	if got := readAncestry(t, dir); got.State != ancestry.Resyncing {
		t.Fatalf("before the apply the record is %v, want resyncing on disk", got.State)
	}
	s.completeStandbyResync(l, rec, nil, snap.Version)
	got := readAncestry(t, dir)
	seg := got.Segments[len(got.Segments)-1]
	if got.State != ancestry.Normal || seg.Lineage != l || seg.End != ancestry.Capped || seg.Last != snap.Version {
		t.Fatalf("followed record %+v: want the leader's lineage capped at v%d", got, snap.Version)
	}
	if got.Lookup(l, snap.Version) != ancestry.Ancestor || got.Lookup(l, snap.Version+1) != ancestry.BeyondCapped {
		t.Fatal("the followed record does not classify the applied version as ancestry, and beyond it as above a cap")
	}
	if s.following != l {
		t.Fatal("the standby does not remember the lineage it follows")
	}
}

// A standby's own earlier versions are not ancestry of what it now holds, but
// the highest stays known (counter operand; absent lineages below it read
// unknown).
func TestStandbyAncestry_OwnHistoryBecomesTheHorizon(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	dir := t.TempDir()
	own := armedAncestryStore(t, dir, true)
	if err := own.activateLineage("earlier leadership", true); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := own.Update(ConfigSnapshot{}); err != nil {
			t.Fatal(err)
		}
	}
	ownLineage, ownLast := own.lineage, own.ancestry.MaxLast()
	own.endLineage() // demoted
	if err := own.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	stubStandbyDurable(t, true)
	own.completeStandbyResync(l, rec, nil, snap.Version)
	got := readAncestry(t, dir)
	if got.Horizon < ownLast {
		t.Fatalf("horizon %d below this node's own last issued version %d", got.Horizon, ownLast)
	}
	if v := got.Lookup(ownLineage, ownLast); v != ancestry.Unknown {
		t.Fatalf("this node's own earlier lineage reads %v after following another: want unknown", v)
	}
}

func TestStandbyAncestry_SameLineageContinuesWithoutResync(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	s := standbyStore(t, t.TempDir(), true)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	s.completeStandbyResync(l, rec, nil, snap.Version)
	writes := countAncestryWrites(t)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	s.completeStandbyResync(l, rec, nil, snap.Version)
	if *writes != 0 {
		t.Fatalf("an unchanged poll of the followed lineage wrote the record %d times", *writes)
	}
	var other ancestry.Lineage
	other[0] = 0xEE
	if err := s.beginStandbyResync(other); err != nil {
		t.Fatal(err)
	}
	if *writes != 1 || s.ancestry.State != ancestry.Resyncing {
		t.Fatalf("a bundle from another lineage: %d writes, state %v — want one resyncing write", *writes, s.ancestry.State)
	}
}

func TestStandbyAncestry_StaysResyncingUnlessDurableAndStated(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	cases := map[string]struct {
		durable bool
		stated  error
		applied int64
	}{
		"apply not durable":       {false, nil, snap.Version},
		"leader states no record": {true, errNoLeaderAncestry, snap.Version},
		"applied outside segment": {true, nil, snap.Version + 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := standbyStore(t, dir, tc.durable)
			if err := s.beginStandbyResync(l); err != nil {
				t.Fatal(err)
			}
			s.completeStandbyResync(l, rec, tc.stated, tc.applied)
			if got := readAncestry(t, dir); got.State != ancestry.Resyncing || !s.following.IsZero() {
				t.Fatalf("record %v, following %s: want resyncing, following nothing", got.State, s.following)
			}
		})
	}
}

// A role change forgets the followed lineage: the first bundle after it
// resyncs from scratch.
func TestStandbyAncestry_RoleChangeForcesAResync(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	s := standbyStore(t, t.TempDir(), true)
	_ = s.beginStandbyResync(l)
	s.completeStandbyResync(l, rec, nil, snap.Version)
	s.endLineage()
	writes := countAncestryWrites(t)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	if *writes != 1 {
		t.Fatal("the first bundle after a role change did not resync")
	}
}

// A node holding its own lineage (a promotion began while an apply ran) is
// leading: the apply neither resyncs nor replaces its record.
func TestStandbyAncestry_ALeadingNodeFollowsNoOne(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	dir := t.TempDir()
	s := standbyStore(t, dir, true)
	if err := s.activateLineage("promotion", true); err != nil {
		t.Fatal(err)
	}
	mine := s.lineage
	writes := countAncestryWrites(t)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	s.completeStandbyResync(l, rec, nil, snap.Version)
	if *writes != 0 || s.ancestry.Segments[len(s.ancestry.Segments)-1].Lineage != mine {
		t.Fatalf("an apply rewrote a leading node's record (%d writes)", *writes)
	}
}

// A standby promoted mid-resync trusts nothing but its new lineage.
func TestStandbyAncestry_PromotionMidResyncTrustsOnlyItself(t *testing.T) {
	snap, l, rec := leaderBundleAncestry(t)
	s := standbyStore(t, t.TempDir(), true)
	_ = s.beginStandbyResync(l)
	s.completeStandbyResync(l, rec, nil, snap.Version)
	var other ancestry.Lineage
	other[0] = 0xEE
	_ = s.beginStandbyResync(other) // resyncing again
	if err := s.activateLineage("promotion", true); err != nil {
		t.Fatal(err)
	}
	if s.ancestry.State != ancestry.Normal || len(s.ancestry.Segments) != 1 || s.ancestry.Horizon < snap.Version {
		t.Fatalf("record after promotion mid-resync: %+v — want only the new lineage, horizon at least v%d", s.ancestry, snap.Version)
	}
	if s.ancestry.Lookup(l, snap.Version) != ancestry.Unknown {
		t.Fatal("the unfinished resync's leader versions are still trusted")
	}
}

func TestStandbyAncestry_LeaderWithoutALineageStatesNothing(t *testing.T) {
	s := armedAncestryStore(t, t.TempDir(), true) // armed, never activated
	if _, lin, enc := s.leaderAncestryForBundle(); lin != "" || enc != nil {
		t.Fatalf("a store holding no lineage stated %q / %d bytes", lin, len(enc))
	}
	if _, _, err := bundleAncestry(&HAStateBundle{}); !errors.Is(err, errNoLeaderAncestry) {
		t.Fatalf("an empty bundle: %v", err)
	}
	for name, b := range map[string]*HAStateBundle{
		"bad lineage": {Lineage: "XYZ", Ancestry: json.RawMessage(`{}`)},
		"bad record":  {Lineage: "0102030405060708090a0b0c0d0e0f10", Ancestry: json.RawMessage(`{`)},
	} {
		if _, _, err := bundleAncestry(b); err == nil || errors.Is(err, errNoLeaderAncestry) {
			t.Errorf("%s: %v, want a decode error", name, err)
		}
	}
}

// End to end through applyHABundle: a record that cannot be marked resyncing
// means nothing is applied; otherwise the standby follows the leader.
func TestStandbyAncestry_ApplyHABundle(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	snap, l, rec := leaderBundleAncestry(t)
	enc, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore })
	realFileHolds := standbyBundleFileHolds
	globalConfigStore = standbyStore(t, dir, true)
	standbyBundleFileHolds = realFileHolds // the bundle file's real status decides
	bundle := func() *HAStateBundle {
		return &HAStateBundle{
			Version: snap.Version, ClusterState: json.RawMessage(`{}`),
			Config:  ConfigSnapshot{Version: snap.Version, DefaultAction: "allow", RateLimitRPM: 4321},
			Lineage: l.String(), Ancestry: enc,
		}
	}

	heal := failAncestryWrites(t)
	if applyHABundle(bundle(), "dur-token") {
		t.Fatal("a bundle was applied although the record could not be marked resyncing")
	}
	if globalConfigStore.Get().RateLimitRPM == 4321 {
		t.Fatal("the refused bundle's config reached memory")
	}
	if _, err := os.Stat(filepath.Join(dir, haAncestryFile)); !os.IsNotExist(err) {
		t.Fatalf("the refused bundle left a record: %v", err)
	}
	heal()

	if !applyHABundle(bundle(), "dur-token") {
		t.Fatal("bundle refused")
	}
	got := readAncestry(t, dir)
	if got.State != ancestry.Normal || got.Lookup(l, snap.Version) != ancestry.Ancestor {
		t.Fatalf("after a durable apply the record is %v and v%d reads %v: want the leader followed", got.State, snap.Version, got.Lookup(l, snap.Version))
	}
}

// A leader that states no record (an older build): the bundle still makes
// the standby's record trust nothing, even before it has followed anyone —
// otherwise the record would keep claiming this node's own history over the
// leader's content.
func TestStandbyAncestry_ABundleWithoutALineageStillResyncs(t *testing.T) {
	dir := t.TempDir()
	own := armedAncestryStore(t, dir, true)
	if err := own.activateLineage("earlier leadership", true); err != nil {
		t.Fatal(err)
	}
	if err := own.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	ownLineage, ownLast := own.lineage, own.ancestry.MaxLast()
	own.endLineage()
	if err := own.beginStandbyResync(ancestry.Lineage{}); err != nil {
		t.Fatal(err)
	}
	own.completeStandbyResync(ancestry.Lineage{}, ancestry.Record{}, errNoLeaderAncestry, 7)
	got := readAncestry(t, dir)
	if got.State != ancestry.Resyncing || got.Lookup(ownLineage, ownLast) != ancestry.Unknown {
		t.Fatalf("after a bundle stating no record: state %v, own v%d reads %v — want resyncing, unknown", got.State, ownLast, got.Lookup(ownLineage, ownLast))
	}
}

// The bundle file is what a restart replays. A standby whose stores are
// durable but whose bundle file write failed must not follow: a restart would
// roll its configuration back below the cap.
func TestStandbyAncestry_ABundleFileThatDidNotPersistKeepsTheRecordResyncing(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	snap, l, rec := leaderBundleAncestry(t)
	enc, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore })
	realFileHolds := standbyBundleFileHolds
	globalConfigStore = standbyStore(t, dir, true)
	standbyBundleFileHolds = realFileHolds
	haStandbyBundleWrite = func(string, []byte, os.FileMode) error { return errors.New("disk refused") }

	if !applyHABundle(&HAStateBundle{
		Version: snap.Version, ClusterState: json.RawMessage(`{}`),
		Config:  ConfigSnapshot{Version: snap.Version, DefaultAction: "allow"},
		Lineage: l.String(), Ancestry: enc,
	}, "dur-token") {
		t.Fatal("bundle refused: a failed bundle file write must not fail the sync")
	}
	if got := readAncestry(t, dir); got.State != ancestry.Resyncing {
		t.Fatalf("record %v after an apply whose bundle file did not persist: want resyncing", got.State)
	}
	if !globalConfigStore.following.IsZero() {
		t.Fatal("the standby claims to follow a lineage whose bundle a restart would not replay")
	}
}

func TestStandbyAncestry_BundleFileHoldsOnlyTheDurableAppliedVersion(t *testing.T) {
	withHAStandbyDataDir(t)
	set := func(st haStandbyBundleStatus) {
		haStandbyBundle.mu.Lock()
		haStandbyBundle.status = st
		haStandbyBundle.mu.Unlock()
	}
	for _, c := range []struct {
		st   haStandbyBundleStatus
		want bool
	}{
		{haStandbyBundleStatus{Written: true, Durable: true, Version: 7}, true},
		{haStandbyBundleStatus{Written: true, Durable: true, Version: 6}, false},
		{haStandbyBundleStatus{Written: true, Durable: false, Version: 7}, false}, // replaced, not synced
		{haStandbyBundleStatus{}, false},
	} {
		set(c.st)
		if got := standbyBundleFileHolds(7); got != c.want {
			t.Errorf("status %+v: holds v7 = %v, want %v", c.st, got, c.want)
		}
	}
}

// followedStandby is a standby that followed the leader at the bundle's
// version, then "restarted": a fresh store armed over the same dir.
func followedStandby(t *testing.T) (dir string, capped int64, restarted *ConfigStore) {
	t.Helper()
	snap, l, rec := leaderBundleAncestry(t)
	dir = t.TempDir()
	s := standbyStore(t, dir, true)
	if err := s.beginStandbyResync(l); err != nil {
		t.Fatal(err)
	}
	s.completeStandbyResync(l, rec, nil, snap.Version)
	restarted = &ConfigStore{}
	restarted.armAncestry(ancestryPathFor(dir))
	if restarted.ancestry.State != ancestry.Normal {
		t.Fatal("fixture: the followed record did not load")
	}
	return dir, snap.Version, restarted
}

func TestStandbyAncestry_BootKeepsAFollowedRecordOnlyWhenTheReplayRestoredIt(t *testing.T) {
	for _, c := range []struct {
		name   string
		replay string
		delta  int64
		keep   bool
	}{
		{"replayed at the cap", "replayed", 0, true},
		{"replayed above the cap", "replayed", 1, true},
		{"replayed below the cap", "replayed", -1, false},
		{"skipped", "skipped", 0, false},
		{"failed", "failed", 0, false},
		{"no file", "none", 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, capped, s := followedStandby(t)
			s.settleStandbyBootAncestry(haStandbyBundleStatus{Replay: c.replay, ReplayVersion: capped + c.delta})
			want := ancestry.Resyncing
			if c.keep {
				want = ancestry.Normal
			}
			if got := readAncestry(t, dir).State; got != want || s.ancestry.State != want {
				t.Fatalf("on disk %v, in memory %v: want %v", got, s.ancestry.State, want)
			}
		})
	}
}

// A record of this node's own leadership describes its own stores: a boot
// that replays no bundle keeps it.
func TestStandbyAncestry_BootKeepsThisNodesOwnRecord(t *testing.T) {
	dir := t.TempDir()
	own := armedAncestryStore(t, dir, true)
	if err := own.activateLineage("earlier leadership", true); err != nil {
		t.Fatal(err)
	}
	if err := own.Update(ConfigSnapshot{}); err != nil {
		t.Fatal(err)
	}
	s := &ConfigStore{}
	s.armAncestry(ancestryPathFor(dir))
	s.settleStandbyBootAncestry(haStandbyBundleStatus{Replay: "skipped"})
	if got := readAncestry(t, dir).State; got != ancestry.Normal {
		t.Fatalf("this node's own record became %v at a standby boot", got)
	}
}

// A restart mid-resync keeps the versions the record knew as its horizon.
func TestStandbyAncestry_MidResyncLoadKeepsTheHorizon(t *testing.T) {
	dir, capped, s := followedStandby(t)
	if err := s.beginStandbyResync(ancestry.Lineage{}); err != nil {
		t.Fatal(err)
	}
	restarted := &ConfigStore{}
	restarted.armAncestry(ancestryPathFor(dir))
	if restarted.ancestry.State != ancestry.Normal || len(restarted.ancestry.Segments) != 0 {
		t.Fatalf("a mid-resync record loaded as %+v: want an empty record that trusts nothing", restarted.ancestry)
	}
	if restarted.ancestry.Horizon < capped {
		t.Fatalf("horizon %d after a mid-resync load: the versions it knew (up to %d) were lost", restarted.ancestry.Horizon, capped)
	}
}

// A bundle whose version disagrees with its config's states no record.
func TestStandbyAncestry_ABundleWhoseVersionsDisagreeStatesNothing(t *testing.T) {
	_, l, rec := leaderBundleAncestry(t)
	enc, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	b := &HAStateBundle{Version: 5, Config: ConfigSnapshot{Version: 6}, Lineage: l.String(), Ancestry: enc}
	if _, _, err := bundleAncestry(b); err == nil {
		t.Fatal("a bundle whose version disagrees with its config was accepted")
	}
	b.Config.Version = 5
	if _, _, err := bundleAncestry(b); err != nil {
		t.Fatal(fmt.Errorf("agreeing versions: %w", err))
	}
}

// A promotion opens its lineage before the lease; the activation it then runs
// continues it instead of closing it empty. An activation with none open
// opens one.
func TestStandbyAncestry_ActivationContinuesThePromotionsLineage(t *testing.T) {
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore })
	dir := t.TempDir()
	globalConfigStore = armedAncestryStore(t, dir, true)
	if err := openActivationLineage(); err != nil {
		t.Fatal(err)
	}
	first := globalConfigStore.lineage
	if first.IsZero() {
		t.Fatal("an activation with no lineage open opened none")
	}
	if err := openActivationLineage(); err != nil {
		t.Fatal(err)
	}
	if globalConfigStore.lineage != first || len(readAncestry(t, dir).Segments) != 1 {
		t.Fatalf("the activation replaced the open lineage %s with %s", first, globalConfigStore.lineage)
	}
}

// A promotion that starts while a bundle apply is under way (the apply has
// passed its once-guard check) opens its lineage only after the apply: the
// apply's resyncing mark is not skipped, and the new lineage then trusts only
// itself, never the history the apply discarded.
func TestStandbyAncestry_PromotionWaitsForAnApplyInProgress(t *testing.T) {
	old := promotionFixture(t)
	globalConfigStore.endLineage() // a demoted ex-leader
	_, leader, _ := leaderBundleAncestry(t)
	h := standbyWith(func() error { return nil })

	haBundleApplyMu.Lock() // an apply in progress, past its guard
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = h.promote("test")
	}()
	for !h.promoted.Load() {
		runtime.Gosched()
	}
	time.Sleep(20 * time.Millisecond) // give the promotion every chance to open its lineage early
	if err := globalConfigStore.beginStandbyResync(leader); err != nil {
		haBundleApplyMu.Unlock()
		t.Fatal(err)
	}
	marked := readAncestry(t, dataDir).State
	haBundleApplyMu.Unlock()
	<-done

	if marked != ancestry.Resyncing {
		t.Fatalf("the apply's record was %v: a promotion opened its lineage mid-apply and the resyncing mark was skipped", marked)
	}
	if !h.IsLeader() {
		t.Fatal("not promoted")
	}
	rec := readAncestry(t, dataDir)
	if rec.Lookup(old, 1) == ancestry.Ancestor || len(rec.Segments) != 1 || rec.Segments[0].Lineage != globalConfigStore.lineage {
		t.Fatalf("record after a promotion over an interrupted apply: %+v (old lineage %s): want only the new lineage", rec, old)
	}
}

// A failed promotion clears its once-guard before its deferred cleanup ends
// its lineage. A sync apply in that window ends the stale lineage itself, so
// the record is marked resyncing and then follows the leader rather than
// keeping the discarded local history.
func TestStandbyAncestry_ApplyEndsAFailedPromotionsLineage(t *testing.T) {
	durIsolateCommon(t)
	withHAStandbyDataDir(t)
	snap, l, rec := leaderBundleAncestry(t)
	enc, err := ancestry.Encode(rec)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	origStore := globalConfigStore
	t.Cleanup(func() { globalConfigStore = origStore })
	globalConfigStore = standbyStore(t, dir, true)
	stale, err := globalConfigStore.openLineage("promotion", true) // its cleanup has not run
	if err != nil {
		t.Fatal(err)
	}
	h := standbyWith(func() error { return nil }) // promoted is false: the guard was cleared

	ok, skipped := h.applyBundleUnlessPromoting(&HAStateBundle{
		Version: snap.Version, ClusterState: json.RawMessage(`{}`),
		Config:  ConfigSnapshot{Version: snap.Version, DefaultAction: "allow"},
		Lineage: l.String(), Ancestry: enc,
	}, "dur-token")
	if !ok || skipped {
		t.Fatalf("apply ok=%v skipped=%v", ok, skipped)
	}
	got := readAncestry(t, dir)
	if got.State != ancestry.Normal || got.Lookup(l, snap.Version) != ancestry.Ancestor {
		t.Fatalf("record %+v: want the leader followed", got)
	}
	for _, s := range got.Segments {
		if s.Lineage == stale {
			t.Fatalf("the failed promotion's lineage %s is still trusted: %+v", stale, got)
		}
	}
	if !globalConfigStore.lineage.IsZero() {
		t.Fatal("the stale lineage is still held")
	}

	// The next poll of the same bundle continues the followed lineage: it
	// writes nothing.
	writes := countAncestryWrites(t)
	if ok, _ := h.applyBundleUnlessPromoting(&HAStateBundle{
		Version: snap.Version, ClusterState: json.RawMessage(`{}`),
		Config:  ConfigSnapshot{Version: snap.Version, DefaultAction: "allow"},
		Lineage: l.String(), Ancestry: enc,
	}, "dur-token"); !ok {
		t.Fatal("repeat apply refused")
	}
	if *writes != 0 {
		t.Fatalf("an unchanged poll wrote the record %d times", *writes)
	}
}

// A boot resyncing mark that could not be written is retried before the next
// bundle mutates a store: memory saying resyncing is not the file saying so.
func TestStandbyAncestry_AFailedBootMarkIsRetriedBeforeTheNextApply(t *testing.T) {
	dir, _, s := followedStandby(t)
	heal := failAncestryWrites(t)
	s.settleStandbyBootAncestry(haStandbyBundleStatus{Replay: "none"})
	if s.ancestry.State != ancestry.Resyncing {
		t.Fatal("memory does not trust nothing after a failed boot mark")
	}
	if got := readAncestry(t, dir).State; got != ancestry.Normal {
		t.Fatalf("fixture: the failed write changed the file to %v", got)
	}
	if err := s.beginStandbyResync(ancestry.Lineage{1}); err == nil {
		t.Fatal("a bundle was allowed to apply while the mark still could not be written")
	}
	heal()
	if err := s.beginStandbyResync(ancestry.Lineage{1}); err != nil {
		t.Fatal(err)
	}
	if got := readAncestry(t, dir).State; got != ancestry.Resyncing {
		t.Fatalf("the file says %v before the apply: the retried mark was skipped", got)
	}
	writes := countAncestryWrites(t)
	if err := s.beginStandbyResync(ancestry.Lineage{1}); err != nil {
		t.Fatal(err)
	}
	if *writes != 0 {
		t.Fatalf("a durable resyncing record was rewritten %d times", *writes)
	}
}
