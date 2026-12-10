package main

// publish_reject_remedy_test.go — a commit refused for a dangling reference
// pages with advice about the reference, not the size gates' "reduce the
// oversized collection". The object-reference graph judges categories
// against this node's CURRENT authorities, so after a feed generation drops a
// category a committed rule names (POL-902 drift) every full publish, address
// publish and fenced HA epoch commit is refused, and each of those pages told
// the operator to shrink a collection that was not too large.

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func captureAlertDetails(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var details []string
	prev := fireAlert
	fireAlert = func(event string, p AlertPayload) {
		if event != "config_snapshot_rejected" {
			return
		}
		mu.Lock()
		details = append(details, p.Detail)
		mu.Unlock()
	}
	t.Cleanup(func() { fireAlert = prev })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), details...)
	}
}

func assertReferenceRemedy(t *testing.T, where, detail string) {
	t.Helper()
	if strings.Contains(detail, "oversized collection") {
		t.Errorf("%s page advises shrinking a collection for a dangling reference: %q", where, detail)
	}
	if !strings.Contains(detail, "dangling category reference") || !strings.Contains(detail, driftClass) {
		t.Errorf("%s page does not name the dangling reference and its remedy: %q", where, detail)
	}
}

// TestPublishRejectRemedy_DanglingReferenceAfterDrift drives the real full
// publish (ConfigStore.Update → rejectPublish) after drift.
func TestPublishRejectRemedy_DanglingReferenceAfterDrift(t *testing.T) {
	bulkCanonSetup(t)
	details := captureAlertDetails(t)
	snap := ConfigSnapshot{
		PolicyRules:   []PolicyRule{{Priority: 1, Name: "drop-drift", DestCategory: driftClass, Action: ActionDrop}},
		URLCategories: []CategoryEntry{},
	}
	driftViewBefore(t)
	s := &ConfigStore{}
	if err := s.Update(snap); err != nil {
		t.Fatalf("precondition: publish before drift: %v", err)
	}
	driftViewAfter(t)
	if err := s.Update(snap); err == nil {
		t.Fatal("precondition: the publish after drift was accepted")
	}
	got := details()
	if len(got) != 1 {
		t.Fatalf("config_snapshot_rejected pages = %d, want 1: %q", len(got), got)
	}
	assertReferenceRemedy(t, "full publish", got[0])
}

// The address-publish and HA epoch pages take the same refusal error; each
// is driven with the real gate's error.
func TestPublishRejectRemedy_AddressAndEpochPages(t *testing.T) {
	bulkCanonSetup(t)
	driftViewAfter(t)
	gateErr := validateConfigSnapshot(ConfigSnapshot{
		PolicyRules:   []PolicyRule{{Priority: 1, Name: "drop-drift", DestCategory: driftClass, Action: ActionDrop}},
		URLCategories: []CategoryEntry{},
	})
	var v *bulkRefViolation
	if !errors.As(gateErr, &v) {
		t.Fatalf("precondition: the gate's error %v is not a reference violation", gateErr)
	}

	t.Run("address publish", func(t *testing.T) {
		details := captureAlertDetails(t)
		startupAlertMu.Lock()
		prev := startupAlertFlushed
		startupAlertFlushed = true
		startupAlertMu.Unlock()
		t.Cleanup(func() { startupAlertMu.Lock(); startupAlertFlushed = prev; startupAlertMu.Unlock() })
		(&ConfigStore{}).pageCPAddrRejection(1, gateErr)
		got := details()
		if len(got) != 1 {
			t.Fatalf("pages = %d, want 1", len(got))
		}
		assertReferenceRemedy(t, "address publish", got[0])
	})

	t.Run("HA epoch commit", func(t *testing.T) {
		h := &HAState{}
		h.mu.Lock()
		page := h.noteEpochRefusedLocked(haTransitionPromote, 42, gateErr)
		h.mu.Unlock()
		if page == nil {
			t.Fatal("no page for a refused epoch commit")
		}
		assertReferenceRemedy(t, "HA epoch", page.payload.Detail)
	})

	t.Run("size refusals keep their advice", func(t *testing.T) {
		h := &HAState{}
		h.mu.Lock()
		page := h.noteEpochRefusedLocked(haTransitionPromote, 43, errors.New("config snapshot exceeds the wire budget"))
		h.mu.Unlock()
		if page == nil || !strings.Contains(page.payload.Detail, "reduce the oversized collection") {
			t.Errorf("a size refusal lost its remedy: %+v", page)
		}
	})
}
