//go:build uie2e

package main

// Lost threat-list choice E2E (CHAOS-152): after an unreadable settings file
// the Security panel must let an admin choose both lists again, with nothing
// pre-selected, and return to the normal per-list controls afterwards.

import (
	"net/http/httptest"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUIE2E_LostFeedChoiceIsChosenAgain(t *testing.T) {
	const adminUser, viewerUser, pass = "admin-e2e", "viewer-e2e", "Feed-e2e-pass-1!" // #nosec G101 -- test-only fixture credentials
	uiSrv := httptest.NewServer(newAdminUIHandler())
	t.Cleanup(uiSrv.Close)
	startTestProxy(t)
	seedUIRoster(t, adminUser, viewerUser, pass)
	_, tf, _ := lostChoiceNode(t)

	browser := uiE2EBrowser(t)
	assert := playwright.NewPlaywrightAssertions(8000)
	_, page := newAuthedUIPage(t, browser, uiSrv.URL, adminUser, RoleAdmin)
	if err := page.Locator(`.nav-item[data-view="security"]`).First().Click(); err != nil {
		t.Fatal(err)
	}
	urlhaus, openphish := page.Locator("#sec-feed-choice-urlhaus"), page.Locator("#sec-feed-choice-openphish")
	for _, box := range []playwright.Locator{urlhaus, openphish} {
		if err := assert.Locator(box).ToBeVisible(); err != nil {
			t.Fatalf("list choice not offered: %v", err)
		}
		if err := assert.Locator(box).Not().ToBeChecked(); err != nil {
			t.Fatalf("a default nobody chose is pre-selected: %v", err)
		}
	}
	if err := assert.Locator(page.Locator(`[data-click="toggleFeedSource"]`)).ToHaveCount(0); err != nil {
		t.Fatalf("one-list switches offered while the choice is unknown: %v", err)
	}
	if err := urlhaus.Check(); err != nil {
		t.Fatal(err)
	}
	// The key must arrive with the choice: the first download can follow at once.
	if err := page.Locator("#sec-feed-urlhaus-key").Fill(feedTestKey); err != nil {
		t.Fatal(err)
	}
	if err := page.Locator(`[data-click="saveFeedChoice"]`).Click(); err != nil {
		t.Fatal(err)
	}
	if err := page.GetByText("Save choice", playwright.PageGetByTextOptions{Exact: playwright.Bool(true)}).Click(); err != nil {
		t.Fatalf("confirm leaving a list off: %v", err)
	}
	if err := assert.Locator(page.Locator(`[data-click="toggleFeedSource"]`)).ToHaveCount(2); err != nil {
		t.Fatalf("the normal controls did not return: %v", err)
	}
	if src := tf.Sources(); !src.URLhaus || src.OpenPhish || src.URLhausAuthKey != feedTestKey || tf.SourcesUnconfirmed() {
		t.Fatalf("urlhaus=%v openphish=%v key_restored=%v unconfirmed=%v, want URLhaus with its key, confirmed",
			src.URLhaus, src.OpenPhish, src.URLhausAuthKey == feedTestKey, tf.SourcesUnconfirmed())
	}
}
