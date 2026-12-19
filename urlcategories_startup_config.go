package main

// urlcategories_startup_config.go — resolved config for the URL-categories
// slice (Layer-1 catStore, category groups, SaaS feed, Layer-2 BadgerDB
// community feed). Pure DTO + a single side-effect-free resolver invoked from
// the initURLCategories shim. CLI flag values and the data dir are passed IN
// so the resolver stays pure (slice convention pinned by
// startup_slice_contract_test.go).

import (
	"path/filepath"
	"time"
)

// urlCategoriesStartupConfig carries the resolved URL-categorisation inputs.
// The loader consumes this struct and owns the store loads, UT1 seeding, and
// the feed-syncer construction/start.
type urlCategoriesStartupConfig struct {
	// CatPath is the Layer-1 categories file (default "categories.json").
	CatPath string

	// CategoryGroupsPath is the category-groups store under the data dir.
	CategoryGroupsPath string

	// DecryptionProfilesPath is the named-decryption-profile store under the data
	// dir (loaded alongside category groups — both are named objects that policy
	// rules reference by name).
	DecryptionProfilesPath string

	// CategoryOverridesPath is the admin category-override store (F3a-2). It lives
	// under <dataDir>/saas_feed/ beside the (F3b) node-local feed generation state,
	// but — unlike that state — it is CP-authoritative fleet policy (synced,
	// exported, rollback-able). Its parent dir is created at load time.
	CategoryOverridesPath string

	// SaaSFeedURL / SaaSFeedInterval configure the curated SaaS category
	// auto-sync (disabled by default; enabled via admin GUI).
	SaaSFeedURL      string
	SaaSFeedInterval time.Duration

	// FeedDBPath is the BadgerDB location for the Layer-2 community feed.
	// "" disables the community feed entirely.
	FeedDBPath string

	// FeedURL is the UT1 feed source; FeedSyncInterval its cadence.
	// Interval semantics are VERBATIM from the pre-slice init: any value
	// that parses overrides the 24h default (sign/zero not validated here —
	// behavior-preserving move).
	FeedURL          string
	FeedSyncInterval time.Duration
}

// urlCategoriesDefaultPath is the Layer-1 categories file used when
// proxy.url_categories_file is unset: relative to the working directory, so
// NOT under the data directory and not a backup artifact (docs/OPERATIONS.md
// §4; the state_file_outside_backup diagnostics row exempts only this exact
// default, see diagnostics_state_backup_coverage.go).
const urlCategoriesDefaultPath = "categories.json"

// resolveURLCategoriesStartupConfig is the single startup-time reader of the
// URL-categorisation config surface. Pure and deterministic; safe on a
// zero-value *FileConfig.
func resolveURLCategoriesStartupConfig(fc *FileConfig, dataDirVal, catFeedDB, catFeedURL, catSyncIntvl string) urlCategoriesStartupConfig {
	catPath := fc.Proxy.URLCategoriesFile
	if catPath == "" {
		catPath = urlCategoriesDefaultPath
	}
	syncD := 24 * time.Hour
	if catSyncIntvl != "" {
		if d, err := time.ParseDuration(catSyncIntvl); err == nil {
			syncD = d
		}
	}
	return urlCategoriesStartupConfig{
		CatPath:                catPath,
		CategoryGroupsPath:     filepath.Join(dataDirVal, "category_groups.json"),
		DecryptionProfilesPath: filepath.Join(dataDirVal, "decryption_profiles.json"),
		CategoryOverridesPath:  filepath.Join(dataDirVal, "saas_feed", "overrides.json"),
		SaaSFeedURL:            defaultSaaSFeedURL,
		SaaSFeedInterval:       24 * time.Hour,
		FeedDBPath:             catFeedDB,
		FeedURL:                catFeedURL,
		FeedSyncInterval:       syncD,
	}
}
