// Package compliance is the Legal Compliance Gate's policy engine.
//
// It reads the machine-readable registry under compliance/ and checks it
// against what the tree and the built artifacts actually contain:
//
//   - every Go module a product go.mod requires is declared with a license the
//     policy allows (CheckModules);
//   - every network host a shipped source file names is declared, and no
//     declaration is stale (ScanEgress, CheckEgress);
//   - every supplier, exception and finding record is complete, and no
//     exception is expired or open-ended (Validate);
//   - the built admin UI contains only declared npm packages whose license
//     texts read as declared, per the inventory the frontend build writes
//     from its module graph, and that inventory describes exactly the bundle
//     that is embedded (CheckBundle);
//   - every file a product binary embeds has a record of its origin and of
//     the third-party material inside it (ScanEmbeds, CheckAssets);
//   - a built binary links only declared modules and embeds only declared
//     components, and a notices file covers every one of them (CheckBinary,
//     ResolveEmbedded, VerifyNotices);
//   - a profile is refused until every supplier use it covers (one component,
//     one channel, one mode) is approved or has a verified not-applicable
//     determination (ReleaseBlockers); a right to one use never carries to
//     another, and the profiles themselves cannot be relaxed from the
//     registry (MandatoryStrictProfiles).
//
// The package decides nothing about law. A record states what a reviewer
// established and where the evidence is; a `baseline` record is a tracked
// unknown, not an authorization, and no exception can turn an unverified
// commercial right into an approved one (ReleaseBlockers ignores exceptions).
//
// Nothing here runs in the proxy: the package is imported only by its own
// tests and by cmd/compliancecheck. The tree checks are ordinary tests
// (tree_test.go), so they run in the Fast PR Gate's race suite with no network
// access and no new workflow; the artifact checks are cmd/compliancecheck
// subcommands for the deep and release gates. Operator guide:
// compliance/README.md.
package compliance
