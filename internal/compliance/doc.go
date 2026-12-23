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
//   - a built binary links only declared modules, and a notices file covers
//     every one of them (CheckBinary, VerifyNotices);
//   - a release profile is refused while a supplier it conveys has no
//     established commercial right (ReleaseBlockers).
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
