// Package adminsettings is the stored form of admin_settings.json, the
// application's single file of admin-configurable values that survive a
// restart, and its decode.
//
// # Contract
//
//   - Settings is the file's schema. Its JSON names are the wire contract of
//     every existing data directory, backup and downgrade path; renaming,
//     removing or retyping a field is a compatibility change. The committed
//     golden fixture (testdata/wire_golden.json) sets every field and pins the
//     bytes.
//   - Decode is encoding/json into a zero Settings, exactly as the application
//     decoded the file before this package existed: unknown fields are
//     ignored and no value is validated. Its error is encoding/json's own,
//     unwrapped, and its result on error is the zero Settings.
//   - Load is os.ReadFile then Decode, nothing else.
//
// # Boundary
//
// Decode only. Every effect of loading the file stays in package main
// (LoadAdminSettings and its helpers): choosing the path, recording it,
// quarantining a corrupt file, noting an unreadable one, migrating the SaaS
// feed store, finalizing rewrite seed identities, applying each value to its
// owner, logging, and saving. Validation of each value stays with the owner
// that applies it.
//
// A leaf beyond the field types it holds: standard library encoding/json and
// os only, plus internal/rewrite and internal/upstream for the rewrite-rule
// and upstream field types. No root import, no package state, no init, no
// goroutine, no clock and no logging. The boundary test enforces it.
//
// Readers that rebuild an owner from the file without touching the live
// application (the MGT-001 harness's reload of a persisted setting) use
// Load; it is safe to call on any path because it changes nothing.
package adminsettings
