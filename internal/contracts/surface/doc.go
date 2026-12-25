// Package surface implements the Management Surface Contract (ADR-0066): it
// discovers every management declaration point in the product binaries,
// independently of any registration, and checks that each one is classified in
// contracts/management-surface.yaml and that its class's required surfaces,
// tests and approvals exist.
//
// The package is the production port of the reviewed prototype in
// docs/engineering/management-surface/prototype. Design, threat model and the
// ASTRA review rounds that shaped the rules are in
// docs/engineering/MANAGEMENT-SURFACE-CONTRACT.md.
//
// # Scope
//
//   - Discovery (Discover): go/packages + go/types over every package the
//     product mains import whose source lies inside the checkout. It reports
//     env reads (including wrappers, injected getters, function values,
//     aliases and os.ExpandEnv), whole-environment reads, flags (including
//     registrars used as values), every leaf key of every struct decoded by a
//     configured YAML/TOML decoder (anonymous structs, type aliases, decoder
//     aliases and schema-less targets as dynamic sites), mux routes, uiRoutes
//     and configSurfaces rows, package mains, external modules (the checkout,
//     not the module path, is the inspection boundary) and read-only proof
//     failures for the registries the gate reads.
//   - Deployment channels (discover_deploy.go): the flags and environment
//     that shipped Compose files, Dockerfiles and systemd units pass to a
//     product. Each occurrence is evidence on the flag or env declaration it
//     sets; a flag the product does not define, or anything the analyser
//     cannot read, is a discovery issue; an environment variable or env file
//     no declaration covers is a new "deploy" declaration.
//   - Legacy GUI channel (frontend/legacy.js, legacy.go): every API call
//     site of static/index.html resolved through the page's helpers and
//     inferred wrappers (method, path or DYNAMIC, literal body keys, HTML
//     line), raw transports outside the helpers, and data-capability
//     bindings. A call to an unregistered route, a body key the handler does
//     not decode (route body discovery, discover_routebody.go) and a raw
//     transport are "legacy-gui" findings; anything the extractor cannot
//     read with certainty is a legacy issue.
//   - Build variants (variants.go, variants_evidence.go): every product is
//     discovered once per shipped GOOS/GOARCH and release tag set (a
//     checker constant, checked against the tree's release builds on every
//     run) and the union is reported, each declaration with the variants
//     that declare it. Host builds of other Linux architectures must select
//     the files a loaded variant selects; cgo files are issues.
//   - JSON persisted stores (discover_jsonstore.go): every JSON decode site
//     is classified persisted, not persisted (with its reason) or unresolved
//     (a discovery issue) by tracing its source; the keys of a persisted
//     site's type are file:<component>:json:<store>:<path> declarations,
//     governed by a configSurfaces row where one binds the field, with
//     secret-bearing keys marked.
//   - Inventory expansions (expansions.go): a governed, shrink-only,
//     expiring list of "deploy", "installer" and JSON store declarations the
//     owner has not classified and "legacy-gui" findings not fixed yet,
//     reported apart from the debt and the unclassified baseline.
//   - Checking (Check, CheckBindings, CheckFrontend, CheckOpenAPI): claims,
//     the class rule table, surfaces, behavioural test references (with
//     transitive same-package skip detection), debt that may only shrink,
//     exemptions and low-requirement classes bound to signed JSON digests,
//     the operator-documentation cross-check, comparison against the base
//     manifest with amended/retired semantics, the behavioural binding table
//     and its probe vectors, OpenAPI capability annotations and the frontend
//     extract produced by frontend/extract.js.
//
// # Trust model
//
// The checker is built from the BASE branch and reads the pull request's tree
// only as data: go/packages type-checks it (go list resolves modules), and
// nothing from it is built, generated or run. The one loader that compiles,
// Options.DepsFromExport (ADR-0067), is for this repository's test suites
// only, which build and run the tree anyway; no non-test file may set it.
// The class requirements live in this code, never in the manifest, so a pull
// request cannot introduce a laxer class; owners, tools and products are read
// from the base manifest when there is one. Signature verification of
// approvals happens in the trusted workflow, which passes only verified
// digests in.
//
// # Ownership
//
// This package owns the contract's rules and its regression suite: the ASTRA
// round 1-4 tests and the static negative controls, run against miniature
// modules (testdata/ncrepo and per-test temp modules) that import only the
// standard library and local decoder stubs mapped through Options.Decoders, so
// the suite needs no module download. It also owns the non-Go pieces the
// trusted workflow runs from the base branch: frontend/extract.js and
// frontend/legacy.js (the TypeScript extractors) and verify-approvals.sh
// (OpenSSH signature verification of approvals). The command adapter is cmd/contractcheck
// (`contractcheck surface`); the gate wiring is
// .github/workflows/product-contracts.yml. It does not change runtime
// behaviour and has no dependency on package main.
package surface
