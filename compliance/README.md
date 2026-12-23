# Legal Compliance Gate

This directory is the machine-readable record of what Culvert links, embeds,
downloads and contacts, and under which terms. `internal/compliance` checks it
against the tree and against built artifacts. It records what reviewers read
and where; it is engineering evidence, not legal advice, and nothing here
claims that Culvert is compliant with any licence or regulation.

| File | Records |
|---|---|
| `policy.yaml` | Allowed, conditional and denied licences; every `go.mod`; what the endpoint scan reads; distribution profiles |
| `go-modules.yaml` | Declared licence of every Go module a product `go.mod` requires |
| `suppliers.yaml` | Every external supplier: use mode, commercial and redistribution status, obligations, evidence |
| `egress.yaml` | Every host a shipped file names, who contacts it, and how to turn it off |
| `exceptions.yaml` | Bounded, exact-target suspensions of a fast check |
| `findings.yaml` | The canonical finding register |
| `qualification.yaml` | Engineering qualification of each incumbent and candidate: one recommendation, and the state the work actually reached (researched, built, tested, qualified, approved, migrated). Separate from legal eligibility; adoption needs both. Evidence is under `qualification/` |
| `packages/container.txt` | Operating-system packages of the container image |
| `notices/DATA-ATTRIBUTION.txt` | Attribution for bundled third-party data; shipped in the image |
| `DASHBOARD.md` | Campaign status, release readiness and the owner decision register |

## What runs where

| Level | What | Where |
|---|---|---|
| 1. Fast | Registry soundness, undeclared modules, undeclared hosts and images, expired exceptions, policy weakening | `go test ./internal/compliance/` (part of the ordinary suite, so the Fast PR Gate runs it; files only, no network) |
| 2. Deep | Licence text of the exact version of every required module against its declaration | `go run ./cmd/compliancecheck licenses` (needs the module cache) |
| 2. Artifact | A built binary links only declared, allowed modules; the notices cover exactly what it links | `compliancecheck binary <file>`, `compliancecheck verify-notices` |
| 3a. Preliminary eligibility | A profile is refused until every supplier use it covers is approved or has a verified not-applicable determination. Reads the registry only; authorizes no artifact | `compliancecheck release -profile <id>` |
| 3b. Final, artifact-bound verdict | One Go binary: its digest against the build evidence, its linked modules, its notices, its source obligations and the profile's supplier approvals, bound to the registry content and the commit | `compliancecheck approve ... -o verdict.json`, then `compliancecheck verify-verdict` wherever the file is about to be distributed |
| 4. Distribution | An image's or appliance guest's package inventory matches the declared one | `compliancecheck packages -declared <file> -actual <file>` |

The container image is checked at the artifact level in the Deep PR Gate:
`.github/scripts/image-compliance.sh` reads the image that run built and
refuses it unless it carries the notices of the binaries inside it and only
the packages `packages/container.txt` declares. The other level 2 to 4
commands, apart from the release job's verdict step described below, are not
yet workflow steps (see `DASHBOARD.md`). A passing level 1
says nothing about an artifact.

## When the gate fails your change

- **`requires X, which has no entry in go-modules.yaml`**: you added a
  dependency (or a bump pulled one in). Run
  `go run ./cmd/compliancecheck propose`, read the module's licence yourself,
  and add the entry in path order. If the licence is not in `policy.yaml`,
  that is a policy decision: do not add it to `allowed` to get a pass.
- **`names host X, which egress.yaml does not declare`**: a shipped file now
  names a new host in a URL. Declare it: what contacts it, whether a fresh
  install does so unprompted, and how the operator turns it off. If nothing
  dials it (a link, a namespace), class it `reference`. A new third party
  also needs a `suppliers.yaml` record with its terms.
- **`references image X, which no supplier declares`**: a compose file tells
  customers to run a new image. Record its supplier and licence.
- **a stale entry**: you removed the last use. Delete the declaration.

## Rules the checker enforces on the records

- Rights are recorded per use: one component, one distribution channel, one
  mode (`suppliers.yaml`, `uses:`). A customer download and a copy Culvert
  embeds are two uses, and the first authorises nothing about the second.
  Where Culvert conveys the material (`embedded`, `offline-bundle`,
  `update-bundle`, `rollback-image`, `culvert-mirror`), redistribution can
  never be `not-applicable`.
- A strict profile is eligible only when every use it covers is decided.
  `approved` needs evidence, `terms_url`, `verified_by` (an independent
  check), an expiry within 366 days, established rights, met conditions and no
  open finding. `not-applicable` needs a determination, `verified_by` and
  evidence, and is unavailable where Culvert conveys the material. `baseline`
  and `pending` always block, whatever the rights fields say, and whether or
  not the use is on by default.
- Internal use is decided like any other. `internal-development-synthetic`
  covers work that touches no supplier's live service;
  `internal-development-live` covers work that does; a customer pilot is
  `customer-evaluation`, a commercial conveyance.
- The mandatory profiles, their strictness, channels and mode filters, the
  product module roots, the files the endpoint scan must read and the
  directories it may skip are fixed in `internal/compliance/rights.go`.
  Editing `policy.yaml` cannot relax them; the tests in `rights_test.go`
  mutate each one.
- An exception names one exact target, has an owner, an approver and an
  expiry at most 366 days after its review, and applies to the fast check
  only. `compliancecheck binary` and `compliancecheck release` ignore
  exceptions: an engineering exception cannot create a third party's
  permission.
- The copyleft and source-available licence families cannot be moved out of
  `licenses.denied` by editing `policy.yaml`; the list is pinned in
  `internal/compliance` (`MandatoryDenied`), so weakening it is a code change
  a reviewer sees.
- A finding is `VERIFIED_CLOSED` only with the closing pull request and
  independent closure evidence.

## The final verdict

`release` answers a planning question: could this profile be released at all.
It names no file, so it can never authorize one.

`approve` answers for one file. The verdict it writes records the file's own
SHA-256 (computed, never taken from the caller), the digest of every `.yaml`
in this directory (the policy revision), the commit, and six checks:

| Check | Fails when |
|---|---|
| `artifact-digest` | the file is not the one the build recorded |
| `source-revision` | no full commit id is given, the binary is stamped with another commit, or it was built from uncommitted changes |
| `inventory` | the registry is invalid, or the binary links an undeclared or disallowed module |
| `notices` | the notices do not cover every module the binary links |
| `source-obligations` | a modified module has no note saying where its source is offered, or a local copy is not marked modified |
| `supplier-approval` | a supplier use the profile covers is not approved |

The first five describe the file: `artifact_verified`. All six together are
`distribution_approved`, and only that authorizes distribution under the
profile. `approve` always fails on an unverified file; it fails on missing
supplier approval only with `-require-approval`, and otherwise records it.

`verify-verdict -verdict v.json -artifact <file> -profile <id>` recomputes the
file's digest and the policy revision and refuses a verdict issued for another
file, another profile or an earlier registry. It recomputes the two summary
flags from the checks, so editing a flag changes nothing. It also judges the
registry again on the day it runs: an approval or exception that has expired
since changes no file, so the verdict would otherwise outlive it. A commercial channel
adds `-require-approval`.

The release job (`ci.yml`) issues and signs a verdict for the two linux/amd64
binaries under `commercial-binary` and will not publish without them. It
enforces verification and records, but does not enforce, supplier approval:
that job publishes the open-source release. The other five binaries, the
container image and the appliance have no verdict yet.

## Limits

- The endpoint scan reads URLs in string literals of non-test Go files and in
  the shipped non-Go files `policy.yaml` lists. A host written without a
  scheme is invisible to it (declare it with `seen_in`), and a destination
  assembled at run time or supplied by configuration is out of its reach.
- `go.mod` requirements are a superset of what a binary links. The exact
  linked set comes from the binary (`compliancecheck binary`).
- `ClassifyLicense` recognises the licence texts in this project's dependency
  graph. Anything else is `UNKNOWN`, which the policy denies.
- The appliance guest has no committed package inventory (it is not on main).
