# Compliance campaign dashboard

Status at commit `5f3ca95f` plus this change, reviewed 2026-12-23. Source of
truth: `findings.yaml`, `suppliers.yaml`. This page is a summary and makes no
claim of legal compliance.

The preliminary audit artifacts (`Culvert-Legal-Review-HE.html`,
`Culvert-Legal-Evidence.zip`) were not available to this review. Every finding
below was established independently; the 24 original identifiers are not yet
mapped.

## Counts

| | |
|---|---|
| Findings in the register | 26 |
| Confirmed | 17 |
| False positives (checked and cleared) | 3 |
| Need an external licence | 2 |
| Need legal review | 1 |
| Need an owner decision | 2 |
| Remediated in the product, not yet verified on a real release | 1 (F-001) |
| Verified closed | 0 |
| Suppliers recorded | 21 |
| Go modules declared | 140 (94 linked into `culvert`, 2 into `culvert-maint`) |
| Hosts declared | 21 |

## Release readiness

`compliancecheck release -profile <id>` is the mechanical part of these calls.

| Use | Decision | Why |
|---|---|---|
| Internal development | READY | No conveyance. |
| Internal QA | READY | No conveyance. |
| Customer evaluation | HOLD | Conveys the image: F-003; default feeds F-007, F-008, F-009. |
| Customer-managed Docker deployment | HOLD | Same as above. |
| Commercial binary distribution | HOLD | F-002 (frontend notices), F-008, F-009 (default feeds), F-012, F-021. |
| Commercial container distribution | HOLD | The above plus F-003, F-005, F-006, F-010, F-011. |
| Commercial OVA distribution | HOLD | Not on main; F-014 plus everything the container carries. |
| Offline deployments | UNVERIFIED | No offline profile exists; defaults contact six third-party hosts (`egress.yaml`). |
| Managed support | UNVERIFIED | Support-bundle handling was read, not tested, in this review. |
| International distribution | UNVERIFIED | Export-control classification of the TLS-inspection and cryptographic functions was not reviewed. |

## Gate coverage

| Check | State |
|---|---|
| Undeclared Go dependency, denied licence, new `go.mod` | Enforced in the test suite |
| Undeclared host or compose image in a shipped file | Enforced in the test suite |
| Expired, open-ended or pattern exception | Enforced in the test suite |
| Licence-policy weakening | Enforced in the test suite |
| Licence text against declaration (exact versions) | Command; run locally on 141 module versions; not yet a workflow step |
| Built binary against declarations; notices against binary | Command; run locally on both real binaries; not yet a workflow step |
| Release profile eligibility and artifact digest | Command; not yet a workflow step |
| Notices and OS package inventory of the built container image | Enforced in the Deep PR Gate (`.github/scripts/image-compliance.sh`), on the image that run built |
| OS package inventory of the appliance guest | Mechanism and tests only; the appliance is not on main |
| Frontend bundle licences | Existing allowlist gate (`frontend/scripts/check-licenses.sh`); texts not collected |
| A disabled provider cannot synchronise | Not covered: there is no per-provider switch to test (F-008) |
| An unscanned body is not reported as clean | Not covered: the request log has no inspection field (F-018) |

## Owner decision register

| # | Decision | Recommended | Alternatives | Engineering impact | Next action |
|---|---|---|---|---|---|
| D-1 | Culvert's own licence and copyright holder (F-021) | Decide with counsel before the first commercial delivery; name a legal entity | Stay MIT; dual licence; proprietary from a chosen version | Licence headers, OCI label, `frontend/package.json`, EULA text; mechanical once decided | Owner and counsel |
| D-2 | OpenPhish as a default source (F-008) | Ask OpenPhish for written consent or a commercial feed; meanwhile build the per-source switch | Stop enabling it for new installs | Per-source switch is needed either way | Owner contacts OpenPhish |
| D-3 | URLhaus access (F-007, F-009) | Operator-supplied Auth-Key; ask abuse.ch whether a vendor agreement is needed | Licensed Spamhaus feed; drop the source | Credential field, new export URL, provider state | Owner obtains a test Auth-Key |
| D-4 | Appliance guest OS (F-014) | Decide before resuming PR 1528 | Canonical agreement; remove trademarks and rebuild; Debian base; installer-only | Large for any option but installer-only | Owner |
| D-5 | GPL source offers for the image and appliance (F-006) | Written offer naming exact package versions, with an archived source bundle per release | Ship source alongside each image | Release-pipeline step and storage | Owner names who answers requests |
| D-6 | ClamAV signature databases in an appliance (F-011) | Ship the signature-free base image and let the appliance download on first boot | Obtain confirmation from Cisco Talos | Small | Owner if preloading is wanted |
| D-7 | Default for public-IP discovery on new installs (F-012) | Add the switch now (no behaviour change), then decide the default | Leave on and document | Small | Owner after the switch lands |
