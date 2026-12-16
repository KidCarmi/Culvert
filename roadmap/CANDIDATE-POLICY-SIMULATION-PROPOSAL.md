# Candidate policy simulation (protocol-independent)

> **Status: proposal, not approved.** It follows the owner decision of 2026-12-05 that retired the
> SOCKS5 `shadow` mode and `proxy.socks5_policy_mode` (contract SWG-901). The decision keeps policy
> simulation as an architectural direction and asks for it as a separate, scoped follow-up. Nothing
> here is implemented.

## The decision this answers

The owner's requirements, quoted as constraints:

1. The active policy remains fully enforced.
2. Candidate policies are evaluated independently and without side effects.
3. Simulation never alters the actual authorization decision.
4. Differences between active and candidate verdicts are reported, including the affected rules and
   identities.
5. The existing policy engine is reused; no separate evaluator.
6. Authentication, threat intelligence, inspection requirements and all existing security boundaries
   are preserved.

Two consequences shape everything below:

- **Simulate a candidate, never relax the active policy.** The retired SOCKS5 `shadow` mode evaluated
  the ACTIVE rules and stopped enforcing them on one listener. Simulation must not repeat that. For
  the same reason this proposal does NOT adopt the remedy GAP-POL-01 suggests (a rule
  `Action: Monitor` or a policy-level `enforcement_mode: monitor`): both turn off enforcement of the
  active policy. GAP-POL-01's real need is to know what a new deny policy would block before it
  takes effect, and a candidate simulation answers that while the active policy keeps deciding.
- **One engine, one decision point.** HTTP, CONNECT and SOCKS5 already reach the same evaluator with
  the same resolved principal. The simulation hooks that shared point once. It is not a feature of
  any one protocol.

## What exists (verified at main `79f99111`)

| Piece | Where | Reuse |
|---|---|---|
| Pure evaluator core: no counters, no logging, no store locks; intended for "replay/shadow" | `evalAccessRules`, `policy.go`; ADR-0026 decisions 4–5 | The engine. As is. |
| Non-accounting matcher on ANY `*PolicyStore` instance: its own snapshot and scan index, no hit counters | `(*PolicyStore).matchAccessRule`, `policy.go` | The call a candidate makes. Kept deliberately when SOCKS5 shadow was removed. |
| A persisted candidate rulebase with a lifecycle (open, edit, diff, commit, revert), fenced by version | `policyDraft.cand` (`newDraftCandidateStore`, `policy_draft.go`), commit mode | The candidate. No new authoring surface. |
| Side-effect-silent scratch stores | `&PolicyStore{staging: true, silent: true}` (`previewMergeImport`, `policy_ruleset_ingress.go`) | Established pattern if a candidate other than the draft is ever needed. |
| One synthetic request against the draft OR running rules, with a per-rule trace | `POST /api/policy/test` (`apiPolicyTest` → `effectivePolicySnapshot` → `walkPolicyTestRules`, `ui_policy.go`) | Stays the interactive tool. Evaluates one ruleset only. |
| Rule-definition diff between draft and running | `diffRuleSets` (`policy_draft.go`), `GET /api/policy/draft` | Says which rules changed, not which traffic changes. |
| The verdict classification SOCKS5 shares with CONNECT | `classifySOCKS5Policy` (`socks5_policy.go`), `applyPolicyDecision` (`proxy.go`) | The normalisation of a match into allow/block/inspect. |
| Active-vs-candidate comparators | MCP `simulate.Compare` / `Shadow` (`internal/mcp/policy/simulate`); PAC `AnalyzeImpact` (`internal/pac/impact.go`) | Design precedent only: other engines and input types. |

**Gap:** nothing evaluates the SWG access candidate against live traffic beside the active rules,
and nothing reports per-request verdict differences.

## Proposed design

### Candidate

The candidate is the policy draft (commit mode). Simulation runs only while a draft is open and an
operator has started it for that draft. Commit or revert stops it. This adds no second place to
author rules, and the candidate an operator reviews is exactly the one that would go live.

### Evaluation point

There is one hook: `observeCandidate(in candidateInput, active activeVerdict)`. It is called after
the active decision has been made and dispatched, at the two places that already evaluate:

- the HTTP and CONNECT path, beside `policyStore.Evaluate` in `proxy.go`;
- the SOCKS5 path, in `socks5EnforcePolicy`.

Both pass the same inputs the active evaluation used: client IP, resolved identity, groups and auth
source, and the port-less destination host. These properties are structural, not conventions:

- **No influence.** The hook has no result, so the caller has nothing to branch on. Its arguments
  are copies taken after the decision. It recovers its own panics, counts them, and never unwinds
  into the request.
- **No side effects.** It calls `cand.matchAccessRule` on the candidate store. That writes no hit
  counters, last-hit stamps, rule metrics, request-log entries or blocked counts, on either store.
  The inspection outcome is predicted with the same precedence `resolveSSLDecision` applies:
  explicit bypass list, then the learned fail-open exclusion within the rule's decryption-profile
  scope and generation (`failOpenScopeForRule`), then the rule's SSL action. Leaving the exclusion
  out would report a false `inspect` difference for a candidate identical to the active rules. The
  prediction never calls `resolveSSLDecision` itself, which logs bypass lines and charges the
  exclusion cache: `autoExclude().Contains` increments the entry's hit counter. The first slice adds
  `autoexclude.Cache.Peek`, the same scope, generation and expiry check with no hit increment.
- **Same engine.** No second matcher exists, so a candidate verdict cannot drift from what enforcing
  that candidate would decide (ADR-0026).

**Residual side effects to close in the first slice.** `Contains` (above) needs a counter-free
`Peek`. The core's country condition increments the
geo-unresolved counter and arms an off-path cache warm on a miss (`matchDestNorm`, `policy.go`).
The warm repeats work the active evaluation of the same host already did. The counter would count
twice. The first slice adds a no-accounting flag to `accessEvalInput` that skips the counter for
simulation.

### What is compared and reported

Each side is normalised to `allow | block | inspect` plus the deciding rule ID ("default" when the
default action decided), using the classification CONNECT and SOCKS5 already share. Only
differences are recorded:

- A counter, `culvert_policy_candidate_diff_total{protocol, active, candidate}`. The labels are
  bounded: three protocols × three verdicts × three verdicts. Requests the simulation skipped (by
  budget or by a panic) are counted, so coverage is never assumed.
- Per-rule aggregation keyed by candidate rule ID and active rule ID: how many requests changed, and
  a bounded count of distinct identities.
- A bounded ring of recent difference samples: time, protocol, identity, auth source, groups, the
  sanitised destination host, and both verdicts with their rule IDs and names. Hosts and names pass
  through `sanitizeLog` on the way out.

These are exposed by `GET /api/policy/draft/simulation` and a panel in the draft review UI, next to
the existing rule diff and shadowed-rule findings (GUI/API parity). Samples carry identities, so
reading them requires the operator role; viewers get counts only. Start and stop are audited. They
create no configuration version: simulation is runtime state of a draft, not configuration. That
exclusion must be recorded with the existing ones (`config_surfaces.go`). There is no per-request
log line, so simulation adds no log volume and puts no identities in the process log.

### Boundaries that do not move

Simulation covers Stage-2 access only. Admission (IP filter, rate and connection limits),
authentication and the credential resolver, the blocklist, the threat feed, plugins, the SSRF guard
and TLS inspection all run before it, unchanged. A request refused by any of them never reaches
the hook. The report states that it covers only traffic that reached Stage-2, so an operator does
not read missing rows as "no change".

### Cost

Evaluation is the same matcher the active path runs, against a second snapshot. It is bounded by a
per-node token bucket (default to be decided); over budget, a request is skipped and counted, never
queued. A benchmark gate is added beside the existing policy benchmarks.

## Non-goals

- **Log replay.** The request log does not record groups (matrix row "request log lets an operator
  replay a group-based decision", UNRESOLVED), so replay would misjudge group rules. Live
  simulation does not have that problem.
- A per-protocol or per-listener simulation mode, or any setting that stops enforcing the active
  policy.
- Merging the MCP or PAC simulators into this one. Their engines and inputs differ.
- Cluster-wide aggregation in the first version. Results are per node; control-plane aggregation is
  a later slice if it is needed.

## Verification plan

- **Identity property:** with candidate = active, zero differences over the cross-path differential
  corpus (`internal/pathdiffgen`), on HTTP, CONNECT and SOCKS5, including Inspect rules under a
  fail-open decryption profile with learned exclusions present.
- **Differential:** for generated rule edits, the recorded difference equals what enforcing the
  candidate decides (commit, then replay the corpus), using the reference model
  (`internal/policyref`) as the independent oracle.
- **No influence and no accounting:** the active outcome, request log, hit counters and rule metrics
  are byte-identical with simulation on and off. A panicking candidate changes nothing.
- **Negative controls:** a hook that evaluates the active store, one that drops the resolved
  identity, and one that charges counters must each fail the tests above.
- **Mutation:** the SOCKS5 e2e harness gains a row that runs a draft and checks the reported
  difference over real sockets.

## Slices

1. **Engine hook and counters:** `observeCandidate`, the no-accounting flag, `autoexclude.Cache.Peek`,
   the metric, a budget,
   the tests above, and no UI. Contract: a new entry ("simulation never alters a decision or charges
   accounting").
2. **Report:** the admin API, the draft review panel, per-rule aggregation, the sample ring, and
   start/stop auditing.
3. **Optional:** control-plane aggregation across nodes.

Each slice lands independently. Slice 1 alone gives the counters needed to judge a pilot.

## Open owner decisions

1. Start simulation explicitly per draft (recommended: cheapest, nothing runs unless asked), or run
   it automatically whenever a draft is open?
2. Which role may read difference samples that carry identities? (Recommended: operator; viewers
   get counts.)
3. The default evaluation budget per node.
4. Does this design close GAP-POL-01 in place of the "monitor" remedy recorded there? (Recommended:
   yes. The register's acceptance criteria would become "candidate would-block counts, with the
   active policy enforced".)
