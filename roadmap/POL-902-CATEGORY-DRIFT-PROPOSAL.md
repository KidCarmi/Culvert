# POL-902: category references that stop resolving after they were written

> **Status: proposal. Decision 4 is decided (2026-12-05, owner: yes); decisions 1, 2, 3 and 5
> are open.** Contract POL-902 is `open`. This page records what the
> product does today (each point reproduced by a test), what that costs, and the decisions the
> owner needs to make. Nothing here changes behaviour, except one alert-text correction (below)
> that does not depend on any decision.

## The question

A rule or a category group can name a category that resolved when it was written and later
does not. Write-time validation (POL-008) cannot prevent it, because the category authorities
change underneath stored objects:

- a signed-feed activation installs a view generation without the class;
- a category override recategorises or tombstones it;
- the view is armed or disarmed;
- the community DB is missing on a node.

POL-902 asks two things:

1. **Drift:** what should happen to a stored rule or group whose category stops resolving?
2. **Closure:** should a Data Plane judge category references against its own authorities or
   against the Control Plane's?

## What happens today

All of this is verified at main `56e73a2d` and pinned in
`policy_category_drift_characterization_test.go`. Those tests pin current behaviour; they are
not approvals of it.

| # | Behaviour | Test |
|---|---|---|
| 1 | A drifted rule **matches nothing**. The condition is neither skipped nor a wildcard; the scan falls through. A drifted **Drop rule fails open** to the next rule or a default allow, and a drifted Allow rule fails closed to a default deny. The rule is reported: one log line, the `culvert_policy_rules_unresolved_refs` gauge, and the `policy_category_resolution` diagnostics row. | `TestPOL902_DriftedRuleMatchesNothing` |
| 2 | A group that still exists but **lost a member** keeps matching through its surviving members. The reporter checks only that the group exists, so it **reports nothing**, while the snapshot gate judges every member of every carried group and **refuses the whole candidate**. | `TestPOL902_GroupMemberDriftIsUnreportedButRefusesBulkDoors` |
| 3 | The commit every **fenced HA transition** makes before it advertises a new epoch (`RestampFenceEpoch`, called by `commitGrant`) re-validates the committed, unchanged snapshot against the node's **current** authorities. After drift it was refused, and `commitGrant` abandoned the grant: **drift could block an HA promotion.** Fixed by decision 4 (slice 1). | `TestPOL902_DriftDoesNotRefuseTheEpochRestamp`, `TestPOL902_FencedPromotionSurvivesCategoryDrift` |
| 4 | **Closure, reproduced:** the snapshot gate resolves names against the applying node's own view and community DB, and the snapshot carries nothing about the publisher's resolvable set. A Data Plane on another view generation **refuses the whole snapshot** the Control Plane accepted and keeps enforcing its previous configuration. It raises no alert; the `dp_config_snapshot_apply` diagnostics row fails. | `TestPOL902_DataPlaneJudgesAgainstItsOwnAuthorities` |

Further consequences, from code; the tests above reproduce the mechanism:

- **Full cluster publish.** `CurrentConfigSnapshot` carries every rule, group and category, so
  one drifted stored rule makes every full publish fail. The fleet stays on its last version
  while local edits continue on the Control Plane.
- **Import and rollback.** A merge import judges the untouched live rules too, and a rollback
  whose version has no rules section keeps and judges the live ones. Both are refused while any
  drifted rule exists.
- **What still works.** A draft commit judges only rules it adds or re-points, so it still
  succeeds. A single-rule edit of the drifted rule itself is refused until its reference is
  fixed.
- **Re-evaluation.** The log line is re-evaluated only on arm, a view swap or a SIGHUP reload.
  It is never re-evaluated on a community-DB change, a category edit, an import, a rollback or a
  DP apply. The gauge and the row are computed on read, so they are always current.

### Corrected with this proposal (decision-independent)

Refusals of these three kinds:

- a full publish;
- an address publish;
- an HA epoch commit.

When the refusal comes from the reference graph, each paged `config_snapshot_rejected` with the
size gates' advice, "reduce the oversized collection". That sends the operator after the wrong
cause. They now name the dangling reference and say to fix it, remove it or restore what it
names (`refGraphRejectRemedy`, `publish_reject_remedy_test.go`). Size refusals keep their
advice.

## Why today's combination is the worst of both

- At the rule, drift is fail-open. A Drop rule quietly stops dropping.
- At the fleet, drift is fail-stuck:
  - every publish, import and rollback is refused;
  - HA promotion can be refused;
  - Data Planes on another feed generation stop taking any configuration.
- The integrity gate meant to stop a rule that "silently stops matching" from reaching the fleet
  cannot stop the drift itself, because the drift happens on every node independently. It only
  freezes everything else, including unrelated security changes.
- The one case the operator most needs to see (finding 2) is the one the reporter misses.

## Options

### Drift at the rule (question 1)

- **D-a. Keep "matches nothing, reported"** (today; POL-008's posture for stored rules).
  - Predictable, and the same everywhere.
  - Fail-open for Drop rules, which is acceptable only if the report is complete and loud.
- **D-b. Fail closed.** A drifted rule matches every request its other conditions match.
  - A Drop rule then blocks all of that traffic; an Allow rule allows it.
  - The blast radius follows the feed, not the operator, and it is symmetric in the wrong
    direction for Allow rules. Not recommended.
- **D-c. Refuse the change that causes drift.**
  - Possible for operator doors (override, category delete), with a structured error like the
    object-reference gate.
  - Not possible for the signed feed: refusing an activation blocks security updates.
  - Useful only as a complement.

### Drift at the fleet

- **F-a. Judge only what a candidate changes.**
  - A full publish, import or rollback judges references the candidate adds or re-points,
    exactly as the draft commit already does (`validateChangedCandidateRefs`).
  - A reference inherited unchanged is reported, not refused.
  - Integrity for new references is unchanged.
- **F-b. Exempt the reference graph from the content-unchanged epoch restamp.**
  - That commit changes only the epoch. Its content passed every gate when it was committed.
  - The epoch kind is already exempt from Gate 0, and "the exemption is listed, never inferred",
    so this is one more listed exemption.
- **F-c. Keep** (today).

### Closure (question 2)

- **C-a. The Data Plane judges structural edges only.**
  - Structural edges are rule↔group, rule↔profile and rule↔file-profile; both sides travel in
    the snapshot.
  - Category-name edges are left to the Control Plane, which judged them at publish. A name
    that does not resolve locally is reported through the same reporter and matches nothing
    until that node's feed catches up.
  - No wire change.
- **C-b. Wire field.**
  - The snapshot carries the Control Plane's resolvable set or feed generation, and the Data
    Plane accepts names the Control Plane resolved.
  - More precise, but a wire and compatibility change.
- **C-c. Keep** (today): the fleet partitions by feed generation.

## Recommendation

**D-a + F-a + F-b + C-a, plus complete reporting:**

1. Keep evaluation as it is: a drifted reference matches nothing.
2. Make the report complete:
   - The reporter covers group members.
   - The log is re-evaluated on every authority change, including community DB, category edits,
     imports, rollbacks and DP applies.
   - A webhook alert (`policy_reference_unresolved`) fires when the count leaves zero.
   - The diagnostics row names group members.
3. Stop drift from freezing the fleet: F-a for full publish, import and rollback.
4. Stop drift from blocking HA: F-b. This is the most urgent item; it is an availability
   defect, not a policy-semantics one.
5. Let Data Planes apply what the Control Plane validated: C-a.

**What it costs in security:** a drifted Drop rule stays fail-open, which is today's evaluation
behaviour. The change is that the operator is told loudly and immediately, instead of learning
from a frozen fleet. No new reference can be introduced unresolved: write-time POL-008 and F-a's
changed-reference check both still refuse it.

## Slices

Each slice lands independently.

1. **HA unblock (F-b). Done (decision 4).** `validatePublishCandidate` runs the epoch restamp
   through `validateRestampedSnapshot`: every content gate except the reference graph. The
   characterization test flipped deliberately, and a fenced promote after drift is tested end
   to end. A full or address publish still takes the graph.
2. **Reporting.** Group members, re-evaluation hooks, the alert and the row text.
3. **Fleet unfreeze (F-a).** Shared with the draft commit's changed-reference rule.
4. **Closure (C-a).** Data Plane category edges become reported, not refused.

## Open owner decisions

1. Evaluation of a drifted reference: keep "matches nothing, reported" (recommended), or fail
   closed?
2. Add the `policy_reference_unresolved` webhook alert (recommended: yes)?
3. Bulk doors: judge only references a candidate introduces or changes (recommended), or every
   reference (today)?
4. Exempt the reference graph from the content-unchanged epoch restamp (recommended: yes,
   first)? **Decided 2026-12-05: yes. Slice 1 implements it.**
5. Closure: should Data Planes leave category names to the Control Plane and report them locally
   (recommended; no wire change), take a wire field, or keep refusing?
