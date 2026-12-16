# Policy lifecycle verification matrix

Status of the policy and proxy-authentication security boundary across its whole lifecycle, as
measured on the integrated candidate of the 2026-11-29 policy-integrity campaign (branch
`claude/admiring-goodall-s4lsds`, rebased on main `90ce22c`). Rows closed after that measurement by
#2214 (POL-007) and #2215 (POL-008) were updated on 2026-12-04 and cite the merged tests. Every row names its evidence; a row
without executable evidence is never marked better than ASSUMED.

| Status | Meaning |
|---|---|
| **VERIFIED** | An oracle that does not share the implementation under test (independent reference model, differential against a separately written path, or a generated property through the public API), exercised on this candidate, with a negative control showing it can fail. |
| **TESTED** | Executable tests pass on this candidate, but the oracle shares implementation, or the input space is a hand-picked set. Negative controls are noted where they exist. |
| **ASSUMED** | Relied on and reasoned from code; no executable evidence in this campaign. |
| **UNRESOLVED** | A known gap, open contract question, or reproduced defect without a merged fix. |
| **N/A** | Does not apply to this boundary. |

Agreement between two components that call the same code (for example HTTP and SOCKS5 through the
one credential resolver) is evidence of **wiring**, not of the shared code's correctness. Such rows
are TESTED unless an independent oracle also exists.

## 1. Administrative intent and API validation

| Property | Status | Evidence |
|---|---|---|
| Every door runs the one shared per-rule check and uniqueness check (POL-006) | TESTED | POL-006's 21 registered tests (main) |
| A ruleset holding a rule the build cannot enforce is refused whole (POL-005) | TESTED | POL-005 registered tests (main); #2029's harness broke on exactly this gate, which is how its widening was noticed |
| `PUT ?priority=` without a body priority keeps the stored slot | TESTED | `TestPolicyTies_PutByPriorityWithoutBodyPriorityKeepsStoredSlot` (#2165) |
| A category host typed with a trailing dot means the same host everywhere | VERIFIED (consequence) | `TestPatternKey_ClassificationCoversMembership` (3,000 generated taxonomies + control) and the door-to-wire tests in #2164 |
| A new priority tie is refused at the draft commit and at a replace import at priority 0 | TESTED | POL-006 amended: `TestPolicyTies_DraftCommitRefusesNewTieButKeepsInheritedOne`, `TestPolicyTies_ReplaceImportRefusesTieAtAnyPriority`, `TestValidateVerbatimPriorities` (five mutants of `validateVerbatimPriorities` and its two call sites each fail them); merge import unchanged (`TestPolicyTies_MergeImportStillAssignsFreePriorities`) |
| A reserved `Any` case variant is refused when a category of that name exists; categories named `ANY` are refused | TESTED | POL-008 (#2215): `TestPOL008_PreexistingAnyCategoryKeepsTodaysBehaviour`, `TestPOL008_ReservedCategoryNameRefusedAtCreation`, `TestPOL008_ImportDoorsRefuseReservedAnyVariant` (negative control: removing the check from `checkRuleIngress` fails them) |
| A staged rule whose category disappears before the draft commit is refused at commit | TESTED | POL-008 (#2215): `TestPOL008_DraftCommitRefusedAfterReferencedClassDisappears` |
| A non-canonical default action is reported at every door | TESTED | POL-007 (#2214): admin settings, rollback, import (preview and commit) and snapshot tests; enforcement stays fail-closed (row 5.4) |

## 2. Persistence, import, export and rollback

| Property | Status | Evidence |
|---|---|---|
| A rulebase saved by one store and loaded by a fresh one decides identically | VERIFIED | `reload` path of `test/policy-pathdiff` (25,000 requests, 0 splits) |
| Export, then replace-import, restores rules, IDs, order, default action and decisions | TESTED | `TestPolicyTies_ExportReplaceImportRoundTrips` |
| Stored ties keep their order across load, rollback and CP snapshot | TESTED | `TestPolicyTieOrder_LoadUnsortedTiedFileKeepsStoredOrder`, `..._ReplaceAllAndSnapshotKeepTieOrder` (fail under `sort.Slice`) |
| The proxy-authentication posture marker is on no config surface and is merged monotonically by restore (AUTH-006) | TESTED | #2060's restore matrix and marker tests |
| A non-canonical stored default action written back verbatim until an explicit set | TESTED | POL-007 (#2214): `TestAdminSettingsDefaultAction_UnrelatedSaveKeepsRawValue` |

## 3. Policy compilation and publication

| Property | Status | Evidence |
|---|---|---|
| ReplaceAll / UpdateByID / DeleteByID sequences publish what the model predicts | VERIFIED | #2166 `publication_sequence` (410 comparisons, independent model) |
| A reader never sees a half-published snapshot | TESTED | #2166 `SnapshotAtomicity` under `-race` |
| Equal priorities evaluate in stored order (POL-001 amended) | VERIFIED where it must equal the old sort; TESTED for ties | differential against the old comparator (sorted inputs, n ≤ 12); `TestPolicyTieOrder_TiedDropStoredFirstDecides` (Drop stored first won 7/40 layouts on main) |
| A stored rule whose category stops resolving after it was written (drift) matches nothing; a drifted Drop rule fails open (POL-902 open) | UNRESOLVED (open contract question; behaviour reproduced) | `TestPOL902_DriftedRuleMatchesNothing` pins today's behaviour; decision pending, `roadmap/POL-902-CATEGORY-DRIFT-PROPOSAL.md` |
| Drift is reported wherever it refuses a bulk door | UNRESOLVED (reproduced: fails) | a group that lost a member is not reported yet refuses every snapshot (`TestPOL902_GroupMemberDriftIsUnreportedButRefusesBulkDoors`) |
| Drift cannot block a fenced HA transition | TESTED | owner decision 4: the content-unchanged epoch restamp is exempt from the reference graph; a fenced promote after drift leads with its epoch servable and pages nothing, and a full publish is still refused (`TestPOL902_DriftDoesNotRefuseTheEpochRestamp`, `TestPOL902_FencedPromotionSurvivesCategoryDrift`) |
| A Data Plane accepts what its Control Plane validated | UNRESOLVED (POL-902 question 2; reproduced: fails) | a DP on another view generation refuses the snapshot (`TestPOL902_DataPlaneJudgesAgainstItsOwnAuthorities`) |
| Category membership ⊆ classification, per tier (the category-group short-circuit's premise) | VERIFIED (store tier) / ASSUMED (view and community tiers) | property test with control (#2164); view/community consistency reasoned from code |
| The armed effective view and the store tier normalise hosts identically (IDN, whitespace) | TESTED | Reproduced as a fail-open, then fixed: the store keyed patterns `ToLower(TrimSuffix(h,"."))` while requests and the view use `hostutil.NormalizeHost(TrimSpace(h))`, so a Unicode or padded pattern was dead and a Block rule over it enforced nothing. `patternKey` now uses the view's form. `TestCategoryRule_IDNAndPaddedPatternsAreEnforced` (store and armed view), `TestCategoryTiers_BuiltInStoreAgreesWithArmedView` (cross-tier differential), `TestPatternKey_EveryWriteDoorMatchesCanonically` (New, ReplaceAll, Set, Load, AddHost) |

## 4. Identity and request context

| Property | Status | Evidence |
|---|---|---|
| One credential is one principal on HTTP and SOCKS5 | TESTED (wiring) | `TestSOCKS5Identity_SharedResolverEqualsHTTPBasic`, `TestProxyCredentialParity_*`; same resolver by design |
| ...against a real directory | TESTED | `test/socks5-e2e` with a real LDAP server process: 162/162 rows, mutant e (identity dropped) CAUGHT |
| The admin-console credential authenticates neither listener (AUTH-005) | TESTED + mutation | parity row and direct HTTP assertion; e2e A2 on both listeners; mutant c CAUGHT on both |
| OIDC/SAML tokens never authenticate SOCKS5 | TESTED | #2045 identity tests (`provider_not_supported_for_socks5`) |
| Once established, the posture never lowers; it is opened before any activation | TESTED | #2060 ratchet tests; `TestStartupSequence_PhasesNeverGoBackwards` pins `initProxyAuthPosture` before `initLegacyAuthProviders` and `initUIAccessPolicy` (fails when moved) |
| The request log lets an operator replay a group-based decision | UNRESOLVED | pathdiff observation 6: groups are not logged |

## 5. Canonical evaluation

| Property | Status | Evidence |
|---|---|---|
| Enabled rules in priority order, first match decides (R1–R14) | VERIFIED | #2166: 96,000 random + 4,510 grid comparisons, 0 mismatches, stdlib-only model |
| The five entry paths name the same deciding rule | VERIFIED | pathdiff: 125,000 path decisions, 0 decision splits, mutation campaign 12/15 killed |
| A category-group rule decides like the OR of its member categories | TESTED | #2164 door-level test with an independent membership oracle (trailing-dot shape); `categorygroup_membership_test.go` (main) |
| Default action spellings other than exact `allow` apply deny (5.4) | VERIFIED (fail-closed) | #2166 R15: every spelling → deny; reporting is TESTED (POL-007, #2214) |
| Ties (R2), malformed/zoned source IPs (R6), unresolved categories (R12) | UNRESOLVED (model Unspecified) | reported, never asserted, by #2166 |

## 6. Protocol-specific enforcement

| Property | Status | Evidence |
|---|---|---|
| SOCKS5 enforce decides like CONNECT for the same principal and destination | VERIFIED | pathdiff SOCKS5 observer: 18,054 requests decided by both, 0 splits, 0 refusal asymmetries, fault control 0→584; #2046 parity harness |
| SOCKS5 applies blocklist → threat feed → plugin in the CONNECT order | TESTED + mutation | #2046 differential; e2e T1; mutant a CAUGHT |
| An Allow rule that requires inspection is refused on SOCKS5, never tunnelled uninspected | TESTED + mutation | #2045; e2e P5 verifies the CONNECT leaf chains to Culvert's CA; mutant b CAUGHT |
| A SOCKS5 DOMAIN spelled with URL syntax or numeric IPv4 never reaches a denied destination | TESTED | `TestSOCKS5RawDomainSpelling_NeverReachesABlockedDestination` (with reach control) |
| SOCKS5 applies the blocklist and plugins to an IPv6 (ATYP 0x04) destination, and dials it bracketed once | TESTED | `TestSOCKS5IPv6_BlocklistMatchesTheBareAddress`, `TestSOCKS5IPv6_DialTargetIsBracketedOnce` (#2169; both fail on main) |
| SOCKS5 refuses zoned IPv6 in the DOMAIN form (#2055) | TESTED | `TestZonedIPv6Dest_SOCKS5DomainFormRefused`, which fails if #2045's extracted gate drops main's check (integration hazard found and closed) |
| The SOCKS5 posture disclosure states the enforced posture | TESTED | `TestSOCKS5PolicyPosture_RowStatesEnforcedPosture` (was `_DerivedFromInstalledMode`, which failed 7 ways on #2033's code, while shadow existed) |
| SOCKS5 always enforces the active access policy (no setting bypasses it) | TESTED + mutation | SWG-901 `amended` (shadow retired): `TestSOCKS5PolicyMode_DefaultEnforces`, `TestSOCKS5PolicyMode_ConfigKey`, `TestSOCKS5PolicyMode_ShadowRetiredAtLoad`, `TestSOCKS5Policy_NoListenerWideBypass`; e2e enforce rows run with the key absent and E0a/E0b start the binary with `legacy`/`shadow` (`results/2026-12-05-shadow-retired.md`); mutants f-shadow-accepted and g-legacy-accepted CAUGHT |
| A plain-HTTP WebSocket upgrade never forwards `Proxy-Authorization` to the origin | TESTED | real sockets, origin records headers; fails with the fix reverted (#2035) |
| A WebSocket upgrade to a silent origin is bounded and released on client hang-up | TESTED | #2079 (`-race`, measured 470 goroutines → 0) |
| Zoned IPv6 reaches the same address on a host with IPv6 loopback | UNRESOLVED | pathdiff `DialAlias` LEAD: no IPv6 loopback on the recording host |

## 7. Actual network outcomes

| Property | Status | Evidence |
|---|---|---|
| Real binary, real sockets, real LDAP: Allow/Drop/Block_Page/Redirect/Inspect/default-deny/group/identity/threat, SOCKS5 vs CONNECT, enforce (the only mode), legacy and shadow refused | TESTED + mutation | `test/socks5-e2e`: 56/56 PASS, 7/7 mutants CAUGHT (`results/2026-12-05-shadow-retired.md`) |
| A category-group Deny blocks HTTP and CONNECT on the wire, origin not contacted | TESTED | `TestCategoryGroup_TrailingDotPattern_BlockedOnTheWire` (both verbs forwarded on main) |
| Allow, Redirect and Drop in the generated campaign | TESTED (table only) | pathdiff `ActionDispatch` ten-row table; the campaign generates Block_Page rules only |

## 8. Audit evidence

| Property | Status | Evidence |
|---|---|---|
| Configuration mutations audit first, then save a config version (with recorded exclusions) | ASSUMED | main's existing tests; not re-examined in this campaign |
| Posture establishment is audited as `auth.proxy_posture.established` | TESTED | #2060 |
| SOCKS5 post-auth request-log entries carry identity and auth source | TESTED | #2045; e2e request-log assertions on every P row |
| Rollback/import record a non-canonical default action | TESTED | POL-007 (#2214): `TestRollback_NoncanonicalDefaultActionWarnsInRealResponseAndAudit`, `TestImport_NoncanonicalDefaultActionIgnoredWithWarning` |

## 9. Restart, HA synchronisation and recovery

| Property | Status | Evidence |
|---|---|---|
| CP→DP carries an established posture merge-only; false/absent never lowers | TESTED | #2060 |
| Tie order survives a CP snapshot | TESTED | `TestPolicyTieOrder_ReplaceAllAndSnapshotKeepTieOrder` |
| A DP's last-good replay after a raw non-canonical admin-settings default action ends canonical on the next save | TESTED | `TestAdminSettingsDefaultAction_DPLastGoodReplayRetiresRawValue` (#2214; negative control: removing the word fence fails it) |
| Policy publication on a control plane at commit; snapshot captured inside the publish commit | TESTED | main #2096 tests; not re-examined |
| Restart with the SOCKS5 policy mode | TESTED | startup-only setting; e2e E1 asserts the enforce startup announcement with the key absent; E0a/E0b assert `legacy` and `shadow` refuse to start |

## Defects confirmed in this campaign

| # | Defect | Where reproduced | Fix | Regression test |
|---|---|---|---|---|
| D1 | `Proxy-Authorization` forwarded to the origin on plain-HTTP WebSocket upgrades | main | #2035 (existing PR) | `TestWebSocketUpgrade_DoesNotForwardProxyAuthorizationToOrigin` |
| D2 | Category-group Deny misses a trailing-dot category host (fail-open, HTTP + CONNECT) | main `90ce22c` | #2164 | three tests + property, all fail on main |
| D3 | A tied Allow can beat a Drop stored before it (unstable sort) | main `90ce22c`, 33/40 layouts | #2165 | `TestPolicyTieOrder_TiedDropStoredFirstDecides` + four #2037 tests |
| D4 | #2045's extracted SOCKS5 gate would revert #2055's zoned-IPv6 refusal | naive integration | resolved in candidate `89f1494db` (main's gate carried into the extracted function) | `TestZonedIPv6Dest_SOCKS5DomainFormRefused` |
| D5 | #2033's disclosure states a false SOCKS5 posture once #2045 lands | integration | candidate `afa1786a2` | `TestSOCKS5PolicyPosture_DerivedFromInstalledMode` (now `_RowStatesEnforcedPosture`) |
| D6–D9 | Four stale cross-PR oracles (#2035×#2048, #2046×#2048, #2047×#2048, #2060×main boot guard) | integration | candidate test commits | the corrected tests themselves, each with its negative control |
| D11 | SOCKS5 IPv6 destinations skip the blocklist and plugins; the double-bracketed dial target masked it | main `f14e0db` | #2169 | two tests, both fail on main |
| D12 | `handleWebSocket` over funlen only when #2035 and #2079 meet; `socks5Supervisor.run` over funlen after #2034 | integration / hosted reviewdog | candidate `c709d6c87` | full-tree funlen comparison against main |
| D13 | SOCKS5 RFC 1929 failure replied before accounting and logging (#2045) | hosted race shard 1 | candidate `e3c7c8db7` | `TestSOCKS5Identity_WrongPasswordFailsLikeHTTP` under shuffle |
| D14 | AUTH-005/006 test fixtures leaked a proxy provider and the posture (#2048, #2060) | deep determinism, count=2 shuffle | candidate `3ae2ee658`, `6522ac03f` | leak probe over 331 tests: 0 leakers; failing seed passes |
| D10 | #2029's harness compared against an empty store after POL-005 widened | main | #2166 | `publish()` refuses a partial publication |
