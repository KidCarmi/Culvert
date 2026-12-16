# Seeded configuration adoption (CLU-010)

Status: implemented on `claude/focused-galileo-ctz5o8-adopt` (stacked on the
CLU-010 W-RC2b/RC2c stack). Contract: `CLU-010` in
[contracts/registry.yaml](../../contracts/registry.yaml), amended.

## Owner decision

> YAML-seeded configuration must not automatically become fleet authority.
> Design an explicit adoption mechanism with persistence, provenance and
> backward compatibility.

## Where seeded lists come from today (RC2c baseline)

CLU-010 gives every data-plane list carried in `ConfigSnapshot` an authority
bit (`emptyAuth` / `allowlistAuth`). An unproven list is never written to its
file (R2) and is captured for the fleet as absent (`wireList`), so data planes
keep their copy. Only a parsed file or a CHANGE in this process proves a list
(R1).

| Wire field | Seed | Source | RC2c authority after seeding |
| --- | --- | --- | --- |
| `url_categories` | `urlcat.Load` on a missing file, plus UT1 names | binary | unproven |
| `decryption_profiles` | `seedDefaultDecryptionProfiles` (recommended-h2) on first run | binary | unproven |
| `file_profiles` | `FileProfileStore.Load` on a missing file | binary | unproven |
| `threat_domain_allowlist` | threat feed defaults when the database holds no list | binary | unproven |
| `file_block_extensions` | `SeedDefaults(DefaultBlockedExts)` | binary | unproven |
| `file_block_extensions` | `file_block.extensions` in config.yaml (`Add` per entry) | YAML | **proven** |
| `ssl_bypass_patterns` | `ssl_bypass_patterns` in config.yaml (`Set` + `Save`) | YAML | **proven, persisted** |
| `dpi_patterns` | `content_scan_patterns` in config.yaml (`Set` + `Save`) | YAML | **proven** |
| `rewrite_rules` | `rewrite` in config.yaml (`publishRewriteRules`) | YAML | **proven** |

The contract recorded the YAML rows as "keep their current behaviour, pending
an owner decision". The decision above settles them.

## Design

### 1. YAML seeds are seeds

The YAML seeds of SSL-bypass patterns, DPI patterns and configured file-block
extensions now install through each owner's seed entry point (`Seed`,
`SeedDefaults`), which never proves the list and never writes it. The startup
loaders no longer call `Save` after seeding. Every start re-seeds the same
list from the same configuration, so nothing is lost on restart; a restart
with a changed configuration seeds the new list (still unproven). The seed is
installed only where it always was: over an empty list (a missing file, or a
parsed empty one that the YAML has always replaced at start-up). The seed then
describes memory, so the list is unproven even when the empty file it
replaced parsed. Any operator change proves the list as before.

Behaviour this changes: a control plane whose only source for one of these
lists is its YAML stops publishing it until an operator adopts it (data planes
keep their copy: an absent field is never a wipe). A file written by an
earlier build from the YAML seed parses as proven and stays authority, as a
binary seed file from an earlier build does (`LegacySeedFilesStayAuthoritative`).

Deferred: YAML `rewrite` rules. The rewrite set is owned by
`admin_settings.json` with the 2D-C identity ledger
(`rewrite_seed_identities`); making its seed unproven needs R1 equality across
seeded identities, a change to `recordRewriteSlice` (every full settings save
stamps `rewrite_rules_saved` for a non-empty set) and to
`installRewriteRulesDurable` (import/rollback). It stays proven at seed, as a
named exception in CLU-010, until that owner work is scheduled.

### 2. Explicit adoption

`POST /api/cluster/seeded-lists/adopt` (admin) makes ONE currently-unproven
seeded list fleet authority, as it stands:

```json
{"list": "ssl_bypass_patterns", "fingerprint": "sha256:…"}
```

- The client sends the `fingerprint` it read from
  `GET /api/cluster/seeded-lists` (viewer). The owner compares it under its
  own writer lock with the fingerprint of its current contents; a mismatch is
  `409 stale_fingerprint` (with the current fingerprint), so an operator
  adopts exactly what they saw.
- The request carries no list content. The endpoint only flips authority for
  a named, already-seeded list; it is not a generic configuration mutation.
- Order (the RC2 door order): provenance record (atomic write) → owner adopt
  (prove + persist through the owner's normal durable save; a failed save rolls
  the authority back, the provenance record is rolled back, `500`, audited
  `seeded_list.adopt.unpersisted`) → `auditEvent` → `saveConfigVersion` →
  `publishClusterSettingChange` → `writeClusterSettingResult`.
- Idempotent: adopting a list that is already adopted at the same fingerprint
  answers `200` with `changed:false` and does nothing else (no audit, version
  or publish). A list that is proven for any other reason (a parsed file, an
  operator change) answers `409 already_authoritative`; a list with no seed
  answers `409 not_seeded`; an unknown list name `400`.
- Fingerprint: `sha256:` + hex SHA-256 of the canonical JSON of the contents as
  the capture would publish them (sets sorted; decryption-profile timestamps
  removed, since the seed is stamped at each start).

### 3. Provenance

`<data dir>/seeded_adoptions.json`, written with `fileutil.AtomicWrite`
(0600), schema-versioned, one record per list (the latest adoption):

```json
{"schema_version": 1, "adoptions": [
  {"list": "ssl_bypass_patterns", "source": "yaml-seed", "actor": "admin",
   "adopted_at": "2026-12-05T10:00:00Z", "fingerprint": "sha256:…",
   "persistence": "memory"}]}
```

`source` is `yaml-seed` or `builtin`, recorded by the startup loader that
installed the seed. `persistence` records how the adoption was kept, from the
store at adoption time: `file` (the adoption wrote the store's file) or
`memory` (the store kept no file). The file is loaded at start-up
(`initSeededAdoptions`, after every seeding step).

- A `file` adoption is proven on every later start by the parsed file; the
  record is provenance only and is **never replayed** — not even when the file
  and its configured path are later removed. The operator may have edited the
  list in the file after adopting it, and the missing file is the RC2c
  "missing file restored nothing" case: replaying the old seed would replace
  the fleet's later list without a fresh adoption.
- A `memory` adoption (SSL bypass without `ssl_bypass_file`, DPI without
  `content_scan_file`, a threat feed without a database) has the record as
  its only durable proof: at start-up, a record whose fingerprint equals the
  re-seeded list re-proves it in memory; a changed seed stays unproven until
  adopted again.
- Supersession: when a `memory` record meets a store that now keeps a file,
  the record is marked `superseded_at` (written durably; a failed write is
  logged, the record is still not replayed, and the next start retries). From
  then on the file carries the list's authority and later edits live there, so
  removing the file afterwards must not revive the old memory adoption. A
  superseded record is never replayed.
- A record without `persistence` is never replayed (fail toward unproven: data
  planes keep their own list).
- A fresh adoption replaces the record (clearing `superseded_at`).

Both fields are additive and optional; the schema stays version 1 (older
binaries never read the file). An unreadable provenance file is logged and
refuses further adoptions (so it is never overwritten); it re-proves nothing.

Publication observes only a completed adoption: each owner's publish
accessor takes the lock its adoption holds across assert → save → rollback
(`saveMu` for SSL bypass and DPI, `mutMu` for URL categories and decryption
profiles, `mu` for file-block extensions and file profiles, which save under
it, and the narrow `adoptMu` for the threat-feed allowlist, which is
deliberately not the feed database's `saveMu`), so a cluster snapshot never
captures an adoption whose save then fails and is taken back. The same
holds for the owner's own durable writes: SSL bypass, DPI, URL categories and
decryption profiles already serialize every save on the lock their adoption
holds, and every threat-feed database write (the sync loop, imports,
allowlist edits) takes `adoptMu`, so no ordinary save can persist
`domain_allowlist_proven` before the adoption's own write is known — a
rollback clears the authority only in memory, and a restart would otherwise
restore the rejected adoption.

Peer installs: a non-nil list in a peer's configuration snapshot (the leader's
full or delta snapshot, an HA standby bundle, a data plane's last-known-good
replay) IS the leader's authority, because the leader publishes only proven
lists and sends an unproven one as absent. The snapshot apply therefore
installs every seedable list through its owner's `...FromPeer` installer
(`SetFromPeer` for SSL bypass and DPI, `ReplaceAllCheckedFromPeer` for URL
categories, `ReplaceAllFromPeer` for decryption profiles, file profiles and
file-block extensions, `SetDomainAllowlistFromPeer` for the threat-feed
allowlist), which proves the list even when it equals this node's own
unproven seed and writes it with the following save. Otherwise an HA standby
holding the same seed as a list the leader adopted would stay unproven and,
once promoted, publish the adopted list as absent to newly joining data
planes. A local rollback or import keeps the ordinary installers, where only
a change proves (CLU-010 R1); an absent (`null`) field leaves the node's list
untouched.

The rule is not specific to seeds: every owner-authority list of the snapshot
installs through a peer installer, because the same gap opens for a list that
seeds nothing. An HA standby (or data plane) whose policy rulebase is empty
and unproven, syncing after the leader cleared its last rule, installed
`policy_rules: []` through the operator path, which proves only a change, so
the empty-over-empty install stayed unproven; once promoted it published
`policy_rules` as absent, and a data plane that missed the clear kept its
stale rules. The non-seeded owners therefore have peer installers too:
`PolicyStore.replaceAllFromPeerDurably`, `ReplaceAllFromPeer` for bandwidth
policies, node groups, category groups and category overrides,
`pac.Store.SetFromPeer` (exclusions) and `pac.ProfileStore.SetFromPeer`
(only the profile and/or pool list the snapshot carried), and
`Rewriter.SetRulesFromPeer` (`publishRewriteRulesFromPeer`). Each proves the
list whatever the node held, keeps the owner's validation (a refused policy
ruleset or override set installs and proves nothing) and persists the proof
through the owner's ordinary save (the policy file is written as `[]`; rewrite
rules reach admin settings at the promotion handover's save).
`TestClusterPeerAuthority_PromotedStandbyPublishesTheLeadersLists` drives the
promotion scenario for every owner-authority list and fails when a new list is
added without a row.

### 4. Backward compatibility

- No provenance file means no adoptions: binary seeds behave exactly as on
  RC2c. YAML seeds follow the owner decision (section 1).
- No wire change: an adopted list is captured through `wireList` like any
  proven list; an unadopted seed stays absent.
- Older binaries ignore `seeded_adoptions.json`; the files an adoption writes
  are the owners' ordinary files.

### 5. Surfaces

- API: `GET /api/cluster/seeded-lists` (viewer), `POST
  /api/cluster/seeded-lists/adopt` (admin; handler-level `requireRole`), in
  `uiRoutes`, the HA write classes (distributed: the snapshot fields it can
  prove) and `api/openapi/openapi.yaml`.
- GUI: a "Seeded configuration" panel in the Cluster view lists each seeded
  list (source, proven, entries, fingerprint, adoption provenance) with an
  Adopt action that posts the fingerprint it displayed.
- Management-surface manifest: `contracts/management-surface.yaml` is not on
  this branch's lineage (it lives on the separate msc stack). When the stacks
  meet, classify `POST /api/cluster/seeded-lists/adopt` as
  `operational_action` (RBAC and audit tests below) and `GET
  /api/cluster/seeded-lists` as `readonly_state`.
