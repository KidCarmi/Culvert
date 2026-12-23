> Evidence for `compliance/qualification.yaml`. Written by a research agent on 2026-12-23 and kept as written.
> Paths under `/tmp/` and `.claude/worktrees/` were on the machine that did the work; that raw data is not in this repository.
> Nothing here is an adoption decision: the register holds the state each item reached.

# Campaign II — URL categorization and GeoIP supplier qualification

Read date for every web source: **2026-12-23**. Code baseline: `origin/main` of KidCarmi/Culvert.
State of this work: **RESEARCHED** only. Nothing was built, benchmarked or tested; no candidate is QUALIFIED.

Labels: **VERIFIED** = authoritative page or source file read today. **UNVERIFIED** = could not be read, or taken from a third party / search snippet. **INFERRED** = follows from verified code plus verified upstream figures, but was not executed.

No supplier was contacted, no account registered, no quote requested, no dataset downloaded. Only HTML pages, licence texts, checksum/metadata files and HTTP `HEAD` requests were used.

---

## 0. Findings that need a decision or an experiment

| # | Finding | Status |
|---|---|---|
| A | UT1's official HTTPS download works today: `https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz` → 302 → `heimdall2.ut-capitole.fr`, HTTP 200, 26,650,131 bytes, `Last-Modified: Tue, 22 Dec 2026 21:55:35 GMT`. The code comment that the official endpoints are "unreliable (403/404)" is true only for the legacy `ftp.ut-capitole.fr/pub/reseau/cache/squidguard_contrib/` path (HTTP 404 today). | VERIFIED |
| B | The NethServer mirror lagged upstream at read time: MD5 of `blacklists.tar.gz` in the mirror's `MD5SUM.LST` (`705776c6…`) differs from upstream's (`3fd3a638…`). It states no licence. | VERIFIED |
| C | Eight UT1 directory names in Culvert's ingest map do not exist upstream (`streamingmedia`, `news`, `education`, `government`, `associations`, `religious`, `science`, `tracker`), so the categories Education, Government, Non-Profit and Religion receive no UT1 domains at all, and Tracking receives only `marketingware` (81 domains). `ads` exists upstream only as an alias of `publicite`; Culvert skips non-regular tar members, so Advertising is probably empty too. | VERIFIED (names) / UNVERIFIED (`ads` alias form inside the tarball) |
| D | UT1 `adult` holds 4,600,389 domains; Culvert's per-member cap is 2,000,000. Adult coverage from UT1 is therefore capped at about 43%. All other mapped categories total 989,589 and fit. | INFERRED — needs a run to confirm |
| E | 35 upstream UT1 categories are not mapped, including security-relevant ones: `doh` (3,016), `shortener` (4,566), `dynamic-dns` (2,077), `stalkerware` (525), `residential-proxies` (142), `fakenews`, `drogue`, `webmail`, `ai`. | VERIFIED |
| F | UT1 ingest never deletes: a domain UT1 removes (for example a corrected false positive) stays categorised on the node indefinitely. No integrity check beyond TLS, although upstream publishes `MD5SUM.LST`. | VERIFIED (code) |
| G | The GeoIP database is never refreshed after image build. The Dockerfile requests `dbip-country-lite-$(date +%Y-%m)`; a failed download yields a zero-byte file and a silent "GeoIP disabled" image in which country block rules never match. | VERIFIED (code) |
| H | The MMDB reader refuses any database whose `database_type` is not on a fixed list. IPinfo Lite and IP2Location LITE MMDB files are not on it, so they are not drop-in replacements; a self-built RIR database must declare a listed type and MaxMind's schema. | VERIFIED (library source) |
| I | UT1's page shows CC BY-SA 4.0, but an HTML comment on the same page carries RDF metadata naming CC BY-NC-SA 4.0 with `prohibits CommercialUse`. The visible statement, the bundled `LICENSE.pdf` and `cc-by-sa-4-0.pdf` all say BY-SA 4.0, so BY-SA governs; the stale comment is worth recording in the supplier file. | VERIFIED |

---

## Part 1 — URL categorization

### 1.1 Incumbent baseline, from code (all VERIFIED at `origin/main`)

**Sources and tiers** (`policy_hostcat.go`, `policy.go`, `urlcategories_startup.go`):

| Tier label | Source | Storage |
|---|---|---|
| `admin` | Operator-created categories (`BuiltIn=false`) in `catStore` | JSON, `<data-dir>/categories.json` (or `proxy.url_categories_file`) |
| `saas` | Signed SaaS category feed, served from an atomically published effective view; disabled by default, embedded baseline used until enabled | `<data-dir>/saas_feed/` plus admin overrides in `saas_feed/overrides.json` (added / recategorized / tombstones) |
| `community` | UT1 feed | BadgerDB v4 directory named by `-cat-feed-db` (`/data/catfeeddb` in the shipped compose and bootstrap) |
| `none` | no match | — |

Resolution order when the signed view is installed: admin-created → SaaS view → UT1. When it is not installed: the whole `catStore` taxonomy (tier `admin`) → UT1. Layer 1 always wins over UT1.

**Identifiers.** A rule refers to a category by its **name string** (`PolicyRule.DestCategory`, e.g. `"Social Media"`; `"Any"` is the wildcard). Category groups are referenced by **ID** (`DestCategoryGroupID` is authoritative; `DestCategoryGroup` is a display cache). Category comparison is case-insensitive. Any replacement supplier must therefore map into the existing names; renaming a category breaks saved policy.

**Taxonomy.**
- 6 built-in names: Social Media, Malicious, News, Streaming, Gambling, Adult.
- 21 embedded SaaS categories in `internal/urlcat/default_categories.json` (AI, Messaging, Video Conferencing, Dev Tools, Cloud Storage, Cloud Infrastructure, Marketing, CRM, Project Management, HR & Recruiting, Design, Security Tools, E-Commerce, Productivity, Analytics, Travel, Health, Legal & Compliance, Finance, Education, Automation & Integration), 16–61 hosts each. A code comment records 657 patterns across 27 categories for the shipped default.
- 28 distinct names produced by the UT1 map, seeded as empty Layer-1 entries so the GUI lists them.
- Bound: 10,000 hosts per admin category.

**UT1 mapping** (`internal/feedsync/feedsync.go`, `ut1CategoryMap`): 41 UT1 directory names → 28 Culvert names; unlisted directories are skipped. Several directories collapse into one name (`agressif`, `malware`, `phishing`, `redirector`, `warez`, `cryptojacking`, `ddos` → `Malicious`). A domain in several categories takes the last one read. Only regular tar members named `blacklists/<category>/domains` are read; the `urls` files (path-level entries) are ignored.

**Matching.**
- Layer 1: normalised host, exact match plus every suffix after a `.`; when several patterns match, the earliest-declared one wins, not the most specific.
- UT1 layer: most specific first, strip the leftmost label, stop before a bare TLD (`sub.facebook.com` → `facebook.com` → stop). Not public-suffix aware: an entry such as `co.il` would match every `.co.il` host.

**Sync.** Every 24 h (`-cat-sync-interval`, default `24h`), failure backoff capped at 2 h. Full tarball each round, no conditional request, no checksum or signature. Bounds: 512 MiB compressed, 4 GiB expanded, 2,000,000 domains per member, 4,000,000 in total. `BulkWrite` overwrites and never deletes. A failed round leaves the previous store authoritative. A damaged store is quarantined and the node boots with admin categories only.

**Default URL.** `https://raw.githubusercontent.com/NethServer/toulouse-bl-mirror/master/blacklists.tar.gz`. The `-cat-feed-url` help text still says "default: UT1 Capestat" and the package comment still names the dead `ftp.ut-capitole.fr` URL.

**What an operator can already redirect.** `-cat-feed-url` (any URL serving a tarball in UT1 layout), `-cat-feed-db` (unset = feed off), `-cat-sync-interval`, the SaaS feed URL/enable/refresh through `/api/saas-feed/settings`, and per-host overrides through `/api/saas-feed/overrides` and admin categories. There is no admin-API or UI surface for the UT1 URL; it is a start-up flag.

### 1.2 UT1 upstream (VERIFIED unless marked)

Source: `https://dsi.ut-capitole.fr/blacklists/index_en.php` (redirects to `heimdall2.ut-capitole.fr`).

- Licence, visible text: "This creation is available under un Creative Commons Contract", linked to `creativecommons.org/licenses/by-sa/4.0/`. The download directory carries `LICENSE.pdf` (the CC BY-SA 4.0 legal code) and `cc-by-sa-4-0.pdf`.
- Commercial use: "This database, often used in school, can be used with many commercial or free software."
- Intended use: "this list should not be seen as a 'to be block'. It must be seen as a 'web categorization'".
- Maintainer: Fabrice Prigent. Update rate: "I add between 50 and 300 urls per day"; "Database is renewed more or less, twice a week."
- Download: "by http : http://dsi.ut-capitole.fr/blacklists/download", "by ftp : ftp://ftp.ut-capitole.fr/blacklist/", "by rsync : rsync://ftp.ut-capitole.fr/blacklist/". HTTPS works (finding A). Format: gzip tar, per-category `domains` and `urls` files; per-category archives and `MD5SUM.LST` are published. Variants for DansGuardian, FortiGate and pfSense exist.
- Size: 67 categories listed, 5,880,581 entries in total, 4,600,389 of them `adult`. Strongest in adult, gambling (95,199), malware/phishing (~286,000 each), jobsearch (60,741). Many content categories are tiny (social_networks 716, forums 225, chat 285, financial 473).
- Israeli/Hebrew coverage: nothing stated. The list is French-maintained with several France-specific categories (`arjel`, `liste_bu`, `examen_pix`).
- Malware/phishing categories are compiled from other parties ("the great https://www.abuse.ch/", malwarehunterteam, cybercrime-tracker, ANSSI, Polish CERT). abuse.ch terms restrict commercial use (existing finding F-009); whether that restriction follows the data into UT1's CC BY-SA compilation is a legal question — UNVERIFIED.

### 1.3 NethServer mirror

Source: `https://github.com/NethServer/toulouse-bl-mirror`.

- README: "Simple Github Workflow that sync `Toulouse` blacklists for `ufdbGuard`"; a scheduled workflow compares MD5, downloads, verifies, commits. Files: `MD5SUM.LST`, `README.md`, `blacklists.tar.gz`, one workflow. No LICENSE file in the listing. VERIFIED.
- Lagging upstream at read time (finding B). VERIFIED.
- Cadence, last commit date, archived flag: **UNVERIFIED** — the GitHub API is not enabled for this session and the commits page rendered empty.
- It redistributes CC BY-SA material without the attribution and licence notice the licence asks for. That is NethServer's exposure, but Culvert points customers at it by default.

### 1.4 Share-alike: vendor mirror versus customer download

CC BY-SA 4.0 legal code (VERIFIED, quotes truncated by the fetch tool): "Share" means "to provide material to the public by any means or process that requires permission under the Licensed Rights"; attribution on sharing must retain creator identification, a notice referring to the licence, and "a URI or hyperlink to the Licensed Material to the extent reasonably practicable"; §3(b)(1): "The Adapter's License You apply must be a Creative Commons license with the same License Elements"; §4(b): "if You include all or a substantial portion of the database contents in a database" in which you hold database rights, that database is Adapted Material; §2(a)(5)(C): "You may not offer or impose any additional or different terms or conditions on" recipients.

Engineering reading, not legal advice:

| Model | Who shares | Obligations triggered |
|---|---|---|
| Customer node downloads from UT1 (today's shape, with the official URL) | Nobody redistributes; UT1 serves it | Attribution wherever categories are presented (still open as F-005). No share-alike duty on Culvert. |
| Vendor-run verbatim mirror | The vendor | Attribution, licence notice and link must accompany the copy; no added restrictions (no access terms, no DRM). Share-alike is not triggered by an unmodified copy. Adds an integrity and availability point the vendor controls. |
| Vendor-run **merged** feed (UT1 combined with Culvert's own data, remapped, signed) | The vendor | The merged database is Adapted Material and must itself be offered under CC BY-SA 4.0. Culvert's curated list would be pulled under BY-SA if merged into the same database. Keep them as separate layers — which the current architecture already does. |
| UT1 baked into the appliance image | The vendor | As for a mirror, per image. The proprietary software licence must not restrict the data. |

The mapping from UT1 names to Culvert names lives in code and is applied on the node, so it is not a shared adaptation.

### 1.5 Open alternatives

| Source | Licence (decisive words) | Vendor commercial use | Customer-side use | Mirror / redistribute | Taxonomy | IL/Hebrew | Updates | Offline | Price | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|
| **UT1, official URL** | CC BY-SA 4.0 — VERIFIED | Yes, with attribution | Yes | Yes, verbatim with notices; merged copies become BY-SA | 67 dirs, 5.88 M entries | Not stated | ~2×/week | Yes | Free | **KEEP_WITH_COMPLIANCE_CHANGES** |
| **NethServer mirror** | None stated — VERIFIED | Unclear | Unclear | No statement | Same as UT1, lagging | — | Scheduled, cadence UNVERIFIED | Yes | Free | **REJECT** as default |
| olbat/ut1-blacklists | "available to download and use under the condition of the Creative Commons BY-SA license"; "synchronized with the website once per day" — VERIFIED | As UT1 | As UT1 | As UT1 | ~60 lists, git tree not tarball | — | Daily (claimed) | Yes | Free | **REJECT** — another personal mirror, different layout |
| Shallalist | `shallalist.de` now hosts an unrelated German internet-safety guide; no blacklist download — VERIFIED. Historic non-commercial licence — UNVERIFIED | — | — | — | — | — | Dead | — | — | **REJECT** |
| hagezi/dns-blocklists | "The Lists are published under the GNU General Public License v3.0" — VERIFIED; page says some upstream inputs carry their own terms | Not addressed; "free, personal/community project" | Yes | Only under GPL-3.0 | Thematic block lists (TIF, DoH/VPN/Tor bypass, DynDNS, URL shortener, gambling, NSFW, social, piracy, NRD) | Not stated | Several builds/day | Yes | Free | **MAKE_CUSTOMER_CONFIGURABLE** (customer-selected, never bundled) |
| oisd | GPL-3.0 — VERIFIED; commercial use not addressed | Not addressed | Yes | Only under GPL-3.0 | Ads/tracking/malware, two lists | Not stated | "At least once every 24 hours" | Yes | Free | **MAKE_CUSTOMER_CONFIGURABLE** |
| StevenBlack/hosts | Repo MIT, but sources include "CC BY-NC-SA 4.0" (MVPS) and "non-commercial with attribution" (someonewhocares) — VERIFIED | Not clean | Customer's own decision | Not clean | Ads + fakenews/gambling/porn/social | Not stated | Frequent | Yes | Free | **REJECT** for vendor use |
| Cloudflare Radar categories | "Data available via Radar API endpoints is made available under the CC BY-NC 4.0 license." — VERIFIED (developers.cloudflare.com/radar/). `radar.cloudflare.com/about` returned 403 — UNVERIFIED | No (non-commercial) | Per-domain API only | No | Not read | — | — | No bulk file found | — | **REJECT** |
| Curlie (ex-DMOZ) | "licensed under a Creative Commons Attribution 3.0 Unported License"; "One of the following attributions must be included if Curlie content is used"; dumps available as CSV — VERIFIED | Yes, with attribution | Yes | Yes | Deep topical tree (size not read) | Not stated | Not stated | Yes | Free | **QUALIFY_ALTERNATIVE** — only as a seed corpus for benign content categories; freshness and coverage must be measured |
| Tranco | No licence stated for the list itself; inputs include "Cloudflare Radar … CC BY-NC 4.0" and "CrUX … CC BY-SA 4.0" — VERIFIED | Unclear, NC input | Research use | Unclear | Ranking only, 1 M domains, daily | n/a | Daily | Yes | Free | **HOLD** — acceptable as an internal benign test corpus for benchmarks, never shipped |

None of the open sources is a general-purpose categorizer. hagezi and oisd are block lists for a handful of threat and nuisance classes; only UT1 and Curlie carry broad content categories.

### 1.6 Commercial categorization providers

The product forbids per-request cloud lookups (browsing-data leak, hot-path latency), so only offline database or local-SDK delivery qualifies. Pure query APIs are rejected on architecture, not on price.

| Provider | Offline delivery | Taxonomy | Coverage claim | IL/Hebrew | Updates | OEM terms | Price | Recommendation |
|---|---|---|---|---|---|---|---|---|
| **alphaMountain** (alphamountain.ai/pricing) — VERIFIED | "Full database": local offline copy, no volume limits | 92 content categories | Not read | Not stated | Feeds of new findings | OEM, white-label or co-branded, "+ royalty" (amount unpublished) | Full database **from $150,000/yr + royalty**; category feed **$50,000–$75,000/yr + royalty**; query API from $5,524/yr (online only — not eligible) | **QUALIFY_ALTERNATIVE** — only vendor with published OEM prices |
| **zvelo** zveloDB (zvelo.com/zvelodb-url-database) — VERIFIED | Local SDK, ~1 GB or ~8 GB cache; also cloud API and data feed (daily snapshot, hourly delta) | "~500 Unique Content Categories" | "99.9%+ coverage of the ActiveWeb and over 99% accuracy" (vendor claim) | "200+ languages"; Hebrew not named | Daily and real-time | Not published | **QUOTE_REQUIRED** | **QUALIFY_ALTERNATIVE** — confirm the SDK works with no cloud fallback |
| **NetSTAR** (netstar.ai) — VERIFIED | "Local SDK" on-premises with full database, "offline setups"; also hybrid and cloud | Own taxonomy, IAB or partner-defined; count not stated | "1.8B+ global endpoints", "275+ OEM partners" (vendor claims) | Not stated | Feeds "as often as every 5 minutes" | Not published | **QUOTE_REQUIRED** | **QUALIFY_ALTERNATIVE** |
| **Data443 / Cyren** Web Security Engine (data443.com) — VERIFIED | "SDK, cloud API, daemon, and container"; fully offline operation not stated | "82 categories including 8 for web threats" | "over 99% of the top 1 million most popular websites" (vendor claim) | Not stated | "often every few seconds" (implies cloud) | Not published | **QUOTE_REQUIRED** | **HOLD** — offline mode unproven; ownership changed through bankruptcy |
| **OpenText BrightCloud** (brightcloud.com now redirects to opentext.com) — VERIFIED only that "SDKs and APIs" and "OEM and service provider product lines" exist | Local-database mode not stated on the page — UNVERIFIED | Not stated | "billions of URLs" | Not stated | Not stated | Not published | **QUOTE_REQUIRED** | **HOLD** — data sheet not read |
| **Klazify** | `klazify.com/pricing` returned HTTP 403 — UNVERIFIED. Known as a per-request API | — | — | — | — | — | UNVERIFIED | **REJECT** (cloud lookup only) |
| WHOIS-type lookup APIs (Whoxy and similar) | Not researched in depth; per-query cloud services, not categorizers | — | — | — | — | — | — | **REJECT** on architecture |

No provider states Israeli or Hebrew coverage on a public page. That has to be measured on a test corpus during qualification, not taken from a brochure.

### 1.7 Recommendation — categorization

1. **UT1: KEEP_WITH_COMPLIANCE_CHANGES.** Change the default URL to the official HTTPS source, show the attribution, correct the stale flag help and comments, and verify the archive against `MD5SUM.LST` (integrity against corruption only; it is served from the same host).
2. **NethServer mirror: REJECT** as the default supply path. `-cat-feed-url` keeps it reachable for an operator who wants it.
3. **Fix the ingest defects before comparing any alternative** (findings C, D, E, F). A candidate measured against today's baseline would be compared with a UT1 feed that drops more than half of its largest category and ingests nothing for four mapped categories. These are proposed changes to production behaviour and need the owner's approval; none was made.
4. **Commercial feed: QUALIFY_ALTERNATIVE**, alphaMountain, zvelo and NetSTAR as the offline-capable shortlist. This is the only route to a materially larger taxonomy and to measured Hebrew/Israeli coverage. It would be a KEEP_WITH_COMMERCIAL_LICENSE addition beside UT1, not a replacement, until a measured comparison exists.
5. **hagezi / oisd: MAKE_CUSTOMER_CONFIGURABLE** as optional customer-selected lists; GPL-3.0 data must not be bundled or merged into a Culvert-distributed feed.
6. A vendor-signed mirror is workable under CC BY-SA if it stays verbatim and carries the notices; a merged feed would place the result under BY-SA.

---

## Part 2 — GeoIP

### 2.1 Incumbent baseline, from code (all VERIFIED at `origin/main`)

- **Reader:** `github.com/oschwald/geoip2-golang` v1.13.0 over `maxminddb-golang` v1.13.0 (memory-mapped). Licence: ISC ("ISC License, Copyright (c) 2015, Gregory J. Oschwald").
- **Type gate:** `geoip2.Open` returns `UnknownDatabaseTypeError` unless the file's `database_type` is on a fixed list; `Country()` requires a country-capable type. Accepted country types include `DBIP-Country-Lite`, `DBIP-Country`, `GeoLite2-Country`, `GeoIP2-Country` and the City/Enterprise families. Culvert treats the open error as a failed load.
- **Lookup path:** host → `resolveHost` (shared SSRF check, 2 s DNS timeout, at most 64 concurrent resolutions) → host→IP cache (10,000 entries; 5 min positive, 30 s negative, stale up to 1 h) → `geoip.LookupByIP` → IP→country cache (50,000 entries, bulk eviction when full) → `db.Country(ip)`; returns ISO code and English name. The policy hot path uses the cached variant and does not block on DNS.
- **Absent, empty or corrupt file:** no `-geoip-db` → "GeoIP: disabled … destCountry rules will be skipped". Configured but unopenable (including the zero-byte file the Dockerfile leaves after a failed download) → logged, GeoIP disabled, start-up continues, background retry of the same path every 10 s doubling to 2 min. While disabled, destination-country rules **never match** — an enabled country block rule stops blocking. A diagnostics row names the affected rules. A memory fault on the mapped file is contained and latches GeoIP off.
- **Updates:** none after image build. `BuildTime()` exposes the database's build timestamp so staleness can be shown; the code states "Culvert never auto-refreshes this file". Runtime reload is deliberately not implemented because closing a reader that an in-flight lookup holds would crash the process (GEO-1).
- **Build:** Dockerfile `geoip` stage runs `wget https://download.db-ip.com/free/dbip-country-lite-$(date +%Y-%m).mmdb.gz`, no checksum, non-reproducible, and falls back to an empty file. The file is copied to `/app/GeoLite2-Country.mmdb`.
- **Operator-supplied database:** mount a file and set `-geoip-db <path>` or `proxy.geoip_db` (flag wins), then restart. Any MMDB whose type is on the reader's list works.
- **Attribution:** `/app/licenses/DATA-ATTRIBUTION.txt` in the image names DB-IP, links db-ip.com, names CC BY 4.0 and explains the historical file name.

### 2.2 Candidates

| Source | Licence (decisive words) | Inside an appliance image | Attribution duty | Updates | IPv6 | Format / reader fit | Price | Recommendation |
|---|---|---|---|---|---|---|---|---|
| **DB-IP IP to Country Lite** (db-ip.com/db/download/ip-to-country-lite, db-ip.com/db/lite.php) — VERIFIED | "licensed under a Creative Commons Attribution 4.0 International License" | Yes | "provided you give attribution to DB-IP.com for the data"; for web applications a "link back to DB-IP.com on pages that display or use results from the database"; snippet `<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>` | "updated monthly" | Not stated for Lite | MMDB, type on reader list | Free | **KEEP_WITH_COMPLIANCE_CHANGES** |
| **DB-IP IP to Country (commercial)** (db-ip.com/db/ip-to-country, db-ip.com/tos.php) — VERIFIED | "licensed to a physical or legal entity for its exclusive usage"; may "not redistribute in any form, including derivative works"; "This license cannot be transfered." | **No** under the published terms; an OEM agreement would be needed — `db-ip.com/db/licensing` returned 404, OEM terms UNVERIFIED | "The commercial versions … do not require attribution" | Daily | "any IPv4 or IPv6 address" | MMDB, type on reader list | **€49.90/yr** monthly updates, **€89.90/yr** daily, per licensed entity. OEM: **QUOTE_REQUIRED** | **MAKE_CUSTOMER_CONFIGURABLE** — a customer buys and mounts it; vendor bundling needs a quote |
| **MaxMind GeoLite2** (maxmind.com/en/geolite/eula, "Updated on: February 12, 2026") — VERIFIED | "non-exclusive, non-transferable limited license" for "your own internal business purposes"; "you will not disclose the Services to any third party without notifying MaxMind … and obtaining MaxMind's prior written consent" | **No** without a paid licence | "This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com"; "cease use of and destroy … any old versions of the Services within thirty (30) days" | Not read on the EULA page | Not read | MMDB, native | Free with registration | **REJECT** for bundling; customer may mount their own copy |
| **MaxMind GeoLite commercial redistribution** (maxmind.com/en/commercial-geolite-license) — VERIFIED | "incorporate the GeoLite Databases (including updates) into a single product for one year"; "for every product you sell that incorporates the GeoLite database you must purchase an additional Commercial Redistribution License"; customers must be held to a EULA limiting use "to their own internal purposes" | Yes, per product, per year | Terms in the full agreement — not read | Included | — | MMDB, native | **GeoLite Country $5,000**; City (incl. Country and ASN) $10,000; ASN $5,000 | **HOLD** — viable paid fallback; no evidence it beats DB-IP Lite |
| **MaxMind GeoIP Country (paid)** (maxmind.com/en/geoip-product-selector) — VERIFIED | "Commercial or display use with databases requires a custom license." Self-serve covers internal use only | Custom agreement only | — | "updated every weekday" | — | MMDB, native | Not published; OEM **QUOTE_REQUIRED** (a competitor page claims $5,000/yr — UNVERIFIED) | **HOLD** |
| **IPinfo Lite** (ipinfo.io/lite, ipinfo.io/developers/ipinfo-lite-database) — VERIFIED | "Released under Creative Commons Attribution-ShareAlike 4.0 International License"; "freely use and incorporate the data into commercial and non-commercial applications" | Yes with attribution; a modified or merged copy must stay BY-SA | "The only requirement is that you provide attribution to IPinfo as your data source"; suggested `IP address data powered by <a href="https://ipinfo.io">IPinfo</a>` | "Data updates every 24 hours" | "for IPv4 and IPv6 addresses" | MMDB 22.7 MB, **own schema and type — current reader refuses it**; download uses a token | Free; OEM (ipinfo.io/enterprise/oem-licensing) **QUOTE_REQUIRED** | **QUALIFY_ALTERNATIVE** — daily data, also carries ASN; needs a reader change and an accuracy comparison |
| **IP2Location LITE DB1** (lite.ip2location.com/database/db1-ip-country, /terms-of-use v1.1) — VERIFIED | DB1 is "free for personal or commercial use" under CC BY-SA 4.0; the other LITE databases fall under a separate agreement that allows bundling only in BIN format | Yes with attribution (BY-SA) | "[Product Name] uses the IP2Location LITE database for IP geolocation" with a link to ip2location.com | Twice monthly on the page (15 Dec 2026, next 1 Jan 2027) | Available | BIN, CSV, CIDR, MMDB 16 MB; MMDB type not on reader list — UNVERIFIED which type string it carries; account needed to download | Free | **HOLD** — no advantage over DB-IP Lite or IPinfo Lite |
| **RIR delegated statistics** (self-built) — VERIFIED | APNIC: "freely available for download and use on the condition that APNIC will not be held responsible for any loss or damage". RIPE format spec: "world-readable", no licence text. NRO and ARIN pages state no terms for the files | Likely yes; no licence text to cite for four of five RIRs. LACNIC and AFRINIC terms not read — UNVERIFIED | None stated | "produced daily" | Yes (IPv4, IPv6, ASN records) | Text; Culvert would have to build an MMDB with a listed type | Free, plus build and maintenance cost | **REJECT** as the primary source; **HOLD** as an offline last-resort fallback |
| ipapi / ipgeolocation.io | Not researched: offline database terms not read — UNVERIFIED | — | — | — | — | — | — | **HOLD** (no evidence) |

RIR accuracy limit, in the RIRs' own words: APNIC — "It is not intended that these reports be considered as an authoritative statement of the location in which any specific resource may currently be in use"; the `cc` field is the "ISO 3166 2-letter code of the organisation to which the allocation or assignment was made". RIPE — "it is not specified whether this is the country where the IP addresses are used", and the field includes non-country values `{AP,EU,UK}`. A self-built database would place cloud, CDN and multinational address space in the registrant's country, which is the traffic a secure web gateway sees most.

DB-IP's own page gives the Lite edition 711,243 records and an "accuracy index" of 81 against 1,166,363 records and 93 for the commercial edition ("an internal measurement of location accuracy"; "a subset of the full database with reduced accuracy"). That is the supplier's own statement that the bundled data is the weaker tier.

### 2.3 Recommendation — GeoIP

1. **DB-IP Lite: KEEP_WITH_COMPLIANCE_CHANGES.** The licence allows bundling, the attribution file already ships, and the reader accepts the file. Open items: show the attribution (with link) where the admin UI displays country results, since DB-IP asks for a link on pages that use the data; make the build fail, or at least report loudly, when the download fails; pin and checksum the downloaded edition.
2. **Staleness is the real gap.** An appliance keeps the build-month database for its whole life. Options to qualify: ship a fresh database with each release (already implicit), or add an operator-triggered update, which first needs the reader-lifetime work GEO-1 describes. No change was made.
3. **Customer-supplied database: MAKE_CUSTOMER_CONFIGURABLE (already true).** Document that a customer may mount DB-IP commercial (€49.90–€89.90/yr under their own licence) or their own MaxMind file at `-geoip-db`.
4. **IPinfo Lite: QUALIFY_ALTERNATIVE.** Daily updates and explicit IPv4/IPv6 coverage, with commercial use stated in plain words, but CC BY-SA, a token-gated download and a schema the current reader rejects. Qualification needs a reader PoC and a measured country-agreement comparison against DB-IP Lite and a paid reference.
5. **MaxMind: REJECT** free GeoLite2 for bundling; **HOLD** the $5,000/yr-per-product GeoLite redistribution licence as a paid fallback.
6. **RIR-derived database: REJECT** as primary on accuracy grounds.

---

## 3. Could not reach / UNVERIFIED

- GitHub API for `NethServer/toulouse-bl-mirror` (not enabled for this session) and its commits page (rendered empty): cadence, last commit, archived flag.
- `db-ip.com/db/licensing` (404): DB-IP OEM/redistribution terms and price.
- `radar.cloudflare.com/about` and `radar.cloudflare.com/` (403); `developers.cloudflare.com/radar/concepts/domain-categories/` (404).
- `klazify.com/pricing` (403).
- BrightCloud data sheet (site redirects to a generic OpenText page).
- MaxMind paid GeoIP Country list price and OEM terms; full Commercial GeoLite License Agreement text.
- LACNIC and AFRINIC statistics terms; ipapi / ipgeolocation.io offline terms.
- Contents of the UT1 tarball (not downloaded): whether `ads` is a symlink, member order, and the real effect of the 2,000,000 per-member cap.
- Any Israeli/Hebrew coverage figure — no supplier publishes one.
- All coverage and accuracy figures from commercial vendors are their own marketing claims.

## 4. Sources

- https://dsi.ut-capitole.fr/blacklists/index_en.php (→ https://heimdall2.ut-capitole.fr/blacklists/index_en.php)
- https://heimdall2.ut-capitole.fr/blacklists/download/ , `/MD5SUM.LST`, `/LICENSE.pdf`, `/global_usage`
- https://github.com/NethServer/toulouse-bl-mirror ; https://raw.githubusercontent.com/NethServer/toulouse-bl-mirror/master/MD5SUM.LST
- https://github.com/olbat/ut1-blacklists
- https://creativecommons.org/licenses/by-sa/4.0/legalcode.en
- https://www.shallalist.de/
- https://github.com/hagezi/dns-blocklists ; https://oisd.nl/faq ; https://github.com/StevenBlack/hosts
- https://tranco-list.eu/ ; https://curlie.org/docs/en/license.html ; https://curlie.org/docs/en/rdf.html
- https://developers.cloudflare.com/radar/
- https://www.alphamountain.ai/pricing/ ; https://zvelo.com/zvelodb-url-database/ ; https://netstar.ai/ ; https://data443.com/cyren-web-security-engine/ ; https://www.opentext.com/products/threat-intelligence
- https://db-ip.com/db/download/ip-to-country-lite ; https://db-ip.com/db/lite.php ; https://db-ip.com/db/ip-to-country ; https://db-ip.com/tos.php
- https://www.maxmind.com/en/geolite/eula ; https://www.maxmind.com/en/commercial-geolite-license ; https://www.maxmind.com/en/geoip-product-selector ; https://www.maxmind.com/en/geoip-databases ; https://support.maxmind.com/hc/en-us/articles/4408928143643 ; https://support.maxmind.com/hc/en-us/articles/8416156074011
- https://ipinfo.io/lite ; https://ipinfo.io/developers/ipinfo-lite-database ; https://ipinfo.io/enterprise/oem-licensing
- https://lite.ip2location.com/terms-of-use ; https://lite.ip2location.com/database/db1-ip-country
- https://www.nro.net/about/rirs/statistics/ ; https://ftp.apnic.net/stats/apnic/README.TXT ; https://ftp.ripe.net/pub/stats/ripencc/RIR-Statistics-Exchange-Format.txt ; https://www.arin.net/reference/research/statistics/nro_stats/
- Code at `origin/main`: `internal/feedsync/feedsync.go`, `urlcategories_startup.go`, `urlcategories_startup_config.go`, `policy_hostcat.go`, `policy.go`, `internal/urlcat/urlcat.go`, `internal/urlcat/default_categories.json`, `internal/catdb/catdb.go`, `internal/geoip/geoip.go`, `internal/geoip/deferred.go`, `geoip.go`, `geoip_startup.go`, `geoip_load_retry.go`, `Dockerfile`, `compliance/notices/DATA-ATTRIBUTION.txt`, `compliance/suppliers.yaml`; library source `geoip2-golang@v1.13.0/reader.go`.
