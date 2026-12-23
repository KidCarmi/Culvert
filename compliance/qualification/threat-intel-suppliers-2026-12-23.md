> Evidence for `compliance/qualification.yaml`. Written by a research agent on 2026-12-23 and kept as written.
> Paths under `/tmp/` and `.claude/worktrees/` were on the machine that did the work; that raw data is not in this repository.
> Nothing here is an adoption decision: the register holds the state each item reached.

# Threat-intelligence supplier research — phishing (A) and malware-URL (B)

Read date for every source: **2026-12-23**. State of this work: **RESEARCHED** only (nothing implemented, built, tested or qualified).

## 0. Method and limits

- Public pages only, read through a fetch tool that converts the page and extracts quotes. Quotes below are as returned by that extraction; they are short fragments, not full clauses. Before any contractual reliance, a human should re-read the linked clause in full.
- No supplier contacted, no form, no registration, no dataset or feed endpoint fetched, no endpoint probed.
- **VERIFIED** = I read the authoritative page today. **UNVERIFIED** = memory, secondary source, or page unreachable.
- No prices invented. Unpublished = `QUOTE_REQUIRED`.
- This is not legal advice; licence interpretation needs counsel.

### Pages I could not reach (items depending on them are UNVERIFIED)

| Page | Result |
|---|---|
| `https://www.spamhaus.com/product/abuse-ch-data/` | 404 (guessed URL; the real product page `…/data-access/abusech-api/` was read) |
| `https://abusech-docs.spamhaus.com/` (API reference body) | Only navigation text returned (client-rendered); changelog page was readable |
| Cisco EULA / General Terms (PhishTank "Terms of Use" target) | PDF returned, text not decodable — PhishTank's actual licence terms UNREAD |
| `https://phishtank.org/terms_of_use.php` | 301 to index page; no standalone terms page |
| `https://osint.digitalside.it/` | 503 |
| `https://www.quad9.net/service/terms` | 404 |
| `https://www.brightcloud.com/oem-solutions/...` | Redirect chain to generic OpenText product page; not followed further |
| `https://checkphish.bolster.ai/pricing` | 403 |
| Netcraft feed pages (two guessed URLs) | 404 |
| `https://phishing.army/license/` | Not fetched (home page links to it, shows no licence text) |
| Cloudflare Gateway/1.1.1.1 for Families terms | Not fetched |
| URLhaus login-gated documentation sections (export URL list) | "Login required" — not accessible without an account |

---

## 1. Headline findings

### Workstream A — phishing
1. **The incumbent's terms prohibit the current use.** OpenPhish terms (VERIFIED): "You agree not to use any part of the Services for any commercial purposes" … "including, but not limited to, security operations, threat intelligence, detection, enrichment" … "without the prior written consent of OpenPhish"; and "The Services are provided solely for your personal use." The feed page states "By using the Community Feed, you accept the Terms of Use". This reaches both the vendor shipping it as a default and an enterprise customer's appliance pulling it (security operations of a business). Having the customer download it directly does not cure it. Premium/Platinum are "Contact Us" → QUOTE_REQUIRED.
2. **Two open sources explicitly permit commercial use**: CERT Polska Warning List — "The Warning List may be used by any user for any purpose, including commercial purposes" and "Attribution of the data source is not required" (VERIFIED); Phishing.Database — MIT ("to use, copy, modify, merge, publish, distribute, sublicense, and/or sell") (VERIFIED). Neither is proven coverage-equivalent to OpenPhish; that needs a measured overlap/latency/false-positive comparison before any claim.
3. **Google Safe Browsing is not usable; Web Risk is, but only as a customer-keyed integration.** Safe Browsing: "you may not use the Safe Browsing API for commercial purposes" (VERIFIED). Web Risk: "The information returned by the Web Risk must not be redistributed." plus attribution/notice and a freshness rule (VERIFIED). Pricing is published (below).

### Workstream B — malware URLs
1. **abuse.ch's current Terms of Use (Effective 4 Nov 2025, Last Updated 21 Oct 2026, VERIFIED) restrict access to authenticated users and carve commercial use of URLhaus into a Spamhaus-managed subscription.** "Users who have completed the authentication process."; "Authenticated Users may access the Platforms for not-for-profit purposes"; commercial use of MalwareBazaar, URLhaus and ThreatFox "by companies, networks, or individuals with commercial or for- profit needs may require a paid subscription", "which will be managed by Spamhaus". The product's credential-less fetch of `/downloads/text/` is outside the documented access model.
2. **Auth-Key**: abuse.ch blog "Community First" (VERIFIED): "Starting June 30, 2025, authentication will be mandatory." URLhaus API page (VERIFIED): "Whenever you try to download a dataset or file from below, you must include your `Auth-Key` in the URL." Documented export pattern: `https://urlhaus-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY-HERE/recent.csv`. **Official docs do not state** whether the legacy `/downloads/text/` path still answers without a key, nor the HTTP status for unauthenticated requests — both UNVERIFIED and deliberately not probed.
3. **A customer's own Auth-Key does not obviously make an enterprise customer compliant.** The free tier is scoped to "not-for-profit purposes" and "volumes … reasonably expected for non-commercial or non-profit purposes". A for-profit enterprise customer falls under "may require a paid subscription". The terms do not address a vendor shipping an integration that customers key themselves; this is the single most important question to put to Spamhaus. Only Feodo Tracker, SSL Blacklist and YARAify are stated as "free to use without limitations according to Creative Commons principles (CC0)" "for both commercial and non-commercial purposes" — and Feodo's page says "Our Feodo Tracker datasets are currently empty".

---

## 2. Workstream A — candidate matrix (phishing)

Legend: Vendor = commercial use by Culvert as vendor; Cust = customer-side use with the customer's own credentials; OEM = redistribution/embedding; Deriv = transformation/derived data; Cache = caching/offline.

| # | Name | Data type | Terms URL | Vendor | Cust | OEM | Deriv | Cache / offline | Update | Format | Auth | Price | Continuity risk | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A1 | **OpenPhish Community Feed** (incumbent) | Phishing URLs | https://openphish.com/terms.html ; https://openphish.com/phishing_feeds.html | **No** without written consent (VERIFIED) | **No** for business use — "solely for your personal use" (VERIFIED) | **No** — "not to license, sell, rent, lease, transfer, assign, distribute, display, disclose" (VERIFIED) | Not addressed (VERIFIED absent) | Not addressed (VERIFIED absent) | 12 hours (VERIFIED) | Text | None; "access the Services only using the interface and instructions that OpenPhish provides" | Free | High: single small vendor, terms already forbid the use | **KEEP_WITH_COMMERCIAL_LICENSE** — data is the baseline; the free tier's terms forbid commercial/security-operations use, so it can only stay under written consent or a paid tier |
| A2 | OpenPhish Premium / Platinum | Phishing URLs + brand, IP/ASN, GeoIP, sector, SSL metadata, 30-day archive | https://openphish.com/phishing_feeds.html | With licence; "Commercial Use" is a listed feature row but per-tier value not visible (VERIFIED as far as shown) | QUOTE_REQUIRED terms | Unknown — not published | Unknown | Unknown | 5 minutes (VERIFIED) | CSV, JSON (VERIFIED) | Credentialed (details not published) | **QUOTE_REQUIRED** ("Contact Us") | Medium | QUALIFY_ALTERNATIVE — natural upgrade path preserving detection; OEM/per-appliance rights must be obtained in writing |
| A3 | PhishTank (Cisco Talos) | Community-verified phishing URLs | Footer links to Cisco EULA (unread); https://phishtank.org/faq.php ; https://phishtank.org/developer_info.php | FAQ: "Is it OK to use the API for both commercial and non-commercial uses?" — "Yes, it is OK." (VERIFIED); governing Cisco terms UNVERIFIED | Needs application key; "Without this key, you will be limited to a few downloads per day." (VERIFIED) | UNVERIFIED (Cisco terms unread) | UNVERIFIED | Hourly dumps intended for local use (VERIFIED: "updated every hour on the hour") | Hourly | Multiple (JSON/CSV/XML per memory — UNVERIFIED) | Application key in URL | Free | High: registration reported closed since 2020 and "as of June 2026 … remains closed" (Wikipedia via search — UNVERIFIED; the live index page still shows a register link) | **HOLD** — FAQ is friendly but the operative Cisco terms were unreadable and new keys may be unobtainable |
| A4 | Phishing.Database | Aggregated phishing domains/links/IPs, PyFunceble-validated | https://github.com/Phishing-Database/Phishing.Database | Yes — MIT (VERIFIED) | Yes | Yes (MIT: "distribute, sublicense, and/or sell") | Yes | Yes | "updated regularly"; data version stamp 2026-12-21 (VERIFIED) | .lst/.txt/.tar.gz with checksums | None (GitHub raw) | Free | Medium: volunteer project; MIT covers the compilation, upstream provenance of individual entries not warranted | **QUALIFY_ALTERNATIVE** — cleanest licence; must measure coverage, latency and false positives against A1 before any adoption |
| A5 | CERT Polska Warning List | Phishing/scam domains (Polish-market focus) | https://cert.pl/en/warning-list/ | Yes (VERIFIED) | Yes | Not restricted; no NASK names/logos; attribution "must not imply any cooperation, partnership, endorsement" (VERIFIED) | Not restricted | Yes; integrators "should … update every 5 minutes"; entries live 6 months, removed entries must stop being blocked (VERIFIED) | 5 min | Text, TSV, JSON, XML, adblock, hosts, RPZ, MikroTik | None | Free | Low (national CERT) | **QUALIFY_ALTERNATIVE** — explicit commercial grant; domain-level and regionally focused, so supplement not replacement |
| A6 | abuse.ch ThreatFox | IOCs (domains, URLs, IP:port) for malware; payload-delivery and C2 | https://abuse.ch/terms-of-use/ ; https://threatfox.abuse.ch/export/ | Commercial use "may require a paid subscription" via Spamhaus (VERIFIED) | Auth-Key mandatory; free only "for not-for-profit purposes" (VERIFIED) | Not granted | Restricted (§7.3: "copy, adapt, alter, translate, modify or make derivative works based on the Platforms") | IOCs older than 6 months expire (VERIFIED) | 5 min | CSV, JSON, RPZ, hostfile, Suricata, MISP | Auth-Key in URL | Free (non-profit) / QUOTE_REQUIRED | Low-medium | **HOLD** — malware-centric, export page does not mention phishing; same licence question as URLhaus |
| A7 | abuse.ch URLhaus (as phishing source) | Malware distribution URLs | see B1 | see B1 | see B1 | — | — | — | — | — | — | — | — | **REJECT** as a phishing source — wrong data type (malware delivery, not credential phishing) |
| A8 | Google Safe Browsing API | Phishing/malware/unwanted-software hash lists | https://developers.google.com/safe-browsing/terms | **No** — "you may not use the Safe Browsing API for commercial purposes" (VERIFIED) | No (same) | No | No | 30-minute freshness rule | Minutes | Hash-prefix API | API key | Free | Low | **REJECT** — non-commercial only |
| A9 | Google Cloud Web Risk | Same lists, commercial product | https://cloud.google.com/web-risk/pricing ; https://cloud.google.com/terms/service-terms §44 ; https://docs.cloud.google.com/web-risk/docs/overview | Only as an integration; "must not be redistributed" (VERIFIED) | Yes — customer's own GCP project | **No** redistribution | Not addressed | Local hash DB via Update API; list must be refreshed "before the expiration time … or within 30 minutes" (VERIFIED) → **not offline-capable** | Minutes | REST/gRPC, hash prefixes | GCP credentials | Lookup `uris.search` 0–100,000/mo free, then $0.50/1,000; Update API `threatLists.computeDiff` free, `hashes.search` $50.00/1,000 (VERIFIED) | Low | **MAKE_CUSTOMER_CONFIGURABLE** — strong coverage, published price; requires attribution + advisory notice in block pages and leaks URL/hash-prefix lookups to Google; no air-gap |
| A10 | Spamhaus DBL / Data Query Service / rsync / RPZ | Low-reputation domains incl. phishing/malware | https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/ ; https://www.spamhaus.com/product/data-query-service/ | With licence. Free mirror is "for non-commercial use by small and medium sized organisations"; commercial filter services "will require a subscription to our Datafeed Service" (VERIFIED) | With customer's own DQS key (subscription) | OEM terms not published | Not published | rsync = "Incremental synchronization … to local servers"; RPZ available (VERIFIED) | Real-time | DNS, rsync, RPZ | DQS key | "Pricing is based on users and query volume, with final costs provided after the trial." → **QUOTE_REQUIRED** | Low | **QUALIFY_ALTERNATIVE** — domain-level only; same supplier as B's commercial path, so one negotiation could cover both |
| A11 | SURBL | Domain/URI reputation (PH, MW, ABUSE, CR lists) | https://surbl.org/usage-policy/ | With licence — "Any product or service which makes use of our intelligence must have a valid SDS usage agreement." (VERIFIED) | Free FQS only for orgs with "fewer than 1,000 users or that scan fewer than 250,000 messages per day"; and free use "does not include embedding our data in any way into products or services for which a fee is charged." (VERIFIED) | Requires SDS agreement | Not published | rsync data feed (local, offline-capable between syncs) | Near real-time (UNVERIFIED) | DNS, rsync, RPZ | Per agreement | **QUOTE_REQUIRED** | Low-medium | **HOLD** — vendor embedding explicitly needs an agreement; domain-level |
| A12 | alphaMountain | URL/domain threat scores (1.0–10.0) + categories | https://www.alphamountain.ai/pricing/ ; https://www.alphamountain.ai/oem/ | Yes with licence — "Available as OEM, white label or co-branded." (VERIFIED) | Via vendor licence | Yes (OEM) — exact redistribution terms not published | Not published | Local DB copy: "Everyday lookups run on your infrastructure" ; "Batch refreshes your local DB copy in minutes, not hours." Offline not stated (VERIFIED) | Minutes | Local DB + Query API | API key | Full DB "From $150,000/yr" + royalty; Threat Feed "From $50,000 to $75,000/yr" + royalty; Query API "From $5,524/yr"; self-serve API $48–$2,580/yr (VERIFIED; "starting prices and typical ranges") | Medium (small vendor) | **QUALIFY_ALTERNATIVE** — the only candidate publishing both OEM availability and price; phishing coverage not stated on the page |
| A13 | zvelo PhishBlockList / PhishScan | Full-path phishing URLs + metadata | https://zvelo.com/phishblocklist/ | With licence; targets "UTM Vendors" (VERIFIED) | n/a | Terms not published | Not published | Local feed not described; PhishScan is a "cloud API query service" (VERIFIED) | "Real-Time Continuous Updates" | REST API | Per agreement | **QUOTE_REQUIRED** | Low-medium | **HOLD** — pending quote and offline terms |
| A14 | OpenText (Webroot) BrightCloud | Web classification/reputation, real-time anti-phishing | Page redirected; **UNVERIFIED** | With OEM licence (UNVERIFIED) | — | OEM SDK with local DB (UNVERIFIED) | — | — | — | SDK | — | **QUOTE_REQUIRED** | Low | **HOLD** — nothing verified today |
| A15 | Netcraft | Phishing/malicious URL feeds | 404 on tried URLs; **UNVERIFIED** | With licence (UNVERIFIED) | — | — | — | — | — | — | — | **QUOTE_REQUIRED** | Low | **HOLD** |
| A16 | Bolster / CheckPhish | Phishing URL verdict API | 403; **UNVERIFIED** | Unknown | — | — | — | — | — | API | key | **QUOTE_REQUIRED** | Medium | **HOLD** |
| A17 | CrowdSec blocklists / CTI | Mainly IP reputation; some blocklists | https://www.crowdsec.net/pricing | With Partnership Program — "embed CrowdSec security data into your solutions", "make commercial use of it, whether for reselling or other purposes" (VERIFIED) | Platinum Blocklists: "any number of endpoints within the company" | Via Partnership Program; partner pricing "differs from standard pricing" | Not published | "Local CTI replication" tier | — | API / lists | API key | Platinum Blocklists "Starting at $1900 /month for SMB"; IP Reputation API $49/month for 5000 queries; Local CTI replication from "$9K /month" (VERIFIED); partner price QUOTE_REQUIRED | Medium | **REJECT** for this slot — IP-centric, not a phishing-URL source |
| A18 | Phishing Army | Phishing domain blocklist | https://phishing.army/ (licence subpage not read) | UNVERIFIED (memory: CC BY-NC 4.0, i.e. non-commercial) | — | — | — | — | — | Domain list | None | Free | Medium | **HOLD** — likely NC; and it historically aggregates sources with their own restrictions (UNVERIFIED) |
| A19 | Quad9 / Cloudflare filtering DNS | DNS-layer blocking | Quad9 terms 404; Cloudflare not read — **UNVERIFIED** | Unknown | Customer can point its own resolver | No OEM grant verified | n/a | No offline | n/a | DNS | none | Free / QUOTE_REQUIRED | Low | **REJECT** as a product dependency — no OEM terms verified, verdicts are opaque, breaks policy/audit semantics and offline operation; customers may still choose their own upstream DNS |

---

## 3. Workstream B — candidate matrix (malware URLs)

| # | Name | Data type | Terms URL | Vendor | Cust | OEM | Deriv | Cache / offline | Update | Format | Auth | Price | Continuity risk | Recommendation |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | **URLhaus community** (incumbent, `/downloads/text/` without credentials) | Malware distribution URLs | https://abuse.ch/terms-of-use/ ; https://urlhaus.abuse.ch/api/ ; https://abuse.ch/blog/community-first/ | Commercial use "may require a paid subscription" managed by Spamhaus; API page: commercial users "may require a paid subscription for the enhanced abuse.ch commercial API" (VERIFIED) | Auth-Key mandatory; free only for "not-for-profit purposes" within fair-use volumes; for-profit customers fall under §4 (VERIFIED). Vendor-ships/customer-keys model **not addressed** | Not granted. Spamhaus is "the primary licensee of the abuse.ch datasets" (VERIFIED) | §7.3 bars derivative works "based on the Platforms"; AI training needs Spamhaus consent (VERIFIED) | Not addressed; "Please do not fetch it more often than every 5 minutes." (VERIFIED) | Dumps "generated every 5 minutes" (VERIFIED) | CSV, JSON, plain-text URL list, hostfile, RPZ, IDS rules, ClamAV sigs, MISP | Auth-Key in URL path: `urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv` (VERIFIED). Full list of export URLs is login-gated (not read) | Free (non-profit) / commercial QUOTE_REQUIRED | Medium: terms changed twice in 14 months; legacy path may stop answering at any time | **MAKE_CUSTOMER_CONFIGURABLE** — add an operator-supplied Auth-Key + documented export URL, keep the capability; in parallel obtain Spamhaus's written position/quote (see §5). Do not assume customer keys cure commercial use |
| B2 | abuse.ch commercial API via Spamhaus | URLhaus + ThreatFox + MalwareBazaar, "refactored on new infrastructure" | https://www.spamhaus.com/data-access/abusech-api/ ; https://abusech-docs.spamhaus.com/changelog | Yes with subscription — "As a commercial subscriber you will gain access to new and reliable APIs." (VERIFIED) | Presumably each subscriber; per-appliance model not published | **Not published** | Not published | Not published | 5 min class | REST; URL-path key supported since 28/07/2026; revocations endpoint `/urlhaus/v1/revocations` since 07/08/2026 (VERIFIED) | API key (header or URL path); JWT login | 30-day free trial; price depends on "your setup" → **QUOTE_REQUIRED** (VERIFIED) | Low | **KEEP_WITH_COMMERCIAL_LICENSE** — the only path that keeps identical data with explicit commercial rights; OEM/per-appliance terms are the open item |
| B3 | ThreatFox | IOCs incl. payload-delivery domains/URLs, C2 | https://threatfox.abuse.ch/export/ | Same as B1 | Same as B1 | No | Same | 6-month expiry | 5 min | CSV/JSON/RPZ/hostfile/Suricata/MISP | Auth-Key in URL (VERIFIED) | Same as B1 | Medium | **HOLD** — complementary; same licence gate, so decide together with B1/B2 |
| B4 | Feodo Tracker | Botnet C2 **IPs** | https://feodotracker.abuse.ch/blocklist/ ; abuse.ch ToU §3.4 | Yes — CC0, "for both commercial and non-commercial purposes" (VERIFIED) | Yes | Yes (CC0) | Yes | Yes | 5 min; refresh "at least every 15 minutes" | Text, JSON, CSV, Suricata | None documented | Free | High for value: "Our Feodo Tracker datasets are currently empty" (VERIFIED) | **REJECT** as a URLhaus replacement — IPs not URLs, and currently empty |
| B5 | SSL Blacklist (SSLBL) | Malicious TLS cert fingerprints / JA3 | abuse.ch ToU §3.4 | Yes — CC0 (VERIFIED in ToU; SSLBL page itself not read) | Yes | Yes | Yes | Yes | — | CSV | None (UNVERIFIED) | Free | Medium | **QUALIFY_ALTERNATIVE** — not a URL feed, but a CC0 signal directly usable by a TLS-inspecting proxy; additive only |
| B6 | MalwareBazaar | Malware **hashes**/samples | abuse.ch ToU | Same gate as B1 (§4.1 names it) | Auth-Key | No | — | — | — | CSV/JSON | Auth-Key | Same | Medium | **REJECT** for this slot — hash data, relevant to the AV/ClamAV path not URL filtering; licence-gated anyway |
| B7 | CISA open feeds | KEV = vulnerability catalogue | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | — | — | — | — | — | — | JSON/CSV | None | Free | Low | **REJECT** — no open URL/domain malware blocklist found on the page (VERIFIED for KEV only; AIS requires enrolment — UNVERIFIED) |
| B8 | CERT Polska Warning List | Phishing/scam domains | see A5 | Yes | Yes | Yes | Yes | Yes | 5 min | many | None | Free | Low | **QUALIFY_ALTERNATIVE** (phishing slot, not malware-URL equivalent) |
| B9 | DigitalSide OSINT (Threat-Intel) | Malware URLs/IPs/domains, MISP/STIX/CSV, squid-format lists | https://github.com/davidonzo/Threat-Intel ; site 503 | **UNVERIFIED** (LICENSE file exists, text not read; memory: MIT) | — | — | — | Retention 7–30 days (VERIFIED) | Not stated | MISP, STIX2, CSV, TAXII2, lists | None | Free | High: single maintainer; site returned 503 today | **HOLD** — licence unread, continuity weak |
| B10 | HaGeZi Threat Intelligence Feeds | Aggregated malware/phishing/scam **domains** | https://github.com/hagezi/dns-blocklists | GPL-3.0 for the lists; and "GPL-3.0 doesn't grant rights in that upstream data" — upstream terms apply (VERIFIED, paraphrase of README) | Customer may fetch itself | Redistribution only under GPL-3.0 with licence copy | GPL-3.0 copyleft on derivatives | Yes | Daily (GitHub), mirror every 4–8 h | Adblock, dnsmasq, wildcard, RPZ | None | Free | Medium | **REJECT** as a shipped default — copyleft plus unresolved upstream terms (likely includes abuse.ch/OpenPhish-class sources); a customer may add it as a custom list |
| B11 | StevenBlack hosts | Adware/malware **hosts** | https://github.com/StevenBlack/hosts | Repo MIT, but upstreams include CC BY-NC-SA 4.0 (MVPS) and "non-commercial with attribution" (someonewhocares) (VERIFIED) | Customer may fetch itself | Tainted by NC upstreams | Same | Yes | Irregular ("Last updated: December 18 2026") | hosts | None | Free | Low | **REJECT** — NC upstream components; ad/tracker oriented, weak malware-URL fidelity |
| B12 | alphaMountain Threat Feed | Risk-scored hosts/URLs | see A12 | Yes with licence | via licence | OEM available | — | Local DB | Minutes | DB + API | key | "From $50,000 to $75,000/yr" + royalty (VERIFIED) | Medium | **QUALIFY_ALTERNATIVE** — priced OEM fallback if Spamhaus terms are unworkable; equivalence unproven |
| B13 | Spamhaus DBL (rsync/RPZ/DQS) | Domains incl. malware | see A10 | With licence | With own DQS key | Not published | — | rsync local | Real-time | DNS/rsync/RPZ | key | QUOTE_REQUIRED | Low | **QUALIFY_ALTERNATIVE** — domain-level, bundle into the Spamhaus conversation |
| B14 | Google Web Risk | Malware + social-engineering lists | see A9 | Integration only | Yes (own GCP) | No | — | Not offline | Minutes | API | GCP | Published (A9) | Low | **MAKE_CUSTOMER_CONFIGURABLE** |

### B — specific questions asked, answered

| Question | Answer | Status |
|---|---|---|
| Current terms, commercial sections | ToU "Effective Date: 4th November 2025", "Last Updated: 21st October 2026". §3 fair use (not-for-profit), §4 commercial use via Spamhaus; §4.2 free commercial use only after "contribute consistently over a period of six months" while "the entity must subscribe and pay via Spamhaus." | VERIFIED |
| When was Auth-Key introduced | Feature access for authenticated users "from February 2025"; "Starting June 30, 2025, authentication will be mandatory." | VERIFIED (abuse.ch blog) |
| Which endpoints | "users should now authenticate to download API-related data - this is applicable to all users, across all platforms."; URLhaus: API + all datasets/files on the API page | VERIFIED |
| Does `/downloads/text/` still work without a key | Not stated anywhere I could read. The API page does not mention the legacy path; the plain-text list section is login-gated | **UNVERIFIED / unknown** — not probed |
| HTTP status for unauthenticated requests | Not documented. Blog only says "you will start to see API query rates being limited." A Fortinet community thread reports 401 on MalwareBazaar (different service, secondary) | **UNVERIFIED** |
| Authenticated export URL/format | `https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH-KEY>/recent.csv`; dumps in "CSV and JSON format"; also plain-text list, hostfile, RPZ, IDS, ClamAV, MISP (exact URLs login-gated) | VERIFIED (one URL) / rest UNVERIFIED |
| Rate/usage limits | No numeric limit; "Please do not fetch it more often than every 5 minutes."; fair use = volumes "reasonably expected for non-commercial or non-profit purposes"; changelog 12/11/2026: each export whose name contains `full` "is served up to 4 times its size per abuse.ch account per UTC day", then "`429 Too Many Requests`" | VERIFIED (the changelog is on the Spamhaus-hosted docs; the tool's note that it applies to the community host is the extractor's reading — re-check) |
| Customer's own Auth-Key on own appliance | Not addressed by the terms. A non-profit/individual customer fits §3.1; a for-profit customer is within §4.1 ("may require a paid subscription") | VERIFIED text, interpretation open → ask Spamhaus |
| Spamhaus relationship | Spamhaus Technology Limited "acts as the primary licensee of the abuse.ch datasets"; sells the commercial abuse.ch API and real-time feeds; FAQ: "Malware URLs (URLhaus) are no longer available through the Intelligence API, but can be access via the commercial abuse.ch API" | VERIFIED |
| Is URLhaus still CC0 | Current ToU lists only Feodo Tracker, SSL Blacklist and YARAify as CC0. URLhaus pages read today do not state CC0 | VERIFIED (absence); older CC0 statements are memory only |

### Engineering notes (for a later PoC, not done here)
- The Auth-Key lives in the **URL path**. Spamhaus's own changelog warns "Because the key appears in the URL it will be recorded in proxy and browser logs." Any Culvert implementation must treat the feed URL as a secret (redaction in logs, audit, support bundles, config export).
- Web Risk and abuse.ch both now impose freshness/expiry semantics (30-minute rule; revocations endpoint). A cache must honour removals, not only additions.
- Changing the default feed set, adding a key field or disabling a feed is a production behaviour change and needs owner approval; none was made.

---

## 4. Ranking

**A (phishing):** (1) obtain OpenPhish written consent / Premium quote to keep the baseline lawfully; (2) qualify CERT.pl + Phishing.Database as openly-licensed sources by measurement; (3) offer Web Risk as a customer-keyed option; (4) alphaMountain / Spamhaus as licensed fallbacks. Until (1) or (2) completes, the incumbent default is a known terms conflict that the owner must decide on.

**B (malware URLs):** (1) Spamhaus quote for commercial abuse.ch API with OEM/per-appliance rights; (2) meanwhile make URLhaus customer-configurable with Auth-Key and stop depending on the undocumented credential-less path; (3) SSLBL (CC0) as an additive signal; (4) alphaMountain threat feed as priced fallback. No open-licence feed found today is a like-for-like URLhaus replacement.

---

## 5. Draft quotation questions (NOT SENT)

### Common to every licensed supplier
1. Licence model for an on-premises appliance vendor: OEM / technology-partner / reseller / customer-direct. Which applies when each appliance downloads the data itself from your servers?
2. May the vendor ship the integration enabled by default? May the vendor cache and re-serve the data from its own mirror to appliances (incl. air-gapped sites via signed offline bundles)?
3. Per-customer credentials vs. one vendor credential: which is required, and who is the licensee of record?
4. Pricing metric (per appliance, per protected user, per customer, flat, royalty %, minimum commit), price list for 10 / 100 / 1,000 customers, trial/evaluation and lab/CI licences.
5. Permitted transformations: normalisation, de-duplication, merging with other feeds into one blocklist, deriving domain lists from URL lists, exposing verdict + source name in the admin UI/API/logs/SIEM export.
6. Retention and caching: maximum cache age, behaviour when the subscription lapses or the appliance is offline, obligation to honour removals/revocations and within what time.
7. Update frequency, formats, delta support, signature/checksum, endpoints and IP ranges, authentication mechanism (header vs URL path), key rotation.
8. Rate/usage limits per key and per source IP (customers behind shared NAT), and the HTTP status/behaviour on limit or auth failure.
9. SLA, support channel, false-positive removal process and turnaround, change-notice period for terms/endpoint changes, end-of-life commitments.
10. Attribution/branding requirements or prohibitions; end-user notice requirements.
11. Data protection: what does the supplier log about appliance requests; any telemetry/contribution obligations.
12. Audit rights, indemnities, liability caps, termination effects on already-deployed appliances, governing law.
13. Restrictions on ML/AI use, benchmarking and publication of comparative results.
14. Export-control or geographic restrictions; government/defence customers.

### OpenPhish
- Does the Community Feed's commercial-use prohibition cover (a) a vendor shipping a default pointing at `feed.txt`, (b) an enterprise customer fetching it on its own appliance? Is written consent available for either?
- Premium vs Platinum: which carries "Commercial Use", OEM/embedding and offline rights? Per-tier field list. Price.
- Is per-customer credentialing supported, or a single OEM credential with a vendor mirror?

### Spamhaus / abuse.ch
- Under ToU §3–4, is a for-profit end customer using its own free Auth-Key on its own appliance within fair use? Is the vendor that ships the integration (but holds no data) a "commercial user"?
- Commercial abuse.ch API: OEM/technology-partner terms; per-appliance pricing; whether URLhaus-only can be licensed; rsync/RPZ/bulk export availability for offline use.
- Status and end-of-life of legacy unauthenticated paths (`/downloads/text/`, `/downloads/csv/`, hostfile); documented HTTP status for missing/invalid key; numeric fair-use limits.
- Does the §4.2 contribution route apply to a vendor aggregating (consented) customer submissions?
- Header-based authentication for exports (to keep keys out of URLs)?
- Can DBL/DQS be bundled in the same agreement? Current licence of SSLBL and Feodo exports (CC0 confirmation), and why Feodo datasets are empty.

### Cisco Talos (PhishTank)
- Which document governs data use; is vendor/OEM use allowed; is application-key registration open; rate limits per key; roadmap.

### Google (Web Risk)
- Confirm a vendor may ship a Web Risk client that each customer keys with its own GCP project; whether a vendor-operated relay/cache across customers is "redistribution"; required attribution wording for an enterprise block page; committed-use discounts.

### alphaMountain / zvelo / OpenText BrightCloud / Netcraft / SURBL / Bolster
- Phishing- and malware-specific coverage and latency metrics, with a time-boxed evaluation dataset for an overlap/false-positive study against the incumbent feeds.
- Fully local (no cloud lookup) mode and air-gap update mechanism; database size and memory footprint.
- Royalty basis and minimums (alphaMountain publishes "From $50,000 to $75,000/yr" + royalty for a feed — ask what the royalty is computed on).
- SURBL: SDS agreement terms for a product vendor and rsync feed pricing.

---

## 6. Remaining unknowns
- Whether the legacy URLhaus text path still answers unauthenticated and with what status (docs silent; not probed).
- Numeric abuse.ch fair-use limits; exact authenticated plain-text export URL (login-gated).
- PhishTank's governing terms and whether keys can still be obtained.
- Every OEM price except alphaMountain's published starting ranges.
- Coverage/latency/false-positive equivalence of any alternative versus OpenPhish and URLhaus — no measurement was done; no equivalence is claimed.
- Licences of DigitalSide, Phishing Army, Quad9/Cloudflare, BrightCloud, Netcraft, Bolster (pages unreachable or unread).
