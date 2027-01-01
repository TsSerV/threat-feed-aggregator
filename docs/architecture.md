# Threat Feed Aggregator - Architecture

How Threat Feed Aggregator works, what it stores, how it is secured, and why each choice was made. The design is accepted; details are settled during implementation.

A personal, self-hosted aggregator of security news, analysis, post-mortems and vulnerability advisories. It collects from a configurable set of trusted sources, removes duplicates, ranks items against a private description of your stack, and presents them in a private web dashboard. It ships as one container image and runs with `docker compose up`. The pipeline is fully deterministic: no LLM is involved.

---

## 1. Scope

### Goals

- Collect items from the sources you choose: news, analysis blogs, post-mortems, government CERTs, vendor bulletins, and structured vulnerability data.
- Normalise everything into one item model; deduplicate; group items about the same CVE.
- Score each item against your stack profile using explainable rules.
- Show the result in a lightweight web dashboard that is private by default.
- Run anywhere Docker runs: one image, one Compose file, no cloud account.

### Non-goals

- LLM summarisation, classification or scoring (ADR-001).
- Email delivery of items.
- Account-breach monitoring (for example Have I Been Pwned).
- Multi-tenant SaaS, public unauthenticated pages.
- IoC/TTP extraction, STIX/TAXII, dark-web sources.
- Supporting every platform. Compose is the supported path; everything else is "it is a container, here is an example".

### Constraints

- Your stack profile, credentials and keys stay in local configuration. Nothing private is committed, logged or sent anywhere.
- Built for one person and low volume (hundreds of items per day at most).
- No dependency on a specific cloud or vendor.
- Not exposed to any network by default; exposure is the operator's explicit decision.

---

## 2. Architecture overview

```mermaid
flowchart LR
  subgraph host [Docker host]
    CFG[/config: sources.yaml, profile.yaml, read-only/]
    MIG[migrate, runs once]
    WRK[worker: schedule, fetch, normalise, score]
    WEB[web: dashboard + login]
    DB[(SQLite on a named volume)]
    CFG -.-> WRK
    MIG --> DB
    WRK --> DB
    WEB --> DB
  end
  WRK -->|HTTPS, registry hosts only| SRC((External sources))
  USR([Browser]) -->|127.0.0.1 by default| WEB
  USR -. optional: VPN, tunnel or reverse proxy .-> WEB
```

One image, three roles:

| Role | Command | Responsibility | Network |
|---|---|---|---|
| `migrate` | `tfa migrate` | Applies database migrations, then exits. The other roles start only if it succeeds. | none |
| `worker` | `tfa worker` | In-process scheduler. For each due source: safe fetch → adapter → normalise → deduplicate → store → score. Scores items again when the profile, the tier of a source or what is known about a CVE changes (§5). Once a day it deletes the items that are too old to keep (§4). | outbound only; publishes no port |
| `web` | `tfa web` | Serves the dashboard, login, read state and bookmarks. Never fetches anything from the internet. | inbound only |

Two more commands are no roles and serve the one who runs them: `tfa hash-password` makes the hash of the password for the login (§6) and touches neither the database nor the network, and `tfa health worker` is what the health check of the worker's container asks.

**Trust boundaries**

1. *Inbound content.* Everything returned by an external source is untrusted: feed XML, titles, links, excerpts. Only `worker` touches the internet, and it has no listening port.
2. *The web role.* The only component that accepts requests. It makes no outbound connections.
3. *Rendering.* Templates and scripts treat every stored string as untrusted text.
4. *Exposure.* Everything beyond the loopback interface is the operator's choice and is documented, not defaulted.

---

## 3. Sources

Sources are data, not code. A registry entry selects an adapter and can be switched on or off by editing a mounted file; `worker` reloads it without a rebuild. The file is the worker's alone. What a page may say of a source, the worker writes to the database when it reads the file: the id, the category and whether the source is switched on, and never the address, which can carry a token (§4, §6).

A source gives one of two things. A feed gives items, which the dashboard lists. A catalog of vulnerability data gives signals about CVEs and no items: it is polled, remembered and retried like a feed, and what it gives is stored in the table of that source (§4). The category `vuln-data` goes with the adapters of the second kind and with no other, and the registry refuses an entry that mixes the two.

NVD is a catalog that is asked in another way: not for one document, but once for each CVE that a stored item names. Its turn comes at the end of a cycle, when the other sources have been polled. NVD allows 5 requests in any 30 seconds without a key and 50 with one, so a cycle asks about at most that many CVEs, with a pause between two requests that keeps a tenth under the limit: 6.6 s, or 0.66 s with a key. The CVEs that were never asked about come first, the one that the newest item names before the others; after them come the CVEs whose record is due to be read again. A record is read again because it grows for weeks: the vendor adds a score, NVD adds its own and the list of products. The wait until the next reading is half the age of the CVE, counted from the day it was published, and never less than the `poll_minutes` of the source or more than 30 days, so a CVE of this morning is read again today and one of last year next month. A CVE that NVD does not know yet is asked about again in the same way, with its age counted from the first question. Only a CVE that an item of the last 30 days names is read again. A request that fails ends the lookups of that cycle and pauses them for 5 minutes, then twice as long with each failure in a row, up to a day. The CVE it failed with is set aside as if NVD had been asked about it, because nothing tells a fault of NVD from a fault of one record, and a CVE that fails every time would otherwise keep all the others waiting. The registry takes one source with this adapter.

`worker` checks the whole file before it uses any of it. An unknown key, an id or a key used twice, a URL that is not `https` or that carries a user name or password, an adapter this release does not have, a polling interval under 5 minutes, or a tier on a source that gives no items stops it with a message that names the entry and the field. The message never repeats a value from the file, because a feed URL can carry a token. [Configuration](configuration.md) lists every key with its default and its limits, for this file and for the profile, and every setting.

```yaml
# config.example/sources.yaml - copy to config/ (git-ignored) and edit
- id: cisa-kev
  adapter: kev_json
  url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  category: vuln-data
  enabled: true
  poll_minutes: 60
- id: cert-ua
  adapter: rss
  url: https://cert.gov.ua/api/articles/rss
  category: gov
  tier: 1
  enabled: true
  poll_minutes: 60
```

`tier: 1` marks a feed that speaks officially: a CERT, or a vendor about its own products. Ranking gives its items more weight (§5), and a reader can tell an advisory from a report about it. Every other feed is of tier 2, the default. A catalog of vulnerability data has no tier, since it gives no items to rank.

### Adapters

| Adapter | Covers | Availability |
|---|---|---|
| `rss` (RSS and Atom) | News, blogs, CERT feeds, AWS bulletins, MSRC feed, Chrome Releases | First release |
| `kev_json` | CISA Known Exploited Vulnerabilities catalog: one JSON document with every entry | First release |
| `nvd_api` | NVD CVE API 2.0: the record of one CVE at a time, for the CVEs that items name. Following everything NVD changes would bring about 2,400 records a day, nearly all of them about CVEs nobody here has named, and would still miss an older CVE named in an article. | First release |
| `epss_csv` | FIRST EPSS daily scores: one CSV file packed with gzip, with a score for every CVE that has one, more than 400,000 | First release |
| `msrc_cvrf` | Microsoft per-release detail | Later |
| `html_list` | Pages without a feed, such as Apple security releases | Later |

### Default catalog

The catalog ships in `config.example/sources.yaml`: 25 sources, of which a first start reads twelve. Every entry can be switched off, and any RSS or Atom feed can be added. A source is in the file only after its address was read through the fetcher and its adapter, and all of them were on 2027-01-01. What is switched on is what a first day needs: the three sources of vulnerability data, four news sites, two CERTs, and three vendors that post a few times a month: the bulletins of AWS, nearly every one of which names a CVE, the CVE feed of Kubernetes and the bulletins of HashiCorp. So the quick start shows news within seconds and vulnerabilities with their signals too. What is switched off is there to be switched on. Some of it is for whoever runs one product: the advisories of Elastic, Jenkins, Python and Oracle. Two vendor feeds flood a page: one entry for every CVE in a product of Microsoft, and a post for every channel of Chrome. The rest are the long reads of research teams and the post-mortems of Cloudflare, which are shown whatever their score, as the news is.

| Category | Sources | Notes |
|---|---|---|
| `vuln-data` | CISA KEV, NVD, EPSS | NVD works without a key at 5 requests per 30 seconds; a free key raises the limit to 50, and is given to `worker` as `TFA_NVD_API_KEY`, or in a file named by `TFA_NVD_API_KEY_FILE` (§9). EPSS is read from the daily file, which FIRST publishes at about 13:30 UTC; a poll that finds the same file again costs two short requests. |
| `gov` | CERT-UA, NCSC UK | Tier 1 |
| `news` | BleepingComputer, The Record, SecurityWeek, KrebsOnSecurity | |
| `analysis` | Off: Google Project Zero, Cisco Talos, Unit 42, The DFIR Report, Datadog Security Labs, the Microsoft Security Blog | |
| `postmortem` | Off: the post-mortems of Cloudflare | Incident write-ups are detected by keyword rule across all sources (§5). Every article of a feed of this category counts as one, so the category is for a feed that carries nothing else, as this part of Cloudflare's blog does |
| `vendor` | AWS Security Bulletins, the official CVE feed of Kubernetes, the security bulletins of HashiCorp. Off: the security announcements of Elastic, Jenkins and Python, the Critical Patch Updates of Oracle, MSRC Security Update Guide, Chrome Releases | Tier 1. Apple publishes no feed, so it waits for `html_list`. Atlassian and Sonatype publish none either |

---

## 4. Data model

Relational, accessed through SQLAlchemy with Alembic migrations. SQLite in WAL mode is the default store (ADR-006). Columns and tables arrive with the feature that uses them.

| Table | Key columns |
|---|---|
| `items` | `id` (sha256 of canonical URL), `source_id`, `category`, `tags`, `title`, `url`, `published_at`, `excerpt` (plain text, ≤ 500 chars), `cluster_id`, `score`, `reasons`, `band`, `stack`, `first_seen_at` - `score`, `reasons`, `band` (`priority`, `feed` or `stored`) and `stack` (the item matches the stack) are what scoring gave the item with the profile the worker read last (§5). The band is stored, so that `web` never reads the profile or its thresholds. An item that the worker has not scored yet has the score of nothing and is in the feed. `tags` is a list: what the article is by its title, such as `postmortem`, then the CWE ids that the title and the text name, in the order they were found, at most 30 (§5). Most items have none. `cluster_id` is the cluster of the item (§5): the id of the earliest item in it. It is missing for an item that names no CVE, and until the worker has looked at the item. |
| `kev_entries` | `cve_id`, `date_added`, `name`, `ransomware` - the CISA catalog of Known Exploited Vulnerabilities as the last read gave it. The table is the catalog: a new one takes its place whole, in one transaction, so an entry that CISA takes out is gone. |
| `nvd_records` | `cve_id`, `status`, `published_at`, `description`, `cvss_score`, `cvss_version`, `cvss_vector`, `cvss_source`, `products` - what NVD says about a CVE it was asked about, as its last answer gave it. A record can carry several CVSS scores that disagree, and one is kept, by a fixed rule: NVD's own, then that of the vendor that assigned the CVE (its CNA), then anyone else's; of one party's scores the one by the newest version of the standard; of several that are left the highest. It is kept with its version and with whose it is, so a page can say both. NVD scores every CVE it analyses the same way, which is why its score comes first; since 2024 it analyses few new CVEs, and most of them have the vendor's score alone. `products` is a list of vendor and product names, at most 100: the names of the CPEs that NVD assigned first, then the vendor's own words. It is stored before anything reads it, because having it later would mean asking NVD about every CVE again, at a few requests a minute. |
| `nvd_lookups` | `cve_id`, `first_asked_at`, `next_ask_at` - when NVD was first asked about a CVE and when it is to be asked again. A CVE has a row whether NVD knew it or not, which `nvd_records` cannot say: without the row, a CVE that NVD has no record of would be asked about in every cycle. |
| `epss_scores` | `cve_id`, `epss`, `percentile` - the EPSS score of every CVE that has one, as the last file of FIRST gave it, whether an item names the CVE or not: a CVE named for the first time has its score at once, and not after the next daily file. A new file takes the place of the stored scores whole, in one transaction. The table has no row id of its own (`WITHOUT ROWID`), which keeps its 430,000 rows in 17 MB where they would take 27. |
| `item_cves` | `item_id`, `cve_id`, `position` - which item names which CVE, for the per-CVE view and for re-scoring. `position` is the order in which the item names them, the title first: the whole text is not stored, so the order could not be worked out later. Rows go when their item goes. |
| `source_state` | `source_id`, `etag`, `last_modified`, `last_success_at`, `consecutive_failures`, `next_poll_at`, `last_failure`, `kind`, `category`, `enabled` - a row for every source that the sources file lists. The first columns are what the last polls left. `last_failure` is why the last poll failed, in the words of the log, at most 200 characters, and missing after a poll that worked: the worker's own words, which hold nothing of a response but a status code and, where a feed moved to another site, the name of that site. `kind` is what the source gives, `items` or `signals`; `category` and `enabled` are what the file says. The file is the worker's alone, so these three are how the dashboard knows a feed from a catalog and a source that is switched off from one that fails. The worker writes them whenever it reads the file, and deletes the row of a source that left the file; what a poll left of a source that stays is kept. The address of a source is not here. |
| `sessions` | `id_hash`, `created_at`, `seen_at`, `made_with` - a browser that is signed in. `id_hash` is the SHA-256 of the id that its cookie holds, so that nothing in the database, or in a backup of it, signs anyone in. `seen_at` is when the session was last used, written once an hour at the most. `made_with` is a mark of the password that was set at the login, 16 hexadecimal digits of the hash of its hash: a session from before a new password has ended. A login deletes the rows of sessions that have ended, so the table holds as many rows as there are browsers signed in. The table has no row id of its own (`WITHOUT ROWID`). `web` writes it and no other role touches it. There is no table of users: the password of the login is a hash that the operator supplies (ADR-008). |
| `item_state` | `item_id`, `read_at`, `bookmarked_at` - what the reader has marked: when an item was marked as read, and when it was bookmarked. One row for an item, none for an item that was never marked, and a row whose times are both missing says the same as none. There is no column for a user: the dashboard has one reader by design, and a login guards the same rows. Rows go when their item goes. With `sessions`, this is all that `web` writes. |
| `deleted_items` | `item_id` - the id of an item that was deleted for its age and whose feed had given it no date, so that the entry is not stored again while the feed carries it (Retention, below). Nothing else of the item is kept, and the id is the hash of its link. The table has no row id of its own (`WITHOUT ROWID`), since the id is all a row holds. |

- Indexes on `items(published_at)`, `items(score)`, `items(cluster_id)`.
- Times are stored in UTC. `published_at` falls back to `first_seen_at` when a source gives no usable date, or one in the future, so every item has a place in the order and none can hold the top by its date.
- Two processes write to the file: `worker`, and `web` with what the reader marks and with who is signed in. SQLite refuses a write at once, without waiting, in a transaction that has read before another process wrote, because what it read is out of date. So a transaction of `worker` takes the write lock when it begins, and nothing can be written between its reads and its writes. `web` takes no lock when a transaction begins, or every page would wait for `worker`; a write of `web` is therefore one statement that reads nothing before it, and it takes the ids it writes for from the table of items, so it writes only for an item that is stored. A statement waits 10 seconds for a lock that the other process holds, which is more than the longest pass of `worker` takes (§5). After that `web` tells the reader that the database is busy. One write of `web` does not wait at all: that a session was used. It goes through a connection of its own that gives up at once where the lock is taken, and a later page writes it, so that no page waits for `worker` because someone is signed in.
- `tfa migrate` applies all pending migrations in one transaction, so a failed upgrade leaves the database as it was. There are no downgrades: to go back, restore the backup taken before the upgrade.
- A migration adds a column in place and never builds anew a table that others point at. SQLite empties a table before it drops it, and with the foreign keys on, which they are, the rows that point at it go too: building `items` anew would delete every row of `item_cves`. A column that must not be empty therefore keeps the default it was added with.
- What is known about a CVE comes from several sources, and each source has a table of its own, keyed by `cve_id` (ADR-002). `kev_entries`, `epss_scores` and `nvd_records` are the three. No table lists "all CVEs": a view joins the mentions of a CVE with whatever each source says about it.
- Retention: an item is kept for 180 days from the day it was published, and a bookmarked item for as long as it is bookmarked. `worker` deletes the others once a day, and when it starts, in one transaction and when no fetch is in flight. The mentions of CVEs and what the reader marked go with their item. The tables of vulnerability data are kept: what they say belongs to a CVE, and a later item can name it again. NVD is asked no more about a CVE that no stored item names. The log says how many items went. The pass takes about 0.1 s for the items of one day, and 0.6 s when it deletes half of 50,000.
- A feed can carry an entry for longer than its item is kept: a blog that posts once a month lists the posts of two years. Such an entry must not be stored again, or it would come back unread with every poll and go again with every pass. So an entry that its date shows to be older than 180 days is not stored, which also keeps the archive of a feed out when the feed is read for the first time. An item whose feed gave it no date was taken as published when it was first seen (§5), and its entry would read as published today. Such an item leaves its id in `deleted_items` when it goes, and no entry with that id is stored. That table grows by the undated items alone, at about 80 bytes each, and nothing is taken out of it.
- The item that was stored last is not deleted, however old. SQLite gives a new row the number after the highest one, so the number of that item would go to the next one that is stored, and a page of Today that was made before would take that one for an item it had shown (§6). It goes with the first pass after a newer item is stored.
- Size: the EPSS scores are most of the database, about 17 MB, and SQLite's write-ahead log grows to the same size while a new file replaces them. Count on 35 MB for them in the data volume.
- Only title, link and a short excerpt are stored. Full article text is never stored or redistributed. Raw feed payloads are not kept.

---

## 5. Processing rules

### Normalisation

1. Parse with a hardened XML/JSON parser; reject on size or structure limits.
2. Strip all markup to plain text; drop control characters and invisible formatting, such as the bidirectional overrides that make text read as something else; collapse whitespace; truncate the title to 300 characters and the excerpt to 500.
3. Canonicalise the URL: lower-case host, drop fragment and tracking parameters (`utm_*`, `fbclid`, …), keep `https` only. The link must lead to a named site: one with a user name, a numeric address or a bare host name is refused, and an entry without a usable link is dropped.
4. Find the CVE ids that the title and the text name. The text is searched before it is cut to an excerpt, so an id named late in a long summary is not lost, and after the markup is gone, so an id is read as a browser would show it. An id is stored in one form, `CVE-2026-1234`, whatever its case and whichever dash the feed used. What is not an id is not stored: a year before 1999, a number of five digits or more that starts with a zero, digits of another script. An item keeps the first 50, so one entry cannot fill the table.
5. Tag the item. A keyword rule reads the title and says what the article is: `postmortem` for a title with `post-mortem` (also as one word or as two), `incident report`, `root cause`, `what happened` or `lessons learned`. The words count as whole words, whatever their case, with a space or a hyphen between them, so "incident reported" is no post-mortem. The text is not read for this, because any article can say "root cause" somewhere. Then come the CWE ids that the title and the text name. They are found like the CVE ids, in the whole text and as a browser would show it, and stored in one form, `CWE-79`: a number from 1 on, of four digits at most, without a leading zero. An item keeps 30 tags.

### Deduplication and grouping

| Level | Rule | Availability |
|---|---|---|
| Exact | Same canonical URL hash → unique-key conflict, second copy dropped. The first copy stays as it was, with its source, its title and the time it was first seen. An entry whose item was deleted for its age is not stored a second time either (§4). | First release |
| Same CVE | Items about the same CVE, each within 7 days of the one before it, are one cluster. The rule is below. | First release |
| Same story | Normalised-title token similarity above a threshold within 72 h | Later |

**Clusters.** An item is about the CVE it names first, the title before the text. Items about the same CVE are one cluster for as long as they keep coming: each within 7 days of the one before it. A story that comes back after a longer silence is a new cluster, and an item that names no CVE is in none. A cluster is named after its earliest item. It is worked out from every item about the CVE, so it does not depend on the order in which the items arrived: an item that is read late, with a date between two clusters, joins them into one.

It is the first CVE and no other because of round-ups. An article that names twenty CVEs shares one with twenty stories, and if sharing any CVE made a cluster, it would join them all. Both rules were tried on 285 items of 15 feeds in December 2026, of which 74 name a CVE. By any shared CVE, a catalog notice with 22 CVEs joined two unrelated stories into a cluster of eight items, and two more notices were each paired with a story about one of their CVEs. By the first CVE the same items gave three clusters, each of them one story. What the rule misses is an article that names its subject second, after an older CVE it compares it with: it stands alone. That is the cheaper mistake, a row too many and not a story hidden under another.

`worker` works the clusters out in the pass in which it scores, and in the same transaction: for every item when it starts, so that a release can change the rule without a migration, and in a cycle for the CVEs that the new items are about. It works them out for every item once more when it has deleted old ones (§4), in the transaction that deletes them: the earliest item of a cluster can be one that went, and the items that are left are then named after the earliest of them. Only the rows whose cluster came out differently are written. The dashboard decides what stands for a cluster on a page (§6).

### Stack profile

`config/profile.yaml` says what you run and how loud the dashboard should be. `worker` is the only role that reads it.

```yaml
# config.example/profile.yaml - copy to config/ (git-ignored) and edit
products:
  - name: Terraform
    cpe: [hashicorp:terraform]
  - name: Kubernetes
    aliases: [k8s]
    cpe: [kubernetes:kubernetes]
muted_keywords: [webinar]
thresholds:
  priority: 70
  feed: 20
weights:
  kev: 30
```

- A product is matched by its `name` and by its `aliases`, as whole words and whatever their case. They are plain words: none is read as a pattern. The next part says how.
- `cpe` lists the names NVD files the product under, as `vendor:product`. It is a list because vendors change: nginx is `f5:nginx` in newer records and `nginx:nginx` in older ones. It is optional, because most new records carry the vendor's own words and no CPE name (§4), and those are matched by name and alias.
- `thresholds` and `weights` are optional, key by key: what the file leaves out keeps its default, which the table below gives. A threshold lies between 0 and 1000 and `feed` is not above `priority`. A weight lies between 0 and 1000, and `muted`, the one that takes away, between -1000 and 0.
- The whole file is checked before any of it is used, like the sources file: an unknown key, a key given twice, a value of another type than the key expects, a name that two products share. A profile holds at most 500 products, each with at most 50 aliases and 20 CPE names. Without the file the profile is empty, nothing matches, and the dashboard is a plain reader.
- The file is private: it lists what its owner runs. A message about a mistake names the place, such as `product 2 aliases 3`, and repeats neither a value nor a key of the file. A profile that is printed says how many products it holds and not which.
- The example file lists a few products that the feeds of the catalog write about in most weeks: the Linux kernel, Kubernetes, Terraform, nginx, OpenSSH and PostgreSQL. They are there so that a first start shows what a match looks like, and are the first thing an operator replaces.

### Matching

Two questions are asked of the profile, and fixed rules answer both.

**Is a product named in a text?** It is when its name or one of its aliases stands there as a whole word, whatever its case. A name starts a word, so `.NET` is not found in "example.net". It ends one too, unless it ends in a sign itself: `Java` is not found in "JavaScript", and `C++` is found in "C++20". A hyphen between the words of a name counts as a space, either way round, so `Argo CD` finds "argo-cd". Letters are compared composed and without case, and a letter of another script that looks the same is another letter. No sign in a name is read as a pattern. Muted keywords are looked for in the same way.

**Does a CVE affect a product?** That is decided by what the record of the CVE at NVD names (§4): the CPE names that NVD assigned, and the vendor's own words.

- Where the profile gives CPE names for a product and the record has CPE names, the two are compared, vendor and product both, and nothing else counts. That is the exact answer, and it keeps `nginx` apart from "NGINX Ingress Controller".
- In every other case the names of the product are looked for in the names of the record, each read as vendor and product together, with the underscores of a CPE name as spaces. That covers the records NVD has not analysed, which are most of the new ones: of 41 records read on 2026-12-28, 34 had the vendor's words alone. It also covers a product for which the profile gives no CPE name.
- Because the vendor is part of what is searched, `HashiCorp Vault` does not match Microsoft's "Azure Key Vault", and a vendor entered as a product, such as `Fortinet`, stands for everything of that vendor.

Matching by name has limits, and only a better name avoids them:

- A bare common word matches every name that has the word in it. `Vault` also matches "Azure Key Vault", `Apache` matches every product of the Apache Software Foundation, and `Go` matches the package "aws-lambda-go-alpha".
- A name that the vendor writes otherwise is not found: `Log4j` does not match "Log4j2". Such forms belong in `aliases`.
- A short name that is also a word of the language, such as `Go`, matches that word in a title.

### Relevance score

A weighted sum of independent signals. The weights and the thresholds are those of the profile; the table gives the key of each weight and its default. A signal counts once, however often it is met: an article that names three products of the stack is no more about the stack than one that names one, and a round-up of thirty CVEs is not thirty times as urgent.

| Signal | Key in `weights` | Default |
|---|---|---|
| A product of the stack is named in the title | `alias_in_title` | +40 |
| A product of the stack is named in the excerpt | `alias_in_excerpt` | +20 |
| A CVE that the item names affects a product of the stack | `affected_product` | +40 |
| A CVE that the item names is in CISA KEV | `kev` | +30 |
| A CVE that the item names has an EPSS score of 0.5 or more / a CVSS score of 9.0 or more | `epss` / `cvss` | +15 / +10 |
| The source is of tier 1 (official advisory, CERT) | `tier_1` | +10 |
| The item is a post-mortem, by its tag or by the category of its source, or its source is of the category `analysis` | `postmortem_or_analysis` | +10 |
| A muted keyword is in the title or in the excerpt | `muted` | −100 |

The CVSS score is the one that the rule of §4 kept from NVD's record, whatever the version of the standard.

A score at or above `thresholds.priority` pins the item in the dashboard's Priority group; one at or above `thresholds.feed` shows it in the feed; otherwise it is stored only. With the defaults, an official bulletin that names a product of the stack in its title and in its excerpt is a priority (40 + 20 + 10), and so is any item about an exploited CVE of the stack (40 + 30).

**The category floor.** The items of four categories are in the feed whatever their score: `news`, `analysis`, `postmortem` and `gov`. Reading the news is half of what the dashboard is for, and the alerts of CERTs are few and worth a look even when they name nothing of the stack. A bulletin of a vendor has to earn its place, since most are about products the operator does not run. The floor never makes a priority, and items it keeps rank below those that scored. It does not hold for an item with a muted keyword: muting would otherwise do nothing for the very items that are always shown. A muted item that still scores enough is shown.

**Reasons.** Every signal that was met is a reason, one short line, in the order of the table: `stack: Terraform (title and excerpt)`, `CVE-2026-1234 affects Vault`, `CVE-2026-1234 and 2 more in KEV`, `CVE-2026-1234 EPSS 94%`, `CVE-2026-1234 CVSS 9.8`, `official source`, `post-mortem` or `analysis`, `muted: webinar`. Where several CVEs meet a signal, the reason names the first that the item names and counts the rest; for EPSS and CVSS it names the highest. A reason is given also where the weight of its signal is zero: the reasons say what was found, the weights how much it counts. The dashboard shows the reasons with the item. They name products of the profile, so they are as private as the profile: stored for the dashboard and never logged.

The score is a pure function of the item, of what is known about the CVEs it names and of the profile: the same input gives the same score and the same reasons in the same order. A file of made-up items with the score of each is kept with the tests, so that a rule that changes shows as a diff of that file.

**When items are scored.** `worker` scores, and it alone reads the profile. The items of a cycle are scored when the sources of that cycle have been read, before NVD is asked, so a new item has its score within seconds. When NVD has answered, the items that name a CVE it answered about are scored once more. Every stored item is scored again when the worker starts, since a release can change the rules; when the profile changes, which the worker notices within a turn of its loop, as it does for the sources file; when the tier of a source changes; and when the KEV catalog or the EPSS scores were read anew. Only the items whose score, reasons or band came out differently are written.

A pass over every item takes about 4 s for 50,000 items, which is 180 days at the most this is built for, and it runs when no fetch is in flight. The items of one cycle take a few hundredths of a second. A pass that fails is said in the log, with the place in the code and the kind of error and not with what the error said, and the next cycle scores every item.

---

## 6. Web dashboard

### Principles

- **One job:** answer "what should I read today?" in under a minute.
- **Small and server-rendered.** HTML comes from templates with auto-escaping; a few kilobytes of first-party JavaScript add the keys and let a button mark an item without a reload. The themes are style sheets alone. No SPA framework, no Node toolchain, no third-party requests.
- **Private.** `reasons` reveal your stack, so the dashboard is as sensitive as the profile itself.

### Views

| View | Content |
|---|---|
| **Today** (default) | The items of the last 24 hours as the worker ranked them (§5): the Priority group first, then the feed, in each the higher score first and of equal scores the newer item. The items of a cluster (§5) that are in those 24 hours are one row: the one that ranks best stands for them, and under it the row says "+N sources" and names the first five of the others by their sites, each a link to its article, with a count of the rest. An item that is stored only is neither on the page nor among those others; the page says how many of the day score too low to be shown, and when none of the day is shown it says that and not "nothing new". The feed has a name of its own only where priorities stand above it. The last 24 hours and not the calendar day: in the morning that is everything since yesterday morning, wherever the reader is. At most 200 rows, cut at the end of the order, so a priority is the last to go; the page says so when it leaves some out. It counts items, with a row of their own or under another. The page says how many items of the day are unread, and one button marks them all as read: the ones that were stored when the page was made, so that an item which `worker` stores while the page is open stays unread. The page says which those are by the number of the newest row it knew of, and not by a time: an item carries the time at which the cycle of `worker` began, and is stored some seconds later. |
| **Feed** | Every stored item that a page shows, newest first, however old, 50 on a page. What the view shows is said in its address, so a view can be linked and the back button works: a search over titles and excerpts, a category, a source, a tag, a first and a last day, "matches my stack", unread, bookmarked, and whether the items that score below the feed threshold are listed too. This is the only view that lists those. Without that box it leaves them out and says how many of them the filters match. Each item is a row of its own here, in a cluster or not: the filters pick items, and an unread item must not be out of sight under a read one that ranks above it. A search finds an item whose title and excerpt together hold every word that was typed, whatever the case of the letters and in any script, also inside a longer word. SQLite compares without case only the 26 letters of ASCII, so a function of the package makes the comparison, and SQLite calls it for each row that the other filters leave. It reads through the items and keeps no index: about 50 ms for 50,000 items, which is 180 days at the most this is built for, and a page with a search is answered in under 100 ms. A day is one of UTC, from its first moment to its last, and either end of a range can be left open. Next to the days the form says how long an item is kept (§4): a range from before that time finds bookmarked items only. The lists of categories and sources offer what stored items have. A tag is typed, or reached from an item row, where every tag leads to the view of the items that have it. An address that asks for what the view does not have, such as a category that is none, a day that is no date, a page that is no number from 1 on, or a name given twice, is answered with an error page and not with the unfiltered list, which would show something else than was asked for and say nothing about it. A page without rows says why: nothing is stored, nothing matches, only items below the threshold match, with a link that lists them, the range ends before it starts, or the page is past the end. |
| **Vulnerabilities** | The CVEs that an item of the last 7 days names, the one named last first, at most 100. Each shows how many items name it and the newest three of them. CVEs that the same items name share one card, where the first of them stands: each CVE with what is known about it, the ones known to be exploited first, and the items once. So a bulletin about four CVEs is one card, not four with the same article, and a CVE that another item names too keeps a card of its own. A CVE has a page of its own, with every item that names it, however old, and a link to its public record at cve.org. A CVE that no stored item names has no page. A CVE that is in the CISA KEV catalog shows the name CISA gives it, "Known exploited" with the day it was added, and whether ransomware campaigns are known to use it; nothing is said about a CVE that is not in the catalog, since the catalog may not have been read. A CVE that has an EPSS score shows it as the estimated chance of exploitation in the next 30 days, in per cent, cut and not rounded, with its percentile among all scored CVEs. A CVE whose record at NVD carries a CVSS score shows the score, its severity in words, the version of CVSS, and whose score it is: NVD's, the CNA's, or another party's (§4 has the rule that picks one). The page of a CVE also shows the description NVD has, at most 1,000 characters of it, the day the CVE was published and the CVSS vector, and it says so when NVD lists the CVE as rejected. Nothing is said about a CVE that NVD was not asked about yet or has no record of. The pages about CVEs end with a line that says where this data comes from, links to FIRST, which asks for that, and carries the notice that NVD asks of a product that uses its API. A card says nothing of the profile: which product a CVE affects is said in the reasons of the items that name it (§5), on Today, in the Feed view and on the page of the CVE. |
| **Sources** | How each source of the sources file is doing: its id and category, when it was last read without an error, when it is due again, and for a feed the items of the last 7 days. A source that fails says so in words, with how many polls in a row failed and why, as the log of `worker` says it. What fails stands first, the more failures the higher, then what was never read, then the rest by id, and last what is switched off. The page reads what `worker` wrote to the database and nothing else (§4): it shows no address, and it has nothing to press. |

An item row shows title, source, age, category, its score with its reasons, tags, CVE chips. The reasons are the lines that scoring left with the item (§5), each as a mark of its own, on Today and on the page of a CVE; an item that met no signal shows neither score nor reason. The tags are the first five, with a count of the rest, and each leads to the Feed view of the items that have it. An item that scores below the feed threshold says so in its row, on the two pages that can list one: the Feed view when it is asked to, and the page of a CVE. Activating it opens the original article in a new tab; the dashboard never embeds or proxies third-party content. The CVE chips are three of the CVEs the item names, with a count of the rest; each leads to the page of its CVE. The ones in the KEV catalog come first and are marked, so the one that matters most is never behind the count; the rest follow in the order the item names them. On Today a row that stands for a cluster ends with the other items of it. The page of a CVE gives every item a row.

A row ends with two buttons: mark the item as read or as unread, and bookmark it or remove the bookmark. A read item steps back, its title no longer in the colour of a link, and a bookmarked one carries a star. Each button is a form sent with POST, so it works without the script, and the answer leads back to the row on the page it came from: Today, the page of a CVE, or the Feed view as it was asked for. With the script the row changes in place, the keys `m` and `b` press the buttons of the item in focus, and an article that is opened from the page is marked as read. The state is that of one item: a row that stands for a cluster shows and changes the state of the item that stands for it, and marking the whole day marks the others of the cluster too. The list of CVEs has nothing to mark.

### UI/UX rules

- Content-first single column, generous line height, readable measure; no sidebar chrome, no cards-in-cards.
- System font stack; light and dark themes from `prefers-color-scheme`; no web fonts, and no picture in a page.
- The icon of the tab is a drawing of the dashboard's own, `/static/favicon.svg`, and a PNG of it for a browser that takes no drawing as an icon. Every page names both, so a browser does not ask for `/favicon.ico`, which the dashboard does not have.
- Responsive from 360 px, and no sideways scroll down to 320 px; touch targets ≥ 44 px tall, a link inside a sentence excepted.
- WCAG 2.2 AA: contrast, visible focus, semantic landmarks, full keyboard operation (`j`/`k` move, `o` open, `m` read or unread, `b` bookmark, `/` search), `prefers-reduced-motion` respected.
- Works without JavaScript; scripts only enhance.
- Filter state lives in the URL, so every view is linkable and the back button works.
- Explicit states: empty ("nothing above threshold today"), no feed read yet, and a stale-data banner when no feed has been read for 24 hours. Every source is tried at least once a day, so that long without one success is an outage. A catalog of vulnerability data that was read does not count: it says nothing about whether the news is fresh. Nor does a feed that is switched off. Such a catalog has a banner of its own, on the pages that show its data: the Vulnerabilities view and the page of a CVE say so when a catalog fails and was last read a day ago or longer. A catalog that does not fail is fine whatever its date, since NVD is asked only while there is something to ask about. Both banners lead to the Sources view.
- Budget: under 50 KB of compressed CSS and JavaScript.

These rules are checked in a real browser (`tests/test_browser.py`, the CI job `browser`): the keys and the buttons, every kind of page in every mode against the WCAG 2.2 AA rules of axe, light and dark, at 360 and 900 px, the height of what is pressed, the order and the outline of the focus, and what the browser hands to a screen reader. What no tool hears, a walk with a screen reader, is done by hand; `docs/development.md` says when.

### Access

| `TFA_AUTH_MODE` | Behaviour | Availability |
|---|---|---|
| `password` (default) | Built-in single-user login. The password is given as an Argon2id hash, in `TFA_PASSWORD_HASH` or in a file that `TFA_PASSWORD_HASH_FILE` names, and `tfa hash-password` makes one. Without a hash the dashboard is locked: it runs, it is healthy, and every page says how to set a password or how to switch the login off. A session lives in the database and its id in an `HttpOnly; SameSite=Strict` cookie, which is `Secure` and has a name with the `__Host-` prefix when the base URL is `https`; it ends after 7 days without a visit, 30 days after the login, when the reader signs out, and with a new password. Attempts to sign in are limited (below). No token against CSRF: §9 says what stands in its place. | First release |
| `proxy` | No login of its own: a proxy in front of the dashboard has asked who the reader is. A request is let in when its connection comes from an address in `TFA_TRUSTED_PROXIES` and the header that `TFA_PROXY_USER_HEADER` names gives, once, a reader who is in `TFA_PROXY_USERS`. All three are needed, or no role starts. For oauth2-proxy, Authelia, Tailscale Serve and the like, which name the reader in a header of its own. No session, no cookie and no page to sign in on: signing out is the proxy's (below). | First release |
| `oidc` | Built-in OpenID Connect login. SAML is reached through an IdP that bridges it (for example Keycloak or Authentik), not implemented natively. | Later |
| `none` | No login. It is never what the program does by itself: the operator sets it, and `.env.example` does so, since the quick start is a dashboard that only its own machine reaches, and Compose publishes the port on 127.0.0.1 alone. That line of `compose.yaml` is what keeps such a dashboard private. The check of the host name (§9) stops a page of another site in the reader's browser, and not a program on the network, which writes whatever host name it likes. So a dashboard without a login is given no name beyond its machine: with a base URL whose host is another, no role starts. | First release |

The program asks for a password unless it is told otherwise, so an image that is run with nothing set shows a locked page and not an open dashboard.

**The base URL.** The dashboard speaks plain HTTP and cannot see what stands in front of it, so the operator says where a browser finds it: `TFA_BASE_URL`, such as `https://tfa.example.net`. Without it the dashboard answers only a request for a name of its own machine: `localhost`, `127.0.0.1` or `[::1]`, with any port. With it, it answers a request for the host of the base URL as well, with its port; where that is the usual port of the scheme, with or without it, since a proxy may add it. The names of the machine stay, because the health check of the container asks by one. A request that changes something then has to come from the origin of the base URL (§9): behind a proxy that ends TLS a browser says `https`, which the dashboard cannot know by itself. No header of a proxy is read for any of this. With `https` the cookie of a session is `Secure` and has the `__Host-` prefix in its name, and every answer carries HSTS, unless the host is a name of the machine itself (§9). With plain `http` the password and the cookie travel as the network carries them, which suits a network that encrypts by itself, such as an overlay network (§7).

A base URL is a scheme, a host and a port, and nothing else. One with a path, a user name, a query or a fragment is refused when a role starts, and so is a host that is neither a name nor an address; the message says why and repeats nothing of the value. It is kept in the one form in which a browser writes it, lower case and without the usual port, and that form is what a request is compared with and what the log of `web` names at its start. A dashboard under a path of a host that serves other things is not supported. With `TFA_AUTH_MODE=none`, a base URL whose host is not a name of the machine stops the start with a message: the name is what lets another machine's browser ask, and it is given only together with a login. The base URL changes which names are answered and not who can reach the port: Compose publishes the port on 127.0.0.1 as before, and what leads from the name to that port is the operator's to set up (§7). Every way on that the dashboard gives is a path, so no page and no answer names a host.

**Behind a proxy.** In the proxy mode the dashboard believes what the proxy says, and only the proxy. A request whose connection does not come from an address or a network in `TFA_TRUSTED_PROXIES` is refused whatever its headers say, the name of a reader and `X-Forwarded-For` included: whoever reaches the port can write them. From the proxy, the reader is the one name in the header that `TFA_PROXY_USER_HEADER` names. A header that comes twice names nobody: a proxy that adds its line to one that came with the request sends two, and which of them is the proxy's cannot be told. The name is one word of visible ASCII, compared as it is written, and it has to be in `TFA_PROXY_USERS`. The operator says who reads the dashboard; that a proxy lets someone through does not, since a proxy that guards several applications lets through people who have no business with this one. A refusal is a page with 403 and never a redirect, for a button as well. It says which of the three it was, and to a reader whom the proxy names it says that name, so that it can be put on the list as it is written. The health check and the static files stay open, as with the login. In the other modes the header is never read.

The mode rests on an address, so it is as strong as the list is narrow: whoever can send a request from a trusted address can name a reader. A proxy on the same machine that reaches the dashboard by the published port comes from the address of Docker's gateway, and so does every other program of that machine. A proxy in the Compose network is named by an address of its own, which it is given as a fixed one, and not by the network, where every other container would be believed as well. A network of every address is refused, and a proxy is never named by a host name: the dashboard asks no name server. The proxy has to take the header out of a request that already carries it. oauth2-proxy and Tailscale Serve do so by themselves; Authelia leaves it to the proxy in front of it. The headers, as the documentation of these proxies gives them: `X-Forwarded-User` and `X-Forwarded-Email` (oauth2-proxy), `Remote-User` (Authelia), `Tailscale-User-Login` (Tailscale Serve). Cloudflare Access documents a signed token (`Cf-Access-Jwt-Assertion`) and asks that it be verified, which this mode does not do, so the mode is not for it.

With the built-in login behind a reverse proxy, the same list serves the limits on attempts to sign in. From a trusted address, the client is the last address in `X-Forwarded-For` that is no proxy: each proxy adds the address it saw at the end, and what stands before came with the request. Where the header holds what is no address, the client is not known, and the attempt counts for everyone alone and not for the proxy, which every client behind it would share. From any other peer the header is not read. No other forwarding header is read at all, and uvicorn's own reading of them stays off.

**Signing in and out.** While the login is on, every request passes a door before it reaches a page, and what is open is named there: the health check and the static files, which say nothing of what is stored, and the login page. Everything else needs a session, so a page that is added later is guarded without anyone remembering to guard it. Without a session a page leads to the login, whatever was asked for and whether or not there is such a page. A button is refused with a page that says so and not with a redirect, because the script of a page takes a redirect as the sign that a change was made. The login page has one field. After a login the answer leads to Today, and never to an address that the request names. Every page has a button that signs out, which is a form sent with POST like every other button.

**Attempts to sign in.** One password is verified at a time: a verification costs 64 MiB by design, and eight at once reach the memory limit of the container. Four attempts wait for their turn, and one that finds the line full is answered 429 at once. After wrong passwords the next attempt has to wait. An address may send five wrong passwords without a wait, because people mistype; after that the wait is a second, and twice as long after every further wrong password, up to 15 minutes, which leaves four guesses an hour. All addresses together may send twenty, and then everyone waits in the same way, up to a minute: whoever guesses can have many addresses, and a minute is what whoever knows the password can sit out. An attempt that comes during a wait is answered 429 with `Retry-After`, by the login page, which says when to try again. It is not verified, the right password included, and it does not make the wait longer. The right password forgets the wrong ones of its address, and an hour without a wrong password forgets them, for an address and for everyone. An IPv6 address is counted with its network of 64 bits, which one subscriber is given whole. The address is the one that the connection comes from. Behind the published port of Compose that is one address for every browser, and behind a reverse proxy it is the address of the proxy, so all of them wait together, unless the operator names the proxy (above). The counts are kept in memory: a wrong password writes nothing to the database, and a restart of `web` forgets them. A browser that is signed in is asked for no password, so no wait reaches it.

---

## 7. Deployment

### Supported: Docker Compose

```yaml
# compose.yaml, shortened: without the health checks, the limits and most of the settings
x-app: &app
  image: ghcr.io/tsserv/threat-feed-aggregator:<version>@sha256:<digest of the index>
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  volumes:
    - data:/data

services:
  migrate: { <<: *app, command: ["tfa", "migrate"] }
  worker:                                              # no ports
    <<: *app
    command: ["tfa", "worker"]
    environment: { TFA_NVD_API_KEY: … }                # the key of NVD, for this role alone
    volumes: [data:/data, ./config:/config:ro]         # the sources and the profile, too
  web:
    <<: *app
    command: ["tfa", "web"]
    environment: { TFA_AUTH_MODE: …, TFA_PASSWORD_HASH: … }   # how it is guarded
    ports: ["127.0.0.1:8000:8000"]                     # loopback only
```

`compose.yaml` names the image of a release by its version and by the digest of its index, and builds nothing: the quick start pulls what the release workflow started, scanned and signed (ADR-011). `compose.build.yaml` next to it puts an image that is built from the checkout in its place and changes nothing else of a role. Development and the job `image` of CI use both files. The job `quick-start` of CI follows the quick start with the first alone, so a change to the files that the released image cannot run with is seen on the pull request.

`worker` and `web` start after `migrate` exits successfully. Secrets (the optional NVD key, the hash of the password) come from `.env` or `*_FILE` variables and go only to the role that needs them: `compose.yaml` hands each role its settings by name, the key to `worker` and the hash to `web`, and no role is given `.env` whole.

### Reaching it from other devices

The project does not choose this for you. There are three patterns, safest first:

1. **Private overlay network** (Tailscale, WireGuard): nothing is published to the internet.
2. **Identity-aware proxy** (oauth2-proxy, Authelia, Tailscale Serve) with `TFA_AUTH_MODE=proxy`. A tunnel that names the reader in a signed token and not in a header of its own, as Cloudflare Access does, is not read by that mode: behind it the dashboard keeps its own login.
3. **Reverse proxy with TLS** (Caddy, nginx, Traefik) in front of the built-in login. Public exposure is at the operator's own risk and is labelled so.

The app speaks plain HTTP; TLS always terminates in front of it. In each pattern the dashboard is told the address that a browser then uses, with `TFA_BASE_URL` (§6), and it takes one beyond its own machine only while `TFA_AUTH_MODE` is not `none`.

The [deployment guide](deployment.md) describes a way only after it was followed for real. So far those are the quick start on one machine, the second pattern with Authelia and Caddy, and the third with Caddy; the first is not described yet. What an operator adds for a way is theirs and not the repository's: an override file next to `compose.yaml` and a folder for the files of the proxy, both ignored by git and both refused by the check on private files. Exposure is documented and not automated (ADR-008). The guide also says how to back up and restore the data volume, how to upgrade, and what to do about a lost password.

### Examples, not commitments

| Target | Form | Availability |
|---|---|---|
| Kubernetes | Helm chart: one pod with `worker` and `web` containers sharing a volume, `replicas: 1`, restricted pod security, NetworkPolicies (web: no egress; worker: no ingress) | Later |
| A small cloud VM | Terraform example: one instance running the Compose file, no inbound rules, access through the provider's session manager or an overlay network | Later |
| Other clouds | Same Compose file on any VM | Documentation only |

---

## 8. Key decisions

### ADR-001 - No LLM in the pipeline

- **Context.** Scoring every item with an LLM has an open-ended cost and adds a prompt-injection surface fed by untrusted text.
- **Decision.** Deterministic rules plus public signals (KEV, EPSS, CVSS, CPE).
- **Consequences.** Predictable cost; fully testable and explainable; no semantic understanding, so quality depends on aliases and rules. Summaries are the feed's own excerpt.

### ADR-002 - Two record kinds joined by CVE ID

- **Decision.** `items` (anything with a URL) and vulnerability data (enrichment), joined by CVE id. Articles name CVEs, and `item_cves` records which. Each source of vulnerability data (KEV, EPSS, NVD) writes to a table of its own and to no other.
- **Why one table per source, and not one `cves` table with a column per signal.** A source then replaces or updates its own rows without knowing about the others, and none can overwrite what another said. What a source no longer says disappears with its next read: an entry taken out of KEV loses its mark without anyone having to clear a column. And a CVE needs no row of its own before a source can say something about it.
- **Consequences.** A KEV addition re-ranks every article that mentioned that CVE. Items without a CVE rely on alias matching only. A view that shows a CVE reads from several tables.

### ADR-003 - Sources and profile are mounted configuration

- **Decision.** The repository ships `config.example/`. The real `config/` directory is git-ignored and mounted read-only. Settings come from environment variables; secrets from `.env` or `*_FILE`.
- **Consequences.** Enabling a source is a file edit. CI fails if anything under `config/` or a `.env` file is tracked.

### ADR-004 - Portable and container-first

- **Context.** Anyone should be able to run it, and the workload is tiny: a few dozen feeds polled every 15–60 minutes.
- **Decision.** One OCI image, Docker Compose as the supported way to run it, no cloud dependency.
- **Alternatives.** Serverless on a cloud provider (functions, a managed database, a CDN with edge authentication): near-zero running cost, but every user needs an account with that provider and its infrastructure tooling. Supporting both: two architectures for one maintainer.
- **Consequences.** It runs in minutes on a laptop, a home server or any VM. Cloud and Kubernetes deployments are thin examples around the same image. The operator runs a long-lived process and pays for wherever it lives.

### ADR-005 - One image, separate `worker` and `web` roles

- **Context.** The component that parses hostile input should not be the component that accepts connections.
- **Decision.** Same image, different commands. `worker` has outbound access and no port; `web` has a port and makes no outbound calls.
- **Alternatives.** A single process (simpler, but one compromise covers both directions); separate images (more to build, sign and version).
- **Consequences.** In Compose the separation is by process and published ports; in Kubernetes NetworkPolicies enforce it. One artifact to scan and sign.

### ADR-006 - SQLite by default

- **Decision.** SQLite in WAL mode on a named volume, through SQLAlchemy and Alembic. `worker` is the only writer of feed data; `web` writes only sessions and item state.
- **Alternatives.** Postgres from day one (a second container and a password for a few megabytes of data); a document store (no benefit at this size).
- **Consequences.** Zero-configuration start and trivial backup (one file). The volume must be a local named volume, not a network share. Postgres can be added later behind the same models if a multi-pod Kubernetes deployment needs it. With two processes that write, each has to begin its transactions in its own way, or a mark of the reader could fail a cycle of `worker`: `worker` with the write lock, `web` without it and with single statements (§4).

### ADR-007 - Server-rendered dashboard with a small backend

- **Context.** The dashboard is the only way to read items, and it must meet a high security bar.
- **Decision.** FastAPI serves auto-escaped templates plus a few form endpoints: for read state and bookmarks, and for signing in and out. No public JSON API.
- **Alternatives.** A static site built from pre-computed JSON (no server code at all, but no read state across devices); a single-page application with an API (more code and a larger surface for the same views).
- **Consequences.** Read state and bookmarks work across devices. There is server code to keep patched; §9 lists the controls. A form carries no body: what a request changes is in its address, so there is nothing to parse and no library for it. The login is the one exception, because a password cannot stand in an address, which the history of the browser keeps. Its body is read only where it says that it is a form, up to 16 KiB, with the standard library, and it has to be the one field of the page and nothing else; there is no multipart, and no library for that either.

### ADR-008 - Private by default, authentication in layers

- **Decision.** Compose binds to loopback. Built-in single-user login is the default mode; a trusted-proxy mode covers external identity; OIDC follows; `none` is explicit. Exposure patterns are documented, not automated.
- **The password.** The login has one password, and the dashboard holds its hash and nothing else of it. The operator makes the hash with `tfa hash-password` and supplies it like every other secret, in the environment or in a file (ADR-003). There is no table of users and no command that writes one: no process ever stores a credential, the database and its backups hold none, and a deployment that is declared needs no step by hand. A new password is a new hash and a restart of `web`. Several people are let in through the proxy mode, where accounts, resets and removals belong to the identity provider in front, and they share one dashboard: one read state, one set of bookmarks, one profile.
- **The attempts.** How often a password was tried is kept in the memory of `web` and not in the database. A write for every wrong password would let anyone who reaches the login fill the database and hold its lock, and a wrong password has to cost whoever sends it more than it costs the dashboard. The price is that a restart of `web` forgets the counts, and nobody outside can cause one. There is no lock-out that only the operator can lift: the longest wait is 15 minutes, so someone who keeps failing delays the owner and does not shut them out for good.
- **The name.** The dashboard answers to a name beyond its own machine only when the operator gives it one, the base URL, and that setting is refused on a dashboard without a login: one switch opens it to the browser of another machine, and it cannot be set by mistake on an open dashboard. The scheme and the host are configured and not read from the headers of a proxy (`X-Forwarded-Proto`, `X-Forwarded-Host`): whoever reaches the port can write those, the operator knows the address, and a wrong one shows at once as a refused request.
- **The proxy.** In the proxy mode the dashboard trusts an address and a header, and verifies nothing that the proxy signs. That is what the proxies of a home server offer (oauth2-proxy, Authelia, Tailscale Serve), and it needs no key and no library. The price is that every program at a trusted address is believed, which the operator bounds by naming one address and which the settings bound by refusing a network of every address. The readers are listed in the dashboard as well as at the proxy, at least one, so that who reads the dashboard is said and not implied by who passes the proxy. A signed assertion, as Cloudflare Access sends, is the stronger form and is not built.
- **Alternatives.** No built-in auth, proxy only (unsafe for the operator who skips the proxy); a full identity stack in the app (large surface for a personal tool); a table of users with a command that sets a password (a password changed without a restart, at the price of a credential in the database and of a step by hand in every deployment).
- **Consequences.** Safe out of the box on a laptop; sensible on a home server; possible, with eyes open, on the internet.

### ADR-009 - Python toolchain

- **Decision.** Python 3.14, `uv` with a committed lock file, FastAPI and uvicorn, Jinja2, SQLAlchemy and Alembic, httpx, pydantic-settings, PyYAML, structlog, argon2-cffi; ruff, mypy in strict mode, pytest. Multi-stage Dockerfile on digest-pinned slim images, non-root user.
- **Consequences.** Mature libraries for HTTP, templates and the database; strict typing; a reproducible build from the lock file. Feeds are read with the XML parser of the standard library behind one guarded entry (§9), and a failed source is tried again by the worker's own schedule (§3), so there is no library for either.

### ADR-010 - Notifications are a separate concern

- **Decision.** The first release has no push channel. A `Notifier` interface keeps the pipeline independent of delivery; Telegram is the first planned implementation and receives only `priority` items.
- **Consequences.** Until a notifier exists, urgent items are seen only when the dashboard is opened.

### ADR-011 - A release is made by one workflow, and one job of it can write

- **Decision.** A tag `v*`, which only an administrator can create, starts `.github/workflows/release.yml`. The tag has to name the version of the package and a commit of `main`. The checks of a pull request run again. The image is built for `linux/amd64` and `linux/arm64`, each on a runner of that platform, started there and scanned, and handed on as a file. One last job, in a protected environment, loads the two files, compares each with the id of the image that was built, pushes them to `ghcr.io` with an index over both, signs the index with cosign, and attests with GitHub how the index was built (SLSA provenance) and what each image holds (SPDX). That job alone has `packages: write`, `id-token: write` and `attestations: write`, and it checks nothing out.
- **Why.** What is pushed is what was started and scanned, byte for byte, and the job that holds the rights runs nothing of the repository. Runners of both platforms are free for a public repository, so nothing is emulated and the image is tried as it will run. A signature and an attestation answer different questions: the signature says who made the image, in one command that names nothing but the signer, and the attestations carry how it was built and what is in it. cosign verifies all three from the registry without an account anywhere, which the first candidate showed, and `gh` reads the two attestations for whoever is signed in to it. The scanner is the one that is pinned by digest for the other checks, not an action: the tags of the action for it were moved to malicious code in March 2026.
- **What stops a release.** A tag of another form or for another version than the package, or off `main`. A check that fails. An image that does not start. A vulnerability of high or critical severity that has a fix, since a new build on a newer base or with a newer package removes it, or a base system past its end of life. One without a fix stops nothing: it is listed in the log of the run, and nothing in this repository can remove it. `.trivyignore` lists what is accepted, each with its reason.
- **Alternatives.** Emulating arm64 on one runner: one job less, and an image that is never started on the machine it is for. Docker's GitHub Builder workflow: it pushes in a job of its own, which leaves no place for a scan before the push. Pushing each platform by digest from its build job: every build job would hold the right to push. GitHub's attestations alone: cosign verifies them without an account too, but the plainest question, who made this image, would be answered only by naming the type of a statement. cosign alone: a signature, and no provenance that GitHub itself vouches for.
- **Consequences.** Each release leaves three tags: the version, which is the one to pull, and the version with `-amd64` and `-arm64`. There are no moving tags such as `latest`: `compose.yaml` names a version, with the digest of its index, and a pull request moves it to a new release once that release exists. So the commit that a tag is on names the release before its own. A required check of every pull request, the job `quick-start` of CI, verifies the signature of the image that the file names, with the command that the README gives a reader, before it starts that image: the file cannot be moved to an image that the release workflow did not sign. A pull request that changes the workflow, the Dockerfile or what they run tries every job but the last, so the last is tried for the first time by a release candidate.

---

## 9. Security

### Ingestion (`worker`)

| Threat | Control |
|---|---|
| SSRF, including into the operator's own network | Fetch only registry URLs; `https` only, with the certificate verified. The fetcher resolves the host itself, refuses it if any of its addresses is private, loopback, link-local, multicast or otherwise not public (cloud metadata addresses included), and connects to an address that passed, so a second DNS answer cannot send it elsewhere. Redirects are followed by hand and checked the same way: `https` only, to the same host or a parent or sub-domain of it, at most 3. A host on a private network cannot be allowed yet. Proxy settings from the environment are ignored, and no cookie is kept or sent. Article links found inside feeds are never fetched. The address that asks NVD about one CVE is the registry address of that source with the id of the CVE added to its query, and an id is stored in one form only, letters, digits and hyphens (§5). |
| The NVD API key reaching a log or another host | Only `worker` reads the key, from `TFA_NVD_API_KEY` or from the file that `TFA_NVD_API_KEY_FILE` names, such as a Docker secret; setting both is an error, and so is a key that is not one word of printable ASCII. Compose hands the key to `worker` by name and gives `.env` whole to no role. The key is held as a value that prints as asterisks, and it travels in the `apiKey` request header, never in the address, which proxies and servers write to their logs. The fetcher sends a header that a caller adds with the first request only, to the registry address, and drops it at any redirect, even one to the same host. It refuses a header of its own, such as `Host`, and a name or value that is not printable ASCII, so nothing a caller adds can change where a request goes or split it. No message of the fetcher repeats a request header, and a test reads the log of a cycle for the key. |
| Oversized or slow responses | 5 MB cap on the body, which also holds for a compressed body after decompression; 5 s to connect and 20 s for the whole fetch, name lookup included; max 200 entries per poll, bounded concurrency. One adapter has limits of its own, set in the code and not in the sources file: the file of EPSS scores may be 32 MB and take 60 s, because it is 3 MB packed and 13 MB when a server has it unpacked on the way. |
| A small file that unpacks into a very large one | The EPSS file is a gzip file, and the adapter unpacks it itself. Unpacking stops at 64 MB, five times the real file, however much the file claims to hold; a file that is cut short, damaged, or followed by more data is refused. At most 20 lines may stand before the names of the columns and 2,000,000 after them, empty lines included, so a file of millions of short lines is not read to its end. |
| XML attacks (XXE, entity expansion) | One parser for all XML. It refuses any document with a DOCTYPE, so no entity can be declared, expanded or fetched, and it caps the depth and the size of the tree it builds. |
| A broken or forged file of vulnerability data | A file is checked before any of it is stored: the KEV catalog must hold as many entries as it says, at most a tenth of them may be unreadable, and each entry needs a CVE id in the stored form and a date. A catalog that lost more than a tenth of the stored entries is refused and the stored one stays, because storing it would take the mark from vulnerabilities that are still exploited. Names are stored as plain text. Nesting too deep for the JSON reader is an error of that source, not a crash. The EPSS file must name its three columns, at most one row in a hundred may be unreadable, and a number must be written as a plain decimal from 0 to 1; a file with more than a tenth fewer scores than are stored is refused. An answer of NVD must hold one record, and that record must be about the CVE that was asked for, so the record of one CVE is never stored as another's; a field of it that cannot be read is left out and the record stands. |
| Poisoned content steering ranking | Source tiers; muted keywords; reasons shown for every item. |
| A failing source blocking others | Per-source timeout and failure counter. The wait before the next attempt doubles with each failure in a row, up to a day. At most 4 sources are fetched at once, and an error in one never stops the others. The lookups of NVD come last in a cycle and go one at a time, about half a minute of them at most, so they are never in the way of a feed that is being fetched, and a feed that falls due meanwhile is polled that much later. Checking and storing the EPSS file takes the worker about 3 s, during which it does nothing else, so that source is polled when the other polls of the cycle are over: no fetch is in flight that could run into its time limit meanwhile. |
| A source that fills the database | A poll reads at most 200 entries, and a source is polled every 5 minutes at the most. What it stores is deleted 180 days after it was published (§4), and a date does not get around that: an entry dated further back is not stored, and one dated ahead is taken as published now. That bounds the time and not the number. A source that sends new addresses with every poll still stores many items, which shows on the dashboard, and the operator switches it off in the sources file. |

### Dashboard (`web`)

| Threat | Control |
|---|---|
| Another site reading the dashboard through the reader's browser | A site can point a name of its own at the address of the dashboard, and the browser then treats the dashboard as part of that site. Only a request whose `Host` header is a name of the machine itself or the host of the base URL (§6) is answered, and one that names two hosts is refused. The base URL is read strictly, as a scheme, a host and a port, so that a request is compared with what the operator wrote and not with what a lenient parser made of it. |
| Unauthenticated access | Loopback bind by default; login required unless the operator sets `none`, and `none` together with a base URL beyond the machine itself does not start, so no name leads to a dashboard without a login. In the proxy mode a request is let in only when its connection comes from an address that the operator named and the header of the proxy names, once, a reader on the operator's list; from any other address it is refused whatever it says, and the mode does not start without all three settings (§6). With the login on, a request passes one door before any page: it lets in what is named as open and a request with a session that is alive, and nothing else, so no page is open by being forgotten. An address without a session gets the same answer whether it has a page or not. |
| A header that says who a request is from, written by someone else | The name of a reader and the address of a client are read from a header only where the connection comes from an address in `TFA_TRUSTED_PROXIES`, the first only in the proxy mode. A network of every address cannot be put on that list. From any other peer no header changes who is let in or how long an attempt to sign in waits, so a new address in `X-Forwarded-For` with every attempt gets around nothing. Of `X-Forwarded-For` the last address that is no proxy counts, and what a client wrote in front of it does not. No other forwarding header is read (`Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`), and uvicorn's `proxy_headers` stays off. What remains is the list itself: whoever can send a request from a trusted address is believed (§6). |
| Credential attacks | The password is kept as an Argon2id hash, through the bindings of the reference implementation and in one module, with the parameters that RFC 9106 recommends where memory is limited: 64 MiB, 3 passes, 4 lanes, which is 35 ms on eight cores and 0.3 s on half of one. There is no default password: the operator supplies the hash, and `tfa hash-password` makes it. The password is asked for without an echo, or read from standard input, and is never an argument of the command, where the history of the shell and the list of processes would keep it; it has 12 to 1,024 characters, and no rule about which. A hash says itself how much memory and time verifying it takes, so one from outside is checked before anything is verified against it: only Argon2id, at least 19 MiB and 2 passes, so that a guess is not cheap, and at most 256 MiB, 10 passes and 16 lanes, so that an attempt to sign in cannot use up the container. No message repeats a password or a hash. Guessing through the login is slow, and it cannot use up the container (§6, Attempts to sign in): one password is verified at a time, four attempts wait, and the rest are answered 429 at once. Measured in the image under the limits of Compose, of 50 attempts at once 5 are verified one after another and 45 are refused within a fifth of a second, and the container peaks at 150 MiB of its 512; on half a core the five take 1.6 s. After five wrong passwords from an address the wait before its next attempt doubles from a second up to 15 minutes, and after twenty from all addresses together everyone waits, up to a minute. The counts are in memory, so a wrong password writes nothing. The limits have a price: whoever keeps failing holds up a new login from the same address, and with many addresses makes everyone wait a minute at a time. A browser that is signed in is not affected, and a dashboard that is reached from outside belongs behind a private network (§7). The answer to a wrong password is the same whatever was wrong with it. |
| Session theft and fixation | The id of a session is 256 random bits, and the database keeps its SHA-256 and not the id. The cookie is `HttpOnly`, so no script reads it, and `SameSite=Strict`. Where the base URL is `https` it is also `Secure`, so it never travels without TLS, and its name starts with `__Host-`: a browser takes a cookie of such a name only from the host itself, over TLS, for every path and for no domain. A site next to the dashboard, on a neighbouring name or on the same name without TLS, can then neither set the cookie nor put one of its own in front of it, and a cookie of the plain name is not read at all. Signing out clears the cookie with the same marks, or a browser would not take the line. Every login makes a new id and takes over none that the browser had, so an id that was planted beforehand opens nothing. A session ends after 7 days without a visit and 30 days after the login; signing out deletes it, in the database too, so a copied cookie is worth nothing afterwards; a new password ends every session. A cookie of the session's name that comes twice is no session: a site next to the dashboard can put its own in front of the real one. |
| CSRF | A request that is no plain read, which is every method but GET and HEAD, is answered only when the browser says that it comes from a page of the dashboard. The browser says so in headers that a page cannot write: `Sec-Fetch-Site`, which has to be `same-origin` wherever it is sent, and otherwise `Origin`, which has to be the dashboard's own: the origin of the base URL where there is one, and for a request by a name of the machine itself plain http on that name. Behind a proxy that ends TLS a browser says `https://` while the dashboard sees plain HTTP, so it is the base URL that says which origin is the dashboard's, and the name without TLS is not it. A browser sends `Sec-Fetch-Site` only to an address with TLS or on its own machine, so under a base URL with plain `http` it is `Origin` that decides. A request that says neither is refused. This holds for the login and for signing out too, so another site can neither sign a browser in to a dashboard of its choosing nor out. With the login the session cookie is `SameSite=Strict`, a second control that does not depend on the first: the browser does not send it with a request that another site started. There is no token in the forms. It would have to travel in a body, which a button of the dashboard does not have (ADR-007), or in the address, where the history of the browser and the log of a proxy in front keep it. |
| Stored XSS from feed content | No HTML is stored. Templates auto-escape; scripts use `textContent` only. CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`. No inline scripts or styles. |
| Malicious or tracking links | Only `https` URLs to a named site are stored, without tracking parameters; a link to a numeric address or a bare host name, which could point into the reader's own network, is dropped at ingestion. Hostname shown next to the title; `rel="noopener noreferrer"`; `Referrer-Policy: same-origin`, so nothing is said to another site. To the dashboard itself the referrer is said, because under `no-referrer` a browser sends `null` as the origin of a form, and the origin is what an older browser has to show where a request comes from. |
| Clickjacking, MIME sniffing | `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, restrictive `Permissions-Policy`. When the base URL is `https`, every answer carries HSTS for a year, so a browser that was there once asks that host with TLS and in no other way. It is sent with every answer, because the dashboard cannot see whether TLS carried a request, and a browser takes it only from an answer that TLS carried. Not for the hosts under the dashboard's, which are not its to speak for, and not when the host is a name of the machine itself: a browser applies HSTS to every port of a host, and those names belong to every other program of the machine too. For the same reason a dashboard with `https` wants a host name of its own, with nothing on another port of it that speaks plain HTTP. Pages are sent with `Cache-Control: no-store`. |
| Injection | Parameterised queries through SQLAlchemy only; request models with length and type limits. A request that marks something carries nothing but its address, and no body is read: the id of an item, 64 hexadecimal digits as they are stored; one of four fixed words; for the whole day the moment its page was made and the number of the newest item it knew of, both in digits; and, from the page of a CVE, the id of that CVE. A request names no address: the answer leads back to Today, to the page of the CVE, which the dashboard builds from the id after it was found to be an id and nothing else, or to the Feed view, which the request names by a fixed word together with the filters the view had. Those are read as the view reads them and written anew, so the way back holds what was understood and not what was sent. What cannot be an id or a moment is answered without a question to the database. The Feed view is asked by its address, and every value in it has a type and a length limit: a category is one of the five that items have, the id of a source and a tag have the form and the length of those, a day is a date of the calendar, a box has one value, a page is a number of six digits at most, and a search is at most 100 characters. An address with a value that fits none of this, or with a name given twice, is refused before the database is asked. A search is compared as text and never read as a pattern: there is no LIKE and so no wildcard to escape, and what was typed reaches SQLite as a bound value. |
| The dashboard changing what `worker` stored | `web` writes `item_state` and `sessions` and nothing else (ADR-006), the first only for an item that is stored. Marking is never done by reading an address: a link, an image or a prefetch cannot mark anything. |
| Third-party code in the browser | None: no CDN, no analytics, no external requests. No interactive API documentation and no JSON API either; errors are plain HTML pages. |

Every row of this table has tests that show it, and `tests/test_web_security.py` names them row by row. That file also walks the routes of the application as it is built, in every mode, and asks every page of a database that is full of hostile text. A route that is added to the dashboard is covered by it without anyone remembering to, and a row that is added here fails it until its tests are named.

### Container and host

| Threat | Control |
|---|---|
| Container breakout or privilege gain | Non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, no Docker socket, no host mounts except read-only `config/`. |
| Secret leakage into the image | `.dockerignore` is an allow-list; secrets arrive at run time only. |
| Tampered or vulnerable image | Digest-pinned base images. A release image is scanned before it is pushed, and a vulnerability of high or critical severity that has a fix stops the release. It is signed with cosign and published with attestations of how it was built and of what it holds (ADR-011). `compose.yaml` names it by the digest of its index, so what runs is what was signed, and the README gives the command that verifies it. Nothing in the image installs a package: the installer is removed from it. |
| Data loss | One SQLite file on a named volume. The deployment guide has the commands that back it up and restore it, followed with the volume deleted in between, and says to back up before an upgrade: there is no way back from a migration but the backup. |
| Leaks in logs | Structured logs; the profile, credentials and session IDs are never logged. Of the profile the log says how many products and muted keywords it holds. The reasons of a score name the operator's products: they are stored for the dashboard, a score that is printed leaves them out, and a pass of scoring, or of deleting old items, that fails is logged without the message of its error, which could hold a row of the database. A message about a mistake in the profile or in the sources file names the line or the entry and repeats no value of the file: a feed address can carry a token, and the profile is the operator's stack. Of the profile it repeats no key either. One reader for both files builds plain data only and quotes nothing of what it could not read. An error of the database names the statement that failed and not the values it was given, so what the reader searched for, the text of a feed and the reasons of a score do not reach the log through the message of an error. `web` writes no line for a request, and an address that it refuses is repeated neither on the error page nor in the refusal. Of a login the log says that someone signed in, failed to, or signed out, and never what was typed: a password typed into the wrong place is a password. A sign-in that succeeded or failed is logged with the address it came from. An attempt that was told to wait leaves no line, so whoever keeps asking does not fill the log. The settings do not show the hash when they are printed. A request that the proxy mode refuses is logged at the debug level alone, which is off unless the operator asks for it, with the reason and the address of its connection, and never with the name that was given or with what was asked for. The address of an attempt behind a proxy is logged only after it was read as an address; what else `X-Forwarded-For` held is not repeated. At its start `web` says how many addresses and readers it was told of, and not which. |
