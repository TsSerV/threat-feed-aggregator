# Releases

What each release holds, the newest first. A release is an image,
`ghcr.io/tsserv/threat-feed-aggregator:<version>`, for `linux/amd64` and `linux/arm64`. The
[README](README.md#quick-start) says how to run it and
[how to verify it](README.md#verifying-the-image), and the
[deployment guide](docs/deployment.md#upgrade) how to upgrade.

## 0.1.0

The first release.

### What it collects

- RSS and Atom feeds from a file that you edit, each on its own schedule, a few at a time.
  The example file holds twenty-two feeds, nine of them switched on: four news sites, two
  CERTs, and the security notices of AWS, Kubernetes and HashiCorp.
- Three catalogs of vulnerability data: the Known Exploited Vulnerabilities of CISA, the
  EPSS scores of FIRST, and the record that the NVD has of each CVE an article names.
- Every feed is read over `https` alone, never from a private address, within limits of size
  and time, and no address found inside a feed is followed. An article is stored once, as
  plain text with a clean link, whatever the feed sent.

### What it does with it

- It finds the CVEs and the weaknesses (CWE ids) that an article names, and tags a
  post-mortem as one.
- It scores every article against a profile of the products you run, which only the worker
  reads and which never leaves the machine. What names a product, or a CVE that affects one
  or is known to be exploited, comes first, and each article shows the reasons for its
  score. The weights and the two thresholds can be set.
- Articles about the same CVE are one row, with the other sites under it.
- It keeps an article for 180 days, and a bookmarked one for as long as it is bookmarked.

### The dashboard

- **Today**: the last 24 hours, the priorities first. **Feed**: everything that is stored,
  with a search and filters by category, source, tag, day, what matches your stack, unread
  and bookmarked. **Vulnerabilities**: the CVEs of the last week, each with whether it is
  exploited, how likely it is to be, and how severe it is. **Sources**: how each source is
  doing, and why one failed.
- An article is marked as read or bookmarked, and a day is marked as read with one button.
- It is rendered on the server and works without JavaScript. A small script adds keys. There
  is a light and a dark theme, and nothing is loaded from another site.
- Every kind of page is checked against the WCAG 2.2 AA rules of axe, in a real browser.

### Access

- The quick start is a dashboard without a login, which only its own machine reaches:
  Compose publishes the port on `127.0.0.1` alone.
- A login with one password, kept as an Argon2id hash, with sessions, and with a growing
  wait after wrong passwords.
- Or a proxy in front that has asked who the reader is: oauth2-proxy, Authelia, Tailscale
  Serve. The deployment guide describes two ways with a proxy that were followed.

### Running it

- One image with three roles: `migrate`, `worker` and `web`. Each runs as an unprivileged
  user on a read-only file system, with every capability dropped. Only the worker makes
  requests to the internet, and only the dashboard takes any.
- One SQLite file on a volume. The deployment guide has the commands for backup, restore
  and upgrade.
- The image is scanned before it is published, signed with cosign, and published with
  attestations of how it was built and of what it holds.

### What it does not do yet

- Send a notification.
- Sign in with OpenID Connect.
- Show the same story as one row where the articles name no CVE.
- Offer a ready way to reach it from another machine: that is yours to set up.
