[![CI](https://github.com/TsSerV/threat-feed-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/TsSerV/threat-feed-aggregator/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/TsSerV/threat-feed-aggregator/badge)](https://scorecard.dev/viewer/?uri=github.com/TsSerV/threat-feed-aggregator)

# Threat Feed Aggregator

Threat Feed Aggregator collects security news, analysis, post-mortems and vulnerability
advisories from the sources you choose, and ranks them against the software you run. It
is self-hosted and starts with one command. It uses no LLM: every item shows the rules
that put it in front of you.

## Why

Security news is spread over dozens of feeds, and most of it is not about anything you
run. Commercial tools filter it for teams, at team prices. This is the personal version:

- You describe your stack once, in a file that never leaves your machine.
- Items that mention it, or a CVE that affects it, rise to the top. So do CVEs that are
  known to be exploited (CISA KEV) or likely to be (EPSS).
- The same story from five sites appears once.
- News, analysis and post-mortems that match nothing still appear, below the matches, so
  it also works as a plain reader.

## Status

Early, and already usable.

What works today:

- It reads the RSS and Atom feeds you list, a few at a time, each on its own schedule.
- It stores every article once, as plain text with a clean link, whatever the feed sent.
- The dashboard shows the last 24 hours in a light or a dark theme, ranked against the
  products you list: what names one, or a CVE that affects one, comes first, with the
  reasons next to it.
- It finds the CVEs that articles name, and shows which articles name each.
- Articles about the same CVE are one row, with the other sites listed under it.
- You mark an item as read or bookmark it, and mark a whole day as read with one button.
- It keeps an article for 180 days, and one that you bookmarked for as long as it is
  bookmarked.
- The Feed view lists everything that is stored, newest first. You search titles and
  excerpts, and filter by category, source, tag, day, what matches your stack, unread
  and bookmarked.
- It tags an article with the weaknesses (CWE ids) it names, and a post-mortem as one.
- It marks the CVEs that are known to be exploited, from the CISA KEV catalog, and shows
  their [EPSS](https://www.first.org/epss/) score from FIRST: the estimated chance of
  exploitation in the next 30 days.
- It asks the [NVD](https://nvd.nist.gov/) about each of those CVEs, and shows the CVSS
  score and the description. This product uses the NVD API but is not endorsed or certified
  by the NVD.

What does not yet:

- One row for the same story where the articles name no CVE.
- A login. Until there is one, the dashboard is for your own machine only.

The design is in [Architecture and decisions](docs/architecture.md).

## Quick start

You need [Docker with Compose](https://docs.docker.com/compose/install/).

```sh
git clone https://github.com/TsSerV/threat-feed-aggregator.git
cd threat-feed-aggregator
cp -r config.example config
cp .env.example .env
docker compose up -d
```

The first start builds the image, which takes about a minute. Then open
<http://127.0.0.1:8000>: the first articles are there within seconds. **Vulnerabilities**, at
the top of the page, lists the CVEs that the articles of the last week name, and says of
each whether it is known to be exploited (CISA KEV), how likely it is to be (EPSS), and how
severe it is (CVSS). **Feed** lists everything that is stored, with a search and filters.
The dashboard listens on your own machine only.

Then make it yours: `config/sources.yaml` lists the feeds, and any RSS or Atom feed with an
`https` address can be added. The file is git-ignored, and the worker picks up a change
within a minute or so. `config/profile.yaml` lists the products you run; the comments in
it say how. Without it, the dashboard is a plain reader.

The severity scores come from the NVD, which answers 5 requests in 30 seconds. The CVEs
named last are asked about first and have their score within seconds; the older ones follow
over a few minutes. A free [API key](https://nvd.nist.gov/developers/request-an-api-key) in
`.env` makes that ten times faster.

- `docker compose logs worker` shows what was read, and why a feed failed if one did.
- `docker compose down` stops it and keeps the data. `docker compose down -v` deletes the
  data.
- To update: `git pull`, then `docker compose up -d --build`.

## Documentation

- [Architecture and decisions](docs/architecture.md): how it works, what it stores, the
  threat model, and why each choice was made.
- [Development](docs/development.md): setting up, running the checks, and how changes are made.
- [Security policy](SECURITY.md): how to report a vulnerability.

## License

MIT. See [LICENSE](LICENSE).
