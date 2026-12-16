[![CI](https://github.com/TsSerV/threat-feed-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/TsSerV/threat-feed-aggregator/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/TsSerV/threat-feed-aggregator/badge)](https://scorecard.dev/viewer/?uri=github.com/TsSerV/threat-feed-aggregator)

# Threat Feed Aggregator

Threat Feed Aggregator will collect security news, analysis, post-mortems and vulnerability
advisories from the sources you choose, and rank them against the software you run. It is
self-hosted and starts with one command. It uses no LLM: every item shows the rules that
put it in front of you.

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

Early. Nothing runs yet. The design is in
[Architecture and decisions](docs/architecture.md), and the quick start below describes the
first release.

## Quick start

You need [Docker with Compose](https://docs.docker.com/compose/install/).

```sh
git clone https://github.com/TsSerV/threat-feed-aggregator.git
cd threat-feed-aggregator
cp -r config.example config
cp .env.example .env
docker compose up -d
```

Open <http://127.0.0.1:8000>. The dashboard listens on your own machine only.

Then make it yours:

- `config/sources.yaml` turns sources on and off.
- `config/profile.yaml` lists the products you run and sets the thresholds.

Both files are git-ignored. The worker picks up changes on its next cycle.

`docker compose down` stops it and keeps the data. `docker compose down -v` deletes the data.

## Documentation

- [Architecture and decisions](docs/architecture.md): how it works, what it stores, the
  threat model, and why each choice was made.
- [Development](docs/development.md): setting up, running the checks, and how changes are made.
- [Security policy](SECURITY.md): how to report a vulnerability.

## License

MIT. See [LICENSE](LICENSE).
