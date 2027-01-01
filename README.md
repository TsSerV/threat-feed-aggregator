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

Early, and already usable. A release is an image on `ghcr.io` for `linux/amd64` and
`linux/arm64`, and [Releases](CHANGELOG.md) says what each one holds.

What works today:

- It reads the RSS and Atom feeds you list, a few at a time, each on its own schedule.
- It stores every article once, as plain text with a clean link, whatever the feed sent.
- The dashboard shows the last 24 hours in a light or a dark theme, ranked against the
  products you list: what names one, or a CVE that affects one, comes first, with the
  reasons next to it.
- It finds the CVEs that articles name, and shows which articles name each.
- Articles about the same CVE are one row, with the other sites listed under it.
- You mark an item as read or bookmark it, and mark a whole day as read with one button.
- The Sources view says how each feed is doing: when it was last read, how many articles
  it gave in a week, and why it failed if it did.
- It keeps an article for 180 days, and one that you bookmarked for as long as it is
  bookmarked.
- It can ask for a password before it shows anything. The quick start leaves that off.
  Or it leaves the question to a proxy in front of it that already knows who you are
  (oauth2-proxy, Authelia, Tailscale Serve).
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
- A notification. What is urgent is seen when the dashboard is opened.
- A ready way to reach it from another machine. Compose publishes the port on your
  machine only, and what leads to it from elsewhere is yours to set up: the
  [deployment guide](docs/deployment.md) describes two ways that were followed, each with
  a proxy in front.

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

The first start pulls the image that `compose.yaml` names from `ghcr.io`, about 63 MB,
and builds nothing. Then open <http://127.0.0.1:8000>: the first articles are there within
seconds. **Vulnerabilities**, at the top of the page, lists the CVEs that the articles of
the last week name, and says of each whether it is known to be exploited (CISA KEV), how
likely it is to be (EPSS), and how severe it is (CVSS). **Feed** lists everything that is
stored, with a search and filters. The dashboard listens on your own machine only, which is
why it asks for no password. The last point of the list below says how to have a login all
the same.

Then make it yours: `config/sources.yaml` lists the feeds, and any RSS or Atom feed with an
`https` address can be added. Your copy holds twenty-two feeds. Nine are switched on: four
news sites, two CERTs, and the security notices of AWS, Kubernetes and HashiCorp. The
others wait for `enabled: true`: the advisories of Microsoft, Elastic, Jenkins, Python and
Oracle, the releases of Chrome, the post-mortems of Cloudflare, and the blogs of six
research teams. The file is git-ignored, and the worker picks up a change within a minute
or so. `config/profile.yaml` lists the products you run, and the copy you
made holds a few examples that the feeds write about in most weeks, so an article that
names one shows why it stands where it does: [Your stack](#your-stack) says how to put
your own there.

The severity scores come from the NVD, which answers 5 requests in 30 seconds. The CVEs
named last are asked about first and have their score within seconds; the older ones follow
over a few minutes. A free [API key](https://nvd.nist.gov/developers/request-an-api-key) in
`.env` makes that ten times faster.

- **Sources**, at the top of the page, says how each feed is doing, and why one failed if
  it did. `docker compose logs worker` shows every poll.
- `docker compose down` stops it and keeps the data. `docker compose down -v` deletes the
  data.
- To update: `git pull`, then `docker compose up -d`. `compose.yaml` then names a newer
  image, and Compose pulls it. If the dashboard then says that it is locked, your `.env`
  is from before the login: the page names the line to add. Back up first:
  [Deployment](docs/deployment.md#backup-and-restore) says how.
- The dashboard asks for no password, because `.env` says `TFA_AUTH_MODE=none`. That suits
  a dashboard that only your machine can reach. To have a login all the same, run
  `docker compose run --rm web tfa hash-password`, put the line that it prints into
  `.env`, set `TFA_AUTH_MODE=password` there, and run `docker compose up -d` again.

## Verifying the image

The image is signed by the workflow that built it, and
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) checks the
signature without an account anywhere. In your copy of the repository, before the first
start or after it:

```sh
image=$(docker compose config --images | sort -u)
cosign verify "$image" \
  --certificate-identity-regexp '^https://github\.com/TsSerV/threat-feed-aggregator/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

It passes only for an image that the release workflow of this repository signed while it
ran for a version tag. `compose.yaml` names the image by its digest, so what you verify
is what Compose pulls. [Deployment](docs/deployment.md#verifying-the-image) has two more
checks: how the image was built, and what it holds.

## Your stack

`config/profile.yaml` says what you run. With it the dashboard is more than a reader: an
article that names one of your products, or a CVE that affects one, goes to the **Priority**
group at the top of the page and says why. Without the file nothing matches, and the
dashboard is a plain reader.

```yaml
products:
  - name: Terraform
    cpe: [hashicorp:terraform]
  - name: Kubernetes
    aliases: [k8s]
    cpe: [kubernetes:kubernetes]
muted_keywords: [webinar]
```

- `name` and `aliases` are looked for in titles and excerpts, as whole words, whatever
  their case: `Java` is not found in "JavaScript". A full name works best: `Vault` alone
  also finds "Azure Key Vault".
- `cpe` is the name the NVD files the product under, as `vendor:product`. It is optional.
  With it a CVE is matched to the product exactly, and without it by name.
- `muted_keywords` take an article that has one of them off the page, unless much else
  speaks for it.

What is found adds to a score, and the article shows each reason: a product in the title
adds 40, a CVE that affects a product 40, a CVE that is known to be exploited 30. From 70
an article is a priority. Below 20 it is left out, unless it is news, analysis, a
post-mortem or an alert of a CERT, and the Feed view lists what was left out when you
ask it to. The weights and the two thresholds can be set in the file:
[Configuration](docs/configuration.md#profileyaml) lists them with their defaults, and
every other key of the file with its limits.

The file is git-ignored, and only the worker reads it. The log says how many products it
holds, never which. The worker notices a change within a minute or so and ranks every
stored article again.

## Documentation

- [Architecture and decisions](docs/architecture.md): how it works, what it stores, the
  threat model, and why each choice was made.
- [Configuration](docs/configuration.md): every setting of `.env`, every key of
  `sources.yaml` and of `profile.yaml`, and what cannot be set.
- [Deployment](docs/deployment.md): reaching the dashboard from other devices, backup and
  restore, upgrading, and a lost password.
- [Development](docs/development.md): setting up, running the checks, and how changes are made.
- [Releases](CHANGELOG.md): what each release holds.
- [Security policy](SECURITY.md): how to report a vulnerability, and which release gets
  fixes.

## License

MIT. See [LICENSE](LICENSE).
