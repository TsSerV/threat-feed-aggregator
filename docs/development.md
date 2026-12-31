# Development

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) 0.13 or later; an older uv refuses to run in this project, because it would rewrite `uv.lock` in an older format. uv installs Python 3.14 for you.

```sh
git clone https://github.com/TsSerV/threat-feed-aggregator.git
cd threat-feed-aggregator
uv sync
make check
```

`make check` runs what the CI `check` job runs: a check that no private file (local configuration, `.env`, a database, personal notes) is tracked, ruff (lint and format), mypy in strict mode, and pytest. `make format` rewrites files to match the style.

`make audit` checks every locked dependency for known vulnerabilities with pip-audit. It needs the network.

Dependencies resolve only to releases at least seven days old (`exclude-newer` in `pyproject.toml`), the same cooldown Dependabot keeps, so `uv add` and `uv lock` never pick a release published hours ago. For a fix that cannot wait, the comment next to that setting says how to let one package through.

Run the command from the checkout:

```sh
mkdir -p data
export TFA_DATA_DIR=data TFA_CONFIG_DIR=config.example TFA_LOG_FORMAT=console TFA_AUTH_MODE=none
uv run tfa --help
uv run tfa migrate
uv run tfa worker --once
```

`tfa worker` keeps running and polls each source when it is due; `--once` does one round and exits. Stop a running worker with Ctrl+C.

`uv run tfa web` serves the dashboard at <http://127.0.0.1:8000>. It answers only when it is asked by that address or as `localhost`, or by the host of `TFA_BASE_URL` where one is set, which needs the login. `TFA_AUTH_MODE=none` above switches the login off, as the quick start does; without it the dashboard asks for a password and is locked until one is set. For the login, `uv run tfa hash-password` makes a hash: set it as `TFA_PASSWORD_HASH`, in single quotes, with `TFA_AUTH_MODE=password`.

Settings are `TFA_` environment variables; `.env.example` lists the ones an operator sets. `TFA_DATA_DIR` is the folder of the database. It defaults to `/data`, the volume in the container, so a run from the checkout needs its own; `data/` is git-ignored. `TFA_CONFIG_DIR` is the folder with `sources.yaml` and `profile.yaml`, `/config` by default; point it at `config.example`, or at your own `config/`. Logs are JSON, one object per line on stderr. `TFA_LOG_FORMAT=console` makes them easier to read, and `TFA_LOG_LEVEL=debug` shows more.

## Changing the database

The tables are described in `models.py`, and every change to them needs a migration. With the variables above set and the database up to date, change the model and generate one:

```sh
uv run alembic revision --autogenerate --rev-id 0002 -m "what changes"
```

Revision IDs count up. Read the generated file and tidy it: autogenerate misses renames, for example. A test compares the migrations with the models, and fails when one is missing. Never edit a migration that has reached `main`.

## Container image

```sh
docker build --tag threat-feed-aggregator:dev .
docker run --rm --read-only --cap-drop ALL threat-feed-aggregator:dev tfa --version
```

Run the three roles the way the quick start does:

```sh
cp -r config.example config
cp .env.example .env
docker compose up --build
```

The image runs as an unprivileged user on a read-only root filesystem. CI builds it and starts every role the same way on each pull request.

## Security checks

The Security workflow runs on every pull request, on `main`, and once a week:

- CodeQL scans the Python code and the workflows.
- Dependency review fails a pull request that adds a dependency with a known vulnerability or a licence outside the allowed list.
- pip-audit checks every locked dependency, the same way as `make audit`.
- [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole git history for secrets.
- [actionlint](https://github.com/rhysd/actionlint) and [zizmor](https://docs.zizmor.sh/) check the workflows.
- [hadolint](https://github.com/hadolint/hadolint) checks the Dockerfile.
- [Trivy](https://trivy.dev/) scans the configuration for misconfigurations. `.trivyignore` lists the accepted findings, each with its reason.

The scanners run from images pinned by digest in `.github/scanners/Dockerfile`, which Dependabot keeps up to date. `make scan` runs all of them locally with the same versions, and `make actionlint`, `make zizmor`, `make hadolint`, `make trivy-config` and `make gitleaks` run one each. They need Docker only. Run them after changing a workflow or the Dockerfile.

The Scorecard workflow runs [OpenSSF Scorecard](https://scorecard.dev/) on every push to `main` and once a week. It rates how the repository handles pinning, token permissions, reviews, branch rules and the like. The results appear as code scanning alerts and in the Scorecard badge of the README; they do not block a pull request.

## Layout

```
src/threat_feed_aggregator/   the package; cli.py is the `tfa` command, migrations/ the Alembic migrations
tests/                        tests, one file per module; fixtures/ holds feeds, hostile ones included, parts of the KEV catalog and of the EPSS file, answers of the NVD API, and made-up items with the score each must get. test_web_security.py goes over the whole dashboard: every route in every mode, and the threat model row by row
scripts/                      repository tooling, such as the private-files check
docs/                         design and guides
```

## Making a change

One issue per change, a branch named `type/<issue>-short-name` (`feat`, `fix`, `chore`, `ci`, `docs`), a pull request, and a squash merge. Commits on `main` are signed, and `make check` passes before a pull request is opened.
