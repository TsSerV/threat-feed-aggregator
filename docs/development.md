# Development

You need [uv](https://docs.astral.sh/uv/getting-started/installation/). It installs Python 3.14 for you.

```sh
git clone https://github.com/TsSerV/threat-feed-aggregator.git
cd threat-feed-aggregator
uv sync
make check
```

`make check` runs everything CI runs: ruff (lint and format), mypy in strict mode, and pytest. `make format` rewrites files to match the style.

Run the command from the checkout:

```sh
uv run tfa --help
```

## Container image

```sh
docker build --tag threat-feed-aggregator:dev .
docker run --rm --read-only --cap-drop ALL threat-feed-aggregator:dev tfa --version
```

Run the three roles the way the quick start will:

```sh
cp -r config.example config
cp .env.example .env
docker compose up --build
```

The image runs as an unprivileged user on a read-only root filesystem. CI builds it and starts every role the same way on each pull request.

## Layout

```
src/threat_feed_aggregator/   the package; cli.py is the `tfa` command
tests/                        tests, one file per module
docs/                         design and guides
```

## Making a change

One issue per change, a branch named `type/<issue>-short-name` (`feat`, `fix`, `chore`, `ci`, `docs`), a pull request, and a squash merge. Commits on `main` are signed, and `make check` passes before a pull request is opened.
