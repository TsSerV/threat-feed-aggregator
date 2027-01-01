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

## Tests in a browser

```sh
uv run playwright install --only-shell chromium
make browser
```

`make browser` runs `tests/test_browser.py`, which starts the dashboard behind a real server and drives Chromium with [Playwright](https://playwright.dev/python/). The other tests read a page as text; these show what only a browser can: the keys, a button that marks without a new page, the article that becomes read when it is opened, the login form, and that the content security policy lets the dashboard's own script and style in. They also judge every kind of page with [axe](https://github.com/dequelabs/axe-core), in every mode, light and dark, at 360 and 900 px, by the rules for WCAG 2.2 at level AA. What axe cannot decide fails the test like what it finds, so that a person looks at it.

The first command downloads the build of Chromium that the locked version of Playwright names, about 110 MB, into the cache of Playwright; on Linux, add `--with-deps` for the system libraries, as CI does. It is needed once, and again when Playwright moves in `uv.lock`. `make check` leaves these tests out, and CI runs them in a job of its own, `browser`. One of them alone needs the mark as well: `uv run pytest -m browser -k finger`. A test asks no other site for anything: a request that leaves the dashboard is answered by the test itself.

Two things no tool judges, so they are done by hand after a change to a page, to the style sheet or to the script:

- **The keyboard alone**, in a browser window, light and dark. Tab reaches the link that skips to the content first, and then everything in the order of the page. What is in focus shows its outline, and nothing covers it. A button that is pressed with Enter or Space keeps the focus. The keys that the page names work, and none of them does anything while a field is typed in.
- **A screen reader**, such as VoiceOver with Safari on a Mac or NVDA with Firefox on Windows. The landmarks and the headings of each view. A row, from its title to its buttons, each button with the title of its item. A button that is pressed, and what is said then. The filters, each field with its label, and their fold with its state. The login after a wrong password, which is said at once. A page that turns the reader away, and the way on from it.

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

Run the three roles the way the quick start does, with the image that is built from your copy:

```sh
cp -r config.example config
cp .env.example .env
docker compose -f compose.yaml -f compose.build.yaml up --build
```

`compose.yaml` alone is what an operator runs: it names the image of the last release, which Compose pulls, and it builds nothing. `compose.build.yaml` puts the image that is built from the checkout in its place, `threat-feed-aggregator:dev`, and changes nothing else of a role. Compose reads a `compose.override.yaml` of your own only where no file is named, so name it as a third file if you have one.

The image runs as an unprivileged user on a read-only root filesystem. On each pull request the job `image` of CI builds it and starts every role with both files, and the job `quick-start` follows the quick start of the README with `compose.yaml` alone, so that the files of a commit are shown to run the release that they name. Before it starts that image it verifies its signature, with the command of the README.

## Making a release

A release is an image on `ghcr.io` for `linux/amd64` and `linux/arm64`, made by `.github/workflows/release.yml` from a tag. Why it is built this way is in [Architecture and decisions](architecture.md), ADR-011. These steps were followed twice so far: for the candidate `v0.1.0-rc.1`, and for `v0.1.0`.

1. `main` holds what is to be released, and `version` in `pyproject.toml` is its version. `CHANGELOG.md` has the notes of that version as its first section: a test fails while it has none.
2. An administrator of the repository creates a signed tag on a commit of `main` and pushes it: `v0.1.0`, or `v0.1.0-rc.1` for a candidate of that version. No other role can create a tag `v*`, and nobody can move or delete one.
3. The workflow checks the tag (`scripts/release_version.py`), runs the checks again, and builds, starts and scans the image on each platform. Then the last job waits in the environment `release` for its reviewer.
4. Once it is let through, it pushes the image, signs it and attests it. The summary of the run names the image, its digests and the workflow that signed it.
5. The owner publishes the release on GitHub, with the section of `CHANGELOG.md` as its notes. A candidate gets none.
6. A pull request then names the new image in `compose.yaml`: its version, and next to it the digest of the index, from the summary of the run. Until it is merged, the quick start runs the release before. Dependabot reads `compose.yaml` for this. It has opened no such pull request yet: the ones for the candidate and for `0.1.0` were made by hand.

What stops it, and where to look:

- **The tag.** Another form than `v0.1.0` or `v0.1.0-rc.1`, another version than the package, or a commit that is not on `main`. The job `version` says which.
- **A check**: `make check`, `make browser` or `make audit`, as on a pull request.
- **The scan.** `make trivy-image` fails on a vulnerability of high or critical severity that has a fix, and on a base system past its end of life. Usually the fix is a newer base image, which Dependabot proposes, or a newer package. A finding that is accepted goes into `.trivyignore` with its reason. To see what a release would see:

```sh
docker build --tag threat-feed-aggregator:dev .
docker save threat-feed-aggregator:dev --output image.tar
chmod a+r image.tar                        # on Linux the file is written for its owner alone, and the scanner is another user
make trivy-image IMAGE=image.tar           # what stops a release
make trivy-image-report IMAGE=image.tar    # everything the scanner knows of the image
make trivy-sbom IMAGE=image.tar            # what the image holds, as sbom.spdx.json
```

A pull request that changes the workflow, the Dockerfile, the Makefile or the files they read runs the same jobs and pushes nothing.

## Security checks

The Security workflow runs on every pull request, on `main`, and once a week:

- CodeQL scans the Python code and the workflows.
- Dependency review fails a pull request that adds a dependency with a known vulnerability or a licence outside the allowed list.
- pip-audit checks every locked dependency, the same way as `make audit`.
- [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole git history for secrets.
- [actionlint](https://github.com/rhysd/actionlint) and [zizmor](https://docs.zizmor.sh/) check the workflows.
- [hadolint](https://github.com/hadolint/hadolint) checks the Dockerfile.
- [Trivy](https://trivy.dev/) scans the configuration for misconfigurations, and the release workflow scans the built image with it for known vulnerabilities. `.trivyignore` lists the accepted findings, each with its reason.

The scanners run from images pinned by digest in `.github/scanners/Dockerfile`, which Dependabot keeps up to date. `make scan` runs all of them locally with the same versions, and `make actionlint`, `make zizmor`, `make hadolint`, `make trivy-config` and `make gitleaks` run one each. They need Docker only. Run them after changing a workflow or the Dockerfile.

The Scorecard workflow runs [OpenSSF Scorecard](https://scorecard.dev/) on every push to `main` and once a week. It rates how the repository handles pinning, token permissions, reviews, branch rules and the like. The results appear as code scanning alerts and in the Scorecard badge of the README; they do not block a pull request.

## Layout

```
src/threat_feed_aggregator/   the package; cli.py is the `tfa` command, migrations/ the Alembic migrations
tests/                        tests, one file per module; fixtures/ holds feeds, hostile ones included, parts of the KEV catalog and of the EPSS file, answers of the NVD API, and made-up items with the score each must get. test_web_security.py goes over the whole dashboard: every route in every mode, and the threat model row by row. test_browser.py drives the dashboard in a real browser, and `make browser` runs it. test_configuration.py reads docs/configuration.md: a setting, a key of a configuration file or a limit that changes fails it until the page says the same. test_compose.py reads the two Compose files and who follows them: the jobs of CI, the guides and Dependabot. test_release_documents.py reads what the documents say of a release: the command that verifies an image, which CI runs word for word, the notes in CHANGELOG.md, and every link between the documents
scripts/                      repository tooling: the private-files check, release_version.py, which says which version a tag releases, and draw_favicon.py, which makes static/favicon.png from static/favicon.svg. Run it after a change to the drawing; `make browser` checks that the two show the same
docs/                         the design, the reference of the configuration, and guides
```

## Making a change

One issue per change, a branch named `type/<issue>-short-name` (`feat`, `fix`, `chore`, `ci`, `docs`), a pull request, and a squash merge. Commits on `main` are signed, and `make check` passes before a pull request is opened.
