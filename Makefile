.PHONY: check private-files lint types test browser format audit \
	scan actionlint zizmor hadolint trivy-config trivy-image trivy-image-report trivy-sbom gitleaks

# Everything the CI check job runs. Passes before every pull request.
check: private-files lint types test

# Fails if local configuration, secrets, databases or notes are tracked by git.
private-files:
	uv run python scripts/check_private_files.py

lint:
	uv run ruff check .
	uv run ruff format --check .

types:
	uv run mypy

test:
	uv run pytest

# The dashboard in a real browser: what its script does, and an accessibility check. Needs
# the browser of Playwright, once: uv run playwright install --only-shell chromium
browser:
	uv run pytest -m browser

# Rewrites files: formats the code and applies safe lint fixes.
format:
	uv run ruff format .
	uv run ruff check --fix .

# Known vulnerabilities in every locked dependency, for all platforms, from the lock file
# rather than from the installed environment. Needs the network. CI runs it too.
# pip-audit runs in a throwaway environment, so its own dependencies never reach .venv,
# where they could change how the tests run.
audit:
	@requirements=$$(mktemp) && trap 'rm -f "$$requirements"' EXIT && \
	uv export --frozen --all-groups --no-emit-project --quiet --output-file "$$requirements" && \
	uv run --isolated --only-group audit \
		pip-audit --disable-pip --strict --requirement "$$requirements"

# Scanners. Each runs from the image pinned in .github/scanners/Dockerfile, so a local run and
# CI use the same version. They need Docker and nothing else.
SCANNERS := .github/scanners/Dockerfile

# Builds one stage of the scanners Dockerfile, which only pulls that stage's pinned image.
build_scanner = docker build --quiet --target $(1) --tag tfa-scanner-$(1) - < $(SCANNERS) > /dev/null

# The checkout is mounted read-only into a container with a read-only root filesystem, no
# capabilities and no privilege escalation. Scanners that need no network get --network none.
run_scanner = docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
	--security-opt no-new-privileges --volume "$(CURDIR):/repo:ro" --workdir /repo

scan: actionlint zizmor hadolint trivy-config gitleaks

# Workflow syntax, expressions and the shell in run: steps.
actionlint:
	@$(call build_scanner,actionlint)
	$(run_scanner) --network none tfa-scanner-actionlint

# Workflow security. Online audits, such as checking that every pinned commit belongs to the
# action it claims to be, run when GH_TOKEN is set; without it zizmor audits offline.
zizmor:
	@$(call build_scanner,zizmor)
	$(run_scanner) --env GH_TOKEN tfa-scanner-zizmor \
		--persona auditor --cache-dir /tmp/zizmor .github/workflows

hadolint:
	@$(call build_scanner,hadolint)
	$(run_scanner) --network none tfa-scanner-hadolint \
		/bin/hadolint Dockerfile .github/scanners/Dockerfile

# Misconfigurations, with the checks built into the pinned release, so the result does not
# change between runs. .trivyignore lists the accepted findings. The scanners Dockerfile is
# skipped: it only names third-party images, and nothing is built from it into the product.
trivy-config:
	@$(call build_scanner,trivy)
	$(run_scanner) --network none tfa-scanner-trivy config \
		--skip-check-update --skip-version-check --disable-telemetry --cache-dir /tmp/trivy \
		--skip-dirs .github/scanners --exit-code 1 .

# Known vulnerabilities in a built image, before it is released: the release workflow runs
# this on the image of each platform. It reads a file that `docker save` wrote, so the
# scanner is given no Docker socket. What stops a release is a vulnerability of high or
# critical severity that has a fix, since a new build on a newer base or with a newer
# package removes it, and a base system that is past its end of life. One without a fix
# is listed by `make trivy-image-report` and stops nothing: nothing here can remove it.
# .trivyignore lists what is accepted. The database of vulnerabilities is fetched, and
# kept in a volume of Docker between runs.
# The scanner has to be able to read the file, and on Linux `docker save` writes one that
# its owner alone may read: hence the chmod.
#   docker save threat-feed-aggregator:dev --output image.tar && chmod a+r image.tar
#   make trivy-image IMAGE=image.tar
IMAGE ?= image.tar
scan_image = docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
	--security-opt no-new-privileges --volume "$(abspath $(IMAGE)):/image.tar:ro" \
	--volume "$(CURDIR)/.trivyignore:/.trivyignore:ro" --volume tfa-trivy-db:/cache \
	tfa-scanner-trivy image --input /image.tar --ignorefile /.trivyignore --cache-dir /cache \
	--scanners vuln --skip-version-check --disable-telemetry --no-progress

trivy-image:
	@$(call build_scanner,trivy)
	$(scan_image) --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --exit-on-eol 1

# Everything the scanner knows of the image, for the record of a release. Fails on nothing.
trivy-image-report:
	@$(call build_scanner,trivy)
	$(scan_image) --table-mode summary

# What an image holds, package by package, as SPDX: the release workflow attests it for the
# image of each platform. Read from the same file, with no network.
#   make trivy-sbom IMAGE=image.tar SBOM=sbom.spdx.json
SBOM ?= sbom.spdx.json
trivy-sbom:
	@$(call build_scanner,trivy)
	docker run --rm --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
		--network none --volume "$(abspath $(IMAGE)):/image.tar:ro" \
		tfa-scanner-trivy image --input /image.tar --format spdx-json --cache-dir /tmp/trivy \
		--skip-version-check --disable-telemetry --quiet > "$(SBOM)"

# Secrets anywhere in the git history. --redact keeps any finding out of the output.
gitleaks:
	@$(call build_scanner,gitleaks)
	$(run_scanner) --network none tfa-scanner-gitleaks git --no-banner --redact --verbose /repo
