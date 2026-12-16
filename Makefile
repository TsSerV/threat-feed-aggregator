.PHONY: check private-files lint types test format audit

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
