.PHONY: check lint types test format

# Everything CI runs. Passes before every pull request.
check: lint types test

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
