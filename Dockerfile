# Build stage: the uv image. Any uv 0.13 reads uv.lock; pyproject.toml refuses an older one.
FROM ghcr.io/astral-sh/uv:0.14.0-python3.14-trixie-slim@sha256:e77ac878fd4efce2e1def4c187ce5c96b81ad57ef7a744adb29e668650479e02 AS builder
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=0
WORKDIR /app

# Dependencies first, from the lock file only. Cached until uv.lock changes.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-install-project --no-dev

# Then the project, installed as a normal package, so the final stage needs only .venv.
COPY . /app
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

# Run stage: plain slim Python, no uv, no build tools.
FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

# /data is the only writable path. A new named volume copies its owner from the image,
# so the unprivileged user can write the database there.
RUN groupadd --system --gid 999 app \
    && useradd --system --uid 999 --gid 999 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data \
    && chown 999:999 /data

# Nothing is installed into the image once it is built: the packages come from the build
# stage, whole. So the installer goes, and with it the old parts it carries inside, which
# a scan of the image would report at every release.
# -B: the run would otherwise leave compiled files of the standard library behind.
RUN python -B -m pip uninstall --yes --root-user-action ignore pip

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv

# Bytecode is compiled at build time, so nothing writes to the image at run time
# and the root filesystem can be read-only.
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Inside a container 127.0.0.1 is the container itself, so the dashboard has to listen on all of
# the container's interfaces to be reached at all. What reaches the container is decided where
# the port is published: compose.yaml publishes it on the host's loopback interface only.
ENV TFA_WEB_HOST=0.0.0.0
EXPOSE 8000

USER 999:999

# Compose and Kubernetes choose the role: tfa migrate | worker | web.
CMD ["tfa", "--help"]
