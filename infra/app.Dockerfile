# ada-app — the agent runtime for the new Python `ada/` layout.
#
# This replaces the stale root Dockerfile (which targeted the deleted TS worker
# under apps/worker). It runs `python -m ada.src.main ...` and drives tool
# execution through the container backend, invoking the separate ada-toolbox
# image via the mounted Docker socket.
#
# Build:  docker build -f infra/app.Dockerfile -t ada-app:latest .

# The TUI is the Rust `nova-secure` binary (crates/ada-cli); it spawns
# `python -m ada.src.bridge` for everything behind the screen.
FROM rust:1-slim AS cli
WORKDIR /src
COPY crates/ada-cli /src
RUN cargo build --release --locked

FROM python:3.13-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/app \
    ADA_EXECUTION_BACKEND=container \
    ADA_TOOLBOX_IMAGE=ada-toolbox:latest \
    ADA_TOOLBOX_NETWORK=ada-egress \
    ADA_CACHE_DIR=/cache

# docker CLI (to launch the toolbox via the mounted host socket) + git.
RUN apt-get update && apt-get install -y --no-install-recommends \
        docker.io git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps first for layer caching.
RUN pip install --no-cache-dir \
        "deepagents>=0.1.0" \
        "langgraph>=0.4.0" \
        "langchain-anthropic>=0.3.0" \
        "langchain-community>=0.3.0" \
        "langchain-ollama>=1.0.0" \
        "langchain-openai>=1.0.0" \
        "langsmith>=0.8.0" \
        "pyyaml>=6.0" \
        "jsonschema>=4.20" \
        "httpx[socks]>=0.27.0" \
        "neo4j>=5.0" \
        "qdrant-client[fastembed]>=1.10" \
        "stem>=1.8" \
        "jinja2>=3.1"

# App code (imported as the `ada.src` namespace package from /app).
COPY ada /app/ada
COPY --from=cli /src/target/release/nova-secure /usr/local/bin/nova-secure

RUN mkdir -p /cache /engagements && useradd -m -u 1000 ada && \
    chown -R ada:ada /cache /engagements /app
USER ada

ENV ADA_ENGAGEMENTS=/engagements

# Default to the Nova-Secure TUI; override the command for one-shot CLI use, e.g.
#   docker compose run --rm ada python -m ada.src.main agent --list
CMD ["nova-secure"]
