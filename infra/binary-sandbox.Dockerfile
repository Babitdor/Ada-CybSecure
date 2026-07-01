# ada-binary-sandbox — air-gapped static/dynamic binary & malware analysis.
#
# Runs with `--network none` (the executor selects this for tools flagged
# sandbox=True). No ENTRYPOINT — invoked as `docker run ada-binary-sandbox
# <tool> <args>` by ContainerExecutionBackend, exactly like the toolbox image.
#
# Toolset: yara, radare2 (r2), capa, strace, ltrace, file, strings, exiftool.
# Build:  docker build -f infra/binary-sandbox.Dockerfile -t ada-binary-sandbox:latest .

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/root/.local/bin:/usr/local/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl \
        yara radare2 strace ltrace file binutils \
        libimage-exiftool-perl python3 python3-pip pipx \
    && rm -rf /var/lib/apt/lists/*

# capa — capability detection (FLARE). Installed via pipx so it lands on PATH.
RUN pipx install flare-capa==7.4.0 || pip install --no-cache-dir --break-system-packages flare-capa

# Non-root runtime user (matches ADA_TOOLBOX_USER default 1000:1000).
# Named "ada", not "operator" — "operator" is a reserved standard Debian
# system group (ships in base-passwd), so `useradd`'s default same-named
# primary-group creation collides with it (exit code 9: "group already exists").
RUN useradd -m -u 1000 -s /bin/bash ada && \
    mkdir -p /work && chown ada:ada /work
WORKDIR /work
USER ada
