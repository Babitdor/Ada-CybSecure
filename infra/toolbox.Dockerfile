# ada-toolbox — the sandboxed security toolset image.
#
# Each tool run by ContainerExecutionBackend executes as:
#   docker run --rm --network ada-egress --cap-drop ALL -u 1000:1000 \
#       -v <workspace>:/work -w /work ada-toolbox:latest <tool> <args...>
#
# Tools flagged needs_raw_socket=True in tool_registry.py (nmap, masscan,
# naabu) instead run as `-u 0:0 --cap-add NET_RAW --cap-add NET_ADMIN` — see
# the setcap note below for why.
#
# Kali is used as the base because it packages the broad offensive toolset the
# registry exposes; ProjectDiscovery tools are added via `go install` (pinned)
# and a few others via pipx. Build:  docker build -f infra/toolbox.Dockerfile -t ada-toolbox:latest .
#
# NOTE: this image is large (multi-GB) and is intentionally NOT built in CI by
# default. Rebuild it deliberately when the registry's toolset changes.

FROM kalilinux/kali-rolling:latest

ENV DEBIAN_FRONTEND=noninteractive \
    GOPATH=/opt/go \
    PATH=/opt/go/bin:/usr/local/go/bin:/root/.local/bin:/usr/local/bin:$PATH \
    PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin \
    CGO_ENABLED=1

# ── apt-packaged tools ────────────────────────────────────────────────
# Covers: nmap, masscan, sqlmap, ffuf, gobuster, amass, whatweb, nikto,
# yara, exiftool, dnstwist, dnsutils, tshark, sleuthkit(fls), crackmapexec,
# recon-ng, theharvester, dalfox, commix, exploitdb(searchsploit), seclists,
# plus golang + pipx + git for the rest.
# gcc + libpcap-dev: required by naabu's cgo `gopacket/pcap` binding below —
# without them `go install naabu` fails outright, and because it's chained
# with `&&` after nuclei/subfinder, EVERY tool after it in that RUN (dnsx,
# httpx, katana, tlsx, gau, dalfox) silently never got installed either.
# http.kali.org redirects each download to a geo-picked mirror, and an
# unreachable one fails the whole install (exit 100). kali.download is Kali's
# official CDN; the grep fails the build loudly if the sources file moves.
RUN sed -i 's|http://http.kali.org|http://kali.download|g' \
        $(grep -rl 'http.kali.org' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null) \
    && grep -rq 'kali.download' /etc/apt/sources.list /etc/apt/sources.list.d \
    && printf 'Acquire::Retries "5";\n' > /etc/apt/apt.conf.d/80-retries

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git unzip jq \
        golang-go python3 python3-pip pipx gcc libpcap-dev \
        proxychains4 \
        nmap masscan sqlmap ffuf gobuster amass whatweb nikto \
        yara libimage-exiftool-perl dnstwist dnsutils \
        tshark sleuthkit \
        crackmapexec recon-ng theharvester commix \
        exploitdb seclists \
    && rm -rf /var/lib/apt/lists/*

# nmap's package postinst grants raw-socket access via `setcap` (so it can
# run as non-root) instead of setuid-root. That mechanism is broken on
# Docker Desktop / WSL2 hosts: exec-ing a binary with a file-capability
# xattr set is refused with EPERM — reproduced even as UID 0 with zero
# --cap-drop/--security-opt restrictions, so it's the capability xattr
# itself being rejected by WSL2's kernel/storage layer, not a docker-flag or
# permission problem. Strip it here; ContainerExecutionBackend instead runs
# nmap (and masscan/naabu, which never had a setcap bit to begin with) as
# root with only NET_RAW/NET_ADMIN granted back via --cap-add.
RUN setcap -r /usr/lib/nmap/nmap

# Tor routing config — the executor prepends `proxychains4 -q -f` to Tor-routed
# tool commands so any CLI tool tunnels through the tor-proxy sidecar (DNS too).
COPY infra/proxychains4.conf /etc/proxychains4.conf

# ── ProjectDiscovery + Go tools (pinned) ──────────────────────────────
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.7 && \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7 && \
    go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.3 && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.1 && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9 && \
    go install github.com/projectdiscovery/katana/cmd/katana@v1.1.2 && \
    go install github.com/projectdiscovery/tlsx/cmd/tlsx@v1.1.6 && \
    go install github.com/lc/gau/v2/cmd/gau@v2.2.4 && \
    go install github.com/hahwul/dalfox/v2@v2.9.3 && \
    nuclei -update-templates || true

# ── pip / pipx tools ──────────────────────────────────────────────────
# schemathesis (API fuzzing), prowler (cloud), bloodhound-python (AD),
# volatility3 (provides `vol`).
#
# `kalilinux/kali-rolling:latest` is an unpinned rolling base and its system
# Python keeps moving (3.13 → 3.14 broke prowler, which requires <3.14). So
# these tools don't use it: pipx fetches a standalone CPython 3.12 once and
# builds every venv on it, making the pins below independent of Kali's Python.
RUN pipx install --python 3.12 --fetch-missing-python schemathesis==4.13.0 && \
    pipx install --python 3.12 --fetch-missing-python prowler==5.31.1 && \
    pipx install --python 3.12 --fetch-missing-python bloodhound==1.7.2 && \
    pipx install --python 3.12 --fetch-missing-python volatility3==2.7.0

# ── trivy (container/IaC scanner) ─────────────────────────────────────
# v0.55.2 is an orphaned tag — the GitHub Release for it 404s (no assets),
# so install.sh's own tag-check passes but the actual binary download
# fails right after, silently, with exit 1. Download the release tarball
# directly instead of piping install.sh through sh: it's a pinned, verifiable
# URL, and a failure here is a real curl error instead of an opaque exit code.
RUN curl -sfL -o /tmp/trivy.tar.gz \
        https://github.com/aquasecurity/trivy/releases/download/v0.72.0/trivy_0.72.0_Linux-64bit.tar.gz && \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && \
    rm /tmp/trivy.tar.gz

# ── docker-bench-security (script) ────────────────────────────────────
RUN git clone --depth 1 https://github.com/docker/docker-bench-security.git /opt/docker-bench-security && \
    printf '#!/bin/sh\ncd /opt/docker-bench-security && exec ./docker-bench-security.sh "$@"\n' \
        > /usr/local/bin/docker-bench-security && \
    chmod +x /usr/local/bin/docker-bench-security

# Non-root runtime user (matches ADA_TOOLBOX_USER default 1000:1000).
# Named "ada", not "operator" — "operator" is a reserved standard Debian/Kali
# system group (ships in base-passwd), so `useradd`'s default same-named
# primary-group creation collides with it (exit code 9: "group already exists").
RUN useradd -m -u 1000 -s /bin/bash ada && \
    mkdir -p /work && chown ada:ada /work
WORKDIR /work
USER ada

# No ENTRYPOINT: the container is invoked as `docker run ada-toolbox <tool> <args>`,
# so the tool command passed by ContainerExecutionBackend runs directly.
