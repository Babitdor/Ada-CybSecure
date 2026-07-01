# ada-vuln-sandbox — exploit validation environment.
#
# Carries the Metasploit Framework for confirming exploitability. Tools flagged
# sandbox=True run with `--network none` (default-deny). For PoC confirmation
# against a *controlled* target (plan Q4: a Metasploitable sidecar), launch this
# image on a dedicated internal network instead of `none` — never against the
# real engagement target.
#
# No ENTRYPOINT — invoked as `docker run ada-vuln-sandbox msfconsole -q -r ...`.
# Build:  docker build -f infra/vuln-sandbox.Dockerfile -t ada-vuln-sandbox:latest .

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/opt/metasploit-framework/bin:/usr/local/bin:$PATH

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg \
    && curl -fsSL https://apt.metasploit.com/metasploit-framework.gpg.key \
        | gpg --dearmor -o /usr/share/keyrings/metasploit.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/metasploit.gpg] https://apt.metasploit.com/ buster main" \
        > /etc/apt/sources.list.d/metasploit.list \
    && apt-get update && apt-get install -y --no-install-recommends metasploit-framework \
    && rm -rf /var/lib/apt/lists/*

# Named "ada", not "operator" — "operator" is a reserved standard Debian
# system group (ships in base-passwd), so `useradd`'s default same-named
# primary-group creation collides with it (exit code 9: "group already exists").
RUN useradd -m -u 1000 -s /bin/bash ada && \
    mkdir -p /work && chown ada:ada /work
WORKDIR /work
USER ada
