# ada-tor-browser — interactive Tor Browser over noVNC + headless Playwright.
#
# Two modes:
#   A) Agent-controlled: @OnionOSINT drives Firefox ESR via Playwright through
#      socks5://tor-proxy:9050 (no GUI needed).
#   B) Interactive: open http://localhost:6080 for a full Firefox GUI (CAPTCHAs,
#      logins, manual exploration) running inside this container.
#
# Build:  docker build -f infra/tor-browser.Dockerfile -t ada-tor-browser:latest .

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:0 \
    TOR_PROXY=tor-proxy:9050

# Firefox ESR + X virtual framebuffer + VNC + noVNC web bridge.
RUN apt-get update && apt-get install -y --no-install-recommends \
        firefox-esr xvfb x11vnc fluxbox novnc websockify \
        python3 python3-pip ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Playwright (Firefox channel) for headless, agent-driven collection.
RUN pip3 install --no-cache-dir --break-system-packages playwright \
    && python3 -m playwright install firefox

COPY infra/tor-browser-start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

EXPOSE 6080
ENTRYPOINT ["/usr/local/bin/start.sh"]
