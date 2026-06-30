#!/usr/bin/env bash
# Launch Xvfb + Firefox ESR (pre-configured for Tor SOCKS) + noVNC.
set -euo pipefail

TOR_HOST="${TOR_PROXY%%:*}"
TOR_PORT="${TOR_PROXY##*:}"

# Configure Firefox to route through the Tor SOCKS proxy with remote DNS.
PROFILE=/root/.mozilla/firefox/ada.default
mkdir -p "$PROFILE"
cat > "$PROFILE/user.js" <<EOF
user_pref("network.proxy.type", 1);
user_pref("network.proxy.socks", "${TOR_HOST}");
user_pref("network.proxy.socks_port", ${TOR_PORT});
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks_remote_dns", true);
user_pref("network.dns.disablePrefetch", true);
user_pref("media.peerconnection.enabled", false);
EOF
cat > /root/.mozilla/firefox/profiles.ini <<EOF
[Profile0]
Name=ada
IsRelative=1
Path=ada.default
Default=1
[General]
StartWithLastProfile=1
EOF

Xvfb :0 -screen 0 1280x800x24 &
sleep 2
fluxbox &
x11vnc -display :0 -forever -nopw -shared -bg
firefox-esr -P ada --no-remote about:blank &

# Serve the VNC session over the browser via noVNC on :6080.
exec websockify --web=/usr/share/novnc 6080 localhost:5900
