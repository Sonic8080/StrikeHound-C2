#!/bin/sh
# The agent artifact belongs to the image, not the data volume: always refresh
# the template so a rebuilt agent is what new payloads are patched from. A
# once-only seed silently serves a stale template after every image upgrade.
set -e

mkdir -p /data/templates /data/payloads /data/certs
# Drop templates copied by an older image so a renamed artifact cannot linger
# in the mounted volume next to the current one.
rm -f /data/templates/*-agent.exe
if [ -f /opt/templates/strikehound-agent.exe ]; then
  cp -f /opt/templates/strikehound-agent.exe /data/templates/strikehound-agent.exe
fi

exec /usr/local/bin/c2core
