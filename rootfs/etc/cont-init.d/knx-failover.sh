#!/usr/bin/with-contenv bash
# Never block start-up on configuration: an invalid file falls back to the last
# working one inside the service, and the web UI must stay reachable to fix it.
mkdir -p /run /data
echo "[cont-init] Flappy starting"
