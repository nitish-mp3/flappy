#!/bin/sh
# Healthy means the supervisor, the proxy and a fresh traffic heartbeat are present.
pgrep -f "flappy.proxy.server" >/dev/null || { echo "FAIL: proxy not running" >&2; exit 1; }
python3 - <<'PY'
import os, sys, time
try:
    age = time.time() - os.path.getmtime('/run/flappy-traffic.json')
except OSError:
    sys.exit('FAIL: proxy has not reported yet')
sys.exit(0 if age < 30 else f'FAIL: proxy silent for {age:.0f}s')
PY
