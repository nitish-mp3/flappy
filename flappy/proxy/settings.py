"""Proxy process settings, read once from the environment."""
import os

FRONTEND_MODE = os.environ.get('FRONTEND_PROTOCOL', 'both').strip().lower()
if FRONTEND_MODE not in ('udp', 'tcp', 'both'):
    raise SystemExit(f"Invalid FRONTEND_PROTOCOL={FRONTEND_MODE!r}")

ENABLE_UDP = FRONTEND_MODE in ('udp', 'both')
ENABLE_TCP = FRONTEND_MODE in ('tcp', 'both')

MAX_SESSIONS = int(os.environ.get('MAX_SESSIONS', '8'))
SESSION_TIMEOUT = int(os.environ.get('SESSION_TIMEOUT', '120'))
DRAIN_TIMEOUT = int(os.environ.get('DRAIN_TIMEOUT', '5'))
SUPPRESS_LOOPS = os.environ.get('SUPPRESS_LOOPS', 'false').lower() == 'true'

HEARTBEAT_INTERVAL = 15     # seconds between backend tunnel heartbeats
HEARTBEAT_DEADLINE = 35     # unanswered for this long means the tunnel is dead
ACK_TIMEOUT = 1.0           # KNXnet/IP tunnelling retransmission timeout
ENTITIES_FILE = os.environ.get('FLAPPY_ENTITIES', '/data/flappy-entities.json')
TRAFFIC_FILE = '/run/flappy-traffic.json'
