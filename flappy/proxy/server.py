"""KNX/IP failover proxy: construction, maintenance and lifecycle."""
import os
import socket
import threading
import time
import sys
import signal
from typing import Optional, Tuple

from flappy.knxip.frames import (
    PROTO_UDP,
    PROTO_TCP,
    CONNSTATE_REQ,
    make_frame,
    make_hpai,
)
from flappy.proxy.session import (
    SessionManager,
)
from flappy.knxip.secure import (
    is_secure_available,
    SecureSessionManager,
)
from flappy.proxy.settings import (
    MAX_SESSIONS,
    SESSION_TIMEOUT,
    DRAIN_TIMEOUT,
    ENABLE_UDP,
    ENABLE_TCP,
    FRONTEND_MODE,
)
import json
import logging

from flappy import VERSION
from flappy.manager.config import atomic_write
from flappy.monitor.store import TelegramWriter
from flappy.monitor.traffic import TrafficMonitor
from flappy.proxy.settings import (
    SUPPRESS_LOOPS, HEARTBEAT_INTERVAL, HEARTBEAT_DEADLINE, ACK_TIMEOUT, ENTITIES_FILE,
    TRAFFIC_FILE,
)
from flappy.proxy.transport import UDPTransport, TCPTransport, BackendConnector
from flappy.proxy.connect import ConnectMixin
from flappy.proxy.relay import RelayMixin
from flappy.proxy.frontend import FrontendMixin

# ── Logging ───────────────────────────────────────────────────────────
_lvl = os.environ.get('LOG_LEVEL', 'info').upper()
logging.basicConfig(
    level=getattr(logging, _lvl, logging.INFO),
    format='%(asctime)s [%(name)s] %(levelname)s %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
)
log = logging.getLogger('knx_proxy')

# Quiet down some noisy loggers at non-debug levels
if _lvl != 'DEBUG':
    logging.getLogger('knx_transport').setLevel(logging.INFO)
    logging.getLogger('knx_session').setLevel(logging.INFO)
    logging.getLogger('knx_health').setLevel(logging.INFO)
    logging.getLogger('knx_secure').setLevel(logging.INFO)


class KNXProxy(ConnectMixin, RelayMixin, FrontendMixin):
    """Accepts client tunnels and routes them to the active KNX interface."""

    # Individual addresses known to be KNX IP Secure slots (shared across sessions).
    _known_secure_ias: set = set()

    def __init__(self, port: int):
        self.port = port
        self.running = True

        # Session management
        self.sessions = SessionManager(
            max_sessions=MAX_SESSIONS,
            session_timeout=SESSION_TIMEOUT,
            drain_timeout=DRAIN_TIMEOUT,
        )

        # Backend connector
        self.connector = BackendConnector(connect_timeout=5.0)

        # Per-backend cooldown: maps (host, port) -> earliest_retry_time
        # Prevents hammering a backend that just rejected us
        self._backend_cooldowns: dict = {}
        self._cooldown_seconds = 10  # seconds to wait after a rejection
        self._reroute_lock = threading.Lock()
        self._last_sighup_time: float = 0  # prevent rapid SIGHUP storms

        self.writer = TelegramWriter()
        self.monitor = TrafficMonitor(suppress_loops=SUPPRESS_LOOPS, writer=self.writer)
        self._pairs_stamp = None

        # Secure session manager
        self.secure_mgr = SecureSessionManager()

        # Frontend transports
        self.udp: Optional[UDPTransport] = None
        self.tcp: Optional[TCPTransport] = None

        if ENABLE_UDP:
            self.udp = UDPTransport(port, self._dispatch_udp)
        if ENABLE_TCP:
            self.tcp = TCPTransport(port, self._handle_tcp_client)

        # Signal handlers
        if hasattr(signal, 'SIGHUP'):   # absent on Windows development machines
            signal.signal(signal.SIGHUP, lambda *_: threading.Thread(
                target=self._on_sighup, daemon=True).start())
        signal.signal(signal.SIGTERM, lambda *_: self._on_stop())
        signal.signal(signal.SIGINT, lambda *_: self._on_stop())

        log.info(f"KNX/IP Proxy v{VERSION} | port={port} | frontend={FRONTEND_MODE} "
                 f"| max_sessions={MAX_SESSIONS} | secure={'yes' if is_secure_available() else 'no'}")

    def _on_stop(self):
        """Graceful shutdown — disconnect all backend sessions."""
        log.info("Shutting down — disconnecting all sessions from backends")
        self.running = False

        # Send DISCONNECT to every active backend so the gateway
        # releases the tunnel slot immediately instead of holding it
        # for the heartbeat timeout (60-120 seconds).
        sessions = self.sessions.get_all()
        for sess in sessions:
            try:
                self._disconnect_backend(sess)
                sess.close()
            except Exception:
                pass
        log.info(f"Shutdown complete — {len(sessions)} sessions disconnected")

    def _send_raw(self, frame: bytes, ctype: str,
                  ctrl: Tuple[str, int],
                  csock: Optional[socket.socket]) -> bool:
        """Send raw frame to client."""
        try:
            if ctype == 'tcp' and csock:
                csock.sendall(frame)
            elif ctrl and self.udp:
                self.udp.sendto(frame, ctrl)
            return True
        except Exception as e:
            log.debug(f"_send_raw: {e}")
            return False

    def _maintenance_loop(self):
        """Retransmissions, backend heartbeats, stale sessions and status files."""
        ticks = 0
        while self.running:
            time.sleep(0.25)
            ticks += 1
            try:
                now = time.monotonic()
                for sess in self.sessions.get_all():
                    sess.retransmit(now, ACK_TIMEOUT)
                if ticks % 4 == 0:
                    atomic_write(TRAFFIC_FILE, json.dumps(self.monitor.snapshot()), durable=False)
                    self.sessions.write_metrics()
                if ticks % 40 == 0:
                    self.sessions.cleanup_stale()
                    self._load_pairs()
                if ticks % (HEARTBEAT_INTERVAL * 4) == 0:
                    self._send_backend_heartbeats()
            except Exception:
                log.exception('Maintenance pass failed; continuing')

    def _load_pairs(self):
        """Command/status address pairs from the ETS import drive feedback timing."""
        try:
            stamp = os.path.getmtime(ENTITIES_FILE)
            if stamp == self._pairs_stamp:
                return
            with open(ENTITIES_FILE, encoding='utf-8') as f:
                entities = json.load(f)['entities']
        except (OSError, ValueError, KeyError):
            return
        self._pairs_stamp = stamp
        pairs = {}
        for entity in entities:
            addresses = entity.get('addresses', {})
            for command in ('switch', 'brightness', 'setpoint'):
                if addresses.get(command) and addresses.get(command + '_state'):
                    pairs[addresses[command]] = addresses[command + '_state']
        self.monitor.set_pairs(pairs)

    def _send_backend_heartbeats(self):
        """
        Keep every backend tunnel alive and notice the ones that stopped answering.
        Gateways drop a tunnel that gets no heartbeat for 60-120 seconds.
        """
        now = time.monotonic()
        for sess in self.sessions.get_all():
            if not sess.alive or sess.draining or sess.backend_down:
                continue
            if sess.hb_pending_since and now - sess.hb_pending_since > HEARTBEAT_DEADLINE:
                log.warning(f"Session ch={sess.channel_id}: backend stopped answering — reconnecting")
                sess.reconnect_requested = True
                continue
            sess.hb_pending_since = sess.hb_pending_since or now
            proto = PROTO_TCP if sess.backend_type == 'tcp' else PROTO_UDP
            body = bytes([sess._backend_ch, 0x00]) + make_hpai('0.0.0.0', 0, proto)
            sess.send_to_backend(make_frame(CONNSTATE_REQ, body))

    def run(self):
        """Start the proxy and block until shutdown."""
        # Start transports
        if self.udp:
            self.udp.start()
        if self.tcp:
            self.tcp.start()

        self._load_pairs()
        # Start maintenance loop
        threading.Thread(target=self._maintenance_loop, daemon=True,
                         name='maintenance').start()

        log.info("KNX proxy ready — waiting for connections...")

        # Main thread: just wait for shutdown signal
        try:
            while self.running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass

        # Shutdown
        log.info("Shutting down KNX proxy...")

        # Stop transports
        if self.udp:
            self.udp.stop()
        if self.tcp:
            self.tcp.stop()

        # Drain all sessions
        udp_sock = None  # Already closed
        self.sessions.drain_all(udp_sock)
        self.sessions.write_metrics()

        self.writer.close()

        # Close secure sessions
        self.secure_mgr.close_all()

        log.info(f"KNX proxy stopped (total sessions: {self.sessions._total_created}, "
                 f"failovers: {self.sessions._total_failovers})")


if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3671
    try:
        KNXProxy(port).run()
    except OSError as e:
        log.error(f"FATAL: Cannot bind port {port}: {e}")
        sys.exit(1)
