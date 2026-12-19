#!/usr/bin/env python3
"""
KNX Session Manager
====================
Manages KNX tunnelling sessions: creation, lifecycle, metrics, draining.
"""

import socket
import threading
import time
import logging
import json
import os
from typing import Optional, Tuple, Dict, List

from flappy.knxip.frames import (
    PROTO_UDP, PROTO_TCP, BACKEND_FILE, BACKEND_REJECT_FILE, METRICS_FILE,
    VERSION, DISCONNECT_REQ,
    make_frame, make_hpai,
)

log = logging.getLogger('knx_session')


class Session:
    """
    Represents one active KNX tunnelling session between a client and a backend.
    Tracks lifecycle, metrics, and handles graceful drain.
    """
    __slots__ = [
        'channel_id', 'client_type', 'client_ctrl', 'client_data',
        'client_sock', 'backend_type', 'backend_addr', 'backend_sock',
        'last_seen', 'alive', 'created_at',
        'bytes_in', 'bytes_out', 'telegrams_fwd', 'errors',
        'draining', 'drain_event', 'crd', '_backend_ch',
        '_seq_out_offset', '_seq_in_offset',
        '_last_out_seq', '_last_in_seq',
        '_client_ia', '_backend_ia',
        '_secure_session', '_swap_lock', '_tx_lock', '_client_lock',
        '_last_backend_seq', 'backend_down', 'reconnect_requested',
        'hb_pending_since', 'unacked', 'dropped', 'retransmits',
    ]

    def __init__(self, channel_id: int, client_type: str,
                 client_ctrl: Tuple[str, int], client_data: Tuple[str, int],
                 client_sock: Optional[socket.socket],
                 backend_type: str, backend_addr: Tuple[str, int],
                 backend_sock: socket.socket):
        self._swap_lock = threading.RLock()
        self._tx_lock = threading.RLock()       # backend writes and secure sequence
        self._client_lock = threading.Lock()    # client writes
        self._last_backend_seq = -1
        self.backend_down = False
        self.reconnect_requested = False
        self.hb_pending_since = None
        self.unacked = {}                       # backend seq -> [frame, sent_at, tries]
        self.dropped = 0
        self.retransmits = 0
        self.channel_id   = channel_id
        self.client_type  = client_type
        self.client_ctrl  = client_ctrl
        self.client_data  = client_data
        self.client_sock  = client_sock
        self.backend_type = backend_type
        self.backend_addr = backend_addr
        self.backend_sock = backend_sock
        self.last_seen    = time.monotonic()
        self.created_at   = time.monotonic()
        self.alive        = True
        self.draining     = False
        self.drain_event  = threading.Event()
        self.crd          = None
        self._backend_ch  = channel_id
        self._seq_out_offset = 0   # subtract from client seq for backend
        self._seq_in_offset  = 0   # add to backend seq for client
        self._last_out_seq   = -1  # last raw client TUNNELLING_REQ seq
        self._last_in_seq    = -1  # last client-facing backend req seq
        self._client_ia      = None  # (hi, lo) IA told to client in CONNECT_RESP
        self._backend_ia     = None  # (hi, lo) IA of current backend slot
        self._secure_session = None  # SecureSession for encrypt/decrypt (if backend is secure)

        # Metrics
        self.bytes_in     = 0
        self.bytes_out    = 0
        self.telegrams_fwd = 0
        self.errors       = 0

    def _write_backend(self, data: bytes):
        # Encrypting and writing under one lock keeps secure sequence numbers in wire order.
        if self._secure_session:
            data = self._secure_session.encrypt_frame(data)
        if self.backend_type == 'tcp':
            self.backend_sock.sendall(data)
        else:
            self.backend_sock.send(data)
        self.bytes_out += len(data)

    def send_to_backend(self, data: bytes, track_seq: Optional[int] = None) -> bool:
        """Send a plain frame to the backend, optionally retransmitting until acknowledged."""
        try:
            with self._tx_lock:
                if track_seq is not None:
                    self.unacked[track_seq] = [data, time.monotonic(), 1]
                self._write_backend(data)
            return True
        except Exception as e:
            log.debug(f"send_to_backend ch={self.channel_id}: {e}")
            self.errors += 1
            return False

    def acknowledged(self, seq: int):
        with self._tx_lock:
            self.unacked.pop(seq, None)

    def retransmit(self, now: float, timeout: float):
        """Resend unacknowledged frames once; then declare the tunnel dead."""
        with self._tx_lock:
            if not self.unacked or self.backend_down:
                return
            oldest = next(iter(self.unacked.values()))
            if now - oldest[1] < timeout:
                return
            if oldest[2] >= 2:
                self.dropped += len(self.unacked)
                self.unacked.clear()
                self.reconnect_requested = True
                return
            try:
                for entry in self.unacked.values():     # in order: the gateway rejects gaps
                    self._write_backend(entry[0])
                    entry[1], entry[2] = now, entry[2] + 1
                    self.retransmits += 1
            except Exception as e:
                log.debug(f"retransmit ch={self.channel_id}: {e}")
                self.reconnect_requested = True

    def mark_backend_down(self):
        with self._tx_lock:
            self.backend_down = True
            self.dropped += len(self.unacked)
            self.unacked.clear()

    def send_to_client(self, data: bytes, udp_sock: Optional[socket.socket] = None) -> bool:
        """Send data to the client."""
        try:
            with self._client_lock:
                if self.client_type == 'tcp' and self.client_sock:
                    self.client_sock.sendall(data)
                elif self.client_ctrl and udp_sock:
                    udp_sock.sendto(data, self.client_data or self.client_ctrl)
            self.bytes_in += len(data)
            return True
        except Exception as e:
            log.debug(f"send_to_client ch={self.channel_id}: {e}")
            self.errors += 1
            return False

    def close(self):
        """Close the session and release resources."""
        self.alive = False
        self.drain_event.set()
        for s in (self.backend_sock, self.client_sock):
            if s:
                try:
                    s.close()
                except Exception:
                    pass

    def swap_backend(self, new_sock: socket.socket,
                     new_type: str, new_addr: tuple,
                     new_channel_id: int):
        """
        Hot-swap the backend connection. The client session stays alive;
        only the backend side is replaced.
        Returns the old backend socket for cleanup.
        """
        old_sock = self.backend_sock
        self.backend_sock = new_sock
        self.backend_type = new_type
        self.backend_addr = new_addr
        self._backend_ch = new_channel_id
        self.last_seen = time.monotonic()
        self.errors = 0
        self.backend_down = self.reconnect_requested = False
        self.hb_pending_since = None
        self._last_backend_seq = -1
        self.unacked.clear()
        log.info(f"Session hot-swapped to {new_type.upper()} {new_addr[0]}:{new_addr[1]} ch={new_channel_id}")
        # Close old backend socket (best effort)
        if old_sock:
            try:
                try:
                    old_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                old_sock.close()
            except Exception:
                pass

    def reset_seq_for_reconnect(self):
        """
        Recalculate sequence counter offsets when the backend is
        reconnected (SECURE avoidance or hot-swap).  After reconnect
        the new backend expects seq=0, but the client continues its
        previous sequence.  These offsets let the proxy rewrite
        seq counters transparently.
        """
        if self._last_out_seq >= 0:
            self._seq_out_offset = (self._last_out_seq + 1) & 0xFF
        if self._last_in_seq >= 0:
            self._seq_in_offset = (self._last_in_seq + 1) & 0xFF
        log.debug(f"Seq offsets reset: out={self._seq_out_offset} "
                  f"in={self._seq_in_offset}")

    def uptime(self) -> float:
        """Return session uptime in seconds."""
        return time.monotonic() - self.created_at

    def to_dict(self) -> dict:
        """Return session info as a dict for metrics."""
        return {
            'channel_id': self.channel_id,
            'client_type': self.client_type,
            'client_addr': f"{self.client_ctrl[0]}:{self.client_ctrl[1]}" if self.client_ctrl else "?",
            'backend_type': self.backend_type,
            'backend_addr': f"{self.backend_addr[0]}:{self.backend_addr[1]}" if self.backend_addr else "?",
            'uptime_s': round(self.uptime(), 1),
            'bytes_in': self.bytes_in,
            'bytes_out': self.bytes_out,
            'telegrams': self.telegrams_fwd,
            'errors': self.errors,
            'dropped': self.dropped,
            'retransmits': self.retransmits,
            'backend_down': self.backend_down,
            'draining': self.draining,
        }


class SessionManager:
    """
    Manages all active tunnelling sessions.
    Handles creation, lookup, draining, cleanup, and metrics.
    """

    def __init__(self, max_sessions: int = 8, session_timeout: int = 120,
                 drain_timeout: int = 5):
        self.max_sessions   = max_sessions
        self.session_timeout = session_timeout
        self.drain_timeout  = drain_timeout

        self._sessions: Dict[int, Session] = {}
        self._lock = threading.Lock()
        self._total_created = 0
        self._total_failovers = 0
        self._start_time = time.monotonic()

    @property
    def active_count(self) -> int:
        """Number of active sessions."""
        with self._lock:
            return len(self._sessions)

    def get(self, channel_id: int) -> Optional[Session]:
        """Get a session by channel ID (thread-safe)."""
        with self._lock:
            return self._sessions.get(channel_id)

    def add(self, session: Session):
        """
        Register a session. The client-facing channel is the backend's unless it
        is already taken, so two clients can never share or evict each other.
        """
        with self._lock:
            channel = session.channel_id
            while channel in self._sessions or channel == 0:
                channel = (channel + 1) & 0xFF
            session.channel_id = channel
            self._sessions[channel] = session
            self._total_created += 1

    def remove(self, channel_id: int) -> Optional[Session]:
        """Remove and return a session by channel ID."""
        with self._lock:
            return self._sessions.pop(channel_id, None)

    def has_capacity(self) -> bool:
        """Check if we can accept another session."""
        with self._lock:
            return len(self._sessions) < self.max_sessions

    def find_by_client_sock(self, sock: socket.socket) -> Optional[int]:
        """Find channel_id for a TCP client socket."""
        with self._lock:
            for ch, s in self._sessions.items():
                if s.client_sock is sock:
                    return ch
        return None

    def get_all(self) -> List[Session]:
        """Get a snapshot of all sessions."""
        with self._lock:
            return list(self._sessions.values())

    def drain_all(self, udp_sock: Optional[socket.socket] = None):
        """
        Gracefully drain all sessions. Sends DISCONNECT_REQ to both
        client and backend, waits up to drain_timeout for acknowledgement.
        """
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
            self._total_failovers += 1

        if not sessions:
            return

        log.info(f"Draining {len(sessions)} sessions (timeout={self.drain_timeout}s)")
        threads = []
        for sess in sessions:
            t = threading.Thread(target=self._drain_one, args=(sess, udp_sock),
                                 daemon=True)
            t.start()
            threads.append(t)

        # Wait for drain to complete
        deadline = time.monotonic() + self.drain_timeout
        for t in threads:
            remaining = deadline - time.monotonic()
            if remaining > 0:
                t.join(timeout=remaining)

        # Force-close any remaining
        for sess in sessions:
            if sess.alive:
                log.debug(f"Force-closing session ch={sess.channel_id} after drain timeout")
                sess.close()

    def _drain_one(self, sess: Session, udp_sock: Optional[socket.socket]):
        """Drain a single session gracefully."""
        sess.draining = True
        try:
            # Send DISCONNECT_REQ to client
            body = bytes([sess.channel_id, 0x00]) + make_hpai('0.0.0.0', 0)
            frame = make_frame(DISCONNECT_REQ, body)
            sess.send_to_client(frame, udp_sock)

            # Send DISCONNECT_REQ to backend
            proto = PROTO_TCP if sess.backend_type == 'tcp' else PROTO_UDP
            body = bytes([sess._backend_ch, 0x00]) + make_hpai('0.0.0.0', 0, proto)
            frame = make_frame(DISCONNECT_REQ, body)
            sess.send_to_backend(frame)

            # Wait briefly for responses
            sess.drain_event.wait(timeout=min(self.drain_timeout, 2.0))
        except Exception as e:
            log.debug(f"Drain error ch={sess.channel_id}: {e}")
        finally:
            sess.close()

    def cleanup_stale(self):
        """Remove sessions that have timed out."""
        now = time.monotonic()
        stale = []
        with self._lock:
            for ch, s in list(self._sessions.items()):
                if now - s.last_seen > self.session_timeout:
                    stale.append(self._sessions.pop(ch))

        for s in stale:
            log.info(f"Session ch={s.channel_id} timed out after {s.uptime():.0f}s")
            try:
                # Best-effort disconnect to backend
                proto = PROTO_TCP if s.backend_type == 'tcp' else PROTO_UDP
                body = bytes([s._backend_ch, 0x00]) + make_hpai('0.0.0.0', 0, proto)
                s.send_to_backend(make_frame(DISCONNECT_REQ, body))
            except Exception:
                pass
            s.close()

    def write_metrics(self):
        """Write metrics to the metrics file for external consumption."""
        try:
            with self._lock:
                sessions_info = [s.to_dict() for s in self._sessions.values()]

            metrics = {
                'version': VERSION,
                'uptime_s': round(time.monotonic() - self._start_time, 1),
                'active_sessions': len(sessions_info),
                'total_sessions_created': self._total_created,
                'total_failovers': self._total_failovers,
                'max_sessions': self.max_sessions,
                'sessions': sessions_info,
                'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
            }

            with open(METRICS_FILE, 'w', encoding='utf-8') as f:
                json.dump(metrics, f, indent=2)
        except Exception as e:
            log.debug(f"Failed to write metrics: {e}")

    def record_failover(self):
        """Increment the failover counter."""
        self._total_failovers += 1


# ══════════════════════════════════════════════════════════════════════
# Backend File I/O
# ══════════════════════════════════════════════════════════════════════

def read_backend() -> Optional[Tuple[str, int, str]]:
    """
    Read the active backend from the state file.
    Returns (host, port, proto) or None.
    """
    try:
        with open(BACKEND_FILE) as f:
            line = f.read().strip()
        if not line or line == 'none':
            return None
        parts = line.rsplit(':', 2)
        if len(parts) == 3:
            return parts[0], int(parts[1]), parts[2].lower()
        if len(parts) == 2:
            return parts[0], int(parts[1]), 'udp'
    except Exception as e:
        log.debug(f"read_backend: {e}")
    return None


def report_backend_reject(host: str, port: int, proto: str, status: int):
    """Write a backend rejection report for the backend manager."""
    try:
        with open(BACKEND_REJECT_FILE, 'w', encoding='ascii') as f:
            f.write(f"host={host}\n")
            f.write(f"port={port}\n")
            f.write(f"proto={proto}\n")
            f.write(f"status=0x{status:02x}\n")
            f.write(f"ts={int(time.time())}\n")
    except Exception:
        pass


def clear_backend_reject():
    """Clear the rejection report file."""
    try:
        os.remove(BACKEND_REJECT_FILE)
    except FileNotFoundError:
        pass
    except Exception:
        pass
