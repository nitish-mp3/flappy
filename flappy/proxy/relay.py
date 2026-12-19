"""Backend to client relay, hot-swap and backend teardown."""
import logging
import socket
import time

from flappy.knxip.cemi import L_DATA_CON
from flappy.knxip.frames import (
    PROTO_UDP, PROTO_TCP, DISCONNECT_REQ, DISCONNECT_RESP, TUNNELLING_REQ, TUNNELLING_ACK,
    SECURE_WRAPPER, CONNSTATE_RESP, E_DATA_CONN, make_frame, make_hpai, parse_frame,
    read_tcp_frame, svc_name,
)
from flappy.proxy.session import Session, read_backend, report_backend_reject, clear_backend_reject
from flappy.proxy.settings import SESSION_TIMEOUT

log = logging.getLogger('knx_proxy')

# How often a blocked backend read wakes up to notice a requested reconnect.
POLL_SECONDS = 5.0


class RelayMixin:
    def _on_sighup(self):
        with self._reroute_lock:
            self._reroute_sessions()

    def _reroute_sessions(self):
        """
        Backend changed: move every session to the new backend. The client
        tunnel is never interrupted.
        """
        log.info("SIGHUP received — hot re-routing sessions to new backend")
        self.sessions.record_failover()
        clear_backend_reject()

        new_backend = read_backend()
        if new_backend is None:
            log.warning("No backend available — holding sessions until one returns")
            return

        b_host, b_port, b_proto = new_backend
        for sess in self.sessions.get_all():
            if not sess.alive or sess.draining:
                continue
            if (sess.backend_addr == (b_host, b_port) and sess.backend_type == b_proto
                    and not sess.backend_down):
                continue
            try:
                self._hot_swap_backend(sess, b_host, b_port, b_proto)
            except Exception as e:
                log.warning(f"Hot-swap failed for ch={sess.channel_id}: {e}")
                report_backend_reject(b_host, b_port, b_proto, E_DATA_CONN)

    def _relay_from_backend(self, sess: Session):
        # Iteration avoids growing the Python stack on repeated reconnects.
        while sess.alive and self.running:
            if not self._relay_once(sess):
                return

    def _relay_once(self, sess: Session):
        """Read frames from backend and forward to client."""
        secure_warned = False
        log.info(f"Relay started for ch={sess.channel_id} "
                 f"backend={sess.backend_addr} type={sess.backend_type}")

        read_sock = sess.backend_sock
        while sess.alive and self.running:
            read_sock = sess.backend_sock
            if sess.reconnect_requested:
                break
            try:
                if sess.backend_type == 'tcp':
                    svc, body = read_tcp_frame(read_sock)
                    if read_sock is not sess.backend_sock:
                        continue
                    if svc is None:
                        log.info(f"Relay ch={sess.channel_id}: backend stream ended")
                        break
                    data = make_frame(svc, body)
                else:
                    data, _ = read_sock.recvfrom(2048)
                    if read_sock is not sess.backend_sock:
                        continue
                    svc, body = parse_frame(data)
                    if svc is None:
                        continue
            except socket.timeout:
                continue
            except Exception as e:
                if read_sock is not sess.backend_sock:
                    continue
                if sess.alive:
                    log.debug(f"Backend relay ch={sess.channel_id}: {e}")
                break

            if svc == SECURE_WRAPPER:
                if sess._secure_session:
                    inner = sess._secure_session.decrypt_frame(body)
                    if inner is None:
                        log.warning(f"Relay ch={sess.channel_id}: SECURE_WRAPPER decrypt failed")
                        continue
                    svc, body = parse_frame(inner)
                    if svc is None:
                        log.warning(f"Relay ch={sess.channel_id}: invalid frame inside wrapper")
                        continue
                    data = inner
                else:
                    if not secure_warned:
                        secure_warned = True
                        log.warning(f"Session ch={sess.channel_id}: backend sends SECURE_WRAPPER "
                                    f"but secure=false — trying a plain tunnel slot")
                        if self._secure_reconnect(sess):
                            continue
                        log.warning(f"Session ch={sess.channel_id}: no plain slot; forwarding "
                                    f"encrypted frames. Enable Secure for this interface.")
                    sess.send_to_client(data, self._udp_socket())
                    continue

            if svc == DISCONNECT_REQ:
                sess.send_to_backend(make_frame(DISCONNECT_RESP, bytes([sess._backend_ch, 0x00])))
                # The gateway dropped our tunnel. Open a new one and keep the client.
                log.info(f"Session ch={sess.channel_id}: backend closed the tunnel — reconnecting")
                break
            if not self._from_backend(sess, svc, body):
                break

        # Keep the client tunnel through a bounded outage while another interface
        # is selected. Commands are not acknowledged or replayed meanwhile.
        if read_sock is sess.backend_sock and sess.alive and self.running:
            sess.mark_backend_down()
            self._disconnect_backend(sess)
        deadline = time.monotonic() + SESSION_TIMEOUT
        while sess.alive and self.running and time.monotonic() < deadline:
            if read_sock is not sess.backend_sock:
                return True
            backend = read_backend()
            if backend:
                try:
                    self._hot_swap_backend(sess, *backend, expected_socket=read_sock)
                    return True
                except Exception as exc:
                    report_backend_reject(*backend, E_DATA_CONN)
                    log.warning(f"Reconnect ch={sess.channel_id}: {exc}")
            sess.drain_event.wait(2)
        if sess.alive:
            self.sessions.remove(sess.channel_id)
            sess.close()
        return False

    def _from_backend(self, sess: Session, svc: int, body: bytes) -> bool:
        """Handle one backend frame. False means the backend tunnel is unusable."""
        if svc == TUNNELLING_REQ and len(body) >= 4:
            seq = body[2]
            sess.send_to_backend(make_frame(TUNNELLING_ACK, bytes([0x04, body[1], seq, 0x00])))
            if seq == sess._last_backend_seq:
                return True     # retransmission: acknowledge again, never forward twice
            sess._last_backend_seq = seq
            client_seq = (seq + sess._seq_in_offset) & 0xFF
            if not self._observe(sess, body[4:]):
                # A suppressed loop copy used a backend sequence number but no client one.
                sess._seq_in_offset = (sess._seq_in_offset - 1) & 0xFF
                return True
            sess._last_in_seq = client_seq
            frame = make_frame(svc, bytes([0x04, sess.channel_id, client_seq, 0]) + body[4:])
            if sess.send_to_client(frame, self._udp_socket()):
                sess.telegrams_fwd += 1
        elif svc == TUNNELLING_ACK and len(body) >= 4:
            seq = body[2]
            sess.acknowledged(seq)
            if sess.client_type == 'udp':
                client_seq = (seq + sess._seq_out_offset) & 0xFF
                sess.send_to_client(make_frame(svc, bytes([0x04, sess.channel_id, client_seq, body[3]])),
                                    self._udp_socket())
        elif svc == CONNSTATE_RESP and len(body) >= 2:
            if body[1]:
                log.warning(f"Session ch={sess.channel_id}: backend heartbeat error 0x{body[1]:02x}")
                return False
            sess.hb_pending_since = None
        elif svc != DISCONNECT_RESP:
            log.info(f"Relay ch={sess.channel_id}: unhandled {svc_name(svc)} len={len(body)}")
        return True

    def _observe(self, sess: Session, cemi: bytes) -> bool:
        """Feed the monitor from one tunnel only, so two clients do not double count."""
        monitor = getattr(self, 'monitor', None)
        if not monitor:
            return True
        if cemi[:1] == bytes([L_DATA_CON]):
            monitor.confirm(cemi)
            return True
        live = [s.channel_id for s in self.sessions.get_all() if not s.backend_down]
        if live and sess.channel_id == min(live):
            return monitor.feed(cemi, sess.channel_id)
        return not monitor.is_looping(cemi)

    def _udp_socket(self):
        return self.udp.sock if self.udp else None

    def _hot_swap_backend(self, sess: Session, b_host: str, b_port: int,
                          b_proto: str, expected_socket=None):
        with sess._swap_lock:
            if not sess.alive or (expected_socket is not None and expected_socket is not sess.backend_sock):
                return
            return self._swap_backend_locked(sess, b_host, b_port, b_proto)

    def _swap_backend_locked(self, sess: Session, b_host: str, b_port: int, b_proto: str):
        """
        Open a new backend connection, negotiate a tunnel, and swap it
        into an existing session. The client never disconnects.
        """
        is_secure, device_pw, user_pw, user_id = self._get_secure_config(b_host, b_port)
        if is_secure:
            b_proto = 'tcp'

        bsock = self.connector.open_socket(b_host, b_port, b_proto)
        committed = False
        try:
            if is_secure:
                new_sec = self._establish_secure_session(
                    bsock, b_host, b_port, device_pw, user_pw, user_id)
                if new_sec is None:
                    raise RuntimeError("Hot-swap: secure session establishment failed")
                ch_id, crd, status = self._negotiate_tunnel_secure(bsock, new_sec)
                if ch_id is None:
                    raise RuntimeError(f"Hot-swap: secure tunnel rejected (status=0x{(status or 0):02x})")
            else:
                new_sec = None
                ch_id, crd, status = self.connector.negotiate_tunnel(bsock, b_host, b_port, b_proto)
                # For TCP, negotiate_tunnel opens fresh sockets per attempt.
                if self.connector._last_good_sock is not None:
                    bsock = self.connector._last_good_sock

                if ch_id is None and status == 0x22:
                    alt_proto = 'udp' if b_proto == 'tcp' else 'tcp'
                    log.info(f"Hot-swap: {b_proto.upper()} tunnel rejected (0x22) "
                             f"— trying {alt_proto.upper()}")
                    fallback = (self.connector.try_udp_fallback if alt_proto == 'udp'
                                else self.connector.try_tcp_fallback)
                    fb_sock, fb_ch, fb_crd, fb_status = fallback(b_host, b_port)
                    if not fb_sock or fb_ch is None:
                        raise RuntimeError(f"Backend rejected CONNECT on both protocols "
                                           f"(status=0x{(fb_status or 0):02x})")
                    bsock, ch_id, crd, b_proto = fb_sock, fb_ch, fb_crd, alt_proto

            if ch_id is None:
                raise RuntimeError(f"Backend rejected CONNECT (status=0x{(status or 0):02x})")

            bsock.settimeout(POLL_SECONDS)
            committed = True
            # Commit only after negotiation succeeds; a failed failback retains the
            # old live tunnel and its secure state.
            if not sess.backend_down:
                self._disconnect_backend(sess)
            with sess._tx_lock:
                sess._secure_session = new_sec
                if crd and len(crd) >= 4:
                    sess._backend_ia = (crd[2], crd[3])
                sess.reset_seq_for_reconnect()
                sess.swap_backend(bsock, b_proto, (b_host, b_port), ch_id)
        finally:
            if not committed:
                bsock.close()

    def _disconnect_backend(self, sess: Session):
        """Send DISCONNECT_REQ to backend (best-effort)."""
        proto = PROTO_TCP if sess.backend_type == 'tcp' else PROTO_UDP
        body = bytes([sess._backend_ch, 0x00]) + make_hpai('0.0.0.0', 0, proto)
        sess.send_to_backend(make_frame(DISCONNECT_REQ, body))
