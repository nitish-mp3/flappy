"""Frames arriving from clients over UDP and TCP."""
import logging
import socket
import threading
import time
from typing import Tuple

from flappy.knxip.frames import (
    PROTO_UDP, PROTO_TCP, SEARCH_REQ, SEARCH_RESP, DESCRIPTION_REQ, CONNECT_REQ, CONNSTATE_REQ,
    CONNSTATE_RESP, DISCONNECT_REQ, DISCONNECT_RESP, SEARCH_REQ_EXT, SEARCH_RESP_EXT,
    TUNNELLING_REQ, TUNNELLING_ACK, SECURE_WRAPPER, SECURE_SESSION_REQ, SECURE_SESSION_AUTH,
    SECURE_SESSION_STATUS, make_frame, parse_hpai, parse_frame, read_tcp_frame,
    tunnel_channel_id, svc_name,
)
from flappy.proxy.session import read_backend
from flappy.proxy.description import DESCRIPTION_RESPONSE, build_search_resp

log = logging.getLogger('knx_proxy')

E_CONNECTION_ID = 0x21


class FrontendMixin:
    def _tunnel_frame(self, sess, svc: int, body: bytes):
        """A tunnelling request or acknowledgement from the client."""
        sess.last_seen = time.monotonic()
        seq = body[2]
        if svc == TUNNELLING_ACK:
            return      # the proxy already acknowledged the backend itself

        if sess.backend_down:
            # Not acknowledged, so the client knows the command did not go out.
            sess.dropped += 1
            return
        ack = make_frame(TUNNELLING_ACK, bytes([0x04, sess.channel_id, seq, 0x00]))
        # A TCP backend never acknowledges, so the proxy answers for it.
        local_ack = sess.client_type == 'tcp' or sess.backend_type == 'tcp'
        duplicate = seq == sess._last_out_seq
        if duplicate and sess.backend_type == 'tcp':
            sess.send_to_client(ack, self._udp_socket())
            return
        sess._last_out_seq = seq

        cemi = body[4:]
        # Gateways silently drop frames whose source is not the tunnel slot address.
        if sess._client_ia and sess._backend_ia and sess._client_ia != sess._backend_ia and len(cemi) >= 2:
            source = 4 + cemi[1]
            if cemi[source:source + 2] == bytes(sess._client_ia):
                cemi = cemi[:source] + bytes(sess._backend_ia) + cemi[source + 2:]
        backend_seq = (seq - sess._seq_out_offset) & 0xFF
        frame = make_frame(svc, bytes([0x04, sess._backend_ch, backend_seq, 0]) + cemi)
        # UDP clients retransmit themselves; for TCP clients on a UDP backend the
        # proxy owns retransmission.
        reliable = sess.client_type == 'tcp' and sess.backend_type == 'udp'
        if sess.send_to_backend(frame, track_seq=backend_seq if reliable else None):
            if not duplicate:
                sess.telegrams_fwd += 1
                monitor = getattr(self, 'monitor', None)
                if monitor:
                    monitor.feed(cemi, sess.channel_id)
            if local_ack:
                sess.send_to_client(ack, self._udp_socket())
        else:
            sess.dropped += 1
            sess.reconnect_requested = True

    def _heartbeat_reply(self, channel: int) -> bytes:
        """Answer for the tunnel we own; backend health is tracked separately."""
        sess = self.sessions.get(channel)
        if sess and sess.alive:
            sess.last_seen = time.monotonic()
            return make_frame(CONNSTATE_RESP, bytes([channel, 0x00]))
        return make_frame(CONNSTATE_RESP, bytes([channel, E_CONNECTION_ID]))

    def _client_disconnect(self, channel: int, svc: int, reply):
        sess = self.sessions.remove(channel)
        if svc == DISCONNECT_REQ:
            reply(make_frame(DISCONNECT_RESP, bytes([channel, 0x00 if sess else E_CONNECTION_ID])))
        if sess:
            self._disconnect_backend(sess)
            log.info(f"Session ch={channel} disconnected by client "
                     f"(uptime={sess.uptime():.0f}s, telegrams={sess.telegrams_fwd})")
            sess.close()

    def _dispatch_udp(self, data: bytes, addr: Tuple[str, int]):
        """Handle one UDP packet. Runs on the receive thread so order is preserved."""
        svc, body = parse_frame(data)
        if svc is None:
            log.debug(f"Invalid KNX/IP frame from {addr[0]}:{addr[1]}")
            return

        if svc == DESCRIPTION_REQ:
            self.udp.sendto(DESCRIPTION_RESPONSE, addr)
        elif svc == SEARCH_REQ:
            self.udp.sendto(build_search_resp(self.port, SEARCH_RESP, PROTO_UDP), addr)
        elif svc == SEARCH_REQ_EXT:
            self.udp.sendto(build_search_resp(self.port, SEARCH_RESP_EXT, PROTO_UDP), addr)
        elif svc == CONNECT_REQ:
            if not body or len(body) < 16:
                return
            ci, cp, _, off = parse_hpai(body, 0)
            di, dp, _, _ = parse_hpai(body, off)
            # Rewrite wildcard addresses to the actual sender.
            ci = ci if ci != '0.0.0.0' else addr[0]
            di = di if di != '0.0.0.0' else addr[0]
            cp = cp or addr[1]
            dp = dp or addr[1]
            threading.Thread(target=self._create_session,
                             args=('udp', (ci, cp), (di, dp), None, body), daemon=True).start()
        elif svc in (TUNNELLING_REQ, TUNNELLING_ACK):
            if body and len(body) >= 4:
                sess = self.sessions.get(tunnel_channel_id(body))
                if sess and sess.alive:
                    self._tunnel_frame(sess, svc, body)
        elif svc == CONNSTATE_REQ and body:
            self.udp.sendto(self._heartbeat_reply(body[0]), addr)
        elif svc in (DISCONNECT_REQ, DISCONNECT_RESP) and body:
            self._client_disconnect(body[0], svc, lambda frame: self.udp.sendto(frame, addr))
        elif svc in (SECURE_SESSION_REQ, SECURE_WRAPPER):
            log.warning(f"Secure frame {svc_name(svc)} over UDP — KNX IP Secure needs a TCP frontend")

    def _handle_secure_passthrough(self, client_sock: socket.socket,
                                   client_addr: Tuple[str, int],
                                   first_svc: int, first_body: bytes):
        """
        Relay a KNX IP Secure session byte for byte. The key exchange and
        encryption stay end to end between the client and the gateway.
        """
        backend = read_backend()
        if backend is None:
            log.warning("Secure passthrough rejected — no backend configured")
            return
        b_host, b_port, _ = backend
        try:
            backend_sock = socket.create_connection((b_host, b_port), timeout=5.0)
        except OSError as e:
            log.error(f"Secure passthrough: cannot connect to {b_host}:{b_port}: {e}")
            return
        try:
            backend_sock.sendall(make_frame(first_svc, first_body))
        except OSError as e:
            log.error(f"Secure passthrough: failed to forward SESSION_REQ: {e}")
            backend_sock.close()
            return
        log.info(f"Secure passthrough: {client_addr[0]}:{client_addr[1]} ↔ {b_host}:{b_port}")

        client_sock.settimeout(10.0)
        backend_sock.settimeout(10.0)
        stop = threading.Event()

        def relay(src: socket.socket, dst: socket.socket):
            try:
                while not stop.is_set() and self.running:
                    try:
                        data = src.recv(4096)
                        if not data:
                            break
                        dst.sendall(data)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
            finally:
                stop.set()

        threads = [threading.Thread(target=relay, args=pair, daemon=True)
                   for pair in ((client_sock, backend_sock), (backend_sock, client_sock))]
        for thread in threads:
            thread.start()
        while not stop.is_set() and self.running:
            stop.wait(timeout=2.0)
        stop.set()
        backend_sock.close()
        for thread in threads:
            thread.join(timeout=3)
        log.info(f"Secure passthrough ended for {client_addr[0]}:{client_addr[1]}")

    def _handle_tcp_client(self, sock: socket.socket, addr: Tuple[str, int]):
        """Handle a connected TCP client."""
        log.info(f"TCP client connected: {addr[0]}:{addr[1]}")
        # xknx sends a heartbeat every 60s, so the read timeout must exceed that.
        sock.settimeout(120.0)
        channels = set()
        replies = {DESCRIPTION_REQ: DESCRIPTION_RESPONSE,
                   SEARCH_REQ: build_search_resp(self.port, SEARCH_RESP, PROTO_TCP),
                   SEARCH_REQ_EXT: build_search_resp(self.port, SEARCH_RESP_EXT, PROTO_TCP)}

        def reply(frame):
            sess = next((s for s in self.sessions.get_all() if s.client_sock is sock), None)
            if sess:
                sess.send_to_client(frame)      # serialised with the relay thread
            else:
                sock.sendall(frame)

        try:
            while self.running:
                try:
                    svc, body = read_tcp_frame(sock)
                except socket.timeout:
                    continue
                if svc is None:
                    break
                if svc in replies:
                    reply(replies[svc])
                elif svc == CONNECT_REQ:
                    ctrl = (addr[0], addr[1])
                    self._create_session('tcp', ctrl, ctrl, sock, body)
                    channel = self.sessions.find_by_client_sock(sock)
                    if channel is not None:
                        channels.add(channel)
                elif svc in (TUNNELLING_REQ, TUNNELLING_ACK):
                    if body and len(body) >= 4:
                        sess = self.sessions.get(tunnel_channel_id(body))
                        if sess and sess.alive and sess.client_sock is sock:
                            self._tunnel_frame(sess, svc, body)
                elif svc == CONNSTATE_REQ and body:
                    reply(self._heartbeat_reply(body[0]))
                elif svc in (DISCONNECT_REQ, DISCONNECT_RESP) and body:
                    self._client_disconnect(body[0], svc, reply)
                    break
                elif svc == SECURE_SESSION_REQ:
                    self._handle_secure_passthrough(sock, addr, svc, body)
                    return
                elif svc in (SECURE_WRAPPER, SECURE_SESSION_AUTH, SECURE_SESSION_STATUS):
                    log.warning(f"Unexpected {svc_name(svc)} without a secure session")
        except Exception as e:
            log.debug(f"TCP client {addr}: {e}")
        finally:
            for channel in channels:
                sess = self.sessions.get(channel)
                if sess and sess.client_sock is sock:
                    self.sessions.remove(channel)
                    self._disconnect_backend(sess)
                    sess.close()
            try:
                sock.close()
            except OSError:
                pass
            log.info(f"TCP client {addr[0]}:{addr[1]} disconnected")
