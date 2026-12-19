"""Opening tunnels: plain and secure negotiation, slot selection."""
import logging
import socket
import threading
import time
import os
import json
from typing import Optional, Tuple

from flappy.knxip.frames import (
    PROTO_UDP,
    PROTO_TCP,
    CONNECT_REQ,
    CONNECT_RESP,
    DISCONNECT_REQ,
    SECURE_WRAPPER,
    SECURE_SESSION_RESP,
    SECURE_SESSION_STATUS,
    E_NO_ERROR,
    E_NO_MORE_CONNS,
    E_DATA_CONN,
    CRD_DEFAULT,
    make_frame,
    make_hpai,
    parse_hpai,
    parse_frame,
    read_tcp_frame,
    svc_name,
)
from flappy.proxy.session import (
    Session,
    read_backend,
    report_backend_reject,
    clear_backend_reject,
)
from flappy.knxip.secure import (
    is_secure_available,
    SecureSession,
)

from flappy.proxy.relay import POLL_SECONDS
from flappy.proxy.settings import MAX_SESSIONS

log = logging.getLogger('knx_proxy')


class ConnectMixin:
    def _get_secure_config(self, host: str, port: int) -> Tuple[bool, str, str, int]:
        """Secure settings for a backend, from the manager's runtime configuration."""
        runtime = os.environ.get('FLAPPY_RUNTIME')
        if runtime:
            with open(runtime, encoding='utf-8') as f:
                entries = json.load(f)['interfaces']
            for item in entries:
                if item.get('host') == host and item.get('port') == port:
                    return (item.get('secure', False), item.get('device_password', ''),
                            item.get('user_password', ''), item.get('user_id', 1))
        return False, '', '', 1

    def _establish_secure_session(
        self, bsock: socket.socket, b_host: str, b_port: int,
        device_pw: str, user_pw: str, user_id: int,
    ) -> Optional['SecureSession']:
        """
        Establish a KNX IP Secure session with the backend:
          1. Send SESSION_REQUEST (ECDH public key)
          2. Receive SESSION_RESPONSE (server ECDH key → derive shared key)
          3. Send SESSION_AUTHENTICATE (user password MAC)
          4. Receive SESSION_STATUS (auth result)
        Returns the authenticated SecureSession, or None on failure.
        """
        if not is_secure_available():
            log.error("KNX IP Secure requested but cryptography library not available")
            return None

        # Disable Nagle for low-latency framing (asyncio does this by default)
        try:
            bsock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass

        sec = SecureSession(device_pw, user_pw, user_id)
        log.debug(f"Secure handshake: device_pw len={len(device_pw)}, "
                  f"user_pw len={len(user_pw)}, user_id={user_id}")
        if sec._device_pwd_hash:
            log.debug(f"Secure handshake: device_pwd_hash={sec._device_pwd_hash[:4].hex()}..")
        log.debug(f"Secure handshake: user_pwd_hash={sec._user_pwd_hash[:4].hex()}..")

        # 1. SESSION_REQUEST
        req_frame = sec.build_session_request()
        log.debug(f"Secure handshake: SESSION_REQUEST len={len(req_frame)}")
        try:
            bsock.sendall(req_frame)
        except Exception as e:
            log.error(f"Secure handshake: failed to send SESSION_REQUEST: {e}")
            return None

        # 2. SESSION_RESPONSE
        try:
            bsock.settimeout(10.0)
            svc, body = read_tcp_frame(bsock)
        except Exception as e:
            log.error(f"Secure handshake: failed to read SESSION_RESPONSE: {e}")
            return None

        if svc != SECURE_SESSION_RESP or body is None:
            log.error(f"Secure handshake: expected SESSION_RESPONSE (0x0952), "
                      f"got {svc_name(svc) if svc else 'None'}")
            return None

        if not sec.process_session_response(body):
            log.error("Secure handshake: SESSION_RESPONSE processing failed")
            return None

        log.info(f"Secure handshake: key exchange OK, session_id={sec.session_id}")
        log.debug("Secure handshake: session key established")

        # 3. SESSION_AUTHENTICATE — must be wrapped in SECURE_WRAPPER
        #    Per KNX AN159: after key exchange, ALL frames use SECURE_WRAPPER
        auth_frame = sec.build_session_authenticate()
        log.debug(f"Secure handshake: auth_frame len={len(auth_frame)} "
                  f"hex={auth_frame[:8].hex()}..{auth_frame[-4:].hex()}")
        wrapped_auth = sec.encrypt_frame(auth_frame)
        log.debug(f"Secure handshake: wrapped len={len(wrapped_auth)} "
                  f"hex={wrapped_auth[:16].hex()}..{wrapped_auth[-4:].hex()}")
        try:
            bsock.sendall(wrapped_auth)
            log.debug(f"Secure handshake: sent {len(wrapped_auth)} bytes "
                      f"SESSION_AUTHENTICATE (wrapped)")
        except Exception as e:
            log.error(f"Secure handshake: failed to send SESSION_AUTHENTICATE: {e}")
            return None

        # 4. SESSION_STATUS — comes back in SECURE_WRAPPER
        try:
            bsock.settimeout(10.0)
            svc, body = read_tcp_frame(bsock)
        except Exception as e:
            log.error(f"Secure handshake: failed to read SESSION_STATUS: {e}")
            return None

        log.debug(f"Secure handshake: got response svc={hex(svc) if svc else 'None'} "
                  f"body_len={len(body) if body else 0}")

        if svc == SECURE_WRAPPER and body is not None:
            inner = sec.decrypt_frame(body)
            if inner is None:
                log.error("Secure handshake: failed to decrypt SESSION_STATUS wrapper")
                return None
            svc, body = parse_frame(inner)

        if svc != SECURE_SESSION_STATUS or body is None:
            log.error(f"Secure handshake: expected SESSION_STATUS (0x0954), "
                      f"got {svc_name(svc) if svc else 'None'}")
            return None

        if not sec.process_session_status(body):
            log.error("Secure handshake: authentication failed — "
                      "check device_password and user_password")
            return None

        log.info(f"Secure session established with {b_host}:{b_port} "
                 f"(session_id={sec.session_id}, user_id={user_id})")
        return sec

    def _negotiate_tunnel_secure(
        self, bsock: socket.socket, sec: 'SecureSession',
        client_cri: Optional[bytes] = None,
    ) -> Tuple[Optional[int], Optional[bytes], Optional[int]]:
        """
        Negotiate a KNX tunnel through a KNX IP Secure session.
        Sends CONNECT_REQUEST wrapped in SECURE_WRAPPER, reads back the
        SECURE_WRAPPER containing CONNECT_RESPONSE.
        Returns (channel_id, crd, status) or (None, None, status) on failure.
        """
        from flappy.knxip.frames import CRI_TUNNEL_V1

        cri = client_cri if (client_cri and len(client_cri) >= 4) else CRI_TUNNEL_V1
        ctrl = make_hpai('0.0.0.0', 0, PROTO_TCP)
        data = make_hpai('0.0.0.0', 0, PROTO_TCP)
        inner_body = ctrl + data + cri
        inner_frame = make_frame(CONNECT_REQ, inner_body)

        # Wrap in SECURE_WRAPPER
        wrapped = sec.encrypt_frame(inner_frame)
        try:
            bsock.sendall(wrapped)
        except Exception as e:
            log.error(f"Secure tunnel negotiation: failed to send CONNECT_REQ: {e}")
            return None, None, E_DATA_CONN

        # Read response — should be SECURE_WRAPPER containing CONNECT_RESP
        try:
            bsock.settimeout(5.0)
            svc, body = read_tcp_frame(bsock)
        except Exception as e:
            log.error(f"Secure tunnel negotiation: failed to read response: {e}")
            return None, None, E_DATA_CONN

        if svc is None:
            log.error("Secure tunnel negotiation: backend closed connection")
            return None, None, E_DATA_CONN

        # Decrypt if wrapped
        if svc == SECURE_WRAPPER:
            inner = sec.decrypt_frame(body)
            if inner is None:
                log.error("Secure tunnel negotiation: failed to decrypt response")
                return None, None, E_DATA_CONN
            inner_svc, inner_body = parse_frame(inner)
            if inner_svc is None:
                log.error("Secure tunnel negotiation: invalid inner frame")
                return None, None, E_DATA_CONN
            svc, body = inner_svc, inner_body
        elif svc == CONNECT_RESP:
            # Some gateways may reply with plain CONNECT_RESP even in secure mode
            pass
        else:
            log.error(f"Secure tunnel negotiation: unexpected response "
                      f"{svc_name(svc)} (0x{svc:04X})")
            return None, None, E_DATA_CONN

        if svc != CONNECT_RESP or not body or len(body) < 2:
            log.error(f"Secure tunnel negotiation: expected CONNECT_RESP, "
                      f"got {svc_name(svc) if svc else 'None'}")
            return None, None, E_DATA_CONN

        ch_id, status = body[0], body[1]
        if status != 0x00:
            log.warning(f"Secure tunnel negotiation: rejected status=0x{status:02x}")
            return None, None, status

        # Parse CRD
        crd = CRD_DEFAULT
        if len(body) >= 10:
            _, _, _, r_off = parse_hpai(body, 2)
            if r_off < len(body):
                crd = body[r_off:]
        elif len(body) > 2:
            crd = body[2:]

        log.info(f"Secure tunnel negotiation: accepted ch={ch_id} crd={crd.hex()}")
        return ch_id, crd, 0x00

    def _create_session(self, client_type: str,
                        client_ctrl: Tuple[str, int],
                        client_data: Tuple[str, int],
                        client_sock: Optional[socket.socket],
                        connect_body: bytes):
        """
        Create a new tunnelling session: connect to backend,
        negotiate tunnel, set up relay.
        """
        # Check capacity
        if not self.sessions.has_capacity():
            log.warning(f"Session limit reached ({MAX_SESSIONS}) — rejecting CONNECT")
            self._send_connect_error(client_type, client_ctrl, client_sock, E_NO_MORE_CONNS)
            return

        # Read active backend
        backend = read_backend()
        if backend is None:
            log.warning("CONNECT rejected — no backend configured")
            self._send_connect_error(client_type, client_ctrl, client_sock, E_DATA_CONN)
            return

        b_host, b_port, b_proto = backend

        # Check cooldown — don't hammer a backend that just rejected us
        cooldown_key = (b_host, b_port)
        cooldown_until = self._backend_cooldowns.get(cooldown_key, 0)
        now = time.monotonic()
        if now < cooldown_until:
            remaining = cooldown_until - now
            log.info(f"CONNECT: backend {b_host}:{b_port} in cooldown "
                     f"({remaining:.0f}s remaining) — rejecting client")
            self._send_connect_error(client_type, client_ctrl, client_sock, E_NO_MORE_CONNS)
            return

        log.info(f"CONNECT: {client_type.upper()} client {client_ctrl[0]}:{client_ctrl[1]}"
                 f" → {b_proto.upper()} backend {b_host}:{b_port}")

        # Open backend socket
        try:
            bsock = self.connector.open_socket(b_host, b_port, b_proto)
        except Exception as e:
            log.error(f"Cannot reach backend {b_host}:{b_port} [{b_proto}]: {e}")
            report_backend_reject(b_host, b_port, b_proto, E_DATA_CONN)
            self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
            self._send_connect_error(client_type, client_ctrl, client_sock, E_DATA_CONN)
            return

        # Extract client CRI
        _, _, _, off = parse_hpai(connect_body, 0)
        _, _, _, off = parse_hpai(connect_body, off)
        client_cri = connect_body[off:] if off < len(connect_body) else None

        # Check if backend requires KNX IP Secure
        is_secure, device_pw, user_pw, user_id = self._get_secure_config(b_host, b_port)
        _secure_session = None

        if is_secure:
            # ── KNX IP Secure path ──
            # Secure always requires TCP
            if b_proto != 'tcp':
                try:
                    bsock.close()
                except Exception:
                    pass
                try:
                    bsock = self.connector.open_socket(b_host, b_port, 'tcp')
                except Exception as e:
                    log.error(f"Cannot reach backend {b_host}:{b_port} [tcp] for secure: {e}")
                    report_backend_reject(b_host, b_port, 'tcp', E_DATA_CONN)
                    self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                    self._send_connect_error(client_type, client_ctrl, client_sock, E_DATA_CONN)
                    return
                b_proto = 'tcp'

            # Establish secure session (ECDH + auth)
            _secure_session = self._establish_secure_session(
                bsock, b_host, b_port, device_pw, user_pw, user_id
            )
            if _secure_session is None:
                try:
                    bsock.close()
                except Exception:
                    pass
                report_backend_reject(b_host, b_port, b_proto, E_DATA_CONN)
                self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                self._send_connect_error(client_type, client_ctrl, client_sock, E_DATA_CONN)
                return

            # Negotiate tunnel inside the secure session
            ch_id, crd, status = self._negotiate_tunnel_secure(
                bsock, _secure_session, client_cri
            )
            if ch_id is None:
                try:
                    bsock.close()
                except Exception:
                    pass
                final_status = status if status else E_DATA_CONN
                report_backend_reject(b_host, b_port, b_proto, final_status)
                self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                self._send_connect_error(client_type, client_ctrl, client_sock, final_status)
                return

        else:
            # ── Plain tunnel negotiation path ──
            # Negotiate tunnel
            try:
                ch_id, crd, status = self.connector.negotiate_tunnel(
                    bsock, b_host, b_port, b_proto, client_cri
                )
            except Exception as e:
                log.error(f"Backend tunnel negotiation error: {e}")
                report_backend_reject(b_host, b_port, b_proto, E_DATA_CONN)
                self._send_connect_error(client_type, client_ctrl, client_sock, E_DATA_CONN)
                return

            # For TCP, negotiate_tunnel opens fresh sockets per attempt.
            # The winning socket is in connector._last_good_sock.
            if self.connector._last_good_sock is not None:
                bsock = self.connector._last_good_sock

            if ch_id is None:
                final_status = status if status else E_DATA_CONN

                # Try protocol fallback if rejected with 0x22 (no free slots)
                if final_status == 0x22:
                    if b_proto == 'udp':
                        log.info("UDP tunnel rejected (0x22) — trying TCP fallback")
                        fb_sock, fb_ch, fb_crd, fb_status = self.connector.try_tcp_fallback(
                            b_host, b_port, client_cri
                        )
                        if fb_sock and fb_ch is not None:
                            bsock = fb_sock
                            ch_id = fb_ch
                            crd = fb_crd
                            b_proto = 'tcp'
                            log.info(f"TCP fallback succeeded: ch={ch_id}")
                        else:
                            report_backend_reject(b_host, b_port, 'udp', final_status)
                            self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                            self._send_connect_error(client_type, client_ctrl, client_sock, final_status)
                            return
                    elif b_proto == 'tcp':
                        log.info("TCP tunnel rejected (0x22) — trying UDP fallback")
                        fb_sock, fb_ch, fb_crd, fb_status = self.connector.try_udp_fallback(
                            b_host, b_port, client_cri
                        )
                        if fb_sock and fb_ch is not None:
                            bsock = fb_sock
                            ch_id = fb_ch
                            crd = fb_crd
                            b_proto = 'udp'
                            log.info(f"UDP fallback succeeded: ch={ch_id}")
                        else:
                            report_backend_reject(b_host, b_port, 'tcp', final_status)
                            self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                            self._send_connect_error(client_type, client_ctrl, client_sock, final_status)
                            return
                    else:
                        report_backend_reject(b_host, b_port, b_proto, final_status)
                        self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                        self._send_connect_error(client_type, client_ctrl, client_sock, final_status)
                        return
                else:
                    report_backend_reject(b_host, b_port, b_proto, final_status)
                    self._backend_cooldowns[cooldown_key] = time.monotonic() + self._cooldown_seconds
                    self._send_connect_error(client_type, client_ctrl, client_sock, final_status)
                    return

        if crd is None:
            crd = CRD_DEFAULT

        # If non-secure mode and TCP backend: probe the assigned slot NOW,
        # before forwarding CONNECT_RESP to the client.  If it is a KNX IP Secure
        # slot (SECURE_WRAPPER response to plain CONNSTATE_REQ), switch to a plain
        # adjacent slot so the client is told the CORRECT individual address from
        # the very first frame.  This prevents CEMI source-address mismatches that
        # cause the backend to silently drop outgoing frames and stop forwarding
        # incoming bus telegrams to our tunnel.
        if not is_secure and b_proto == 'tcp' and bsock and crd:
            bsock, ch_id, crd = self._avoid_secure_early(
                bsock, ch_id, crd, b_host, b_port, b_proto
            )
            if crd is None:
                crd = CRD_DEFAULT

        bsock.settimeout(POLL_SECONDS)
        sess = Session(
            ch_id, client_type, client_ctrl, client_data, client_sock,
            b_proto, (b_host, b_port), bsock,
        )
        sess.crd = crd
        sess._secure_session = _secure_session
        # Track which individual address the client was told (from CRD in CONNECT_RESP)
        # and which backend slot we're actually on.  These may diverge if mid-relay
        # SECURE avoidance swaps to a different slot after CONNECT_RESP is sent.
        if crd and len(crd) >= 4:
            ia = (crd[2], crd[3])
            sess._client_ia = ia
            sess._backend_ia = ia

        self.sessions.add(sess)     # may move the client-facing channel
        sess._backend_ch = ch_id
        ch_id = sess.channel_id
        c_proto = PROTO_TCP if client_type == 'tcp' else PROTO_UDP
        # HPAI 0.0.0.0:0 means "use this connection / the sender address".
        c_frame = make_frame(CONNECT_RESP, bytes([ch_id, E_NO_ERROR])
                             + make_hpai('0.0.0.0', 0, c_proto) + crd)

        # Start backend relay thread
        threading.Thread(target=self._relay_from_backend, args=(sess,),
                         daemon=True, name=f'relay-{ch_id}').start()

        clear_backend_reject()
        # Clear cooldown for this backend since it accepted the connection
        self._backend_cooldowns.pop(cooldown_key, None)

        # Send CONNECT_RESPONSE to client
        udp_sock = self.udp.sock if self.udp else None
        if not sess.send_to_client(c_frame, udp_sock):
            self.sessions.remove(ch_id)
            self._disconnect_backend(sess)
            sess.close()
            return

        # Log CRD individual address
        if crd and len(crd) >= 4:
            ia_hi, ia_lo = crd[2], crd[3]
            ia_str = f"{(ia_hi >> 4) & 0xF}.{ia_hi & 0xF}.{ia_lo}"
            log.info(f"Session ch={ch_id}: tunnel address={ia_str} CRD={crd.hex()}")

        log.info(f"Session ch={ch_id} established: "
                 f"{client_type.upper()} {client_ctrl[0]}:{client_ctrl[1]} ↔ "
                 f"{b_proto.upper()} {b_host}:{b_port}")

    def _avoid_secure_early(
        self,
        bsock: socket.socket, ch_id: int, crd: bytes,
        b_host: str, b_port: int, b_proto: str,
    ) -> Tuple[socket.socket, int, bytes]:
        """
        Called right after a successful backend CONNECT, BEFORE the client sees
        CONNECT_RESP.  If the assigned individual address is in the known-secure
        cache (populated on first detection by _secure_reconnect), proactively
        reconnects to an adjacent plain slot so the client is told the CORRECT
        individual address from the very first frame.

        NOTE: We do NOT probe with CONNSTATE_REQ because the SCN-IP000.03 (and
        similar devices) only wrap TUNNELLING frames in SECURE_WRAPPER — management
        frames like CONNSTATE_RESP are returned plain even from a secure slot, so a
        probe cannot distinguish secure from non-secure before the first telegram.

        Returns (socket, channel_id, crd) — original if not in cache or no plain
        slot found; replacement otherwise.
        """
        if not crd or len(crd) < 4:
            return bsock, ch_id, crd

        ia_hi, ia_lo = crd[2], crd[3]

        # Not a known-secure slot → nothing to do
        if (ia_hi, ia_lo) not in type(self)._known_secure_ias:
            return bsock, ch_id, crd

        current_ia  = (ia_hi << 8) | ia_lo
        current_str = f"{(ia_hi >> 4) & 0xF}.{ia_hi & 0xF}.{ia_lo}"
        proto_code  = PROTO_TCP if b_proto == 'tcp' else PROTO_UDP
        log.info(f"Pre-session: slot {current_str} is known KNX IP Secure — "
                 f"scanning for plain slot before telling client")

        for delta in (-1, +1, -2, +2):
            alt_ia = current_ia + delta
            if alt_ia < 0 or alt_ia > 0xFFFF:
                continue
            alt_hi  = (alt_ia >> 8) & 0xFF
            alt_lo  = alt_ia & 0xFF
            alt_str = f"{(alt_hi >> 4) & 0xF}.{alt_hi & 0xF}.{alt_lo}"

            # Skip if we already know this candidate is also secure
            if (alt_hi, alt_lo) in type(self)._known_secure_ias:
                log.debug(f"Pre-session avoidance: {alt_str} also known secure — skipping")
                continue

            ext_cri = bytes([0x06, 0x04, 0x02, 0x00, alt_hi, alt_lo])

            try:
                new_sock = self.connector.open_socket(b_host, b_port, b_proto)
            except Exception as e:
                log.debug(f"Pre-session avoidance: connect failed for {alt_str}: {e}")
                continue

            try:
                ctrl_h = make_hpai('0.0.0.0', 0, proto_code)
                data_h = make_hpai('0.0.0.0', 0, proto_code)
                new_sock.settimeout(5.0)
                new_sock.sendall(make_frame(CONNECT_REQ, ctrl_h + data_h + ext_cri))
                r_svc, r_body = read_tcp_frame(new_sock)
            except Exception as e:
                log.debug(f"Pre-session avoidance: CONNECT error for {alt_str}: {e}")
                new_sock.close()
                continue

            if r_svc != CONNECT_RESP or not r_body or len(r_body) < 2:
                new_sock.close()
                continue

            new_ch, status = r_body[0], r_body[1]
            if status != 0x00:
                log.debug(f"Pre-session avoidance: {alt_str} rejected 0x{status:02x}")
                new_sock.close()
                if status in (0x24, 0x25):
                    break
                continue

            # Parse CRD from response
            new_crd = crd
            if len(r_body) >= 10:
                _, _, _, off = parse_hpai(r_body, 2)
                if off < len(r_body):
                    new_crd = r_body[off:]
            elif len(r_body) > 2:
                new_crd = r_body[2:]

            # Disconnect and close the secure slot, switch to plain candidate
            ia_str = alt_str
            if new_crd and len(new_crd) >= 4:
                n_hi, n_lo = new_crd[2], new_crd[3]
                ia_str = f"{(n_hi >> 4) & 0xF}.{n_hi & 0xF}.{n_lo}"

            try:
                disc = bytes([ch_id, 0x00]) + make_hpai('0.0.0.0', 0, proto_code)
                bsock.settimeout(2.0)
                bsock.sendall(make_frame(DISCONNECT_REQ, disc))
                time.sleep(0.15)
            except Exception:
                pass
            try:
                bsock.close()
            except Exception:
                pass

            new_sock.settimeout(POLL_SECONDS)
            log.info(f"Pre-session secure avoidance succeeded — plain slot {ia_str} (ch={new_ch})")
            return new_sock, new_ch, new_crd

        log.warning(f"Pre-session: no plain slot found adjacent to {current_str} — "
                    f"proceeding with secure slot (mid-relay avoidance will retry)")
        return bsock, ch_id, crd

    def _secure_reconnect(self, sess: Session) -> bool:
        """
        When the relay detects SECURE_WRAPPER on a non-secure session,
        disconnect from the current backend tunnel slot and reconnect
        requesting a different individual address via extended CRI (6 bytes).

        Many KNX IP interfaces have multiple tunnel slots — some designated
        for KNX IP Secure and some for plain tunnelling.  The device assigns
        the first available slot on a generic CONNECT; if that happens to be
        a secure slot, all frames arrive wrapped in SECURE_WRAPPER.

        This method tries adjacent individual addresses (IA-1, IA+1, IA-2,
        IA+2) until it finds one that the device accepts.  After swapping,
        the relay resumes transparently.
        """
        crd = getattr(sess, 'crd', None)
        if not crd or len(crd) < 4:
            log.debug("SECURE avoidance: no CRD on session")
            return False

        ia_hi, ia_lo = crd[2], crd[3]
        current_ia = (ia_hi << 8) | ia_lo
        current_str = f"{(ia_hi >> 4) & 0xF}.{ia_hi & 0xF}.{ia_lo}"
        b_host, b_port = sess.backend_addr
        proto = sess.backend_type
        proto_code = PROTO_TCP if proto == 'tcp' else PROTO_UDP

        # Disconnect old backend channel (best-effort, before opening new)
        try:
            disc = bytes([sess._backend_ch, 0x00]) + make_hpai('0.0.0.0', 0, proto_code)
            sess.send_to_backend(make_frame(DISCONNECT_REQ, disc))
            time.sleep(0.3)
        except Exception:
            pass

        for delta in (-1, +1, -2, +2):
            alt_ia = current_ia + delta
            if alt_ia < 0 or alt_ia > 0xFFFF:
                continue

            alt_hi = (alt_ia >> 8) & 0xFF
            alt_lo = alt_ia & 0xFF
            alt_str = f"{(alt_hi >> 4) & 0xF}.{alt_hi & 0xF}.{alt_lo}"
            extended_cri = bytes([0x06, 0x04, 0x02, 0x00, alt_hi, alt_lo])

            log.info(f"SECURE avoidance: trying tunnel address "
                     f"{alt_str} (was {current_str})")

            try:
                sock = self.connector.open_socket(b_host, b_port, proto)
            except Exception as e:
                log.debug(f"SECURE avoidance: connect failed: {e}")
                continue

            ctrl = make_hpai('0.0.0.0', 0, proto_code)
            data_hpai = make_hpai('0.0.0.0', 0, proto_code)
            body = ctrl + data_hpai + extended_cri
            frame = make_frame(CONNECT_REQ, body)

            try:
                if proto == 'tcp':
                    sock.sendall(frame)
                    r_svc, r_body = read_tcp_frame(sock)
                else:
                    sock.send(frame)
                    raw = sock.recv(1024)
                    r_svc, r_body = parse_frame(raw)
            except Exception as e:
                log.debug(f"SECURE avoidance: CONNECT error for {alt_str}: {e}")
                sock.close()
                continue

            if r_svc != CONNECT_RESP or not r_body or len(r_body) < 2:
                sock.close()
                continue

            ch_id, status = r_body[0], r_body[1]
            if status != 0x00:
                log.debug(f"SECURE avoidance: {alt_str} rejected 0x{status:02x}")
                sock.close()
                if status in (0x24, 0x25):
                    break  # no more connections available
                continue

            # Parse CRD from response
            new_crd = CRD_DEFAULT
            if len(r_body) >= 10:
                _, _, _, off = parse_hpai(r_body, 2)
                if off < len(r_body):
                    new_crd = r_body[off:]
            elif len(r_body) > 2:
                new_crd = r_body[2:]

            new_ia_str = alt_str
            if new_crd and len(new_crd) >= 4:
                n_hi, n_lo = new_crd[2], new_crd[3]
                new_ia_str = f"{(n_hi >> 4) & 0xF}.{n_hi & 0xF}.{n_lo}"

            sock.settimeout(POLL_SECONDS)
            sess.reset_seq_for_reconnect()
            sess.swap_backend(sock, proto, (b_host, b_port), ch_id)
            sess.crd = new_crd

            # Record original IA as known-secure for future connections
            # so _avoid_secure_early can switch proactively next time.
            type(self)._known_secure_ias.add((ia_hi, ia_lo))
            log.debug(f"Recorded {current_str} as known KNX IP Secure slot")

            # Update backend IA so CEMI source rewriting activates immediately
            if new_crd and len(new_crd) >= 4:
                sess._backend_ia = (new_crd[2], new_crd[3])
                n_hi, n_lo = new_crd[2], new_crd[3]
                new_ia_str = f"{(n_hi >> 4) & 0xF}.{n_hi & 0xF}.{n_lo}"

            log.info(f"Session ch={ch_id}: SECURE avoidance succeeded — "
                     f"tunnel address={new_ia_str} CRD={new_crd.hex()}")
            return True

        log.warning("SECURE avoidance failed — no non-secure tunnel slot found")
        return False

    def _send_connect_error(self, ctype: str,
                            ctrl: Tuple[str, int],
                            csock: Optional[socket.socket],
                            code: int):
        """Send a CONNECT_RESPONSE with error status to the client."""
        proto = PROTO_TCP if ctype == 'tcp' else PROTO_UDP
        body = bytes([0x00, code]) + make_hpai('0.0.0.0', 0, proto) + CRD_DEFAULT
        frame = make_frame(CONNECT_RESP, body)
        try:
            if ctype == 'tcp' and csock:
                csock.sendall(frame)
            elif ctrl and self.udp:
                self.udp.sendto(frame, ctrl)
        except Exception as e:
            log.debug(f"Failed to send CONNECT error: {e}")
