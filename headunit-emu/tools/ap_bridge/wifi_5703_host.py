"""One-use, in-memory current-AP credential reply to a selected A14 5702.

The guest listener is reachable only through the opt-in QEMU virtio hostfwd
WSL 127.0.0.1:17084 -> guest 192.0.2.1:7083. This module does not start it,
open the AP, read a key, or log packet/credential bytes. A returned ACK means
the guest called its local stock 5703 sender, not that an iPhone accepted it.
"""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
import time
from typing import Callable


PORT = 17084
MAGIC = b"G86W"
REQUEST_LENGTH = 34
RESPONSE_HEADER_LENGTH = 46
ACK_LENGTH = 27


class WifiDeliveryError(RuntimeError):
    pass


class GuestNotReady(WifiDeliveryError):
    """QEMU hostfwd accepted before the guest selected listener bound."""


@dataclass(frozen=True, repr=False)
class Local5703Ack:
    owner_token: int
    ap_generation: int
    local_id: int
    observed_at: float


def _credentials(credentials):
    try:
        ssid = bytearray(credentials.ssid, "ascii")
        password = bytearray(credentials.passphrase, "ascii")
    except (AttributeError, UnicodeEncodeError) as exc:
        raise WifiDeliveryError("current AP credentials are invalid") from exc
    if not 1 <= len(ssid) <= 32 or not 8 <= len(password) <= 63 or \
            b"\0" in ssid or b"\0" in password:
        raise WifiDeliveryError("current AP credential lengths are invalid")
    return ssid, password


def _owner(session, credentials, channel, binding, deadline, clock):
    if clock() >= deadline:
        raise WifiDeliveryError("5702 delivery deadline ended")
    if session.owner.current().binding != binding or \
            session.attempt.accepted_peer(session.endpoints.phone).address != binding.peer or \
            session.endpoints.phone.poll() is not None or \
            session.endpoints.guest.poll() is not None:
        raise WifiDeliveryError("AA05 owner or selected helper changed")
    ap = session.owner.ap
    state = ap.require_binding(binding)
    if credentials is not ap.credentials or not 1 <= channel <= 196 or \
            isinstance(channel, bool) or state.channel != channel or \
            state.generation != binding.ap_generation:
        raise WifiDeliveryError("AP generation, channel or credentials changed")
    return state


def _read(sock: socket.socket, size: int, deadline: float, clock,
          *, early_eof_not_ready: bool = False) -> bytes:
    data = bytearray()
    while len(data) < size:
        remaining = deadline - clock()
        if remaining <= 0:
            raise WifiDeliveryError("5702/5703 exchange timed out")
        sock.settimeout(min(1.0, remaining))
        try:
            chunk = sock.recv(size - len(data))
        except socket.timeout:
            continue
        if not chunk:
            if early_eof_not_ready and not data:
                raise GuestNotReady("guest selected listener not yet bound")
            raise WifiDeliveryError("guest credential channel closed early")
        data.extend(chunk)
    return bytes(data)


def _request(data: bytes):
    if len(data) != REQUEST_LENGTH or data[:4] != MAGIC or \
            data[4:8] != b"\x01\x01\0\0":
        raise WifiDeliveryError("invalid selected 5702 request header")
    local_id = struct.unpack_from("<I", data, 8)[0]
    peer = data[12:18]
    nonce = data[18:34]
    if not local_id or not any(peer) or not any(nonce):
        raise WifiDeliveryError("selected 5702 request identity is empty")
    return local_id, peer, nonce


def _reply(local_id: int, peer: bytes, nonce: bytes, generation: int,
           channel: int, ssid: bytearray, password: bytearray) -> bytearray:
    header = (MAGIC + b"\x01\x02\x00" + bytes([channel]) +
              struct.pack("<I", local_id) + peer +
              struct.pack("<Q", generation) + nonce +
              bytes([len(ssid), len(password)]) + b"\0\0")
    if len(header) != RESPONSE_HEADER_LENGTH:
        raise WifiDeliveryError("internal 5703 response length mismatch")
    response = bytearray(header)
    response.extend(ssid)
    response.extend(password)
    return response


def wifi_5703(session, credentials, channel: int, binding, deadline: float,
              *, connector: Callable = socket.create_connection,
              host: str = "127.0.0.1", port: int = PORT,
              clock=time.monotonic, application=None) -> Local5703Ack:
    """Deliver current AP credentials once; accept only an exact local ACK."""
    sock = None
    ssid = password = response = None
    try:
        ssid, password = _credentials(credentials)
        _owner(session, credentials, channel, binding, deadline, clock)
        session.require_wifi_forward()
        connect_until = min(deadline, clock() + 10)
        request = None
        while request is None:
            _owner(session, credentials, channel, binding, deadline, clock)
            if clock() >= connect_until:
                raise WifiDeliveryError("selected guest 5702 listener unavailable")
            if sock is None:
                try:
                    sock = connector((host, port), timeout=min(1.0, connect_until-clock()))
                except (ConnectionRefusedError, TimeoutError, OSError):
                    time.sleep(min(0.1, max(0.0, connect_until-clock())))
                    continue
            try:
                request = _read(sock, REQUEST_LENGTH, connect_until, clock,
                                early_eof_not_ready=True)
            except GuestNotReady:
                sock.close()
                sock = None
                time.sleep(min(0.1, max(0.0, connect_until-clock())))
        with sock:
            local_id, peer, nonce = _request(request)
            expected_peer = session.attempt.accepted_peer(session.endpoints.phone)
            if expected_peer.address != binding.peer:
                raise WifiDeliveryError("guest request peer differs from AA05 owner")
            def current_route():
                # In a paired boot the stock broker knows the virtual radio.
                # Require both halves of the same application link. The
                # Windows bond stays private to this accepted session.
                if application is None:
                    return expected_peer.address.to_bytes(6, "big")
                from a14_projection_dlc import Application
                if (type(application) is not Application or
                        application is not session.endpoints.guest or
                        session.owner.child is not session.endpoints.phone):
                    raise WifiDeliveryError("unexpected paired application")
                return application.guest_address_for(expected_peer.address)
            if peer != current_route():
                raise WifiDeliveryError("guest request peer differs from AA05 owner")
            session.claim_wifi_5702_request(local_id, nonce)
            state = _owner(session, credentials, channel, binding, deadline, clock)
            sock.settimeout(min(1.0, max(0.01, deadline-clock())))
            response = _reply(local_id, peer, nonce, state.generation,
                              channel, ssid, password)
            if peer != current_route():
                raise WifiDeliveryError("guest application changed before delivery")
            sock.sendall(response)
            ack = _read(sock, ACK_LENGTH, deadline, clock)
            if ack[:7] != MAGIC + b"\x01\x03\x00" or \
                    struct.unpack_from("<I", ack, 7)[0] != local_id or \
                    ack[11:] != nonce:
                raise WifiDeliveryError("guest 5703 sender ACK mismatched")
            _owner(session, credentials, channel, binding, deadline, clock)
            sock.settimeout(min(2.0, max(0.01, deadline-clock())))
            try:
                extra = sock.recv(1)
            except socket.timeout as exc:
                raise WifiDeliveryError("guest did not close one-use channel") from exc
            if extra:
                raise WifiDeliveryError("guest sent extra credential-channel bytes")
            return Local5703Ack(binding.token, binding.ap_generation,
                                local_id, clock())
    except BaseException:
        session.owner.revoke("private 5703 delivery failed")
        raise
    finally:
        if sock is not None:
            sock.close()
        for buffer in (response, ssid, password):
            if buffer is not None:
                buffer[:] = b"\0" * len(buffer)
