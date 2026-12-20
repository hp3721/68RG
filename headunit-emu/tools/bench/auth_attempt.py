"""One bounded iAP2 authentication observation on one paired phone helper.

This records phone AA05 evidence only. It never creates an AP generation,
controller owner lease, or credential-bearing artifact.
"""

from __future__ import annotations

import time

from private_peer import ObservedPairedPeer


class AuthEventError(RuntimeError):
    pass


def control_type(frame: bytes) -> bytes | None:
    if not isinstance(frame, bytes) or len(frame) < 9 or \
            frame[:2] != b"\xff\x5a" or \
            int.from_bytes(frame[2:4], "big") != len(frame) or \
            sum(frame[:9]) % 256 or (len(frame) > 9 and sum(frame[9:]) % 256):
        raise AuthEventError("invalid iAP2 authentication frame")
    if len(frame) == 9:
        return None
    body = frame[9:-1]
    if body[:2] != b"\x40\x40":
        return None
    if len(body) < 6 or int.from_bytes(body[2:4], "big") != len(body):
        raise AuthEventError("invalid authentication control envelope")
    return body[4:6]


class AuthAttempt:
    """Bind observed Bluetooth peer and ordered auth frames to one child."""

    def __init__(self, peer: ObservedPairedPeer, child: object, *,
                 clock=time.monotonic, timeout: float = 30.0):
        if not isinstance(peer, ObservedPairedPeer) or not 0 < peer.address < 1 << 48 or \
                child is None or not 0 < timeout <= 60:
            raise ValueError("missing observed paired peer or bounded helper")
        self._peer = peer
        self._child = child
        self._clock = clock
        self._timeout = timeout
        self._deadline: float | None = None
        self._session: int | None = None
        self._state = "connected"
        self.accepted_observed = False

    @property
    def active(self) -> bool:
        return self._state != "revoked"

    def accepted_peer(self, child: object) -> ObservedPairedPeer:
        """Expose the private peer only during this real phone's AA05 lifetime."""
        self._require(child, "accepted")
        if not self.accepted_observed or self._peer is None:
            raise AuthEventError("AA05 owner is not active")
        return self._peer

    def revoke(self) -> None:
        self._state = "revoked"
        self._peer = None
        self._child = None
        self._session = None
        self._deadline = None

    def _require(self, child: object, state: str) -> None:
        if self._state != state or child is not self._child:
            self.revoke()
            raise AuthEventError("out-of-order or wrong-helper authentication event")
        if self._deadline is not None and self._clock() >= self._deadline:
            self.revoke()
            raise AuthEventError("authentication attempt timed out")

    def _type(self, frame: bytes) -> bytes | None:
        try:
            return control_type(frame)
        except AuthEventError:
            self.revoke()
            raise

    def phone_challenge(self, frame: bytes, child: object) -> None:
        self._require(child, "connected")
        if self._type(frame) != b"\xaa\x02" or len(frame) != 52 or \
                frame[15:17] != b"\x00\x24" or frame[17:19] != b"\x00\x00" or \
                len(frame[19:-1]) != 32 or frame[4] != 0x40 or not frame[7]:
            self.revoke()
            raise AuthEventError("invalid phone AA02 challenge")
        self._session = frame[7]
        self._state = "challenged"

    def broker_signature_delivered(self, frame: bytes, child: object) -> None:
        self._require(child, "challenged")
        if self._type(frame) != b"\xaa\x03" or len(frame) <= 20 or \
                frame[15:17] != (len(frame)-16).to_bytes(2, "big") or \
                frame[17:19] != b"\x00\x00" or \
                frame[4] != 0x40 or frame[7] != self._session:
            self.revoke()
            raise AuthEventError("invalid or unbound A14 AA03 response")
        self._deadline = self._clock() + self._timeout
        self._state = "signed"

    def phone_continuation(self, frame: bytes, child: object) -> None:
        if self._state not in ("signed", "accepted"):
            self._require(child, "signed")
        self._require(child, self._state)
        kind = self._type(frame)
        if kind in (b"\xaa\x04", b"\xaa\x05") and \
                (frame[4] != 0x40 or frame[7] != self._session):
            self.revoke()
            raise AuthEventError("authentication reply belongs to another session")
        if kind == b"\xaa\x04":
            self.revoke()
            raise AuthEventError("phone rejected accessory authentication")
        if kind == b"\xaa\x05":
            if self._state != "signed" or frame[9:-1] != b"\x40\x40\x00\x06\xaa\x05":
                self.revoke()
                raise AuthEventError("duplicate or malformed phone AA05")
            self.accepted_observed = True
            self._state = "accepted"
            # The challenge deadline applies through AA05. After acceptance,
            # the selected helper's connection and the outer owner lease own
            # the lifetime; an arbitrary 30-second auth timer must not revoke
            # a still-connected phone during Wi-Fi handoff.
            self._deadline = None
        elif self._state == "signed" and len(frame) != 9:
            self.revoke()
            raise AuthEventError("phone continuation preceded AA05")

    def disconnected(self) -> bool:
        accepted = self.accepted_observed and self._state == "accepted"
        self.revoke()
        if not accepted:
            raise AuthEventError("phone disconnected without accepted authentication")
        return True
