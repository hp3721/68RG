"""Emulator-only MFi v3 AA03 adapter.

The stock A14 authentication library signs the first 20 bytes of an AA02
parameter. A v3 peer instead supplies a 32-byte digest and expects a 64-byte
P1363 ECDSA response. This module changes only the outgoing host relay frame;
it does not patch the firmware or expose the signing key to the guest.

No credential, challenge, signature, or raw frame is logged here.
"""

from __future__ import annotations

from pathlib import Path
import os
import subprocess


def is_p256_key(key_path: Path) -> bool:
    """Return a public-key type check without exposing key or identity bytes."""
    result = subprocess.run(
        ["openssl.exe" if os.name == "nt" else "openssl", "pkey", "-inform",
         "DER", "-in", str(key_path), "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    # DER SPKI: id-ecPublicKey + prime256v1 + uncompressed 65-byte point.
    prefix = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    return result.returncode == 0 and len(result.stdout) == 91 and \
        result.stdout.startswith(prefix)


def _checked_control(frame: bytes, kind: bytes) -> bytes:
    if len(frame) < 20 or frame[:2] != b"\xff\x5a" or \
            int.from_bytes(frame[2:4], "big") != len(frame) or \
            sum(frame[:9]) % 256 or sum(frame[9:]) % 256:
        raise ValueError("invalid iAP2 frame")
    body = frame[9:-1]
    if body[:2] != b"\x40\x40" or \
            int.from_bytes(body[2:4], "big") != len(body) or \
            body[4:6] != kind or \
            int.from_bytes(body[6:8], "big") != len(body) - 6 or \
            body[8:10] != b"\x00\x00":
        raise ValueError("invalid authentication parameter")
    return body[10:]


def _der_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated ECDSA signature")
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    count = first & 0x7f
    if not 1 <= count <= 2 or offset + 1 + count > len(data):
        raise ValueError("invalid ECDSA DER length")
    length = int.from_bytes(data[offset + 1:offset + 1 + count], "big")
    if length < 0x80:
        raise ValueError("noncanonical ECDSA DER length")
    return length, offset + 1 + count


def der_to_p1363(signature: bytes) -> bytes:
    """Convert a strict P-256 ECDSA DER sequence to fixed-width r||s."""
    if not signature or signature[0] != 0x30:
        raise ValueError("expected DER ECDSA sequence")
    length, offset = _der_length(signature, 1)
    if offset + length != len(signature):
        raise ValueError("ECDSA sequence length mismatch")
    components = []
    for _ in range(2):
        if offset >= len(signature) or signature[offset] != 0x02:
            raise ValueError("expected DER ECDSA integer")
        size, offset = _der_length(signature, offset + 1)
        value = signature[offset:offset + size]
        offset += size
        if not value or offset > len(signature) or value[0] & 0x80 or \
                (len(value) > 1 and value[0] == 0 and not value[1] & 0x80):
            raise ValueError("invalid DER ECDSA integer")
        number = int.from_bytes(value, "big")
        if not 0 < number < (1 << 256):
            raise ValueError("ECDSA component outside P-256 range")
        components.append(number.to_bytes(32, "big"))
    if offset != len(signature):
        raise ValueError("trailing ECDSA signature bytes")
    return b"".join(components)


def sign_digest_p1363(digest: bytes, key_path: Path) -> bytes:
    """Ask OpenSSL to sign an already hashed 32-byte v3 challenge."""
    if len(digest) != 32:
        raise ValueError("MFi v3 challenge must be 32 bytes")
    if not is_p256_key(key_path):
        raise ValueError("MFi v3 adapter requires a P-256 key")
    result = subprocess.run(
        ["openssl.exe" if os.name == "nt" else "openssl", "pkeyutl", "-sign",
         "-inkey", str(key_path), "-keyform", "DER", "-pkeyopt", "digest:sha256"],
        input=digest, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        raise ValueError("OpenSSL rejected MFi v3 signing request")
    return der_to_p1363(result.stdout)


def replace_aa03(challenge_frame: bytes, stock_frame: bytes,
                 key_path: Path) -> bytes:
    """Retain the A14 link header fields and replace only its AA03 response.

    This is for the paired-phone emulator relay. The stock frame must already
    have been produced for the same AA02, so A14's internal state progresses.
    """
    return service_response(challenge_frame, stock_frame,
                            lambda digest: sign_digest_p1363(digest, key_path))


def service_response(challenge_frame: bytes, stock_frame: bytes, sign) -> bytes:
    """Use the same bound request with the developer's isolated provider."""
    challenge = _checked_control(challenge_frame, b"\xaa\x02")
    _checked_control(stock_frame, b"\xaa\x03")
    if len(challenge) != 32 or challenge_frame[4] != 0x40 or \
            stock_frame[4] != 0x40 or \
            stock_frame[7] != challenge_frame[7] or \
            stock_frame[6] != challenge_frame[5]:
        raise ValueError("unbound MFi v3 response")
    signature = sign(challenge)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Invalid provider response length")
    body = (b"\x40\x40" + (10 + len(signature)).to_bytes(2, "big") +
            b"\xaa\x03" + (4 + len(signature)).to_bytes(2, "big") +
            b"\x00\x00" + signature)
    payload = body + bytes([-sum(body) % 256])
    header = bytearray(stock_frame[:9])
    header[2:4] = (9 + len(payload)).to_bytes(2, "big")
    header[8] = -sum(header[:8]) % 256
    replacement = bytes(header) + payload
    assert len(replacement) == 84 and _checked_control(replacement, b"\xaa\x03") == signature
    return replacement
