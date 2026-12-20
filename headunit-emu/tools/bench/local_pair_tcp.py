"""One bounded accessory signer channel on the private QEMU host gateway.

The fixed mode contains only deterministic lab bytes. The live mode imports
and opens the owner's development pair only after a guest connection arrives.
Neither mode prints certificate, challenge, signature, key or peer bytes.
"""

import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import socket
import sys
import signal
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
PORT = 19702


def exact(channel, size):
    result = bytearray()
    while len(result) < size:
        part = channel.recv(size - len(result))
        if not part:
            raise RuntimeError("Accessory TCP channel closed early")
        result.extend(part)
    return bytes(result)


def live_identity():
    import check_local_mfi_pair as identity_check

    if identity_check.main():
        raise RuntimeError("Development identity validation failed")
    folder = ROOT / "tmp/a14-home/private-identity"
    certificate = next(folder.glob("*.der")).read_bytes()
    key = next(folder.glob("*.pk8"))
    if not 0 < len(certificate) <= 0x780:
        raise RuntimeError("Development certificate length invalid")
    return certificate, key, identity_check.openssl


def serve(port_file, *, fixed, live_seconds=260):
    if not fixed:
        return serve_live(port_file, duration=live_seconds)
    if not port_file.parent.is_dir() or port_file.exists():
        raise RuntimeError("Signer port record must be new in an existing directory")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", PORT))
        listener.listen(1)
        listener.settimeout(145)
        port_file.write_text(f"{PORT}\n", encoding="ascii")
        with listener.accept()[0] as channel:
            channel.settimeout(90)
            if fixed:
                certificate, key, sign = None, None, None
            else:
                certificate, key, sign = live_identity()
            counts = {b"C": 0, b"S": 0}
            challenges = set()
            for _ in range(32):
                operation = channel.recv(1)
                if not operation:
                    break
                if operation not in counts:
                    raise RuntimeError("Unexpected accessory TCP operation")
                counts[operation] += 1
                if operation == b"C":
                    payload = (bytes((index * 17 + 3) & 255 for index in range(607))
                               if fixed else certificate)
                else:
                    challenge = exact(channel, 20)
                    if challenge in challenges:
                        raise RuntimeError("Repeated accessory challenge")
                    challenges.add(challenge)
                    payload = (bytes((index * 13 + 7 + challenge[0]) & 255
                                     for index in range(70)) if fixed else
                               sign("development signature", "pkeyutl", "-sign",
                                    "-inkey", str(key), "-keyform", "DER", "-rawin",
                                    "-digest", "sha256", data=challenge))
                limit = 0x780 if operation == b"C" else 0x80
                if not 0 < len(payload) <= limit:
                    raise RuntimeError("Accessory reply length invalid")
                channel.sendall(len(payload).to_bytes(2, "big") + payload)
                if fixed and counts == {b"C": 1, b"S": 2}:
                    break
            if fixed:
                if counts != {b"C": 1, b"S": 2} or exact(channel, 1) != b"D":
                    raise RuntimeError("Fixed accessory sequence incomplete")
            elif counts[b"C"] < 1 or counts[b"S"] < 1:
                raise RuntimeError("No complete live certificate and signature exchange")
    print(f"Local TCP signer served certificate_requests={counts[b'C']} "
          f"signature_requests={counts[b'S']} fixed={int(fixed)}", flush=True)


def serve_live(port_file, *, identity_provider=live_identity, stop_event=None,
               port=PORT, duration=260, connected=None):
    """Serve bounded concurrent guest processes using one host-only identity.

    The broker and carplayd are separate processes. Both may have an auth
    device open at once, and a later device reopen must not consume a one-shot
    listener. No identity bytes or challenges are written to diagnostics.
    """
    if connected is not None:
        if (port_file is not None or stop_event is None or len(connected) != 4 or
                len({s.fileno() for s in connected}) != 4 or not 1 <= duration <= 420 or
                any(s.family != socket.AF_INET or s.type != socket.SOCK_STREAM or
                    s.getpeername()[0] != "127.0.0.1" or s.getsockname()[0] != "127.0.0.1"
                    for s in connected)):
            raise ValueError("expected four private paired-boot streams")
        pending = iter(connected)
    elif not port_file.parent.is_dir() or port_file.exists():
        raise RuntimeError("Signer port record must be new in an existing directory")
    stopped = stop_event if stop_event is not None else threading.Event()
    counts = {b"C": 0, b"S": 0, b"E": 0}
    challenges = set()
    failures = []
    lock = threading.Lock()
    threads = []
    max_connections = 8
    max_operations = 64
    deadline = time.monotonic() + duration

    def stop(_signum, _frame):
        stopped.set()

    own_signals = stop_event is None
    if own_signals:
        old_term = signal.signal(signal.SIGTERM, stop)
        old_int = signal.signal(signal.SIGINT, stop)
    try:
        # The integrated emulator receives only already-connected streams
        # through its supervisor. It opens no additional listening socket.
        with (socket.socket(socket.AF_INET, socket.SOCK_STREAM)
              if connected is None else nullcontext(None)) as listener:
            if listener is not None:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", port))
                listener.listen(max_connections)
                listener.settimeout(0.5)
                port_file.write_text(f"{listener.getsockname()[1]}\n", encoding="ascii")
            identity = None

            def client(channel):
                try:
                    with channel:
                        # An authenticated guest may keep the device open
                        # throughout the bounded 260 s session with no more
                        # operations. Idle time is not signer failure.
                        channel.settimeout(300)
                        for _ in range(32):
                            try:
                                if connected is None:
                                    operation = channel.recv(1)
                                else:
                                    # shutdown from another thread does not
                                    # wake every Windows select() on recv.
                                    while not stopped.is_set():
                                        channel.settimeout(0.25)
                                        try:
                                            operation = channel.recv(1)
                                            break
                                        except socket.timeout:
                                            continue
                                    else:
                                        return
                                    channel.settimeout(5)
                            except ConnectionResetError:
                                # A guest process can close an idle device
                                # abruptly during owner cleanup.
                                break
                            if not operation:
                                break
                            if operation not in counts or (operation == b"E" and
                                                           os.environ.get("GR86_AIRPLAY_EC") != "1"):
                                raise RuntimeError("Unexpected accessory TCP operation")
                            challenge = exact(channel, 32 if operation == b"E" else 20) \
                                if operation != b"C" else None
                            with lock:
                                if sum(counts.values()) >= max_operations:
                                    raise RuntimeError("Accessory request budget exhausted")
                                if challenge is not None:
                                    if challenge in challenges:
                                        raise RuntimeError("Repeated accessory challenge")
                                    challenges.add(challenge)
                                counts[operation] += 1
                                certificate, key, sign = identity
                                if operation == b"C":
                                    payload = certificate
                                elif operation == b"S":
                                    payload = sign("development signature", "pkeyutl", "-sign",
                                                   "-inkey", str(key), "-keyform", "DER", "-rawin",
                                                   "-digest", "sha256", data=challenge)
                                else:
                                    from auth_v3_relay import sign_digest_p1363
                                    payload = sign_digest_p1363(challenge, key)
                                    if len(payload) != 64:
                                        raise RuntimeError("Invalid EC signature length")
                            limit = 0x780 if operation == b"C" else 0x80
                            if not 0 < len(payload) <= limit:
                                raise RuntimeError("Accessory reply length invalid")
                            channel.sendall(len(payload).to_bytes(2, "big") + payload)
                except (OSError, RuntimeError, ValueError) as exc:
                    if connected is not None and stopped.is_set() and isinstance(exc, OSError):
                        return
                    with lock:
                        failures.append(type(exc).__name__)
                    stopped.set()

            while not stopped.is_set() and time.monotonic() < deadline:
                if listener is not None:
                    try:
                        channel, _ = listener.accept()
                    except socket.timeout:
                        continue
                else:
                    channel = next(pending, None)
                    if channel is None:
                        stopped.wait(max(0, deadline - time.monotonic()))
                        break
                if len(threads) >= max_connections:
                    channel.close()
                    failures.append("ConnectionLimit")
                    stopped.set()
                    break
                if identity is None:
                    identity = identity_provider()
                worker = threading.Thread(target=client, args=(channel,), daemon=True)
                threads.append(worker)
                worker.start()
            if connected is not None:
                stopped.set()
                for channel in connected:
                    try:
                        channel.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            for worker in threads:
                worker.join(timeout=2)
    finally:
        if own_signals:
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGINT, old_int)
    if failures or counts[b"C"] < 1 or counts[b"S"] < 1:
        # Types and counts only. Never print the challenge, identity or peer.
        print(f"Local TCP signer incomplete connections={len(threads)} "
              f"certificate_requests={counts[b'C']} signature_requests={counts[b'S']} "
              f"failure_type={failures[0] if failures else 'none'}", flush=True)
        raise RuntimeError("Live accessory exchanges incomplete")
    print(f"Local TCP signer served certificate_requests={counts[b'C']} "
          f"signature_requests={counts[b'S']} "
          f"ec_signature_requests={counts[b'E']} fixed=0", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fixed-preflight", action="store_true")
    group.add_argument("--live-owner-key", action="store_true")
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=260,
                        help="bounded live signer lifetime (default: 260)")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 420 or (args.fixed_preflight and args.seconds != 260):
        parser.error("seconds must be 1..420 for live mode only")
    if args.live_owner_key and os.environ.get("GR86_MERGED_PHONE") != "paired-iphone":
        raise RuntimeError("Live signer requires explicit paired-iPhone launcher")
    serve(args.port_file, fixed=args.fixed_preflight, live_seconds=args.seconds)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, StopIteration):
        print("Local TCP signer stopped before a complete exchange", file=sys.stderr)
        sys.exit(1)
