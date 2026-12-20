"""A14 UART to a fixture or an explicitly selected one-shot Windows check."""
import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from threading import Lock, Thread, Timer

from merged_hostfwd import (PORT as HOSTFWD_PORT, closed_after_exit,
                            stop_owned_guest, stop_owned_live_signer,
                            stop_owned_live_tcp_signer)
from private_peer import phone_child, read_peer
from auth_attempt import AuthAttempt
from auth_v3_relay import replace_aa03

ROOT = Path(__file__).resolve().parents[2]
DETECT = bytes.fromhex("ff 55 02 00 ee 10")
MARK = b"GR86 serial detection exchange=2 validated=6 remaining=synthetic"


def require(stream, expected):
    data = stream.read(len(expected))
    if data != expected:
        raise RuntimeError(f"expected {len(expected)} validated bytes, received {len(data)}")
    return data


def packet(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise RuntimeError(f"short link frame {len(data)} of {size}")
    return data


def send(stream, data):
    stream.write(data)
    stream.flush()


def authentication_message(frame, message_type):
    if len(frame) < 20 or frame[:2] != b"\xff\x5a" or \
            int.from_bytes(frame[2:4], "big") != len(frame) or \
            sum(frame[:9]) % 256 or sum(frame[9:]) % 256:
        raise RuntimeError("Invalid A14 authentication frame")
    body = frame[9:-1]
    if body[:2] != b"\x40\x40" or \
            int.from_bytes(body[2:4], "big") != len(body) or \
            body[4:6] != message_type or \
            int.from_bytes(body[6:8], "big") != len(body) - 6 or \
            body[8:10] != b"\x00\x00" or not body[10:]:
        raise RuntimeError("Invalid A14 authentication control message")
    return body[10:]


def v3_response(challenge_frame, stock_frame, key_path):
    """Replace only the phone-facing AA03 after the stock broker has signed."""
    return replace_aa03(challenge_frame, stock_frame, key_path)


def paired_certificate_response(stream, *, provider=None):
    header = packet(stream, 9)
    length = int.from_bytes(header[2:4], "big")
    if length == 9 and header[:5] == b"\xff\x5a\0\x09\x40" and not sum(header) % 256:
        header = packet(stream, 9)
        length = int.from_bytes(header[2:4], "big")
    if header[:2] != b"\xff\x5a" or not 9 < length <= 2048 or sum(header) % 256:
        raise RuntimeError("Invalid A14 certificate frame")
    body = packet(stream, length - 9)
    certificate = (provider.certificate() if provider is not None else
                   next((ROOT / "tmp/a14-home/private-identity").glob("*.der")).read_bytes())
    if authentication_message(header + body, b"\xaa\x01") != certificate:
        raise RuntimeError("A14 response did not contain exactly one matching certificate")
    print(f"A14 certificate frame length={length} matching_local_bundle=1", file=sys.stderr)
    return header + body


def bounded_frame(stream, allow_eof=False):
    header = stream.read(9)
    if allow_eof and not header:
        return None
    if len(header) != 9:
        raise RuntimeError(f"short iAP2 header {len(header)} of 9")
    length = int.from_bytes(header[2:4], "big")
    if header[:2] != b"\xff\x5a" or not 9 <= length <= 2048 or sum(header) % 256:
        raise RuntimeError("Invalid iAP2 frame in phone relay")
    body = packet(stream, length - 9)
    if sum(body) % 256:
        raise RuntimeError("Invalid iAP2 payload checksum in phone relay")
    return header + body


def checksum(data):
    return bytes([-sum(data) % 256])


def synthetic_signature_request(guest, certificate_frame, v3_fixture_key_path=None):
    accessory_sequence = certificate_frame[5]
    phone_sequence = 50
    ack = bytes([255, 90, 0, 9, 64, phone_sequence, accessory_sequence, 0])
    send(guest.stdin, ack + checksum(ack))
    challenge = bytes(range(32))
    control = (b"\x40\x40\x00\x2a\xaa\x02\x00\x24\x00\x00" + challenge)
    payload = control + checksum(control)
    header = bytes([255, 90, 0, 9 + len(payload), 64, phone_sequence + 1,
                    accessory_sequence, 10])
    request = header + checksum(header) + payload
    if len(request) != 52:
        raise RuntimeError("Synthetic authentication request length mismatch")
    send(guest.stdin, request)
    for _ in range(3):
        frame = bounded_frame(guest.stdout)
        if len(frame) > 9:
            authentication_message(frame, b"\xaa\x03")
            if v3_fixture_key_path is not None:
                frame = v3_response(request, frame, v3_fixture_key_path)
                print("A14 offline v3 AA03 length=84", file=sys.stderr)
            print(f"A14 synthetic challenge response frame length={len(frame)}", file=sys.stderr)
            return frame
    raise RuntimeError("A14 returned no signature frame")


def synthetic_authentication_success(guest, signature_frame, identification=False):
    """Synthetic peer continuation; this cannot establish iPhone trust."""
    accessory_sequence = signature_frame[5]
    # A pure iAP2 link ACK repeats the last phone sequence. Only the next
    # control frame consumes a new sequence number.
    phone_sequence = signature_frame[6]
    ack = bytes([255, 90, 0, 9, 64, phone_sequence, accessory_sequence, 0])
    send(guest.stdin, ack + checksum(ack))
    control = bytes.fromhex("40 40 00 06 aa 05")
    payload = control + checksum(control)
    header = bytes([255, 90, 0, 16, 64, (phone_sequence + 1) & 255,
                    accessory_sequence, 10])
    send(guest.stdin, header + checksum(header) + payload)
    print("Synthetic authentication success sent; this is not a phone result", file=sys.stderr)
    if identification:
        acknowledgment = bounded_frame(guest.stdout)
        if len(acknowledgment) != 9 or acknowledgment[4] != 0x40 or \
                acknowledgment[6] != ((phone_sequence + 1) & 255):
            raise RuntimeError("A14 did not acknowledge synthetic authentication success")
        print(f"A14 synthetic link acknowledgment sequence={acknowledgment[5]} "
              f"acknowledgment={acknowledgment[6]}", file=sys.stderr)
        accessory_sequence = acknowledgment[5]
        control = bytes.fromhex("40 40 00 06 1d 00")
        payload = control + checksum(control)
        header = bytes([255, 90, 0, 16, 64, (phone_sequence + 2) & 255,
                        accessory_sequence, 10])
        send(guest.stdin, header + checksum(header) + payload)
        for _ in range(4):
            response = bounded_frame(guest.stdout)
            if len(response) > 16 and response[13:15] == b"\x1d\x01":
                print(f"A14 synthetic identification response length={len(response)}",
                      file=sys.stderr)
                return
        raise RuntimeError("A14 returned no identification after synthetic request")


def first_control(guest, phone, pair=False, stage_callback=None):
    if stage_callback is not None:
        stage_callback("GUEST_SYN")
    syn = packet(guest.stdout, 26)
    if syn[:5] != b"\xff\x5a\0\x1a\x80" or sum(syn[:9]) % 256 or sum(syn[9:]) % 256:
        raise RuntimeError("invalid A14 SYN")
    if phone:
        if stage_callback is not None:
            stage_callback("PHONE_SYN_REPLY")
        send(phone.stdin, syn)
        header = packet(phone.stdout, 9)
        if header[3] not in (20, 23, 26, 29, 32):
            raise RuntimeError("unexpected reply length")
        reply = header + packet(phone.stdout, header[3]-9)
    else:
        header = syn[:4] + bytes([0xc0, 49, syn[5], 0])
        reply = header + bytes([-sum(header) % 256]) + syn[9:]
    send(guest.stdin, reply)
    if stage_callback is not None:
        stage_callback("GUEST_LINK_ACK")
    ack = packet(guest.stdout, 9)
    if ack[:5] != b"\xff\x5a\0\x09\x40" or sum(ack) % 256 or ack[6] != reply[5]:
        raise RuntimeError("bad A14 link acknowledgment")
    if phone:
        if stage_callback is not None:
            stage_callback("PHONE_FIRST_REQUEST")
        send(phone.stdin, ack)
        if not pair:
            phone.stdin.close()
        request = packet(phone.stdout, 16)
        if not pair and (phone.wait(timeout=5) or phone.stdout.read(1)):
            raise RuntimeError("first request did not close cleanly")
    else:
        header = bytes([255,90,0,16,64,50,ack[5],10])
        request = header + bytes([-sum(header) % 256]) + bytes.fromhex("40 40 00 06 aa 00 d0")
    send(guest.stdin, request)


def relay(guest, phone, first=False, pair=False, peer_fd=None,
          private_peer_preamble=False, stage_callback=None):
    observed_peer = None
    if phone:
        require(phone.stdout, b"Y")
        if peer_fd is not None:
            observed_peer = read_peer(peer_fd)
    if private_peer_preamble:
        if observed_peer is None:
            raise RuntimeError("merged guest requires privately observed paired peer")
        guest.stdin.write(b"Y" + observed_peer.address.to_bytes(6, "big"))
    else:
        guest.stdin.write(b"Y")
    guest.stdin.flush()
    frame = require(guest.stdout, DETECT)
    if phone:
        phone.stdin.write(frame)
        phone.stdin.flush()
        if not first:
            phone.stdin.close()
        frame = require(phone.stdout, DETECT)
        if not first and (phone.wait(timeout=5) or phone.stdout.read(1)):
            raise RuntimeError("phone check did not finish cleanly")
    guest.stdin.write(frame)
    guest.stdin.flush()
    if first:
        first_control(guest, phone, pair, stage_callback)
    return observed_peer


def full_pair_relay(guest, phone, auth_attempt=None):
    """Bounded frame forwarding after the already checked A14 signature."""
    errors = []
    counts = {"broker": 0, "phone": 0}

    def describe(direction, frame):
        message = (f"{frame[13]:02x}{frame[14]:02x}"
                   if len(frame) >= 16 and frame[9:11] == b"\x40\x40" else "none")
        print(f"A14 full relay direction={direction} length={len(frame)} type={message}",
              file=sys.stderr)

    def broker_to_phone():
        try:
            while counts["broker"] < 64:
                frame = bounded_frame(guest.stdout, allow_eof=True)
                if frame is None:
                    return
                if phone.poll() is None:
                    send(phone.stdin, frame)
                counts["broker"] += 1
                describe("broker", frame)
            raise RuntimeError("Broker continuation exceeded frame limit")
        except (OSError, RuntimeError) as error:
            errors.append(error)

    worker = Thread(target=broker_to_phone, daemon=True)
    worker.start()
    try:
        while counts["phone"] < 64:
            frame = bounded_frame(phone.stdout, allow_eof=True)
            if frame is None:
                break
            if auth_attempt is not None:
                auth_attempt.phone_continuation(frame, phone)
            send(guest.stdin, frame)
            counts["phone"] += 1
            describe("phone", frame)
        else:
            raise RuntimeError("Phone continuation exceeded frame limit")
        if phone.wait(timeout=35):
            raise RuntimeError("Phone continuation helper failed")
        worker.join(timeout=30)
        if worker.is_alive() or errors:
            raise RuntimeError("Broker continuation failed or did not finish")
        if counts["phone"] == 0:
            raise RuntimeError("No post-signature iPhone response; continuation inconclusive")
        if auth_attempt is not None:
            auth_attempt.disconnected()
    finally:
        if phone.poll() is None:
            phone.kill()
    print(f"A14 full relay complete phone={counts['phone']} broker={counts['broker']}",
          file=sys.stderr)


def run(live, first, kernel=False, pair=False, synthetic_signature=False,
        full_pair=False, synthetic_success=False, synthetic_identification=False,
        merged_live=False, merged_live_hostfwd=False, merged_live_gateway=False,
        v3_auth_relay=False, v3_key_path=None, v3_fixture_key_path=None):
    merged_any = merged_live or merged_live_hostfwd or merged_live_gateway
    if sum((merged_live, merged_live_hostfwd, merged_live_gateway)) > 1:
        raise ValueError("Choose exactly one merged live network profile")
    if merged_any and (not live or not first or not pair or not full_pair or kernel or
                        synthetic_signature or synthetic_success or synthetic_identification):
        raise ValueError("Merged live requires paired iPhone, first request, pair bridge and full pair only")
    if merged_any:
        raise RuntimeError(
            "Direct merged phone launcher is paused: the selected guest owner must "
            "persist through a real 5702 callback under the single-session orchestrator")
    if kernel and (live or not first):
        raise ValueError("Kernel check requires offline first-request mode")
    if pair and not first:
        raise ValueError("Accessory bridge check requires first-request mode")
    if synthetic_signature and (live or not pair):
        raise ValueError("Synthetic signature check requires an offline pair bridge")
    if full_pair and (not pair or not first):
        raise ValueError("Full-pair relay requires first-request pair bridge")
    if synthetic_success and (live or not full_pair or not synthetic_signature):
        raise ValueError("Synthetic success requires offline full-pair signature check")
    if synthetic_identification and not synthetic_success:
        raise ValueError("Synthetic identification requires synthetic success")
    if v3_auth_relay and (not live or not first or not pair or not full_pair or
                          merged_any or kernel or synthetic_signature or
                          synthetic_success or synthetic_identification):
        raise ValueError("V3 auth relay requires nonmerged paired full-pair mode only")
    if v3_key_path is not None and not v3_auth_relay:
        raise ValueError("V3 key path requires explicit V3 auth relay")
    if v3_fixture_key_path is not None and (live or not first or not pair or
                                             not full_pair or not synthetic_signature or
                                             not synthetic_success or not synthetic_identification or
                                             v3_auth_relay or merged_any):
        raise ValueError("V3 fixture key requires offline synthetic full-pair identification")
    profile = "--serial-full-pair" if full_pair else "--serial-first-pair" if pair else "--serial-kernel" if kernel else "--serial-first" if first else "--serial-detect"
    with tempfile.TemporaryFile(dir=ROOT / "tmp") as log:
        manifest = None
        if merged_live_hostfwd or merged_live_gateway:
            fd, name = tempfile.mkstemp(prefix="gr86-merged-manifest.", dir=ROOT / "tmp")
            os.close(fd)
            manifest = Path(name)
        # Start the Windows child only once the guest reaches its outgoing request.
        guest_command = (["wsl.exe", "-d", "Ubuntu", "--exec", "env",
                          "GR86_MERGED_PHONE=paired-iphone",
                          *([f"GR86_MERGED_MANIFEST={manifest.relative_to(ROOT).as_posix()}"]
                            if manifest else []),
                          "sh", "tools/bench/run.sh",
                          "--merged-live-gateway" if merged_live_gateway else
                          "--merged-live-hostfwd" if merged_live_hostfwd else "--merged-live"] if merged_any else
                         ["wsl.exe", "-d", "Ubuntu", "--exec", "sh",
                          "tools/bench/broker.sh", profile])
        with subprocess.Popen(guest_command,
                              cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=log) as guest:
            cleanup_lock = Lock()

            def owned_directory():
                if manifest is None:
                    return None
                record = manifest.read_text(encoding="ascii").strip()
                if not record:
                    return None
                if not re.fullmatch(r"tmp/bench\.[A-Za-z0-9]+", record):
                    raise RuntimeError("Invalid merged guest manifest")
                return ROOT / record

            def stop_hostfwd_run():
                with cleanup_lock:
                    directory = owned_directory()
                    stop_owned_guest(directory, "merged-live")
                    if guest.poll() is None:
                        try:
                            guest.wait(timeout=8)
                        except subprocess.TimeoutExpired:
                            guest.kill()
                            guest.wait()
                    if merged_live_gateway:
                        stop_owned_live_tcp_signer(directory)
                        if not closed_after_exit(19702):
                            raise RuntimeError("Merged live TCP signer remained after cleanup")
                    else:
                        stop_owned_live_signer(directory)
                    if not closed_after_exit(HOSTFWD_PORT):
                        raise RuntimeError("Merged live hostfwd listener remained after cleanup")

            def watchdog_abort():
                try:
                    stop_hostfwd_run()
                except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                    print(f"GR86 merged watchdog cleanup failed: {error}", file=sys.stderr)
                    if guest.poll() is None:
                        guest.kill()

            watchdog = Timer(145, watchdog_abort if merged_live_hostfwd or merged_live_gateway else guest.kill)
            watchdog.start()
            try:
                require(guest.stdout, b"A14?")
                if live:
                    with phone_child([ROOT / "tmp/paired-phone.exe", "--auth-stream" if full_pair else "--auth-response" if pair else "--first-request" if first else "--detect-once"],
                                     cwd=ROOT, observe=full_pair) as (phone, peer_fd):
                        auth_attempt = None
                        try:
                            observed_peer = relay(guest, phone, first, pair, peer_fd,
                                                  private_peer_preamble=merged_any)
                            if full_pair and observed_peer is None:
                                raise RuntimeError("missing paired RFCOMM peer observation")
                            if full_pair:
                                auth_attempt = AuthAttempt(observed_peer, phone)
                            if pair:
                                response=paired_certificate_response(guest.stdout)
                                send(phone.stdin, response)
                                challenge_frame = None
                                for length in (9, 52):
                                    frame=bounded_frame(phone.stdout)
                                    if len(frame)!=length or (length==52 and frame[13:15]!=b"\xaa\x02"):
                                        raise RuntimeError("Unexpected iPhone authentication sequence")
                                    if length==52 and auth_attempt is not None:
                                        auth_attempt.phone_challenge(frame, phone)
                                        challenge_frame = frame
                                    send(guest.stdin, frame)
                                for _ in range(3):
                                    frame=bounded_frame(guest.stdout)
                                    if len(frame)>9:
                                        authentication_message(frame, b"\xaa\x03")
                                        if v3_auth_relay:
                                            if challenge_frame is None:
                                                raise RuntimeError("Missing bound V3 challenge")
                                            key_path = v3_key_path
                                            if key_path is None:
                                                key_path = next((ROOT / "tmp/a14-home/private-identity").glob("*.pk8"), None)
                                            if key_path is None:
                                                raise RuntimeError("Missing local development signing key")
                                            frame = v3_response(challenge_frame, frame, key_path)
                                            print("A14 phone-facing v3 AA03 length=84", file=sys.stderr)
                                    send(phone.stdin, frame)
                                    if len(frame)>9:
                                        if auth_attempt is not None:
                                            auth_attempt.broker_signature_delivered(frame, phone)
                                        break
                                else:
                                    raise RuntimeError("A14 did not return a signature frame")
                                if full_pair:
                                    full_pair_relay(guest, phone, auth_attempt)
                                else:
                                    phone.stdin.close()
                                    if phone.wait(timeout=20) or phone.stdout.read(1):
                                        raise RuntimeError("paired phone certificate exchange failed")
                        finally:
                            if auth_attempt is not None and auth_attempt.active:
                                auth_attempt.revoke()
                            if phone.poll() is None:
                                phone.kill()
                else:
                    relay(guest, None, first, pair)
                if pair and not live:
                    certificate_frame=paired_certificate_response(guest.stdout)
                    if synthetic_signature:
                        signature_frame=synthetic_signature_request(
                            guest, certificate_frame, v3_fixture_key_path)
                        if synthetic_success:
                            synthetic_authentication_success(guest, signature_frame,
                                                             synthetic_identification)
                guest_status=guest.wait(timeout=80 if merged_any else 40)
                extra=guest.stdout.read(1)
                if extra:
                    raise RuntimeError("Unvalidated trailing guest serial byte")
                if guest_status:
                    raise RuntimeError("guest validation failed")
            finally:
                watchdog.cancel()
                cleanup_error = None
                if merged_live_hostfwd or merged_live_gateway:
                    try:
                        stop_hostfwd_run()
                    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                        cleanup_error = error
                else:
                    if guest.poll() is None:
                        guest.kill()
                    guest.wait()
                log.seek(0)
                records = log.read().splitlines()
                if manifest is not None:
                    manifest.unlink(missing_ok=True)
                for line in records[:1] + [s for s in records if s.startswith((b"GR86 serial ",b"GR86 kernel bus "))] + records[-8:]:
                    print(line.decode(errors="replace"), file=sys.stderr)
                if cleanup_error is not None:
                    if sys.exc_info()[1] is None:
                        raise cleanup_error
                    print(f"GR86 exact guest cleanup failed: {cleanup_error}", file=sys.stderr)
            marker = MARK.replace(b"synthetic", b"serial") if first else MARK
            if (not merged_any and records.count(marker) != 1) or not any(
                    b"GR86 BENCH PASS" in s for s in records):
                raise RuntimeError("missing unique A14 detection or final pass marker")
            if merged_any and not any(
                    b"GR86 merged live serial client clean_exit=1 post_signature_response_observed=1" in s
                    for s in records):
                raise RuntimeError("No checked post-signature phone response in merged guest")
            if synthetic_success and not any(
                    s == b"GR86 serial relay direction=phone bytes=16 type=aa05"
                    for s in records):
                raise RuntimeError("Synthetic success was not forwarded through A14")
    if merged_any:
        print("A14 merged Bluetooth post-signature response and receiver readiness observed; AP and CarPlay session unproven")
    else:
        print("A14 iAP2 detection verified, peer=" + ("paired phone" if live else "offline fixture"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--offline", action="store_true")
    group.add_argument("--paired-iphone", action="store_true")
    parser.add_argument("--first-request", action="store_true")
    parser.add_argument("--kernel-bus", action="store_true")
    parser.add_argument("--pair-bridge", action="store_true")
    parser.add_argument("--synthetic-signature", action="store_true")
    parser.add_argument("--full-pair", action="store_true")
    parser.add_argument("--v3-auth-relay", action="store_true",
                        help="Opt-in nonmerged host-side V3 AA03 response for the paired iPhone")
    parser.add_argument("--synthetic-success", action="store_true")
    parser.add_argument("--synthetic-identification", action="store_true")
    parser.add_argument("--merged-live", action="store_true",
                        help="Explicit paired-iPhone merged Bluetooth/receiver bench; no AP bridge")
    parser.add_argument("--merged-live-hostfwd", action="store_true",
                        help="Explicit paired-iPhone merged Bluetooth/loopback-receiver bench; no AP bridge")
    parser.add_argument("--merged-live-gateway", action="store_true",
                        help="Explicit paired-iPhone virtio-gateway signer/loopback-receiver bench; no AP or controller fixture")
    args = parser.parse_args()
    run(args.paired_iphone, args.first_request, args.kernel_bus,
        args.pair_bridge, args.synthetic_signature, args.full_pair,
        args.synthetic_success, args.synthetic_identification, args.merged_live,
        args.merged_live_hostfwd, args.merged_live_gateway, args.v3_auth_relay)
