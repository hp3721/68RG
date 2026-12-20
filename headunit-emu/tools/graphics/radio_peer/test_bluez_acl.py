"""Pipe-only synthetic Classic checks for build_controller.sh --check."""

from itertools import product
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys


CREDIT = bytes((4, 0x0f, 4, 0, 1, 0, 0))
RESET = bytes((1, 3, 12, 0))
RESET_COMPLETE = bytes((4, 14, 4, 1, 3, 12, 0))


def require(ok, stage):
    if not ok:
        raise SystemExit("ACL_CHECK_FAILED=" + stage)


def deadline(*_):
    raise SystemExit("ACL_CHECK_FAILED=timeout")


def check_framing(binary):
    # No link exists, so a complete ACL packet is consumed without forwarding.
    # A following Reset must still be parsed at the exact packet boundary.
    maximum = struct.pack("<BHH", 2, 1, 4091) + bytes(4091)
    cases = (
        (False, maximum + RESET, 0, RESET_COMPLETE),
        (False, struct.pack("<BHH", 2, 1, 4092), 3, b""),
        (False, b"\x02\x01\x00\x01", 3, b""),
        (False, b"\x02\x01\x00\x02\x00\x00", 3, b""),
        (False, b"\x04\x00\x00", 3, b""),
        (True, b"\x02" + RESET, 3, b""),
        (True, b"\x01", 3, b""),
    )
    for pair, payload, result, extra in cases:
        startup = b"\0" + CREDIT + b"\1" + CREDIT if pair else CREDIT
        args = [binary, "--pair-check"] if pair else [binary]
        run = subprocess.run(args, input=payload, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env={}, timeout=3)
        require(run.returncode == result and run.stdout == startup + extra, "framing")
    for args in (("--two-acl",), ("--two-acl", "--bench"), ("--bench", "--pair-check"),
                 ("--pair-check", "--two-acl", "--two-acl")):
        run = subprocess.run([binary, *args], input=b"", stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env={}, timeout=3)
        require(run.returncode == 2 and not run.stdout, "mode")


def exercise(peer, *, bench, two_acl):
    def read(size):
        data = peer.stdout.read(size)
        require(len(data) == size, "short_read")
        return data

    def send(side, frame):
        peer.stdin.write(bytes((side,)) + frame)
        peer.stdin.flush()

    def event(side, code):
        require(read(3) == bytes((side, 4, code)), "event")
        return read(read(1)[0])

    def command(side, opcode, parameters=b"", asynchronous=False, status=0):
        op = struct.pack("<H", opcode)
        send(side, b"\x01" + op + bytes((len(parameters),)) + parameters)
        if asynchronous:
            require(event(side, 0x0f) == b"\0\1" + op, "command_credit")
            return
        reply = event(side, 0x0e)
        require(reply[:4] == b"\1" + op + bytes((status,)), "command_complete")
        return reply[4:]

    addresses = []
    for side in (0, 1):
        require(read(8) == bytes((side,)) + CREDIT, "startup")
    for side in (0, 1):
        slots = 2 if two_acl and side == 0 else 1
        sizes = struct.pack("<HBHH", 192, 72, slots, 1)
        require(command(side, 0x1005) == sizes, "initial_capacity")
        command(side, 0x0c03)
        require(command(side, 0x1005) == sizes, "reset_capacity")
        if side == 0:
            require(command(side, 0x100a) == struct.pack("<HHH", 192, 192, slots), "blocks")
        version = command(side, 0x1001)
        expected = 9 if bench and side == 1 else 5  # btdev.c BREDRLE / BREDR
        require(len(version) == 8 and version[0] == version[3] == expected, "controller_version")
        if bench and side == 1:
            command(side, 0x2001, bytes(8))
        policy = struct.pack("<H", (0x000d, 0x0002)[side])
        command(side, 0x080f, b"\xfd\xff")
        require(command(side, 0x080e) == b"\x0d\0", "default_ignores_rfu")
        command(side, 0x080f, policy)
        command(side, 0x080e, b"\0", status=0x12)
        command(side, 0x080f, b"\x01", status=0x12)
        require(command(side, 0x080e) == policy, "controller_policy")
        addresses.append(command(side, 0x1009))
    require(all(len(a) == 6 for a in addresses) and addresses[0] != addresses[1],
            "separate_controllers")
    command(1, 0x0c1a, b"\x03")
    require(command(0, 0x0c19) == b"\0" and command(1, 0x0c19) == b"\3",
            "independent_scan")

    command(0, 0x0405, addresses[1] + struct.pack("<HBBHB", 0xcc18, 1, 0, 0, 1),
            asynchronous=True)
    request = event(1, 0x04)
    require(len(request) == 10 and request[:6] == addresses[0] and request[9] == 1,
            "connection_request")
    command(1, 0x0409, addresses[0] + b"\1", asynchronous=True)
    handles = {}
    for side in (1, 0):
        reply = event(side, 0x03)
        require(len(reply) == 11 and reply[0] == 0 and reply[3:9] == addresses[1-side]
                and reply[9] == 1, "connection_complete")
        handles[side] = int.from_bytes(reply[1:3], "little")

    for side in (0, 1):
        handle = struct.pack("<H", handles[side])
        require(command(side, 0x0809, handle) == handle + bytes((side,)), "acl_role")
        require(command(side, 0x080c, handle) == handle + struct.pack("<H", (0x000d, 0x0002)[side]),
                "acl_policy_default")
        require(command(side, 0x080d, handle + b"\x0d\0") == handle, "acl_policy_a14")
        require(command(side, 0x080c, handle) == handle + b"\x0d\0", "acl_policy_a14_read")
        require(command(side, 0x080d, handle + b"\x05\0") == handle, "acl_policy_set")
        command(side, 0x080d, handle + b"\xf5\xff")
        command(side, 0x080d, handle, status=0x12)
        require(command(side, 0x080c, handle) == handle + b"\x05\0", "acl_policy_read")
        command(side, 0x0809, struct.pack("<H", handles[side] ^ 1), status=2)

    def receive_acl(side, body):
        require(event(side, 0x13) == struct.pack("<BHH", 1, handles[side], 1),
                "completed_packets")
        remote = 1 - side
        require(read(6) == struct.pack("<BBHH", remote, 2, 0x2000 | handles[remote],
                                       len(body)), "acl_header")
        received = read(len(body))
        require(received == body, "acl_delivery")
        return received

    def acl(side, body):
        # Exercise the length split, then check credit on the sender and
        # delivery on the other host's independently allocated handle.
        # The non-flushable start is host-only. btdev delivers a regular
        # ACL start to the receiving host for either kind of transmission.
        flags = 0x0000 if side == 0 else 0x2000
        header = struct.pack("<BHH", 2, flags | handles[side], len(body))
        send(side, header[:4])
        peer.stdin.write(header[4:] + body)
        peer.stdin.flush()
        return receive_acl(side, body)

    if two_acl:
        # Submit two distinct full-size Echo Requests in one write before
        # consuming either completion. Require both credits and both deliveries.
        burst = [struct.pack("<HHBBH", 188, 1, 8, ident, 184) + bytes((ident,)) * 184
                 for ident in (3, 4)]
        header = struct.pack("<BBHH", 0, 2, handles[0], 192)
        peer.stdin.write(b"".join(header + body for body in burst))
        peer.stdin.flush()
        for body in burst:
            receive_acl(0, body)

    # Each synthetic host handles an L2CAP signaling Echo Request on CID 1.
    for side in (0, 1):
        echo = b"local-echo"
        packet = struct.pack("<HHBBH", 4 + len(echo), 1, 8, side + 1, len(echo)) + echo
        request = acl(side, packet)
        response = acl(1 - side, request[:4] + b"\x09" + request[5:])
        require(response == packet[:4] + b"\x09" + packet[5:], "echo")

    command(0, 0x0406, struct.pack("<HB", handles[0], 0x13), asynchronous=True)
    for side in (0, 1):
        reply = event(side, 0x05)
        require(len(reply) == 4 and reply[:3] == struct.pack("<BH", 0, handles[side]),
                "disconnect")
    # An old handle must no longer deliver traffic or earn a credit. The
    # next valid command on each endpoint provides a deterministic barrier.
    for side in (0, 1):
        send(side, struct.pack("<BHH", 2, 0x2000 | handles[side], len(packet)) + packet)
        command(side, 0x1005)
        command(side, 0x0809, struct.pack("<H", handles[side]), status=2)
        command(side, 0x080c, struct.pack("<H", handles[side]), status=2)
    peer.stdin.close()
    require(peer.stdout.read(1) == b"" and peer.wait(timeout=2) == 0, "shutdown")


def main():
    work = Path.cwd()
    binary = work / "bt-controller.under-test"
    require(len(sys.argv) == 1 and work.parent == Path(__file__).resolve().parents[3] / "tmp"
            and re.fullmatch(r"bluez-controller\.[A-Za-z0-9]{8}", work.name)
            and binary.is_file() and binary.resolve() == binary and binary.stat().st_nlink == 1,
            "private_build_required")
    check_framing(binary)
    signal.signal(signal.SIGALRM, deadline)
    for mode, options in product(("--pair-check", "--bench"), ([], ["--two-acl"])):
        with subprocess.Popen([binary, mode, *options], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={}) as peer:
            signal.alarm(5)
            try:
                exercise(peer, bench=mode == "--bench", two_acl=bool(options))
            finally:
                signal.alarm(0)
                if peer.poll() is None:
                    peer.kill()
    print("H4_BOUNDS=ok CLASSIC_LINK=ok ACL_CREDITS=ok L2CAP_ECHO=both DISCONNECT=ok")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.TimeoutExpired):
        raise SystemExit("ACL_CHECK_FAILED=pipe") from None
