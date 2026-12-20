"""Host-side wiring for the paired Linux guest's isolated projection NIC.

No Wi-Fi Direct publisher, Bluetooth access, forwarding or external networking.
The optional receiver announcement counter saves no packets or TXT records.
"""

import json
from pathlib import Path
import socket
import struct
import sys
import threading
import time

BRIDGE = str(Path(__file__).resolve().parents[1] / "ap_bridge")
if BRIDGE not in sys.path:
    sys.path.insert(0, BRIDGE)
from live_mdns import ipv4_mdns, registration
from inspect_mdns import name as dns_name
from publish_airplay import plan as publication_plan

MAC = "02:47:52:38:36:01"
NETWORK = "192.0.2.0/24"
HOST = "192.0.2.2"
GUEST = "192.0.2.1"
SOURCE_MAC = bytes.fromhex(MAC.replace(":", ""))
GUEST_IP = socket.inet_aton(GUEST)
HOST_IP = socket.inet_aton(HOST)
FIXTURE_IP = socket.inet_aton("192.0.2.11")


def isolated_nic() -> list[str]:
    return [
        "-netdev", f"user,id=projection,net={NETWORK},host={HOST},restrict=on",
        "-device", f"virtio-net-pci,netdev=projection,mac={MAC},status=off",
    ]


def isolated_args(feed_port: int | None = None, *, uart_port: int | None = None) -> list[str]:
    """A second NIC, COM2 and the host slot assigned to the radio."""
    serial = ["-serial", "null"]
    if uart_port is not None:
        if type(uart_port) is not int or not 1024 <= uart_port <= 65535 or uart_port == feed_port:
            raise ValueError("invalid virtual serial port")
        serial = ["-chardev", f"socket,id=hydra_uart,host=127.0.0.1,port={uart_port},server=off,nodelay=on",
                  "-serial", "chardev:hydra_uart"]
    args = [
        *isolated_nic(),
        *serial,
        # QVM gives PCI 00:1e.0 to the SDIO host. The vendor driver also
        # matches SDHCI by class. Do not present an SD memory card as Wi-Fi.
        "-device", "sdhci-pci,id=radio_slot,bus=pci.0,addr=0x1e",
    ]
    if feed_port is not None:
        if type(feed_port) is not int or not 1024 <= feed_port <= 65535:
            raise ValueError("invalid local observer port")
        # Observe both directions of the isolated NIC for link counters only.
        # Only the A14 side is considered for discovery. No recording.
        args += [
            "-chardev", f"socket,id=projection_mdns,host=127.0.0.1,port={feed_port},server=off",
            "-object", "filter-mirror,id=projection_watch,netdev=projection,queue=all,outdev=projection_mdns",
        ]
    return args


def read_frame(stream) -> bytes | None:
    """Read QEMU filter-mirror's big-endian frame length and one frame."""
    header = stream.read(4)
    if not header:
        return None
    size = int.from_bytes(header, "big")
    if len(header) != 4 or not 14 <= size <= 65536:
        raise ValueError("invalid frame prefix")
    payload = stream.read(size)
    if len(payload) != size:
        raise ValueError("partial frame")
    return payload


def asks_for_controller(dns: bytes) -> bool:
    """Recognize a PTR browse question, including unicast-response requests."""
    if len(dns) < 12 or dns[2] & 128:
        return False
    cursor = 12
    try:
        for _ in range(int.from_bytes(dns[4:6], "big")):
            service, cursor = dns_name(dns, cursor)
            kind, qclass = struct.unpack_from("!HH", dns, cursor)
            cursor += 4
            if (service.lower() == "_carplay-ctrl._tcp.local" and
                    kind == 12 and (qclass & 0x7FFF) == 1):
                return True
    except (ValueError, struct.error):
        return False
    return False


class Discovery:
    """One-boot summary with an optional in-process registration consumer."""

    def __init__(self, expected_reply=None, *, receiver_feed=None):
        self.expected_reply = expected_reply
        self.receiver_feed = receiver_feed
        self.counts = dict(frames=0, own=0, mdns=0, controller_questions=0,
                           airplay_answers=0, accepted=0, publishable=0, arp_in=0, arp_out=0,
                           ctrl_in=0, ctrl_out=0, rtsp_in=0, rtsp_out=0,
                           fixture_replies=0, arp_for_guest=0, arp_for_ctrl=0,
                           arp_for_host=0, arp_from_guest=0, arp_from_ctrl=0,
                           arp_from_host=0, rtsp_to_guest=0, rtsp_on_link=0,
                           rtsp_from_host=0, rtsp_syn=0, rtsp_synack=0, rtsp_rst=0,
                           ctrl_syn=0, ctrl_synack=0, ctrl_rst=0)
        if receiver_feed is not None:
            self.counts.update(feed_accepted=0, feed_rejected=0, feed_withdrawn=0)

    def _link(self, frame, own):
        # Count only role and direction. No payload inspection for TCP.
        if frame[12:14] == b"\x08\x06":
            self.counts["arp_out" if own else "arp_in"] += 1
            if len(frame) >= 42 and frame[14:20] == b"\0\x01\x08\0\x06\x04":
                op, sender, target = frame[20:22], frame[28:32], frame[38:42]
                for address, role in ((GUEST_IP, "guest"), (HOST_IP, "host"), (FIXTURE_IP, "ctrl")):
                    if own == (role != "guest") and op == b"\0\x01" and target == address:
                        self.counts["arp_for_"+role] += 1
                    if own == (role == "guest") and op == b"\0\x02" and sender == address:
                        self.counts["arp_from_"+role] += 1
            return
        if not own and self.expected_reply is not None and frame == self.expected_reply:
            self.counts["fixture_replies"] += 1
            return
        if len(frame) < 54 or frame[12:14] != b"\x08\0" or frame[23] != 6:
            return
        off = 14 + 4 * (frame[14] & 15)
        if off < 34 or off + 20 > len(frame):
            return
        source, dest = struct.unpack_from("!HH", frame, off)
        src, dst = frame[26:30], frame[30:34]
        flags = frame[off+13]
        if (source if own else dest) == 7000:
            self.counts["rtsp_out" if own else "rtsp_in"] += 1
            if not own:
                self.counts["rtsp_to_guest"] += int(frame[:6] == SOURCE_MAC and dst == GUEST_IP)
                self.counts["rtsp_on_link"] += int(src[:3] == GUEST_IP[:3])
                self.counts["rtsp_from_host"] += int(src == HOST_IP)
                self.counts["rtsp_syn"] += int(flags & 0x16 == 0x02)
            else:
                self.counts["rtsp_synack"] += int(flags & 0x16 == 0x12)
                self.counts["rtsp_rst"] += int(bool(flags & 4))
        target = (GUEST_IP, FIXTURE_IP) if own else (FIXTURE_IP, GUEST_IP)
        if (dest if own else source) == 19701 and (src, dst) == target:
            self.counts["ctrl_out" if own else "ctrl_in"] += 1
            self.counts["ctrl_syn"] += int(own and flags & 0x16 == 0x02)
            self.counts["ctrl_synack"] += int(not own and flags & 0x16 == 0x12)
            self.counts["ctrl_rst"] += int(bool(flags & 4))

    def update(self, frame):
        self.counts["frames"] += 1
        own = frame[6:12] == SOURCE_MAC
        self._link(frame, own)
        if not own:
            return
        self.counts["own"] += 1
        datagram = ipv4_mdns(frame)
        if not datagram or datagram[0] != GUEST or len(datagram[1]) < 12:
            return
        self.counts["mdns"] += 1
        dns = datagram[1]
        if not dns[2] & 128:
            if asks_for_controller(dns):
                self.counts["controller_questions"] += 1
            return
        # A separate goodbye can refer to the instance even when it
        # contains no complete registration.
        if self.receiver_feed is not None and self.receiver_feed.observe_withdrawal(dns):
            self.counts["feed_withdrawn"] += 1
            return
        if b"_airplay" not in dns.lower():
            return
        self.counts["airplay_answers"] += 1
        # The same complete A14 record check as the previous phone path.
        # The passive profile never retains a record. An optional owner
        # receives only validated announcements in memory.
        record = registration(frame)
        if record is not None:
            self.counts["accepted"] += 1
            # Exercise exactly the schema consumed by the Windows publisher.
            # The local dry-run uses documentation addresses. No DNS calls,
            # host interface access or registration.
            try:
                spec = publication_plan(record, 1, HOST, "gr86-fixture.local")
            except (ValueError, TypeError, KeyError, AttributeError):
                return
            if record["addresses"]["A"]["value"] == GUEST and spec["port"] == 7000:
                self.counts["publishable"] += 1
                if self.receiver_feed is not None:
                    ok = self.receiver_feed.accept(record)
                    self.counts["feed_accepted" if ok else "feed_rejected"] += 1


class BootFeed:
    """A launch-only listener for one local QEMU chardev, never a guest port."""

    def __init__(self, run: Path, fixture=None):
        self.path = run / "projection-counts.json"
        if self.path.exists():
            raise ValueError("expected a new paired run directory")
        self.receiver_feed = getattr(fixture, "receiver_feed", None)
        self.witness = getattr(fixture, "witness", None)
        self.media = None
        if getattr(fixture, "media_check", False) is True:
            from a14_media_witness import MediaWitness
            self.media = MediaWitness(getattr(fixture, "observe_media_flag", None))
        self.discovery = Discovery(fixture.announcement if fixture is not None else None,
                                   receiver_feed=self.receiver_feed)
        self.fixture = fixture
        self.peer = self.worker = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(1)
            self.port = self.listener.getsockname()[1]
            self.listener.settimeout(0.25)
        except BaseException:
            self.listener.close()
            raise

    def connect(self, linux, docker, until):
        try:
            while linux.poll() is None and docker.poll() is None and time.monotonic() < until:
                try:
                    self.peer, _ = self.listener.accept()
                    break
                except socket.timeout:
                    continue
        finally:
            self.listener.close()
        if self.peer is None:
            raise RuntimeError("projection observer connection unavailable")
        self.peer.settimeout(None)
        self.worker = threading.Thread(target=self._observe, name="projection-metadata", daemon=True)
        self.worker.start()

    def _publish(self, state):
        temp = self.path.with_suffix(".tmp")
        witness = self.witness.snapshot() if self.witness is not None else {}
        if self.media is not None:
            witness.update(self.media.snapshot())
        try:
            temp.write_text(json.dumps(dict(state=state, **self.discovery.counts, **witness),
                                       sort_keys=True) + "\n", encoding="ascii")
            temp.replace(self.path)
        except OSError:
            # A reader may temporarily hold the last snapshot on Windows.
            # Never let host telemetry block the guest's network.
            pass

    def _observe(self):
        self._publish("connected")
        try:
            with self.peer.makefile("rb") as stream:
                while (frame := read_frame(stream)) is not None:
                    before = self.discovery.counts["mdns"]
                    if self.witness is not None:
                        self.witness.observe(frame)
                    if self.media is not None:
                        self.media.observe(frame)
                    self.discovery.update(frame)
                    n = self.discovery.counts
                    if self.fixture is not None and frame[12:14] == b"\x08\x00" and frame[23:24] == b"\x11":
                        self.fixture.connected_udp(frame)
                    if self.fixture is not None and before != n["mdns"]:
                        self.fixture.observed(n)
                    if n["frames"] <= 128 or n["mdns"] != before or n["frames"] % 64 == 0:
                        self._publish("receiving")
            self._publish("closed")
        except ConnectionResetError:
            self._publish("reset")
        except OSError:
            self._publish("read_error")
        except ValueError:
            self._publish("invalid_frame")
        finally:
            if self.receiver_feed is not None:
                self.receiver_feed.close()

    def close(self):
        if self.receiver_feed is not None:
            self.receiver_feed.close()
        self.listener.close()
        if self.worker:
            self.worker.join(timeout=1)
        if self.peer:
            try:
                self.peer.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.peer.close()
        if self.worker and self.worker.is_alive():
            self.worker.join(timeout=1)
